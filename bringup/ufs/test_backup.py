# SPDX-License-Identifier: MIT
"""Generated records, a private PTY and synthetic Android wrapper inputs only."""

from collections.abc import Generator
from concurrent.futures import ThreadPoolExecutor
from contextlib import AbstractContextManager, contextmanager, nullcontext
import errno
import gzip
import hashlib
from hashlib import sha256
from io import BufferedReader
import json
import os
from pathlib import Path
import socket
import struct
import tempfile
import termios
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import backup
import backup_pack as builder
import backup_receive as host
import pack
import preserve
import receive
import root_acm
import test_root_acm
import verify_backup

DATA = bytes(range(256)) * 272
GEOMETRY = b"""sda 1 128 8 dtbo
sdb 1 128 8 other
sdc 1 128 8 vbmeta
sdd 1 128 136 userdata
sde 1 128 8 recovery
sdf 1 128 16 boot
"""
REFS = {
    "boot": b"ANDROID!" + b"B" * 8184,
    "recovery": b"R" * 4096,
    "dtbo": b"D" * 4096,
    "vbmeta": b"V" * 4096,
}
PINS = b"".join(struct.pack("<Q32s", len(v), sha256(v).digest()) for v in REFS.values())
PLAN = bytes(range(16)) + PINS


def observation(
    plan: bytes, geometry: bytes = GEOMETRY, size: int = len(DATA)
) -> bytes:
    return (
        b"CAP1"
        + plan[:16]
        + sha256(geometry).digest()
        + bytes([2, 5, 3, 0, 1, 4])
        + plan[16:]
        + struct.pack("<Q", size)
    )


def protected(root: Path, *tail: bytes) -> bytes:
    return frames(root, GEOMETRY, b"userdata", DATA, sha256(DATA).digest(), *tail)


def frames(root: Path, *parts: bytes) -> bytes:
    key = receive.load_recipient(root).public_key()
    secret = receive.AESGCM.generate_key(bit_length=256)
    cipher = receive.AESGCM(secret)
    digest = receive.hashes.SHA256()
    raw = bytearray(receive.MAGIC)
    raw.extend(
        key.encrypt(
            secret, receive.padding.OAEP(receive.padding.MGF1(digest), digest, None)
        )
    )
    for i, part in enumerate(parts):
        frame = cipher.encrypt(i.to_bytes(12, "big"), part, None)
        raw.extend(len(frame).to_bytes(4, "big") + frame)
    return bytes(raw)


class PartialCapture(unittest.TestCase):
    def test_production_framing(self) -> None:
        # Arithmetic only. Geometry varies; at most 512 canonical rows of 70 bytes.
        chunks, tail = divmod(preserve.CAPACITY, 1 << 20)
        self.assertEqual((chunks, tail), (108609, 860160))
        trailer = 32 + 226 + 8 + 3 * 20  # digest, CAP1, complete
        self.assertEqual(trailer, 326)
        forward = 13 + 384 + 8 + preserve.CAPACITY + (chunks + 3) * 20 + trailer
        self.assertEqual(forward, 113_887_823_915)
        for geometry_bytes in (1, 512 * 70):
            windows, last = divmod(forward + geometry_bytes, 65536)
            self.assertEqual(windows, 1737790)
            self.assertGreater(last, trailer + 16)  # last credit inside tail data

    def exchange(self, *, short: bool) -> None:
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        output = Path(self.enterContext(tempfile.TemporaryDirectory()))
        receive.prepare(root)
        original = set(root.iterdir())
        chunks = (b"A" * (1 << 20), b"B" * (1 << 20))
        tail = b"".join(i.to_bytes(4, "little") for i in range(1, 860_160 // 4 + 1))
        payload = b"".join(chunks) + tail
        geometry = GEOMETRY.replace(b"136 userdata", b"5776 userdata")
        obs = observation(PLAN, geometry, len(payload))
        if short:
            wire = frames(root, geometry, b"userdata", *chunks, tail[:-1])
        else:
            wire = frames(
                root,
                geometry,
                b"userdata",
                *chunks,
                tail,
                sha256(payload).digest(),
                obs,
                b"complete",
            )
            self.assertEqual(divmod(len(wire), 65536), (45, 9140))
            # Offset within the scaled tail ciphertext, excluding its tag.
            tail_start = 13 + 384 + len(geometry) + 8 + 4 * 20 + 2 * (1 << 20) + 4
            self.assertEqual(45 * 65536 - tail_start, 851362)

        receiver, peer = socket.socketpair()
        events: list[str] = []
        credits: list[int] = []
        consumed = 0
        read, write = os.read, os.write

        def track_read(fd: int, count: int) -> bytes:
            nonlocal consumed
            data = read(fd, count)
            if fd == receiver.fileno():
                consumed += len(data)
            return data

        def track_write(fd: int, data: bytes) -> int:
            written = write(fd, data)
            if fd == receiver.fileno() and data == b"\x06" and written:
                credits.append(consumed)
            return written

        def transmit() -> None:
            with peer:
                peer.settimeout(5)
                self.assertEqual(
                    peer.recv(17, socket.MSG_WAITALL), b"FRICO_CAPTURE_V1\n"
                )
                for offset in range(0, len(wire), 65536):
                    if offset:
                        self.assertEqual(peer.recv(1), b"\x06")
                    peer.sendall(wire[offset : offset + 65536])
                peer.shutdown(socket.SHUT_WR)
                if not short:
                    self.assertEqual(peer.recv(1), b".")
                    events.append("dot")
                self.assertEqual(peer.recv(1), b"")

        @contextmanager
        def acquire() -> Generator[int, None, None]:
            sender = pool.submit(transmit)
            try:
                yield receiver.fileno()
            finally:
                receiver.close()
                sender.result(timeout=6)
                events.append("released")

        sync, digest = os.fsync, hashlib.file_digest

        def track_sync(fd: int) -> None:
            sync(fd)
            if os.fstat(fd).st_size == len(payload):
                events.append("synced")

        def track_readback(source: BufferedReader, algorithm: str) -> object:
            events.append("readback")
            return digest(source, algorithm)

        with (
            ThreadPoolExecutor(max_workers=1) as pool,
            receiver,
            peer,
            patch.object(preserve, "CAPACITY", len(payload)),
            patch.object(os, "read", track_read),
            patch.object(os, "write", track_write),
            patch.object(os, "fsync", track_sync),
            patch.object(hashlib, "file_digest", track_readback),
        ):
            if short:
                with self.assertRaisesRegex(ValueError, "wrong userdata record length"):
                    host.capture(root, geometry, PLAN, acquire, output=output)
                self.assertEqual(events, ["released"])
                self.assertEqual(list(output.iterdir()), [])
            else:
                result = host.capture(root, geometry, PLAN, acquire, output=output)
                self.assertEqual(events, ["dot", "released", "synced", "readback"])
                self.assertTrue(result.receipt_queued)
                self.assertEqual(result.observation, obs)
                dest = output / "preserved"
                with (dest / "userdata.img").open("rb") as image:
                    for part in (*chunks, tail):
                        self.assertEqual(image.read(len(part)), part)
                    self.assertEqual(image.read(1), b"")
                self.assertEqual((dest / "geometry.txt").read_bytes(), geometry)
                raw = (dest / "manifest.json").read_bytes()
                self.assertEqual(sha256(raw).hexdigest(), result.manifest_pin)
                self.assertEqual(
                    json.loads(raw),
                    {
                        "role": "userdata",
                        "bytes": len(payload),
                        "sha256": sha256(payload).hexdigest(),
                        "geometry_sha256": sha256(geometry).hexdigest(),
                    },
                )
                self.assertEqual(list(output.iterdir()), [dest])
        self.assertEqual(consumed, len(wire))
        self.assertEqual(credits, list(range(65536, len(wire), 65536)))
        self.assertEqual(set(root.iterdir()), original | {root / "attempted"})

    def test_partial_tail(self) -> None:
        self.exchange(short=False)

    def test_short_tail(self) -> None:
        self.exchange(short=True)


class Records(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        receive.prepare(self.root)
        self.enterContext(patch.object(preserve, "CAPACITY", len(DATA)))

    def exchange(self, data: bytes, output: Path | None = None) -> host.Result:
        fd, peer = socket.socketpair()
        with fd, peer:
            peer.settimeout(3)
            peer.sendall(data)
            peer.shutdown(socket.SHUT_WR)
            try:
                return host.capture(
                    self.root,
                    GEOMETRY,
                    PLAN,
                    lambda: nullcontext(fd.fileno()),
                    output=output,
                )
            finally:
                self.assertEqual(peer.recv(128), b"FRICO_CAPTURE_V1\n\x06")

    def test_wrong_observation_fields(self) -> None:
        good = observation(PLAN)
        for index in (0, 4, 20, 52, 58, 66, 217, 218):
            bad = bytearray(good)
            bad[index] ^= 1
            with self.subTest(index=index), self.assertRaises(ValueError):
                host._check(bytes(bad), GEOMETRY, PLAN)

    def test_duplicate_observation(self) -> None:
        obs = observation(PLAN)
        with self.assertRaises(ValueError):
            self.exchange(protected(self.root, obs, obs, b"complete"))
        self.assertFalse((self.root / "preserved").exists())

    def test_missing_observation(self) -> None:
        with self.assertRaises(ValueError):
            self.exchange(protected(self.root, b"complete"))

    def test_interrupted(self) -> None:
        output = Path(self.enterContext(tempfile.TemporaryDirectory()))
        with self.assertRaises(EOFError):
            self.exchange(
                protected(self.root, observation(PLAN), b"complete")[:-1], output
            )
        self.assertEqual(list(output.iterdir()), [])
        self.assertTrue((self.root / "attempted").is_file())
        self.assertFalse((self.root / "preserved").exists())
        acquire = Mock()
        with self.assertRaises(FileExistsError):
            host.capture(self.root, GEOMETRY, PLAN, acquire)
        acquire.assert_not_called()

    def test_failed_dot_preserves_readback(self) -> None:
        output = Path(self.enterContext(tempfile.TemporaryDirectory()))

        def fail(fd: int, data: bytes, end: float) -> None:
            if data == b".":
                raise BrokenPipeError
            os.write(fd, data)

        with patch.object(host, "send", fail):
            result = self.exchange(
                protected(self.root, observation(PLAN), b"complete"), output
            )
        self.assertFalse(result.receipt_queued)
        self.assertEqual((output / "preserved/userdata.img").read_bytes(), DATA)
        self.assertEqual(result.observation, observation(PLAN))
        (output / "observation").mkdir()
        with self.assertRaises(FileExistsError):
            backup.publish(output, result)
        manifest = (output / "preserved/manifest.json").read_bytes()
        self.assertEqual(sha256(manifest).hexdigest(), result.manifest_pin)

    def test_split_space_and_marker_failures(self) -> None:
        output = Path(self.enterContext(tempfile.TemporaryDirectory()))
        acquire = Mock()
        minimum = len(DATA) + preserve.MARGIN

        def space(path: Path) -> SimpleNamespace:
            return SimpleNamespace(
                f_bavail=available if path == output else 1, f_frsize=1
            )

        available = minimum - 1
        with patch.object(os, "statvfs", space), self.assertRaises(OSError) as low:
            host.capture(self.root, GEOMETRY, PLAN, acquire, output=output)
        self.assertEqual(low.exception.errno, errno.ENOSPC)
        self.assertFalse((self.root / "attempted").exists())
        available = minimum
        with (
            patch.object(os, "statvfs", space),
            patch.object(
                preserve, "_sync", side_effect=OSError(errno.ENOSPC, "kit full")
            ) as sync,
            self.assertRaises(OSError),
        ):
            host.capture(self.root, GEOMETRY, PLAN, acquire, output=output)
        sync.assert_called_once_with(self.root)
        self.assertTrue((self.root / "attempted").exists())
        self.assertEqual(list(output.iterdir()), [])
        acquire.assert_not_called()

    def test_late_preserved_collision(self) -> None:
        output = Path(self.enterContext(tempfile.TemporaryDirectory()))

        def collide() -> AbstractContextManager[int]:
            (output / "preserved").mkdir()
            return nullcontext(fd.fileno())

        fd, peer = socket.socketpair()
        with fd, peer:
            peer.sendall(protected(self.root, observation(PLAN), b"complete"))
            peer.shutdown(socket.SHUT_WR)
            with self.assertRaises(FileExistsError):
                host.capture(self.root, GEOMETRY, PLAN, collide, output=output)
        self.assertEqual(list(output.iterdir()), [output / "preserved"])
        self.assertEqual(list((output / "preserved").iterdir()), [])

    def test_capacity_before_acquisition(self) -> None:
        acquire = Mock()
        size = len(DATA) + preserve.MARGIN
        with (
            patch.object(
                os,
                "statvfs",
                return_value=SimpleNamespace(f_bavail=size - 1, f_frsize=1),
            ),
            self.assertRaises(OSError),
        ):
            host.capture(self.root, GEOMETRY, PLAN, acquire)
        with (
            patch.object(preserve, "CAPACITY", 113_885_650_944),
            self.assertRaises(ValueError),
        ):
            host.capture(self.root, GEOMETRY, PLAN, acquire)
        acquire.assert_not_called()


class BackupCLI(test_root_acm.RootAcmFixture):
    def setUp(self) -> None:
        super().setUp()
        self.enterContext(patch.object(preserve, "CAPACITY", len(DATA)))
        self.images = self.root / "images"
        self.images.mkdir(mode=0o700)
        self.capture = self.root / "backup"
        (self.images / "geometry.txt").write_bytes(GEOMETRY)
        records = {}
        for role, data in REFS.items():
            (self.images / f"{role}.img").write_bytes(data)
            records[role] = {"bytes": len(data), "sha256": sha256(data).hexdigest()}
        manifest = json.dumps(records, indent=2).encode()
        (self.images / "installed.json").write_bytes(manifest)
        self.binary = b"\x7fELF" + builder.MARKER + host.START
        (self.root / "init").write_bytes(self.binary)
        self.elf = self.enterContext(patch.object(pack, "verify_static_aarch64_elf"))
        files = []
        for name, data in (
            ("Image.gz", gzip.compress(b"generated kernel")),
            ("sm8250-pico4-phoenix.dtb", b"generated tree"),
        ):
            (self.root / name).write_bytes(data)
            files.append(
                SimpleNamespace(canonical_name=name, sha256=sha256(data).hexdigest())
            )
        self.enterContext(
            patch.object(pack, "KERNEL_PIN", SimpleNamespace(files=files))
        )
        self.common = [
            "--root",
            str(self.capture),
            "--images",
            str(self.images),
            "--init",
            str(self.root / "init"),
            "--init-sha256",
            sha256(self.binary).hexdigest(),
            "--installed-sha256",
            sha256(manifest).hexdigest(),
            "--geometry-sha256",
            sha256(GEOMETRY).hexdigest(),
        ]
        self.prepare = ["prepare", *self.common, "--board", str(self.root)]

    def packaged(self) -> list[str]:
        self.assertEqual(backup.main(self.prepare), 0)
        self.elf.assert_called_once_with("exec_4m", self.binary)
        pin = sha256((self.capture / "boot.img").read_bytes()).hexdigest()
        return [
            "receive",
            *self.common,
            "--port",
            "1-3",
            "--boot-sha256",
            pin,
            "--publish-observation",
        ]

    def test_allowlist_and_original_inputs(self) -> None:
        args = self.packaged()
        self.assertEqual(backup.main(self.prepare), 1)
        plan = (self.capture / "backup.plan").read_bytes()
        self.assertEqual(plan[16:], PINS)
        raw = gzip.decompress((self.capture / "initramfs.gz").read_bytes())
        public = (self.capture / "overlay" / builder.DER).read_bytes()
        offset = 0
        for path, mode, expected in [
            *(
                (p, 0o40755, b"")
                for p in ("dev", "sys", "proc", "usr", "usr/lib", "usr/lib/frico")
            ),
            ("dev/console", 0o20600, b""),
            ("init", 0o100755, self.binary),
            (builder.DER, 0o100400, public),
            ("geometry.txt", 0o100400, GEOMETRY),
            ("backup.plan", 0o100400, plan),
            ("TRAILER!!!", 0, b""),
        ]:
            self.assertEqual(raw[offset : offset + 6], b"070701")
            fields = [
                int(raw[i : i + 8], 16) for i in range(offset + 6, offset + 110, 8)
            ]
            major, minor = (5, 1) if path == "dev/console" else (0, 0)
            self.assertEqual(
                fields[1:],
                [mode, 0, 0, 1, 0, len(expected), 0, 0, major, minor, len(path) + 1, 0],
            )
            start = offset + 110
            self.assertEqual(raw[start : start + len(path) + 1], path.encode() + b"\0")
            data = (start + len(path) + 4) & ~3
            self.assertEqual(raw[data : data + len(expected)], expected)
            offset = (data + len(expected) + 3) & ~3
        self.assertEqual(offset, len(raw))
        with patch.object(backup, "transition") as acquire:
            for path in [
                self.images / "installed.json",
                self.images / "geometry.txt",
                self.root / "init",
                self.capture / "backup.plan",
                self.capture / "boot.img",
                self.capture / "overlay" / builder.DER,
                *(self.images / f"{role}.img" for role in REFS),
            ]:
                data = path.read_bytes()
                path.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
                self.assertEqual(backup.main(args), 1)
                path.write_bytes(data)
            acquire.assert_not_called()

    def test_split_output_refusals(self) -> None:
        args = self.packaged()
        out = self.root / "out"
        out.mkdir(mode=0o700)
        link = self.root / "redirect"
        link.symlink_to(out)
        nested = self.images / "nested"
        nested.mkdir(mode=0o700)
        with patch.object(backup, "transition") as acquire:
            for path in (
                Path("relative"),
                self.root / "missing",
                self.root / "init",
                self.capture,
                self.capture / "overlay",
                self.root,
                self.images,
                nested,
                Path(__file__).resolve().parents[2],
                link,
                out / ".." / "out",
            ):
                with self.subTest(path=path):
                    self.assertEqual(backup.main([*args, "--output", str(path)]), 1)
            for mode in (0o755, 0o500):
                out.chmod(mode)
                self.assertEqual(backup.main([*args, "--output", str(out)]), 1)
            out.chmod(0o700)
            for name in ("preserved", "observation", "attempted", "owner.pem"):
                (out / name).symlink_to(out / "missing")
                self.assertEqual(backup.main([*args, "--output", str(out)]), 1)
                (out / name).unlink()
            acquire.assert_not_called()
        self.assertFalse((self.capture / "attempted").exists())

    def test_transition_and_paced_capture(self) -> None:
        self.paced_capture(None)

    def test_split_late_observation_and_dot_failure(self) -> None:
        output = self.root / "output"
        output.mkdir(mode=0o700)
        args = [*self.packaged(), "--output", str(output)]
        plan = (self.capture / "backup.plan").read_bytes()
        fd, peer = socket.socketpair()
        send = host.send

        def fail_dot(port: int, data: bytes, end: float) -> None:
            if data == b".":
                (output / "observation").mkdir()
                raise BrokenPipeError
            send(port, data, end)

        with (
            fd,
            peer,
            patch.object(backup, "transition", return_value=nullcontext(fd.fileno())),
            patch.object(host, "send", fail_dot),
        ):
            peer.sendall(protected(self.capture, observation(plan), b"complete"))
            peer.shutdown(socket.SHUT_WR)
            self.assertEqual(backup.main(args), 2)
        self.assertEqual(list((output / "observation").iterdir()), [])
        self.assertEqual((output / "preserved/userdata.img").read_bytes(), DATA)
        self.assertTrue((self.capture / "attempted").is_file())

    def test_split_transition_and_offline_verification(self) -> None:
        parent = os.environ.get("FRICO_TEST_OUTPUT_PARENT")
        output = Path(self.enterContext(tempfile.TemporaryDirectory(dir=parent)))
        if parent:
            self.assertNotEqual(output.stat().st_dev, self.root.stat().st_dev)
        self.paced_capture(output)

    def paced_capture(self, output: Path | None) -> None:
        args = self.packaged()
        destination = output or self.capture
        original = {p: p.read_bytes() for p in self.capture.rglob("*") if p.is_file()}
        if output is not None:
            args.extend(["--output", str(output)])
        plan = (self.capture / "backup.plan").read_bytes()
        data = protected(self.capture, observation(plan), b"complete")
        self.link.unlink()
        (self.device / "devnum").write_text("27\n")
        wait = backup.wait_root.wait_root

        def connect(port: str, seconds: int) -> AbstractContextManager[int]:
            self.link.symlink_to(self.device)
            return wait(port, seconds)

        def peer() -> None:
            self.assertEqual(self.read(len(host.START)), b"FRICO_CAPTURE_V1\n")
            attrs = termios.tcgetattr(self.slave)
            self.assertFalse(attrs[3] & (termios.ECHO | termios.ICANON))
            self.assertFalse(attrs[1] & termios.OPOST)
            for start in range(0, len(data), receive.WINDOW):
                if start:
                    self.assertEqual(self.read(1), b"\x06")
                chunk = data[start : start + receive.WINDOW]
                while chunk:
                    chunk = chunk[os.write(self.master, chunk) :]
            self.assertEqual(self.read(1), b".")

        with (
            patch.object(backup.wait_root, "wait_root", connect),
            patch.object(root_acm, "open_root", wraps=root_acm.open_root) as opened,
            ThreadPoolExecutor(1) as pool,
        ):
            future = pool.submit(peer)
            self.assertEqual(backup.main(args), 0)
            future.result()
            opened.assert_called_once()
        self.assertEqual((destination / "preserved/userdata.img").read_bytes(), DATA)
        self.assertEqual(
            (destination / "observation/capture.bin").read_bytes(), observation(plan)
        )
        if output is None:
            return
        self.assertEqual(
            {p.name for p in output.iterdir()}, {"preserved", "observation"}
        )
        self.assertTrue((self.capture / "attempted").is_file())
        self.assertFalse((self.capture / "preserved").exists())
        self.assertFalse((self.capture / "observation").exists())
        for p, contents in original.items():
            self.assertEqual(p.read_bytes(), contents)
        for p in output.rglob("*"):
            self.assertEqual(p.stat().st_mode & 0o077, 0)
        expected = json.dumps(
            {
                "role": "userdata",
                "bytes": len(DATA),
                "sha256": sha256(DATA).hexdigest(),
                "geometry_sha256": sha256(GEOMETRY).hexdigest(),
            },
            sort_keys=True,
        ).encode()
        verify_backup.verify(
            self.images,
            output / "preserved",
            installed_sha256=self.common[self.common.index("--installed-sha256") + 1],
            manifest_sha256=sha256(expected).hexdigest(),
            geometry_sha256=sha256(GEOMETRY).hexdigest(),
        )
        other = self.root / "other"
        other.mkdir(mode=0o700)
        with patch.object(backup, "transition") as acquire:
            self.assertEqual(backup.main([*args[:-1], str(other)]), 1)
            acquire.assert_not_called()

    def test_wrong_or_preexisting_endpoint(self) -> None:
        with patch.object(root_acm, "open_root") as opened:
            for product in ("Frico Phoenix PID1", "Frico Phoenix root"):
                (self.device / "product").write_text(product)
                with self.assertRaises(ValueError), backup.transition("1-3"):
                    self.fail()
            opened.assert_not_called()

    def test_interrupted_cli_consumes_attempt(self) -> None:
        args = self.packaged()
        fd, peer = socket.socketpair()
        with fd, peer:
            peer.shutdown(socket.SHUT_WR)
            with patch.object(
                backup, "transition", return_value=nullcontext(fd.fileno())
            ) as acquire:
                self.assertEqual(backup.main(args), 1)
                self.assertEqual(peer.recv(128), host.START)
                self.assertEqual(backup.main(args), 1)
                acquire.assert_called_once()
        self.assertFalse((self.capture / "preserved").exists())
