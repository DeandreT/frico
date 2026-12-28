# SPDX-License-Identifier: MIT
"""Generated records, a private PTY and synthetic Android wrapper inputs only."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import AbstractContextManager, nullcontext
import gzip
from hashlib import sha256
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


def observation(plan: bytes) -> bytes:
    return (
        b"CAP1"
        + plan[:16]
        + sha256(GEOMETRY).digest()
        + bytes([2, 5, 3, 0, 1, 4])
        + plan[16:]
        + struct.pack("<Q", len(DATA))
    )


def protected(root: Path, *tail: bytes) -> bytes:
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
    for i, part in enumerate(
        (GEOMETRY, b"userdata", DATA, sha256(DATA).digest(), *tail)
    ):
        frame = cipher.encrypt(i.to_bytes(12, "big"), part, None)
        raw.extend(len(frame).to_bytes(4, "big") + frame)
    return bytes(raw)


class Records(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        receive.prepare(self.root)
        self.enterContext(patch.object(preserve, "CAPACITY", len(DATA)))

    def exchange(self, data: bytes) -> host.Result:
        fd, peer = socket.socketpair()
        with fd, peer:
            peer.settimeout(3)
            peer.sendall(data)
            peer.shutdown(socket.SHUT_WR)
            try:
                return host.capture(
                    self.root, GEOMETRY, PLAN, lambda: nullcontext(fd.fileno())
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
        with self.assertRaises(EOFError):
            self.exchange(protected(self.root, observation(PLAN), b"complete")[:-1])
        self.assertFalse((self.root / "preserved").exists())
        acquire = Mock()
        with self.assertRaises(FileExistsError):
            host.capture(self.root, GEOMETRY, PLAN, acquire)
        acquire.assert_not_called()

    def test_failed_dot_preserves_readback(self) -> None:
        def fail(fd: int, data: bytes, end: float) -> None:
            if data == b".":
                raise BrokenPipeError
            os.write(fd, data)

        with patch.object(host, "send", fail):
            result = self.exchange(protected(self.root, observation(PLAN), b"complete"))
        self.assertFalse(result.receipt_queued)
        self.assertEqual((self.root / "preserved/userdata.img").read_bytes(), DATA)
        self.assertEqual(result.observation, observation(PLAN))
        (self.root / "observation").mkdir()
        with self.assertRaises(FileExistsError):
            backup.publish(self.root, result)
        manifest = (self.root / "preserved/manifest.json").read_bytes()
        self.assertEqual(sha256(manifest).hexdigest(), result.manifest_pin)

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

    def test_transition_and_paced_capture(self) -> None:
        args = self.packaged()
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
        self.assertEqual((self.capture / "preserved/userdata.img").read_bytes(), DATA)
        self.assertEqual(
            (self.capture / "observation/capture.bin").read_bytes(), observation(plan)
        )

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
