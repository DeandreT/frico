# SPDX-License-Identifier: MIT
"""Generated saved images, guarded ext4 and a private terminal. No guest."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import chdir, redirect_stdout
import gzip
import hmac
import io
import os
from pathlib import Path
import select
import stat
import subprocess
import sys
import tempfile
import termios
import unittest
from unittest.mock import patch
import uuid

from frico_vm.initramfs import CpioEntry, encode_cpio_newc
import installer
from installer import BLOCK, HEADER, sha
from pack import wrap_boot
import preserve
import provision
from provision import file_hash
import return_reader_guest as fixture
from state_spec import GUARD, StateSpec
from storage import verity_digest
from test_prefix import wrap_fixture


class VerifiedStage(unittest.TestCase):
    def setUp(self) -> None:
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(chdir(tmp))
        self.enterContext(patch.object(preserve, "CAPACITY", fixture.TOTAL))
        mask = os.umask(0o077)
        self.addCleanup(os.umask, mask)
        geometry = "".join(
            f"sd{chr(97 + i)} 1 2048 {(fixture.TOTAL if not i else 2 << 20) // 512} {role}\n"
            for i, role in enumerate(fixture.NAMES)
        ).encode()
        fixture.capture(geometry, b"T" * fixture.TOTAL)
        pins = fixture.load("capture")
        root = fixture.FRAME
        root.parent.mkdir()
        root.write_bytes(b"F" * 4096)
        identity = uuid.uuid4()
        self.disk = Path("state.ext4")
        subprocess.run(
            [
                "mkfs.ext4",
                "-q",
                "-b",
                "4096",
                "-O",
                "verity",
                "-U",
                str(identity),
                "-d",
                root.parent,
                self.disk,
                str(fixture.SIZE // 4096),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        # The last chunk consists solely of the guard, after a full zero chunk.
        with self.disk.open("ab") as disk:
            disk.write(GUARD)
        spec = StateSpec(
            identity.hex, verity_digest(root), self.disk.stat().st_size
        ).encode()
        Path("state.spec").write_bytes(spec)
        wrap_fixture(Path.cwd(), spec)
        self.raw = installer.plan(self.disk, False, geometry, identity.bytes, spec=spec)
        self.key = os.urandom(32)
        kit = Path("stage")
        kit.mkdir()
        entries = []
        for name, value in (("install.plan", self.raw), ("install.key", self.key)):
            (kit / name).write_bytes(value)
            entries.append(CpioEntry(name, stat.S_IFREG | 0o400, value))
        archive = gzip.compress(encode_cpio_newc(entries), mtime=0)
        (kit / "initramfs.gz").write_bytes(archive)
        wrap_boot(kit, b"generated", b"dt", archive)
        self.options = [
            "--media",
            ".",
            "--installer",
            "stage",
            "--root",
            str(root),
            "--images",
            "images",
            "--preserved",
            "preserved",
            "--installed-sha256",
            pins["installed"],
            "--geometry-sha256",
            pins["geometry"],
            "--manifest-sha256",
            pins["manifest"],
            "--state-spec-sha256",
            sha(spec).hex(),
            "--root-sha256",
            file_hash(root),
        ]
        self.master, self.slave = os.openpty()
        self.addCleanup(os.close, self.master)
        self.addCleanup(os.close, self.slave)
        self.tty = os.ttyname(self.slave)
        self.line = self.tty + "\n"

    def run_cli(self, *, offline: bool = False, direct: bool = False) -> str:
        command = (
            ["check-stage"]
            if offline
            else [
                "feed-verified",
                "--erase-userdata",
                "--acm",
                self.tty if direct else "-",
            ]
        )
        self.output = io.StringIO()
        with (
            patch.object(sys, "argv", ["installer.py", *command, *self.options]),
            patch.object(sys, "stdin", io.StringIO(self.line)),
            redirect_stdout(self.output),
        ):
            installer.main()
        return self.output.getvalue()

    def test_offline_and_refusals(self) -> None:
        with (
            patch.object(
                installer, "_deliver", side_effect=AssertionError("terminal access")
            ),
            patch.object(installer, "send") as send,
        ):
            report = self.run_cli(offline=True)
            self.assertIn("five saved images", report)
            self.assertIn(sha(self.raw).hex(), report)
            self.assertNotIn("Verified on target:", report)
            for name in ("installed", "manifest", "geometry", "root", "state-spec"):
                index = self.options.index("--" + name + "-sha256") + 1
                old = self.options[index]
                self.options[index] = "0" * 64
                with self.subTest(pin=name), self.assertRaises(ValueError):
                    self.run_cli(direct=True)
                self.options[index] = old
            table = self.raw[HEADER.size :]
            zero = next(
                i
                for i in range(fixture.SIZE // BLOCK)
                if table[32 * i : 32 * i + 32] == bytes(32)
            )
            for path, offset in (
                (fixture.DATA, -1),
                (Path("images/boot.img"), -1),
                (Path("preserved/geometry.txt"), 0),
                (Path("images/geometry.txt"), 0),
                (Path("stage/install.plan"), HEADER.size),
                (
                    Path("stage/install.plan"),
                    HEADER.size + 32 * (fixture.SIZE // BLOCK),
                ),
                (Path("stage/install.key"), 0),
                (Path("stage/initramfs.gz"), 0),
                (Path("state.spec"), 0),
                (self.disk, zero * BLOCK),
                (self.disk, -1),
            ):
                with self.subTest(file=path, offset=offset):
                    path.chmod(0o600)
                    with path.open("r+b", buffering=0) as f:
                        pos = offset if offset >= 0 else path.stat().st_size + offset
                        old_byte = os.pread(f.fileno(), 1, pos)
                        os.pwrite(f.fileno(), bytes([old_byte[0] ^ 1]), pos)
                        try:
                            with self.assertRaises(ValueError):
                                self.run_cli()
                        finally:
                            os.pwrite(f.fileno(), old_byte, pos)
            for line in ("", "\n", self.tty, "-\n", "  \n"):
                self.line = line
                with self.subTest(line=line), self.assertRaises(ValueError):
                    self.run_cli()
            send.assert_not_called()

    def test_late_change(self) -> None:
        def replaced() -> str:
            path = Path("stage/install.plan")
            other = Path("replacement")
            other.write_bytes(path.read_bytes())
            self.assertEqual(other.stat().st_size, path.stat().st_size)
            self.assertNotEqual(other.stat().st_ino, path.stat().st_ino)
            other.replace(path)
            return self.line

        def changed() -> str:
            with self.disk.open("r+b") as disk:
                disk.seek(-1, 2)
                disk.write(b"!")
            return self.line

        with (
            patch.object(installer, "_deliver") as deliver,
            patch.object(
                sys,
                "argv",
                [
                    "installer.py",
                    "feed-verified",
                    "--erase-userdata",
                    "--acm",
                    "-",
                    *self.options,
                ],
            ),
            patch.object(sys, "stdin", io.StringIO()),
        ):
            for change in (replaced, changed):
                with (
                    self.subTest(change=change.__name__),
                    patch.object(sys.stdin, "readline", change),
                    self.assertRaisesRegex(ValueError, "inputs changed"),
                ):
                    installer.main()
            deliver.assert_not_called()

    def test_changed_during_inspection(self) -> None:
        embedded = provision.embedded

        def mutate(media: Path, name: str) -> bytes:
            if name == "install.plan":
                fixture.DATA.chmod(0o600)
                with fixture.DATA.open("r+b") as f:
                    f.write(b"!")
            return embedded(media, name)

        with (
            patch.object(provision, "embedded", mutate),
            patch.object(installer, "_deliver") as deliver,
            self.assertRaisesRegex(ValueError, "inputs changed"),
        ):
            self.run_cli(direct=True)
        deliver.assert_not_called()

    def test_terminal(self) -> None:
        before = termios.tcgetattr(self.slave)
        digest = sha(self.raw)
        with ThreadPoolExecutor(max_workers=1) as pool:
            for case in ("complete", "bad-receipt", "stream", "before-write"):
                self.line = self.tty + "\r\n"
                result = pool.submit(self.run_cli, direct=case != "complete")
                request = installer.read(self.master, 33, 10)
                self.assertEqual(request[:1], b"!")
                nonce = os.urandom(32)
                tags = {
                    label: hmac.digest(
                        self.key, label + digest + request[1:] + nonce, "sha256"
                    )
                    for label in (b"hello", b"write", b"verified")
                }
                if case == "before-write":
                    # After the port opens but before the host authorizes a write.
                    fixture.DATA.chmod(0o600)
                    with fixture.DATA.open("r+b") as saved:
                        saved.write(b"!")
                os.write(
                    self.master, b"FRICO_INSTALL_V1\n" + digest + nonce + tags[b"hello"]
                )
                if case == "before-write":
                    with self.assertRaisesRegex(ValueError, "inputs changed"):
                        result.result(timeout=5)
                    self.assertFalse(select.select([self.master], [], [], 0)[0])
                else:
                    self.assertEqual(installer.read(self.master, 32, 5), tags[b"write"])
                    if case == "stream":
                        # The first nonzero chunk cannot drain until we read it.
                        with self.disk.open("r+b") as changed:
                            changed.seek(-1, 2)
                            changed.write(b"!")
                    with self.disk.open("rb") as disk:
                        while chunk := disk.read(BLOCK):
                            if case == "stream" and len(chunk) < BLOCK:
                                break
                            if any(chunk):
                                self.assertEqual(
                                    installer.read(self.master, len(chunk), 5), chunk
                                )
                    if case == "stream":
                        with self.assertRaisesRegex(ValueError, "payload changed"):
                            result.result(timeout=5)
                        self.assertFalse(select.select([self.master], [], [], 0)[0])
                        with self.disk.open("r+b") as changed:
                            changed.seek(-1, 2)
                            changed.write(GUARD[-1:])
                        continue
                    receipt = tags[b"verified"]
                    if case == "bad-receipt":
                        os.write(self.master, bytes([receipt[0] ^ 1]) + receipt[1:])
                        with self.assertRaisesRegex(
                            ValueError, "invalid readback receipt"
                        ):
                            result.result(timeout=5)
                        self.assertFalse(select.select([self.master], [], [], 0)[0])
                        self.assertNotIn("Verified on target:", self.output.getvalue())
                    else:
                        os.write(self.master, receipt)
                        self.assertEqual(installer.read(self.master, 1, 5), b".")
                        self.assertIn(
                            "Verified on target: userdata " + digest.hex(),
                            result.result(timeout=5),
                        )
                self.assertEqual(termios.tcgetattr(self.slave), before)
