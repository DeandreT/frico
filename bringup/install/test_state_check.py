# SPDX-License-Identifier: MIT
"""Synthetic pair, dummy kernel bytes and bounded observer controls."""

import gzip
import os
from pathlib import Path
import socket
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import uuid

from frico_vm.initramfs import CpioEntry, encode_cpio_newc
from installer import package, plan, sha
from installer import prepare as prepare_installer
from pack import wrap_boot
from provision import embedded
from state_check import observe, prepare
from storage import verity_digest


class StateCheck(unittest.TestCase):
    @unittest.skipUnless(
        "INSTALLER_INIT" in os.environ and "STATE_CHECK_INIT" in os.environ,
        "requires static ARM64 installer and verifier",
    )
    def test_guarded_packages(self) -> None:
        from full_wire_guest import placement
        from state_spec import StateSpec
        from test_prefix import OFFSET, SIZE, pair, wrap_fixture

        with tempfile.TemporaryDirectory() as tmp:
            media = Path(tmp)
            pair(media, True)
            root = media / "seed/frame.btrfs"
            disk = media / "state.ext4"
            spec_path = media / "state.spec"
            identity = spec_path.read_text().splitlines()[0]
            spec = StateSpec(identity, verity_digest(root), SIZE).encode()
            pin = sha(spec).hex()
            spec_path.write_bytes(spec)
            wrap_fixture(media, spec)
            geometry = media / "geometry.txt"
            geometry.write_bytes(b"sda 1 2048 133120 userdata\nsde 1 2048 16384 boot\n")
            init = Path(os.environ["INSTALLER_INIT"])
            verifier = Path(os.environ["STATE_CHECK_INIT"])
            expected = plan(
                disk, False, geometry.read_bytes(), bytes.fromhex(identity), spec=spec
            )
            self.assertEqual(placement(expected), placement(expected[: -len(spec)]))
            self.assertEqual(placement(expected)[-1], 0)
            with patch("pack.kernel_inputs", return_value=(b"dummy", b"dummy")):
                with self.assertRaisesRegex(ValueError, "compatible installer"):
                    package(media, verifier, media / "old", expected)
                self.assertFalse((media / "old").exists())
                for boot in (False, True):
                    out = media / ("final" if boot else "stage")
                    prepare_installer(
                        media,
                        root,
                        geometry,
                        media,
                        init,
                        out,
                        boot,
                        state_spec_sha256=pin,
                    )
                    raw = embedded(out, "install.plan")
                    self.assertTrue(raw.startswith(b"FRICOI02" + bytes([boot])))
                    self.assertTrue(raw.endswith(spec))
                    self.assertEqual(embedded(out, "init"), init.read_bytes())
                    if not boot:
                        self.assertEqual(raw, expected)
                prepare(
                    media,
                    root,
                    geometry,
                    media,
                    verifier,
                    media / "check",
                    state_spec_sha256=pin,
                )
                self.assertEqual(embedded(media / "check", "state.plan"), expected)
                with disk.open("r+b") as state:
                    state.seek(OFFSET)
                    state.write(b"X")
                with self.assertRaisesRegex(ValueError, "guard"):
                    prepare_installer(
                        media,
                        root,
                        geometry,
                        media,
                        init,
                        media / "bad",
                        False,
                        state_spec_sha256=pin,
                    )
                self.assertFalse((media / "bad").exists())

    def test_observer_rejects_stale_or_missing_result(self) -> None:
        seen: list[bool] = []
        a, b = socket.socketpair()
        with a, b:
            fd = a.fileno()
            with self.assertRaises(TimeoutError):
                observe(fd, fd, bytes(16), False, seen.append, 0.02)
            b.sendall(b"FRICO_STATE_V1\n" + bytes(18))
            with self.assertRaises(ValueError):
                observe(fd, fd, bytes(16), True, seen.append)
        self.assertEqual(seen, [])

    @unittest.skipUnless(
        "STATE_CHECK_INIT" in os.environ, "requires ARM64 verifier examples"
    )
    def test_private_package(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            media = Path(tmp)
            root = media / "frame.btrfs"
            root.write_bytes(b"S" * 8192)
            identity = uuid.uuid4()
            spec = f"{identity.hex}\n{verity_digest(root)}\n".encode()
            (media / "state.spec").write_bytes(spec)
            state = media / "state.ext4"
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
                    state,
                    "32M",
                ],
                check=True,
            )
            subprocess.run(
                ["debugfs", "-w", "-R", "write frame.btrfs /frame.btrfs", state],
                cwd=media,
                check=True,
            )
            root_spec = f"btrfs\n8192\n{sha(root.read_bytes()).hex()}\n5\n".encode()
            archive = gzip.compress(
                encode_cpio_newc(
                    [
                        CpioEntry(name, stat.S_IFREG | 0o400, data)
                        for name, data in (
                            ("root.spec", root_spec),
                            ("state.spec", spec),
                        )
                    ]
                )
            )
            (media / "initramfs.gz").write_bytes(archive)
            wrap_boot(media, b"dummy", b"dummy", archive)
            geometry = media / "geometry.txt"
            geometry.write_bytes(b"sda 1 2048 81920 userdata\nsde 1 2048 16384 boot\n")
            output = media / "out"
            with patch("pack.kernel_inputs", return_value=(b"dummy", b"dummy")):
                with self.assertRaisesRegex(ValueError, "physical state verifier"):
                    prepare(
                        media,
                        root,
                        geometry,
                        media,
                        Path(os.environ["STATE_CHECK_GUEST"]),
                        output,
                    )
                prepare(
                    media,
                    root,
                    geometry,
                    media,
                    Path(os.environ["STATE_CHECK_INIT"]),
                    output,
                )
            self.assertEqual(
                embedded(output, "state.plan"),
                plan(state, False, geometry.read_bytes(), identity.bytes),
            )
            self.assertEqual(
                embedded(output, "state.ticket"), (output / "state.ticket").read_bytes()
            )
            self.assertEqual(embedded(output, "install.key"), b"")
