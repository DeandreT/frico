# SPDX-License-Identifier: MIT
"""Admission and evidence controls, without requiring the optional FEX payload."""

from __future__ import annotations

from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

from frico_vm import guest_fex as f


class GuestFex(unittest.TestCase):
    def test_elf_machine_and_loader(self) -> None:
        elf = bytearray(120)
        elf[:7] = b"\x7fELF\x02\x01\x01"
        struct.pack_into("<HH", elf, 16, 2, 62)
        struct.pack_into("<Q", elf, 32, 64)
        struct.pack_into("<HH", elf, 54, 56, 1)
        struct.pack_into("<I", elf, 64, 1)
        f.elf(bytes(elf), 62)
        with self.assertRaisesRegex(f.SmokeError, "elf_identity"):
            f.elf(bytes(elf), 183)
        struct.pack_into("<I", elf, 64, 3)
        with self.assertRaisesRegex(f.SmokeError, "elf_loader"):
            f.elf(bytes(elf), 62)

    def test_known_calculation(self) -> None:
        self.assertEqual(
            f.expected(bytes.fromhex("164e7e51bb3995d4f5905a9faa83a082")),
            (bytes.fromhex("d929300efefc8e4458f6a7a94dba341d"), 89),
        )

    def test_evidence(self) -> None:
        challenge = bytes(range(16))
        value, status = f.expected(challenge)
        dynamic = f.dynamic_expected(challenge)
        self.assertNotEqual(value, dynamic)
        transcript = (
            b"FEX: aarch64 7.2.0-pico4 page=4096 hwcap=102\r\n"
            b"FEX: direct=ENOEXEC loader_removed=ENOENT\r\n"
            + f"FEX: output={value.hex()} exit={status}\r\n".encode()
            + b"FEX: dynamic=ENOEXEC no_interp=248 no_libc=127\r\n"
            + f"FEX: dynamic_output={dynamic.hex()} exit=0\r\n".encode()
            + b"[    1.0] reboot: Power down\r\n"
        )
        self.assertEqual(f.evaluate(0, transcript, challenge)["result"], value.hex())
        for original, replacement in (
            (b"4096", b"16384"),
            (b"aarch64", b"x86_64"),
            (b"102", b"2"),
            (b"pico4", b"other"),
            (b"ENOEXEC", b"ENOENT"),
            (b"ENOENT", b"success"),
            (b"exit=", b"exit=1"),
            (b"Power down", b"Restarting"),
            (b"output=", b"output=f"),
            (b"dynamic=ENOEXEC", b"dynamic=OK"),
            (b"no_interp=248", b"no_interp=127"),
            (b"no_libc=127", b"no_libc=0"),
            (b"exit=0", b"exit=1"),
            (dynamic.hex().encode(), value.hex().encode()),
        ):
            with self.subTest(original=original), self.assertRaises(f.SmokeError):
                f.evaluate(0, transcript.replace(original, replacement), challenge)
        with self.assertRaises(f.SmokeError):
            f.evaluate(1, transcript, challenge)
        with self.assertRaises(f.SmokeError):
            f.evaluate(0, transcript, challenge[::-1])
        with self.assertRaises(f.SmokeError):
            f.evaluate(0, transcript * 2, challenge)

    def test_signature(self) -> None:
        for status in (b"", b"[GNUPG:] VALIDSIG BADKEY\n"):
            with (
                patch.object(f, "tool", return_value=status),
                self.assertRaisesRegex(f.SmokeError, "signer"),
            ):
                f.publisher(Path("."))
            with (
                patch.object(f, "tool", return_value=status),
                self.assertRaisesRegex(f.SmokeError, "arch_signer"),
            ):
                f.verify_arch(Path("."))

    def test_dynamic_linkage(self) -> None:
        info = b"(NEEDED) Shared library: [libc.so.6]\n UND div@GLIBC_2.2.5 (2)\n"
        f.check_imports(info)
        for bad in (
            info.replace(b"libc", b"libm"),
            info.replace(b"div", b"abs"),
            info * 2,
        ):
            with self.assertRaisesRegex(f.SmokeError, "dynamic_import"):
                f.check_imports(bad)

    def test_tampered_input_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            work = root / "work"
            work.mkdir(mode=0o700)
            (root / "key.asc").write_bytes(bytes(f.PINS["key.asc"][0]))
            with self.assertRaisesRegex(f.SmokeError, "input_pin"):
                f.smoke(root, work)
            self.assertEqual(list(work.iterdir()), [])

    def test_vm_boundary(self) -> None:
        with patch("frico_vm.guest_gamescope.trusted_tool", side_effect=str):
            args = f.command(Path("/fixture"))
        for flag, value in (
            ("-cpu", "cortex-a76"),
            ("-nic", "none"),
            ("-monitor", "none"),
            ("-display", "none"),
        ):
            self.assertEqual(args[args.index(flag) + 1], value)
        self.assertTrue(
            {
                "--unshare-all",
                "--die-with-parent",
                "-nodefaults",
                "-no-reboot",
            }.issubset(args)
        )
        self.assertFalse(
            {
                "-drive",
                "-blockdev",
                "-device",
                "-netdev",
                "-fsdev",
                "-virtfs",
                "-enable-kvm",
            }.intersection(args)
        )
