# SPDX-License-Identifier: MIT
"""Synthetic checks only: no package inputs, guest, or executable invocation."""

import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from frico_vm import guest_fex_wine as w


class WineEvidence(unittest.TestCase):
    def test_fixed_guest(self) -> None:
        cmd = w.command(Path("/private/guest"))
        self.assertIn("--unshare-all", cmd)
        self.assertIn("-nodefaults", cmd)
        for key, value in (
            ("-nic", "none"),
            ("-cpu", "cortex-a76"),
            ("-smp", "2"),
            ("-m", "2304"),
            ("-accel", "tcg,thread=multi"),
            ("-monitor", "none"),
        ):
            self.assertEqual(cmd.count(key), 1)
            self.assertEqual(cmd[cmd.index(key) + 1], value)
        self.assertFalse(
            {"-drive", "-blockdev", "-fsdev", "-netdev", "-virtfs", "-enable-kvm"}
            & set(cmd)
        )
        self.assertEqual(w.WALL_SECONDS, 300)
        self.assertEqual(w.CONSOLE_LIMIT, 256 << 10)
        with self.assertRaises(w.SmokeError):
            w.evaluate(0, b"x" * (w.CONSOLE_LIMIT + 1), bytes(16))

    def test_fresh_evidence_and_invalid_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, patch.object(w, "capture") as launch:
            root = Path(tmp)
            inputs = root / "inputs"
            inputs.mkdir(mode=0o700)
            with w.directory(root) as fd:
                with w.fresh(fd, "prior") as out:
                    out.write(b"original")
                with self.assertRaises(FileExistsError):
                    w.fresh(fd, "prior")
                self.assertEqual((root / "prior").read_bytes(), b"original")
                self.assertEqual(os.stat(root / "prior").st_mode & 0o077, 0)
            with self.assertRaises((w.f.ComposeError, w.SmokeError, OSError)):
                w.prepare(inputs, root, execute=True)
            launch.assert_not_called()

    def test_pe_refuses_wrong_abi_and_imports(self) -> None:
        data = bytearray(256)
        data[:2] = b"MZ"
        data[60] = 64
        data[64:70] = b"PE\0\0\x64\x86"
        data[88:90] = b"\x0b\x02"
        data[156] = 3
        info = b"DLL Name: KERNEL32.dll\nGetStdHandle ReadFile WriteFile ExitProcess"
        w.pe_identity(bytes(data), info)
        for bad in (
            info.replace(b"ReadFile", b"Other"),
            info + b"\nDLL Name: other.dll",
        ):
            with self.assertRaises(w.SmokeError):
                w.pe_identity(bytes(data), bad)
        data[68] = 0
        with self.assertRaises(w.SmokeError):
            w.pe_identity(bytes(data), info)

    def test_ordered_controls_and_live_evidence(self) -> None:
        challenge = bytes(range(16))
        log = (
            b"PE: 7.2.0-pico4 aarch64 4096 wine=ENOEXEC pe=ENOEXEC\n"
            b"PE: missing-ntdll=loader-refusal\n"
            b"PE: wineboot=initialized server=drained\n"
            b"PE: uid=1000 FEX+ntdll.so+probe.exe FEX+wineserver\n"
            b"PE: output=d26d0888a7d862fd47b698bf9f6617e8 exit=161\n"
            b"[   88.003] reboot: Power down\n"
        )
        w.evaluate(0, log, challenge)
        for line in log.splitlines(keepends=True):
            with self.assertRaises(w.SmokeError):
                w.evaluate(0, log.replace(line, b""), challenge)
        for bad in (log + log, log.replace(b"161", b"162"), log.replace(b"1000", b"0")):
            with self.assertRaises(w.SmokeError):
                w.evaluate(0, bad, challenge)
        with self.assertRaises(w.SmokeError):
            w.evaluate(1, log, challenge)
        with self.assertRaises(w.SmokeError):
            w.evaluate(0, log, bytes(16))

    def test_scoped_stream_limit(self) -> None:
        stream = w.WineStream(io.BytesIO(b"1234"))
        self.assertEqual(stream.left, 625213440)
        stream.left = 3
        with self.assertRaises(w.SmokeError):
            stream.read(4)
        with self.assertRaises(w.SmokeError):
            w.WineStream(io.BytesIO()).read()

    def test_selection(self) -> None:
        self.assertTrue(w.selected("usr/bin/wineserver"))
        self.assertTrue(w.selected("usr/lib/wine/x86_64-unix/ntdll.so"))
        self.assertTrue(w.selected("usr/lib/wine/x86_64-windows/wineboot.exe"))
        self.assertFalse(w.selected("usr/lib/wine/x86_64-windows/libwine.a"))
        self.assertFalse(w.selected("usr/lib/wine/x86_64-unix/winewayland.so"))
        self.assertFalse(w.selected("usr/bin/winegcc"))
        self.assertFalse(w.selected(".INSTALL"))
