# SPDX-License-Identifier: MIT
"""Synthetic records only. No Wine, PE, firmware or VM invocation."""

import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from frico_vm import guest_fex_wine_vulkan as a


class WinVulkan(unittest.TestCase):
    def test_causal_receipt_time(self) -> None:
        sink = io.BytesIO()
        times = a.clock.Timeline(10, sink)
        times.observe(20, b"window: missing-ICD")
        times.observe(21.125, b"time: 9000 missing-ICD line=12 missing-library")
        times.observe(22, b"diag missing-ICD: #13 [context] missing-library")
        times.observe(23, b"time: 11000 missing-ICD line=15 no-drivers")
        self.assertIn(
            b"11125.000ms remaining_ms=148875.000 time: 9000", sink.getvalue()
        )
        self.assertIn(
            b"13000.000ms remaining_ms=147000.000 time: 11000", sink.getvalue()
        )
        self.assertEqual(sink.getvalue().count(b"missing-library"), 1)
        self.assertEqual(times.end, 170)

    def test_window_deadlines(self) -> None:
        self.assertEqual(a.w.WALL_SECONDS, 300)
        self.assertEqual(a.clock.WALL_SECONDS, 630)
        self.assertEqual(a.w.CONSOLE_LIMIT, 256 << 10)
        times = a.clock.Timeline(0, io.BytesIO())
        self.assertEqual(times.end, 300)
        for now, phase, end in [
            (41, b"missing-ICD", 191),
            (61, b"missing-bridge", 211),
            (95, b"shutdown", 125),
        ]:
            times.observe(now, b"window: " + phase)
            self.assertEqual(times.end, end)
        with self.assertRaises(a.SmokeError):
            times.observe(125, b"time: late")
        for bad in (b"missing-bridge", b"shutdown", b"other"):
            with self.assertRaises(a.SmokeError):
                a.clock.Timeline(0, io.BytesIO()).observe(1, b"window: " + bad)
        for i in range(4):
            times = a.clock.Timeline(0, io.BytesIO())
            for phase in a.clock.WINDOWS[1 : i + 1]:
                times.observe(times.end - 0.1, b"window: " + phase)
            self.assertLessEqual(times.end, 630)
            with self.assertRaises(a.SmokeError):
                times.observe(times.end, b"window: failure")
        times = a.clock.Timeline(0, io.BytesIO())
        times.observe(17, b"window: failure")
        self.assertTrue(times.failed)
        self.assertEqual(times.end, 47)
        with self.assertRaises(a.SmokeError):
            times.observe(18, b"window: failure")

    def test_bounded_synthetic_capture(self) -> None:
        timing = io.BytesIO()
        evidence = io.BytesIO()
        cmd = [sys.executable, "-I", "-S", "-B", "-c"]
        with patch.object(
            a.w, "command", return_value=[*cmd, f"import os;os.write(1,{self.log!r})"]
        ):
            self.assertEqual(
                a.clock.capture(Path("."), evidence, timing), (0, self.log)
            )
        self.assertEqual(evidence.getvalue(), self.log)
        self.assertIn(b"stop window=shutdown exit=0", timing.getvalue())
        for script in (
            "import os;os.write(1,b'x'*262145)",
            "print('window: failure')",
            "print('window: shutdown')",
        ):
            evidence = io.BytesIO()
            with (
                patch.object(a.w, "command", return_value=[*cmd, script]),
                self.assertRaises(a.SmokeError),
            ):
                a.clock.capture(Path("."), evidence, io.BytesIO())
            self.assertLessEqual(len(evidence.getvalue()), a.w.CONSOLE_LIMIT)

    def test_wine_search_paths(self) -> None:
        archive = a.WineInitrd(io.BytesIO())
        x86 = b"\x7fELF\x02\x01\x01" + bytes(11) + b"\x3e\x00"
        archive.file(a.X86_INTERPRETER, x86)
        for lib in a.X86_LIBRARIES:
            archive.file("rootfs/lib64/" + lib, x86)
        for n in (
            a.v.HOST,
            a.v.ICD,
            "usr/lib/libvulkan.so.1",
            "usr/lib/libvulkan_lvp.so",
        ):
            archive.file(n, b"native")
        archive.check_layout()
        self.assertIn("rootfs/usr/lib/libvulkan.so.1", archive.entries)
        self.assertIn("rootfs/usr/lib/libstdc++.so.6", archive.entries)
        self.assertNotIn("rootfs/usr/lib/ld-linux-x86-64.so.2", archive.entries)
        with self.assertRaises(a.SmokeError):
            archive.file("rootfs/lib64/extra.so", x86)
        with self.assertRaises(a.SmokeError):
            archive.file("rootfs/usr/lib/other.so", x86[:-2] + b"\xb7\x00")
        for lib in a.X86_LIBRARIES:
            location = "rootfs/usr/lib/" + lib
            old = "rootfs/lib64/" + lib
            archive.entries[old] = archive.entries.pop(location)
            with self.assertRaises(a.SmokeError):
                archive.check_layout()
            archive.entries[location] = archive.entries.pop(old)
        for path in (a.v.HOST, "usr/lib/libvulkan_lvp.so"):
            mode = archive.entries.pop(path)
            with self.assertRaises(a.SmokeError):
                archive.check_layout()
            archive.entries[path] = mode

    def test_exact_imports(self) -> None:
        pe = bytearray(320)
        pe[:2] = b"MZ"
        pe[60] = 64
        pe[64:70] = b"PE\0\0\x64\x86"
        pe[88:90] = b"\x0b\x02"
        pe[156] = 3
        kernel = b"ExitProcess GetProcAddress GetProcessHeap GetStdHandle HeapAlloc HeapFree LoadLibraryW ReadFile WriteFile"

        def descriptor(name: bytes, symbols: bytes) -> bytes:
            return (
                b"\nImport {\n  Name: "
                + name
                + b"\n"
                + b"".join(
                    b"  Symbol: " + symbol + b" (1)\n" for symbol in symbols.split()
                )
                + b"}\n"
            )

        private = descriptor(b"api-ms-win-crt-private-l1-1-0.dll", b"memcpy")
        string = descriptor(b"api-ms-win-crt-string-l1-1-0.dll", b"strlen")
        base = descriptor(b"KERNEL32.dll", kernel)
        good = base + private + string
        a.pe_identity(bytes(pe), good)
        for bad in (
            base + string,
            base + private,
            good + private,
            good.replace(b"memcpy", b"strlen"),
            base
            + private.replace(b"memcpy", b"strlen")
            + string.replace(b"strlen", b"memcpy"),
            good.replace(b"private", b"string"),
            good.replace(b"strlen", b"StrLen"),
            good.replace(b"strlen", b""),
            good.replace(b"HeapAlloc", b"HeapFree"),
            good + descriptor(b"msvcrt.dll", b"memcpy"),
            good + descriptor(b"ucrtbase.dll", b"strlen"),
            good.replace(b"ReadFile", b"ReadFile (1)\n  Symbol: Other"),
            good + b"\nDelayImport {\n}\n",
        ):
            with self.assertRaises(a.SmokeError):
                a.pe_identity(bytes(pe), bad)
        for index in (68, 88, 156, 304):
            damaged = pe.copy()
            damaged[index] ^= 1
            with self.assertRaises(a.SmokeError):
                a.pe_identity(bytes(damaged), good)

    colors = bytes.fromhex("00237fff 8009ab42")
    pixels = bytes.fromhex("8009ab42" * 8 + "00237fff" * 8) * 8
    log = b"\r\n".join(
        [
            b"PE: 7.2.0-pico4 aarch64 4096 wine=ENOEXEC pe=ENOEXEC",
            b"PE: missing-ntdll=loader-refusal",
            b"PE: wineboot=initialized server=drained",
            b"PE: uid=gid=1000 FEX+Wine+ntdll+probe+vulkan-1+winevulkan+win32u+guest+host+loader+Lavapipe FEX+wineserver",
            b"PE: output=" + pixels.hex().encode() + b" exit=162",
            b"window: missing-ICD",
            b"PE: missing-ICD refused drained",
            b"window: missing-bridge",
            b"PE: missing-bridge guard=ENOENT exit=43 permit=withheld stdout=0 restored",
            b"window: shutdown",
            b"[  181.220] reboot: Power down",
        ]
    )

    def test_full_readback(self) -> None:
        a.evaluate(0, self.log, self.colors)
        self.assertEqual(len(self.pixels), 512)
        for i in range(512):
            damaged = bytearray(self.pixels)
            damaged[i] ^= 1
            with self.assertRaises(a.SmokeError):
                a.evaluate(
                    0,
                    self.log.replace(
                        self.pixels.hex().encode(), damaged.hex().encode()
                    ),
                    self.colors,
                )
        for challenge in (self.colors[::-1], bytes(8), bytes(7)):
            with self.assertRaises(a.SmokeError):
                a.evaluate(0, self.log, challenge)

    def test_missing_duplicated_and_out_of_order(self) -> None:
        lines = self.log.splitlines()
        for line in lines:
            with self.assertRaises(a.SmokeError):
                a.evaluate(0, self.log.replace(line, b""), self.colors)
        lines[6], lines[8] = lines[8], lines[6]
        for bad in (
            b"\n".join(lines),
            self.log + self.log,
            self.log.replace(b"162", b"163"),
            self.log.replace(b"+guest", b""),
            self.log.replace(b"+host", b""),
            self.log.replace(lines[6], b"PE: missing-bridge refused drained"),
            self.log.replace(b"exit=43", b"signal=4"),
            b"x" * a.w.CONSOLE_LIMIT + b"\n" + self.log,
        ):
            with self.assertRaises(a.SmokeError):
                a.evaluate(0, bad, self.colors)
        with self.assertRaises(a.SmokeError):
            a.evaluate(1, self.log, self.colors)

    def test_cyclic_input_refusal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, patch.object(a.os, "umask"):
            root = Path(tmp).resolve()
            loop = root / "private-loop"
            loop.symlink_to(loop.name)
            argv = ["fixture", "--corrected-host"]
            for name in ("inputs", "extra", "artifacts", "work"):
                path = root / name
                path.mkdir(mode=0o700)
                argv.extend([f"--{name}-dir", str(path)])
            for index in range(3, len(argv), 2):
                cyclic = argv.copy()
                cyclic[index] = str(loop)
                with (
                    patch.object(sys, "argv", cyclic),
                    patch.object(sys, "stdout", io.StringIO()) as out,
                    patch.object(sys, "stderr", io.StringIO()) as err,
                ):
                    self.assertEqual(a.main(), 1)
                    result = json.loads(out.getvalue())
                    # Since 3.13 non-strict resolve can defer the loop to O_NOFOLLOW.
                    reasons = {"paths"}
                    if sys.version_info >= (3, 13):
                        reasons.add("NotADirectoryError")
                    self.assertIn(result["reason"], reasons)
                    self.assertEqual(
                        result, {"status": "failed", "reason": result["reason"]}
                    )
                    self.assertEqual(err.getvalue(), "")
            with (
                patch.object(sys, "argv", argv),
                patch.object(
                    a, "directory", side_effect=RuntimeError("after preflight")
                ) as enter,
                self.assertRaisesRegex(RuntimeError, "after preflight"),
            ):
                a.main()
            enter.assert_called_once_with(root / "inputs")

    def test_no_launch_on_refusal(self) -> None:
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.object(a.clock, "capture") as capture,
        ):
            root = Path(tmp)
            dirs = [root / name for name in ("base", "more", "artifacts", "work")]
            for directory in dirs:
                directory.mkdir(mode=0o700)
            with self.assertRaises((a.f.ComposeError, a.SmokeError, OSError)):
                a.prepare(*dirs, corrected_host=False, execute=True)
            with self.assertRaises(a.SmokeError):
                a.prepare(root, root, root, root, corrected_host=True, execute=True)
            capture.assert_not_called()
            self.assertEqual(list(dirs[3].iterdir()), [])
