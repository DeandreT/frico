# SPDX-License-Identifier: MIT
"""Offline protocol fixtures only. Never invoke a VM or the production inputs."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import virt_boot as vm

SERIAL = b"""U-Boot 2026.10 (Oct 05 2026 - 21:37:34 +0000)
relocaddr   = 0x000000007fe00000
stdout-path = "/pl011@9000000"
method = "hvc"
## Booting Android Image at 0x60000000 ...
Kernel load addr 0x42000000 size 79071 KiB
Kernel command line: rdinit=/init debugfs=off loglevel=7
RAM disk load addr 0x54000000 size 268 KiB
   Booting using the fdt blob at 0x40000000
   Loading Kernel Image to 42000000
   Loading Ramdisk to 7e000000, end 7e042f46 ... OK
   Loading Device Tree to 000000007dff0000, end 000000007dffffff ... OK
Starting kernel ...
[    0.000000] Machine model: linux,dummy-virt
[    0.000000] psci: PSCIv1.1 detected in firmware.
[    0.000000] Kernel command line: rdinit=/init debugfs=off loglevel=7
[    0.123456] printk: console [ttyAMA0] enabled
FRICO_DIAG IMAGE=FRICO_PHOENIX_DIAG_INIT_PHYSICAL_V1
FRICO_DIAG STOP=incompatible_board
"""
QMP = b"""{"QMP":{"version":{"qemu":{"major":11,"minor":1,"micro":4},"package":""},"capabilities":["oob"]}}
{"return":{}}
{"event":"SHUTDOWN","data":{"guest":true,"reason":"guest-shutdown"},"timestamp":{"seconds":123,"microseconds":456}}
"""


class WholeImage(unittest.TestCase):
    def test_completion(self) -> None:
        dialogue = b"Hit any key to stop autoboot: 2\r\n" + b"".join(
            b"=> " + command + b"\r\n" for command in vm.SETUP
        )
        console = SERIAL.replace(b"relocaddr", dialogue + b"relocaddr")
        capture = vm.Capture(
            bytearray(console),
            bytearray(QMP),
            launched_ns=1,
            completed_ns=2,
            exit_code=0,
        )
        expected = vm.validate(capture)
        warning = vm.MON_WARNING
        self.assertEqual(len(warning), 151)
        self.assertEqual(
            hashlib.sha256(warning).hexdigest(),
            "612b5ccd208656dfef3777ab99722f4548821f9538f1d8560828f75884c7908a",
        )
        capture.stderr[:] = warning
        self.assertEqual(vm.validate(capture), expected)
        for diagnostic in (
            warning[:-1],
            warning[:-1] + b"\r\n",
            warning * 2,
            warning + b"error\n",
            b"x" + warning[1:],
            b"\n" + warning,
        ):
            capture.stderr[:] = diagnostic
            with self.assertRaises(vm.Failure):
                vm.validate(capture)
        capture.stderr[:] = warning
        for version in (b"5", b"4.0", b'"4"'):
            capture.qmp[:] = QMP.replace(b'"micro":4', b'"micro":' + version)
            with self.assertRaises(vm.Failure):
                vm.validate(capture)
        capture.qmp[:] = QMP
        for status, end in ((1, 2), (-9, 2), (0, 1), (0, 90_000_000_002)):
            capture.exit_code, capture.completed_ns = status, end
            with self.assertRaises(vm.Failure):
                vm.validate(capture)
        capture.exit_code, capture.completed_ns = 0, 2
        for invalid in (
            SERIAL,
            dialogue + console,
            console.replace(b"=> bdinfo", b"=> other"),
            console.replace(b"incompatible_board", b"battery"),
        ):
            capture.console[:] = invalid
            with self.assertRaises(vm.Failure):
                vm.validate(capture)

    def test_protocol(self) -> None:
        vm.shutdown(QMP)
        result = vm.evidence(SERIAL.replace(b"\n", b"\r\n"))
        self.assertIn("initrd=0x7e000000..0x7e042f46", result)
        self.assertIn("dt=0x7dff0000..0x7e000000", result)
        for line in SERIAL.splitlines(keepends=True):
            for replacement in (b"", line + line):
                with (
                    self.subTest(line=line),
                    self.assertRaises((vm.Failure, ValueError)),
                ):
                    vm.evidence(SERIAL.replace(line, replacement, 1))

    def test_copy_destination(self) -> None:
        expected = b"   Loading Kernel Image to 42000000"
        for invalid in (
            b"   Loading Kernel Image",
            b"   Loading Kernel Image ... OK",
            b"   Loading Kernel Image to 42001000",
            b"   Loading Kernel Image to 0x42000000",
            b"   Loading Kernel Image to 42000000 ... OK",
            b"   XIP Kernel Image to 42000000",
            b"   XIP Kernel Image to 60001000\n" + expected,
            expected + b"\n   Loading Kernel Image to 60001000",
        ):
            with self.subTest(invalid=invalid), self.assertRaises(vm.Failure):
                vm.evidence(SERIAL.replace(expected, invalid))

    def test_event_order(self) -> None:
        lines = SERIAL.splitlines()
        for i in range(len(lines) - 1):
            swapped = lines.copy()
            swapped[i], swapped[i + 1] = lines[i + 1], lines[i]
            with self.subTest(line=lines[i]), self.assertRaises(vm.Failure):
                vm.evidence(b"\n".join(swapped))
        greeting, reply, event = QMP.splitlines()
        for sequence in (
            (reply, greeting, event),
            (greeting, event, reply),
            (greeting, reply, event, event),
        ):
            with self.assertRaises(vm.Failure):
                vm.shutdown(b"\n".join(sequence))

    def test_false_evidence(self) -> None:
        for old, new in (
            (b"linux,dummy-virt", b"Phoenix"),
            (b"pl011@9000000", b"pl011@9001000"),
            (b"hvc", b"smc"),
            (b'"/pl011@9000000"', b'"/pl011@9000000";'),
            (b"ttyAMA0", b"ttyAMA1"),
            (b"ttyAMA0] enabled", b"ttyAMA0] disabled"),
            (b"PSCIv1.1", b"PSCIv1.0"),
            (b"7dff0000", b"7dff0008"),
            (b"7dffffff", b"7e000000"),
            (b"000000007dff0000", b"7dff0000"),
            (b"7dffffff", b"7e000001"),
            (b"7e042f46", b"7e042f45"),
            (b"7fe00000", b"7d000000"),
            (b"0x60000000", b"0x60001000"),
            (b"0x42000000", b"0x02000000"),
            (b"0x54000000", b"0x12200000"),
            (b"0x40000000", b"0x55000000"),
            (b"loglevel=7", b"loglevel=7 console=ttyAMA0"),
            (b"PHYSICAL", b"FIXTURE"),
            (b"incompatible_board", b"invalid_battery"),
            (b"FRICO_DIAG IMAGE", b"FRICO_DIAG USB up\nFRICO_DIAG IMAGE"),
            (b"FRICO_DIAG STOP", b"FRICO_DIAG TELEMETRY battery\nFRICO_DIAG STOP"),
            (b"FRICO_DIAG STOP", b"prefix FRICO_DIAG STOP"),
        ):
            with self.subTest(old=old), self.assertRaises(vm.Failure):
                vm.evidence(SERIAL.replace(old, new))
        with self.assertRaises(vm.Failure):
            vm.evidence(SERIAL + b"FRICO_DIAG USB up\n")

    def test_qmp(self) -> None:
        for data in (
            QMP + QMP,
            QMP.replace(b"true", b"1"),
            QMP.replace(b"true", b'false,"guest":true'),
            QMP.replace(b"guest-shutdown", b"host-signal"),
            QMP.replace(b"SHUTDOWN", b"RESET"),
            QMP.replace(b"SHUTDOWN", b"GUEST_PANICKED"),
            QMP.replace(b"guest-shutdown", b"guest-reset"),
            QMP.replace(b'"microseconds":456', b'"microseconds":1000000'),
            QMP.replace(b'"timestamp"', b'"other"'),
            b"{}",
            b"",
        ):
            with self.assertRaises(vm.Failure):
                vm.shutdown(data)

    def test_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "data"
            path.write_bytes(b"data")
            pin = (4, hashlib.sha256(b"data").hexdigest())
            with vm.snapshot(path, pin) as fd:
                path.write_bytes(b"fake")
                self.assertEqual(os.read(fd, 4), b"data")
                with self.assertRaises(PermissionError):
                    os.pwrite(fd, b"x", 0)
            with self.assertRaises(OSError):
                os.fstat(fd)
            link = Path(temp) / "link"
            link.symlink_to(path)
            fifo = Path(temp) / "fifo"
            os.mkfifo(fifo)
            for item in (path, link, fifo, path.parent):
                with self.assertRaises((vm.Failure, OSError)), vm.snapshot(item, pin):
                    self.fail()
            path.write_bytes(b"data+")
            with self.assertRaises(vm.Failure), vm.snapshot(path, pin):
                self.fail()

    def test_fixed_inputs(self) -> None:
        args = vm.command(7, 8, 9)
        self.assertEqual(args[args.index("-bios") + 1], "/proc/self/fd/7")
        self.assertEqual(
            args[args.index("-device") + 1],
            "loader,file=/proc/self/fd/8,addr=0x60000000,force-raw=on",
        )
        self.assertEqual(args[args.index("-nic") + 1], "none")
        self.assertFalse(
            {
                "-kernel",
                "-initrd",
                "-append",
                "-dtb",
                "-drive",
                "-netdev",
                "-blockdev",
                "-monitor",
            }
            & set(args)
        )
        self.assertEqual(vm.SETUP[-1], b"bootm 60000000 60000000 40000000")

    def test_pinned_image_before_launch(self) -> None:
        self.assertEqual(
            vm.IMAGE,
            (
                81403904,
                "a41306c37dee96adde4e0e84064eef18e0bf427314380d2a1aad3814844d7004",
            ),
        )
        with (
            tempfile.TemporaryDirectory() as temp,
            patch.object(subprocess, "Popen") as launch,
        ):
            loader = Path(temp) / "fixture"
            loader.write_bytes(b"test")
            image = Path(temp) / "image"
            with patch.object(vm, "LOADER", (4, hashlib.sha256(b"test").hexdigest())):
                with self.assertRaises(FileNotFoundError):
                    vm.run(loader, image)
                image.write_bytes(b"wrong")
                with self.assertRaisesRegex(vm.Failure, "pinned size"):
                    vm.run(loader, image)
                with image.open("wb") as stream:
                    stream.truncate(vm.IMAGE[0])
                with self.assertRaisesRegex(vm.Failure, "SHA-256"):
                    vm.run(loader, image)
                with image.open("r+b") as stream:
                    stream.seek(-1, os.SEEK_END)
                    stream.write(b"x")
                with self.assertRaisesRegex(vm.Failure, "SHA-256"):
                    vm.run(loader, image)
            with self.assertRaisesRegex(vm.Failure, "pinned size"):
                vm.run(loader, image)
            launch.assert_not_called()

    def test_fixed_dialogue(self) -> None:
        # A pipe peer checks exactly what the controller sends, including CR.
        script = r"""
import os, socket, sys
s = socket.socket(fileno=int(sys.argv[1]))
assert s.recv(128) == b'{"execute":"qmp_capabilities"}\n'
s.sendall(b"monitor\n")
os.write(1, b"Hit any key to stop autoboot:  2")
assert os.read(0, 1) == b" "
for cmd in (b"bdinfo", b"fdt addr 40000000", b"fdt print /chosen stdout-path",
            b"fdt print /psci method", b"bootm 60000000 60000000 40000000"):
    os.write(1, b"\r\n=> ")
    assert os.read(0, 1024) == cmd + b"\r"
s.close()
"""
        control, peer = socket.socketpair()
        with (
            control,
            peer,
            subprocess.Popen(
                [sys.executable, "-IB", "-c", script, str(peer.fileno())],
                pass_fds=(peer.fileno(),),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            ) as child,
        ):
            peer.close()
            try:
                capture = vm.Capture()
                _, data = vm.collect(child, control, time.monotonic() + 5, capture)
                self.assertEqual(data, b"monitor\n")
                with self.assertRaises(ValueError):
                    vm.shutdown(data)
                self.assertEqual(capture.qmp, data)
                self.assertTrue(capture.console.startswith(b"Hit any key"))
            finally:
                child.kill()

    def test_timeout_reaps(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "input"
            path.write_bytes(b"test")
            pin = (4, hashlib.sha256(b"test").hexdigest())
            child = subprocess.Popen(
                ["/usr/bin/cat"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            try:
                capture = vm.Capture()
                with (
                    patch.object(vm, "IMAGE", pin),
                    patch.object(vm, "LOADER", pin),
                    patch.object(subprocess, "Popen", return_value=child),
                    patch.object(socket.socket, "sendall"),
                    patch.object(vm, "TIMEOUT", 0),
                    self.assertRaisesRegex(vm.Failure, "timeout"),
                ):
                    vm.run(path, path, capture=capture)
                self.assertIsNotNone(child.returncode)
                self.assertEqual(capture.exit_code, child.returncode)
                self.assertIsNotNone(capture.completed_ns)
            finally:
                child.kill()
                child.wait(timeout=2)
