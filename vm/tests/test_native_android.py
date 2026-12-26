# SPDX-License-Identifier: MIT
"""Synthetic Android transport fixtures. No guest or private inputs."""

from __future__ import annotations

import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

from frico_vm import _native_android as a
from frico_vm import native_boot
from frico_vm._native_user import user_witness

_QMP = b"""{"QMP":{"version":{"qemu":{"major":11,"minor":1,"micro":4}},"capabilities":["oob"]}}
{"return":{}}
{"event":"SHUTDOWN","data":{"guest":true,"reason":"guest-shutdown"},"timestamp":{"seconds":2,"microseconds":0}}
"""
_DIALOGUE = b"Hit any key to stop autoboot: 2\r\n" + b"".join(
    b"=> " + cmd + b"\r\n" for cmd in a._SETUP
)


class NativeAndroid(unittest.TestCase):
    def test_fixed_profile(self) -> None:
        with patch.object(native_boot, "verify_native_boot_inputs") as verify:
            for user, wifi, nonce, memory, override in (
                (False, False, None, 768, None),
                (True, True, None, 768, None),
                (True, False, "old", 768, None),
                (True, False, None, 512, None),
                (True, False, None, 768, "other"),
            ):
                with self.assertRaises(a.NativeBootError):
                    native_boot.run_native_filesystem_boot_check(
                        Path("bundle"),
                        Path("inputs"),
                        android=a.AndroidCapture(),
                        stock_user=user,
                        stock_wifi=wifi,
                        vendor_default=True,
                        ephemeral_overlay=True,
                        timeout_sec=120,
                        nonce=nonce,
                        memory_mb=memory,
                        qemu_bin=override,
                    )
            verify.assert_not_called()
        cmd = a._command(4, 5, 6, 7)
        self.assertFalse(
            {"-kernel", "-append", "-initrd", "-drive", "-dtb"}.intersection(cmd)
        )
        self.assertIn("loader,file=/proc/self/fd/5,addr=0x43fff000,force-raw=on", cmd)
        self.assertIn("nvme-ns,drive=frico-native-raw,bus=nvme0,nsid=1", cmd)
        nodes = [json.loads(cmd[i + 1]) for i, x in enumerate(cmd) if x == "-blockdev"]
        self.assertEqual([n["read-only"] for n in nodes], [True, True])
        self.assertEqual(nodes[0]["filename"], "/proc/self/fd/6")
        self.assertEqual(nodes[1]["file"], nodes[0]["node-name"])
        self.assertIn("-S", a._dump())
        self.assertFalse(
            {"-bios", "-device", "-blockdev", "-kernel"}.intersection(a._dump())
        )
        self.assertNotIn("/inputs", " ".join(a._isolated(a._pack(4, 5, 6))))

    def test_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fake"
            path.write_bytes(b"fake")
            pin = hashlib.sha256(b"fake").hexdigest()
            with a._snapshot(path, 4, pin) as fd:
                self.assertEqual(
                    fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE, os.O_RDONLY
                )
                self.assertEqual(fcntl.fcntl(fd, 1034) & 15, 15)
                with self.assertRaises(OSError):
                    os.write(fd, b"x")
            with self.assertRaises(a.NativeBootError), a._snapshot(path, 4, "0" * 64):
                self.fail()

    def test_first_cause(self) -> None:
        c = a.AndroidCapture(
            console=bytearray(_DIALOGUE),
            qmp=bytearray(_QMP),
            launched_ns=1_000_000_000,
            completed_ns=3_000_000_000,
            exit_code=0,
            sent=True,
        )
        with (
            patch.object(
                a, "_tool_identity", return_value=(540184, a._TOOLS[a._VERIFY])
            ),
            patch.object(
                subprocess,
                "run",
                side_effect=subprocess.CalledProcessError(1, "verify"),
            ) as checker,
        ):
            with self.assertRaises(subprocess.CalledProcessError):
                a.validate(c)
            self.assertEqual(c.console, _DIALOGUE)
            for bad in (
                _QMP * 2,
                _QMP.replace(b"true", b"false"),
                _QMP.replace(b"shutdown", b"reset"),
            ):
                c.qmp[:] = bad
                with self.assertRaises(a.virt_boot.Failure):
                    a.validate(c)
            c.qmp[:] = _QMP
            c.exit_code = 1
            with self.assertRaises(a.NativeBootError):
                a.validate(c)
            checker.assert_called_once()

    def test_pipes(self) -> None:
        script = """
import os,socket,sys
q=socket.socket(fileno=int(sys.argv[1]))
assert q.recv(100)==b'{"execute":"qmp_capabilities"}\\n'
q.sendall(b'fixture')
os.write(2,b'diagnostic')
os.write(1,b'Hit any key to stop autoboot:')
assert os.read(0,1)==b' '
os.write(1,b' 2\\x1b[2K\\rHit any key to stop autoboot: 0\\r\\n')
for cmd in sys.argv[2:]:
    os.write(1,b'=> ')
    assert os.read(0,128)==cmd.encode()+b'\\r'
    os.write(1,cmd.encode()+b'\\r\\n')
os.write(1,b'FRICO_VM_HANDSHAKE_READY\\r\\n')
assert os.read(0,128)==b'FRICO_PING sample\\n'
"""
        c = a.AndroidCapture(nonce="sample")
        control, peer = socket.socketpair()
        with (
            control,
            peer,
            subprocess.Popen(
                [
                    sys.executable,
                    "-IBc",
                    script,
                    str(peer.fileno()),
                    *(x.decode() for x in a._SETUP),
                ],
                pass_fds=(peer.fileno(),),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            ) as proc,
        ):
            peer.close()
            try:
                a._collect(proc, control, c, time.monotonic() + 5)
            finally:
                if proc.poll() is None:
                    proc.kill()
            self.assertEqual(proc.wait(), 0, c.stderr)
        self.assertTrue(c.sent)
        self.assertEqual(c.stderr, b"diagnostic")
        self.assertEqual(c.qmp, b"fixture")

    def _serial_reads(self, c: a.AndroidCapture, *tail: bytes) -> None:
        # One packet per os.read, independent of pipe scheduling. Exercise
        # the actual selector and collector without launching a guest.
        serial, writer = socket.socketpair(type=socket.SOCK_SEQPACKET)
        errors, err_writer = socket.socketpair()
        control, peer = socket.socketpair()
        with serial, writer, errors, err_writer, control, peer:
            err_writer.close()
            peer.shutdown(socket.SHUT_WR)
            guest = Mock(spec=subprocess.Popen)
            guest.stdin = io.BytesIO()
            guest.stdout = serial
            guest.stderr = errors
            writer.sendall(b"Hit any key to stop auto")
            writer.sendall(b"boot: 2")
            writer.sendall(b"\x1b[2K\rHit any key to stop autoboot: 0\r\n=")
            writer.sendall(b">")
            writer.sendall(b" ")
            for cmd in a._SETUP[:-1]:
                writer.sendall(cmd + b"\r\noutput\r\n=> ")
            writer.sendall(a._SETUP[-1] + b"\r\n")
            for packet in tail:
                writer.sendall(packet)
            writer.close()
            try:
                a._collect(guest, control, c, time.monotonic() + 5)
            finally:
                expected = b" " + b"".join(cmd + b"\r" for cmd in a._SETUP)
                if c.sent:
                    expected += b"FRICO_PING current\n"
                self.assertEqual(guest.stdin.getvalue(), expected)

    def test_linker_arrow_before_handshake(self) -> None:
        arrow = b"\tlibjsoncpp.so.26 => /usr/li"
        ready = b"FRICO_VM_HANDSHAKE_READY\r\n"
        for packets in (
            (arrow + b"\r\n" + ready,),
            (arrow, b"\r\n", ready),
            (b"\tlibjsoncpp.so.26 ", b"=> ", b"/usr/li\n", ready),
            (
                b"\tlibjsoncpp.so.26 =",
                b"> ",
                b"/usr/li\r\nFRICO_VM_",
                b"HANDSHAKE_READY\r",
                b"\n",
            ),
        ):
            with self.subTest(packets=packets):
                c = a.AndroidCapture(nonce="current")
                self._serial_reads(c, *packets)
                self.assertIn(arrow, c.console)
                self.assertTrue(c.sent)

    def test_serial_boundaries(self) -> None:
        ready = b"FRICO_VM_HANDSHAKE_READY\n"
        for packets in (
            (b"prefix ", ready),
            (ready[:-1] + b" extra\n",),
            (ready[:-1], b"\r"),
            (b"error\r\n=>",),
        ):
            c = a.AndroidCapture(nonce="current")
            self._serial_reads(c, *packets)
            self.assertFalse(c.sent)
        for packets in ((b"boot failed\r\n=> ",), (b"boot failed\r", b"=", b">", b" ")):
            c = a.AndroidCapture(nonce="current")
            with self.assertRaisesRegex(a.NativeBootError, "Returned to U-Boot"):
                self._serial_reads(c, *packets)
            self.assertFalse(c.sent)
        for packets in ((ready + ready,), (ready, ready)):
            c = a.AndroidCapture(nonce="current")
            with self.assertRaisesRegex(a.NativeBootError, "Repeated handshake"):
                self._serial_reads(c, *packets)
            self.assertTrue(c.sent)

    @unittest.skipUnless(Path(a._VERIFY).is_file(), "requires paired offline validator")
    def test_paired_evidence(self) -> None:
        a.check_tools()
        log = f"""U-Boot 2026.10 (Oct 05 2026 - 21:37:34 +0000)
Hit any key to stop autoboot: 2
=> bdinfo
relocaddr   = 0x000000006f47b000
=> fdt addr 40000000
=> fdt print /chosen stdout-path
stdout-path = "/pl011@9000000"
=> fdt print /psci method
method = "hvc"
=> env set bootargs
=> bootm 43fff000 43fff000 40000000
## Booting Android Image at 0x43fff000 ...
Kernel load addr 0x44000000 size 138803 KiB
Kernel command line: {a._ARGS}
RAM disk load addr 0x55000000 size 5 KiB
   Booting using the fdt blob at 0x40000000
   XIP Kernel Image to 44000000
   Loading Ramdisk to 6d200000, end 6d201001 ... OK
   Loading Device Tree to 000000006d100000, end 000000006d1fffff ... OK
Starting kernel ...
FRICO_NATIVE_BOOTSTRAP_START=1
FRICO_NATIVE_BOOTSTRAP_SWITCH_ROOT=1
FRICO_VM_HANDSHAKE_READY
FRICO_VM_HANDSHAKE_PONG=test
FRICO_NATIVE_ANDROID=test 6d200000 6d201001
FRICO_NATIVE_USER_WITNESS=c5393eb2611558e2024617afef836c0be4aa873e53902d08138b8b1339bd0140 22 22 22 1000 30 31 40 0 0
FRICO_VM_RESULT=PASS
FRICO_NATIVE_REPORT_COMPLETE=1
FRICO_NATIVE_SHUTDOWN_REQUEST=1
reboot: Power down
"""
        c = a.AndroidCapture(
            console=bytearray(log.encode()),
            qmp=bytearray(_QMP),
            launched_ns=1_000_000_000,
            completed_ns=3_000_000_000,
            exit_code=0,
            sent=True,
            nonce="test",
            initrd_bytes=4097,
        )
        self.assertIsNotNone(user_witness(a.validate(c).console, c.nonce))
        xip = "   XIP Kernel Image to 44000000"
        for replacement in (
            "   XIP Kernel Image",
            "   XIP Kernel Image to 44001000",
            xip[1:],
            xip + "\n" + xip,
            xip + "\nMoving Image from 44000000 to 44200000",
        ):
            c.console[:] = log.replace(xip, replacement).encode()
            with (
                self.subTest(line=replacement),
                self.assertRaises(subprocess.CalledProcessError),
            ):
                a.validate(c)
        c.console[:] = log.replace("ANDROID=test", "ANDROID=old").encode()
        with self.assertRaises(subprocess.CalledProcessError):
            a.validate(c)

    @unittest.skipUnless(Path(a._VERIFY).is_file(), "requires paired offline validator")
    def test_diskless_preflight(self) -> None:
        a.check_tools()
        with (
            a._generated(a._dump(), (), 1 << 20) as tree,
            tempfile.TemporaryDirectory() as tmp,
        ):
            self.assertEqual(a._sha(tree), a._DT)
            fake = Path(tmp) / "nonbootable"
            fake.write_bytes(b"nonbootable")
            pin = hashlib.sha256(fake.read_bytes()).hexdigest()
            with a._snapshot(fake, 11, pin) as raw, a._snapshot(fake, 11, pin) as rd:
                fds = (raw, rd, tree.fileno())
                with a._generated(a._pack(*fds), fds, 2 << 20) as image:
                    self.assertEqual(fcntl.fcntl(image, 1034) & 15, 15)
                    self.assertEqual(image.read(8), b"ANDROID!")
                    image.seek(0)
                    result = subprocess.run(
                        a._isolated([a._VERIFY, pin]),
                        check=False,
                        stdin=image,
                        timeout=10,
                    )
                    self.assertEqual(result.returncode, 1)
