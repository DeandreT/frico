# SPDX-License-Identifier: MIT
"""Synthetic sysfs, private PTYs and the production feeder and status client."""

from concurrent.futures import ThreadPoolExecutor
import gzip
import hashlib
import os
from pathlib import Path
import select
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import feed
import root_acm

sys.path.append(str(Path(__file__).resolve().parents[1] / "root-status"))
import client


class RootAcmTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.master, self.slave = os.openpty()
        self.addCleanup(os.close, self.master)
        self.addCleanup(os.close, self.slave)
        self.node = Path(os.ttyname(self.slave))
        self.enterContext(patch.object(root_acm, "_SYS", self.root))
        self.enterContext(patch.object(root_acm, "_node", self.node_for))
        self.devices = self.root / "bus/usb/devices"
        self.device = self.devices / "usb1/1-3"
        self.tty = self.device / "1-3:1.0/tty/ttyACM17"
        self.tty.mkdir(parents=True)
        (self.device / "1-3:1.1").mkdir()
        self.link = self.devices / "1-3"
        self.link.symlink_to(self.device)
        self.alias = self.root / "class/tty/ttyACM17"
        self.alias.parent.mkdir(parents=True)
        self.alias.symlink_to(self.tty)
        dev = self.node.stat().st_rdev
        for name, value in {
            "idVendor": "1d6b",
            "idProduct": "0104",
            "product": "Frico Phoenix root",
            "bConfigurationValue": "1",
            "bNumInterfaces": " 2",
            "1-3:1.0/bInterfaceClass": "02",
            "1-3:1.0/bInterfaceSubClass": "02",
            "1-3:1.1/bInterfaceClass": "0a",
            "1-3:1.0/tty/ttyACM17/dev": f"{os.major(dev)}:{os.minor(dev)}",
        }.items():
            (self.device / name).write_text(value + "\n")

    def node_for(self, name: str) -> Path:
        self.assertEqual(name, "ttyACM17")
        return self.node

    def read(self, size: int) -> bytes:
        buf = bytearray()
        while len(buf) < size:
            self.assertTrue(select.select([self.master], [], [], 2)[0])
            buf.extend(os.read(self.master, size - len(buf)))
        return bytes(buf)

    def test_late_enumeration_and_access_through_status(self) -> None:
        raw = b"synthetic root"
        pin = hashlib.sha256(raw).hexdigest()
        stream = self.root / "stream"
        stream.write_bytes(gzip.compress(raw))
        self.link.unlink()
        self.node.chmod(0)

        def peer() -> None:
            time.sleep(0.05)
            self.link.symlink_to(self.device)
            time.sleep(0.15)
            self.node.chmod(0o600)
            self.assertEqual(self.read(1), b"?")
            os.write(self.master, f"FRICO_ROOT_V1 {pin}\n".encode())
            self.assertEqual(self.read(stream.stat().st_size), stream.read_bytes())
            os.write(self.master, b"FRICO_ROOT_VERIFIED\n")
            prefix = b"\nFRICO_OS_STATUS "
            self.assertEqual(self.read(len(prefix)), prefix)
            challenge = self.read(16)
            self.assertEqual(self.read(1), b"\n")
            os.write(
                self.master,
                b"FRICO_OS_V1 " + challenge + b" pid1=systemd state=running\n",
            )

        with ThreadPoolExecutor(1) as pool:
            result = pool.submit(peer)
            with root_acm.open_root("1-3", 2) as fd:
                feed.feed(fd, stream, pin)
                self.assertEqual(client.status(fd, 2), "running")
                result.result()
                with self.assertRaises(OSError):
                    os.close(os.open(self.node, os.O_RDWR | os.O_NOCTTY))
            with self.assertRaises(OSError):
                os.fstat(fd)

    def test_missing_and_denied(self) -> None:
        with (
            self.assertRaisesRegex(TimeoutError, "enumerate"),
            root_acm.open_root("1-4", 0.05),
        ):
            self.fail()
        with (
            patch.object(os, "open", side_effect=PermissionError),
            self.assertRaisesRegex(PermissionError, "scoped tty rule"),
            root_acm.open_root("1-3", 0.05),
        ):
            self.fail()

    def test_decoys_never_open(self) -> None:
        with patch.object(os, "open") as opening:
            for name, value in (
                ("product", "Frico Phoenix bootloader trial"),
                ("idVendor", "ffff"),
                ("idProduct", "0105"),
                ("bNumInterfaces", "4"),
                ("1-3:1.0/bInterfaceSubClass", "0d"),
                ("1-3:1.1/bInterfaceClass", "ff"),
                ("1-3:1.0/tty/ttyACM17/dev", "1:3"),
            ):
                path = self.device / name
                old = path.read_text()
                path.write_text(value)
                with (
                    self.subTest(name=name),
                    self.assertRaises(ValueError),
                    root_acm.open_root("1-3"),
                ):
                    self.fail()
                path.write_text(old)
            with self.assertRaises(ValueError), root_acm.open_root("1-3.1"):
                self.fail()
            self.alias.unlink()
            self.alias.symlink_to(self.root)
            with (
                self.assertRaisesRegex(ValueError, "interface"),
                root_acm.open_root("1-3"),
            ):
                self.fail()
            (self.tty.parent / "ttyACM0").mkdir()
            with (
                self.assertRaisesRegex(ValueError, "ambiguous"),
                root_acm.open_root("1-3"),
            ):
                self.fail()
            opening.assert_not_called()

    def test_replaced_connection_after_open(self) -> None:
        original = os.open

        def replace(path: Path, flags: int) -> int:
            fd = original(path, flags)
            self.link.unlink()
            self.link.symlink_to(self.root)
            return fd

        with (
            patch.object(os, "open", replace),
            self.assertRaisesRegex(ValueError, "direct USB port"),
            root_acm.open_root("1-3"),
        ):
            self.fail()
