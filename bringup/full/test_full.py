# SPDX-License-Identifier: MIT
"""Host-side checks using only a private pseudo-terminal and synthetic trees."""

from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import select
import tempfile
import termios
import unittest
from unittest.mock import patch

from feed import feed, send
from pack import entries, home_mount


class FullRootTests(unittest.TestCase):
    def test_backpressure_and_partial_writes(self) -> None:
        with (
            patch("feed.select.select", return_value=([], [42], [])),
            patch("feed.os.write", side_effect=[BlockingIOError(), 2, 1]) as write,
        ):
            send(42, b"abc")
            self.assertEqual(
                [bytes(call.args[1]) for call in write.call_args_list],
                [b"abc", b"abc", b"c"],
            )
        with (
            patch("feed.select.select", return_value=([], [], [])),
            self.assertRaisesRegex(TimeoutError, "stopped accepting"),
        ):
            send(42, b"?")

    def test_home_mount_replaces_stock_disk_without_masking(self) -> None:
        unit = home_mount()
        self.assertEqual(unit.path, "private/etc/systemd/system/home.mount")
        self.assertEqual(unit.mode, 0o100644)
        self.assertIn(b"What=tmpfs\nWhere=/home\nType=tmpfs\n", unit.data)
        self.assertNotIn(b"/dev/", unit.data)
        self.assertNotIn(b"fsck", unit.data)

    def test_compressed_home_overlay(self) -> None:
        memory = Path(__file__).resolve().parents[1] / "memory"
        archive = {item.path: item for item in entries(None, [memory / "overlay"])}
        units = "private/usr/lib/systemd/system"
        unit = "frico-compressed-home.service"
        link = archive[f"{units}/local-fs.target.wants/{unit}"]
        self.assertEqual((link.mode, link.data), (0o120777, f"../{unit}".encode()))
        service = archive[f"{units}/{unit}"].data
        self.assertIn(b"steamos-create-homedir.service", service)
        helper = "/usr/libexec/frico/compressed-home"
        self.assertIn(f"ExecStart={helper}\n".encode(), service)
        self.assertEqual(archive["private" + helper].mode, 0o100755)
        self.assertFalse(any("frico-test" in path for path in archive))

    def test_usb_transfer(self) -> None:
        pin = "b" * 64
        data = bytes(range(256)) * 1024
        with tempfile.TemporaryDirectory() as tmp:
            stream = Path(tmp) / "stream"
            stream.write_bytes(data)
            for match in (False, True):
                master, slave = os.openpty()
                original = termios.tcgetattr(slave)
                try:
                    with ThreadPoolExecutor(max_workers=1) as pool:
                        result = pool.submit(feed, slave, stream, pin)
                        self.assertTrue(select.select([master], [], [], 5)[0])
                        self.assertEqual(os.read(master, 1), b"?")
                        greeting = pin if match else "c" * 64
                        os.write(master, f"FRICO_ROOT_V1 {greeting}\n".encode())
                        if not match:
                            with self.assertRaises(ValueError):
                                result.result(timeout=5)
                            self.assertFalse(select.select([master], [], [], 0)[0])
                            continue
                        received = bytearray()
                        while len(received) < len(data):
                            self.assertTrue(select.select([master], [], [], 5)[0])
                            received.extend(os.read(master, 4096))
                        self.assertEqual(received, data)
                        os.write(master, b"FRICO_ROOT_VERIFIED\n")
                        result.result(timeout=5)
                finally:
                    self.assertEqual(termios.tcgetattr(slave), original)
                    os.close(master)
                    os.close(slave)

    def test_firmware_and_session_overlay(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stage = Path(tmp) / "stage"
            fw = stage / "usr/lib/firmware"
            fw.mkdir(parents=True, mode=0o700)
            (fw / "example").write_bytes(b"sample")
            (stage / "firmware-manifest.json").write_text("private")
            overlay = Path(tmp) / "session"
            unit = overlay / "usr/lib/systemd/system"
            unit.mkdir(parents=True)
            (unit / "test.service").symlink_to("../example")
            archive = {item.path: item for item in entries(stage, [overlay])}
            self.assertEqual(archive["lib"].data, b"private/usr/lib")
            self.assertEqual(archive["private/usr/lib/firmware"].mode, 0o40755)
            self.assertEqual(
                archive["private/usr/lib/firmware/example"].data, b"sample"
            )
            self.assertEqual(
                archive["private/usr/lib/systemd/system/test.service"].data,
                b"../example",
            )
            self.assertNotIn("private/firmware-manifest.json", archive)
            (overlay / "usr/lib/firmware").mkdir()
            (overlay / "usr/lib/firmware/example").write_bytes(b"shadow")
            with self.assertRaises(ValueError):
                entries(stage, [overlay])
