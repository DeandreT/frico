# SPDX-License-Identifier: MIT
from contextlib import redirect_stdout
import ctypes
from io import BytesIO, StringIO
import os
from pathlib import Path
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import call, patch

import seat_home

EXT4 = b"82 31 254:0 / /home rw shared:7 - ext4 /dev/private-alias rw\n"
TMPFS = b"31 20 0:39 / /home rw - tmpfs none rw\n"
DEV = os.makedev(254, 0)


class SeatHomeTest(unittest.TestCase):
    def test_fstatfs_result(self) -> None:
        with patch.object(ctypes, "CDLL") as libc:
            call_stat = libc.return_value.fstatfs
            call_stat.return_value = -1
            with self.assertRaises(OSError):
                seat_home._magic(7)

            def fill(fd: int, buf: ctypes.c_void_p) -> int:
                self.assertEqual(fd, 7)
                ctypes.cast(buf, ctypes.POINTER(ctypes.c_long))[0] = 0xEF53
                return 0

            call_stat.side_effect = fill
            self.assertEqual(seat_home._magic(7), 0xEF53)

    def setUp(self) -> None:
        self.data = {
            "/proc/self/fdinfo/7": b"pos:\t0\nmnt_id:\t82\n",
            "/proc/self/fdinfo/8": b"mnt_id:\t82\n",
            "/proc/self/mountinfo": TMPFS + EXT4,
            "/sys/dev/block/254:0/uevent": b"DEVTYPE=disk\nDEVNAME=vda\n",
        }
        self.target = SimpleNamespace(st_mode=stat.S_IFBLK, st_rdev=DEV)
        self.home = SimpleNamespace(st_dev=DEV)
        self.user = SimpleNamespace(st_dev=DEV, st_uid=1000)
        self.account = SimpleNamespace(pw_name="steamos", pw_dir="/home/steamos")
        self.magic = 0xEF53

    def check(self, failure: str = "") -> None:
        def opened(path: Path, mode: str) -> BytesIO:
            self.assertEqual(mode, "rb")
            return BytesIO(self.data[str(path)])

        output = StringIO()
        with (
            patch.object(Path, "open", opened),
            patch.object(seat_home, "os", spec=os) as system,
            patch.object(seat_home.pwd, "getpwuid", return_value=self.account),
            patch.object(seat_home, "_magic", return_value=self.magic) as magic,
            redirect_stdout(output),
        ):
            system.stat.return_value = self.target
            system.major.side_effect = os.major
            system.minor.side_effect = os.minor
            system.open.side_effect = [7, 8]
            system.fstat.side_effect = {7: self.home, 8: self.user}.__getitem__
            self.assertEqual(seat_home.check_home(), not failure, output.getvalue())
            system.stat.assert_called_once_with("/dev/vda")
            count = system.open.call_count
            self.assertEqual(
                system.close.call_args_list,
                [call(fd) for fd in reversed([7, 8][:count])],
            )
            if not failure:
                magic.assert_called_once_with(7)
                self.assertEqual(
                    system.open.call_args_list,
                    [
                        call("/home", seat_home.DIRECTORY),
                        call("steamos", seat_home.DIRECTORY, dir_fd=7),
                    ],
                )
        text = output.getvalue()
        result = "failed=" + failure if failure else "ok"
        self.assertRegex(text, rf"\Aseat-home {result} passed=[a-z,-]*\n\Z")
        self.assertLess(len(text), 192)
        if failure == "user-device":
            self.assertIn("magic,user-open,user-owner", text)

    def test_stacked_and_aliases(self) -> None:
        for rows in (
            TMPFS + EXT4,
            EXT4 + TMPFS,
            EXT4.replace(b"private-alias", b"vda"),
        ):
            self.data["/proc/self/mountinfo"] = rows
            self.check()
        self.data["/proc/self/fdinfo/7"] = b"mnt_id: 31\n"
        for rows in (EXT4 + TMPFS, TMPFS + EXT4):
            self.data["/proc/self/mountinfo"] = rows
            self.check("type")

    def test_row_rejections(self) -> None:
        for rows, failure in (
            (TMPFS, "mount-row"),
            (EXT4 + EXT4, "mount-row"),
            (EXT4 + b"82 bad\n", "mount-row"),
            (EXT4.replace(b" - ", b" "), "mount-row"),
            (EXT4.replace(b"/home", b"/elsewhere"), "mountpoint"),
            (EXT4.replace(b" / ", b" /subset "), "root"),
            (EXT4.replace(b"254:0", b"254:1"), "device"),
            (EXT4 + b"x" * 1048576, "mount-row"),
            (EXT4.rstrip(), "mount-row"),
            (EXT4 + b"\0\n", "mount-row"),
        ):
            with self.subTest(failure=failure):
                self.data["/proc/self/mountinfo"] = rows
                self.check(failure)

    def test_invalid_fdinfo(self) -> None:
        for data in (
            b"pos: 0\n",
            b"mnt_id: 82\n" * 2,
            b"mnt_id: " + b"8" * 4096 + b"\n",
        ):
            self.data["/proc/self/fdinfo/7"] = data
            self.check("home-id")

    def test_whole_disk(self) -> None:
        for event in (
            b"DEVNAME=vda\nDEVTYPE=partition\n",
            b"DEVNAME=vdb\nDEVTYPE=disk\n",
        ):
            self.data["/sys/dev/block/254:0/uevent"] = event
            self.check("target")
        self.setUp()
        self.target.st_mode = stat.S_IFREG
        self.check("target")

    def test_account_and_devices(self) -> None:
        self.account.pw_dir = "/other"
        self.check("account")
        self.account.pw_dir = "/home/steamos"
        self.home.st_dev = DEV + 1
        self.check("home-device")
        self.home.st_dev = DEV
        self.magic = 0x01021994
        self.check("magic")
        self.magic = 0xEF53
        self.user.st_uid = 0
        self.check("user-owner")
        self.user.st_uid = 1000
        self.user.st_dev = DEV + 1
        self.check("user-device")
        self.user.st_dev = DEV
        self.data["/proc/self/fdinfo/8"] = b"mnt_id: 83\n"
        self.check("user-device")
