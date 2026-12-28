# SPDX-License-Identifier: MIT
"""Exercise the authority boundary without connecting to a display or bus."""

from pathlib import Path
import stat
import unittest
from unittest.mock import patch

import seat_pointer as seat


class IdentityTests(unittest.TestCase):
    def test_relative_baseline(self) -> None:
        identity = (930, "a" * 32, 20)
        good = "ffff00:2304 0000ff:2304"
        for window, frame in (
            (good, ""),
            (good, "ffff00:2304 0000ff:2303"),
            ("ff0000:2304 0000ff:2304", good),
            ("ffff00:2304 00ff00:2304", good),
        ):
            with (
                self.subTest(window=window, frame=frame),
                patch.object(seat, "verify", return_value=identity),
                patch.object(seat, "composition", return_value=frame),
                patch.object(seat.time, "sleep"),
                patch.object(seat.subprocess, "Popen") as launch,
            ):
                child = launch.return_value.__enter__.return_value
                child.stdout = iter([f"window moved=0 {window}\n", "READY\n"])
                with self.assertRaisesRegex(RuntimeError, "baseline mismatch"):
                    seat.run("relative", identity)
                child.stdin.write.assert_not_called()

    def test_guard(self) -> None:
        invocation = "a" * 32
        props = {
            "MainPID": "930",
            "InvocationID": invocation,
            "Type": "notify",
            "ActiveState": "active",
            "SubState": "running",
            "NRestarts": "0",
        }

        def show(*args: str) -> str:
            if args[1] == "gamescope-session.service":
                return "\n".join(f"{k}={v}" for k, v in props.items())
            return "masked"

        with (
            patch.object(seat, "MARKER", spec=Path) as marker,
            patch.object(seat, "manager", side_effect=show),
            patch.object(seat.subprocess, "run") as check,
            patch.object(seat.subprocess, "Popen") as launch,
        ):
            check.return_value.returncode = 1
            info = marker.lstat.return_value
            info.st_mode = stat.S_IFREG | 0o444
            info.st_uid = 0
            info.st_ino = 20
            marker.read_text.return_value = f"930 {invocation}\n"
            expected = seat.verify()
            self.assertEqual(expected, (930, invocation, 20))
            for key, value in (
                ("MainPID", "931"),
                ("InvocationID", "b" * 32),
                ("ActiveState", "inactive"),
                ("SubState", "dead"),
                ("Type", "simple"),
                ("NRestarts", "1"),
            ):
                with (
                    self.subTest(key=key),
                    patch.dict(props, {key: value}),
                    self.assertRaises(RuntimeError),
                ):
                    seat.run(":0", expected)
            for field, replacement in (
                ("st_uid", 1000),
                ("st_mode", stat.S_IFREG | 0o666),
                ("st_mode", stat.S_IFLNK | 0o444),
                ("st_ino", 21),
            ):
                with (
                    self.subTest(field=field),
                    patch.object(info, field, replacement),
                    self.assertRaises(RuntimeError),
                ):
                    seat.run(":0", expected)
            marker.read_text.return_value = "stale\n"
            with self.assertRaises(RuntimeError):
                seat.run(":0", expected)
            marker.lstat.side_effect = FileNotFoundError
            with self.assertRaises(FileNotFoundError):
                seat.run(":0", expected)
            launch.assert_not_called()
