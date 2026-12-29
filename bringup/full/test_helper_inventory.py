# SPDX-License-Identifier: MIT
"""Only generated procfs and cgroup files. No live PID enumeration."""

from contextlib import redirect_stdout
import io
import os
from pathlib import Path
import signal
import tempfile
import unittest
from unittest.mock import patch

import welcome_observer as obs


class Inventory(unittest.TestCase):
    group = "/user.slice/steam.service"
    main = (12, "51")
    helper = (23, "61")

    def setUp(self) -> None:
        self.output = self.enterContext(redirect_stdout(io.StringIO()))
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.members = self.root / self.group[1:] / "cgroup.procs"
        self.members.parent.mkdir(parents=True)
        self.members.write_text("12\n23\n24\n")
        self.enterContext(patch.object(obs, "process", self.proc))
        self.enterContext(patch.object(obs, "CGROUP", self.root))
        self.enterContext(patch.object(obs, "BIN", self.root))
        self.enterContext(patch.object(obs, "CLIENT_UID", os.getuid()))
        self.enterContext(
            patch.object(obs.sp, "Popen", side_effect=AssertionError("worker"))
        )
        self.enterContext(
            patch.object(obs, "pids", side_effect=AssertionError("inventory"))
        )
        for name in ("steam", "steamwebhelper", "other"):
            (self.root / name).touch()
        self.make(12, 1, "51", "steam")
        self.make(23, 12, "61")
        self.make(24, 23, "62")
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0, 0))
        self.addCleanup(signal.setitimer, signal.ITIMER_REAL, 0)

    def proc(self, pid: int) -> Path:
        return self.root / str(pid)

    def make(
        self, pid: int, parent: int, start: str, name: str = "steamwebhelper"
    ) -> None:
        path = self.proc(pid)
        path.mkdir(exist_ok=True)
        (path / "exe").unlink(missing_ok=True)
        (path / "exe").symlink_to(self.root / name)
        (path / "stat").write_text(f"{pid} (fake) S {parent} " + "0 " * 17 + start)
        (path / "comm").write_text(name + "\n")
        (path / "cgroup").write_text("0::" + self.group + "\n")
        (path / "cmdline").write_bytes(
            "\0".join([name, "-steampid=12", *obs.SOFTWARE]).encode()
        )

    def sample(self) -> obs.Process | None:
        return obs.service_helper(self.main, self.group, self.helper)

    def test_narrow_inventory(self) -> None:
        self.make(33, 12, "78")  # outside service membership
        self.members.write_text("24\n23\n12\n23\n")
        self.assertEqual(obs.service_helper(self.main, self.group, None), self.helper)
        (self.proc(23) / "cmdline").write_bytes(
            b"h\0-steampid\0" + b"12\0" + b"\0".join(f.encode() for f in obs.SOFTWARE)
        )
        self.assertEqual(self.sample(), self.helper)
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0, 0))

    def test_missing_and_reparented(self) -> None:
        self.make(23, 9, "61")
        self.assertIsNone(obs.service_helper(self.main, self.group, None))
        with self.assertRaisesRegex(RuntimeError, "helper-lost"):
            self.sample()
        (self.proc(23) / "stat").unlink()
        with self.assertRaises(FileNotFoundError):
            self.sample()
        self.assertIn("helper-inventory-failure parent", self.output.getvalue())

    def test_generation_and_ambiguity(self) -> None:
        self.make(24, 12, "62")
        with self.assertRaisesRegex(RuntimeError, "ambiguous-helper"):
            self.sample()
        self.members.write_text("12\n24\n")
        with self.assertRaisesRegex(RuntimeError, "helper-replaced"):
            self.sample()
        self.members.write_text("12\n23\n")
        self.make(23, 12, "99")
        with self.assertRaisesRegex(RuntimeError, "helper-replaced"):
            self.sample()
        self.make(23, 12, "61")
        self.make(12, 1, "99", "steam")
        with self.assertRaisesRegex(RuntimeError, "client-replaced"):
            self.sample()

    def test_binary_group_arguments_and_uid(self) -> None:
        path = self.proc(23)
        exe = path / "exe"
        exe.unlink()
        exe.symlink_to(self.root / "other")
        with self.assertRaisesRegex(RuntimeError, "helper-binary"):
            self.sample()
        self.make(23, 12, "61")
        with (
            patch.object(obs, "CLIENT_UID", -1),
            self.assertRaisesRegex(RuntimeError, "process-state"),
        ):
            self.sample()
        (path / "cgroup").write_text("0::/other")
        with self.assertRaisesRegex(RuntimeError, "helper-group"):
            self.sample()
        self.make(23, 12, "61")
        for args, reason in [
            (b"-steampid=123", "steampid"),
            (b"-steampid=12\0-steampid=9", "steampid"),
            (b"-steampid=12", "software"),
        ]:
            (path / "cmdline").write_bytes(args)
            with self.assertRaisesRegex(RuntimeError, "helper-" + reason):
                self.sample()

    def test_membership_race(self) -> None:
        original = obs.verify_helper

        def disappear(*args: object) -> None:
            original(self.helper, self.main, self.group)
            self.members.write_text("12\n")

        with (
            patch.object(obs, "verify_helper", disappear),
            self.assertRaisesRegex(RuntimeError, "inventory-changed"),
        ):
            self.sample()

    def test_deadline_and_restoration(self) -> None:
        def expire(*args: object) -> None:
            raise TimeoutError

        old = signal.signal(signal.SIGALRM, expire)
        self.addCleanup(signal.signal, signal.SIGALRM, old)
        signal.setitimer(signal.ITIMER_REAL, 20)
        with (
            patch.object(obs, "HELPER_SECONDS", 0.05),
            patch.object(obs, "status", side_effect=lambda pid: signal.pause()),
            self.assertRaisesRegex(TimeoutError, "helper-inventory-parent"),
        ):
            self.sample()
        remaining, period = signal.getitimer(signal.ITIMER_REAL)
        self.assertTrue(0 < remaining < 20)
        self.assertEqual(period, 0)
        self.assertIn("inspected 0", self.output.getvalue())
        self.assertEqual(self.sample(), self.helper)

    def test_disappearing_after_paint_cannot_pass(self) -> None:
        marker = self.root / "etc/steamos-oobe-image"
        marker.parent.mkdir()
        marker.touch()
        (self.proc(12) / "root").symlink_to(self.root)
        trial = obs.Trial()
        trial.main = self.main, "a" * 32
        trial.helper = self.helper
        unit = {
            "MainPID": "12",
            "InvocationID": "a" * 32,
            "ControlGroup": self.group,
            "NRestarts": "0",
            "ActiveState": "active",
            "SubState": "running",
            "Result": "success",
        }
        same = Path.samefile

        def fake_marker(path: Path, other: Path | str) -> bool:
            return same(path, marker if other == "/etc/steamos-oobe-image" else other)

        def paint() -> list[int]:
            self.make(23, 12, "99")
            return [1, 1, 0]

        with (
            patch.object(obs, "unit", return_value=unit),
            patch.object(Path, "samefile", fake_marker),
            patch.object(obs, "mapped", return_value={(1, 2), (1, 3)}),
            patch.object(obs, "markers", return_value=[1, 1, 0]) as markers,
            patch.object(obs.os, "statvfs"),
        ):
            self.assertTrue(trial.live())
            markers.side_effect = paint
            with self.assertRaisesRegex(RuntimeError, "helper-replaced"):
                trial.live()
        self.assertIn(
            "post-evidence-helper-unavailable paint 1 shared True",
            self.output.getvalue(),
        )
