# SPDX-License-Identifier: MIT
"""Only generated procfs and cgroup files. No live PID enumeration."""

from contextlib import redirect_stdout
import errno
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
        status = obs.status
        with (
            patch.object(obs, "HELPER_SECONDS", 0.05),
            patch.object(
                obs,
                "status",
                side_effect=lambda pid: status(pid) if pid == 12 else signal.pause(),
            ),
            self.assertRaisesRegex(TimeoutError, "helper-inventory-parent"),
        ):
            self.sample()
        remaining, period = signal.getitimer(signal.ITIMER_REAL)
        self.assertTrue(0 < remaining < 20)
        self.assertEqual(period, 0)
        self.assertIn("inspected 0", self.output.getvalue())
        self.assertEqual(self.sample(), self.helper)

    def test_unknown_member_churn_needs_two_fresh_sweeps(self) -> None:
        status = obs.status
        for when, error in ((1, errno.ENOENT), (2, errno.ESRCH)):
            reads = 0

            def churn(pid: int, at: int = when, code: int = error) -> list[str]:
                nonlocal reads
                if pid == 24:
                    reads += 1
                    if reads == at:
                        raise OSError(code, "private member")
                return status(pid)

            with patch.object(obs, "status", churn):
                self.assertEqual(self.sample(), self.helper)
            self.assertEqual(reads, when + 2)
        text = self.output.getvalue()
        self.assertEqual(text.count("helper-inventory-churn parent unknown"), 2)
        self.assertNotIn("private member", text)

    def test_name_churn_and_second_loss(self) -> None:
        self.make(24, 12, "62", "other")
        read = Path.read_bytes
        calls = 0

        def transient(path: Path) -> bytes:
            nonlocal calls
            if path == self.proc(24) / "comm":
                calls += 1
                if calls == 1:
                    raise ProcessLookupError(errno.ESRCH, "gone")
            return read(path)

        with patch.object(Path, "read_bytes", transient):
            self.assertEqual(
                obs.service_helper(self.main, self.group, None), self.helper
            )
        self.assertEqual(calls, 3)
        (self.proc(24) / "comm").unlink()
        with self.assertRaises(FileNotFoundError):
            self.sample()
        self.assertIn("helper-inventory-failure name", self.output.getvalue())

    def test_churn_cannot_hide_candidate_reuse_or_ambiguity(self) -> None:
        original = Path.open
        for mode in (
            "reuse",
            "lost",
            "ambiguous",
            "wrong-parent",
            "renamed",
            "descendant",
        ):
            self.make(23, 12, "61")
            self.members.write_text("12\n23\n24\n")
            (self.proc(24) / "stat").unlink(missing_ok=True)
            sweeps = 0

            def change(
                path: Path,
                mode: str = "r",
                buffering: int = -1,
                encoding: str | None = None,
                errors: str | None = None,
                newline: str | None = None,
                *,
                case: str = mode,
            ) -> object:
                nonlocal sweeps
                if path == self.members and mode == "rb":
                    sweeps += 1
                if path == self.members and mode == "rb" and sweeps == 2:
                    self.make(24, 23, "62")
                    if case == "reuse":
                        self.make(23, 12, "99")
                    elif case == "lost":
                        (self.proc(23) / "stat").unlink()
                    elif case == "ambiguous":
                        self.make(25, 12, "65")
                        self.members.write_text("12\n23\n25\n")
                    elif case == "wrong-parent":
                        self.make(23, 9, "61")
                    elif case == "renamed":
                        self.make(23, 12, "61", "other")
                    else:
                        (self.proc(23) / "cgroup").write_text(
                            "0::" + self.group + "/child"
                        )
                return original(path, mode, buffering, encoding, errors, newline)

            with (
                self.subTest(mode=mode),
                patch.object(Path, "open", change),
                self.assertRaises((RuntimeError, FileNotFoundError)),
            ):
                obs.service_helper(self.main, self.group, None)
            self.assertEqual(sweeps, 2)

    def test_complete_absence_survives_discard(self) -> None:
        self.members.write_text("12\n24\n")
        status = obs.status
        calls = 0

        def churn(pid: int) -> list[str]:
            nonlocal calls
            if pid == 24:
                calls += 1
                if calls == 2:
                    self.members.write_text("12\n23\n")
                    raise FileNotFoundError(errno.ENOENT, "gone")
            return status(pid)

        with (
            patch.object(obs, "status", churn),
            self.assertRaisesRegex(RuntimeError, "inventory-changed"),
        ):
            obs.service_helper(self.main, self.group, None)

    def test_unidentified_pid_cannot_become_new_candidate(self) -> None:
        self.members.write_text("12\n24\n")
        status = obs.status
        missing = True

        def churn(pid: int) -> list[str]:
            nonlocal missing
            if pid == 24 and missing:
                missing = False
                self.make(24, 12, "99")
                raise ProcessLookupError(errno.ESRCH, "gone")
            return status(pid)

        with (
            patch.object(obs, "status", churn),
            self.assertRaisesRegex(RuntimeError, "inventory-changed"),
        ):
            obs.service_helper(self.main, self.group, None)

    def test_missing_main_and_pinned_helper_are_fatal(self) -> None:
        for pid, role in ((12, "main"), (23, "helper")):
            stat = self.proc(pid) / "stat"
            data = stat.read_bytes()
            stat.unlink()
            with self.assertRaises(FileNotFoundError):
                self.sample()
            stat.write_bytes(data)
            self.assertIn("role " + role, self.output.getvalue())
        self.assertNotIn("inventory-churn", self.output.getvalue())

    def test_identified_helper_and_other_errors_are_not_retryable(self) -> None:
        with (
            patch.object(
                obs,
                "verify_helper",
                side_effect=FileNotFoundError(errno.ENOENT, "gone"),
            ),
            self.assertRaises(FileNotFoundError),
        ):
            obs.service_helper(self.main, self.group, None)
        status = obs.status

        def denied(pid: int) -> list[str]:
            if pid == 24:
                raise PermissionError
            return status(pid)

        with patch.object(obs, "status", denied), self.assertRaises(PermissionError):
            obs.service_helper(self.main, self.group, None)
        self.assertNotIn("inventory-churn", self.output.getvalue())

    def test_recovery_cannot_renew_deadline(self) -> None:
        status = obs.status
        reads = 0
        now = 0.0

        def churn(pid: int) -> list[str]:
            nonlocal reads, now
            if pid == 24:
                reads += 1
                now += 3
                if reads == 1:
                    raise FileNotFoundError(errno.ENOENT, "gone")
            return status(pid)

        with (
            patch.object(obs, "status", churn),
            patch.object(obs, "clock", lambda: now),
            self.assertRaises(TimeoutError),
        ):
            self.sample()
        self.assertEqual(reads, 2)
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0, 0))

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
