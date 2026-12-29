# SPDX-License-Identifier: MIT
"""Offline status controls: only generated shell commands, no display or runtime."""

from contextlib import redirect_stderr, redirect_stdout
import io
from pathlib import Path
import tempfile
import unittest

from seat_identity import observation_status
from seat_swap import launch


class SeatLaunch(unittest.TestCase):
    def run_case(self, verify: str, entry: str, seat: int) -> tuple[int, str]:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            (home / "SteamLinuxRuntime_4-arm64").mkdir()

            def command(name: str, body: str) -> list[str]:
                script = home / name
                script.write_text("set -eu\n" + body + "\n")
                return [
                    "timeout",
                    "-k",
                    "1",
                    "0.2" if body == "exec sleep 5" else "5",
                    "bash",
                    str(script),
                ]

            log = io.StringIO()
            with redirect_stderr(log):
                result = launch(
                    command("verify", verify),
                    command("entry", entry),
                    command("observe", f"exit {seat}"),
                    home,
                )
            times = [float(line.split()[0]) for line in log.getvalue().splitlines()]
            self.assertEqual(times, sorted(times))
            self.assertEqual((home / ".runtime-exit").exists(), verify == "exit 0")
            return result, log.getvalue()

    def test_deadline_and_failure(self) -> None:
        for body, code in (("exec sleep 5", 124), ("exit 17", 17)):
            with self.subTest(body=body):
                rc, log = self.run_case(body, "exit 99", 0)
                self.assertEqual(rc, code)
                self.assertIn(f"VERIFY-RETURN {code}", log)
                self.assertNotIn("ENTRY-ATTEMPT", log)
                rc, log = self.run_case("exit 0", body, 0)
                self.assertEqual(rc, code)
                self.assertIn("VERIFY-RETURN 0", log)
                self.assertIn("ENTRY-ATTEMPT", log)
                self.assertIn(f"ENTRY-RETURN {code}", log)
                self.assertNotIn("SEAT-START", log)

    def test_separate_results(self) -> None:
        for app, seat in ((0, 0), (23, 0), (0, 7), (23, 7)):
            with self.subTest(app=app, seat=seat):
                body = "touch ../.app-start\n" + (
                    "touch ../.inner-ok\n" if not app else ""
                )
                rc, log = self.run_case("exit 0", body + f"exit {app}", seat)
                self.assertEqual(rc, app or seat)
                self.assertIn(f"ENTRY-RETURN {app}", log)
                self.assertIn(f"SEAT-RETURN {seat}", log)
        for body in ("exit 0", "touch ../.app-start"):
            self.assertNotEqual(self.run_case("exit 0", body, 0)[0], 0)

    def test_system_observer(self) -> None:
        with redirect_stdout(io.StringIO()):
            for app, observer, expected in (
                (None, 0, 1),
                (1, 0, 1),
                (124, 7, 124),
                (0, 7, 7),
                (0, 0, 0),
            ):
                self.assertEqual(observation_status(app, observer), expected)
