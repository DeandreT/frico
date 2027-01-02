# SPDX-License-Identifier: MIT
"""Generated early RTC samples and disconnected Controls navigation."""

from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import dashboard
import rtc_panel as view
import setup_report

SAMPLE = b"RTC1 rtc-pm8xxx 1 1234567890 12345 1234567890123 12348\n"


class Rtc(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "sample"
        sample = patch.object(view, "SAMPLE", self.path)
        sample.start()
        self.addCleanup(sample.stop)

    def test_reader(self) -> None:
        missing = ["EARLY SAMPLE UNAVAILABLE."]
        self.assertEqual(view.read_sample(), missing)
        self.path.symlink_to(self.path.parent)
        self.assertEqual(view.read_sample(), missing)
        self.path.unlink()
        os.mkfifo(self.path)
        self.assertEqual(view.read_sample(), missing)
        self.path.unlink()
        self.path.write_bytes(SAMPLE)
        self.path.chmod(0o666)
        self.assertEqual(view.read_sample(), missing)
        self.path.chmod(0o644)
        info = list(self.path.stat())
        info[4] = 0  # Synthetic root-owned file.
        with (
            patch.object(os, "fstat", return_value=os.stat_result(info)),
            patch.object(view.time, "clock_gettime_ns", return_value=13_000_999_999),
        ):
            self.assertEqual(view.read_sample(), view.decode(SAMPLE, 13000))
            self.path.write_bytes(SAMPLE + b"private")
            self.assertEqual(view.read_sample(), missing)

    def test_bounds(self) -> None:
        self.assertEqual(
            view.decode(b"RTC1 unsupported\n", 0), ["RTC0 DRIVER UNSUPPORTED."]
        )
        for bad in (
            SAMPLE + b"private",
            SAMPLE[:-1],
            SAMPLE.replace(b"rtc-pm8xxx", b"unknown"),
            SAMPLE.replace(b" 1 ", b" 2 "),
            SAMPLE.replace(b"1234567890 ", b"4294967296 "),
            SAMPLE.replace(b"12345 ", b"12349 "),
            SAMPLE.replace(b"12348", b"13001"),
        ):
            with self.assertRaises(ValueError):
                view.decode(bad, 13000)
        self.assertIn("AGE MS 651 TO 656", view.decode(SAMPLE, 13000))
        self.assertIn("AGE MS 0 TO 4", view.decode(SAMPLE, 12348))

    def test_navigation(self) -> None:
        edge = b"RTC1 rtc-pm8xxx 0 4294967295 0 999999999999999 0\n"
        rows = view.decode(edge, 999999999999999)
        with (
            ThreadPoolExecutor(1) as pool,
            patch.object(setup_report, "available", return_value=True),
            patch.object(
                view, "read_sample", side_effect=[rows, view.decode(SAMPLE, 13000)]
            ) as read,
        ):
            ui = view.RtcPanel(pool)
            ui.click("EARLY RTC")
            read.assert_not_called()
            ui.click("MAINTENANCE")
            ui.click("SETUP REPORT")
            for expected in (rows, view.decode(SAMPLE, 13000)):
                self.assertEqual(
                    ui.buttons, ("BACK", "CURRENT", "PREVIOUS", "EARLY RTC")
                )
                dashboard.frame(ui)
                ui.click("EARLY RTC")
                self.assertEqual(ui.lines, expected)
                self.assertEqual(ui.buttons, ("BACK",))
                self.assertEqual(len(dashboard.frame(ui)[2]), 1120 * 600 * 4)
                ui.click("BACK")
            ui.click("BACK")
            self.assertEqual(ui.title, "MAINTENANCE")

    def test_profiles(self) -> None:
        here = Path(__file__).resolve().parent
        self.path.touch()
        for flag in (
            "",
            "--observe-init",
            "--permanent-maintenance",
            "--observe-startup-cpu",
            "--observe-rtc",
        ):
            dest = self.path.parent / (flag or "default")
            args = ["sh", here / "stage.sh", dest, self.path, self.path]
            subprocess.run([*args, flag] if flag else args, check=True)
            lib = dest / "usr/libexec/frico/controls"
            enabled = flag == "--observe-rtc"
            self.assertEqual((lib / "rtc_panel.py").exists(), enabled)
            self.assertEqual(
                "from rtc_panel import RtcPanel as Panel"
                in (lib / "dashboard.py").read_text(),
                enabled,
            )
            self.assertEqual(
                (lib / "startup_panel.py").exists(), flag == "--observe-startup-cpu"
            )
