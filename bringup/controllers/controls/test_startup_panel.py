# SPDX-License-Identifier: MIT
"""Generated runtime directory, UI actions and inert staging only."""

from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

import dashboard
import setup_report
import startup_panel as view

SAMPLE = b"CPU1 2 4 1\n1 start-pre 58 50 0 advanced\n2 transition 60 20 7 unavailable\n"


class Startup(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / "summary"
        directory = patch.object(view, "DIRECTORY", self.root)
        directory.start()
        self.addCleanup(directory.stop)
        self.path.write_bytes(SAMPLE)
        self.path.chmod(0o600)

    def test_overlay(self) -> None:
        vr = Mock()
        vr.visible.return_value = vr.active.return_value = True
        clock = iter(range(100))
        with (
            ThreadPoolExecutor(1) as pool,
            patch.object(setup_report, "available", return_value=True),
            patch.object(setup_report, "read", side_effect=AssertionError),
            patch.object(dashboard.time, "sleep"),
            patch.object(dashboard.time, "monotonic", side_effect=lambda: next(clock)),
        ):
            panel = view.StartupPanel(pool)
            panel.click("STARTUP CPU")
            self.assertEqual(panel.title, "PICO CONTROLS")
            labels = iter(["MAINTENANCE", "SETUP REPORT", "STARTUP CPU", "BACK"])
            pages: list[str] = []

            def events() -> list[dashboard.MouseEvent]:
                label = next(labels)
                pages.append(panel.title)
                _, x, y, w, h = next(
                    b for b in dashboard.boxes(panel.buttons) if b[0] == label
                )
                return [
                    (kind, 1, 0.0, x + w / 2, dashboard.HEIGHT - y - h / 2, 1, 0)
                    for kind in (301, 302)
                ]

            def paint(page: view.StartupPanel | None = None) -> None:
                if page is not None:
                    self.assertEqual(len(dashboard.frame(page)[2]), 1120 * 600 * 4)
                    if page.title == "STARTUP CPU PEAKS":
                        self.assertIn(
                            "LIFE 1 UNIT 1 START-PRE   MSM ADVANCED", page.lines
                        )
                        self.assertIn(
                            "CPU 20 MS IN 60 MS   VOLUNTARY SWITCHES 7", page.lines
                        )
                        self.assertEqual(page.buttons, ("BACK",))

            vr.events.side_effect = events
            vr.paint.side_effect = paint
            dashboard.interact(vr, panel, lambda: len(pages) == 4)
            self.assertEqual(
                pages,
                ["PICO CONTROLS", "MAINTENANCE", "SETUP REPORT", "STARTUP CPU PEAKS"],
            )
            self.assertEqual(panel.title, "SETUP REPORT")
            self.assertEqual(
                panel.buttons, ("BACK", "CURRENT", "PREVIOUS", "STARTUP CPU")
            )

    def test_unavailable_and_partial(self) -> None:
        for data in (
            SAMPLE + b"private",
            SAMPLE[:-1],
            b"\xff",
            b"X" * 161,
            SAMPLE.replace(b"advanced", b"private"),
            SAMPLE.replace(b"58 50", b"58 999"),
            SAMPLE.replace(b"1 start", b"2 start"),
            SAMPLE.replace(b"CPU1 2", b"CPU1 0"),
            b"CPU1 1 0 1\n-\n-\n",
        ):
            self.path.write_bytes(data)
            self.assertEqual(view.read_summary()[0][1][0], "NOT READY OR UNAVAILABLE.")
        self.path.write_bytes(b"CPU1 0 5 0\n-\n-\n")
        self.assertIn("LIFE 1: NO VERIFIED PAIR", view.read_summary()[0][1])
        self.path.write_bytes(b"CPU1 2 1 1\n-\n1 active 55 10 1 unchanged\n")
        self.assertIn("LIFE 2 UNIT 1 ACTIVE   MSM UNCHANGED", view.read_summary()[0][1])

    def test_private_regular_only(self) -> None:
        def refused() -> None:
            self.assertEqual(view.read_summary()[0][1][0], "NOT READY OR UNAVAILABLE.")

        self.path.chmod(0o644)
        refused()
        self.path.chmod(0o600)
        (self.root / "other").hardlink_to(self.path)
        refused()
        self.path.unlink()
        refused()
        self.path.symlink_to("other")
        refused()
        self.path.unlink()
        os.mkfifo(self.path, 0o600)
        refused()

    def test_opt_in(self) -> None:
        here = Path(__file__).resolve().parent
        name = "frico-startup-cpu.service"
        for flag in (
            "--permanent-maintenance",
            "--observe-init",
            "--observe-startup-cpu",
        ):
            dest = self.root / flag
            subprocess.run(
                ["sh", here / "stage.sh", dest, self.path, self.path, flag], check=True
            )
            lib = dest / "usr/libexec/frico/controls"
            unit = dest / "usr/lib/systemd/user" / name
            link = dest / "etc/systemd/user/steamvr.service.wants" / name
            enabled = flag == "--observe-startup-cpu"
            self.assertEqual(unit.exists(), enabled)
            self.assertEqual(link.is_symlink(), enabled)
            self.assertEqual((lib / "startup_panel.py").exists(), enabled)
            self.assertEqual((lib / "startup_cpu.py").exists(), enabled)
            self.assertEqual(
                "from startup_panel import" in (lib / "dashboard.py").read_text(),
                enabled,
            )
            if enabled:
                self.assertEqual(str(link.readlink()), "/usr/lib/systemd/user/" + name)
                self.assertNotIn("steamvr.service", unit.read_text())
                self.assertFalse((dest / "etc/systemd/user/steamvr.service.d").exists())
