# SPDX-License-Identifier: MIT
"""Generated overlay events with a disconnected request worker."""

from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import subprocess
import tempfile
from threading import Event, get_ident
import unittest
from unittest.mock import Mock, patch

import dashboard
import maintenance
from maintenance_panel import MaintenancePanel
import panel


class Restart(unittest.TestCase):
    def setUp(self) -> None:
        self.pool = ThreadPoolExecutor(1)
        self.ui = MaintenancePanel(self.pool)
        self.render = get_ident()
        self.entered, self.proceed = Event(), Event()
        self.proceed.set()
        self.answers: list[bool] = []
        self.result = maintenance.Result("accepted", "bootloader")
        for target, name in ((maintenance.c, "CDLL"), (panel, "call")):
            guard = patch.object(target, name, side_effect=AssertionError("live I/O"))
            guard.start()
            self.addCleanup(guard.stop)
        backend = patch.object(maintenance, "request_bootloader", side_effect=self.fake)
        self.backend = backend.start()
        self.addCleanup(backend.stop)
        self.addCleanup(self.pool.shutdown)
        self.addCleanup(self.ui.stopping.set)

    def fake(
        self, *, confirm: Callable[[], bool], cancelled: Event
    ) -> maintenance.Result:
        self.assertNotEqual(get_ident(), self.render)
        self.entered.set()
        self.assertTrue(self.proceed.wait(3))
        self.answers.append(confirm())
        if not self.answers[-1] or cancelled.is_set():
            return maintenance.Result("cancelled")
        return self.result

    def start(self) -> None:
        self.ui.click("MAINTENANCE")
        self.ui.click("RESTART TO FASTBOOT")
        self.assertTrue(self.entered.wait(3))

    def prompt(self) -> None:
        self.start()
        self.assertTrue(self.ui.decision.waiting.wait(3))
        self.assertTrue(self.ui.tick())
        self.assertEqual(self.ui.buttons, ("CANCEL", "YES, RESTART"))

    def finish(self) -> None:
        assert self.ui.request
        self.ui.request.result(timeout=3)
        self.assertTrue(self.ui.tick())
        dashboard.frame(self.ui)

    def test_close_during_preflight(self) -> None:
        self.proceed.clear()
        self.start()
        self.ui.click("YES, RESTART")
        self.ui.hide()
        self.proceed.set()
        self.finish()
        self.assertEqual(self.answers, [False])
        self.assertEqual(self.ui.title, "PICO CONTROLS")

    def test_cancel(self) -> None:
        self.prompt()
        self.ui.click("CANCEL")
        self.ui.click("YES, RESTART")
        self.finish()
        self.assertEqual(self.answers, [False])
        self.assertIn("MAINTENANCE", self.ui.buttons)

    def test_exit_wakes_waiter(self) -> None:
        self.prompt()
        self.ui.stopping.set()
        self.finish()
        self.assertEqual(self.answers, [False])

    def test_results(self) -> None:
        for status in (
            "busy",
            "blocked",
            "unavailable",
            "setter-refused",
            "setter-uncertain",
            "stopped",
            "reboot-refused",
            "reboot-uncertain",
        ):
            for choice, word in (
                ("empty", "LAST CHECK"),
                ("bootloader", "PENDING"),
                ("other", "ANOTHER"),
                ("unknown", "UNKNOWN"),
            ):
                self.ui._result(maintenance.Result(status, choice))
                self.assertNotIn("ACCEPTED", self.ui.title)
                if status not in ("busy", "blocked", "unavailable"):
                    self.assertIn(word, self.ui.lines[1])
                dashboard.frame(self.ui)

    def test_pending_after_refusal(self) -> None:
        self.result = maintenance.Result("reboot-refused", "bootloader")
        self.prompt()
        self.ui.click("YES, RESTART")
        self.finish()
        self.ui.hide()
        self.assertIn("REFUSED", self.ui.title)
        self.assertIn("LATER", self.ui.lines[2])
        self.ui.click("BACK")
        self.assertEqual(self.ui.buttons, ("CONTROLLERS", "LENS IPD"))

    def drive(self, dismissal: int = 0) -> None:
        vr = Mock()
        vr.visible.return_value = vr.active.return_value = True
        vr.paint.side_effect = lambda ui=None: dashboard.frame(ui)

        def click(x: int) -> list[dashboard.MouseEvent]:
            return [(kind, 1, 0, x, 100, 1, 0) for kind in (301, 302)]

        def batches() -> Iterator[list[dashboard.MouseEvent]]:
            yield []
            yield click(625) + click(360)
            self.backend.assert_not_called()
            yield click(360) + click(900)
            self.assertTrue(self.ui.decision.waiting.wait(3))
            # The first tick after preflight may have happened before the worker.
            yield []
            yield []
            self.assertFalse(self.answers)
            self.assertIn("YES, RESTART", self.ui.buttons)
            yield click(360) + click(900)[1:]
            self.assertFalse(self.answers)
            request = self.ui.request
            assert request
            if dismissal:
                if dismissal == -1:
                    vr.visible.return_value = False
                    yield []
                    yield []
                else:
                    yield [(dismissal, 1, 0, 0, 0, 0, 0)] + click(900)
            else:
                # Focus can leave and return between two dashboard frames.
                leave: dashboard.MouseEvent = (304, 1, 0, 0, 0, 0, 0)
                enter: dashboard.MouseEvent = (303, 1, 0, 0, 0, 0, 0)
                down, up = click(900)
                yield [down]
                yield [leave, enter, up]
                self.assertFalse(self.ui.confirmed)
                self.assertIn("YES, RESTART", self.ui.buttons)
                yield click(900) + click(900)
            request.result(timeout=3)
            yield []
            yield []
            yield [(700, 1, 0, 0, 0, 0, 0)]

        events = batches()
        vr.events.side_effect = lambda: next(events)
        with (
            patch.object(dashboard.time, "sleep"),
            patch.object(dashboard.time, "monotonic", side_effect=range(200)),
        ):
            dashboard.interact(vr, self.ui, lambda: False)
        self.backend.assert_called_once()
        self.assertEqual(self.answers, [not dismissal])

    def test_accepted_once(self) -> None:
        self.drive()
        self.assertEqual(self.ui.title, "REQUEST ACCEPTED")
        self.assertIn("NOT CONFIRMED", self.ui.lines[0])

    def test_hidden(self) -> None:
        self.drive(501)

    def test_deactivated(self) -> None:
        self.drive(503)

    def test_tab_switch(self) -> None:
        self.drive(-1)


class Packaging(unittest.TestCase):
    def test_opt_in(self) -> None:
        here = Path(__file__).resolve().parent
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / "fixture"
            fake.write_bytes(b"generated")
            root = Path(tmp) / "layer"
            args = ["sh", here / "stage.sh", root, fake, fake]
            self.assertNotEqual(
                subprocess.run([*args, "--unknown"], check=False).returncode, 0
            )
            self.assertFalse(root.exists())
            subprocess.run([*args, "--permanent-maintenance"], check=True)
            dest = root / "usr/libexec/frico/controls"
            for name in (
                "maintenance.py",
                "maintenance_panel.py",
                "wifi_panel.py",
                "wifi.py",
                "steam_update.py",
                "setup_report.py",
                "panel.py",
                "model_check.py",
            ):
                self.assertEqual((dest / name).read_bytes(), (here / name).read_bytes())
            unit = "frico-pico-controls.service"
            self.assertEqual(
                (root / "usr/lib/systemd/user" / unit).read_bytes(),
                (here / unit).read_bytes(),
            )
            self.assertIn(
                "from wifi_panel import WifiPanel as Panel",
                (dest / "dashboard.py").read_text(),
            )
