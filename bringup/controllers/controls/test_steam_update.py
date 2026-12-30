# SPDX-License-Identifier: MIT
"""Drive the permanent Controls UI with a generated user manager."""

from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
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
import steam_update


class SteamUpdate(unittest.TestCase):
    def setUp(self) -> None:
        stack = ExitStack()
        self.addCleanup(stack.close)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.marker = root / "synchronized"
        stack.enter_context(patch.object(steam_update, "TIME_MARKER", self.marker))
        for name in ("HELPER", "SYSTEMCTL", "UNIT"):
            path = root / getattr(steam_update, name).name
            path.touch(mode=0o700)
            stack.enter_context(patch.object(steam_update, name, path))
        for name in ("getuid", "geteuid"):
            stack.enter_context(patch.object(steam_update.os, name, return_value=1000))
        stack.enter_context(
            patch.object(maintenance, "request_bootloader", side_effect=AssertionError)
        )
        self.manager = stack.enter_context(patch.object(subprocess, "run"))
        self.manager.return_value.returncode = 0
        self.pool = stack.enter_context(ThreadPoolExecutor(1))
        self.ui = MaintenancePanel(self.pool)

    def test_only_with_permanent_unit_and_helper(self) -> None:
        self.assertEqual(
            self.ui.buttons, ("CONTROLLERS", "LENS IPD", "MAINTENANCE", "STEAM UPDATE")
        )
        self.assertNotIn("STEAM UPDATE", panel.Panel(self.pool).buttons)
        for path in (steam_update.UNIT, steam_update.HELPER, steam_update.SYSTEMCTL):
            path.unlink()
            self.ui.home()
            self.assertNotIn("STEAM UPDATE", self.ui.buttons)
            path.touch(mode=0o700)
        with patch.object(steam_update.os, "geteuid", return_value=0):
            self.ui.home()
            self.assertNotIn("STEAM UPDATE", self.ui.buttons)
        self.manager.assert_not_called()

    def test_time_advisory_only_on_entry(self) -> None:
        warning = "NETWORK TIME UNCONFIRMED. UPDATE MAY FAIL."
        self.ui.click("STEAM UPDATE")
        self.assertIn(warning, self.ui.lines)
        self.marker.touch()
        self.assertFalse(self.ui.tick())
        self.assertIn(warning, self.ui.lines)
        self.ui.click("CANCEL")
        self.ui.click("STEAM UPDATE")
        self.assertNotIn(warning, self.ui.lines)
        self.assertIn("SETUP MAY BE INTERRUPTED.", self.ui.lines)
        dashboard.frame(self.ui)
        self.ui.hide()
        with patch.object(Path, "open", side_effect=PermissionError):
            self.ui.click("STEAM UPDATE")
        self.assertIn(warning, self.ui.lines)
        self.ui.click("RESTART STEAM")
        self.finish()
        self.manager.assert_called_once()

    def test_cancel_and_hide(self) -> None:
        for cancel in (lambda: self.ui.click("CANCEL"), self.ui.hide):
            self.ui.click("STEAM UPDATE")
            self.assertEqual(self.ui.buttons, ("CANCEL", "RESTART STEAM"))
            cancel()
            self.ui.click("RESTART STEAM")
            self.assertEqual(self.ui.title, "PICO CONTROLS")
        self.ui.click("STEAM UPDATE")
        self.ui.stopping.set()
        self.ui.click("RESTART STEAM")
        self.manager.assert_not_called()

    def finish(self) -> None:
        job = self.ui.update
        assert job
        job.result(timeout=3)
        self.assertTrue(self.ui.tick())
        self.ui.hide()
        self.assertEqual(self.ui.buttons, ("BACK",))
        dashboard.frame(self.ui)

    def test_missing_at_confirmation(self) -> None:
        self.ui.click("STEAM UPDATE")
        steam_update.UNIT.unlink()
        self.ui.click("RESTART STEAM")
        self.finish()
        self.assertEqual(self.ui.title, "UPDATE UNAVAILABLE")
        self.ui.click("BACK")
        self.assertNotIn("STEAM UPDATE", self.ui.buttons)
        self.manager.assert_not_called()

    def test_failure_and_lost_reply(self) -> None:
        for response, title in (
            (OSError(), "UPDATE UNAVAILABLE"),
            (subprocess.CompletedProcess([], 1), "UPDATE REQUEST UNCERTAIN"),
            (subprocess.CompletedProcess([], -9), "UPDATE REQUEST UNCERTAIN"),
            (subprocess.TimeoutExpired("fake", 120), "UPDATE REQUEST UNCERTAIN"),
        ):
            self.manager.reset_mock()
            self.manager.side_effect = [response]
            self.ui.click("STEAM UPDATE")
            self.ui.click("RESTART STEAM")
            self.finish()
            self.assertEqual(self.ui.title, title)
            if title == "UPDATE REQUEST UNCERTAIN":
                self.assertEqual(self.ui.lines, ["CHECK STEAM. DO NOT RETRY."])
            self.ui.click("BACK")
            self.manager.assert_called_once()

    def test_fresh_click_and_one_worker_across_tab_switch(self) -> None:
        entered, release = Event(), Event()
        render = get_ident()

        def start(
            *args: object, **kwargs: object
        ) -> subprocess.CompletedProcess[bytes]:
            self.assertNotEqual(get_ident(), render)
            entered.set()
            self.assertTrue(release.wait(3))
            return subprocess.CompletedProcess(["fake"], 0, stdout=b"")

        self.manager.side_effect = start
        vr = Mock()
        vr.visible.return_value = vr.active.return_value = True
        vr.paint.side_effect = lambda ui=None: dashboard.frame(ui)

        def click(x: int) -> list[dashboard.MouseEvent]:
            return [(kind, 1, 0, x, 100, 1, 0) for kind in (301, 302)]

        def events() -> Iterator[list[dashboard.MouseEvent]]:
            yield []
            yield click(900) + click(360)
            self.assertEqual(self.ui.title, "RESTART STEAM?")
            yield click(900)
            yield click(360)[:1]
            yield [(304, 1, 0, 0, 0, 0, 0)] + click(360)[1:]
            self.manager.assert_not_called()
            yield click(360) + click(360)
            self.assertTrue(entered.wait(3))
            yield click(360)
            vr.active.return_value = False
            yield []
            self.assertEqual(self.ui.title, "REQUESTING RESTART")
            release.set()
            assert self.ui.update
            self.ui.update.result(timeout=3)
            yield []
            vr.active.return_value = True
            yield []
            self.assertEqual(self.ui.title, "STEAM RESTART REQUESTED")
            self.assertEqual(self.ui.lines, ["CHECK STEAM FOR UPDATE PROGRESS."])
            yield click(100)
            self.assertIn("MAINTENANCE", self.ui.buttons)
            yield [(700, 1, 0, 0, 0, 0, 0)]

        vr.events.side_effect = events()
        with (
            patch.object(dashboard.time, "sleep"),
            patch.object(dashboard.time, "monotonic", side_effect=range(300)),
        ):
            dashboard.interact(vr, self.ui, lambda: False)
        self.manager.assert_called_once_with(
            [
                str(steam_update.SYSTEMCTL),
                "--user",
                "start",
                "frico-steam-update.service",
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=120,
            check=False,
        )
