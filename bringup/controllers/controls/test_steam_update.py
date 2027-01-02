# SPDX-License-Identifier: MIT
"""Drive the permanent Controls UI with a generated user manager."""

from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import os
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
        self.release = root / "os-release"
        self.release.write_text("VERSION_ID=0.3.0\n")
        stack.enter_context(patch.object(steam_update, "RELEASE", self.release))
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

    def provision(self) -> None:
        self.release.write_text('VERSION_ID="0.5.11"\n')
        stack = ExitStack()
        self.addCleanup(stack.close)
        home = self.release.parent / "home/steamos"
        self.complete = home / ".local/share/Steam/.install-complete"
        self.complete.parent.mkdir(parents=True)
        self.complete.touch()
        stack.enter_context(patch.object(steam_update, "HOME", home))
        stack.enter_context(patch.object(steam_update, "MOUNT", home.parent))
        stack.enter_context(
            patch.dict(
                os.environ, {"HOME": str(home), "XDG_RUNTIME_DIR": "/run/user/1000"}
            )
        )
        self.mount = stack.enter_context(
            patch.object(Path, "is_mount", return_value=True)
        )

    @staticmethod
    def show(
        state: str = "failed",
        sub: str = "failed",
        job: str = "",
        updater: str = "inactive",
        result: str = "exit-code",
    ) -> subprocess.CompletedProcess[bytes]:
        text = (
            f"Id=steam.service\nLoadState=loaded\nActiveState={state}\n"
            f"SubState={sub}\nJob={job}\nResult={result}\n\n"
            f"Id=frico-steam-update.service\nLoadState=loaded\nActiveState={updater}\n"
            "SubState=dead\nJob=\nResult=success\n"
        )
        return subprocess.CompletedProcess([], 0, text.encode(), b"")

    def check_page(self) -> None:
        self.ui.click("STEAM UPDATE")
        assert self.ui.checking
        self.ui.checking.result(timeout=3)
        self.assertTrue(self.ui.tick())
        dashboard.frame(self.ui)

    def confirm_start(self) -> None:
        self.ui.click("START STEAM")
        self.ui.click("START STEAM")
        self.ui.hide()
        assert self.ui.starting
        self.ui.starting.result(timeout=3)
        self.assertTrue(self.ui.tick())
        self.ui.hide()
        self.assertEqual(self.ui.buttons, ("BACK",))
        dashboard.frame(self.ui)

    def test_selected_profile_running_preserves_restart(self) -> None:
        self.provision()
        self.manager.side_effect = [
            self.show("active", "running"),
            subprocess.CompletedProcess([], 0),
        ]
        self.check_page()
        self.assertEqual(self.ui.buttons, ("CANCEL", "RESTART STEAM"))
        self.ui.click("RESTART STEAM")
        self.finish()
        self.assertEqual(self.ui.title, "STEAM RESTART REQUESTED")
        self.assertEqual(self.manager.call_args.args[0][-1], steam_update.UNIT.name)

    def test_start_rechecks_and_never_replaces(self) -> None:
        self.provision()
        self.manager.side_effect = [
            self.show(),
            self.show(),
            subprocess.CompletedProcess([], 0),
        ]
        self.check_page()
        self.assertEqual(self.ui.buttons, ("CANCEL", "START STEAM"))
        self.confirm_start()
        self.assertEqual(self.ui.title, "START REQUEST ACCEPTED")
        self.assertEqual(self.manager.call_count, 3)
        self.assertEqual(
            self.manager.call_args.args[0],
            [
                str(steam_update.SYSTEMCTL),
                "--user",
                "--job-mode=fail",
                "start",
                "steam.service",
            ],
        )

    def test_no_start_on_stale_confirmation(self) -> None:
        self.provision()
        for reply, title in (
            (self.show("inactive", "dead"), "START UNAVAILABLE"),
            (self.show("active", "running"), "STEAM BUSY"),
            (self.show("activating", "auto-restart"), "STEAM BUSY"),
            (self.show(job="123"), "STEAM BUSY"),
            (self.show(updater="activating"), "STEAM BUSY"),
            (subprocess.CompletedProcess([], 0, b"incomplete"), "START UNAVAILABLE"),
            (subprocess.TimeoutExpired("show", 5), "START UNAVAILABLE"),
        ):
            self.manager.reset_mock()
            self.manager.side_effect = [self.show(), reply]
            self.check_page()
            self.confirm_start()
            self.assertEqual(self.ui.title, title)
            self.assertEqual(self.manager.call_count, 2)
            self.ui.click("BACK")

    def test_provisioning_and_marker_rechecked(self) -> None:
        self.provision()
        self.manager.return_value = self.show()
        self.mount.return_value = False
        self.assertEqual(steam_update.status(), "unavailable")
        self.mount.return_value = True
        devkit = steam_update.HOME / "devkit-game/devkit-steam"
        devkit.parent.mkdir()
        devkit.touch()
        self.assertEqual(steam_update.status(), "unavailable")
        devkit.unlink()
        self.check_page()
        self.complete.unlink()
        self.confirm_start()
        self.assertEqual(self.ui.title, "START UNAVAILABLE")
        self.complete.symlink_to(self.release)
        self.assertEqual(steam_update.status(), "unavailable")
        self.assertTrue(
            all(c.args[0][2] == "show" for c in self.manager.call_args_list)
        )

    def test_hide_or_cancel_before_start(self) -> None:
        self.provision()
        self.manager.return_value = self.show()
        for cancel in (self.ui.hide, lambda: self.ui.click("CANCEL")):
            self.ui.click("STEAM UPDATE")
            cancel()
            self.assertIsNone(self.ui.checking)
            self.check_page()
            cancel()
            self.ui.click("START STEAM")
            self.assertEqual(self.ui.title, "PICO CONTROLS")
        self.ui.stopping.set()
        self.assertEqual(steam_update.start_failed(self.ui.stopping), "unavailable")
        self.assertTrue(
            all(c.args[0][2] == "show" for c in self.manager.call_args_list)
        )

    def test_request_failures_and_lost_response(self) -> None:
        self.provision()
        fail = subprocess.CompletedProcess([], 1, b"", b"Job for steam.service failed.")
        for response, title in (
            ([fail, self.show(result="start-limit-hit")], "START RATE LIMITED"),
            ([fail, self.show()], "STEAM START FAILED"),
            (
                [subprocess.CompletedProcess([], 1, b"", b"no reply")],
                "START REQUEST UNCERTAIN",
            ),
            ([subprocess.TimeoutExpired("start", 120)], "START REQUEST UNCERTAIN"),
            ([PermissionError()], "START UNAVAILABLE"),
        ):
            self.manager.reset_mock()
            self.manager.side_effect = [self.show(), self.show(), *response]
            self.check_page()
            self.confirm_start()
            self.assertEqual(self.ui.title, title)
            self.assertEqual(
                sum("start" in c.args[0] for c in self.manager.call_args_list), 1
            )
            self.ui.click("BACK")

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
