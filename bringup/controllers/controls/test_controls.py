# SPDX-License-Identifier: MIT
"""Generated dashboard inputs only. No SteamVR, device nodes or station."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
import ctypes as c
from pathlib import Path
import struct
import subprocess
import tempfile
from threading import Event
import unittest
from unittest.mock import Mock, patch

import dashboard
import panel


class Controls(unittest.TestCase):
    def setUp(self) -> None:
        pool = ThreadPoolExecutor(1)
        self.ui = panel.Panel(pool)
        self.sent: list[list[str]] = []
        self.answers: list[str | Exception] = []

        def fake(
            argv: list[str], *, check: bool, timeout: int, **options: object
        ) -> subprocess.CompletedProcess[bytes]:
            self.assertTrue(check)
            self.assertGreater(timeout, 0)
            self.sent.append(argv)
            reply = self.answers.pop(0)
            if isinstance(reply, Exception):
                raise reply
            return subprocess.CompletedProcess(argv, 0, (reply + "\n").encode())

        tools = patch.object(subprocess, "run", side_effect=fake)
        tools.start()
        self.addCleanup(tools.stop)
        self.addCleanup(pool.shutdown)

    def press(self, *labels: str) -> None:
        for label in labels:
            self.assertIn(label, self.ui.buttons)
            self.ui.click(label)
            dashboard.frame(self.ui)
            if self.ui.job:
                self.ui.job.result(timeout=3)
            self.ui.tick()
            dashboard.frame(self.ui)

    def test_only_confirmed_unknown_hand(self) -> None:
        for hand, states in (("LEFT", "unknown connected"), ("RIGHT", "away unknown")):
            self.sent.clear()
            self.answers = [states, states, "paired", "connected connected"]
            self.press("CONTROLLERS", "PAIR " + hand)
            self.assertIn("ERASE", self.ui.lines[1])
            self.ui.click("CONFIRM " + ("LEFT" if hand == "RIGHT" else "RIGHT"))
            self.assertEqual(self.sent, [[panel.STATION, "status"]])
            self.press("CONFIRM " + hand)
            self.assertEqual(
                self.sent,
                [
                    [panel.STATION, op]
                    for op in ("status", "status", hand.lower(), "status")
                ],
            )
            self.assertIn("REPORTED PAIRED", self.ui.lines[0])
            self.assertEqual(self.ui.buttons, ("BACK", "MODEL CHECK"))
            self.press("BACK")

    def test_known_or_changed_hands_and_unavailable(self) -> None:
        for status in ("away connected", "connected away", "bad", FileNotFoundError()):
            self.answers = ["unknown unknown", status]
            self.press("CONTROLLERS", "PAIR LEFT", "CONFIRM LEFT")
            self.assertEqual(self.ui.buttons, ("BACK", "MODEL CHECK"))
            self.press("BACK")
        self.assertTrue(all(op == [panel.STATION, "status"] for op in self.sent))

    def test_uncertain_pair_is_not_success(self) -> None:
        for reply in (
            "stop-failed",
            "paired right",
            "timeout",
            "refused",
            subprocess.TimeoutExpired("fake", 110),
        ):
            self.answers = ["unknown away", "unknown away", reply, "unknown away"]
            self.press("CONTROLLERS", "PAIR LEFT", "CONFIRM LEFT")
            self.assertNotIn("REPORTED PAIRED", self.ui.lines[0])
            self.press("BACK")

    def test_hidden_confirmation_is_discarded(self) -> None:
        self.answers = ["unknown unknown", "64.00"]
        self.press("CONTROLLERS", "PAIR RIGHT")
        self.ui.hide()
        self.ui.click("CONFIRM RIGHT")
        self.press("LENS IPD", "+ 0.5", "REVIEW")
        self.ui.hide()
        self.ui.click("MOVE LENSES")
        self.assertEqual(self.sent, [[panel.STATION, "status"], [panel.LENS]])

    def test_near_limit_and_actual_readback(self) -> None:
        self.answers = ["62.00", "62.00", "61.49", "61.47"]
        self.press("LENS IPD", "- 0.5", "REVIEW")
        self.assertIn("NOSE", self.ui.lines[0])
        self.ui.click("MOVE LENSES")
        self.press("ACCEPT RISK")
        self.assertEqual(self.sent, [[panel.LENS]])
        self.press("MOVE LENSES")
        self.assertEqual(
            self.sent,
            [[panel.LENS], [panel.LENS], [panel.LENS, "set", "61.50"], [panel.LENS]],
        )
        self.assertEqual(self.ui.lines[-1], "READBACK: 61.47 MM")

    def test_fresh_jitter_keeps_confirmed_target_and_readback(self) -> None:
        for current in ("63.98", "64.02"):
            self.sent.clear()
            self.answers = ["64.00", current, "64.50", "64.49"]
            self.press("LENS IPD", "+ 0.5", "REVIEW", "MOVE LENSES")
            self.assertEqual(
                self.sent,
                [
                    [panel.LENS],
                    [panel.LENS],
                    [panel.LENS, "set", "64.50"],
                    [panel.LENS],
                ],
            )
            self.assertEqual(self.ui.lines[-1], "READBACK: 64.49 MM")
            self.press("BACK")

    def test_changed_or_missing_preflight_never_retries(self) -> None:
        for before, current, target in (
            (6400, "64.03", 6450),
            (6400, "63.97", 6350),
            (6200, "61.99", 6250),
            (6199, "62.00", 6249),
            (5801, "58.00", 5800),
            (7199, "72.01", 7200),
        ):
            self.answers = [current]
            self.assertEqual(
                panel.move(before, target, True, Event())[0],
                "READING CHANGED - NO MOVE",
            )
        for failure in ("invalid", subprocess.TimeoutExpired("fake", 4)):
            self.answers = ["64.00", failure]
            self.press("LENS IPD", "+ 0.5", "REVIEW", "MOVE LENSES")
            self.assertEqual(self.ui.lines[0], "READING UNAVAILABLE - NO MOVE")
            self.assertEqual(self.ui.lines[-1], "READBACK: UNAVAILABLE")
            self.press("BACK")
        self.answers = ["64.00"]
        with patch.object(panel.time, "clock_gettime", side_effect=[10, 14]):
            self.assertEqual(
                panel.move(6400, 6450, False, Event()),
                ("READING UNAVAILABLE - NO MOVE", None),
            )
        self.assertEqual(self.sent, [[panel.LENS]] * 11)

    def test_move_gates_and_errors(self) -> None:
        for bad in ("57", "nan", "74.00", "63.00\n64.00", PermissionError()):
            self.answers = [bad]
            self.press("LENS IPD")
            self.assertEqual(self.ui.buttons, ("BACK",))
            self.press("BACK")
        for target in (5799, 6199, 7201):
            self.assertIsNone(panel.move(6300, target, False, Event())[1])
        self.answers = ["65.00", "66.00"]
        self.press("LENS IPD", "+ 0.5", "REVIEW", "MOVE LENSES")
        self.assertIn("NO MOVE", self.ui.lines[0])
        self.assertTrue(all(cmd == [panel.LENS] for cmd in self.sent))
        self.answers = ["63.00", subprocess.CalledProcessError(1, "fake"), "63.20"]
        self.assertEqual(
            panel.move(6300, 6400, False, Event()),
            ("MOVE UNCONFIRMED - CHECK LENSES", 6320),
        )
        self.answers = ["63.00", "59.80", "59.81"]
        self.assertEqual(
            panel.move(6300, 5800, True, Event()), ("STOPPED SHORT OF TARGET", 5981)
        )

    def test_dashboard_click_edges(self) -> None:
        vr = Mock()
        vr.visible.return_value = vr.active.return_value = True

        def event(kind: int, x: int = 110, device: int = 0) -> dashboard.MouseEvent:
            return (kind, device, 0, x, 100, 1, 0)

        batches = [
            [],
            [event(302)],
            [event(301), event(302, device=1)],
            [event(301), event(302, 390)],
            [event(301), event(302)],
            [],
            [event(700)],
        ]
        self.answers = ["connected away"]
        vr.events.side_effect = lambda: batches.pop(0)
        with (
            patch.object(dashboard.time, "sleep"),
            patch.object(dashboard.time, "monotonic", side_effect=range(100)),
        ):
            dashboard.interact(vr, self.ui, lambda: False)
        if self.ui.job:
            self.ui.job.result(timeout=3)
        self.assertEqual(self.sent, [[panel.STATION, "status"]])

    def test_focus_edges_disarm_ordinary_press(self) -> None:
        vr = Mock()
        vr.visible.return_value = vr.active.return_value = True
        down: dashboard.MouseEvent = (301, 1, 0, 110, 100, 1, 0)
        up: dashboard.MouseEvent = (302, 1, 0, 110, 100, 1, 0)
        leave: dashboard.MouseEvent = (304, 1, 0, 0, 0, 0, 0)
        enter: dashboard.MouseEvent = (303, 1, 0, 0, 0, 0, 0)

        def batches() -> Iterator[list[dashboard.MouseEvent]]:
            yield []
            yield [down, leave, up]
            self.assertEqual(self.ui.title, "PICO CONTROLS")
            yield [down]
            yield [enter, up]
            self.assertEqual(self.ui.title, "PICO CONTROLS")
            yield [down, leave, enter, up]
            self.assertEqual(self.ui.title, "PICO CONTROLS")
            yield [down, (302, 1, 0, 110, 100, 1, 1)]
            self.assertEqual(self.ui.title, "PICO CONTROLS")
            yield [down, up]
            self.assertNotEqual(self.ui.title, "PICO CONTROLS")
            yield [(700, 0, 0, 0, 0, 0, 0)]

        self.answers = ["connected away"]
        vr.events.side_effect = batches()
        with (
            patch.object(dashboard.time, "sleep"),
            patch.object(dashboard.time, "monotonic", side_effect=range(100)),
        ):
            dashboard.interact(vr, self.ui, lambda: False)
        if self.ui.job:
            self.ui.job.result(timeout=3)
        self.assertEqual(self.sent, [[panel.STATION, "status"]])

    def test_packed_linux_event(self) -> None:
        def poll(handle: int, buf: c.Array[c.c_char], size: int) -> bool:
            self.assertEqual(size, 60)
            struct.pack_into("<IIfffII", buf, 0, 301, 2, 0, 115, 99, 1, 0)
            return True

        vr = Mock()
        vr.poll_system.return_value = False
        vr.poll.side_effect = poll
        self.assertEqual(next(dashboard.Overlay.events(vr)), (301, 2, 0, 115, 99, 1, 0))
        w, h, data = dashboard.frame()
        self.assertEqual(len(data), w * h * 4)

    def test_quit_releases_graphics_before_waiting_for_helper(self) -> None:
        order: list[str] = []
        launched, released, stop = Event(), Event(), Event()
        api, vr = Mock(), Mock()
        api.VR_ShutdownInternal.side_effect = lambda: order.append("shutdown")
        vr.acknowledge.side_effect = lambda: order.append("ack")
        vr.destroy.side_effect = lambda _: order.append("destroy")
        vr.visible.return_value = False

        def quit_event(buf: c.Array[c.c_char], size: int) -> bool:
            self.assertTrue(launched.wait(3))
            struct.pack_into("<I", buf, 0, 700)
            return True

        def close(_context: object) -> None:
            order.append("close")
            released.set()

        def tool(_tool: str, *args: str, timeout: int) -> str:
            if args:
                order.append("set")
                launched.set()
                if not released.wait(3):
                    order.append("waited before release")
                return "64.00"
            if launched.is_set():
                order.append("readback")
                return "64.00"
            return "63.00"

        vr.poll_system.side_effect = quit_event
        vr.gpu.panel_close.side_effect = close
        interact = dashboard.interact

        def pending(
            overlay: dashboard.Overlay, ui: panel.Panel, stopped: Callable[[], bool]
        ) -> None:
            ui.start("MOVING LENSES", [], lambda: panel.move(6300, 6400, False, stop))
            interact(overlay, ui, stopped)

        events = dashboard.Overlay.events
        vr.events.side_effect = lambda: events(vr)
        with (
            patch.object(dashboard, "Overlay", return_value=vr),
            patch.object(dashboard, "interact", side_effect=pending),
            patch.object(panel, "call", side_effect=tool),
        ):
            dashboard.run(api, stop)
        self.assertTrue(stop.is_set())
        self.assertEqual(
            order, ["set", "ack", "destroy", "destroy", "shutdown", "close", "readback"]
        )
        vr.poll.assert_not_called()

    def test_stop_during_preflight_blocks_dispatch(self) -> None:
        stop = Event()
        stop.set()
        self.answers = ["unknown unknown", "63.00"]
        self.assertEqual(panel.pair("left", stop)[0], "CANCELLED")
        self.assertEqual(
            panel.move(6300, 6400, False, stop)[0], "CONTROLS STOPPING - NO MOVE"
        )
        self.assertEqual(self.sent, [[panel.STATION, "status"], [panel.LENS]])


class Staging(unittest.TestCase):
    def test_user_tab_only(self) -> None:
        here = Path(__file__).resolve().parent
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "layer"
            fake = Path(tmp) / "fixture"
            fake.write_bytes(b"generated")
            subprocess.run(["sh", here / "stage.sh", root, fake, fake], check=True)
            self.assertFalse(
                (root / "usr/libexec/frico/controls/setup_report.py").exists()
            )
            unit = "frico-pico-controls.service"
            link = root / "etc/systemd/user/steamvr.service.wants" / unit
            self.assertEqual(str(link.readlink()), "/usr/lib/systemd/user/" + unit)
            service = (root / "usr/lib/systemd/user" / unit).read_text()
            self.assertIn("ConditionUser=steamos", service)
            self.assertIn("Requisite=steamvr.service", service)
            self.assertFalse((root / "etc/systemd/system").exists())
            self.assertFalse((root / "usr/lib/frico/pico-station").exists())
            self.assertEqual(
                {p.name for p in (root / "usr/libexec/frico/controls").iterdir()},
                {
                    "panel.py",
                    "dashboard.py",
                    "model_check.py",
                    "libpico_panel.so",
                    "pico-station",
                },
            )
