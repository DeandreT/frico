# SPDX-License-Identifier: MIT
"""Generated dashboard inputs only. No SteamVR, device nodes or station."""

from concurrent.futures import Future
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

import dashboard
import panel


class Inline:
    def submit(self, work, *args):
        done = Future()
        done.set_result(work(*args))
        return done


class Controls(unittest.TestCase):
    def setUp(self):
        self.ui = panel.Panel(Inline())
        self.sent = []
        self.answers = []

        def fake(argv, **options):
            self.assertTrue(options["check"])
            self.assertGreater(options["timeout"], 0)
            self.sent.append(argv)
            reply = self.answers.pop(0)
            if isinstance(reply, Exception):
                raise reply
            return subprocess.CompletedProcess(argv, 0, (reply + "\n").encode())

        self.enterContext(patch.object(subprocess, "run", side_effect=fake))

    def press(self, *labels):
        for label in labels:
            self.assertIn(label, self.ui.buttons)
            self.ui.click(label)
            dashboard.frame(self.ui)
            self.ui.tick()
            dashboard.frame(self.ui)

    def test_only_confirmed_unknown_hand(self):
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
            self.assertEqual(self.ui.buttons, ("BACK",))
            self.press("BACK")

    def test_known_or_changed_hands_and_unavailable(self):
        for status in ("away connected", "connected away", "bad", FileNotFoundError()):
            self.answers = ["unknown unknown", status]
            self.press("CONTROLLERS", "PAIR LEFT", "CONFIRM LEFT")
            self.assertEqual(self.ui.buttons, ("BACK",))
            self.press("BACK")
        self.assertTrue(all(op == [panel.STATION, "status"] for op in self.sent))

    def test_uncertain_pair_is_not_success(self):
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

    def test_hidden_confirmation_is_discarded(self):
        self.answers = ["unknown unknown", "64.00"]
        self.press("CONTROLLERS", "PAIR RIGHT")
        self.ui.hide()
        self.ui.click("CONFIRM RIGHT")
        self.press("LENS IPD", "+ 0.5", "REVIEW")
        self.ui.hide()
        self.ui.click("MOVE LENSES")
        self.assertEqual(self.sent, [[panel.STATION, "status"], [panel.LENS]])

    def test_near_limit_and_actual_readback(self):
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

    def test_move_gates_and_errors(self):
        for bad in ("57", "nan", "74.00", "63.00\n64.00", PermissionError()):
            self.answers = [bad]
            self.press("LENS IPD")
            self.assertEqual(self.ui.buttons, ("BACK",))
            self.press("BACK")
        for target in (5799, 6199, 7201):
            self.assertIsNone(panel.move(6300, target, False)[1])
        self.answers = ["65.00", "66.00"]
        self.press("LENS IPD", "+ 0.5", "REVIEW", "MOVE LENSES")
        self.assertIn("NO MOVE", self.ui.lines[0])
        self.assertTrue(all(cmd == [panel.LENS] for cmd in self.sent))
        self.answers = ["63.00", subprocess.CalledProcessError(1, "fake"), "63.20"]
        self.assertEqual(
            panel.move(6300, 6400, False), ("MOVE UNCONFIRMED - CHECK LENSES", 6320)
        )
        self.answers = ["63.00", "59.80", "59.81"]
        self.assertEqual(
            panel.move(6300, 5800, True), ("STOPPED SHORT OF TARGET", 5981)
        )

    def test_dashboard_click_edges(self):
        vr = Mock()
        vr.visible.return_value = vr.active.return_value = True

        def event(kind, x=110, device=0):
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
        self.assertEqual(self.sent, [[panel.STATION, "status"]])

    def test_packed_linux_event(self):
        def poll(handle, buf, size):
            self.assertEqual(size, 60)
            struct.pack_into("<IIfffII", buf, 0, 301, 2, 0, 115, 99, 1, 0)
            return True

        vr = Mock()
        vr.poll.side_effect = poll
        self.assertEqual(next(dashboard.Overlay.events(vr)), (301, 2, 0, 115, 99, 1, 0))
        w, h, data = dashboard.frame()
        self.assertEqual(len(data), w * h * 4)


class Staging(unittest.TestCase):
    def test_user_tab_only(self):
        here = Path(__file__).resolve().parent
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "layer"
            fake = Path(tmp) / "fixture"
            fake.write_bytes(b"generated")
            subprocess.run(["sh", here / "stage.sh", root, fake, fake], check=True)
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
                {"panel.py", "dashboard.py", "libpico_panel.so", "pico-station"},
            )
