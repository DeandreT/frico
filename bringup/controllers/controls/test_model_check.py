# SPDX-License-Identifier: MIT
"""Generated OpenVR tables and dashboard events. No runtime or hardware."""

from __future__ import annotations

from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
import ctypes as c
import struct
import unittest
from unittest.mock import Mock, patch

import dashboard
import model_check
import panel

LEFT, RIGHT = 2**40 + 1, 2**40 + 2
PICO = b"{monado}pico4_controller_"


class Runtime:
    def __init__(self) -> None:
        self.api = Mock()
        self.version = c.create_string_buffer(b"2.19.5", 64)
        self.dashboard = True
        self.drawing = True
        self.indices = {LEFT: 7, RIGHT: 3}
        self.names = {7: PICO + b"left", 3: PICO + b"right"}
        self.flags = {LEFT: 3, RIGHT: 1}
        self.connected = {7, 3}
        self.components: list[tuple[bytes, bytes, int, bool]] = []
        self.system = (c.c_void_p * 50)()
        self.overlay = (c.c_void_p * 71)()
        self.input = (c.c_void_p * 27)()
        self.models = (c.c_void_p * 14)()
        self.tables = {
            b"FnTable:IVRSystem_026": self.system,
            b"FnTable:IVROverlay_029": self.overlay,
            b"FnTable:IVRInput_012": self.input,
            b"FnTable:IVRRenderModels_006": self.models,
        }
        self.api.VR_GetGenericInterface.side_effect = lambda key, _: self.tables.get(
            key
        )
        p, u, h, s = c.c_void_p, c.c_uint32, c.c_uint64, c.c_char_p

        def source(path: bytes, out: int) -> int:
            h.from_address(out).value = {
                b"/user/hand/left": LEFT,
                b"/user/hand/right": RIGHT,
            }.get(path, 0)
            return 0

        def origin(handle: int, out: int, size: int) -> int:
            if size != 144:
                return 1
            c.memmove(out, struct.pack("<QI", handle, self.indices[handle]), 12)
            return 0

        def prop(index: int, key: int, out: int, size: int, error: int) -> int:
            name = self.names[index] + b"\0"
            c.c_int.from_address(error).value = int(key != 1003 or len(name) > size)
            c.memmove(out, name, min(len(name), size))
            return len(name)

        def state(name: bytes, body: bytes, handle: int, mode: int, out: int) -> bool:
            scroll = c.c_bool.from_address(mode).value
            self.components.append((name, body, handle, scroll))
            u.from_address(out + 96).value = self.flags.get(handle, 2)
            return handle in self.flags

        self.input[3] = c.cast(c.CFUNCTYPE(c.c_int, s, p)(source), p)
        self.input[26] = c.cast(c.CFUNCTYPE(c.c_int, h, p, u)(origin), p)
        self.system[20] = c.cast(c.CFUNCTYPE(c.c_int, u)(lambda _: 2), p)
        self.system[21] = c.cast(
            c.CFUNCTYPE(c.c_bool, u)(self.connected.__contains__), p
        )
        self.system[28] = c.cast(c.CFUNCTYPE(u, u, c.c_int, p, u, p)(prop), p)
        self.system[43] = c.cast(c.CFUNCTYPE(c.c_bool)(lambda: self.drawing), p)
        self.system[49] = c.cast(c.CFUNCTYPE(p)(lambda: c.addressof(self.version)), p)
        self.models[13] = c.cast(c.CFUNCTYPE(c.c_bool, s, s, h, p, p)(state), p)
        self.overlay[70] = c.cast(c.CFUNCTYPE(c.c_bool)(lambda: self.dashboard), p)


class ModelCheck(unittest.TestCase):
    def setUp(self) -> None:
        self.vr = Runtime()
        self.check = model_check.ModelCheck()
        timer = patch.object(model_check.time, "clock_gettime", return_value=10.0)
        self.clock = timer.start()
        self.addCleanup(timer.stop)

    def read(self, now: float) -> str:
        self.clock.return_value = now
        report = self.check.update(self.vr.api, True)
        assert report
        return "\n".join([report[0], *report[1]])

    def inactive(self, *times: float) -> None:
        for now in times:
            self.clock.return_value = now
            self.assertIsNone(self.check.update(self.vr.api, False))

    def test_actual_selection_per_hand_and_failed_component(self) -> None:
        self.vr.names = {7: PICO + b"right", 3: PICO + b"left"}
        text = self.read(10)
        self.assertIn("STEAMVR 2.19.5", text)
        self.assertRegex(text, "LEFT +MONADO PICO 4 RIGHT +BODY FLAG: VISIBLE")
        self.assertRegex(text, "RIGHT +MONADO PICO 4 LEFT +BODY FLAG: HIDDEN")
        self.assertEqual(
            self.vr.components,
            [
                (PICO + b"right", b"body", LEFT, False),
                (PICO + b"left", b"body", RIGHT, False),
            ],
        )
        del self.vr.flags[LEFT]
        self.vr.connected.remove(3)
        text = self.read(11)
        self.assertRegex(text, "MONADO PICO 4 RIGHT +BODY FLAG: UNKNOWN")
        self.assertRegex(text, "RIGHT +DISCONNECTED +BODY FLAG: UNKNOWN")

    def test_invalid_identity_and_untrusted_strings(self) -> None:
        self.vr.version.value = b"2.19.5 arbitrary text"
        self.vr.names = {7: b"/private/device\xfe", 3: PICO + b"right\0extra"}
        text = self.read(10)
        self.assertIn("STEAMVR UNKNOWN", text)
        self.assertRegex(text, "LEFT +OTHER +BODY FLAG: UNKNOWN")
        self.assertRegex(text, "RIGHT +UNKNOWN +BODY FLAG: UNKNOWN")
        self.vr.names[7] = b"x" * 130
        self.vr.indices[RIGHT] = 0xFFFFFFFF
        self.assertEqual(self.read(11).count("BODY FLAG: UNKNOWN"), 2)
        self.vr.indices[RIGHT] = 7
        self.vr.names[7] = PICO + b"left"
        self.assertNotIn("MONADO", self.read(12))
        self.assertFalse(self.vr.components)

    def test_partial_interfaces_do_not_turn_unknown_into_no(self) -> None:
        self.vr.system[43] = None
        self.vr.overlay[70] = None
        del self.vr.tables[b"FnTable:IVRRenderModels_006"]
        text = self.read(10)
        self.assertIn("DASHBOARD NOW: UNKNOWN", text)
        self.assertIn("DRAWING CONTROLLERS: UNKNOWN", text)
        self.assertRegex(text, "MONADO PICO 4 LEFT +BODY FLAG: UNKNOWN")
        self.check.arm()
        self.inactive(11, 13)
        self.assertIn("HIDDEN SAMPLE UNAVAILABLE", self.read(14))
        self.check = model_check.ModelCheck()
        self.vr.tables.clear()
        self.assertEqual(self.read(15).count("BODY FLAG: UNKNOWN"), 2)

    def test_hidden_requires_request_and_stable_dashboard_and_expires(self) -> None:
        self.vr.dashboard = False
        self.inactive(10, 12)
        self.check.arm()
        self.vr.dashboard = True  # Tab switch only.
        self.inactive(13, 15)
        self.vr.dashboard = False
        self.inactive(16, 16.5)
        self.assertFalse(self.vr.components)
        self.vr.drawing = False
        self.inactive(17, 18, 19)
        self.assertEqual(len(self.vr.components), 2)
        self.vr.dashboard = self.vr.drawing = True
        self.vr.names[7] = b"locator_one_sided"
        text = self.read(20)
        self.assertRegex(text, "DASHBOARD NOW: SHOWN +DRAWING CONTROLLERS: YES")
        self.assertRegex(text, "HIDDEN +3 S AGO +DRAWING CONTROLLERS: NO")
        self.assertIn("LOCATOR", text)
        self.assertIn("MONADO PICO 4 LEFT", text)
        self.assertIn("HIDDEN SAMPLE UNAVAILABLE", self.read(77))
        self.check.arm()
        self.vr.dashboard = False
        self.inactive(106.5, 108)
        self.assertIsNone(self.check.hidden)

    def test_transition_during_read_discards_sample(self) -> None:
        self.check.arm()
        with patch.object(
            model_check._Reader, "dashboard", side_effect=[False, False, True]
        ):
            self.inactive(11, 13)
        self.assertIn("HIDDEN SAMPLE UNAVAILABLE", self.read(14))

    def test_dashboard_opt_in_refresh_and_back(self) -> None:
        with (
            ThreadPoolExecutor(1) as pool,
            patch.object(panel, "hands", return_value=None),
        ):
            ui = panel.Panel(pool)
            ui.click("CONTROLLERS")
            assert ui.job
            ui.job.result(timeout=3)
            ui.tick()
        vr = Mock(api=self.vr.api)
        vr.visible.return_value = vr.active.return_value = True
        vr.paint.side_effect = dashboard.frame

        def click(x: int) -> list[dashboard.MouseEvent]:
            return [(kind, 1, 0, x, 100, 1, 0) for kind in (301, 302)]

        def batches() -> Iterator[list[dashboard.MouseEvent]]:
            yield []
            self.vr.api.VR_GetGenericInterface.assert_not_called()
            yield click(920)
            self.assertIn("STEAMVR", ui.title)
            yield click(400)
            self.assertIn("HIDE DASHBOARD", ui.lines[3])
            vr.visible.return_value = self.vr.dashboard = False
            yield [(501, 0, 0, 0, 0, 0, 0)]
            self.clock.return_value = 11
            yield []
            self.clock.return_value = 13
            yield []
            self.clock.return_value = 15
            vr.visible.return_value = self.vr.dashboard = True
            yield []
            yield []
            self.assertIn("S AGO", ui.lines[3])
            yield click(100)[:1]
            self.clock.return_value = 16
            yield []
            yield click(100)[1:]
            self.assertIsNone(ui.models)
            self.assertEqual(ui.title, "PICO CONTROLS")
            yield [(700, 0, 0, 0, 0, 0, 0)]

        vr.events.side_effect = batches()
        with (
            patch.object(dashboard.time, "sleep"),
            patch.object(dashboard.time, "monotonic", side_effect=range(100)),
        ):
            dashboard.interact(vr, ui, lambda: False)
