# SPDX-License-Identifier: MIT
"""Read a pair of controller model flags in the existing dashboard process."""

from __future__ import annotations

import ctypes as c
import re
import time
from typing import cast

# Only these exact property values can reach the component API. Display fixed
# labels, including the model's own side even when the hands are swapped.
MODELS = {
    b"{monado}pico4_controller_left": "MONADO PICO 4 LEFT",
    b"{monado}pico4_controller_right": "MONADO PICO 4 RIGHT",
    b"{frame_controller}frame_controller_left": "FRAME LEFT",
    b"{frame_controller}frame_controller_right": "FRAME RIGHT",
    b"{indexcontroller}valve_controller_knu_1_0_left": "INDEX LEFT",
    b"{indexcontroller}valve_controller_knu_1_0_right": "INDEX RIGHT",
    b"oculus_cv1_controller_left": "TOUCH LEFT",
    b"oculus_cv1_controller_right": "TOUCH RIGHT",
    b"generic_controller": "GENERIC",
    b"vr_controller_vive_1_5": "VIVE",
    b"locator_one_sided": "LOCATOR",
}


class _Origin(c.Structure):
    _fields_ = [
        ("device", c.c_uint64),
        ("index", c.c_uint32),
        ("component", c.c_char * 128),
    ]


class _Component(c.Structure):
    _fields_ = [("transforms", c.c_float * 24), ("properties", c.c_uint32)]


class _Reader:
    """Optional Linux C tables from OpenVR 2.18.4. Never mix version slots."""

    def __init__(self, api: c.CDLL) -> None:
        def table(name: bytes) -> c._Pointer[c.c_void_p] | None:
            error = c.c_int()
            result = api.VR_GetGenericInterface(b"FnTable:" + name, c.byref(error))
            if error.value or not result:
                return None
            return cast("c._Pointer[c.c_void_p]", result)

        self.system = table(b"IVRSystem_026")
        self.overlay = table(b"IVROverlay_029")
        self.input = table(b"IVRInput_012")
        self.models = table(b"IVRRenderModels_006")
        self.version = "UNKNOWN"
        if self.system and self.system[49]:
            raw = cast(bytes | None, c.CFUNCTYPE(c.c_char_p)(self.system[49])())
            if raw and raw != b"0.0.0" and re.fullmatch(rb"\d{1,3}(\.\d{1,3}){2}", raw):
                self.version = raw.decode("ascii")

    def dashboard(self) -> bool | None:
        if self.overlay and self.overlay[70]:
            return bool(c.CFUNCTYPE(c.c_bool)(self.overlay[70])())
        return None

    def _device(self, hand: bytes) -> tuple[int, int] | None:
        # Only resolve device paths. No action manifest, action sets or input reads.
        api = self.input
        if not api or not api[3] or not api[26]:
            return None
        source = c.CFUNCTYPE(c.c_int, c.c_char_p, c.c_void_p)(api[3])
        origin = c.CFUNCTYPE(c.c_int, c.c_uint64, c.c_void_p, c.c_uint32)(api[26])
        handle, info = c.c_uint64(), _Origin()
        if (
            source(b"/user/hand/" + hand, c.byref(handle))
            or not handle.value
            or origin(handle, c.byref(info), c.sizeof(info))
            or info.device != handle.value
            or not 0 < info.index < 64
        ):
            return None
        return cast(int, info.index), handle.value

    def _hand(self, device: tuple[int, int] | None) -> tuple[str, str]:
        system = self.system
        unknown = "UNKNOWN", "UNKNOWN"
        if not device or not system or not all(system[i] for i in (20, 21, 28)):
            return unknown
        index, handle = device
        if c.CFUNCTYPE(c.c_int, c.c_uint32)(system[20])(index) != 2:
            return unknown  # TrackedDeviceClass_Controller
        if not c.CFUNCTYPE(c.c_bool, c.c_uint32)(system[21])(index):
            return "DISCONNECTED", "UNKNOWN"
        get_string = c.CFUNCTYPE(
            c.c_uint32, c.c_uint32, c.c_int, c.c_void_p, c.c_uint32, c.c_void_p
        )(system[28])
        buf, error = c.create_string_buffer(128), c.c_int()
        c.memset(buf, 255, len(buf))
        # Prop_RenderModelName_String includes the terminating NUL in its size.
        n = get_string(index, 1003, buf, len(buf), c.byref(error))
        if error.value or not 1 < n <= len(buf) or len(buf.value) + 1 != n:
            return unknown
        name = buf.value
        if name not in MODELS:
            return "OTHER", "UNKNOWN"
        label = MODELS[name]
        if not self.models or not self.models[13]:
            return label, "UNKNOWN"
        component = c.CFUNCTYPE(
            c.c_bool, c.c_char_p, c.c_char_p, c.c_uint64, c.c_void_p, c.c_void_p
        )(self.models[13])
        mode, state = c.c_bool(False), _Component()  # bScrollWheelVisible
        if not component(name, b"body", handle, c.byref(mode), c.byref(state)):
            return label, "UNKNOWN"
        return label, "VISIBLE" if state.properties & 2 else "HIDDEN"

    def sample(self) -> list[str]:
        drawing = "UNKNOWN"
        if self.system and self.system[43]:
            drawing = "YES" if c.CFUNCTYPE(c.c_bool)(self.system[43])() else "NO"
        left, right = self._device(b"left"), self._device(b"right")
        if left and right and (left[0] == right[0] or left[1] == right[1]):
            left = right = None
        rows = ["DRAWING CONTROLLERS: " + drawing]
        for side, device in (("LEFT", left), ("RIGHT", right)):
            label, flag = self._hand(device)
            rows.append(f"{side:6} {label:21} BODY FLAG: {flag}")
        return rows


class ModelCheck:
    """Live only on this page. One explicit request can outlast a tab hide."""

    def __init__(self) -> None:
        self.reader: _Reader | None = None
        self.refresh = self.deadline = self.hidden_since = 0.0
        self.hidden: tuple[float, list[str]] | None = None

    def arm(self) -> None:
        self.hidden = None
        self.hidden_since = self.refresh = 0.0
        self.deadline = time.clock_gettime(time.CLOCK_BOOTTIME) + 30

    def update(self, api: c.CDLL, active: bool) -> tuple[str, list[str]] | None:
        now = time.clock_gettime(time.CLOCK_BOOTTIME)
        if self.hidden and now - self.hidden[0] >= 60:
            self.hidden = None
        if self.reader is None:
            self.reader = _Reader(api)
        reader = self.reader
        if not active:
            self.refresh = 0.0
            # Switching tabs also hides our overlay. Require the dashboard
            # itself to stay hidden through the observation.
            if now >= self.deadline or reader.dashboard() is not False:
                self.hidden_since = 0.0
            elif not self.hidden_since:
                self.hidden_since = now
            elif now - self.hidden_since >= 1:
                rows = reader.sample()
                self.deadline = 0.0
                if reader.dashboard() is False:
                    self.hidden = now, rows
            return None

        self.hidden_since = 0.0
        if now < self.refresh:
            return None
        self.refresh = now + 1
        visible = reader.dashboard()
        rows = reader.sample()
        if reader.dashboard() != visible:
            visible = None
        state = {True: "SHOWN", False: "HIDDEN", None: "UNKNOWN"}[visible]
        rows[0] = f"DASHBOARD NOW: {state:10} {rows[0]}"
        if self.hidden:
            taken, saved = self.hidden
            rows += [
                f"HIDDEN {int(now - taken):2} S AGO          {saved[0]}",
                *saved[1:],
            ]
        elif now < self.deadline and visible is not None:
            rows += [
                "HIDE DASHBOARD WITHIN 30 S: LEFT MENU OR RIGHT HOME.",
                "NO HANDS: VOLUME DOWN. WAIT 3 S THEN REOPEN CONTROLS.",
            ]
        else:
            rows += ["HIDDEN SAMPLE UNAVAILABLE."]
        rows.append("THESE FLAGS CANNOT CONFIRM WHAT YOU SEE.")
        return "MODELS   STEAMVR " + reader.version, rows
