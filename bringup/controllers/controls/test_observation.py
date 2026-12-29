# SPDX-License-Identifier: MIT
"""Generated Linux tables and a disconnected panel boundary only."""

from __future__ import annotations

import ctypes as c
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

import dashboard


class Observation(unittest.TestCase):
    def setUp(self) -> None:
        self.rows: list[bytes] = []
        self.calls: list[str] = []
        self.api = Mock()
        self.api.VR_InitInternal2.return_value = 1
        self.api.VR_ShutdownInternal.side_effect = lambda: self.calls.append("shutdown")
        self.gpu = Mock()
        self.gpu.panel_close.side_effect = lambda _: self.calls.append("close")
        self.gpu.panel_open_observed_v1.return_value = 42
        self.overlay = (c.c_void_p * 70)()
        self.system = (c.c_void_p * 45)()
        self.compositor = (c.c_void_p * 42)()
        self.system[29], self.system[44], self.system[8] = 101, 102, 103
        self.compositor[40], self.compositor[41], self.overlay[60] = 104, 105, 106
        tables = {
            b"FnTable:IVROverlay_028": self.overlay,
            b"FnTable:IVRSystem_023": self.system,
            b"FnTable:IVRCompositor_028": self.compositor,
        }
        self.api.VR_GetGenericInterface.side_effect = lambda name, _: tables[name]
        h, p = c.c_uint64, c.c_void_p
        for i, args in (
            (48, (h, p, c.c_uint32)),
            (45, (h,)),
            (69, (h,)),
            (67, (c.c_char_p, c.c_char_p, p, p)),
            (22, (h, c.c_float)),
            (50, (h, c.c_uint32, c.c_uint32)),
            (52, (h, p)),
            (3, (h,)),
        ):
            callback = c.CFUNCTYPE(c.c_uint32, *args)(lambda *_: 0)
            self.overlay[i] = c.cast(callback, p)

    def attempt(self, *, enabled: bool = True, broken: bool = False) -> None:
        def write(fd: int, line: bytes) -> int:
            self.assertEqual(fd, 2)
            if broken:
                raise BrokenPipeError
            self.rows.append(line)
            return len(line)

        with (
            patch.object(dashboard, "OBSERVE_INIT", enabled),
            patch.object(dashboard.c, "CDLL", return_value=self.gpu),
            patch.object(dashboard.os, "write", side_effect=write),
            patch.object(dashboard, "interact"),
        ):
            dashboard.session(self.api, Mock())

    def test_success_then_failed_restart(self) -> None:
        self.attempt()
        self.gpu.panel_open_observed_v1.assert_called_once_with(104, 105, 106, 103)
        self.gpu.panel_open.assert_not_called()
        self.assertEqual(self.calls, ["shutdown", "close"])
        self.gpu.panel_open_observed_v1.return_value = None
        with self.assertRaisesRegex(RuntimeError, "Vulkan initialization"):
            self.attempt()
        self.assertEqual(self.calls, ["shutdown", "close", "shutdown"])
        self.assertEqual(
            self.rows,
            [
                b"PICO_INIT_V1 begin\n",
                b"PICO_INIT_V1 compositor=ready\n",
                b"PICO_INIT_V1 end=opened\n",
                b"PICO_INIT_V1 begin\n",
                b"PICO_INIT_V1 compositor=ready\n",
                b"PICO_INIT_V1 end=open-failed\n",
            ],
        )

    def test_default_and_missing_export(self) -> None:
        self.attempt(enabled=False)
        self.assertFalse(self.rows)
        self.gpu.panel_open_observed_v1.assert_not_called()
        del self.gpu.panel_open_observed_v1
        self.attempt()
        self.assertEqual(self.gpu.panel_open.call_count, 2)
        self.assertIn(b"PICO_INIT_V1 observation=unavailable\n", self.rows)

    def test_no_output_method_and_failed_journal(self) -> None:
        self.system[8] = None
        self.attempt(broken=True)
        self.gpu.panel_open_observed_v1.assert_called_once_with(104, 105, 106, None)
        self.assertEqual(self.calls, ["shutdown", "close"])

    def test_missing_interface_and_init(self) -> None:
        self.compositor[40] = None
        with self.assertRaisesRegex(RuntimeError, "missing SteamVR"):
            self.attempt()
        self.assertIn(b"PICO_INIT_V1 compositor=missing-method\n", self.rows)
        self.api.VR_InitInternal2.return_value = 0
        with self.assertRaisesRegex(RuntimeError, "SteamVR unavailable"):
            self.attempt()
        self.assertEqual(self.rows[-1], b"PICO_INIT_V1 end=init-failed\n")
        self.assertEqual(self.calls, ["shutdown"])
        self.gpu.panel_open_observed_v1.assert_not_called()

    def test_explicit_staging_only(self) -> None:
        here = Path(__file__).parent
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / "fake"
            fake.touch()
            for option in ("", "--observe-init", "--permanent-maintenance"):
                root = Path(tmp) / (option or "normal")
                args = ["sh", here / "stage.sh", root, fake, fake]
                subprocess.run([*args, *([option] if option else [])], check=True)
                staged = (root / "usr/libexec/frico/controls/dashboard.py").read_text()
                self.assertIn(f"OBSERVE_INIT = {option == '--observe-init'}", staged)
                unit = "frico-pico-controls.service"
                self.assertEqual(
                    (root / "usr/lib/systemd/user" / unit).read_bytes(),
                    (here / unit).read_bytes(),
                )
