# SPDX-License-Identifier: MIT
"""Exercise the graphics protocol without invoking either guest executable."""

from __future__ import annotations

import importlib.util
import io
import json
from pathlib import Path
import sys
from typing import Any, cast
import unittest

from frico_vm._fex_stereo_evidence import evaluate
from frico_vm.guest_fex_openxr_stereo import BRIDGE, StereoInitrd
from frico_vm.guest_gamescope import SmokeError


def render_report() -> dict[str, Any]:
    driver = Path(__file__).resolve().parents[2] / "xr/driver"
    spec = importlib.util.spec_from_file_location(
        "stereo_fixture", driver / "tests/test_stereo_frame.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(driver))
    try:
        spec.loader.exec_module(module)
        return cast(dict[str, Any], module._sample_render_report())
    finally:
        sys.path.pop(0)


class StereoEvidence(unittest.TestCase):
    def setUp(self) -> None:
        self.render = render_report()
        self.control: dict[str, object] = {
            "tool": "frico-xr-stereo-frame",
            "mode": "render",
            "session_mode": "vulkan_graphics_stereo",
            "loader_ok": True,
            "vulkan_loader_ok": False,
            "error_detail": "failed loading libvulkan.so.1",
            "create_instance_result": None,
            "create_session_result": None,
            "create_swapchain_result": None,
            "vk_create_instance_result": None,
            "vk_create_device_result": None,
            "extension_count": 0,
            "session_lifecycle_ok": False,
            "frames": [],
            "swapchains_created": 0,
            "frame_attempts_recorded": 0,
            "rendered_frames_submitted": 0,
        }
        self.maps = []
        for i, (left, right) in enumerate(((0, 0), (2, 0), (2, 2), (2, 2))):
            objects = "ipc:00:19:2:8192" + "".join(
                f",mem:00:01:{n}:307200" for n in range(100, 100 + left + right)
            )
            self.maps.append(
                f"SX maps {i} 20 {left} {right} 320 240 320 240 18 {objects} {objects}"
            )

    def console(self) -> bytes:
        return "\r\n".join(
            [
                "FRICO_KERNEL=7.2.0-pico4",
                "FRICO_NO_NETWORK_OR_GPU=yes",
                "FRICO_UDMABUF_NODE=0:992:660",
                "SX withheld 1 " + json.dumps(self.control),
                "SX ENOEXEC healthy 18 19",
                *self.maps,
                "SX render 0 " + json.dumps(self.render),
                "SX reaped",
                "FRICO_INIT_RESULT=0",
                "FRICO_SHUTDOWN=poweroff",
                "[ 10.0] reboot: Power down",
            ]
        ).encode()

    def test_relocation(self) -> None:
        archive = StereoInitrd(io.BytesIO())
        archive.file("rootfs/lib64/libvulkan.so.1", b"guest")
        archive.file("usr/lib/libvulkan.so.1.4.328", b"native")
        self.assertIn(BRIDGE, archive.entries)
        self.assertIn("usr/lib/libvulkan.so.1.4.328", archive.entries)
        self.assertNotIn("rootfs/lib64/libvulkan.so.1", archive.entries)
        self.assertNotIn("run/gfx/bridge", archive.entries)

    def test_complete(self) -> None:
        result = evaluate(0, self.console())
        self.assertEqual(
            result["eye_backing"],
            [[("00:01", 100), ("00:01", 101)], [("00:01", 102), ("00:01", 103)]],
        )

    def test_withheld_must_fail_cleanly(self) -> None:
        for key, value in (
            ("loader_ok", False),
            ("vulkan_loader_ok", True),
            ("error_detail", "xrCreateInstance failed"),
            ("swapchains_created", 1),
            ("rendered_frames_submitted", False),
            ("create_session_result", "XR_SUCCESS"),
        ):
            old = self.control[key]
            self.control[key] = value
            with self.subTest(key=key), self.assertRaises(SmokeError):
                evaluate(0, self.console())
            self.control[key] = old

    def test_no_ambiguous_or_lost_backing(self) -> None:
        for step, old, new in (
            (0, "8192", "8192,mem:00:01:100:307200"),
            (1, "100:307200", "100:4096"),
            (1, "100:307200", "110:307200"),
            (2, "102:307200", "100:307200"),
            (2, "00:19:2", "00:19:3"),
            (3, ",mem:00:01:103:307200", ""),
            (3, "20 2 2", "21 2 2"),
            (3, "20 2 2", "20 2 1"),
        ):
            line = self.maps[step]
            self.maps[step] = line.replace(old, new, 1)
            with self.subTest(step=step, new=new), self.assertRaises(SmokeError):
                evaluate(0, self.console())
            self.maps[step] = line

    def test_render_and_terminal_failures(self) -> None:
        good = self.console()
        for old, new in (
            (b"SX withheld 1", b"SX withheld 0"),
            (b"SX ENOEXEC healthy", b"SX unhealthy"),
            (b"SX reaped", b"SX reaped\nSX reaped"),
            (b"Power down", b"panic"),
            (b'"extension_count": 46', b'"extension_count": 45'),
            (b'"image_index": 0', b'"image_index": 2'),
            (b'"verified_pixel_count": 76800', b'"verified_pixel_count": 76799'),
            (b'"readback_verified": true', b'"readback_verified": false'),
            (b'"submitted_projection_views": 2', b'"submitted_projection_views": 1'),
            (
                b'"end_frame_result": "XR_SUCCESS"',
                b'"end_frame_result": "XR_ERROR_RUNTIME_FAILURE"',
            ),
            (b"4548b9574a0f7325", b"fe4a921cda97cb25"),
        ):
            self.assertIn(old, good)
            with self.subTest(old=old), self.assertRaises(SmokeError):
                evaluate(0, good.replace(old, new, 1))
        with self.assertRaises(SmokeError):
            evaluate(1, good)
