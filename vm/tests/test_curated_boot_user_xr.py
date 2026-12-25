# SPDX-License-Identifier: MIT
"""Fixed guest user-XR transport, budget, and refusal controls without QEMU."""

from __future__ import annotations

from contextlib import nullcontext, redirect_stdout
import hashlib
import importlib
from io import BytesIO, StringIO
import json
from pathlib import Path
import subprocess
import tempfile
from types import ModuleType
import unittest
from unittest.mock import patch

from frico_vm import curated_boot_user_graphics as graphics
from frico_vm import curated_boot_user_xr as xr
from frico_vm.curated_boot_driver import (
    KERNEL_CMDLINE,
    build_curated_boot_qemu_command,
)
from frico_vm.curated_boot_fixture import FixtureError
from frico_vm.curated_boot_user_graphics import (
    POLICY as GRAPHICS_POLICY,
)
from frico_vm.curated_boot_user_graphics import (
    _read_frames,
)
from frico_vm.curated_boot_user_xr import POLICY as XR_POLICY
from frico_vm.curated_boot_user_xr import _lavapipe_entries, _read_xr
from frico_vm.guest_gamescope import SmokeError

Image: ModuleType | None
try:
    Image = importlib.import_module("PIL.Image")
except ImportError:
    Image = None

NONCE = "a" * 32
CONTEXT = "b" * 64
GFX_MANIFEST = "c" * 64
XR_MANIFEST = "d" * 64
BOOT_START = f"FRICO_COMPOSE_BOOT {NONCE} handoff {CONTEXT}\n".encode()
BOOT_PASS = f"FRICO_COMPOSE_BOOT {NONCE} pass {CONTEXT}\n".encode()
GFX_HEADER = (
    f"FRICO_USER_GRAPHICS {NONCE} {GRAPHICS_POLICY} {CONTEXT} {GFX_MANIFEST}\n"
).encode()
XR_HEADER = f"FRICO_USER_XR {NONCE} {XR_POLICY} {CONTEXT} {XR_MANIFEST}\n".encode()
MINIMAL_GFX_FRAMES = (
    b"FRICO_USER_GRAPHICS_FRAME 1 00\n00\nFRICO_USER_GRAPHICS_END\n"
    b"FRICO_USER_GRAPHICS_FRAME 1 00\n00\nFRICO_USER_GRAPHICS_END\n"
)


def valid_stereo_report() -> dict[str, object]:
    def eye(fnv: str) -> dict[str, object]:
        return {
            "acquire_result": "XR_SUCCESS",
            "wait_result": "XR_SUCCESS",
            "render_submitted": True,
            "readback_verified": True,
            "width": 64,
            "height": 64,
            "verified_pixel_count": 4096,
            "bg_pixels_verified": 3000,
            "center_pixels_verified": 1096,
            "mismatched_pixels": 0,
            "pixel_fnv1a": fnv,
            "release_result": "XR_SUCCESS",
        }

    def frame(ts: int, left_fnv: str, right_fnv: str) -> dict[str, object]:
        return {
            "wait_frame_result": "XR_SUCCESS",
            "should_render": True,
            "predicted_display_time": ts,
            "predicted_display_period": 11_111_111,
            "begin_frame_result": "XR_SUCCESS",
            "locate_views_result": "XR_SUCCESS",
            "located_view_count": 2,
            "views_orientation_valid": True,
            "views_position_valid": True,
            "views_math_valid": True,
            "stereo_view_separation_m": 0.063,
            "locate_space_result": "XR_SUCCESS",
            "space_orientation_valid": True,
            "space_position_valid": True,
            "space_math_valid": True,
            "left_eye": eye(left_fnv),
            "right_eye": eye(right_fnv),
            "distinct_eye_renders": True,
            "submitted_layer_count": 1,
            "submitted_projection_views": 2,
            "end_frame_result": "XR_SUCCESS",
        }

    return {
        "tool": "frico-xr-stereo-frame",
        "mode": "render",
        "session_mode": "vulkan_graphics_stereo",
        "loader_ok": True,
        "vulkan_loader_ok": True,
        "enumerate_extensions_result": "XR_SUCCESS",
        "extension_count": 46,
        "vulkan_enable2_advertised": True,
        "create_instance_result": "XR_SUCCESS",
        "runtime_name": "Monado(XRT) by Collabora et al",
        "runtime_version": "25.1.0",
        "get_system_result": "XR_SUCCESS",
        "get_system_properties_result": "XR_SUCCESS",
        "system_name": "Monado: Simulated HMD",
        "orientation_tracking": True,
        "position_tracking": True,
        "stereo_view_count": 2,
        "recommended_view_size": [896, 1007],
        "graphics_requirements_result": "XR_SUCCESS",
        "xr_create_vulkan_instance_result": "XR_SUCCESS",
        "vk_create_instance_result": "VK_SUCCESS",
        "xr_get_vulkan_device_result": "XR_SUCCESS",
        "vulkan_device_name": "llvmpipe (LLVM 21.1.5, 128 bits)",
        "vulkan_device_type": "VK_PHYSICAL_DEVICE_TYPE_CPU",
        "software_renderer": True,
        "software_renderer_rejected": False,
        "emulation_boundaries": {
            "not_physical_pico4_gpu_or_display": True,
            "simulated_hmd_system": True,
            "software_vulkan_renderer": True,
            "allow_software_gpu": True,
        },
        "xr_create_vulkan_device_result": "XR_SUCCESS",
        "vk_create_device_result": "VK_SUCCESS",
        "create_session_result": "XR_SUCCESS",
        "swapchain_format_selected": "VK_FORMAT_R8G8B8A8_SRGB",
        "create_swapchain_result": "XR_SUCCESS",
        "swapchains_created": 2,
        "session_states": [
            "IDLE",
            "READY",
            "SYNCHRONIZED",
            "VISIBLE",
            "FOCUSED",
            "STOPPING",
        ],
        "begin_session_result": "XR_SUCCESS",
        "end_session_result": "XR_SUCCESS",
        "session_lifecycle_ok": True,
        "rendered_frames_submitted": 2,
        "frame_attempts_recorded": 2,
        "frames": [
            frame(1000, "1111111111111111", "2222222222222222"),
            frame(2000, "3333333333333333", "4444444444444444"),
        ],
    }


def xr_packet(payload: bytes) -> bytes:
    head = (
        f"FRICO_USER_XR_REPORT {len(payload)} {hashlib.sha256(payload).hexdigest()}\n"
    )
    rows = [payload[i : i + 64].hex() for i in range(0, len(payload), 64)]
    return (head + "\n".join(rows) + "\nFRICO_USER_XR_END\n").encode()


def png_frame_packet(color: str) -> bytes:
    assert Image is not None
    output = BytesIO()
    Image.new("RGB", (320, 240), color).save(output, format="PNG")
    data = output.getvalue()
    head = f"FRICO_USER_GRAPHICS_FRAME {len(data)} {hashlib.sha256(data).hexdigest()}\n"
    rows = [data[i : i + 64].hex() for i in range(0, len(data), 64)]
    return (head + "\n".join(rows) + "\nFRICO_USER_GRAPHICS_END\n").encode()


class TestUserXrTransport(unittest.TestCase):
    def test_only_user_xr_uses_2816m_and_requires_graphics_mode(self) -> None:
        with patch(
            "frico_vm.curated_boot_qemu._check_qemu_binary",
            return_value="/usr/bin/qemu-system-aarch64",
        ):
            ordinary = build_curated_boot_qemu_command(
                kernel_image=Path("/fixture/Image"),
                initramfs=Path("/fixture/initrd"),
                volume_fd=3,
            )
            gfx_only = build_curated_boot_qemu_command(
                kernel_image=Path("/fixture/Image"),
                initramfs=Path("/fixture/initrd"),
                volume_fd=3,
                user_graphics=True,
            )
            user_xr = build_curated_boot_qemu_command(
                kernel_image=Path("/fixture/Image"),
                initramfs=Path("/fixture/initrd"),
                volume_fd=3,
                user_graphics=True,
                user_xr=True,
            )
            with self.assertRaises(FixtureError):
                build_curated_boot_qemu_command(
                    kernel_image=Path("/fixture/Image"),
                    initramfs=Path("/fixture/initrd"),
                    volume_fd=3,
                    user_graphics=False,
                    user_xr=True,
                )
        mem = ordinary.index("-m") + 1
        self.assertEqual(ordinary[mem], "768M")
        self.assertEqual(gfx_only[mem], "2304M")
        self.assertEqual(user_xr[mem], "2816M")
        self.assertEqual(ordinary[:mem], user_xr[:mem])
        self.assertEqual(ordinary[mem + 1 :], user_xr[mem + 1 :])
        self.assertEqual(user_xr[user_xr.index("-append") + 1], KERNEL_CMDLINE)

    def test_missing_pillow_refuses_before_staging_or_compilation(self) -> None:
        sentinel = "/private/unused-xr-path"
        options = [
            "--packages",
            sentinel,
            "--user-service-packages",
            sentinel,
            "--gamescope-packages",
            sentinel,
            "--lavapipe-packages",
            sentinel,
            "--kernel-gzip",
            sentinel,
            "--work-dir",
            sentinel,
        ]
        captured = StringIO()
        with (
            patch.dict("sys.modules", {"PIL": None, "PIL.Image": None}),
            patch.object(xr, "private_work_dir") as work_dir,
            patch.object(xr, "verify_guest_source_bundle") as verify_bundle,
            patch.object(xr, "_build") as build,
            patch.object(xr, "_compile_client") as compile_client,
            patch.object(xr, "prepare_curated_fixture") as fixture,
            redirect_stdout(captured),
        ):
            code = xr.main(options)
        self.assertEqual(code, 1)
        work_dir.assert_not_called()
        verify_bundle.assert_not_called()
        build.assert_not_called()
        compile_client.assert_not_called()
        fixture.assert_not_called()
        raw = captured.getvalue()
        self.assertNotIn(sentinel, raw)
        parsed = json.loads(raw)
        self.assertEqual(parsed["passed"], False)
        self.assertEqual(parsed["error"], "missing_pillow")
        self.assertEqual(parsed["xr_protocol"], XR_POLICY)
        self.assertEqual(parsed["target_unit_activation_allowed"], False)
        self.assertEqual(
            parsed["diagnostic_monado_executable"], "/usr/bin/monado-service"
        )

    def test_missing_or_symlinked_lavapipe_inputs_are_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            empty = root / "empty"
            empty.mkdir()
            link = root / "link"
            link.symlink_to(empty)
            with self.assertRaisesRegex(SmokeError, "^xr_lavapipe_inputs$"):
                _lavapipe_entries(empty)
            with self.assertRaisesRegex(SmokeError, "^xr_lavapipe_inputs$"):
                _lavapipe_entries(link)

    def test_valid_ordered_xr_packet_passes_real_stereo_evaluator(self) -> None:
        raw = json.dumps(valid_stereo_report()).encode("utf-8")
        console = (
            BOOT_START
            + GFX_HEADER
            + MINIMAL_GFX_FRAMES
            + XR_HEADER
            + xr_packet(raw)
            + BOOT_PASS
        )
        summary = _read_xr(
            console,
            nonce=NONCE,
            context=CONTEXT,
            graphics_manifest=GFX_MANIFEST,
            xr_manifest=XR_MANIFEST,
        )
        self.assertEqual(summary["rendered_frames_submitted"], 2)
        self.assertEqual(summary["swapchains_created"], 2)
        self.assertEqual(summary["system_name"], "Monado: Simulated HMD")
        self.assertEqual(
            summary["client_report_sha256"], hashlib.sha256(raw).hexdigest()
        )
        self.assertNotEqual(
            summary["eye_pixel_fnv1a"][0][0], summary["eye_pixel_fnv1a"][0][1]
        )

    def test_xr_packet_refuses_tamper_ordering_and_software_opt_in_failure(
        self,
    ) -> None:
        good_dict = valid_stereo_report()
        good_raw = json.dumps(good_dict).encode("utf-8")
        good_pkt = xr_packet(good_raw)

        no_opt_in = valid_stereo_report()
        no_opt_in["software_renderer_rejected"] = True
        no_opt_in["emulation_boundaries"] = {
            "not_physical_pico4_gpu_or_display": True,
            "simulated_hmd_system": True,
            "software_vulkan_renderer": True,
            "allow_software_gpu": False,
        }
        no_opt_in_pkt = xr_packet(json.dumps(no_opt_in).encode("utf-8"))

        same_eyes = valid_stereo_report()
        frames = same_eyes["frames"]
        assert isinstance(frames, list)
        frames[0]["right_eye"]["pixel_fnv1a"] = frames[0]["left_eye"]["pixel_fnv1a"]
        same_eyes_pkt = xr_packet(json.dumps(same_eyes).encode("utf-8"))

        no_end_session = valid_stereo_report()
        no_end_session["end_session_result"] = "XR_ERROR_SESSION_NOT_RUNNING"
        no_end_pkt = xr_packet(json.dumps(no_end_session).encode("utf-8"))

        one_frame = valid_stereo_report()
        one_frame["rendered_frames_submitted"] = 1
        one_frame["frame_attempts_recorded"] = 1
        assert isinstance(one_frame["frames"], list)
        one_frame["frames"] = one_frame["frames"][:1]
        one_frame_pkt = xr_packet(json.dumps(one_frame).encode("utf-8"))

        bad_sha_pkt = good_pkt.replace(
            hashlib.sha256(good_raw).hexdigest().encode(), b"0" * 64
        )

        cases = {
            "before_graphics": BOOT_START
            + XR_HEADER
            + good_pkt
            + GFX_HEADER
            + MINIMAL_GFX_FRAMES
            + BOOT_PASS,
            "after_pass": BOOT_START
            + GFX_HEADER
            + MINIMAL_GFX_FRAMES
            + BOOT_PASS
            + XR_HEADER
            + good_pkt,
            "missing_handoff": GFX_HEADER
            + MINIMAL_GFX_FRAMES
            + XR_HEADER
            + good_pkt
            + BOOT_PASS,
            "wrong_nonce": BOOT_START
            + GFX_HEADER
            + MINIMAL_GFX_FRAMES
            + XR_HEADER.replace(NONCE.encode(), b"f" * 32)
            + good_pkt
            + BOOT_PASS,
            "wrong_context": BOOT_START
            + GFX_HEADER
            + MINIMAL_GFX_FRAMES
            + XR_HEADER.replace(CONTEXT.encode(), b"e" * 64)
            + good_pkt
            + BOOT_PASS,
            "wrong_manifest": BOOT_START
            + GFX_HEADER
            + MINIMAL_GFX_FRAMES
            + XR_HEADER.replace(XR_MANIFEST.encode(), b"e" * 64)
            + good_pkt
            + BOOT_PASS,
            "duplicate_xr": BOOT_START
            + GFX_HEADER
            + MINIMAL_GFX_FRAMES
            + XR_HEADER
            + good_pkt
            + XR_HEADER
            + good_pkt
            + BOOT_PASS,
            "tampered_digest": BOOT_START
            + GFX_HEADER
            + MINIMAL_GFX_FRAMES
            + XR_HEADER
            + bad_sha_pkt
            + BOOT_PASS,
            "software_opt_in_rejected": BOOT_START
            + GFX_HEADER
            + MINIMAL_GFX_FRAMES
            + XR_HEADER
            + no_opt_in_pkt
            + BOOT_PASS,
            "identical_eyes": BOOT_START
            + GFX_HEADER
            + MINIMAL_GFX_FRAMES
            + XR_HEADER
            + same_eyes_pkt
            + BOOT_PASS,
            "missing_end_session": BOOT_START
            + GFX_HEADER
            + MINIMAL_GFX_FRAMES
            + XR_HEADER
            + no_end_pkt
            + BOOT_PASS,
            "only_one_frame": BOOT_START
            + GFX_HEADER
            + MINIMAL_GFX_FRAMES
            + XR_HEADER
            + one_frame_pkt
            + BOOT_PASS,
        }
        for label, console in cases.items():
            with self.subTest(case=label), self.assertRaises(SmokeError):
                _read_xr(
                    console,
                    nonce=NONCE,
                    context=CONTEXT,
                    graphics_manifest=GFX_MANIFEST,
                    xr_manifest=XR_MANIFEST,
                )

    @unittest.skipIf(Image is None, "Pillow is required for combined PNG + XR check")
    def test_combined_graphics_and_xr_console_reuses_ordinary_graphics_verifier(
        self,
    ) -> None:
        first, second = png_frame_packet("blue"), png_frame_packet("green")
        raw = json.dumps(valid_stereo_report()).encode("utf-8")
        console = (
            BOOT_START
            + GFX_HEADER
            + first
            + second
            + XR_HEADER
            + xr_packet(raw)
            + BOOT_PASS
        )
        with patch("frico_vm.curated_boot_user_graphics.subprocess.run") as run:
            run.return_value = subprocess.CompletedProcess([], 0, b"70000 5520\n", b"")
            frames = _read_frames(
                console,
                nonce=NONCE,
                manifest=GFX_MANIFEST,
                verifier=Path("/fixed/test"),
            )
        summary = _read_xr(
            console,
            nonce=NONCE,
            context=CONTEXT,
            graphics_manifest=GFX_MANIFEST,
            xr_manifest=XR_MANIFEST,
        )
        self.assertEqual(frames["repainted_pixels"], 5520)
        self.assertEqual(summary["rendered_frames_submitted"], 2)
        self.assertIn(b"FRICO_USER_XR ", console)
        self.assertEqual(graphics.POLICY, GRAPHICS_POLICY)

    def test_main_json_frame_verdict_detail_and_generic_fallbacks(self) -> None:
        sentinel = "/private/unused-xr-path"
        flags = (
            "--packages",
            "--user-service-packages",
            "--gamescope-packages",
            "--lavapipe-packages",
            "--kernel-gzip",
            "--work-dir",
        )
        options = [item for flag in flags for item in (flag, sentinel)]
        fake_pil = {"PIL": ModuleType("PIL"), "PIL.Image": ModuleType("PIL.Image")}
        pillow_ctx = (
            nullcontext() if Image is not None else patch.dict("sys.modules", fake_pil)
        )
        timeout = subprocess.TimeoutExpired(
            [sentinel], 5, f"graphics_repaint\n{sentinel}\n".encode(), sentinel.encode()
        )
        verdict = "graphics_frame_verdict"
        err = graphics._FrameVerdictError
        cases: list[tuple[Exception, str, str | None]] = [
            *[(err(c), verdict, c) for c in graphics._FRAME_VERDICT_DETAILS.values()],
            (err(None), verdict, None),
            (SmokeError("xr_evidence"), "xr_evidence", None),
            (FixtureError("fixture_invalid"), "fixture_invalid", None),
            (timeout, "xr_fixture", None),
        ]
        with pillow_ctx:
            for exc, error, detail in cases:
                captured = StringIO()
                with (
                    self.subTest(error=error, detail=detail),
                    patch.object(xr, "private_work_dir", side_effect=exc),
                    redirect_stdout(captured),
                ):
                    code = xr.main(options)
                raw = captured.getvalue()
                report = json.loads(raw)
                self.assertEqual(code, 1)
                self.assertNotIn(sentinel, raw)
                self.assertEqual(report["passed"], False)
                self.assertEqual(report["error"], error)
                self.assertEqual(report.get("error_detail"), detail)
                self.assertEqual("error_detail" in report, detail is not None)
