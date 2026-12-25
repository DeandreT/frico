# SPDX-License-Identifier: MIT
"""Fixed guest user-XR transport, budget, and refusal controls without QEMU."""

from __future__ import annotations

from contextlib import nullcontext, redirect_stderr, redirect_stdout
import gzip
import hashlib
import importlib
from io import BytesIO, StringIO
import json
from pathlib import Path
import stat
import struct
import subprocess
import tempfile
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import patch

from frico_vm import curated_boot_user_graphics as graphics
from frico_vm import curated_boot_user_xr as xr
from frico_vm._user_audio_contract import (
    FALLBACK_SINK_FACTORY,
    FALLBACK_SINK_NAME,
    UserAudioContractError,
)
from frico_vm._user_audio_contract import (
    NEGATIVE_POLICY as AUDIO_NEGATIVE_POLICY,
)
from frico_vm._user_audio_contract import (
    POLICY as AUDIO_POLICY,
)
from frico_vm.curated_boot_driver import (
    KERNEL_CMDLINE,
    build_curated_boot_qemu_command,
)
from frico_vm.curated_boot_fixture import FixtureError
from frico_vm.curated_boot_user_audio import AudioMode, UserAudioError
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


SERVICES_DIGEST = "1" * 64
USER_SERVICES_DIGEST = "2" * 64
AUDIO_CLIENT_SHA = "e" * 64
BOOT_SERVICES = f"FRICO_COMPOSE_BOOT {NONCE} services {SERVICES_DIGEST}\n".encode()
BOOT_USER_SERVICES = (
    f"FRICO_COMPOSE_BOOT {NONCE} user-services {USER_SERVICES_DIGEST}\n".encode()
)


def _minimal_aarch64_elf(payload: bytes = b"") -> bytes:
    header = bytearray(64)
    header[0:4] = b"\x7fELF"
    header[4:7] = b"\x02\x01\x01"
    struct.pack_into("<HHI", header, 16, 3, 183, 1)
    struct.pack_into("<H", header, 52, 64)
    return bytes(header) + payload


def _parse_cpio_newc(data: bytes) -> dict[str, tuple[int, bytes]]:
    entries: dict[str, tuple[int, bytes]] = {}
    offset = 0
    while offset < len(data):
        assert data[offset : offset + 6] == b"070701"
        mode = int(data[offset + 14 : offset + 22], 16)
        filesize = int(data[offset + 54 : offset + 62], 16)
        namesize = int(data[offset + 94 : offset + 102], 16)
        name_start = offset + 110
        name = data[name_start : name_start + namesize - 1].decode("ascii")
        body_start = (name_start + namesize + 3) & ~3
        body = data[body_start : body_start + filesize]
        offset = (body_start + filesize + 3) & ~3
        if name == "TRAILER!!!":
            break
        entries[name] = (mode, body)
    return entries


def _audio_fields(mode: AudioMode, **overrides: str) -> dict[str, str]:
    negative = mode == "no-wireplumber"
    fields = {
        "mode": mode,
        "pre_activated_socket": "true",
        "pre_pipewire_inactive": "true",
        "pre_wireplumber_inactive": "true",
        "pipewire_active": "true",
        "wireplumber_active": "false" if negative else "true",
        "wireplumber_withheld": "true" if negative else "false",
        "fallback_sink_present": "true",
        "fallback_sink_name": FALLBACK_SINK_NAME,
        "fallback_sink_factory": FALLBACK_SINK_FACTORY,
        "default_sink": "none" if negative else FALLBACK_SINK_NAME,
        "playback_links": "0" if negative else "2",
        "monitor_links": "0" if negative else "2",
        "total_links": "0" if negative else "4",
        "hardware_devices": "0",
        "hardware_nodes": "0",
        "core_min_quantum": "1024",
        "format": "none" if negative else "F32LE",
        "rate": "0" if negative else "48000",
        "channels": "0" if negative else "2",
        "positions": "none" if negative else "FL,FR",
        "observed_min_quantum": "0" if negative else "1024",
        "producer_min_quantum": "0" if negative else "1024",
        "start_frame": "0",
        "priming_frames": "0" if negative else "1024",
        "verified_frames": "0" if negative else "4096",
        "left_samples": "0" if negative else "4096",
        "right_samples": "0" if negative else "4096",
        "producer_frames_sent": "0" if negative else "6144",
        "consumer_streaming_seen": "false" if negative else "true",
        "producer_streaming_seen": "false" if negative else "true",
        "left_sha256": "none" if negative else "5" * 64,
        "right_sha256": "none" if negative else "6" * 64,
        "independent_digests_verified": "false" if negative else "true",
        "clean_teardown": "true",
        "failed_units": "0",
    }
    fields.update(overrides)
    return fields


def _audio_packet(
    mode: AudioMode,
    *,
    policy: str | None = None,
    nonce: str = NONCE,
    context: str = CONTEXT,
    client_sha: str = AUDIO_CLIENT_SHA,
    **overrides: str,
) -> bytes:
    effective_policy = (
        policy
        if policy is not None
        else (AUDIO_NEGATIVE_POLICY if mode == "no-wireplumber" else AUDIO_POLICY)
    )
    head = f"FRICO_USER_AUDIO {nonce} {effective_policy} {context} {client_sha}\n"
    body = "\n".join(f"{k}={v}" for k, v in _audio_fields(mode, **overrides).items())
    return (head + body + "\nFRICO_USER_AUDIO_END\n").encode("utf-8")


def _av_line(
    mode: str,
    *,
    nonce: str = NONCE,
    policy: str = xr.AV_POLICY,
    context: str = CONTEXT,
    gfx_manifest: str = GFX_MANIFEST,
    xr_manifest: str = XR_MANIFEST,
    audio_client_sha: str = AUDIO_CLIENT_SHA,
) -> bytes:
    return (
        f"FRICO_USER_AV {nonce} {policy} {context} "
        f"{gfx_manifest} {xr_manifest} {audio_client_sha} {mode}\n"
    ).encode("ascii")


def _combined_console(
    mode: AudioMode,
    *,
    audio_bytes: bytes | None = None,
    av_bytes: bytes | None = None,
) -> bytes:
    xr_raw = json.dumps(valid_stereo_report()).encode("utf-8")
    return (
        BOOT_START
        + BOOT_SERVICES
        + BOOT_USER_SERVICES
        + GFX_HEADER
        + MINIMAL_GFX_FRAMES
        + XR_HEADER
        + xr_packet(xr_raw)
        + (audio_bytes if audio_bytes is not None else _audio_packet(mode))
        + (av_bytes if av_bytes is not None else _av_line(mode))
        + BOOT_PASS
    )


class TestCombinedUserXrAudio(unittest.TestCase):
    def _cli_options(self, sentinel: str, audio_mode: str | None = None) -> list[str]:
        flags = (
            "--packages",
            "--user-service-packages",
            "--gamescope-packages",
            "--lavapipe-packages",
            "--kernel-gzip",
            "--work-dir",
        )
        options = [item for flag in flags for item in (flag, sentinel)]
        if audio_mode is not None:
            options.extend(("--audio-mode", audio_mode))
        return options

    def test_cli_defaults_and_audio_mode_opt_in_distinctions(self) -> None:
        default_args = xr._parse_args(self._cli_options("/fixed/path"))
        self.assertIsNone(default_args.audio_mode)
        self.assertEqual(xr._boot_timeout(None), 330)
        default_report = xr._initial_report(None)
        for key in (
            "av_protocol",
            "audio_protocol",
            "audio_mode",
            "diagnostic_audio_unit",
        ):
            self.assertNotIn(key, default_report)

        mode_cases: tuple[tuple[AudioMode, str], ...] = (
            ("routed", AUDIO_POLICY),
            ("no-wireplumber", AUDIO_NEGATIVE_POLICY),
        )
        for mode, expected_policy in mode_cases:
            parsed = xr._parse_args(self._cli_options("/fixed/path", mode))
            self.assertEqual(parsed.audio_mode, mode)
            self.assertEqual(xr._boot_timeout(mode), 360)
            rep = xr._initial_report(mode)
            self.assertEqual(rep["av_protocol"], xr.AV_POLICY)
            self.assertEqual(rep["audio_protocol"], expected_policy)
            self.assertEqual(rep["audio_mode"], mode)
            self.assertEqual(rep["diagnostic_audio_unit"], "frico-user-audio.service")

        for bad in (
            self._cli_options("/fixed/path", "invalid-mode"),
            [*self._cli_options("/fixed/path"), "--audio", "routed"],
        ):
            with redirect_stderr(StringIO()), self.assertRaises(SystemExit) as ctx:
                xr._parse_args(bad)
            self.assertEqual(ctx.exception.code, 2)

    def test_compile_client_and_xr_archive_gate_audio_barrier_and_marker(
        self,
    ) -> None:
        client = _minimal_aarch64_elf(b"stereo")
        calls: list[dict[str, object]] = []

        def fake_compile(output_bin: Path, **kwargs: object) -> Path:
            calls.append(dict(kwargs))
            output_bin.write_bytes(client)
            return output_bin

        fake_mod = SimpleNamespace(compile_stereo_frame_client=fake_compile)
        with tempfile.TemporaryDirectory() as tmp:
            scratch = Path(tmp)
            with patch.object(xr, "_stereo_frame_module", return_value=fake_mod):
                self.assertEqual(xr._compile_client(scratch), client)
                self.assertEqual(
                    xr._compile_client(scratch, audio_barrier=True), client
                )
        self.assertEqual(xr.XR_AUDIO_COMPILE_TIMEOUT, 120)
        self.assertEqual(
            calls,
            [
                {"work_dir": scratch, "visible_capture": False},
                {
                    "work_dir": scratch,
                    "visible_capture": False,
                    "audio_barrier": True,
                    "timeout_seconds": 120,
                },
            ],
        )

        def legacy_compile(
            output_bin: Path,
            *,
            work_dir: Path,
            visible_capture: bool = False,
            timeout_seconds: int = 60,
        ) -> Path:
            del work_dir, visible_capture, timeout_seconds
            output_bin.write_bytes(client)
            return output_bin

        legacy_mod = SimpleNamespace(compile_stereo_frame_client=legacy_compile)
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.object(xr, "_stereo_frame_module", return_value=legacy_mod),
        ):
            self.assertEqual(xr._compile_client(Path(tmp)), client)
            with self.assertRaisesRegex(SmokeError, "^xr_client_build$"):
                xr._compile_client(Path(tmp), audio_barrier=True)

        fake_lvp = [("lvp/libvulkan_lvp.so", stat.S_IFREG | 0o644, b"lvp")]
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.object(xr, "_lavapipe_entries", return_value=fake_lvp),
        ):
            root = Path(tmp)
            plain_out = root / "xr-plain.cpio.gz"
            av_out = root / "xr-av.cpio.gz"
            plain_manifest = xr._xr_archive(plain_out, root, client)
            av_manifest = xr._xr_archive(
                av_out, root, client, include_audio_marker=True
            )
            self.assertEqual(plain_manifest, av_manifest)
            plain_entries = _parse_cpio_newc(gzip.decompress(plain_out.read_bytes()))
            av_entries = _parse_cpio_newc(gzip.decompress(av_out.read_bytes()))
            self.assertNotIn(xr.AV_FLAG, plain_entries)
            self.assertIn(xr.AV_FLAG, av_entries)
            self.assertEqual(
                av_entries[xr.AV_FLAG],
                (stat.S_IFREG | 0o400, b"foss-compose-user-xr-audio-v1\n"),
            )

    def test_standalone_xr_rejects_audio_and_combined_av_evidence(self) -> None:
        raw = json.dumps(valid_stereo_report()).encode("utf-8")
        plain = (
            BOOT_START
            + GFX_HEADER
            + MINIMAL_GFX_FRAMES
            + XR_HEADER
            + xr_packet(raw)
            + BOOT_PASS
        )
        for label, console in (
            ("combined_routed", _combined_console("routed")),
            ("combined_negative", _combined_console("no-wireplumber")),
            ("extra_audio", plain + _audio_packet("routed")),
            ("extra_av", plain + _av_line("routed")),
        ):
            with (
                self.subTest(case=label),
                self.assertRaisesRegex(SmokeError, "^xr_evidence$"),
            ):
                _read_xr(
                    console,
                    nonce=NONCE,
                    context=CONTEXT,
                    graphics_manifest=GFX_MANIFEST,
                    xr_manifest=XR_MANIFEST,
                )

    def test_read_xr_audio_valid_modes_and_strict_refusals(self) -> None:
        modes: tuple[AudioMode, ...] = ("routed", "no-wireplumber")
        for mode in modes:
            xr_sum, audio_sum, av_sum = xr._read_xr_audio(
                _combined_console(mode),
                nonce=NONCE,
                context=CONTEXT,
                services_digest=SERVICES_DIGEST,
                user_services_digest=USER_SERVICES_DIGEST,
                graphics_manifest=GFX_MANIFEST,
                xr_manifest=XR_MANIFEST,
                audio_client_sha=AUDIO_CLIENT_SHA,
                audio_mode=mode,
            )
            self.assertEqual(xr_sum["rendered_frames_submitted"], 2)
            self.assertEqual(audio_sum["mode"], mode)
            self.assertEqual(av_sum["protocol"], xr.AV_POLICY)
            self.assertEqual(av_sum["mode"], mode)
            if mode == "routed":
                self.assertEqual(audio_sum["total_links"], 4)
                self.assertEqual(audio_sum["verified_frames"], 4096)
                self.assertGreaterEqual(audio_sum["observed_min_quantum"], 1024)
                self.assertNotEqual(audio_sum["left_sha256"], audio_sum["right_sha256"])
            else:
                self.assertTrue(audio_sum["wireplumber_withheld"])
                self.assertEqual(audio_sum["total_links"], 0)
                self.assertEqual(audio_sum["verified_frames"], 0)

        xr_sec = XR_HEADER + xr_packet(json.dumps(valid_stereo_report()).encode())
        pfx = (
            BOOT_START
            + BOOT_SERVICES
            + BOOT_USER_SERVICES
            + GFX_HEADER
            + MINIMAL_GFX_FRAMES
        )
        ra = _audio_packet("routed")
        rav = _av_line("routed")
        cc = _combined_console
        bad_av = {
            "missing_av": b"",
            "duplicate_av": rav + rav,
            "av_indented": b" " + rav,
            "av_extra_field": rav[:-1] + b" x\n",
            "av_wrong_policy": _av_line("routed", policy="bad"),
            "av_uppercase_hex": _av_line("routed", xr_manifest="D" * 64),
            "av_wrong_mode": _av_line("no-wireplumber"),
            "av_wrong_gfx": _av_line("routed", gfx_manifest="0" * 64),
            "av_wrong_audio_sha": _av_line("routed", audio_client_sha="0" * 64),
        }
        routed: AudioMode = "routed"
        smoke_cases: list[tuple[str, AudioMode, bytes]] = [
            *[(name, routed, cc("routed", av_bytes=v)) for name, v in bad_av.items()],
            ("av_before_audio", "routed", pfx + xr_sec + rav + ra + BOOT_PASS),
            ("av_after_pass", "routed", cc("routed", av_bytes=b"") + rav),
            ("audio_before_xr", "routed", pfx + ra + xr_sec + rav + BOOT_PASS),
            ("duplicate_audio", "routed", cc("routed", audio_bytes=ra + ra)),
            (
                "extra_audio_end",
                "routed",
                cc("routed", audio_bytes=ra + b"FRICO_USER_AUDIO_END\n"),
            ),
            ("missing_services", "routed", cc("routed").replace(BOOT_SERVICES, b"")),
            (
                "wrong_user_svc",
                "routed",
                cc("routed").replace(USER_SERVICES_DIGEST.encode(), b"9" * 64),
            ),
            (
                "gfx_before_user_svc",
                "routed",
                BOOT_START
                + BOOT_SERVICES
                + GFX_HEADER
                + MINIMAL_GFX_FRAMES
                + BOOT_USER_SERVICES
                + xr_sec
                + ra
                + rav
                + BOOT_PASS,
            ),
            ("routed_in_neg", "no-wireplumber", cc("routed")),
            ("neg_in_routed", "routed", cc("no-wireplumber")),
            (
                "invalid_utf8_audio",
                "routed",
                cc("routed", audio_bytes=ra.replace(b"FL,FR", b"\xff\xfe")),
            ),
        ]
        contract_cases: tuple[tuple[str, AudioMode, bytes], ...] = (
            ("bad_links", "routed", _audio_packet("routed", total_links="3")),
            (
                "bad_quantum",
                "routed",
                _audio_packet("routed", observed_min_quantum="512"),
            ),
            (
                "neg_leaked_frames",
                "no-wireplumber",
                _audio_packet("no-wireplumber", verified_frames="4096"),
            ),
        )
        all_refusals: list[tuple[str, AudioMode, bytes, type[Exception]]] = [
            *[(name, mode, body, SmokeError) for name, mode, body in smoke_cases],
            *[
                (name, mode, cc(mode, audio_bytes=audio), UserAudioContractError)
                for name, mode, audio in contract_cases
            ],
        ]
        for label, mode, console, exc_type in all_refusals:
            with self.subTest(case=label), self.assertRaises(exc_type):
                xr._read_xr_audio(
                    console,
                    nonce=NONCE,
                    context=CONTEXT,
                    services_digest=SERVICES_DIGEST,
                    user_services_digest=USER_SERVICES_DIGEST,
                    graphics_manifest=GFX_MANIFEST,
                    xr_manifest=XR_MANIFEST,
                    audio_client_sha=AUDIO_CLIENT_SHA,
                    audio_mode=mode,
                )

    def test_main_combined_modes_missing_pillow_verdict_details_and_errors(
        self,
    ) -> None:
        sentinel = "/private/unused-av-path"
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
            (
                UserAudioContractError("audio_positive_invariant_failed"),
                "audio_positive_invariant_failed",
                None,
            ),
            (UserAudioError("audio_client_build"), "audio_client_build", None),
            (SmokeError("xr_audio_context"), "xr_audio_context", None),
            (FixtureError("fixture_invalid"), "fixture_invalid", None),
            (timeout, "xr_fixture", None),
        ]
        for mode, expected_audio_policy in (
            ("routed", AUDIO_POLICY),
            ("no-wireplumber", AUDIO_NEGATIVE_POLICY),
        ):
            options = self._cli_options(sentinel, mode)
            missing_out = StringIO()
            with (
                patch.dict("sys.modules", {"PIL": None, "PIL.Image": None}),
                patch.object(xr, "private_work_dir") as work_dir,
                patch.object(xr, "_compile_user_audio_client") as build_audio,
                redirect_stdout(missing_out),
            ):
                code = xr.main(options)
            self.assertEqual(code, 1)
            work_dir.assert_not_called()
            build_audio.assert_not_called()
            missing_report = json.loads(missing_out.getvalue())
            self.assertEqual(missing_report["error"], "missing_pillow")
            self.assertEqual(missing_report["av_protocol"], xr.AV_POLICY)
            self.assertEqual(missing_report["audio_protocol"], expected_audio_policy)
            self.assertEqual(missing_report["audio_mode"], mode)

            with pillow_ctx:
                for exc, error, detail in cases:
                    captured = StringIO()
                    with (
                        self.subTest(mode=mode, error=error, detail=detail),
                        patch.object(xr, "private_work_dir", side_effect=exc),
                        redirect_stdout(captured),
                    ):
                        rc = xr.main(options)
                    raw = captured.getvalue()
                    report = json.loads(raw)
                    self.assertEqual(rc, 1)
                    self.assertNotIn(sentinel, raw)
                    self.assertEqual(report["passed"], False)
                    self.assertEqual(report["av_protocol"], xr.AV_POLICY)
                    self.assertEqual(report["audio_protocol"], expected_audio_policy)
                    self.assertEqual(report["audio_mode"], mode)
                    self.assertEqual(report["error"], error)
                    self.assertEqual(report.get("error_detail"), detail)
                    self.assertEqual("error_detail" in report, detail is not None)
                    for summary_key in ("frames", "xr", "audio", "av"):
                        self.assertNotIn(summary_key, report)

    def _run_orchestration_case(
        self, mode: AudioMode | None, *, fail_av: bool = False
    ) -> None:
        fake_pil = {"PIL": ModuleType("PIL"), "PIL.Image": ModuleType("PIL.Image")}
        pillow_ctx = (
            nullcontext() if Image is not None else patch.dict("sys.modules", fake_pil)
        )
        elf = _minimal_aarch64_elf(b"bin")
        fake_frames: graphics._Frames = {
            "before_sha256": "1" * 64,
            "after_sha256": "2" * 64,
            "background_pixels": 70000,
            "repainted_pixels": 5520,
        }
        user_payload = b"user-service-payload"
        user_payload_sha = hashlib.sha256(user_payload).hexdigest()
        with tempfile.TemporaryDirectory() as tmp_str, pillow_ctx:
            root = Path(tmp_str)
            work = root / "work"
            work.mkdir(mode=0o700)
            kernel = root / "phoenix-Image.gz"
            kernel.write_bytes(b"kernel-gz")
            seen: dict[str, object] = {}

            def fake_gfx_archive(output: Path, *_args: object) -> str:
                output.write_bytes(b"GFX")
                return GFX_MANIFEST

            def fake_xr_archive(
                output: Path,
                _lvp: Path,
                _client: bytes,
                *,
                include_audio_marker: bool = False,
            ) -> str:
                seen["include_audio_marker"] = include_audio_marker
                output.write_bytes(b"XR")
                return XR_MANIFEST

            def fake_audio_fragment(
                output: Path,
                *,
                client_bytes: bytes,
                witness_bytes: bytes,
                negative: bool,
            ) -> str:
                del client_bytes, witness_bytes
                seen["audio_negative"] = negative
                output.write_bytes(b"AUDIO")
                return AUDIO_CLIENT_SHA

            def fake_base_initramfs(
                _sel: object, *, output: Path, **_kwargs: object
            ) -> str:
                output.write_bytes(b"BASE")
                return "0" * 64

            def fake_build_artifacts(
                _sel: object,
                *,
                scratch: Path,
                user_graphics_manifest: object = None,
                user_xr_manifest: object = None,
                user_audio_client: object = None,
                user_xr_audio: bool = False,
            ) -> object:
                del scratch
                seen["user_xr_audio"] = user_xr_audio
                seen["has_audio_pin"] = user_audio_client is not None
                assert callable(user_graphics_manifest) and callable(user_xr_manifest)
                user_graphics_manifest(elf)
                user_xr_manifest(elf)
                if user_audio_client is not None:
                    assert callable(user_audio_client)
                    user_audio_client(elf)
                return object()

            def fake_run_boot(
                *,
                artifacts_builder: object,
                timeout: int,
                runner: object,
                initramfs_builder: object,
                user_graphics: bool,
                user_xr: bool,
                **_kwargs: object,
            ) -> dict[str, object]:
                seen.update(
                    timeout=timeout, user_graphics=user_graphics, user_xr=user_xr
                )
                assert callable(artifacts_builder)
                assert callable(initramfs_builder)
                assert callable(runner)
                artifacts_builder(object(), root)
                out_img = root / "combined.cpio.gz"
                initramfs_builder(object(), elf, elf, NONCE, out_img)
                seen["combined_bytes"] = out_img.read_bytes()
                if mode is None:
                    console = (
                        BOOT_START
                        + GFX_HEADER
                        + MINIMAL_GFX_FRAMES
                        + XR_HEADER
                        + xr_packet(json.dumps(valid_stereo_report()).encode())
                        + BOOT_PASS
                    )
                else:
                    console = _combined_console(mode, av_bytes=b"" if fail_av else None)
                with patch.object(
                    xr, "_default_runner", return_value=(0, None, console)
                ):
                    runner([], 3, root, timeout)
                return {
                    "passed": True,
                    "context_sha256": CONTEXT,
                    "services_digest_sha256": SERVICES_DIGEST,
                    "user_services_digest_sha256": USER_SERVICES_DIGEST,
                }

            options = self._cli_options(str(root), mode)
            options[options.index("--kernel-gzip") + 1] = str(kernel)
            options[options.index("--work-dir") + 1] = str(work)
            out = StringIO()
            with (
                patch.object(xr, "_compile_client", return_value=elf) as compile_xr,
                patch.object(
                    xr, "_compile_user_audio_client", return_value=elf
                ) as compile_audio,
                patch.multiple(
                    xr,
                    verify_guest_source_bundle=lambda: None,
                    _build=lambda *_a, **_k: root,
                    _elf=lambda *_a, **_k: elf,
                    collect_user_service_payload=lambda *_a, **_k: user_payload,
                    USER_SERVICE_PAYLOAD_SHA256=user_payload_sha,
                    _graphics_archive=fake_gfx_archive,
                    _xr_archive=fake_xr_archive,
                    assemble_user_audio_fragment=fake_audio_fragment,
                    assemble_curated_boot_initramfs=fake_base_initramfs,
                    _build_trusted_guest_artifacts=fake_build_artifacts,
                    prepare_curated_fixture=lambda **_k: nullcontext(object()),
                    _run_curated_boot=fake_run_boot,
                    _read_frames=lambda *_a, **_k: fake_frames,
                    verify_graphics_readback=lambda *_a, **_k: None,
                    verify_lavapipe_readback=lambda *_a, **_k: None,
                ),
                redirect_stdout(out),
            ):
                rc = xr.main(options)

            report = json.loads(out.getvalue())
            if mode is None:
                self.assertEqual(
                    (rc, report["passed"], seen["timeout"]), (0, True, 330)
                )
                self.assertFalse(seen["user_xr_audio"] or seen["has_audio_pin"])
                self.assertFalse(seen["include_audio_marker"])
                self.assertEqual(seen["combined_bytes"], b"BASEGFXXR")
                compile_audio.assert_not_called()
                self.assertEqual(compile_xr.call_args.kwargs, {"audio_barrier": False})
                self.assertNotIn("audio", report)
                self.assertNotIn("av", report)
            elif fail_av:
                self.assertEqual((rc, report["passed"]), (1, False))
                self.assertEqual(report["error"], "xr_audio_evidence")
                for summary_key in ("frames", "xr", "audio", "av"):
                    self.assertNotIn(summary_key, report)
            else:
                self.assertEqual(
                    (rc, report["passed"], seen["timeout"]), (0, True, 360)
                )
                self.assertTrue(seen["user_xr_audio"] and seen["has_audio_pin"])
                self.assertTrue(seen["include_audio_marker"])
                self.assertEqual(seen["audio_negative"], mode == "no-wireplumber")
                self.assertEqual(seen["combined_bytes"], b"BASEGFXXRAUDIO")
                compile_audio.assert_called_once()
                self.assertEqual(compile_xr.call_args.kwargs, {"audio_barrier": True})
                self.assertEqual(report["audio_client_sha256"], AUDIO_CLIENT_SHA)
                self.assertEqual(report["audio"]["mode"], mode)
                self.assertEqual(report["av"]["mode"], mode)
                self.assertEqual(report["av"]["protocol"], xr.AV_POLICY)
                self.assertTrue(report["user_service_inputs_unchanged"])
                self.assertTrue(report["kernel_unchanged"])

    def test_main_combined_orchestration_wires_fragments_barrier_and_atomic_report(
        self,
    ) -> None:
        cases: tuple[tuple[AudioMode | None, bool], ...] = (
            (None, False),
            ("routed", False),
            ("no-wireplumber", False),
            ("routed", True),
        )
        for mode, fail_av in cases:
            with self.subTest(mode=mode, fail_av=fail_av):
                self._run_orchestration_case(mode, fail_av=fail_av)
