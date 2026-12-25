# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline regression tests for isolated ARM64 XR_KHR_vulkan_enable2 stereo frame tooling."""

from __future__ import annotations

from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from typing import Any
import unittest
from unittest import mock

from frico_xr_driver.smoke import REPO_ROOT, DriverSmokeError
from frico_xr_driver.smoke import main as cli_main
from frico_xr_driver.stereo_frame import (
    DEFAULT_OPENXR_INCLUDE_DIR,
    DEFAULT_STEREO_SRC_PATH,
    DEFAULT_VULKAN_INCLUDE_DIR,
    EXPECTED_SIMULATED_SYSTEM_NAME,
    _compile_openxr_client,
    _visible_encoded_rustflags,
    compile_stereo_frame_client,
    evaluate_stereo_frame_outcome,
    run_stereo_frame_diagnostic,
    stereo_frame_contract,
)

HAS_OXR_VK_HDRS = (DEFAULT_OPENXR_INCLUDE_DIR / "openxr.h").is_file() and (
    DEFAULT_VULKAN_INCLUDE_DIR / "vulkan.h"
).is_file()
HAS_HOST_CC = bool(shutil.which("gcc") or shutil.which("clang"))
HAS_ZIG = bool(shutil.which("zig"))
HAS_CARGO = bool(shutil.which("cargo"))


def _has_system_visible_tools() -> bool:
    for tool in ("cargo", "rustc", "zig"):
        found = shutil.which(tool, path="/usr/bin:/bin")
        if not found or not Path(found).resolve().is_relative_to("/usr/bin"):
            return False
    return True


HAS_SYSTEM_VISIBLE_TOOLS = _has_system_visible_tools()


def _sample_render_report() -> dict[str, Any]:
    def _eye(idx: int, fnv: str) -> dict[str, Any]:
        return {
            "acquire_result": "XR_SUCCESS",
            "image_index": idx,
            "wait_result": "XR_SUCCESS",
            "render_submitted": True,
            "readback_verified": True,
            "width": 320,
            "height": 240,
            "verified_pixel_count": 76800,
            "bg_pixels_verified": 57600,
            "center_pixels_verified": 19200,
            "mismatched_pixels": 0,
            "pixel_fnv1a": fnv,
            "release_result": "XR_SUCCESS",
        }

    def _frame(i: int, t: int) -> dict[str, Any]:
        return {
            "frame_index": i,
            "wait_frame_result": "XR_SUCCESS",
            "should_render": True,
            "predicted_display_time": t,
            "predicted_display_period": 16000000,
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
            "left_eye": _eye(i, "fe4a921cda97cb25"),
            "right_eye": _eye(i, "4548b9574a0f7325"),
            "distinct_eye_renders": True,
            "submitted_layer_count": 1,
            "submitted_projection_views": 2,
            "end_frame_result": "XR_SUCCESS",
        }

    return {
        "tool": "frico-xr-stereo-frame",
        "mode": "render",
        "session_mode": "vulkan_graphics_stereo",
        "emulation_boundaries": {
            "simulated_hmd_system": True,
            "software_vulkan_renderer": True,
            "allow_software_gpu": True,
            "not_physical_pico4_gpu_or_display": True,
            "scope_note": "emulation only",
        },
        "loader_ok": True,
        "vulkan_loader_ok": True,
        "enumerate_extensions_result": "XR_SUCCESS",
        "extension_count": 46,
        "vulkan_enable2_advertised": True,
        "create_instance_result": "XR_SUCCESS",
        "negotiated_api_version": "1.1",
        "runtime_name": "Monado(XRT) by Collabora et al 'v25.1.0'",
        "runtime_version": "25.1.0",
        "get_system_result": "XR_SUCCESS",
        "get_system_properties_result": "XR_SUCCESS",
        "system_name": EXPECTED_SIMULATED_SYSTEM_NAME,
        "orientation_tracking": True,
        "position_tracking": True,
        "stereo_view_count": 2,
        "recommended_view_size": [320, 240],
        "graphics_requirements_result": "XR_SUCCESS",
        "xr_create_vulkan_instance_result": "XR_SUCCESS",
        "vk_create_instance_result": "VK_SUCCESS",
        "xr_get_vulkan_device_result": "XR_SUCCESS",
        "vulkan_device_name": "llvmpipe (LLVM 21.1.5, 128 bits)",
        "vulkan_device_type": "VK_PHYSICAL_DEVICE_TYPE_CPU",
        "software_renderer": True,
        "software_renderer_rejected": False,
        "xr_create_vulkan_device_result": "XR_SUCCESS",
        "vk_create_device_result": "VK_SUCCESS",
        "create_session_result": "XR_SUCCESS",
        "swapchain_format_count": 10,
        "swapchain_format_selected": "VK_FORMAT_R8G8B8A8_UNORM",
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
        "total_wait_frames": 2,
        "frame_attempts_recorded": 2,
        "rendered_frames_submitted": 2,
        "frames": [_frame(0, 492621928), _frame(1, 524621928)],
        "end_session_result": "XR_SUCCESS",
        "negative_controls": {
            "wait_frame_before_begin_result": None,
            "end_session_before_begin_result": None,
            "release_without_acquire_result": None,
            "end_frame_without_begin_result": None,
            "negative_control_passed": False,
        },
        "error_detail": None,
        "session_lifecycle_ok": True,
    }


class TestStereoFrameDiagnostic(unittest.TestCase):
    def test_contract_reuses_pinned_closure_and_declares_emulation_boundaries(
        self,
    ) -> None:
        c = stereo_frame_contract()
        self.assertEqual(c["graphics_extension"], "XR_KHR_vulkan_enable2")
        self.assertEqual(c["reused_closure"]["unique_package_count"], 51)
        self.assertEqual(c["reused_closure"]["total_compressed_bytes"], 197_409_859)
        self.assertTrue(c["emulation_boundaries"]["simulated_hmd_only"])
        self.assertTrue(c["emulation_boundaries"]["lavapipe_emulation_only"])
        self.assertTrue(
            c["emulation_boundaries"]["software_gpu_requires_explicit_opt_in"]
        )
        self.assertFalse(
            c["emulation_boundaries"]["claims_physical_pico4_gpu_or_display"]
        )

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["stereo-frame-contract", "--format", "json"])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed["contract_name"], c["contract_name"])

    def test_evaluator_accepts_valid_stereo_render_and_rejects_headless_or_corrupt_evidence(
        self,
    ) -> None:
        good = _sample_render_report()
        ok, errs, summary = evaluate_stereo_frame_outcome(
            "stereo_vulkan_render", 0, good, "", "", True
        )
        self.assertTrue(ok, errs)
        self.assertEqual(summary["rendered_frames_submitted"], 2)

        # Reject headless report masquerading as graphics stereo render
        headless_fake = dict(good, session_mode="headless_no_swapchain")
        ok_hl, _, _ = evaluate_stereo_frame_outcome(
            "stereo_vulkan_render", 0, headless_fake, "", "", True
        )
        self.assertFalse(ok_hl)

        # Reject missing socket, nonzero rc, wrong system_name, missing STOPPING, un-opted software GPU
        ok_ns, _, _ = evaluate_stereo_frame_outcome(
            "stereo_vulkan_render", 0, good, "", "", False
        )
        self.assertFalse(ok_ns)
        for key, bad_val in (
            ("system_name", "Simulated HMD"),
            ("swapchains_created", 1),
            ("session_states", ["IDLE", "READY", "FOCUSED"]),
            ("software_renderer", False),
            ("vulkan_device_type", "VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU"),
            ("end_session_result", "XR_ERROR_SESSION_NOT_STOPPING"),
            ("session_lifecycle_ok", False),
        ):
            mut = dict(good, **{key: bad_val})
            ok_m, _, _ = evaluate_stereo_frame_outcome(
                "stereo_vulkan_render", 0, mut, "", "", True
            )
            self.assertFalse(ok_m, f"must reject {key}={bad_val!r}")

        # Reject identical left/right eye renders, pixel mismatch, missing release, empty submission, non-monotonic time
        for mutator_name, mutator in (
            (
                "identical_eye_hashes",
                lambda r: r["frames"][0]["right_eye"].__setitem__(
                    "pixel_fnv1a", r["frames"][0]["left_eye"]["pixel_fnv1a"]
                ),
            ),
            (
                "distinct_flag_false",
                lambda r: r["frames"][0].__setitem__("distinct_eye_renders", False),
            ),
            (
                "pixel_mismatch",
                lambda r: r["frames"][0]["left_eye"].__setitem__(
                    "mismatched_pixels", 1
                ),
            ),
            (
                "unreleased_image",
                lambda r: r["frames"][0]["right_eye"].__setitem__(
                    "release_result", None
                ),
            ),
            (
                "wait_timeout_expired",
                lambda r: r["frames"][0]["left_eye"].__setitem__(
                    "wait_result", "XR_TIMEOUT_EXPIRED"
                ),
            ),
            (
                "failed_attempt_mismatch",
                lambda r: r.__setitem__("frame_attempts_recorded", 3),
            ),
            (
                "invalid_view_orientation",
                lambda r: r["frames"][0].__setitem__("views_orientation_valid", False),
            ),
            (
                "invalid_view_position",
                lambda r: r["frames"][0].__setitem__("views_position_valid", False),
            ),
            (
                "empty_layer_submission",
                lambda r: r["frames"][0].__setitem__("submitted_layer_count", 0),
            ),
            (
                "non_monotonic_display_time",
                lambda r: r["frames"][1].__setitem__(
                    "predicted_display_time", r["frames"][0]["predicted_display_time"]
                ),
            ),
            (
                "false_hardware_boundary",
                lambda r: r["emulation_boundaries"].__setitem__(
                    "not_physical_pico4_gpu_or_display", False
                ),
            ),
        ):
            mut = json.loads(json.dumps(good))
            mutator(mut)
            ok_m, _, _ = evaluate_stereo_frame_outcome(
                "stereo_vulkan_render", 0, mut, "", "", True
            )
            self.assertFalse(ok_m, f"must reject {mutator_name}")

    def test_evaluator_negative_controls_require_genuine_errors(self) -> None:
        base = _sample_render_report()

        # 1. No ICD control
        no_icd = dict(
            base,
            get_system_result="XR_ERROR_RUNTIME_FAILURE",
            create_session_result=None,
            swapchains_created=0,
            rendered_frames_submitted=0,
            frames=[],
            session_lifecycle_ok=False,
        )
        ok, errs, _ = evaluate_stereo_frame_outcome(
            "stereo_negative_no_icd", 1, no_icd, "", "XRT_ERROR_VULKAN", True
        )
        self.assertTrue(ok, errs)
        ok_nolog, _, _ = evaluate_stereo_frame_outcome(
            "stereo_negative_no_icd", 1, no_icd, "", "unrelated log", True
        )
        self.assertFalse(ok_nolog)
        ok_fake, _, _ = evaluate_stereo_frame_outcome(
            "stereo_negative_no_icd", 0, base, "", "XRT_ERROR_VULKAN", True
        )
        self.assertFalse(ok_fake)

        # 2. Software GPU rejection control
        sw_rej = json.loads(json.dumps(base))
        sw_rej["emulation_boundaries"]["allow_software_gpu"] = False
        sw_rej["software_renderer_rejected"] = True
        sw_rej["create_session_result"] = None
        sw_rej["rendered_frames_submitted"] = 0
        sw_rej["frames"] = []
        sw_rej["session_lifecycle_ok"] = False
        ok_sw, errs_sw, _ = evaluate_stereo_frame_outcome(
            "stereo_negative_software_gpu_rejected", 1, sw_rej, "", "", True
        )
        self.assertTrue(ok_sw, errs_sw)
        ok_sw_bad, _, _ = evaluate_stereo_frame_outcome(
            "stereo_negative_software_gpu_rejected", 0, base, "", "", True
        )
        self.assertFalse(ok_sw_bad)

        # 3. Missing graphics requirements control
        miss_req = json.loads(json.dumps(base))
        miss_req["mode"] = "negative-missing-graphics-req"
        miss_req["graphics_requirements_result"] = None
        miss_req["create_session_result"] = (
            "XR_ERROR_GRAPHICS_REQUIREMENTS_CALL_MISSING"
        )
        miss_req["rendered_frames_submitted"] = 0
        miss_req["frames"] = []
        miss_req["session_lifecycle_ok"] = False
        miss_req["negative_controls"]["negative_control_passed"] = True
        ok_mr, errs_mr, _ = evaluate_stereo_frame_outcome(
            "stereo_negative_missing_graphics_req", 0, miss_req, "", "", True
        )
        self.assertTrue(ok_mr, errs_mr)
        miss_req_bad = dict(miss_req, create_session_result="XR_SUCCESS")
        ok_mr_bad, _, _ = evaluate_stereo_frame_outcome(
            "stereo_negative_missing_graphics_req", 0, miss_req_bad, "", "", True
        )
        self.assertFalse(ok_mr_bad)

        # 4. Lifecycle ordering control
        neg_lc = json.loads(json.dumps(base))
        neg_lc["mode"] = "negative-lifecycle-order"
        neg_lc["rendered_frames_submitted"] = 0
        neg_lc["frames"] = []
        neg_lc["session_lifecycle_ok"] = False
        neg_lc["negative_controls"] = {
            "wait_frame_before_begin_result": "XR_ERROR_SESSION_NOT_RUNNING",
            "end_session_before_begin_result": "XR_ERROR_SESSION_NOT_RUNNING",
            "release_without_acquire_result": "XR_ERROR_CALL_ORDER_INVALID",
            "end_frame_without_begin_result": "XR_ERROR_CALL_ORDER_INVALID",
            "negative_control_passed": True,
        }
        ok_lc, errs_lc, _ = evaluate_stereo_frame_outcome(
            "stereo_negative_lifecycle_order", 0, neg_lc, "", "", True
        )
        self.assertTrue(ok_lc, errs_lc)
        neg_lc_bad = json.loads(json.dumps(neg_lc))
        neg_lc_bad["negative_controls"]["release_without_acquire_result"] = "XR_SUCCESS"
        ok_lc_bad, _, _ = evaluate_stereo_frame_outcome(
            "stereo_negative_lifecycle_order", 0, neg_lc_bad, "", "", True
        )
        self.assertFalse(ok_lc_bad)

        # 5. Missing service control
        no_svc = dict(
            base,
            create_instance_result="XR_ERROR_RUNTIME_FAILURE",
            create_session_result=None,
            rendered_frames_submitted=0,
            frames=[],
            session_lifecycle_ok=False,
        )
        ok_ns, errs_ns, _ = evaluate_stereo_frame_outcome(
            "stereo_negative_no_service", 1, no_svc, "", "", False
        )
        self.assertTrue(ok_ns, errs_ns)
        ok_ns_bad, _, _ = evaluate_stereo_frame_outcome(
            "stereo_negative_no_service", 1, no_svc, "", "", True
        )
        self.assertFalse(ok_ns_bad)

    def test_work_dir_guards_enforced_before_staging(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-stereo-guard-") as td:
            p = Path(td)
            pkgs = p / "pkgs"
            pkgs.mkdir()
            with self.assertRaises(DriverSmokeError):
                run_stereo_frame_diagnostic(pkgs, pkgs, dry_run=True)
            with self.assertRaises(DriverSmokeError):
                run_stereo_frame_diagnostic(pkgs, p / "work", frames=0, dry_run=True)

    @unittest.skipUnless(
        HAS_OXR_VK_HDRS and HAS_HOST_CC and HAS_CARGO,
        "Requires nightly Cargo, a host linker, and Khronos headers",
    )
    def test_host_compile_and_negative_no_runtime_and_headless_only_rejection(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-stereo-host-") as td:
            tmp = Path(td)
            host_bin = compile_stereo_frame_client(
                tmp / "frico-xr-stereo-frame",
                src_path=DEFAULT_STEREO_SRC_PATH,
                work_dir=tmp,
                arch="host",
            )
            # 1. Missing XR_RUNTIME_JSON must exit 1 with clean XR_ERROR_RUNTIME_UNAVAILABLE JSON
            iso_env = {
                "PATH": "/usr/bin:/bin",
                "HOME": str(tmp / "empty_home"),
                "XDG_CONFIG_HOME": str(tmp / "empty_cfg"),
                "XDG_CONFIG_DIRS": str(tmp / "empty_cfg"),
                "XDG_DATA_HOME": str(tmp / "empty_data"),
                "XDG_DATA_DIRS": str(tmp / "empty_data"),
                "XR_API_LAYER_PATH": str(tmp / "empty_layers"),
                "XR_RUNTIME_JSON": str(tmp / "missing_runtime.json"),
            }
            for k in ("HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XR_API_LAYER_PATH"):
                Path(iso_env[k]).mkdir(parents=True, exist_ok=True)
            proc = subprocess.run(
                [str(host_bin), "--allow-software-gpu"],
                env=iso_env,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            rep = json.loads(proc.stdout)
            self.assertEqual(rep["tool"], "frico-xr-stereo-frame")
            self.assertEqual(rep["session_mode"], "vulkan_graphics_stereo")
            self.assertEqual(
                rep["enumerate_extensions_result"], "XR_ERROR_RUNTIME_UNAVAILABLE"
            )
            self.assertEqual(rep["rendered_frames_submitted"], 0)
            self.assertFalse(rep["session_lifecycle_ok"])

            # 2. Against a headless-only mock runtime (no XR_KHR_vulkan_enable2), client must refuse headless fallback
            mock_src = REPO_ROOT / "xr/tests/mock_openxr_runtime.c"
            cc = os.environ.get("CC") or shutil.which("gcc") or shutil.which("clang")
            if mock_src.is_file() and cc:
                mock_so = tmp / "libmock_oxr.so"
                subprocess.run(
                    [
                        cc,
                        "-std=c11",
                        "-shared",
                        "-fPIC",
                        "-fvisibility=hidden",
                        "-I",
                        str(tmp / "hdr_inc_host"),
                        str(mock_src),
                        "-o",
                        str(mock_so),
                    ],
                    check=True,
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                manifest = tmp / "mock_rt.json"
                manifest.write_text(
                    json.dumps(
                        {
                            "file_format_version": "1.0.0",
                            "runtime": {
                                "name": "HeadlessOnlyMock",
                                "library_path": str(mock_so),
                            },
                        }
                    ),
                    encoding="utf-8",
                )
                env2 = {
                    **iso_env,
                    "XR_RUNTIME_JSON": str(manifest),
                    "FRICO_MOCK_PROFILE": "steam_frame_ref",
                }
                proc2 = subprocess.run(
                    [str(host_bin), "--allow-software-gpu"],
                    env=env2,
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(proc2.returncode, 1)
                rep2 = json.loads(proc2.stdout)
                self.assertEqual(rep2["enumerate_extensions_result"], "XR_SUCCESS")
                self.assertEqual(
                    rep2["error_detail"],
                    "failed resolving XR_KHR_vulkan_enable2 entry points",
                )
                self.assertIsNone(rep2["create_session_result"])
                self.assertEqual(rep2["rendered_frames_submitted"], 0)
                self.assertFalse(rep2["session_lifecycle_ok"])

    @unittest.skipUnless(
        HAS_OXR_VK_HDRS and HAS_ZIG and HAS_CARGO,
        "Requires nightly Cargo, Zig, and Khronos headers",
    )
    def test_arm64_cross_compile_produces_elf64_aarch64(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-stereo-arm64-") as td:
            tmp = Path(td)
            arm_bin = compile_stereo_frame_client(
                tmp / "frico-xr-stereo-frame-aarch64",
                src_path=DEFAULT_STEREO_SRC_PATH,
                work_dir=tmp,
                arch="aarch64",
                timeout_seconds=90,
            )
            raw = arm_bin.read_bytes()
            self.assertEqual(raw[:4], b"\x7fELF")
            self.assertEqual(raw[4:6], b"\x02\x01")  # ELFCLASS64, little-endian
            self.assertEqual(int.from_bytes(raw[18:20], "little"), 183)  # EM_AARCH64
            self.assertLessEqual(len(raw), 2 * 1024**2)
            self.assertIn(b"/lib/ld-linux-aarch64.so.1\0", raw)
            self.assertNotIn(b"audio-barrier requires --mode render --frames 2", raw)

    def test_visible_encoded_rustflags_remaps_roots_and_refuses_bad_inputs(
        self,
    ) -> None:
        rustup = Path("/private/home with space/.rustup")
        sysroot = rustup / "toolchains/nightly-x86_64-unknown-linux-gnu"
        build = Path("/private/work dir/stereo-aarch64-12345678")
        encoded = _visible_encoded_rustflags(
            crate_root=Path("/private/source tree/xr/driver/stereo-frame"),
            build_root=build,
            hdr_root=Path("/private/work dir/hdr_inc_aarch64"),
            cargo_home=build / "cargo",
            cargo_registry=Path("/private/home with space/.cargo/registry"),
            rustup_home=rustup,
            sysroot=sysroot,
        )
        args = encoded.split("\x1f")
        self.assertEqual(args[0], "-Zthreads=4")
        self.assertIn(f"--remap-path-prefix={rustup}=/rustup", args)
        self.assertIn(f"--remap-path-prefix={sysroot}=/rust", args)
        self.assertLess(
            args.index(f"--remap-path-prefix={rustup}=/rustup"),
            args.index(f"--remap-path-prefix={sysroot}=/rust"),
        )
        self.assertIn(f"--remap-path-prefix={build}=/tmp", args)
        self.assertIn(
            f"--remap-path-prefix={build / 'cargo/registry'}=/cargo/registry", args
        )
        self.assertLess(
            args.index(f"--remap-path-prefix={build}=/tmp"),
            args.index(
                f"--remap-path-prefix={build / 'cargo/registry'}=/cargo/registry"
            ),
        )
        self.assertIn(
            "--remap-path-prefix=/private/source tree/xr/driver/stereo-frame=/src",
            args,
        )
        with self.assertRaises(DriverSmokeError):
            _visible_encoded_rustflags(
                crate_root=Path("/private/bad\x1fpath"),
                build_root=build,
                hdr_root=Path("/private/hdr"),
                cargo_home=build / "cargo",
                cargo_registry=Path("/private/reg"),
                rustup_home=rustup,
                sysroot=sysroot,
            )
        with tempfile.TemporaryDirectory(prefix="frico-visible-refusal-") as td:
            tmp = Path(td)
            with self.assertRaises(DriverSmokeError):
                compile_stereo_frame_client(
                    tmp / "out",
                    work_dir=tmp,
                    arch="host",
                    visible_capture=True,
                )
            with self.assertRaises(DriverSmokeError):
                compile_stereo_frame_client(
                    tmp / "out",
                    work_dir=tmp,
                    arch="aarch64",
                    glibc_target="aarch64-linux-gnu.2.38",
                    visible_capture=True,
                )
            alt_crate = tmp / "alt"
            (alt_crate / "src").mkdir(parents=True)
            (alt_crate / "Cargo.toml").write_text(
                "[package]\nname='x'\n", encoding="utf-8"
            )
            alt_main = alt_crate / "src/main.rs"
            alt_main.write_text("fn main() {}\n", encoding="utf-8")
            with self.assertRaises(DriverSmokeError):
                compile_stereo_frame_client(
                    tmp / "out",
                    src_path=alt_main,
                    work_dir=tmp,
                    arch="aarch64",
                    visible_capture=True,
                )

    @unittest.skipUnless(
        HAS_OXR_VK_HDRS and HAS_SYSTEM_VISIBLE_TOOLS,
        "Requires /usr/bin nightly Cargo, rustc, Zig, and Khronos headers",
    )
    def test_visible_arm64_cross_compile_is_reproducible_and_redacts_private_roots(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-stereo-vis-repro-") as td:
            tmp = Path(td).resolve()
            work_short = tmp / "w1"
            work_long = tmp / "longer work dir two"
            work_short.mkdir(mode=0o700)
            work_long.mkdir(mode=0o700)
            out1 = compile_stereo_frame_client(
                work_short / "stereo-visible-1",
                work_dir=work_short,
                timeout_seconds=90,
                visible_capture=True,
            )
            out2 = compile_stereo_frame_client(
                work_long / "stereo-visible-2",
                work_dir=work_long,
                timeout_seconds=90,
                visible_capture=True,
            )
            raw1 = out1.read_bytes()
            raw2 = out2.read_bytes()
            self.assertEqual(raw1, raw2)
            self.assertEqual(raw1[:4], b"\x7fELF")
            self.assertEqual(raw1[4:6], b"\x02\x01")
            self.assertEqual(int.from_bytes(raw1[18:20], "little"), 183)
            self.assertLessEqual(len(raw1), 2 * 1024**2)
            self.assertIn(b"/lib/ld-linux-aarch64.so.1\0", raw1)
            for forbidden in (
                str(tmp).encode(),
                str(work_short).encode(),
                str(work_long).encode(),
                str(REPO_ROOT.resolve()).encode(),
                str(Path.home().resolve()).encode(),
                b"stereo-aarch64-",
                b".rustup",
                b".cargo",
            ):
                self.assertNotIn(forbidden, raw1)

    def test_audio_barrier_rejects_incompatible_options_and_wires_feature(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-audio-barrier-refusal-") as td:
            tmp = Path(td)
            with self.assertRaises(DriverSmokeError):
                compile_stereo_frame_client(
                    tmp / "out",
                    work_dir=tmp,
                    visible_capture=True,
                    audio_barrier=True,
                )
            with self.assertRaises(DriverSmokeError):
                compile_stereo_frame_client(
                    tmp / "out",
                    work_dir=tmp,
                    arch="host",
                    audio_barrier=True,
                )
            with self.assertRaises(DriverSmokeError):
                compile_stereo_frame_client(
                    tmp / "out",
                    work_dir=tmp,
                    arch="aarch64",
                    glibc_target="aarch64-linux-gnu.2.38",
                    audio_barrier=True,
                )
            alt_crate = tmp / "alt"
            (alt_crate / "src").mkdir(parents=True)
            (alt_crate / "Cargo.toml").write_text(
                "[package]\nname='x'\n", encoding="utf-8"
            )
            alt_main = alt_crate / "src/main.rs"
            alt_main.write_text("fn main() {}\n", encoding="utf-8")
            with self.assertRaises(DriverSmokeError):
                compile_stereo_frame_client(
                    tmp / "out",
                    src_path=alt_main,
                    work_dir=tmp,
                    arch="aarch64",
                    audio_barrier=True,
                )
            with self.assertRaises(DriverSmokeError):
                _compile_openxr_client(
                    tmp / "out",
                    manifest=DEFAULT_STEREO_SRC_PATH.parent.parent / "Cargo.toml",
                    bin_name="stereo-frame",
                    features=("--features", "audio-barrier"),
                    openxr_include_dir=DEFAULT_OPENXR_INCLUDE_DIR,
                    vulkan_include_dir=DEFAULT_VULKAN_INCLUDE_DIR,
                    work_dir=tmp,
                    arch="aarch64",
                    glibc_target="aarch64-linux-gnu.2.34",
                    timeout_seconds=60,
                    visible_capture=True,
                )
            with self.assertRaises(DriverSmokeError):
                _compile_openxr_client(
                    tmp / "out",
                    manifest=DEFAULT_STEREO_SRC_PATH.parent.parent / "Cargo.toml",
                    bin_name="stereo-frame",
                    features=(),
                    openxr_include_dir=DEFAULT_OPENXR_INCLUDE_DIR,
                    vulkan_include_dir=DEFAULT_VULKAN_INCLUDE_DIR,
                    work_dir=tmp,
                    arch="aarch64",
                    glibc_target="aarch64-linux-gnu.2.34",
                    timeout_seconds=60,
                    visible_capture=True,
                    audio_barrier=True,
                )
            with self.assertRaises(DriverSmokeError):
                _compile_openxr_client(
                    tmp / "out",
                    manifest=DEFAULT_STEREO_SRC_PATH.parent.parent / "Cargo.toml",
                    bin_name="stereo-frame",
                    features=(),
                    openxr_include_dir=DEFAULT_OPENXR_INCLUDE_DIR,
                    vulkan_include_dir=DEFAULT_VULKAN_INCLUDE_DIR,
                    work_dir=tmp,
                    arch="host",
                    glibc_target="aarch64-linux-gnu.2.34",
                    timeout_seconds=60,
                    audio_barrier=True,
                )
            with mock.patch(
                "frico_xr_driver.stereo_frame._compile_openxr_client",
                return_value=tmp / "stub",
            ) as mocked:
                compile_stereo_frame_client(tmp / "default", work_dir=tmp)
                self.assertEqual(mocked.call_args.kwargs["features"], ())
                self.assertFalse(mocked.call_args.kwargs["visible_capture"])
                self.assertFalse(mocked.call_args.kwargs["audio_barrier"])

                compile_stereo_frame_client(
                    tmp / "visible", work_dir=tmp, visible_capture=True
                )
                self.assertEqual(mocked.call_args.kwargs["features"], ())
                self.assertTrue(mocked.call_args.kwargs["visible_capture"])
                self.assertFalse(mocked.call_args.kwargs["audio_barrier"])

                compile_stereo_frame_client(
                    tmp / "barrier", work_dir=tmp, audio_barrier=True
                )
                self.assertEqual(mocked.call_args.kwargs["features"], ())
                self.assertFalse(mocked.call_args.kwargs["visible_capture"])
                self.assertTrue(mocked.call_args.kwargs["audio_barrier"])

    @unittest.skipUnless(
        HAS_OXR_VK_HDRS and HAS_SYSTEM_VISIBLE_TOOLS,
        "Requires /usr/bin nightly Cargo, rustc, Zig, and Khronos headers",
    )
    def test_audio_barrier_isolates_compiler_env_from_hostile_caller_flags(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-audio-barrier-env-") as td:
            tmp = Path(td).resolve()
            captured: dict[str, Any] = {}

            def fake_std(
                cargo: str,
                manifest: Path,
                build: Path,
                env: dict[str, str],
                arch: str,
                deadline: float,
                timeout: int,
            ) -> tuple[list[str], Path]:
                captured["std_env"] = dict(env)
                return [], Path("/usr/lib/rustlib/sysroot")

            def fake_build(
                cmd: list[str],
                env: dict[str, str],
                cwd: Path,
                arch: str,
                deadline: float,
                timeout: int,
            ) -> str:
                captured["cmd"] = list(cmd)
                captured["env"] = dict(env)
                artifact = cwd / "target/aarch64-unknown-linux-gnu/release/stereo-frame"
                artifact.parent.mkdir(parents=True, exist_ok=True)
                artifact.write_bytes(b"\x7fELFdummy")
                return ""

            hostile_env = {
                "PATH": f"{tmp / 'hostile-bin'}:/usr/bin:/bin",
                "RUSTC": str(tmp / "hostile-rustc"),
                "RUSTC_WRAPPER": str(tmp / "hostile-wrapper"),
                "RUSTC_WORKSPACE_WRAPPER": str(tmp / "hostile-workspace-wrapper"),
                "RUSTFLAGS": "--cfg=hostile_flag -C link-arg=-Wl,--hostile",
                "CARGO_ENCODED_RUSTFLAGS": "--cfg=hostile_encoded",
                "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS": "--cfg=hostile_target",
                "CARGO_BUILD_RUSTC": str(tmp / "hostile-build-rustc"),
                "CARGO_BUILD_RUSTC_WRAPPER": str(tmp / "hostile-build-wrapper"),
                "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER": str(
                    tmp / "hostile-build-ws-wrapper"
                ),
                "CARGO_HOME": str(tmp / "hostile-cargo-home"),
                "RUSTUP_HOME": str(tmp / "hostile-rustup-home"),
                "BINDGEN_EXTRA_CLANG_ARGS": "--hostile-bindgen",
            }
            with (
                mock.patch.dict(os.environ, hostile_env, clear=False),
                mock.patch(
                    "frico_xr_driver.stereo_frame._stereo_arm64_std",
                    side_effect=fake_std,
                ),
                mock.patch(
                    "frico_xr_driver.stereo_frame._run_stereo_build",
                    side_effect=fake_build,
                ),
            ):
                compile_stereo_frame_client(
                    tmp / "stereo-barrier-stub",
                    work_dir=tmp,
                    arch="aarch64",
                    timeout_seconds=120,
                    audio_barrier=True,
                )

            cmd: list[str] = captured["cmd"]
            env: dict[str, str] = captured["env"]
            self.assertTrue(Path(cmd[0]).resolve().is_relative_to("/usr/bin"))
            self.assertIn("audio-barrier", cmd)
            self.assertNotIn("visible-capture", cmd)
            self.assertEqual(env["PATH"], "/usr/bin:/bin")
            self.assertTrue(Path(env["RUSTC"]).resolve().is_relative_to("/usr/bin"))
            self.assertEqual(env["RUSTC_WRAPPER"], "")
            self.assertEqual(env["RUSTC_WORKSPACE_WRAPPER"], "")
            self.assertNotIn("RUSTFLAGS", env)
            self.assertNotIn("CARGO_BUILD_RUSTC", env)
            self.assertNotIn("CARGO_BUILD_RUSTC_WRAPPER", env)
            self.assertNotIn("CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER", env)
            self.assertNotIn("CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS", env)
            self.assertNotIn("BINDGEN_EXTRA_CLANG_ARGS", env)
            self.assertNotEqual(env["CARGO_HOME"], hostile_env["CARGO_HOME"])
            self.assertNotEqual(env["RUSTUP_HOME"], hostile_env["RUSTUP_HOME"])
            self.assertTrue(Path(env["CARGO_HOME"]).resolve().is_relative_to(tmp))
            encoded = env["CARGO_ENCODED_RUSTFLAGS"]
            self.assertTrue(encoded.startswith("-Zthreads=4\x1f--remap-path-prefix="))
            self.assertNotIn("hostile", encoded)

    @unittest.skipUnless(
        HAS_OXR_VK_HDRS and HAS_SYSTEM_VISIBLE_TOOLS,
        "Requires /usr/bin nightly Cargo, rustc, Zig, and Khronos headers",
    )
    def test_audio_barrier_arm64_cross_compile_ignores_hostile_wrappers(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-stereo-barrier-arm64-") as td:
            tmp = Path(td).resolve()
            sentinel = tmp / "hostile-ran"
            hostile_bin = tmp / "hostile-bin"
            hostile_bin.mkdir(mode=0o700)
            trap_script = f"#!/bin/sh\necho hit > {sentinel}\nexit 99\n"
            for name in (
                "wrapper",
                "ws-wrapper",
                "cargo",
                "rustc",
                "zig",
            ):
                script = hostile_bin / name
                script.write_text(trap_script, encoding="utf-8")
                script.chmod(0o700)
            hostile_cargo_home = tmp / "hostile-cargo"
            hostile_cargo_home.mkdir(mode=0o700)
            (hostile_cargo_home / "config.toml").write_text(
                f'[build]\nrustc-wrapper = "{hostile_bin / "wrapper"}"\n'
                f'rustc-workspace-wrapper = "{hostile_bin / "ws-wrapper"}"\n'
                'rustflags = ["--cfg=hostile_config"]\n',
                encoding="utf-8",
            )
            hostile_env = {
                "PATH": f"{hostile_bin}:/usr/bin:/bin",
                "RUSTC": str(hostile_bin / "rustc"),
                "RUSTC_WRAPPER": str(hostile_bin / "wrapper"),
                "RUSTC_WORKSPACE_WRAPPER": str(hostile_bin / "ws-wrapper"),
                "RUSTFLAGS": "--cfg=hostile_flag -C link-arg=-Wl,--hostile",
                "CARGO_ENCODED_RUSTFLAGS": "--cfg=hostile_encoded",
                "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS": "--cfg=hostile_target",
                "CARGO_BUILD_RUSTC_WRAPPER": str(hostile_bin / "wrapper"),
                "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER": str(hostile_bin / "ws-wrapper"),
                "CARGO_HOME": str(hostile_cargo_home),
                "RUSTUP_HOME": str(tmp / "hostile-rustup"),
                "BINDGEN_EXTRA_CLANG_ARGS": "--hostile-bindgen-arg",
            }
            with mock.patch.dict(os.environ, hostile_env, clear=False):
                barrier_bin = compile_stereo_frame_client(
                    tmp / "stereo-audio-barrier",
                    work_dir=tmp,
                    arch="aarch64",
                    timeout_seconds=120,
                    audio_barrier=True,
                )
            self.assertFalse(sentinel.exists())
            barrier_raw = barrier_bin.read_bytes()
            self.assertEqual(barrier_raw[:4], b"\x7fELF")
            self.assertEqual(barrier_raw[4:6], b"\x02\x01")
            self.assertEqual(int.from_bytes(barrier_raw[18:20], "little"), 183)
            self.assertLessEqual(len(barrier_raw), 2 * 1024**2)
            self.assertIn(b"/lib/ld-linux-aarch64.so.1\0", barrier_raw)
            self.assertIn(
                b"audio-barrier requires --mode render --frames 2", barrier_raw
            )
            self.assertIn(b"frico-xr\0", barrier_raw)
            self.assertNotIn(b"/run/xr/captured", barrier_raw)
            for forbidden in (
                str(tmp).encode(),
                str(REPO_ROOT.resolve()).encode(),
                str(Path.home().resolve()).encode(),
                b"stereo-aarch64-",
                b".rustup",
                b".cargo",
            ):
                self.assertNotIn(forbidden, barrier_raw)


if __name__ == "__main__":
    unittest.main()
