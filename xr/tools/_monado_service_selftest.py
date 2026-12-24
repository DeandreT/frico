# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Synthetic regressions behind the Monado service offline self-test command."""

from __future__ import annotations

from collections.abc import Callable
import os
from pathlib import Path
import tempfile
from typing import Any, Protocol

from _monado_service_evidence import (
    EXPECTED_SIMULATED_SYSTEM_NAME,
    _service_execution_errors,
    _simulated_disabled_observation,
    evaluate_headless_session_outcome,
    evaluate_service_probe_outcome,
)
from _monado_service_inputs import ServiceDiagError
import real_monado_openxr_diag as client_diag


class _ResolvePins(Protocol):
    def __call__(
        self,
        repo_root: Path,
        *,
        extra_conflicts: dict[str, list[dict[str, Any]]] | None = None,
    ) -> dict[str, Any]: ...


class _VerifyInputs(Protocol):
    def __call__(
        self, inputs_dir: Path, base_root: Path, icd_root: Path, /, *, repo_root: Path
    ) -> dict[str, Any]: ...


def run_self_test(
    repo_root: Path,
    *,
    resolve_pins: _ResolvePins,
    service_contract: Callable[[Path], dict[str, Any]],
    verify_inputs: _VerifyInputs,
) -> int:
    """Strictly offline self-tests (zero network, zero downloads, zero sandbox execution)."""
    pins = resolve_pins(repo_root)
    assert pins["unique_package_count"] == 51, (
        f"expected 51 unique pkgs (39 driver+2 oxr+10 lavapipe), got {pins['unique_package_count']}"
    )
    assert pins["driver_composed_package_count"] == 39
    assert pins["total_compressed_bytes"] == 197_409_859
    assert {
        name: (
            resolution["chosen"]["version"],
            [pin["version"] for pin in resolution["rejected"]],
        )
        for name, resolution in pins["conflict_resolutions"].items()
    } == {
        "libdrm": ("2.4.134-1", ["2.4.129-1"]),
        "systemd-libs": ("257.7-2.2", ["258.2-2"]),
        "wayland": ("1.26.0-1", ["1.24.0-1"]),
    }

    # Fail closed on any unexpected SHA-256 conflict across manifests
    try:
        resolve_pins(
            repo_root,
            extra_conflicts={
                "zlib": [
                    {
                        "name": "zlib",
                        "repo": "core",
                        "version": "9.9.9-1",
                        "filename": "zlib-9.9.9-1-aarch64.pkg.tar.zst",
                        "url": "https://example.invalid/zlib",
                        "license": ["Zlib"],
                        "size": 100,
                        "sha256": "f" * 64,
                        "source_manifest": "synthetic-conflict",
                    }
                ]
            },
        )
    except ServiceDiagError as exc:
        assert "Unresolved SHA-256 conflict across manifests for package 'zlib'" in str(
            exc
        ), exc
    else:
        raise AssertionError("must fail closed on undeclared manifest SHA-256 conflict")

    contract = service_contract(repo_root)
    assert contract["scope_boundaries"]["simulated_hmd_only"] is True
    assert (
        contract["scope_boundaries"]["claims_real_tracking_input_or_panel_hz"] is False
    )

    # Evaluator positive + negative/contradiction regressions
    synth_exts = [
        {"name": k, "version": v}
        for k, v in client_diag.REQUIRED_MONADO_EXTENSIONS.items()
    ]
    while len(synth_exts) < client_diag.EXPECTED_MONADO_EXTENSION_COUNT:
        synth_exts.append({"name": f"XR_SYNTH_{len(synth_exts)}", "version": 1})

    good_probe = {
        "loader": {"available": True, "status": "ok"},
        "runtime": {
            "available": True,
            "enumerate_extensions_result": "XR_SUCCESS",
            "create_instance_result": "XR_SUCCESS",
            "name": "Monado(XRT) by Collabora et al",
            "version": "25.1.0",
        },
        "hmd": {
            "available": True,
            "get_system_result": "XR_SUCCESS",
            "tracking_capabilities": {
                "orientation_tracking": True,
                "position_tracking": True,
            },
        },
        "stereo_view_configuration": {
            "available": True,
            "view_count": 2,
            "views": [
                {
                    "recommended_image_rect_width": 1280,
                    "recommended_image_rect_height": 1280,
                },
                {
                    "recommended_image_rect_width": 1280,
                    "recommended_image_rect_height": 1280,
                },
            ],
        },
        "display_refresh_rate": {
            "query_status": "enumerated_headless",
            "supported_rates_hz": [20.0],
        },
        "interaction_profile_checks": {
            "profiles": [
                {
                    "profile": "/interaction_profiles/khr/simple_controller",
                    "status": "accepted",
                },
                {
                    "profile": "/interaction_profiles/bytedance/pico4_controller",
                    "status": "accepted",
                },
            ]
        },
        "extensions": {
            "total_count": client_diag.EXPECTED_MONADO_EXTENSION_COUNT,
            "truncated": False,
            "all": synth_exts,
        },
    }
    ok, errs, _ = evaluate_service_probe_outcome(
        "service_lavapipe_probe", 0, good_probe, "", "", True
    )
    assert ok and not errs, errs

    # Reject missing socket, contradictory HMD without ICD, or missing refresh query
    ok_ns, _, _ = evaluate_service_probe_outcome(
        "service_lavapipe_probe", 0, good_probe, "", "", False
    )
    assert not ok_ns, "must reject when socket_ready=False"

    ok_no_icd_bad, _, _ = evaluate_service_probe_outcome(
        "service_no_icd_control", 0, good_probe, "", "XRT_ERROR_VULKAN", True
    )
    assert not ok_no_icd_bad, "no-ICD control must reject hmd.available=True"

    no_icd_good = {
        "loader": {"available": True, "status": "ok"},
        "runtime": {
            "available": True,
            "enumerate_extensions_result": "XR_SUCCESS",
            "create_instance_result": "XR_SUCCESS",
            "name": "Monado",
        },
        "hmd": {
            "available": False,
            "get_system_result": "XR_ERROR_FORM_FACTOR_UNAVAILABLE",
        },
        "stereo_view_configuration": {"available": False, "view_count": 0, "views": []},
        "display_refresh_rate": {"query_status": "skipped_no_hmd"},
        "extensions": {
            "total_count": client_diag.EXPECTED_MONADO_EXTENSION_COUNT,
            "truncated": False,
            "all": synth_exts,
        },
    }
    ok_nicd, errs_nicd, _ = evaluate_service_probe_outcome(
        "service_no_icd_control",
        0,
        no_icd_good,
        "",
        "ERROR [compositor_init_vulkan] XRT_ERROR_VULKAN",
        True,
    )
    assert ok_nicd and not errs_nicd, errs_nicd

    no_icd_instance_failed = dict(
        no_icd_good,
        runtime={
            "available": False,
            "enumerate_extensions_result": "XR_SUCCESS",
            "create_instance_result": "XR_ERROR_RUNTIME_FAILURE",
        },
        hmd={"available": False, "get_system_result": None},
    )
    ok_nicd_instance, errs_nicd_instance, _ = evaluate_service_probe_outcome(
        "service_no_icd_control",
        1,
        no_icd_instance_failed,
        "",
        "VK_ERROR_INCOMPATIBLE_DRIVER",
        True,
    )
    assert ok_nicd_instance and not errs_nicd_instance, errs_nicd_instance

    ok_nicd_nolog, _, _ = evaluate_service_probe_outcome(
        "service_no_icd_control",
        0,
        no_icd_good,
        "",
        "Vulkan loader started\nfailed to create socket",
        True,
    )
    assert not ok_nicd_nolog, (
        "no-ICD control must require genuine Vulkan/ICD failure evidence"
    )
    ok_nicd_crash, _, _ = evaluate_service_probe_outcome(
        "service_no_icd_control", 139, no_icd_good, "", "XRT_ERROR_VULKAN", True
    )
    assert not ok_nicd_crash, (
        "no-ICD control must reject a crashed client even with a valid report"
    )

    good_session_headless = {
        "tool": "frico-xr-headless-session-check",
        "loader_ok": True,
        "enumerate_extensions_result": "XR_SUCCESS",
        "extension_count": client_diag.EXPECTED_MONADO_EXTENSION_COUNT,
        "headless_extension_advertised": True,
        "timespec_extension_advertised": True,
        "create_instance_result": "XR_SUCCESS",
        "runtime_name": "Monado(XRT) by Collabora et al 'v25.1.0'",
        "runtime_version": "25.1.0",
        "get_system_result": "XR_SUCCESS",
        "get_system_properties_result": "XR_SUCCESS",
        "system_name": EXPECTED_SIMULATED_SYSTEM_NAME,
        "orientation_tracking": True,
        "position_tracking": True,
        "stereo_view_count": 2,
        "recommended_view_size": [320, 240],
        "simple_controller_profile_accepted": True,
        "pico4_controller_profile_accepted": True,
        "create_session_result": "XR_SUCCESS",
        "enumerated_refresh_rates_hz": [20.0],
        "saw_session_ready": True,
        "begin_session_result": "XR_SUCCESS",
        "convert_timespec_result": "XR_SUCCESS",
        "converted_display_time": 23180166,
        "wait_frame_result": "XR_SUCCESS",
        "wait_frame_should_render": False,
        "predicted_display_time": 0,
        "predicted_display_period": 0,
        "begin_frame_result": "XR_ERROR_CALL_ORDER_INVALID",
        "locate_time_source": "convert_timespec",
        "locate_display_time": 23180166,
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
        "end_frame_result": None,
        "frame_loop_supported": False,
        "end_session_result": "XR_SUCCESS",
        "session_lifecycle_ok": True,
    }
    ok_s, errs_s, _ = evaluate_headless_session_outcome(0, good_session_headless, True)
    assert ok_s and not errs_s, errs_s

    good_session_frame_loop = {
        **good_session_headless,
        "wait_frame_should_render": True,
        "predicted_display_time": 1000000000,
        "predicted_display_period": 50000000,
        "begin_frame_result": "XR_SUCCESS",
        "locate_time_source": "wait_frame",
        "locate_display_time": 1000000000,
        "end_frame_result": "XR_SUCCESS",
        "frame_loop_supported": True,
    }
    ok_sf, errs_sf, _ = evaluate_headless_session_outcome(
        0, good_session_frame_loop, True
    )
    assert ok_sf and not errs_sf, errs_sf

    for key, invalid in (
        ("system_name", "Simulated HMD"),
        ("begin_session_result", "XR_ERROR_SESSION_NOT_READY"),
        ("locate_time_source", None),
        ("locate_display_time", 0),
        ("convert_timespec_result", "XR_ERROR_TIME_INVALID"),
        ("begin_frame_result", "XR_SUCCESS"),
        ("begin_frame_result", None),
        ("frame_loop_supported", True),
        ("views_math_valid", False),
        ("stereo_view_separation_m", 0.0),
        ("space_position_valid", False),
        ("pico4_controller_profile_accepted", False),
    ):
        bad_session = {**good_session_headless, key: invalid}
        ok_bad, _, _ = evaluate_headless_session_outcome(0, bad_session, True)
        assert not ok_bad, f"must reject invalid {key}={invalid!r} on headless session"

    for key, invalid in (
        ("predicted_display_period", 0),
        ("end_frame_result", None),
        ("frame_loop_supported", False),
    ):
        bad_fl = {**good_session_frame_loop, key: invalid}
        ok_bad, _, _ = evaluate_headless_session_outcome(0, bad_fl, True)
        assert not ok_bad, (
            f"must reject invalid {key}={invalid!r} on frame-loop session"
        )

    assert (
        _simulated_disabled_observation(good_session_headless)
        == "simulated_fallback_observed"
    )
    assert (
        _simulated_disabled_observation(
            dict(good_session_headless, system_name="Simulated HMD")
        )
        == "inconclusive"
    )
    assert (
        _simulated_disabled_observation(
            dict(good_session_headless, system_name="PICO 4")
        )
        == "inconclusive"
    )
    assert (
        _simulated_disabled_observation(
            dict(good_session_headless, get_system_result=None)
        )
        == "inconclusive"
    )
    no_hmd = dict(
        good_session_headless,
        get_system_result="XR_ERROR_FORM_FACTOR_UNAVAILABLE",
        system_name=None,
    )
    assert _simulated_disabled_observation(no_hmd) == "hmd_unavailable"
    assert not _service_execution_errors(
        "test", {"supervisor_rc": 0, "client_timed_out": False}
    )
    assert (
        len(
            _service_execution_errors(
                "test", {"supervisor_rc": 2, "client_timed_out": True}
            )
        )
        == 2
    )

    # FIFO nonblocking rejection check
    with tempfile.TemporaryDirectory(prefix="frico-svc-selftest-") as td:
        td_path = Path(td)
        fifo = td_path / pins["packages"][0]["filename"]
        os.mkfifo(fifo)
        try:
            verify_inputs(td_path, td_path / "b", td_path / "i", repo_root=repo_root)
        except (ServiceDiagError, client_diag.DiagError) as exc:
            if fifo.name not in str(exc) or "non-regular file" not in str(exc):
                raise
        else:
            raise AssertionError(
                "verify_and_stage_service_inputs must reject FIFO without blocking"
            )

    print("PASS: real_monado_service_diag offline self-test succeeded")
    return 0
