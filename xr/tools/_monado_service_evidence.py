# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Validation and negative controls for Monado service and headless reports."""

from __future__ import annotations

from typing import Any

import real_monado_openxr_diag as client_diag

EXPECTED_SIMULATED_SYSTEM_NAME = "Monado: Simulated HMD"


def _report_section(report: dict[str, Any], key: str) -> dict[str, Any]:
    section = report.get(key)
    return section if isinstance(section, dict) else {}


def evaluate_service_probe_outcome(
    case_name: str,
    rc: int,
    report: dict[str, Any] | None,
    client_stderr: str,
    service_log: str,
    socket_ready: bool,
) -> tuple[bool, list[str], dict[str, Any]]:
    """Strictly evaluate frico-xr-probe output against genuine monado-service expectations."""
    errors: list[str] = []
    if not socket_ready:
        errors.append(
            f"{case_name}: monado-service did not create /run/monado_comp_ipc socket"
        )

    summary = client_diag.classify_openxr_outcome(rc, report, client_stderr)
    if summary.get("schema_errors"):
        errors.extend(f"{case_name}: {e}" for e in summary["schema_errors"])
        return False, errors, summary

    assert isinstance(report, dict)
    runtime = report["runtime"]
    hmd = report["hmd"]
    stereo = _report_section(report, "stereo_view_configuration")
    refresh = _report_section(report, "display_refresh_rate")
    profiles_blk = _report_section(report, "interaction_profile_checks")

    if case_name == "service_no_icd_control":
        # A normal probe returns 0 after instance creation, or 1 if creation fails.
        expected_rc = 0 if summary["live_instance_created"] else 1
        if rc != expected_rc:
            errors.append(
                f"{case_name}: expected frico-xr-probe exit code {expected_rc}, got {rc}"
            )
        if summary["loader_available"] is not True or summary["loader_status"] != "ok":
            errors.append(f"{case_name}: loader must be ok")
        if summary["enumerate_extensions_result"] != "XR_SUCCESS":
            errors.append(
                f"{case_name}: expected XR_SUCCESS extension enumeration over real loader, "
                f"got {summary['enumerate_extensions_result']!r}"
            )
        if summary["extension_count"] != client_diag.EXPECTED_MONADO_EXTENSION_COUNT:
            errors.append(
                f"{case_name}: expected {client_diag.EXPECTED_MONADO_EXTENSION_COUNT} Monado extensions, "
                f"got {summary['extension_count']}"
            )
        if (
            summary["live_hmd_reported"] is not False
            or hmd.get("get_system_result") == "XR_SUCCESS"
        ):
            errors.append(
                f"{case_name}: hmd.available must be false without Vulkan ICD"
            )
        # Require genuine Vulkan / ICD failure evidence in service log or client stderr
        log_lines = f"{service_log}\n{client_stderr}".lower().splitlines()
        if not any(
            "vk_error_" in line
            or "xrt_error_vulkan" in line
            or (
                any(component in line for component in ("vulkan", "vk_", "icd"))
                and any(
                    failure in line
                    for failure in (
                        "fail",
                        "no drivers",
                        "not found",
                        "could not",
                        "cannot",
                    )
                )
            )
            for line in log_lines
        ):
            errors.append(
                f"{case_name}: missing Vulkan/ICD initialization failure evidence in service/client logs"
            )
        # Reject contradictory claim of stereo views or refresh rates when HMD is unavailable
        if stereo.get("available") is True or stereo.get("view_count", 0) != 0:
            errors.append(
                f"{case_name}: contradictory stereo views reported while HMD unavailable"
            )
        if refresh.get("query_status") == "enumerated_headless":
            errors.append(
                f"{case_name}: contradictory headless refresh query succeeded without HMD/ICD"
            )
    elif case_name == "service_lavapipe_probe":
        if rc != 0:
            errors.append(f"{case_name}: expected frico-xr-probe exit code 0, got {rc}")
        if summary["classification"] != "hmd_reported":
            errors.append(
                f"{case_name}: expected classification 'hmd_reported', got {summary['classification']!r}"
            )
        if summary["loader_available"] is not True or summary["loader_status"] != "ok":
            errors.append(f"{case_name}: loader must be ok")
        if summary["enumerate_extensions_result"] != "XR_SUCCESS":
            errors.append(
                f"{case_name}: enumerate_extensions_result must be XR_SUCCESS"
            )
        if summary["extension_count"] != client_diag.EXPECTED_MONADO_EXTENSION_COUNT:
            errors.append(
                f"{case_name}: expected {client_diag.EXPECTED_MONADO_EXTENSION_COUNT} extensions"
            )
        rt_name = runtime.get("name")
        if not isinstance(rt_name, str) or "Monado" not in rt_name:
            errors.append(
                f"{case_name}: expected runtime.name containing 'Monado', got {rt_name!r}"
            )
        if runtime.get("available") is not True or hmd.get("available") is not True:
            errors.append(
                f"{case_name}: expected runtime.available=true and hmd.available=true"
            )
        if hmd.get("get_system_result") != "XR_SUCCESS":
            errors.append(
                f"{case_name}: expected hmd.get_system_result='XR_SUCCESS', got {hmd.get('get_system_result')!r}"
            )
        tracking = (
            hmd.get("tracking_capabilities")
            if isinstance(hmd.get("tracking_capabilities"), dict)
            else {}
        )
        if (
            tracking.get("orientation_tracking") is not True
            or tracking.get("position_tracking") is not True
        ):
            errors.append(
                f"{case_name}: expected simulated HMD orientation+position tracking capability flags true"
            )
        if stereo.get("available") is not True or stereo.get("view_count") != 2:
            errors.append(
                f"{case_name}: expected stereo_view_configuration available=true, view_count=2"
            )
        views = stereo.get("views")
        if not isinstance(views, list) or len(views) != 2:
            errors.append(f"{case_name}: expected 2 stereo view entries")
        else:
            for idx, v in enumerate(views):
                if not isinstance(v, dict) or not (
                    isinstance(v.get("recommended_image_rect_width"), int)
                    and v["recommended_image_rect_width"] > 0
                    and isinstance(v.get("recommended_image_rect_height"), int)
                    and v["recommended_image_rect_height"] > 0
                ):
                    errors.append(
                        f"{case_name}: stereo view[{idx}] missing positive recommended dimensions"
                    )
        prof_list = profiles_blk.get("profiles")
        accepted_profiles = {
            p.get("profile")
            for p in (prof_list if isinstance(prof_list, list) else [])
            if isinstance(p, dict) and p.get("status") == "accepted"
        }
        for req_prof in (
            "/interaction_profiles/khr/simple_controller",
            "/interaction_profiles/bytedance/pico4_controller",
        ):
            if req_prof not in accepted_profiles:
                errors.append(
                    f"{case_name}: expected accepted interaction profile {req_prof!r}"
                )
        if refresh.get("query_status") != "enumerated_headless":
            errors.append(
                f"{case_name}: expected real XR_MND_headless session refresh query 'enumerated_headless', "
                f"got {refresh.get('query_status')!r}"
            )
        rates = refresh.get("supported_rates_hz")
        if (
            not isinstance(rates, list)
            or not rates
            or not all(isinstance(x, (int, float)) and x > 0 for x in rates)
        ):
            errors.append(
                f"{case_name}: expected non-empty positive supported_rates_hz from null compositor"
            )
    else:
        errors.append(f"unknown service probe case: {case_name!r}")

    return (
        len(errors) == 0,
        errors,
        {
            **summary,
            "socket_ready": socket_ready,
            "runtime_name": runtime.get("name"),
            "runtime_version": runtime.get("version"),
            "hmd_get_system_result": hmd.get("get_system_result"),
            "stereo_view_count": stereo.get("view_count"),
            "refresh_query_status": refresh.get("query_status"),
            "supported_rates_hz": refresh.get("supported_rates_hz"),
        },
    )


def evaluate_headless_session_outcome(
    rc: int,
    report: dict[str, Any] | None,
    socket_ready: bool,
    *,
    expect_simulated_hmd: bool = True,
) -> tuple[bool, list[str], dict[str, Any]]:
    """Strictly validate output of test-only frico-xr-headless-session-check."""
    errors: list[str] = []
    if not socket_ready:
        errors.append("headless_session: monado-service socket not ready")
    if type(rc) is not int:
        errors.append(f"headless_session: exit code must be int, got {rc!r}")
    if (
        not isinstance(report, dict)
        or report.get("tool") != "frico-xr-headless-session-check"
    ):
        return (
            False,
            errors
            + [
                "headless_session: invalid JSON object from frico-xr-headless-session-check"
            ],
            {},
        )

    def _req_bool(key: str, expected: bool) -> None:
        val = report.get(key)
        if type(val) is not bool or val is not expected:
            errors.append(f"headless_session: expected {key}={expected}, got {val!r}")

    def _req_str(key: str, expected: str) -> None:
        val = report.get(key)
        if val != expected:
            errors.append(f"headless_session: expected {key}={expected!r}, got {val!r}")

    if rc != 0:
        errors.append(f"headless_session: expected rc=0, got {rc}")
    _req_bool("loader_ok", True)
    _req_str("enumerate_extensions_result", "XR_SUCCESS")
    if (
        type(report.get("extension_count")) is not int
        or report["extension_count"] != client_diag.EXPECTED_MONADO_EXTENSION_COUNT
    ):
        errors.append(
            f"headless_session: expected extension_count={client_diag.EXPECTED_MONADO_EXTENSION_COUNT}, "
            f"got {report.get('extension_count')!r}"
        )
    _req_bool("headless_extension_advertised", True)
    _req_str("create_instance_result", "XR_SUCCESS")
    rt_name = report.get("runtime_name")
    if not isinstance(rt_name, str) or "Monado" not in rt_name:
        errors.append(
            f"headless_session: expected runtime_name containing 'Monado', got {rt_name!r}"
        )
    _req_str("get_system_result", "XR_SUCCESS")
    _req_str("get_system_properties_result", "XR_SUCCESS")
    sys_name = report.get("system_name")
    if expect_simulated_hmd and sys_name != EXPECTED_SIMULATED_SYSTEM_NAME:
        errors.append(
            f"headless_session: expected system_name={EXPECTED_SIMULATED_SYSTEM_NAME!r}, got {sys_name!r}"
        )
    _req_bool("orientation_tracking", True)
    _req_bool("position_tracking", True)
    if (
        type(report.get("stereo_view_count")) is not int
        or report["stereo_view_count"] != 2
    ):
        errors.append(
            f"headless_session: expected stereo_view_count=2, got {report.get('stereo_view_count')!r}"
        )
    rec_size = report.get("recommended_view_size")
    if (
        not isinstance(rec_size, list)
        or len(rec_size) != 2
        or not all(type(v) is int and v > 0 for v in rec_size)
    ):
        errors.append(
            f"headless_session: expected positive [w, h] recommended_view_size, got {rec_size!r}"
        )
    _req_bool("simple_controller_profile_accepted", True)
    _req_bool("pico4_controller_profile_accepted", True)
    _req_str("create_session_result", "XR_SUCCESS")
    _req_bool("saw_session_ready", True)
    _req_str("begin_session_result", "XR_SUCCESS")

    locate_source = report.get("locate_time_source")
    locate_time = report.get("locate_display_time")
    if locate_source not in ("wait_frame", "convert_timespec"):
        errors.append(
            f"headless_session: expected locate_time_source in ('wait_frame', 'convert_timespec'), got {locate_source!r}"
        )
    if type(locate_time) is not int or locate_time <= 0:
        errors.append(
            f"headless_session: expected positive locate_display_time, got {locate_time!r}"
        )

    if locate_source == "wait_frame":
        _req_str("wait_frame_result", "XR_SUCCESS")
        if (
            type(report.get("predicted_display_time")) is not int
            or report["predicted_display_time"] != locate_time
        ):
            errors.append(
                "headless_session: predicted_display_time must match positive locate_display_time"
            )
        if (
            type(report.get("predicted_display_period")) is not int
            or report["predicted_display_period"] <= 0
        ):
            errors.append(
                "headless_session: expected positive predicted_display_period"
            )
        _req_str("begin_frame_result", "XR_SUCCESS")
        _req_str("end_frame_result", "XR_SUCCESS")
        _req_bool("frame_loop_supported", True)
    elif locate_source == "convert_timespec":
        _req_bool("timespec_extension_advertised", True)
        _req_str("convert_timespec_result", "XR_SUCCESS")
        if (
            type(report.get("converted_display_time")) is not int
            or report["converted_display_time"] != locate_time
        ):
            errors.append(
                "headless_session: converted_display_time must match positive locate_display_time"
            )
        wf_res = report.get("wait_frame_result")
        if wf_res == "XR_SUCCESS":
            _req_bool("wait_frame_should_render", False)
            if report.get("predicted_display_time") != 0:
                errors.append(
                    "headless_session: contradictory wait_frame predicted_display_time under convert_timespec"
                )
        elif wf_res != "XR_ERROR_FEATURE_UNSUPPORTED":
            errors.append(
                f"headless_session: unexpected wait_frame_result under headless mode: {wf_res!r}"
            )
        bf_res = report.get("begin_frame_result")
        if not isinstance(bf_res, str) or not bf_res.startswith("XR_ERROR_"):
            errors.append(
                f"headless_session: expected explicit XR_ERROR_* begin_frame_result on headless session, got {bf_res!r}"
            )
        if report.get("end_frame_result") is not None:
            errors.append(
                f"headless_session: expected end_frame_result=None when begin_frame failed, got {report.get('end_frame_result')!r}"
            )
        _req_bool("frame_loop_supported", False)

    _req_str("locate_views_result", "XR_SUCCESS")
    if (
        type(report.get("located_view_count")) is not int
        or report["located_view_count"] != 2
    ):
        errors.append(
            f"headless_session: expected located_view_count=2, got {report.get('located_view_count')!r}"
        )
    _req_bool("views_orientation_valid", True)
    _req_bool("views_position_valid", True)
    _req_bool("views_math_valid", True)
    sep_m = report.get("stereo_view_separation_m")
    if (
        not isinstance(sep_m, (int, float))
        or isinstance(sep_m, bool)
        or not (0.0 < float(sep_m) < 0.25)
    ):
        errors.append(
            f"headless_session: expected plausible stereo_view_separation_m in (0, 0.25), got {sep_m!r}"
        )
    _req_str("locate_space_result", "XR_SUCCESS")
    _req_bool("space_orientation_valid", True)
    _req_bool("space_position_valid", True)
    _req_bool("space_math_valid", True)
    _req_str("end_session_result", "XR_SUCCESS")
    _req_bool("session_lifecycle_ok", True)

    return (
        len(errors) == 0,
        errors,
        {
            "socket_ready": socket_ready,
            "exit_code": rc,
            "runtime_name": rt_name,
            "runtime_version": report.get("runtime_version"),
            "system_name": sys_name,
            "stereo_view_count": report.get("stereo_view_count"),
            "recommended_view_size": report.get("recommended_view_size"),
            "located_view_count": report.get("located_view_count"),
            "stereo_view_separation_m": sep_m,
            "locate_time_source": locate_source,
            "frame_loop_supported": report.get("frame_loop_supported"),
            "wait_frame_result": report.get("wait_frame_result"),
            "begin_frame_result": report.get("begin_frame_result"),
            "predicted_display_period_ns": report.get("predicted_display_period"),
            "enumerated_refresh_rates_hz": report.get("enumerated_refresh_rates_hz"),
            "reported_refresh_rate_hz": report.get("reported_refresh_rate_hz"),
            "session_lifecycle_ok": report.get("session_lifecycle_ok"),
        },
    )


def _service_execution_errors(case_name: str, result: dict[str, Any]) -> list[str]:
    errors = []
    if result["supervisor_rc"] != 0:
        errors.append(
            f"{case_name}: sandbox supervisor exited {result['supervisor_rc']}"
        )
    if result["client_timed_out"]:
        errors.append(f"{case_name}: client timed out")
    return errors


def _simulated_disabled_observation(report: dict[str, Any] | None) -> str:
    if not report or report.get("tool") != "frico-xr-headless-session-check":
        return "inconclusive"
    runtime_name = report.get("runtime_name")
    if not isinstance(runtime_name, str) or "Monado" not in runtime_name:
        return "inconclusive"
    if report.get("get_system_result") == "XR_ERROR_FORM_FACTOR_UNAVAILABLE":
        return "hmd_unavailable"
    if (
        report.get("get_system_result") == "XR_SUCCESS"
        and report.get("get_system_properties_result") == "XR_SUCCESS"
        and report.get("system_name") == EXPECTED_SIMULATED_SYSTEM_NAME
    ):
        return "simulated_fallback_observed"
    return "inconclusive"
