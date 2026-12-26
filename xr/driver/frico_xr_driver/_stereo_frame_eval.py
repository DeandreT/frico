# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Outcome validation for isolated ARM64 XR_KHR_vulkan_enable2 stereo frame checks."""

from __future__ import annotations

from typing import Any

EXPECTED_SIMULATED_SYSTEM_NAME = "Monado: Simulated HMD"
SUPPORTED_SWAPCHAIN_FORMATS: frozenset[str] = frozenset(
    {
        "VK_FORMAT_R8G8B8A8_UNORM",
        "VK_FORMAT_B8G8R8A8_UNORM",
        "VK_FORMAT_R8G8B8A8_SRGB",
        "VK_FORMAT_B8G8R8A8_SRGB",
    }
)


def _has_vulkan_failure_evidence(
    service_log: str, client_stderr: str, report: dict[str, Any] | None
) -> bool:
    if isinstance(report, dict):
        if report.get("vk_create_instance_result") in (
            "VK_ERROR_INCOMPATIBLE_DRIVER",
            "VK_ERROR_INITIALIZATION_FAILED",
        ):
            return True
        if report.get("get_system_result") in (
            "XR_ERROR_RUNTIME_FAILURE",
            "XR_ERROR_FORM_FACTOR_UNAVAILABLE",
        ):
            pass
    log_lines = f"{service_log}\n{client_stderr}".lower().splitlines()
    return any(
        "vk_error_" in line
        or "xrt_error_vulkan" in line
        or (
            any(tok in line for tok in ("vulkan", "vk_", "icd"))
            and any(
                err in line
                for err in (
                    "fail",
                    "no drivers",
                    "not found",
                    "could not",
                    "cannot",
                    "incompatible",
                )
            )
        )
        for line in log_lines
    )


def evaluate_stereo_frame_outcome(
    case_name: str,
    rc: int,
    report: dict[str, Any] | None,
    client_stderr: str,
    service_log: str,
    socket_ready: bool,
    *,
    expected_frames: int = 2,
    view_charts: bool = False,
    expected_extension_count: int = 46,
) -> tuple[bool, list[str], dict[str, Any]]:
    """Strictly validate positive and negative outcomes of ``frico-xr-stereo-frame``."""
    errors: list[str] = []
    if type(rc) is not int:
        errors.append(f"{case_name}: exit code must be int, got {rc!r}")
    if not isinstance(report, dict) or report.get("tool") != "frico-xr-stereo-frame":
        return (
            False,
            errors
            + [f"{case_name}: missing or invalid frico-xr-stereo-frame JSON report"],
            {},
        )

    def _req_bool(
        obj: dict[str, Any], key: str, expected: bool, prefix: str = ""
    ) -> None:
        val = obj.get(key)
        if type(val) is not bool or val is not expected:
            errors.append(
                f"{case_name}: expected {prefix}{key}={expected}, got {val!r}"
            )

    def _req_str(
        obj: dict[str, Any], key: str, expected: str, prefix: str = ""
    ) -> None:
        val = obj.get(key)
        if val != expected:
            errors.append(
                f"{case_name}: expected {prefix}{key}={expected!r}, got {val!r}"
            )

    # Every case must explicitly declare non-headless graphics mode and emulation boundaries.
    _req_str(report, "session_mode", "vulkan_graphics_stereo")
    bounds = report.get("emulation_boundaries")
    if not isinstance(bounds, dict):
        errors.append(f"{case_name}: missing emulation_boundaries object")
        bounds = {}
    else:
        _req_bool(
            bounds, "not_physical_pico4_gpu_or_display", True, "emulation_boundaries."
        )

    if case_name == "stereo_vulkan_render":
        if not socket_ready:
            errors.append(f"{case_name}: monado-service socket not ready")
        if rc != 0:
            errors.append(f"{case_name}: expected exit code 0, got {rc}")
        _req_str(report, "mode", "render")
        _req_bool(report, "loader_ok", True)
        _req_bool(report, "vulkan_loader_ok", True)
        _req_str(report, "enumerate_extensions_result", "XR_SUCCESS")
        if (
            type(report.get("extension_count")) is not int
            or report["extension_count"] != expected_extension_count
        ):
            errors.append(
                f"{case_name}: expected extension_count={expected_extension_count}, got {report.get('extension_count')!r}"
            )
        _req_bool(report, "vulkan_enable2_advertised", True)
        _req_str(report, "create_instance_result", "XR_SUCCESS")
        rt_name = report.get("runtime_name")
        if not isinstance(rt_name, str) or "Monado" not in rt_name:
            errors.append(
                f"{case_name}: expected runtime_name containing 'Monado', got {rt_name!r}"
            )
        _req_str(report, "get_system_result", "XR_SUCCESS")
        _req_str(report, "get_system_properties_result", "XR_SUCCESS")
        _req_str(report, "system_name", EXPECTED_SIMULATED_SYSTEM_NAME)
        _req_bool(report, "orientation_tracking", True)
        _req_bool(report, "position_tracking", True)
        if (
            type(report.get("stereo_view_count")) is not int
            or report["stereo_view_count"] != 2
        ):
            errors.append(
                f"{case_name}: expected stereo_view_count=2, got {report.get('stereo_view_count')!r}"
            )
        rec_size = report.get("recommended_view_size")
        if (
            not isinstance(rec_size, list)
            or len(rec_size) != 2
            or not all(type(v) is int and v > 0 for v in rec_size)
        ):
            errors.append(
                f"{case_name}: expected positive [w, h] recommended_view_size, got {rec_size!r}"
            )
        _req_str(report, "graphics_requirements_result", "XR_SUCCESS")
        _req_str(report, "xr_create_vulkan_instance_result", "XR_SUCCESS")
        _req_str(report, "vk_create_instance_result", "VK_SUCCESS")
        _req_str(report, "xr_get_vulkan_device_result", "XR_SUCCESS")
        _req_str(report, "vulkan_device_type", "VK_PHYSICAL_DEVICE_TYPE_CPU")
        _req_bool(report, "software_renderer", True)
        _req_bool(report, "software_renderer_rejected", False)
        _req_bool(bounds, "simulated_hmd_system", True, "emulation_boundaries.")
        _req_bool(bounds, "software_vulkan_renderer", True, "emulation_boundaries.")
        _req_bool(bounds, "allow_software_gpu", True, "emulation_boundaries.")
        _req_str(report, "xr_create_vulkan_device_result", "XR_SUCCESS")
        _req_str(report, "vk_create_device_result", "VK_SUCCESS")
        _req_str(report, "create_session_result", "XR_SUCCESS")
        if report.get("swapchain_format_selected") not in SUPPORTED_SWAPCHAIN_FORMATS:
            errors.append(
                f"{case_name}: unsupported swapchain_format_selected={report.get('swapchain_format_selected')!r}"
            )
        _req_str(report, "create_swapchain_result", "XR_SUCCESS")
        if (
            type(report.get("swapchains_created")) is not int
            or report["swapchains_created"] != 2
        ):
            errors.append(
                f"{case_name}: expected swapchains_created=2, got {report.get('swapchains_created')!r}"
            )

        states = report.get("session_states")
        if (
            not isinstance(states, list)
            or "READY" not in states
            or "STOPPING" not in states
        ):
            errors.append(
                f"{case_name}: session_states must include READY and STOPPING, got {states!r}"
            )
        elif not any(s in states for s in ("SYNCHRONIZED", "VISIBLE", "FOCUSED")):
            errors.append(
                f"{case_name}: session_states missing active state (SYNCHRONIZED/VISIBLE/FOCUSED): {states!r}"
            )

        _req_str(report, "begin_session_result", "XR_SUCCESS")
        _req_str(report, "end_session_result", "XR_SUCCESS")
        _req_bool(report, "session_lifecycle_ok", True)

        frames = report.get("frames")
        if (
            type(report.get("rendered_frames_submitted")) is not int
            or report["rendered_frames_submitted"] < expected_frames
        ):
            errors.append(
                f"{case_name}: expected rendered_frames_submitted>={expected_frames}, "
                f"got {report.get('rendered_frames_submitted')!r}"
            )
        if "frame_attempts_recorded" in report and report[
            "frame_attempts_recorded"
        ] != report.get("rendered_frames_submitted"):
            errors.append(
                f"{case_name}: frame_attempts_recorded={report.get('frame_attempts_recorded')!r} != "
                f"rendered_frames_submitted={report.get('rendered_frames_submitted')!r}"
            )
        if not isinstance(frames, list) or len(frames) != report.get(
            "rendered_frames_submitted"
        ):
            errors.append(
                f"{case_name}: frames array inconsistent with rendered_frames_submitted"
            )
            frames = []

        prev_t = 0
        for idx, fr in enumerate(frames):
            pfx = f"frames[{idx}]."
            if not isinstance(fr, dict):
                errors.append(f"{case_name}: {pfx} must be object")
                continue
            _req_str(fr, "wait_frame_result", "XR_SUCCESS", pfx)
            _req_bool(fr, "should_render", True, pfx)
            p_time = fr.get("predicted_display_time")
            p_period = fr.get("predicted_display_period")
            if type(p_time) is not int or p_time <= prev_t:
                errors.append(
                    f"{case_name}: {pfx}predicted_display_time must increase strictly ({p_time!r} <= {prev_t})"
                )
            else:
                prev_t = p_time
            if type(p_period) is not int or p_period <= 0:
                errors.append(
                    f"{case_name}: {pfx}predicted_display_period must be positive, got {p_period!r}"
                )
            _req_str(fr, "begin_frame_result", "XR_SUCCESS", pfx)
            _req_str(fr, "locate_views_result", "XR_SUCCESS", pfx)
            if (
                type(fr.get("located_view_count")) is not int
                or fr["located_view_count"] != 2
            ):
                errors.append(
                    f"{case_name}: {pfx}expected located_view_count=2, got {fr.get('located_view_count')!r}"
                )
            _req_bool(fr, "views_orientation_valid", True, pfx)
            _req_bool(fr, "views_position_valid", True, pfx)
            _req_bool(fr, "views_math_valid", True, pfx)
            sep_m = fr.get("stereo_view_separation_m")
            if (
                not isinstance(sep_m, (int, float))
                or isinstance(sep_m, bool)
                or not (0.0 < float(sep_m) < 0.25)
            ):
                errors.append(
                    f"{case_name}: {pfx}invalid stereo_view_separation_m={sep_m!r}"
                )
            _req_str(fr, "locate_space_result", "XR_SUCCESS", pfx)
            _req_bool(fr, "space_orientation_valid", True, pfx)
            _req_bool(fr, "space_position_valid", True, pfx)
            _req_bool(fr, "space_math_valid", True, pfx)

            left = fr.get("left_eye")
            right = fr.get("right_eye")
            for ename, eye in (("left_eye", left), ("right_eye", right)):
                epfx = f"{pfx}{ename}."
                if not isinstance(eye, dict):
                    errors.append(f"{case_name}: missing {epfx}")
                    continue
                _req_str(eye, "acquire_result", "XR_SUCCESS", epfx)
                _req_str(eye, "wait_result", "XR_SUCCESS", epfx)
                _req_bool(eye, "render_submitted", True, epfx)
                _req_bool(eye, "readback_verified", True, epfx)
                ew = eye.get("width")
                eh = eye.get("height")
                if type(ew) is not int or ew <= 0 or type(eh) is not int or eh <= 0:
                    errors.append(
                        f"{case_name}: {epfx}invalid dimensions {ew!r}x{eh!r}"
                    )
                elif eye.get("verified_pixel_count") != ew * eh:
                    errors.append(
                        f"{case_name}: {epfx}verified_pixel_count={eye.get('verified_pixel_count')!r} != {ew * eh}"
                    )
                if (
                    type(eye.get("bg_pixels_verified")) is not int
                    or eye["bg_pixels_verified"] <= 0
                ):
                    errors.append(
                        f"{case_name}: {epfx}expected positive bg_pixels_verified"
                    )
                if (
                    type(eye.get("center_pixels_verified")) is not int
                    or eye["center_pixels_verified"] <= 0
                ):
                    errors.append(
                        f"{case_name}: {epfx}expected positive center_pixels_verified"
                    )
                if (
                    type(eye.get("mismatched_pixels")) is not int
                    or eye["mismatched_pixels"] != 0
                ):
                    errors.append(
                        f"{case_name}: {epfx}mismatched_pixels must be 0, got {eye.get('mismatched_pixels')!r}"
                    )
                _req_str(eye, "release_result", "XR_SUCCESS", epfx)

            _req_bool(fr, "distinct_eye_renders", True, pfx)
            if isinstance(left, dict) and isinstance(right, dict):
                lh = left.get("pixel_fnv1a")
                rh = right.get("pixel_fnv1a")
                if not isinstance(lh, str) or not isinstance(rh, str) or lh == rh:
                    errors.append(
                        f"{case_name}: {pfx}left and right eye pixel hashes must differ ({lh!r} vs {rh!r})"
                    )

            if type(fr.get("submitted_layer_count")) is not int or fr[
                "submitted_layer_count"
            ] != (3 if view_charts else 1):
                errors.append(
                    f"{case_name}: {pfx}expected submitted_layer_count={3 if view_charts else 1}, got {fr.get('submitted_layer_count')!r}"
                )
            if (
                type(fr.get("submitted_projection_views")) is not int
                or fr["submitted_projection_views"] != 2
            ):
                errors.append(
                    f"{case_name}: {pfx}expected submitted_projection_views=2, got {fr.get('submitted_projection_views')!r}"
                )
            _req_str(fr, "end_frame_result", "XR_SUCCESS", pfx)

    elif case_name == "stereo_negative_no_icd":
        if not socket_ready:
            errors.append(f"{case_name}: monado-service socket not ready")
        if rc != 1:
            errors.append(
                f"{case_name}: expected clean error exit code 1 without Vulkan ICD, got {rc}"
            )
        _req_bool(report, "loader_ok", True)
        _req_str(report, "enumerate_extensions_result", "XR_SUCCESS")
        _req_bool(report, "session_lifecycle_ok", False)
        if report.get("rendered_frames_submitted") != 0:
            errors.append(f"{case_name}: must submit 0 frames without Vulkan ICD")
        if report.get("create_session_result") == "XR_SUCCESS":
            errors.append(
                f"{case_name}: xrCreateSession must not succeed without Vulkan ICD"
            )
        if not _has_vulkan_failure_evidence(service_log, client_stderr, report):
            errors.append(
                f"{case_name}: missing Vulkan/ICD initialization failure evidence in logs/report"
            )

    elif case_name == "stereo_negative_software_gpu_rejected":
        if not socket_ready:
            errors.append(f"{case_name}: monado-service socket not ready")
        if rc != 1:
            errors.append(
                f"{case_name}: expected exit code 1 when CPU renderer rejected, got {rc}"
            )
        _req_str(report, "vulkan_device_type", "VK_PHYSICAL_DEVICE_TYPE_CPU")
        _req_bool(report, "software_renderer", True)
        _req_bool(report, "software_renderer_rejected", True)
        _req_bool(bounds, "allow_software_gpu", False, "emulation_boundaries.")
        if report.get("create_session_result") is not None:
            errors.append(
                f"{case_name}: xrCreateSession must not be called after software GPU rejection"
            )
        if report.get("rendered_frames_submitted") != 0:
            errors.append(
                f"{case_name}: must submit 0 frames when software GPU rejected"
            )
        _req_bool(report, "session_lifecycle_ok", False)

    elif case_name == "stereo_negative_missing_graphics_req":
        if not socket_ready:
            errors.append(f"{case_name}: monado-service socket not ready")
        if rc != 0:
            errors.append(
                f"{case_name}: expected negative-control exit code 0, got {rc}"
            )
        _req_str(report, "mode", "negative-missing-graphics-req")
        if report.get("graphics_requirements_result") is not None:
            errors.append(
                f"{case_name}: graphics_requirements must be skipped in this negative control"
            )
        _req_str(
            report,
            "create_session_result",
            "XR_ERROR_GRAPHICS_REQUIREMENTS_CALL_MISSING",
        )
        if report.get("rendered_frames_submitted") != 0:
            errors.append(f"{case_name}: must submit 0 frames")
        controls = report.get("negative_controls")
        neg = controls if isinstance(controls, dict) else {}
        _req_bool(neg, "negative_control_passed", True, "negative_controls.")
        _req_bool(report, "session_lifecycle_ok", False)

    elif case_name == "stereo_negative_lifecycle_order":
        if not socket_ready:
            errors.append(f"{case_name}: monado-service socket not ready")
        if rc != 0:
            errors.append(
                f"{case_name}: expected negative-control exit code 0, got {rc}"
            )
        _req_str(report, "mode", "negative-lifecycle-order")
        _req_str(report, "create_session_result", "XR_SUCCESS")
        _req_str(report, "begin_session_result", "XR_SUCCESS")
        _req_str(report, "end_session_result", "XR_SUCCESS")
        if report.get("rendered_frames_submitted") != 0:
            errors.append(f"{case_name}: must submit 0 frames")
        controls = report.get("negative_controls")
        neg = controls if isinstance(controls, dict) else {}
        _req_str(
            neg,
            "wait_frame_before_begin_result",
            "XR_ERROR_SESSION_NOT_RUNNING",
            "negative_controls.",
        )
        if neg.get("end_session_before_begin_result") not in (
            "XR_ERROR_SESSION_NOT_RUNNING",
            "XR_ERROR_SESSION_NOT_STOPPING",
        ):
            errors.append(
                f"{case_name}: unexpected end_session_before_begin_result={neg.get('end_session_before_begin_result')!r}"
            )
        _req_str(
            neg,
            "release_without_acquire_result",
            "XR_ERROR_CALL_ORDER_INVALID",
            "negative_controls.",
        )
        _req_str(
            neg,
            "end_frame_without_begin_result",
            "XR_ERROR_CALL_ORDER_INVALID",
            "negative_controls.",
        )
        _req_bool(neg, "negative_control_passed", True, "negative_controls.")
        _req_bool(report, "session_lifecycle_ok", False)

    elif case_name == "stereo_negative_no_service":
        if socket_ready:
            errors.append(
                f"{case_name}: expected no monado-service socket in missing-service control"
            )
        if rc != 1:
            errors.append(
                f"{case_name}: expected clean error exit code 1 without service, got {rc}"
            )
        _req_bool(report, "loader_ok", True)
        _req_str(report, "enumerate_extensions_result", "XR_SUCCESS")
        _req_str(report, "create_instance_result", "XR_ERROR_RUNTIME_FAILURE")
        if report.get("rendered_frames_submitted") != 0:
            errors.append(f"{case_name}: must submit 0 frames without service")
        _req_bool(report, "session_lifecycle_ok", False)

    else:
        errors.append(f"unknown stereo frame diagnostic case: {case_name!r}")

    return (
        len(errors) == 0,
        errors,
        {
            "case": case_name,
            "socket_ready": socket_ready,
            "exit_code": rc,
            "mode": report.get("mode"),
            "session_mode": report.get("session_mode"),
            "runtime_name": report.get("runtime_name"),
            "runtime_version": report.get("runtime_version"),
            "system_name": report.get("system_name"),
            "vulkan_device_name": report.get("vulkan_device_name"),
            "vulkan_device_type": report.get("vulkan_device_type"),
            "software_renderer": report.get("software_renderer"),
            "software_renderer_rejected": report.get("software_renderer_rejected"),
            "swapchain_format_selected": report.get("swapchain_format_selected"),
            "swapchains_created": report.get("swapchains_created"),
            "session_states": report.get("session_states"),
            "rendered_frames_submitted": report.get("rendered_frames_submitted"),
            "create_session_result": report.get("create_session_result"),
            "begin_session_result": report.get("begin_session_result"),
            "end_session_result": report.get("end_session_result"),
            "session_lifecycle_ok": report.get("session_lifecycle_ok"),
            "error_detail": report.get("error_detail"),
        },
    )
