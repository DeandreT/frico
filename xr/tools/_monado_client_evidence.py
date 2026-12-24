# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Validation and classification of the offline OpenXR client evidence."""

from __future__ import annotations

from typing import Any

REQUIRED_MONADO_EXTENSIONS: dict[str, int] = {
    "XR_BD_controller_interaction": 2,
    "XR_FB_display_refresh_rate": 1,
    "XR_MND_headless": 3,
    "XR_KHR_vulkan_enable": 9,
    "XR_KHR_vulkan_enable2": 3,
    "XR_KHR_convert_timespec_time": 1,
    "XR_KHR_binding_modification": 1,
    "XR_KHR_locate_spaces": 1,
    "XR_EXT_hand_tracking": 4,
    "XR_EXT_hand_interaction": 2,
    "XR_EXT_local_floor": 1,
    "XR_EXT_user_presence": 1,
    "XR_EXT_dpad_binding": 1,
}

EXPECTED_MONADO_EXTENSION_COUNT = 46


EXPECTED_GUEST_OUTCOMES: dict[str, dict[str, Any]] = {
    "monado_active_runtime": {
        "classification": "negotiated_service_unavailable",
        "exit_code": 1,
        "loader_available": True,
        "loader_status": "ok",
        "enumerate_extensions_result": "XR_SUCCESS",
        "expected_extension_count": EXPECTED_MONADO_EXTENSION_COUNT,
        "required_extensions": dict(REQUIRED_MONADO_EXTENSIONS),
        "create_instance_result": "XR_ERROR_RUNTIME_FAILURE",
        "runtime_available": False,
        "hmd_available": False,
        "expected_stderr_substrings": ["monado_comp_ipc", "monado-service"],
    },
    "monado_explicit_manifest": {
        "classification": "negotiated_service_unavailable",
        "exit_code": 1,
        "loader_available": True,
        "loader_status": "ok",
        "enumerate_extensions_result": "XR_SUCCESS",
        "expected_extension_count": EXPECTED_MONADO_EXTENSION_COUNT,
        "required_extensions": dict(REQUIRED_MONADO_EXTENSIONS),
        "create_instance_result": "XR_ERROR_RUNTIME_FAILURE",
        "runtime_available": False,
        "hmd_available": False,
        "expected_stderr_substrings": ["monado_comp_ipc", "monado-service"],
    },
    "missing_manifest": {
        "classification": "runtime_unavailable_or_missing_manifest",
        "exit_code": 1,
        "loader_available": True,
        "loader_status": "ok",
        "enumerate_extensions_result_in": [
            "XR_ERROR_RUNTIME_UNAVAILABLE",
            "XR_ERROR_FILE_ACCESS_ERROR",
        ],
        "expected_extension_count": 0,
        "create_instance_result": None,
        "runtime_available": False,
        "hmd_available": False,
    },
    "missing_libvulkan": {
        "classification": "runtime_load_failed_missing_dependency",
        "exit_code": 1,
        "loader_available": True,
        "loader_status": "ok",
        "enumerate_extensions_result": "XR_ERROR_RUNTIME_UNAVAILABLE",
        "expected_extension_count": 0,
        "create_instance_result": None,
        "runtime_available": False,
        "hmd_available": False,
        "expected_stderr_substrings": [
            "libvulkan.so.1",
            "cannot open shared object file",
        ],
    },
    "missing_loader": {
        "classification": "loader_missing",
        "exit_code": 1,
        "loader_available": False,
        "loader_status": "open_failed",
        "enumerate_extensions_result": None,
        "expected_extension_count": 0,
        "create_instance_result": None,
        "runtime_available": False,
        "hmd_available": False,
    },
}


def _validate_probe_report_schema(report: object) -> tuple[list[str], dict[str, Any]]:
    """Strictly validate probe JSON structure, types, array counts, and cross-field consistency."""
    if not isinstance(report, dict):
        return ["probe report must be a JSON object"], {}

    errors: list[str] = []

    loader = report.get("loader")
    if not isinstance(loader, dict):
        errors.append("missing or non-object 'loader' section")
        loader = {}
    loader_avail = loader.get("available")
    if type(loader_avail) is not bool:
        errors.append(f"loader.available must be boolean, got {loader_avail!r}")
    loader_status = loader.get("status")
    if not isinstance(loader_status, str) or not loader_status:
        errors.append(
            f"loader.status must be a non-empty string, got {loader_status!r}"
        )

    runtime = report.get("runtime")
    if not isinstance(runtime, dict):
        errors.append("missing or non-object 'runtime' section")
        runtime = {}
    rt_avail = runtime.get("available")
    if type(rt_avail) is not bool:
        errors.append(f"runtime.available must be boolean, got {rt_avail!r}")
    if "enumerate_extensions_result" not in runtime:
        errors.append("missing 'runtime.enumerate_extensions_result'")
        enum_res = None
    else:
        enum_res = runtime["enumerate_extensions_result"]
        if enum_res is not None and (not isinstance(enum_res, str) or not enum_res):
            errors.append(
                f"runtime.enumerate_extensions_result must be null or non-empty string, got {enum_res!r}"
            )
    if "create_instance_result" not in runtime:
        errors.append("missing 'runtime.create_instance_result'")
        create_res = None
    else:
        create_res = runtime["create_instance_result"]
        if create_res is not None and (
            not isinstance(create_res, str) or not create_res
        ):
            errors.append(
                f"runtime.create_instance_result must be null or non-empty string, got {create_res!r}"
            )

    hmd = report.get("hmd")
    if not isinstance(hmd, dict):
        errors.append("missing or non-object 'hmd' section")
        hmd = {}
    hmd_avail = hmd.get("available")
    if type(hmd_avail) is not bool:
        errors.append(f"hmd.available must be boolean, got {hmd_avail!r}")

    exts = report.get("extensions")
    if not isinstance(exts, dict):
        errors.append("missing or non-object 'extensions' section")
        exts = {}
    ext_count = exts.get("total_count")
    if type(ext_count) is not int or ext_count < 0:
        errors.append(
            f"extensions.total_count must be a non-negative integer, got {ext_count!r}"
        )
    ext_all = exts.get("all")
    ext_map: dict[str, int] = {}
    if not isinstance(ext_all, list):
        errors.append(f"extensions.all must be a list, got {type(ext_all).__name__}")
    else:
        for idx, item in enumerate(ext_all):
            if not isinstance(item, dict):
                errors.append(f"extensions.all[{idx}] must be an object")
                continue
            ename = item.get("name")
            ever = item.get("version")
            if not isinstance(ename, str) or not ename:
                errors.append(f"extensions.all[{idx}].name must be a non-empty string")
                continue
            if type(ever) is not int or ever < 0:
                errors.append(
                    f"extensions.all[{idx}].version must be a non-negative integer"
                )
                continue
            if ename in ext_map:
                errors.append(f"duplicate extension entry in extensions.all: {ename!r}")
                continue
            ext_map[ename] = ever
        if type(ext_count) is int and len(ext_all) != ext_count:
            errors.append(
                f"extensions.all length ({len(ext_all)}) does not match extensions.total_count ({ext_count})"
            )

    truncated = exts.get("truncated", False)
    if "truncated" in exts and type(truncated) is not bool:
        errors.append(
            f"extensions.truncated must be boolean when present, got {truncated!r}"
        )

    # Cross-field contradiction guards (always enforced)
    if loader_avail is False:
        if rt_avail is True:
            errors.append(
                "contradictory report: runtime.available=true while loader.available=false"
            )
        if hmd_avail is True:
            errors.append(
                "contradictory report: hmd.available=true while loader.available=false"
            )
        if enum_res is not None:
            errors.append(
                f"contradictory report: enumerate_extensions_result={enum_res!r} while loader.available=false"
            )
        if create_res is not None:
            errors.append(
                f"contradictory report: create_instance_result={create_res!r} while loader.available=false"
            )
        if type(ext_count) is int and ext_count != 0:
            errors.append(
                f"contradictory report: extensions.total_count={ext_count} while loader.available=false"
            )

    if rt_avail is False and hmd_avail is True:
        errors.append(
            "contradictory report: hmd.available=true while runtime.available=false"
        )

    if rt_avail is True and create_res != "XR_SUCCESS":
        errors.append(
            f"contradictory report: runtime.available=true requires create_instance_result='XR_SUCCESS', got {create_res!r}"
        )

    if enum_res != "XR_SUCCESS":
        if rt_avail is True:
            errors.append(
                f"contradictory report: runtime.available=true with enumerate_extensions_result={enum_res!r}"
            )
        if create_res is not None:
            errors.append(
                f"contradictory report: create_instance_result={create_res!r} without XR_SUCCESS extension enumeration"
            )
        if type(ext_count) is int and ext_count != 0:
            errors.append(
                f"contradictory report: extensions.total_count={ext_count} without XR_SUCCESS extension enumeration"
            )

    parsed = {
        "loader_available": loader_avail if type(loader_avail) is bool else None,
        "loader_status": loader_status if isinstance(loader_status, str) else None,
        "runtime_available": rt_avail if type(rt_avail) is bool else None,
        "enumerate_extensions_result": enum_res
        if (enum_res is None or isinstance(enum_res, str))
        else None,
        "create_instance_result": create_res
        if (create_res is None or isinstance(create_res, str))
        else None,
        "hmd_available": hmd_avail if type(hmd_avail) is bool else None,
        "extension_count": ext_count if type(ext_count) is int else None,
        "extensions_truncated": truncated if type(truncated) is bool else None,
        "ext_map": ext_map,
    }
    return errors, parsed


def classify_openxr_outcome(
    rc: int,
    report: dict[str, Any] | None,
    stderr_text: str = "",
) -> dict[str, Any]:
    """Classify a real frico-xr-probe execution without conflating service/dep/loader failures."""
    if type(rc) is not int:
        return {
            "classification": "invalid_probe_output",
            "exit_code": rc,
            "negotiated_runtime": False,
            "live_instance_created": False,
            "live_hmd_reported": False,
            "schema_errors": [f"exit code must be integer, got {rc!r}"],
        }

    schema_errors, parsed = _validate_probe_report_schema(report)
    if schema_errors:
        return {
            "classification": "invalid_probe_output",
            "exit_code": rc,
            "loader_available": parsed.get("loader_available"),
            "loader_status": parsed.get("loader_status"),
            "enumerate_extensions_result": parsed.get("enumerate_extensions_result"),
            "extension_count": parsed.get("extension_count"),
            "create_instance_result": parsed.get("create_instance_result"),
            "negotiated_runtime": False,
            "live_instance_created": False,
            "live_hmd_reported": False,
            "schema_errors": schema_errors,
        }

    loader_avail = parsed["loader_available"]
    loader_status = parsed["loader_status"]
    enum_res = parsed["enumerate_extensions_result"]
    create_res = parsed["create_instance_result"]
    rt_avail = parsed["runtime_available"]
    hmd_avail = parsed["hmd_available"]
    ext_count = parsed["extension_count"]

    if not loader_avail:
        cls = "loader_missing"
    elif enum_res != "XR_SUCCESS":
        if "cannot open shared object file" in stderr_text:
            cls = "runtime_load_failed_missing_dependency"
        else:
            cls = "runtime_unavailable_or_missing_manifest"
    elif not rt_avail:
        if create_res == "XR_ERROR_RUNTIME_FAILURE":
            cls = "negotiated_service_unavailable"
        else:
            cls = "negotiated_instance_failed_other"
    elif not hmd_avail:
        cls = "instance_created_no_hmd"
    else:
        cls = "hmd_reported"

    return {
        "classification": cls,
        "exit_code": rc,
        "loader_available": loader_avail,
        "loader_status": loader_status,
        "enumerate_extensions_result": enum_res,
        "extension_count": ext_count,
        "create_instance_result": create_res,
        "negotiated_runtime": bool(
            loader_avail and enum_res == "XR_SUCCESS" and ext_count > 0
        ),
        "live_instance_created": rt_avail,
        "live_hmd_reported": hmd_avail,
    }


def evaluate_probe_outcome(
    case_name: str,
    rc: int,
    report: dict[str, Any] | None,
    stderr_text: str = "",
) -> tuple[bool, list[str], dict[str, Any]]:
    """Strictly validate one diagnostic case against every field of EXPECTED_GUEST_OUTCOMES."""
    summary = classify_openxr_outcome(rc, report, stderr_text)
    errors: list[str] = []

    spec = EXPECTED_GUEST_OUTCOMES.get(case_name)
    if spec is None:
        return False, [f"unknown diagnostic case: {case_name!r}"], summary

    if type(rc) is not int:
        errors.append(f"{case_name}: exit code must be integer, got {rc!r}")

    schema_errors, parsed = _validate_probe_report_schema(report)
    if schema_errors:
        errors.extend(f"{case_name}: {e}" for e in schema_errors)
        return False, errors, summary

    if summary["classification"] != spec["classification"]:
        errors.append(
            f"{case_name}: expected classification {spec['classification']!r}, got {summary['classification']!r}"
        )
    if rc != spec["exit_code"]:
        errors.append(f"{case_name}: expected exit_code {spec['exit_code']}, got {rc}")
    if parsed["loader_available"] is not spec["loader_available"]:
        errors.append(
            f"{case_name}: expected loader.available={spec['loader_available']}, got {parsed['loader_available']!r}"
        )
    if parsed["loader_status"] != spec["loader_status"]:
        errors.append(
            f"{case_name}: expected loader.status={spec['loader_status']!r}, got {parsed['loader_status']!r}"
        )
    if parsed["runtime_available"] is not spec["runtime_available"]:
        errors.append(
            f"{case_name}: expected runtime.available={spec['runtime_available']}, got {parsed['runtime_available']!r}"
        )
    if parsed["hmd_available"] is not spec["hmd_available"]:
        errors.append(
            f"{case_name}: expected hmd.available={spec['hmd_available']}, got {parsed['hmd_available']!r}"
        )

    if "enumerate_extensions_result" in spec:
        if parsed["enumerate_extensions_result"] != spec["enumerate_extensions_result"]:
            errors.append(
                f"{case_name}: expected enumerate_extensions_result={spec['enumerate_extensions_result']!r}, "
                f"got {parsed['enumerate_extensions_result']!r}"
            )
    elif (
        "enumerate_extensions_result_in" in spec
        and parsed["enumerate_extensions_result"]
        not in spec["enumerate_extensions_result_in"]
    ):
        errors.append(
            f"{case_name}: expected enumerate_extensions_result in {spec['enumerate_extensions_result_in']!r}, "
            f"got {parsed['enumerate_extensions_result']!r}"
        )

    if parsed["create_instance_result"] != spec["create_instance_result"]:
        errors.append(
            f"{case_name}: expected create_instance_result={spec['create_instance_result']!r}, "
            f"got {parsed['create_instance_result']!r}"
        )

    if parsed["extension_count"] != spec["expected_extension_count"]:
        errors.append(
            f"{case_name}: expected extension_count={spec['expected_extension_count']}, "
            f"got {parsed['extension_count']!r}"
        )
    if parsed["extensions_truncated"] is not False:
        errors.append(f"{case_name}: extensions.truncated must be false")

    ext_map = parsed["ext_map"]
    for req_ext, req_ver in spec.get("required_extensions", {}).items():
        if ext_map.get(req_ext) != req_ver:
            errors.append(
                f"{case_name}: expected extension {req_ext} v{req_ver}, got {ext_map.get(req_ext)!r}"
            )

    for token in spec.get("expected_stderr_substrings", ()):
        if token not in stderr_text:
            errors.append(
                f"{case_name}: expected stderr substring {token!r} not observed"
            )

    return len(errors) == 0, errors, summary
