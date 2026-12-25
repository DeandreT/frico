# SPDX-License-Identifier: MIT
"""Qualify Zink EGL/GLES reports for the native-disk XR diagnostic."""

from __future__ import annotations

from typing import TypeGuard

ZINK_CASES = (
    "zink_egl_surfaceless_fbo",
    "zink_egl_pbuffer",
    "zink_negative_software_disallowed",
    "zink_negative_turnip_no_gpu",
    "zink_negative_missing_icd",
)
ZINK_EXPECTED_FNV1A_64 = "e6a7a84477e68325"
ZINK_EXPECTED_SAMPLES = {
    "left_8_16": [224, 64, 32, 255],
    "seam_left_31_16": [224, 64, 32, 255],
    "seam_right_32_16": [32, 208, 96, 255],
    "bottom_right_48_16": [32, 208, 96, 255],
    "top_right_48_48": [20, 40, 180, 255],
}


def _is_bool(value: object) -> bool:
    return type(value) is bool


def _is_int(value: object) -> TypeGuard[int]:
    return type(value) is int


def _is_rgba(value: object) -> bool:
    return (
        isinstance(value, list)
        and len(value) == 4
        and all(_is_int(c) and 0 <= c <= 255 for c in value)
    )


def evaluate_zink_case(
    name: str, rc: int, report: object, stderr: str
) -> tuple[bool, list[str], dict[str, object]]:
    """Semantically validate one guest Zink EGL/GLES case against its exact contract."""
    if name not in ZINK_CASES:
        return False, [f"{name}: unknown Zink case"], {"exit_code": rc}
    if not isinstance(report, dict):
        return (
            False,
            [f"{name}: Zink probe report must be a JSON object"],
            {"exit_code": rc},
        )

    failures: list[str] = []
    if not _is_int(report.get("schema_version")) or report.get("schema_version") != 1:
        failures.append(f"{name}: unsupported or missing schema_version")

    for field in (
        "egl_loaded",
        "gles_loaded",
        "client_ext_surfaceless",
        "client_ext_wayland",
        "client_ext_xcb",
        "client_ext_device",
    ):
        if report.get(field) is not True:
            failures.append(f"{name}: expected {field}=true")

    positive = name in ("zink_egl_surfaceless_fbo", "zink_egl_pbuffer")
    if positive:
        expected_surface = (
            "pbuffer" if name == "zink_egl_pbuffer" else "surfaceless_fbo"
        )
        if rc != 0:
            failures.append(f"{name}: expected exit 0, got {rc}")
        if report.get("stage") != "complete":
            failures.append(
                f"{name}: expected stage='complete', got {report.get('stage')!r}"
            )
        if report.get("error") != "":
            failures.append(f"{name}: unexpected probe error: {report.get('error')!r}")
        if report.get("egl_initialized") is not True:
            failures.append(f"{name}: expected egl_initialized=true")
        if (
            report.get("egl_major") != 1
            or not _is_int(report.get("egl_major"))
            or report.get("egl_minor") != 5
            or not _is_int(report.get("egl_minor"))
        ):
            failures.append(f"{name}: expected EGL 1.5")
        if report.get("egl_error_hex") != "0x3000":
            failures.append(f"{name}: expected egl_error_hex='0x3000'")
        if report.get("surface_mode") != expected_surface:
            failures.append(
                f"{name}: expected surface_mode={expected_surface!r}, got {report.get('surface_mode')!r}"
            )
        for field in ("dpy_ext_no_config_context", "dpy_ext_surfaceless_context"):
            if report.get(field) is not True:
                failures.append(f"{name}: expected {field}=true")
        if (
            report.get("egl_vendor") != "Mesa Project"
            or report.get("egl_version") != "1.5"
        ):
            failures.append(f"{name}: unexpected EGL vendor/version")
        if report.get("gl_vendor") != "Mesa":
            failures.append(
                f"{name}: expected gl_vendor='Mesa', got {report.get('gl_vendor')!r}"
            )
        renderer = report.get("gl_renderer")
        if (
            not isinstance(renderer, str)
            or not renderer.startswith("zink Vulkan 1.4(")
            or "llvmpipe" not in renderer
            or "MESA_LLVMPIPE" not in renderer
        ):
            failures.append(f"{name}: unexpected Zink/Lavapipe renderer: {renderer!r}")
        gl_version = report.get("gl_version")
        if (
            not isinstance(gl_version, str)
            or "OpenGL ES 3.2" not in gl_version
            or "Mesa 26.3.0-devel" not in gl_version
        ):
            failures.append(
                f"{name}: unexpected GLES/Mesa 26.3 version: {gl_version!r}"
            )
        if report.get("gl_glsl_version") != "OpenGL ES GLSL ES 3.20":
            failures.append(
                f"{name}: unexpected GLSL ES version: {report.get('gl_glsl_version')!r}"
            )
        if report.get("render_ok") is not True:
            failures.append(f"{name}: expected render_ok=true")
        expected_ints = {
            "pixels_total": 4096,
            "pixels_matched": 4096,
            "pixels_bad": 0,
            "max_channel_delta": 0,
            "region_left_ok": 2048,
            "region_bottom_right_ok": 1024,
            "region_top_right_ok": 1024,
        }
        for key, expected_val in expected_ints.items():
            val = report.get(key)
            if not _is_int(val) or val != expected_val:
                failures.append(f"{name}: expected {key}={expected_val}, got {val!r}")
        if report.get("fnv1a_64") != ZINK_EXPECTED_FNV1A_64:
            failures.append(
                f"{name}: unexpected pixel digest {report.get('fnv1a_64')!r}"
            )
        samples = report.get("samples")
        if not isinstance(samples, dict):
            failures.append(f"{name}: missing sample pixel dictionary")
        else:
            for sample_key, expected_rgba in ZINK_EXPECTED_SAMPLES.items():
                got_rgba = samples.get(sample_key)
                if not _is_rgba(got_rgba) or got_rgba != expected_rgba:
                    failures.append(
                        f"{name}: sample {sample_key} mismatch: {got_rgba!r} != {expected_rgba!r}"
                    )
    else:
        if rc != 1:
            failures.append(f"{name}: expected clean negative exit 1, got {rc}")
        if report.get("stage") != "eglInitialize":
            failures.append(
                f"{name}: expected failure at stage='eglInitialize', got {report.get('stage')!r}"
            )
        if report.get("egl_initialized") is not False:
            failures.append(f"{name}: expected egl_initialized=false")
        if report.get("egl_error_hex") != "0x3001":
            failures.append(
                f"{name}: expected egl_error_hex='0x3001', got {report.get('egl_error_hex')!r}"
            )
        if report.get("error") != "eglInitialize failed":
            failures.append(
                f"{name}: expected error='eglInitialize failed', got {report.get('error')!r}"
            )
        if report.get("render_ok") is not False:
            failures.append(f"{name}: expected render_ok=false")
        if report.get("surface_mode") != "surfaceless_fbo":
            failures.append(
                f"{name}: unexpected surface_mode on negative case: {report.get('surface_mode')!r}"
            )
        for key in (
            "egl_major",
            "egl_minor",
            "pixels_total",
            "pixels_matched",
            "pixels_bad",
            "max_channel_delta",
        ):
            val = report.get(key)
            if not _is_int(val) or val != 0:
                failures.append(
                    f"{name}: expected {key}=0 on negative case, got {val!r}"
                )
        for key in (
            "egl_vendor",
            "egl_version",
            "gl_vendor",
            "gl_renderer",
            "gl_version",
            "gl_glsl_version",
        ):
            if report.get(key) != "":
                failures.append(
                    f"{name}: unexpected populated {key} on negative case: {report.get(key)!r}"
                )
        if name == "zink_negative_software_disallowed":
            if "ZINK: failed to choose pdev" not in stderr:
                failures.append(
                    f"{name}: missing 'ZINK: failed to choose pdev' stderr evidence"
                )
            if (
                "VK_ERROR_INCOMPATIBLE_DRIVER" in stderr
                or "VK_ERROR_INITIALIZATION_FAILED" in stderr
            ):
                failures.append(
                    f"{name}: failed for wrong Vulkan reason instead of software-GPU rejection"
                )
        elif name == "zink_negative_turnip_no_gpu":
            if (
                "VK_ERROR_INITIALIZATION_FAILED" not in stderr
                or "ZINK: failed to choose pdev" not in stderr
            ):
                failures.append(
                    f"{name}: missing Turnip no-GPU VK_ERROR_INITIALIZATION_FAILED evidence"
                )
        elif (
            name == "zink_negative_missing_icd"
            and "VK_ERROR_INCOMPATIBLE_DRIVER" not in stderr
        ):
            failures.append(f"{name}: missing VK_ERROR_INCOMPATIBLE_DRIVER evidence")

    detail = {
        "exit_code": rc,
        "stage": report.get("stage"),
        "surface_mode": report.get("surface_mode"),
        "egl_initialized": report.get("egl_initialized"),
        "egl_error_hex": report.get("egl_error_hex"),
        "gl_renderer": report.get("gl_renderer"),
        "gl_version": report.get("gl_version"),
        "render_ok": report.get("render_ok"),
        "pixels_matched": report.get("pixels_matched"),
        "pixels_total": report.get("pixels_total"),
        "fnv1a_64": report.get("fnv1a_64"),
    }
    return not failures, failures, detail
