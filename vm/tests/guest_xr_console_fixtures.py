# SPDX-License-Identifier: MIT
"""Synthetic stereo and Zink serial fixtures shared by host checks."""

from collections.abc import Iterable, Mapping
import json

from frico_vm import guest_xr

ZinkEntry = tuple[str, int, dict[str, object] | list[object] | str, str]


def _console(
    reports: Iterable[tuple[str, Mapping[str, object]]],
    *,
    overloaded_case: bool = False,
) -> bytes:
    parts = [
        "FRICO_GUEST_XR_DISK_AND_RAM_OK",
        "FRICO_GUEST_XR_UNPRIVILEGED 62621 700",
        "FRICO_GUEST_XR_MAPPED_RUNTIME_OK",
    ]
    for case, report in reports:
        no_service = case == "stereo_negative_no_service"
        ready = int(not no_service)
        rc = int(case != "stereo_vulkan_render")
        parts.extend(
            (
                f"FRICO_GUEST_XR_BEGIN {case} {ready} {rc}",
                json.dumps(report) if not overloaded_case else "{",
                "FRICO_GUEST_XR_STDERR",
                "Vulkan: could not load ICD",
                "FRICO_GUEST_XR_SERVICE",
                "FRICO_GUEST_XR_END",
            )
        )
    parts.extend(("FRICO_GUEST_XR_DONE", "[ 10.0] reboot: Power down", ""))
    return "\r\n".join(parts).encode()


def _zink_positive_report(surface_mode: str = "surfaceless_fbo") -> dict[str, object]:
    return {
        "schema_version": 1,
        "stage": "complete",
        "egl_loaded": True,
        "gles_loaded": True,
        "client_ext_surfaceless": True,
        "client_ext_wayland": True,
        "client_ext_xcb": True,
        "client_ext_device": True,
        "dpy_ext_no_config_context": True,
        "dpy_ext_surfaceless_context": True,
        "egl_initialized": True,
        "egl_major": 1,
        "egl_minor": 5,
        "egl_error_hex": "0x3000",
        "surface_mode": surface_mode,
        "egl_vendor": "Mesa Project",
        "egl_version": "1.5",
        "gl_vendor": "Mesa",
        "gl_renderer": "zink Vulkan 1.4(llvmpipe (LLVM 21.1.5, 128 bits) (MESA_LLVMPIPE))",
        "gl_version": "OpenGL ES 3.2 Mesa 26.3.0-devel (git-8aa73b4b19)",
        "gl_glsl_version": "OpenGL ES GLSL ES 3.20",
        "render_ok": True,
        "pixels_total": 4096,
        "pixels_matched": 4096,
        "pixels_bad": 0,
        "max_channel_delta": 0,
        "region_left_ok": 2048,
        "region_bottom_right_ok": 1024,
        "region_top_right_ok": 1024,
        "fnv1a_64": guest_xr.ZINK_EXPECTED_FNV1A_64,
        "samples": {k: list(v) for k, v in guest_xr.ZINK_EXPECTED_SAMPLES.items()},
        "error": "",
    }


def _zink_negative_report() -> dict[str, object]:
    return {
        "schema_version": 1,
        "stage": "eglInitialize",
        "egl_loaded": True,
        "gles_loaded": True,
        "client_ext_surfaceless": True,
        "client_ext_wayland": True,
        "client_ext_xcb": True,
        "client_ext_device": True,
        "dpy_ext_no_config_context": False,
        "dpy_ext_surfaceless_context": False,
        "egl_initialized": False,
        "egl_major": 0,
        "egl_minor": 0,
        "egl_error_hex": "0x3001",
        "surface_mode": "surfaceless_fbo",
        "egl_vendor": "",
        "egl_version": "",
        "gl_vendor": "",
        "gl_renderer": "",
        "gl_version": "",
        "gl_glsl_version": "",
        "render_ok": False,
        "pixels_total": 0,
        "pixels_matched": 0,
        "pixels_bad": 0,
        "max_channel_delta": 0,
        "region_left_ok": 0,
        "region_bottom_right_ok": 0,
        "region_top_right_ok": 0,
        "fnv1a_64": "0000000000000000",
        "samples": {k: [0, 0, 0, 0] for k in guest_xr.ZINK_EXPECTED_SAMPLES},
        "error": "eglInitialize failed",
    }


def _default_zink_entries() -> list[ZinkEntry]:
    return [
        ("zink_egl_surfaceless_fbo", 0, _zink_positive_report("surfaceless_fbo"), ""),
        ("zink_egl_pbuffer", 0, _zink_positive_report("pbuffer"), ""),
        (
            "zink_negative_software_disallowed",
            1,
            _zink_negative_report(),
            "MESA: error: ZINK: failed to choose pdev\nMESA-EGL: warning: DRI2: failed to create screen",
        ),
        (
            "zink_negative_turnip_no_gpu",
            1,
            _zink_negative_report(),
            (
                "MESA: error: ZINK: vkEnumeratePhysicalDevices failed (VK_ERROR_INITIALIZATION_FAILED)\n"
                "MESA: error: ZINK: failed to choose pdev"
            ),
        ),
        (
            "zink_negative_missing_icd",
            1,
            _zink_negative_report(),
            (
                "MESA: error: ZINK: vkCreateInstance failed (VK_ERROR_INCOMPATIBLE_DRIVER)\n"
                "MESA-EGL: warning: DRI2: failed to create screen"
            ),
        ),
    ]


def _console_with_zink(
    stereo_reports: Iterable[tuple[str, Mapping[str, object]]],
    zink_entries: Iterable[ZinkEntry],
    *,
    mapped_marker_count: int = 1,
) -> bytes:
    base = _console(stereo_reports).decode().splitlines()
    done_idx = base.index("FRICO_GUEST_XR_DONE")
    zink_lines = []
    for _ in range(mapped_marker_count):
        zink_lines.append("FRICO_GUEST_XR_ZINK_MAPPED_RUNTIME_OK")
    for name, rc, report, stderr in zink_entries:
        body = report if isinstance(report, str) else json.dumps(report)
        zink_lines.extend(
            (
                f"FRICO_GUEST_ZINK_BEGIN {name} {rc}",
                body,
                "FRICO_GUEST_ZINK_STDERR",
                stderr,
                "FRICO_GUEST_ZINK_END",
            )
        )
    lines = base[:done_idx] + zink_lines + base[done_idx:]
    return "\r\n".join(lines).encode()
