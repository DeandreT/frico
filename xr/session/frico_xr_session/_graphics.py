# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Nested Gamescope, Xwayland, and Vulkan ICD prerequisites."""

from __future__ import annotations

from typing import Any

from ._dependencies import _pick_highest_severity
from ._elf import InspectBinary, _find_library_in_root
from ._paths import (
    _UNSAFE_PATH_STATUSES,
    MAX_INSPECT_ELF_BYTES,
    TwoLayerRoot,
    _lookup_status,
    _validate_icd_library_path,
    read_json_vpath,
)

REQUIRED_GRAPHICS_SONAMES: tuple[str, ...] = (
    "libvulkan.so.1",
    "libdrm.so.2",
    "libwayland-client.so.0",
    "libwayland-server.so.0",
    "libX11.so.6",
    "libxkbcommon.so.0",
    "libseat.so.1",
    "libinput.so.10",
    "libpipewire-0.3.so.0",
    "libeis.so.1",
    "libSDL2-2.0.so.0",
)


GAMESCOPE_OPENVR_MARKERS: tuple[bytes, ...] = (
    b"COpenVRBackend",
    b"--backend",
    b"openvr",
    b"vr-overlay-key",
)


def inspect_compositor(
    root: TwoLayerRoot,
    inspect_binary: InspectBinary,
    foss_errors: list[dict[str, str]],
) -> dict[str, Any]:
    gs_info = inspect_binary(
        root,
        "usr/bin/gamescope",
        expect_shared_object=False,
        parse_dynamic=True,
        require_executable=True,
    )
    gamescope_report: dict[str, Any] = {
        "path": "/usr/bin/gamescope",
        "status": gs_info["status"],
        "layer": gs_info.get("layer"),
        "machine": gs_info.get("machine"),
        "mode": gs_info.get("mode"),
        "openvr_backend_markers": {},
        "openvr_backend_supported": False,
    }
    if gs_info["status"] != "ok_aarch64":
        foss_errors.append(
            {
                "code": f"gamescope_{gs_info['status']}",
                "message": f"/usr/bin/gamescope: {gs_info.get('detail') or gs_info['status']}",
            }
        )
    else:
        gs_bytes, _, _ = root.read_bytes(
            "usr/bin/gamescope", max_bytes=MAX_INSPECT_ELF_BYTES
        )
        assert gs_bytes is not None
        markers = {m.decode("ascii"): (m in gs_bytes) for m in GAMESCOPE_OPENVR_MARKERS}
        gamescope_report["openvr_backend_markers"] = markers
        gamescope_report["openvr_backend_supported"] = all(markers.values())
        if not gamescope_report["openvr_backend_supported"]:
            missing_m = [k for k, v in markers.items() if not v]
            gamescope_report["status"] = "missing_openvr_backend"
            foss_errors.append(
                {
                    "code": "gamescope_missing_openvr_backend",
                    "message": "/usr/bin/gamescope is AArch64 ELF but lacks OpenVR backend markers: "
                    + ", ".join(missing_m),
                }
            )

    xwayland_info = inspect_binary(root, "usr/bin/Xwayland", require_executable=True)
    if xwayland_info["status"] != "ok_aarch64":
        foss_errors.append(
            {
                "code": f"xwayland_{xwayland_info['status']}",
                "message": f"/usr/bin/Xwayland: {xwayland_info.get('detail') or xwayland_info['status']}",
            }
        )

    graphics_lib_checks: dict[str, dict[str, Any]] = {}
    for soname in REQUIRED_GRAPHICS_SONAMES:
        lk = _find_library_in_root(root, soname)
        if lk.status == "file" and lk.resolved_vpath is not None:
            lib_elf = inspect_binary(root, lk.resolved_vpath, expect_shared_object=True)
            graphics_lib_checks[soname] = {
                "status": lib_elf["status"],
                "resolved_vpath": f"/{lk.resolved_vpath}",
                "layer": lk.layer,
                "machine": lib_elf.get("machine"),
            }
            if lib_elf["status"] != "ok_aarch64":
                foss_errors.append(
                    {
                        "code": f"graphics_dep_{lib_elf['status']}",
                        "message": f"Nested compositor dependency {soname} at /{lk.resolved_vpath}: "
                        f"{lib_elf.get('detail') or lib_elf['status']}",
                    }
                )
        else:
            graphics_lib_checks[soname] = {"status": lk.status, "detail": lk.detail}
            foss_errors.append(
                {
                    "code": f"graphics_dep_{lk.status}",
                    "message": f"Nested compositor dependency {soname}: {lk.detail or lk.status}",
                }
            )

    # Check sdl2-compat -> libSDL3.so.0 runtime dlopen requirement!
    sdl3_lk = _find_library_in_root(root, "libSDL3.so.0")
    sdl3_status = "missing"
    if sdl3_lk.status == "file" and sdl3_lk.resolved_vpath is not None:
        sdl3_elf = inspect_binary(
            root, sdl3_lk.resolved_vpath, expect_shared_object=True
        )
        sdl3_status = sdl3_elf["status"]
    else:
        sdl3_status = sdl3_lk.status
    graphics_lib_checks["libSDL3.so.0"] = {
        "status": sdl3_status,
        "note": "dlopened by sdl2-compat",
    }
    sdl2_ok = (
        graphics_lib_checks.get("libSDL2-2.0.so.0", {}).get("status") == "ok_aarch64"
    )
    if sdl2_ok and sdl3_status != "ok_aarch64":
        # Inspect libSDL2-2.0.so.0 bytes to see if it is sdl2-compat referencing libSDL3.so.0
        sdl2_vpath = graphics_lib_checks["libSDL2-2.0.so.0"]["resolved_vpath"].lstrip(
            "/"
        )
        sdl2_raw, _, _ = root.read_bytes(sdl2_vpath, max_bytes=MAX_INSPECT_ELF_BYTES)
        if sdl2_raw is not None and b"libSDL3.so.0" in sdl2_raw:
            foss_errors.append(
                {
                    "code": "sdl2_compat_missing_libSDL3",
                    "message": "libSDL2-2.0.so.0 is sdl2-compat and dlopens libSDL3.so.0 at startup, "
                    f"but libSDL3.so.0 status={sdl3_status} (gamescope aborts without sdl3).",
                }
            )
    return {
        "gamescope": gamescope_report,
        "xwayland": {
            k: v for k, v in xwayland_info.items() if k != "_raw_bytes_checked"
        },
        "libraries": graphics_lib_checks,
    }


def inspect_vulkan_icds(
    root: TwoLayerRoot,
    inspect_binary: InspectBinary,
    foss_errors: list[dict[str, str]],
) -> dict[str, Any]:
    icd_dir_lk = root.resolve("usr/share/vulkan/icd.d")
    icd_report: dict[str, Any] = {
        "icd_dir_status": icd_dir_lk.status,
        "valid_aarch64_icds": [],
        "icd_errors": [],
    }
    if icd_dir_lk.status != "dir":
        foss_errors.append(
            {
                "code": f"vulkan_icd_dir_{icd_dir_lk.status}",
                "message": f"/usr/share/vulkan/icd.d missing or invalid ({icd_dir_lk.status})",
            }
        )
    else:
        json_names = [
            n
            for n in root.list_merged_dir("usr/share/vulkan/icd.d")
            if n.endswith(".json")
        ]
        if not json_names:
            icd_report["icd_dir_status"] = "directory_decoy"
            foss_errors.append(
                {
                    "code": "vulkan_icd_directory_decoy",
                    "message": "/usr/share/vulkan/icd.d exists as an empty directory decoy (no Vulkan ICD JSON).",
                }
            )
        else:
            unsafe_vk_statuses: list[str] = []
            for jname in json_names:
                vk_jvpath = f"usr/share/vulkan/icd.d/{jname}"
                vk_jlk = root.resolve(vk_jvpath)
                if vk_jlk.status in _UNSAFE_PATH_STATUSES:
                    unsafe_vk_statuses.append(vk_jlk.status)
                    icd_report["icd_errors"].append(
                        f"{jname}: unsafe symlink ({vk_jlk.status})"
                    )
                    continue
                jdoc, jerrs = read_json_vpath(root, vk_jvpath, jname)
                if (
                    jerrs
                    or not isinstance(jdoc, dict)
                    or not isinstance(jdoc.get("ICD"), dict)
                ):
                    icd_report["icd_errors"].append(
                        f"{jname}: malformed Vulkan ICD JSON"
                    )
                    continue
                pkind, norm_or_reason = _validate_icd_library_path(
                    jdoc["ICD"].get("library_path")
                )
                if pkind == "malformed":
                    icd_report["icd_errors"].append(f"{jname}: {norm_or_reason}")
                    continue
                if pkind == "unsafe":
                    unsafe_vk_statuses.append("unsafe_path")
                    icd_report["icd_errors"].append(f"{jname}: {norm_or_reason}")
                    continue
                lib_path = str(jdoc["ICD"]["library_path"])
                if pkind == "ok_abs":
                    lib_res = inspect_binary(
                        root, norm_or_reason, expect_shared_object=True
                    )
                else:
                    lk = _find_library_in_root(root, norm_or_reason)
                    lib_res = (
                        inspect_binary(
                            root, lk.resolved_vpath, expect_shared_object=True
                        )
                        if lk.status == "file" and lk.resolved_vpath
                        else {"status": _lookup_status(lk), "detail": lk.detail}
                    )
                if lib_res["status"] in _UNSAFE_PATH_STATUSES:
                    unsafe_vk_statuses.append(lib_res["status"])
                    icd_report["icd_errors"].append(
                        f"{jname}: unsafe library symlink ({lib_res['status']})"
                    )
                    continue
                if lib_res["status"] == "ok_aarch64":
                    icd_report["valid_aarch64_icds"].append(
                        {
                            "manifest": f"/usr/share/vulkan/icd.d/{jname}",
                            "library_path": lib_path,
                            "api_version": jdoc["ICD"].get("api_version"),
                        }
                    )
                else:
                    icd_report["icd_errors"].append(
                        f"{jname} -> {norm_or_reason}: {lib_res.get('detail') or lib_res['status']}"
                    )
            if unsafe_vk_statuses:
                worst_vk = _pick_highest_severity(unsafe_vk_statuses)
                icd_report["icd_dir_status"] = worst_vk
                foss_errors.append(
                    {
                        "code": "vulkan_icd_unsafe_path"
                        if worst_vk == "unsafe_path"
                        else f"vulkan_icd_{worst_vk}",
                        "message": "Unsafe manifest or library path in /usr/share/vulkan/icd.d: "
                        + "; ".join(icd_report["icd_errors"]),
                    }
                )
            elif not icd_report["valid_aarch64_icds"]:
                foss_errors.append(
                    {
                        "code": "vulkan_icd_no_valid_aarch64",
                        "message": "No valid ARM64 Vulkan ICD found: "
                        + "; ".join(icd_report["icd_errors"]),
                    }
                )
    return icd_report
