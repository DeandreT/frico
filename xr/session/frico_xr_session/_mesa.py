# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""GLVND dispatch and Mesa EGL, GLX, GBM and Zink provider checks."""

from __future__ import annotations

from pathlib import Path
import re
from typing import Any, NamedTuple

from ._dependencies import SharedObjects, _is_gallium_soname, _pick_highest_severity
from ._elf import (
    BinaryInspection,
    _expand_elf_rpaths,
    _find_file_in_dirs,
    _find_library_in_root,
)
from ._paths import (
    _UNSAFE_PATH_STATUSES,
    _lookup_status,
    _validate_icd_library_path,
    read_json_vpath,
)

# Verified GLVND + Wayland/XCB/GBM dispatch libraries required for Gamescope/Xwayland
# OpenGL/EGL/GLX dispatch under MESA_LOADER_DRIVER_OVERRIDE=zink on Steam Frame ARM64.
REQUIRED_EGL_GLX_DISPATCH_SONAMES: tuple[str, ...] = (
    "libEGL.so.1",
    "libGLESv2.so.2",
    "libOpenGL.so.0",
    "libGL.so.1",
    "libGLdispatch.so.0",
    "libGLX.so.0",
    "libwayland-egl.so.1",
    "libxcb-glx.so.0",
    "libgbm.so.1",
)

EGL_VENDOR_SEARCH_DIRS: tuple[str, ...] = (
    "etc/glvnd/egl_vendor.d",
    "usr/share/glvnd/egl_vendor.d",
)

GBM_BACKEND_SEARCH_DIRS: tuple[str, ...] = (
    "usr/lib/gbm",
    "lib/gbm",
    "usr/lib/aarch64-linux-gnu/gbm",
    "lib/aarch64-linux-gnu/gbm",
)

DRI_SEARCH_DIRS: tuple[str, ...] = (
    "usr/lib/dri",
    "lib/dri",
    "usr/lib/aarch64-linux-gnu/dri",
    "lib/aarch64-linux-gnu/dri",
)


_GLVND_EGL_FORMAT_VERSION_RE = re.compile(r"^1(?:\.0(?:\.\d+)?)?$")


# Direct DT_NEEDED entries found on a Mesa libdril_dri.so stub (no Gallium, DRM, or Vulkan linkage).
_DRIL_STUB_ONLY_DEPS: frozenset[str] = frozenset(
    {
        "libgbm.so.1",
        "libc.so.6",
        "libm.so.6",
        "libstdc++.so.6",
        "libgcc_s.so.1",
        "ld-linux-aarch64.so.1",
    }
)


def _is_supported_glvnd_egl_format_version(raw: object) -> bool:
    """Match libglvnd libEGL.so.1 file_format_version check (major == 1, minor == 0)."""
    return isinstance(raw, str) and bool(_GLVND_EGL_FORMAT_VERSION_RE.match(raw))


# Targets verified modern ARM64 deckard-mesa-linux-aarch64 26.3 + libglvnd 1.7.0:
#   - GLVND dispatchers (libEGL, libGLESv2, libOpenGL, libGL, libGLdispatch, libGLX)
#     plus libwayland-egl, libxcb-glx, and libgbm.
#   - GLVND EGL vendor JSON (file_format_version 1.0.x, ICD.library_path -> libEGL_mesa.so.0)
#     and GLVND GLX vendor provider (libGLX_mesa.so.0).
#   - Modern Mesa 26.3 directly links libgallium-*.so from libEGL_mesa.so.0, libGLX_mesa.so.0,
#     and split /usr/lib/gbm/dri_gbm.so (no /usr/lib/dri/zink_dri.so or libdril_dri.so required);
#     also supports built-in Gallium libgbm.so.1, conservatively leaves unsupported pre-split
#     non-Gallium GBM layouts unverified/blocked, and rejects copied/hardlinked DRIL stubs.
#   - Direct DT_NEEDED of providers and every linked libgallium-*.so (e.g. libsensors.so.5) are
#     verified statically within MAX_INSPECT_ELF_BYTES (64 MiB) without executing files.
class _MesaProvider(NamedTuple):
    label: str
    vpath: str
    elf: BinaryInspection
    report: dict[str, Any]


class _BuiltinGbm(NamedTuple):
    vpath: str
    elf: BinaryInspection
    layer: str | None
    dependency_failures: list[str]


def _inspect_dispatch(
    shared_objects: SharedObjects,
) -> tuple[dict[str, dict[str, Any]], _BuiltinGbm | None]:
    root = shared_objects.root
    foss_errors = shared_objects.foss_errors
    # Gate 1: GLVND / Wayland-EGL / XCB-GLX / GBM dispatch & client libraries
    dispatch_lib_checks: dict[str, dict[str, Any]] = {}
    builtin_gbm: _BuiltinGbm | None = None
    for soname in REQUIRED_EGL_GLX_DISPATCH_SONAMES:
        lk = _find_library_in_root(root, soname)
        lib_elf, st_code, rvpath, rlayer, rdetail = shared_objects.resolve(
            lk, parse_dynamic=True
        )
        if st_code == "ok_aarch64" and lib_elf is not None and rvpath is not None:
            deps_rep, dep_bads = shared_objects.check_direct_dt_needed(
                soname, rvpath, lib_elf, "glvnd_dispatch_dep"
            )
            entry: dict[str, Any] = {
                "status": "ok_aarch64"
                if not dep_bads
                else f"dep_{_pick_highest_severity(dep_bads)}",
                "elf_status": "ok_aarch64",
                "resolved_vpath": f"/{rvpath}",
                "layer": rlayer,
                "machine": lib_elf.get("machine"),
                "dependencies": deps_rep,
            }
            if soname == "libgbm.so.1":
                builtin_gbm = _BuiltinGbm(rvpath, lib_elf, rlayer, dep_bads)
            dispatch_lib_checks[soname] = entry
        else:
            bad_entry: dict[str, Any] = {"status": st_code}
            if rvpath is not None:
                bad_entry["resolved_vpath"] = f"/{rvpath}"
                bad_entry["layer"] = rlayer
            if lib_elf is not None and lib_elf.get("machine") is not None:
                bad_entry["machine"] = lib_elf.get("machine")
            if rdetail is not None:
                bad_entry["detail"] = rdetail
            dispatch_lib_checks[soname] = bad_entry
            loc = f" at /{rvpath}" if rvpath is not None else ""
            foss_errors.append(
                {
                    "code": f"glvnd_dispatch_{st_code}",
                    "message": f"EGL/GLX/GBM dispatch library {soname}{loc}: {rdetail or st_code}",
                }
            )
    return dispatch_lib_checks, builtin_gbm


def _inspect_egl(
    shared_objects: SharedObjects,
) -> tuple[dict[str, Any], list[_MesaProvider]]:
    root = shared_objects.root
    foss_errors = shared_objects.foss_errors
    # Gate 2: GLVND EGL vendor manifests (/etc/glvnd/egl_vendor.d, /usr/share/glvnd/egl_vendor.d) + Mesa EGL providers
    egl_dir_statuses: dict[str, str] = {}
    egl_json_vpaths: list[tuple[str, str]] = []
    seen_egl_jnames: set[str] = set()
    bad_egl_dir_status: str | None = None
    unsafe_egl_dir_status: str | None = None
    for ed in EGL_VENDOR_SEARCH_DIRS:
        dlk = root.resolve(ed)
        egl_dir_statuses[f"/{ed}"] = dlk.status
        if dlk.status == "dir":
            for jname in root.list_merged_dir(ed):
                if jname.endswith(".json") and jname not in seen_egl_jnames:
                    seen_egl_jnames.add(jname)
                    egl_json_vpaths.append((f"{ed}/{jname}", jname))
        elif dlk.status in _UNSAFE_PATH_STATUSES:
            if unsafe_egl_dir_status is None:
                unsafe_egl_dir_status = dlk.status
        elif dlk.status != "missing" and bad_egl_dir_status is None:
            bad_egl_dir_status = dlk.status

    egl_vendor_report: dict[str, Any] = {
        "search_dirs": egl_dir_statuses,
        "status": "missing",
        "valid_aarch64_providers": [],
        "valid_mesa_aarch64_providers": [],
        "errors": [],
    }
    mesa_egl_providers: list[_MesaProvider] = []
    unsafe_egl_statuses: list[str] = []

    if unsafe_egl_dir_status is not None:
        egl_vendor_report["status"] = unsafe_egl_dir_status
        foss_errors.append(
            {
                "code": f"egl_vendor_dir_{unsafe_egl_dir_status}",
                "message": f"GLVND egl_vendor.d has unsafe symlink ({unsafe_egl_dir_status})",
            }
        )
    elif bad_egl_dir_status is not None and not any(
        v == "dir" for v in egl_dir_statuses.values()
    ):
        egl_vendor_report["status"] = bad_egl_dir_status
        foss_errors.append(
            {
                "code": f"egl_vendor_dir_{bad_egl_dir_status}",
                "message": f"GLVND egl_vendor.d invalid ({bad_egl_dir_status})",
            }
        )
    elif not any(v == "dir" for v in egl_dir_statuses.values()):
        egl_vendor_report["status"] = "missing"
        foss_errors.append(
            {
                "code": "egl_vendor_dir_missing",
                "message": "No GLVND egl_vendor.d directory found (/etc/glvnd/egl_vendor.d or /usr/share/glvnd/egl_vendor.d)",
            }
        )
    elif not egl_json_vpaths:
        egl_vendor_report["status"] = "directory_decoy"
        foss_errors.append(
            {
                "code": "egl_vendor_directory_decoy",
                "message": "GLVND egl_vendor.d exists as an empty directory decoy (no EGL vendor JSON).",
            }
        )
    else:
        mesa_candidate_failures: list[str] = []
        other_vendor_failures: list[str] = []
        mesa_egl_dep_bad_statuses: list[str] = []

        for jvpath, jname in egl_json_vpaths:
            jname_is_mesa = "mesa" in jname.lower()
            jlk = root.resolve(jvpath)
            if jlk.status in _UNSAFE_PATH_STATUSES:
                unsafe_egl_statuses.append(jlk.status)
                egl_vendor_report["errors"].append(
                    f"/{jvpath}: unsafe symlink ({jlk.status})"
                )
                continue
            if jlk.status != "file":
                jst = _lookup_status(jlk)
                (
                    mesa_candidate_failures if jname_is_mesa else other_vendor_failures
                ).append(jst)
                egl_vendor_report["errors"].append(
                    f"/{jvpath}: invalid manifest entry ({jst})"
                )
                continue
            jdoc, jerrs = read_json_vpath(root, jvpath, jname)
            if (
                jerrs
                or not isinstance(jdoc, dict)
                or not _is_supported_glvnd_egl_format_version(
                    jdoc.get("file_format_version")
                )
                or not isinstance(jdoc.get("ICD"), dict)
            ):
                (
                    mesa_candidate_failures if jname_is_mesa else other_vendor_failures
                ).append("malformed_json")
                egl_vendor_report["errors"].append(
                    f"/{jvpath}: malformed GLVND EGL vendor JSON (requires file_format_version 1.0.x and ICD object)"
                )
                continue
            path_kind, norm_or_reason = _validate_icd_library_path(
                jdoc["ICD"].get("library_path")
            )
            if path_kind == "malformed":
                (
                    mesa_candidate_failures if jname_is_mesa else other_vendor_failures
                ).append("malformed_json")
                egl_vendor_report["errors"].append(f"/{jvpath}: {norm_or_reason}")
                continue
            if path_kind == "unsafe":
                unsafe_egl_statuses.append("unsafe_path")
                egl_vendor_report["errors"].append(f"/{jvpath}: {norm_or_reason}")
                continue

            raw_lib_path = str(jdoc["ICD"]["library_path"])
            lib_lk = (
                root.resolve(norm_or_reason)
                if path_kind == "ok_abs"
                else _find_library_in_root(root, norm_or_reason)
            )
            lib_elf, lib_status, resolved_vpath, resolved_layer, lib_detail = (
                shared_objects.resolve(lib_lk, parse_dynamic=True)
            )
            if lib_status in _UNSAFE_PATH_STATUSES:
                unsafe_egl_statuses.append(lib_status)
                egl_vendor_report["errors"].append(
                    f"/{jvpath}: library path resolved to unsafe symlink ({lib_status})"
                )
                continue

            req_base = Path(norm_or_reason).name
            if (
                lib_status == "ok_aarch64"
                and lib_elf is not None
                and resolved_vpath is not None
            ):
                gallium_needed = [
                    s for s in (lib_elf.get("dt_needed") or []) if _is_gallium_soname(s)
                ]
                res_base = Path(resolved_vpath).name
                is_mesa_provider = (
                    req_base.startswith("libEGL_mesa.so")
                    or res_base.startswith("libEGL_mesa.so")
                    or bool(gallium_needed)
                )
                prov_entry: dict[str, Any] = {
                    "manifest": f"/{jvpath}",
                    "file_format_version": jdoc["file_format_version"],
                    "library_path": raw_lib_path,
                    "resolved_vpath": f"/{resolved_vpath}",
                    "layer": resolved_layer,
                    "is_mesa_provider": is_mesa_provider,
                    "gallium_needed": gallium_needed,
                }
                egl_vendor_report["valid_aarch64_providers"].append(prov_entry)
                if is_mesa_provider:
                    deps_rep, dep_bads = shared_objects.check_direct_dt_needed(
                        req_base, resolved_vpath, lib_elf, "mesa_egl_dep"
                    )
                    prov_entry["dependencies"] = deps_rep
                    prov_entry["status"] = (
                        "ok_aarch64"
                        if not dep_bads
                        else f"dep_{_pick_highest_severity(dep_bads)}"
                    )
                    mesa_egl_dep_bad_statuses.extend(dep_bads)
                    egl_vendor_report["valid_mesa_aarch64_providers"].append(prov_entry)
                    mesa_egl_providers.append(
                        _MesaProvider(
                            f"mesa_egl:{jname}", resolved_vpath, lib_elf, prov_entry
                        )
                    )
            else:
                is_mesa_cand = req_base.startswith("libEGL_mesa.so") or jname_is_mesa
                (
                    mesa_candidate_failures if is_mesa_cand else other_vendor_failures
                ).append(lib_status)
                egl_vendor_report["errors"].append(
                    f"/{jvpath} -> {norm_or_reason}: {lib_detail or lib_status}"
                )

        if unsafe_egl_statuses:
            worst_unsafe = _pick_highest_severity(unsafe_egl_statuses)
            egl_vendor_report["status"] = worst_unsafe
            foss_errors.append(
                {
                    "code": "egl_vendor_unsafe_path"
                    if worst_unsafe == "unsafe_path"
                    else f"egl_vendor_{worst_unsafe}",
                    "message": "Unsafe manifest or library path in GLVND egl_vendor.d: "
                    + "; ".join(egl_vendor_report["errors"]),
                }
            )
        if not mesa_egl_providers:
            if mesa_candidate_failures:
                chosen_fail = _pick_highest_severity(mesa_candidate_failures)
            elif other_vendor_failures:
                chosen_fail = _pick_highest_severity(other_vendor_failures)
            else:
                chosen_fail = "no_valid_mesa_aarch64"
            if not unsafe_egl_statuses:
                egl_vendor_report["status"] = chosen_fail
            if chosen_fail == "malformed_json":
                err_code = "egl_vendor_malformed_json"
            elif chosen_fail == "no_valid_mesa_aarch64":
                err_code = "egl_vendor_no_valid_mesa_aarch64"
            else:
                err_code = f"mesa_egl_{chosen_fail}"
            foss_errors.append(
                {
                    "code": err_code,
                    "message": "No valid ARM64 Mesa EGL vendor provider found in egl_vendor.d"
                    + (
                        ": " + "; ".join(egl_vendor_report["errors"])
                        if egl_vendor_report["errors"]
                        else ""
                    ),
                }
            )
        elif not unsafe_egl_statuses:
            if mesa_egl_dep_bad_statuses:
                egl_vendor_report["status"] = (
                    f"dep_{_pick_highest_severity(mesa_egl_dep_bad_statuses)}"
                )
            else:
                egl_vendor_report["status"] = "ok_aarch64"
    return egl_vendor_report, mesa_egl_providers


def _inspect_glx(
    shared_objects: SharedObjects,
) -> tuple[dict[str, Any], _MesaProvider | None]:
    root = shared_objects.root
    foss_errors = shared_objects.foss_errors
    # Gate 3: GLVND GLX vendor provider (libGLX_mesa.so.0, dlopened by libGLX.so.0)
    glx_lk = _find_library_in_root(root, "libGLX_mesa.so.0")
    glx_elf, glx_status, glx_vpath, glx_layer, glx_detail = shared_objects.resolve(
        glx_lk, parse_dynamic=True
    )
    provider: _MesaProvider | None = None
    if glx_status == "ok_aarch64" and glx_elf is not None and glx_vpath is not None:
        glx_gallium = [
            s for s in (glx_elf.get("dt_needed") or []) if _is_gallium_soname(s)
        ]
        glx_deps, glx_dep_bads = shared_objects.check_direct_dt_needed(
            "libGLX_mesa.so.0", glx_vpath, glx_elf, "mesa_glx_dep"
        )
        glx_mesa_report: dict[str, Any] = {
            "soname": "libGLX_mesa.so.0",
            "status": "ok_aarch64"
            if not glx_dep_bads
            else f"dep_{_pick_highest_severity(glx_dep_bads)}",
            "elf_status": "ok_aarch64",
            "resolved_vpath": f"/{glx_vpath}",
            "layer": glx_layer,
            "machine": glx_elf.get("machine"),
            "gallium_needed": glx_gallium,
            "dependencies": glx_deps,
        }
        provider = _MesaProvider("mesa_glx", glx_vpath, glx_elf, glx_mesa_report)
    else:
        glx_mesa_report = {
            "soname": "libGLX_mesa.so.0",
            "status": glx_status,
            "gallium_needed": [],
        }
        if glx_vpath is not None:
            glx_mesa_report["resolved_vpath"] = f"/{glx_vpath}"
            glx_mesa_report["layer"] = glx_layer
        if glx_elf is not None and glx_elf.get("machine") is not None:
            glx_mesa_report["machine"] = glx_elf.get("machine")
        if glx_detail is not None:
            glx_mesa_report["detail"] = glx_detail
        loc = f" at /{glx_vpath}" if glx_vpath is not None else ""
        foss_errors.append(
            {
                "code": f"mesa_glx_{glx_status}",
                "message": f"GLVND Mesa GLX provider libGLX_mesa.so.0{loc}: {glx_detail or glx_status}",
            }
        )
    return glx_mesa_report, provider


def _inspect_gbm(
    shared_objects: SharedObjects, builtin_gbm: _BuiltinGbm | None
) -> tuple[dict[str, Any], _MesaProvider | None]:
    root = shared_objects.root
    foss_errors = shared_objects.foss_errors
    # Gate 4: GBM backend (split /usr/lib/gbm/dri_gbm.so plugin OR built-in Gallium libgbm.so.1;
    # unsupported pre-split non-Gallium GBM layouts remain conservatively unverified/blocked)
    dri_gbm_lk = _find_file_in_dirs(root, GBM_BACKEND_SEARCH_DIRS, "dri_gbm.so")
    provider: _MesaProvider | None = None
    if dri_gbm_lk.status != "missing":
        dg_elf, dg_status, dg_vpath, dg_layer, dg_detail = shared_objects.resolve(
            dri_gbm_lk, parse_dynamic=True
        )
        if dg_status == "ok_aarch64" and dg_elf is not None and dg_vpath is not None:
            dg_gallium = [
                s for s in (dg_elf.get("dt_needed") or []) if _is_gallium_soname(s)
            ]
            dg_deps, dg_dep_bads = shared_objects.check_direct_dt_needed(
                "dri_gbm.so", dg_vpath, dg_elf, "gbm_dri_plugin_dep"
            )
            gbm_backend_report: dict[str, Any] = {
                "mode": "split_dri_gbm_plugin",
                "status": "ok_aarch64"
                if not dg_dep_bads
                else f"dep_{_pick_highest_severity(dg_dep_bads)}",
                "elf_status": "ok_aarch64",
                "resolved_vpath": f"/{dg_vpath}",
                "layer": dg_layer,
                "machine": dg_elf.get("machine"),
                "gallium_needed": dg_gallium,
                "dependencies": dg_deps,
            }
            provider = _MesaProvider(
                "gbm_backend", dg_vpath, dg_elf, gbm_backend_report
            )
        else:
            gbm_backend_report = {
                "mode": "split_dri_gbm_plugin",
                "status": dg_status,
                "gallium_needed": [],
            }
            if dg_vpath is not None:
                gbm_backend_report["resolved_vpath"] = f"/{dg_vpath}"
                gbm_backend_report["layer"] = dg_layer
            if dg_elf is not None and dg_elf.get("machine") is not None:
                gbm_backend_report["machine"] = dg_elf.get("machine")
            if dg_detail is not None:
                gbm_backend_report["detail"] = dg_detail
            loc = f" at /{dg_vpath}" if dg_vpath is not None else ""
            foss_errors.append(
                {
                    "code": f"gbm_dri_plugin_{dg_status}",
                    "message": f"Split GBM DRI plugin dri_gbm.so{loc}: {dg_detail or dg_status}",
                }
            )
    else:
        libgbm_gallium = (
            [
                s
                for s in (builtin_gbm.elf.get("dt_needed") or [])
                if _is_gallium_soname(s)
            ]
            if builtin_gbm is not None
            else []
        )
        if builtin_gbm is not None and libgbm_gallium:
            gbm_backend_report = {
                "mode": "builtin_gallium",
                "status": "ok_aarch64"
                if not builtin_gbm.dependency_failures
                else f"dep_{_pick_highest_severity(builtin_gbm.dependency_failures)}",
                "elf_status": "ok_aarch64",
                "resolved_vpath": f"/{builtin_gbm.vpath}",
                "layer": builtin_gbm.layer,
                "machine": builtin_gbm.elf.get("machine"),
                "gallium_needed": libgbm_gallium,
            }
            provider = _MesaProvider(
                "gbm_backend", builtin_gbm.vpath, builtin_gbm.elf, gbm_backend_report
            )
        else:
            gbm_backend_report = {
                "mode": "missing",
                "status": "missing",
                "detail": "Split GBM plugin /usr/lib/gbm/dri_gbm.so missing and libgbm.so.1 does not directly link libgallium-*.so",
                "gallium_needed": [],
            }
            foss_errors.append(
                {
                    "code": "gbm_dri_plugin_missing",
                    "message": "Split GBM DRI plugin /usr/lib/gbm/dri_gbm.so is missing and libgbm.so.1 does not directly link libgallium-*.so.",
                }
            )
    return gbm_backend_report, provider


def _inspect_zink_backing(
    shared_objects: SharedObjects,
    active_mesa_providers: list[_MesaProvider],
    egl_vendor_report: dict[str, Any],
    *,
    all_roles_present: bool,
) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    root = shared_objects.root
    foss_errors = shared_objects.foss_errors
    # Gate 5: Direct-linked Mesa Gallium DSO dependencies across EVERY qualifying provider
    # (including all valid Mesa EGL manifests, GLX Mesa, and GBM backend), plus legacy DRI fallback
    # guard that rejects copied/hardlinked/hollow DRIL stubs.
    gallium_lib_reports: dict[str, dict[str, Any]] = {}

    def _inspect_gallium_soname(
        gsoname: str, provider_vpath: str, provider_elf: BinaryInspection
    ) -> bool:
        if gsoname in gallium_lib_reports:
            return bool(gallium_lib_reports[gsoname].get("ok"))
        rpath_prefixes = _expand_elf_rpaths(
            provider_elf.get("dt_rpaths") or [], provider_vpath
        )
        glk = _find_library_in_root(root, gsoname, extra_prefixes=rpath_prefixes)
        gelf, gstatus, gvpath, glayer, gdetail = shared_objects.resolve(
            glk, parse_dynamic=True
        )
        if gstatus == "ok_aarch64" and gelf is not None and gvpath is not None:
            gdeps, gdep_bads = shared_objects.check_direct_dt_needed(
                gsoname, gvpath, gelf, "mesa_gallium_dep"
            )
            gok = len(gdep_bads) == 0
            gallium_lib_reports[gsoname] = {
                "status": "ok_aarch64"
                if gok
                else f"dep_{_pick_highest_severity(gdep_bads)}",
                "elf_status": "ok_aarch64",
                "ok": gok,
                "resolved_vpath": f"/{gvpath}",
                "layer": glayer,
                "machine": gelf.get("machine"),
                "dependencies": gdeps,
            }
            return gok
        gentry: dict[str, Any] = {"status": gstatus, "ok": False}
        if gvpath is not None:
            gentry["resolved_vpath"] = f"/{gvpath}"
            gentry["layer"] = glayer
        if gelf is not None and gelf.get("machine") is not None:
            gentry["machine"] = gelf.get("machine")
        if gdetail is not None:
            gentry["detail"] = gdetail
        gallium_lib_reports[gsoname] = gentry
        return False

    providers_with_gallium: list[str] = []
    providers_without_gallium: list[str] = []
    mesa_egl_gallium_blocked = False
    for pname, pvpath, pelf, prep in active_mesa_providers:
        g_list = [s for s in (pelf.get("dt_needed") or []) if _is_gallium_soname(s)]
        if g_list:
            providers_with_gallium.append(pname)
            prov_gallium_ok = True
            for gs in g_list:
                if not _inspect_gallium_soname(gs, pvpath, pelf):
                    prov_gallium_ok = False
            if not prov_gallium_ok:
                if prep.get("status") == "ok_aarch64":
                    prep["status"] = "gallium_dep_blocked"
                if pname.startswith("mesa_egl:"):
                    mesa_egl_gallium_blocked = True
        else:
            providers_without_gallium.append(pname)

    if mesa_egl_gallium_blocked and egl_vendor_report["status"] == "ok_aarch64":
        egl_vendor_report["status"] = "gallium_dep_blocked"

    gallium_all_ok = bool(gallium_lib_reports) and all(
        bool(v.get("ok")) for v in gallium_lib_reports.values()
    )

    zink_backing_report: dict[str, Any] = {
        "mode": "unverified",
        "ready": False,
        "legacy_dri_required": False,
        "providers_with_direct_gallium": providers_with_gallium,
        "providers_without_direct_gallium": providers_without_gallium,
        "legacy_zink_dri": None,
    }

    if all_roles_present and not providers_without_gallium:
        if gallium_all_ok:
            # Verified modern Mesa 26.3 layout: all qualifying EGL, GLX, and GBM providers directly link valid libgallium-*.so
            zink_backing_report["mode"] = "direct_linked_gallium"
            zink_backing_report["ready"] = True
        else:
            zink_backing_report["mode"] = "direct_linked_gallium_blocked"
            zink_backing_report["ready"] = False
        zink_backing_report["legacy_dri_required"] = False
    elif providers_without_gallium:
        if providers_with_gallium:
            zink_backing_report["mode"] = "inconsistent_partial_gallium"
            foss_errors.append(
                {
                    "code": "mesa_zink_provider_unbacked",
                    "message": "Inconsistent Mesa Zink provider linkage: direct libgallium-*.so present on "
                    f"{', '.join(providers_with_gallium)} but absent on {', '.join(providers_without_gallium)}.",
                }
            )
        else:
            # Legacy alternative layout: no provider links libgallium-*.so directly; require real non-stub dri/zink_dri.so
            zink_backing_report["legacy_dri_required"] = True
            zlk = _find_file_in_dirs(root, DRI_SEARCH_DIRS, "zink_dri.so")
            zelf, zstatus, zvpath, zlayer, zdetail = shared_objects.resolve(
                zlk, parse_dynamic=True
            )
            if zstatus == "ok_aarch64" and zelf is not None and zvpath is not None:
                z_needed = list(zelf.get("dt_needed") or [])
                z_gallium = [s for s in z_needed if _is_gallium_soname(s)]
                resolved_base = Path(zvpath).name
                is_dril_or_hollow_stub = (
                    resolved_base == "libdril_dri.so" and not z_gallium
                ) or (not z_gallium and set(z_needed).issubset(_DRIL_STUB_ONLY_DEPS))
                zentry: dict[str, Any] = {
                    "status": zstatus,
                    "resolved_vpath": f"/{zvpath}",
                    "layer": zlayer,
                    "machine": zelf.get("machine"),
                    "gallium_needed": z_gallium,
                }
                if is_dril_or_hollow_stub:
                    zentry["status"] = "dril_stub_without_gallium"
                    zink_backing_report["mode"] = "dril_stub_without_gallium"
                    zink_backing_report["legacy_zink_dri"] = zentry
                    foss_errors.append(
                        {
                            "code": "mesa_zink_dril_stub_without_gallium",
                            "message": f"/{zvpath} is a hollow or Mesa libdril_dri.so stub (no Gallium, DRM, or Vulkan linkage) "
                            "without direct-linked libgallium-*.so on EGL/GLX/GBM providers.",
                        }
                    )
                else:
                    zdeps, zdep_bads = shared_objects.check_direct_dt_needed(
                        "zink_dri.so", zvpath, zelf, "mesa_zink_dri_dep"
                    )
                    zentry["dependencies"] = zdeps
                    zgallium_ok = all(
                        _inspect_gallium_soname(gs, zvpath, zelf) for gs in z_gallium
                    )
                    if zdep_bads or not zgallium_ok:
                        zentry["status"] = (
                            f"dep_{_pick_highest_severity(zdep_bads)}"
                            if zdep_bads
                            else "gallium_dep_blocked"
                        )
                        zink_backing_report["mode"] = "legacy_dri_blocked"
                    elif all_roles_present:
                        zink_backing_report["mode"] = "legacy_dri_zink"
                        zink_backing_report["ready"] = True
                    else:
                        zink_backing_report["mode"] = "missing_providers"
                    zink_backing_report["legacy_zink_dri"] = zentry
            else:
                zentry_bad: dict[str, Any] = {"status": zstatus}
                if zvpath is not None:
                    zentry_bad["resolved_vpath"] = f"/{zvpath}"
                    zentry_bad["layer"] = zlayer
                if zdetail is not None:
                    zentry_bad["detail"] = zdetail
                zink_backing_report["mode"] = (
                    "missing" if zstatus == "missing" else "legacy_dri_invalid"
                )
                zink_backing_report["legacy_zink_dri"] = zentry_bad
                foss_errors.append(
                    {
                        "code": "mesa_zink_backend_missing"
                        if zstatus == "missing"
                        else f"mesa_zink_dri_{zstatus}",
                        "message": "Mesa EGL/GLX/GBM providers do not directly link libgallium-*.so and "
                        f"legacy dri/zink_dri.so status={zstatus}.",
                    }
                )
    else:
        zink_backing_report["mode"] = "missing_providers"
    return gallium_lib_reports, zink_backing_report


def inspect_mesa(shared_objects: SharedObjects) -> dict[str, Any]:
    dispatch, builtin_gbm = _inspect_dispatch(shared_objects)
    egl_report, egl_providers = _inspect_egl(shared_objects)
    glx_report, glx_provider = _inspect_glx(shared_objects)
    gbm_report, gbm_provider = _inspect_gbm(shared_objects, builtin_gbm)
    providers = [
        *egl_providers,
        *(p for p in (glx_provider, gbm_provider) if p is not None),
    ]
    gallium, zink = _inspect_zink_backing(
        shared_objects,
        providers,
        egl_report,
        all_roles_present=bool(egl_providers)
        and glx_provider is not None
        and gbm_provider is not None,
    )
    return {
        "dispatch_libraries": dispatch,
        "egl_vendor": egl_report,
        "glx_mesa": glx_report,
        "gbm_backend": gbm_report,
        "gallium_libraries": gallium,
        "zink_backing": zink,
    }
