# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Monado, staged SteamVR contracts and optional owner runtime checks."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from ._elf import InspectBinary, _expand_elf_rpaths, _find_library_in_root
from ._paths import TwoLayerRoot, read_json_vpath

DRIVER_MONADO_PATH = "usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so"
REMAP_LINK_PATH = (
    "usr/share/steamvr-monado/resources/input/default_pico_controller_remapping.json"
)
REMAP_DEST_PATH = "opt/steamvr/resources/input/default_pico_controller_remapping.json"


REQUIRED_DRIVER_SONAMES: tuple[str, ...] = (
    "libudev.so.1",
    "libusb-1.0.so.0",
    "libopencv_imgcodecs.so.412",
    "libopencv_core.so.412",
    "libsystemd.so.0",
    "libstdc++.so.6",
    "libm.so.6",
    "libgcc_s.so.1",
    "libc.so.6",
    "ld-linux-aarch64.so.1",
)


class SteamVRContract(Protocol):
    @property
    def EXPECTED_REMAPPING_SYMLINK_TARGET(self) -> str: ...

    def validate_driver_manifest(self, doc: object, /) -> list[str]: ...
    def validate_openxr_manifest(self, doc: object, /) -> list[str]: ...
    def validate_openvrpaths(
        self, doc: object, /, *, require_user_dirs: bool
    ) -> list[str]: ...
    def validate_steamvr_settings(
        self, doc: object, /, *, require_runtime_flags: bool
    ) -> list[str]: ...
    def validate_controller_profile(self, doc: object, /) -> list[str]: ...
    def validate_hmd_profile(self, doc: object, /) -> list[str]: ...
    def validate_bindings(
        self, profile: object, bindings: object, /, *, label: str
    ) -> list[str]: ...
    def validate_remapping(
        self, profile: object, remapping: object, /
    ) -> list[str]: ...
    def validate_remapping_collection(
        self, profile: object, doc: object, /
    ) -> dict[str, Any]: ...
    def stage_steamvr_user_config(
        self, root: Path, /, *, user_home_rel: str
    ) -> dict[str, str]: ...
    def _validate_rel_parts(self, path: str, label: str, /) -> tuple[str, ...]: ...


@dataclass(frozen=True)
class SteamVRInspection:
    driver: dict[str, Any]
    templates: dict[str, Any]
    runtime: dict[str, Any]
    owner_status: str
    remap_frame_ready: bool


def _inspect_monado(
    root: TwoLayerRoot, inspect_binary: InspectBinary, foss_errors: list[dict[str, str]]
) -> dict[str, Any]:
    drv_info = inspect_binary(
        root, DRIVER_MONADO_PATH, expect_shared_object=True, parse_dynamic=True
    )
    if drv_info["status"] != "ok_aarch64":
        foss_errors.append(
            {
                "code": f"driver_monado_{drv_info['status']}",
                "message": f"/{DRIVER_MONADO_PATH}: {drv_info.get('detail') or drv_info['status']}",
            }
        )
    elif not drv_info.get("has_hmd_driver_factory"):
        foss_errors.append(
            {
                "code": "driver_monado_missing_factory",
                "message": f"/{DRIVER_MONADO_PATH} does not export HmdDriverFactory",
            }
        )

    driver_lib_checks: dict[str, dict[str, Any]] = {}
    sonames_to_check = list(
        dict.fromkeys([*REQUIRED_DRIVER_SONAMES, *(drv_info.get("dt_needed") or [])])
    )
    for soname in sonames_to_check:
        lk = _find_library_in_root(root, soname)
        if lk.status == "file" and lk.resolved_vpath is not None:
            lib_elf = inspect_binary(root, lk.resolved_vpath, expect_shared_object=True)
            driver_lib_checks[soname] = {
                "status": lib_elf["status"],
                "resolved_vpath": f"/{lk.resolved_vpath}",
                "layer": lk.layer,
                "machine": lib_elf.get("machine"),
            }
            if lib_elf["status"] != "ok_aarch64":
                foss_errors.append(
                    {
                        "code": f"driver_dep_{lib_elf['status']}",
                        "message": f"driver_monado dependency {soname} at /{lk.resolved_vpath}: "
                        f"{lib_elf.get('detail') or lib_elf['status']}",
                    }
                )
        else:
            driver_lib_checks[soname] = {"status": lk.status, "detail": lk.detail}
            foss_errors.append(
                {
                    "code": f"driver_dep_{lk.status}",
                    "message": f"driver_monado dependency {soname}: {lk.detail or lk.status}",
                }
            )
    return {
        "binary": {k: v for k, v in drv_info.items() if k != "_raw_bytes_checked"},
        "dependencies": driver_lib_checks,
    }


def _inspect_contracts(
    root: TwoLayerRoot, contract: SteamVRContract, foss_errors: list[dict[str, str]]
) -> tuple[list[str], dict[str, Any], object]:
    contract_errors: list[str] = []
    drv_man, e = read_json_vpath(
        root,
        "usr/share/steamvr-monado/driver.vrdrivermanifest",
        "driver.vrdrivermanifest",
    )
    contract_errors.extend(e or contract.validate_driver_manifest(drv_man))

    oxr_man, e = read_json_vpath(
        root, "usr/share/openxr/1/openxr_monado.json", "openxr_monado.json"
    )
    contract_errors.extend(e or contract.validate_openxr_manifest(oxr_man))

    _, oxr_tgt, oxr_kind = root.lstat_link_raw("etc/openxr/1/active_runtime.json")
    if oxr_kind != "symlink" or oxr_tgt != "/usr/share/openxr/1/openxr_monado.json":
        contract_errors.append(
            f"etc/openxr/1/active_runtime.json: expected symlink -> /usr/share/openxr/1/openxr_monado.json "
            f"(got kind={oxr_kind}, target={oxr_tgt!r})"
        )

    vrpath_doc, vrpath_tpl_read_errs = read_json_vpath(
        root, "usr/share/pico4/openvrpaths.vrpath", "openvrpaths.vrpath"
    )
    vrpath_tpl_errs = vrpath_tpl_read_errs or contract.validate_openvrpaths(
        vrpath_doc, require_user_dirs=True
    )
    contract_errors.extend(vrpath_tpl_errs)

    vrset_doc, vrset_tpl_read_errs = read_json_vpath(
        root, "usr/share/pico4/steamvr.vrsettings", "steamvr.vrsettings"
    )
    vrset_tpl_errs = vrset_tpl_read_errs or contract.validate_steamvr_settings(
        vrset_doc, require_runtime_flags=True
    )
    contract_errors.extend(vrset_tpl_errs)

    template_contracts_report: dict[str, Any] = {
        "status": "ok" if (not vrpath_tpl_errs and not vrset_tpl_errs) else "invalid",
        "openvrpaths_template": {
            "path": "/usr/share/pico4/openvrpaths.vrpath",
            "status": "ok" if not vrpath_tpl_errs else "invalid",
            "errors": vrpath_tpl_errs,
        },
        "steamvr_settings_template": {
            "path": "/usr/share/pico4/steamvr.vrsettings",
            "status": "ok" if not vrset_tpl_errs else "invalid",
            "errors": vrset_tpl_errs,
        },
    }

    ctrl_prof, e = read_json_vpath(
        root,
        "usr/share/steamvr-monado/resources/input/pico4_controller_profile.json",
        "pico4_controller_profile.json",
    )
    contract_errors.extend(e or contract.validate_controller_profile(ctrl_prof))
    if ctrl_prof is not None and not e:
        for bname in ("pico4_vrcompositor_bindings.json", "pico4_vrlink_bindings.json"):
            bdoc, be = read_json_vpath(
                root, f"usr/share/steamvr-monado/resources/input/{bname}", bname
            )
            contract_errors.extend(
                be or contract.validate_bindings(ctrl_prof, bdoc, label=bname)
            )
        remap_ref, re_errs = read_json_vpath(
            root,
            "usr/share/pico4/frame-controller-remapping.json",
            "frame-controller-remapping.json",
        )
        contract_errors.extend(
            re_errs or contract.validate_remapping(ctrl_prof, remap_ref)
        )

    hmd_prof, e = read_json_vpath(
        root,
        "usr/share/steamvr-monado/resources/input/pico4_hmd_profile.json",
        "pico4_hmd_profile.json",
    )
    contract_errors.extend(e or contract.validate_hmd_profile(hmd_prof))
    if hmd_prof is not None and not e:
        hmd_bind, hbe = read_json_vpath(
            root,
            "usr/share/steamvr-monado/resources/input/pico4_hmd_vrcompositor_bindings.json",
            "pico4_hmd_vrcompositor_bindings.json",
        )
        contract_errors.extend(
            hbe
            or contract.validate_bindings(
                hmd_prof, hmd_bind, label="pico4_hmd_vrcompositor_bindings"
            )
        )

    # Proprietary stock render models must never be bundled
    rm_entries = root.list_merged_dir("usr/share/steamvr-monado/resources/rendermodels")
    if any(name.startswith("pico4_controller_") for name in rm_entries):
        contract_errors.append(
            "proprietary stock pico4_controller_* render models must not be bundled"
        )

    for cerr in contract_errors:
        foss_errors.append({"code": "steamvr_contract_error", "message": cerr})
    return contract_errors, template_contracts_report, ctrl_prof


def _inspect_owner_runtime(
    root: TwoLayerRoot,
    contract: SteamVRContract,
    inspect_binary: InspectBinary,
    ctrl_prof: object,
    foss_errors: list[dict[str, str]],
    owner_gaps: list[dict[str, str]],
) -> tuple[dict[str, Any], dict[str, Any], str, bool]:
    steamvr_dir_lk = root.resolve("opt/steamvr")
    steamvr_entries = (
        root.list_merged_dir("opt/steamvr") if steamvr_dir_lk.status == "dir" else []
    )
    vrserver_vpath = "opt/steamvr/bin/linuxarm64/vrserver"
    vrcomp_vpath = "opt/steamvr/bin/linuxarm64/vrcompositor"
    vrclient_vpath = "opt/steamvr/bin/linuxarm64/vrclient.so"
    vrserver_info = inspect_binary(
        root,
        vrserver_vpath,
        expect_shared_object=False,
        parse_dynamic=True,
        require_executable=True,
    )
    vrcomp_info = inspect_binary(
        root,
        vrcomp_vpath,
        expect_shared_object=False,
        parse_dynamic=True,
        require_executable=True,
    )
    # Gamescope's OpenVR glue loads this library by path, outside DT_NEEDED.
    vrclient_info = inspect_binary(
        root,
        vrclient_vpath,
        expect_shared_object=True,
        parse_dynamic=True,
        check_exports=("VRClientCoreFactory",),
    )
    if vrclient_info["status"] == "ok_aarch64" and vrclient_info.get(
        "present_exports"
    ) != ["VRClientCoreFactory"]:
        vrclient_info["status"] = "missing_factory_export"
    remap_dest_lk = root.resolve(REMAP_DEST_PATH)
    steamvr_dep_checks: dict[str, dict[str, dict[str, Any]]] = {
        "vrserver": {},
        "vrcompositor": {},
        "vrclient.so": {},
    }

    if steamvr_dir_lk.status == "missing":
        owner_steamvr_status = "absent_owner_prerequisite"
        owner_gaps.append(
            {
                "code": "owner_steamvr_absent",
                "message": "Owner-supplied restricted Valve SteamVR ARM64 runtime (/opt/steamvr) is not present.",
            }
        )
    elif steamvr_dir_lk.status != "dir":
        owner_steamvr_status = "incompatible"
        owner_gaps.append(
            {
                "code": f"owner_steamvr_{steamvr_dir_lk.status}",
                "message": f"/opt/steamvr is not a valid directory ({steamvr_dir_lk.status})",
            }
        )
    elif not steamvr_entries:
        owner_steamvr_status = "directory_decoy"
        owner_gaps.append(
            {
                "code": "owner_steamvr_directory_decoy",
                "message": "/opt/steamvr exists as an empty directory decoy without vrserver/vrcompositor.",
            }
        )
    else:
        bad_rt: list[str] = []
        bad_rt_deps: list[str] = []
        for label, b_vpath, binfo in (
            ("vrserver", vrserver_vpath, vrserver_info),
            ("vrcompositor", vrcomp_vpath, vrcomp_info),
            ("vrclient.so", vrclient_vpath, vrclient_info),
        ):
            if binfo["status"] != "ok_aarch64":
                bad_rt.append(
                    f"{label}={binfo['status']}"
                    + (f" ({binfo.get('detail')})" if binfo.get("detail") else "")
                )
                continue
            rpath_prefixes = _expand_elf_rpaths(binfo.get("dt_rpaths") or [], b_vpath)
            extra_prefixes = (
                *rpath_prefixes,
                "opt/steamvr/bin/linuxarm64",
                "opt/steamvr/lib/linuxarm64",
            )
            for soname in binfo.get("dt_needed") or []:
                lk = _find_library_in_root(root, soname, extra_prefixes=extra_prefixes)
                if lk.status == "file" and lk.resolved_vpath is not None:
                    lib_elf = inspect_binary(
                        root, lk.resolved_vpath, expect_shared_object=True
                    )
                    steamvr_dep_checks[label][soname] = {
                        "status": lib_elf["status"],
                        "resolved_vpath": f"/{lk.resolved_vpath}",
                        "layer": lk.layer,
                        "machine": lib_elf.get("machine"),
                    }
                    if lib_elf["status"] != "ok_aarch64":
                        bad_rt_deps.append(f"{label}:{soname}={lib_elf['status']}")
                else:
                    steamvr_dep_checks[label][soname] = {
                        "status": lk.status,
                        "detail": lk.detail,
                    }
                    bad_rt_deps.append(f"{label}:{soname}={lk.status}")
        if bad_rt:
            owner_steamvr_status = "incompatible"
            owner_gaps.append(
                {
                    "code": "owner_steamvr_binaries_incompatible",
                    "message": "Owner /opt/steamvr ARM64 runtime incomplete or incompatible: "
                    + "; ".join(bad_rt),
                }
            )
        elif bad_rt_deps:
            owner_steamvr_status = "incompatible"
            owner_gaps.append(
                {
                    "code": "owner_steamvr_dependencies_incompatible",
                    "message": "Owner /opt/steamvr direct DT_NEEDED dependencies missing or incompatible: "
                    + "; ".join(bad_rt_deps),
                }
            )
        elif remap_dest_lk.status != "file":
            owner_steamvr_status = "incompatible"
            owner_gaps.append(
                {
                    "code": "owner_steamvr_missing_remap_destination",
                    "message": f"Owner /opt/steamvr is present but /{REMAP_DEST_PATH} status={remap_dest_lk.status}",
                }
            )
        else:
            owner_steamvr_status = "present_aarch64"

    # Controller remapping symlink check (FOSS symlink vs owner destination)
    rm_layer, rm_target, rm_kind = root.lstat_link_raw(REMAP_LINK_PATH)
    remap_report: dict[str, Any] = {
        "symlink_path": f"/{REMAP_LINK_PATH}",
        "expected_target": contract.EXPECTED_REMAPPING_SYMLINK_TARGET,
        "symlink_kind": rm_kind,
        "symlink_target": rm_target,
        "symlink_layer": rm_layer,
        "destination_status": remap_dest_lk.status,
        "frame_controller_remap_merged": None,
    }
    remap_frame_ready = False
    if rm_kind != "symlink" or rm_target != contract.EXPECTED_REMAPPING_SYMLINK_TARGET:
        remap_report["status"] = "symlink_missing_or_wrong"
        foss_errors.append(
            {
                "code": "controller_remap_symlink_invalid",
                "message": f"/{REMAP_LINK_PATH} expected symlink -> {contract.EXPECTED_REMAPPING_SYMLINK_TARGET} "
                f"(got kind={rm_kind}, target={rm_target!r})",
            }
        )
    elif remap_dest_lk.status != "file":
        if owner_steamvr_status in ("absent_owner_prerequisite", "directory_decoy"):
            remap_report["status"] = "missing_remap_destination_owner_steamvr"
            owner_gaps.append(
                {
                    "code": "controller_remap_destination_absent",
                    "message": f"Controller remapping symlink is valid, but owner destination /{REMAP_DEST_PATH} "
                    f"is absent ({remap_dest_lk.status}).",
                }
            )
        else:
            remap_report["status"] = "missing_remap_destination_in_steamvr"
    else:
        dest_doc, dest_errs = read_json_vpath(root, REMAP_DEST_PATH, REMAP_DEST_PATH)
        if dest_errs or not isinstance(dest_doc, dict):
            remap_report["status"] = "destination_invalid_json"
            owner_gaps.append(
                {
                    "code": "controller_remap_destination_invalid",
                    "message": "; ".join(dest_errs)
                    or f"/{REMAP_DEST_PATH} is not a JSON object",
                }
            )
            if owner_steamvr_status == "present_aarch64":
                owner_steamvr_status = "incompatible"
        elif not isinstance(ctrl_prof, dict):
            remap_report["status"] = "controller_profile_unavailable"
            owner_gaps.append(
                {
                    "code": "controller_remap_profile_unavailable",
                    "message": f"Cannot validate /{REMAP_DEST_PATH} without a valid pico4_controller_profile.json.",
                }
            )
        else:
            col = contract.validate_remapping_collection(ctrl_prof, dest_doc)
            remap_report["layout_count"] = col["layout_count"]
            remap_report["controller_types"] = col["controller_types"]
            remap_report["schema_errors"] = col["errors"]
            remap_report["frame_errors"] = col["frame_errors"]
            if not col["valid_schema"]:
                remap_report["status"] = "destination_invalid_schema"
                remap_report["frame_controller_remap_merged"] = False
                owner_gaps.append(
                    {
                        "code": "controller_remap_destination_invalid",
                        "message": f"/{REMAP_DEST_PATH} failed multi-layout schema check: "
                        + "; ".join(col["errors"]),
                    }
                )
                if owner_steamvr_status == "present_aarch64":
                    owner_steamvr_status = "incompatible"
            elif not col["frame_controller_found"]:
                remap_report["status"] = "resolved_valid_layouts_missing_frame_merge"
                remap_report["frame_controller_remap_merged"] = False
                owner_gaps.append(
                    {
                        "code": "frame_controller_remap_not_merged",
                        "message": f"/{REMAP_DEST_PATH} has valid layouts[] ({col['layout_count']} layout(s)) "
                        "but no 'frame_controller' layout; merge /usr/share/pico4/frame-controller-remapping.json "
                        "for Steam Frame controller bindings.",
                    }
                )
            elif not col["frame_controller_valid"]:
                remap_report["status"] = "destination_invalid_frame_remapping"
                remap_report["frame_controller_remap_merged"] = False
                owner_gaps.append(
                    {
                        "code": "controller_remap_frame_invalid",
                        "message": f"/{REMAP_DEST_PATH} contains an invalid 'frame_controller' layout: "
                        + "; ".join(col["frame_errors"]),
                    }
                )
                if owner_steamvr_status == "present_aarch64":
                    owner_steamvr_status = "incompatible"
            else:
                remap_report["status"] = "resolved_valid_layouts_with_frame_merge"
                remap_report["frame_controller_remap_merged"] = True
                remap_frame_ready = True
    runtime = {
        "root_status": steamvr_dir_lk.status,
        "vrserver": {
            k: v for k, v in vrserver_info.items() if k != "_raw_bytes_checked"
        },
        "vrcompositor": {
            k: v for k, v in vrcomp_info.items() if k != "_raw_bytes_checked"
        },
        "vrclient.so": {
            k: v for k, v in vrclient_info.items() if k != "_raw_bytes_checked"
        },
        "dependencies": steamvr_dep_checks,
        "remapping_destination_status": remap_dest_lk.status,
    }
    return runtime, remap_report, owner_steamvr_status, remap_frame_ready


def inspect_steamvr(
    root: TwoLayerRoot,
    contract: SteamVRContract,
    inspect_binary: InspectBinary,
    foss_errors: list[dict[str, str]],
    owner_gaps: list[dict[str, str]],
) -> SteamVRInspection:
    driver = _inspect_monado(root, inspect_binary, foss_errors)
    contract_errors, templates, controller_profile = _inspect_contracts(
        root, contract, foss_errors
    )
    runtime, remap, owner_status, frame_ready = _inspect_owner_runtime(
        root, contract, inspect_binary, controller_profile, foss_errors, owner_gaps
    )
    driver["contract_errors"] = contract_errors
    driver["controller_remapping"] = remap
    return SteamVRInspection(driver, templates, runtime, owner_status, frame_ready)
