# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Staged PICO 4 components and public SteamVR handoff entry points."""

from __future__ import annotations

from collections.abc import Callable
import hashlib
import re
import stat
from typing import Any

from . import _active_user, _paths, _systemd_env, _user_units
from ._elf import BinaryInspection, FindLibrary, InspectBinary
from ._paths import TwoLayerRoot

# Retain the original handoff imports, including the launch graph helpers.
_inspect_vpath_entry = _paths._inspect_vpath_entry
_inspect_seed_entry_nofollow = _paths._inspect_seed_entry_nofollow
_read_regular_nofollow = _paths._read_regular_nofollow
_is_within_vdir = _paths._is_within_vdir
BASALT_SO_PATH = _systemd_env.BASALT_SO_PATH
BASALT_VIO_CONFIG_PATH = _systemd_env.BASALT_VIO_CONFIG_PATH
STEAMVR_USER_ENV_DROPIN_FILENAME = _systemd_env.STEAMVR_USER_ENV_DROPIN_FILENAME
STEAMVR_USER_ENV_DROPIN_REL = _systemd_env.STEAMVR_USER_ENV_DROPIN_REL
SWAPCHAIN_LAYER_DISABLE_ENV = _systemd_env.SWAPCHAIN_LAYER_DISABLE_ENV
RECOMMENDED_STEAMVR_PACING_ENV = _systemd_env.RECOMMENDED_STEAMVR_PACING_ENV
REQUIRED_STEAMVR_BASALT_ENV = _systemd_env.REQUIRED_STEAMVR_BASALT_ENV
RECOMMENDED_STEAMVR_USER_ENV = _systemd_env.RECOMMENDED_STEAMVR_USER_ENV
apply_systemd_env_ops = _systemd_env.apply_systemd_env_ops
_iter_systemd_logical_lines = _systemd_env._iter_systemd_logical_lines
parse_systemd_env_dropin = _systemd_env.parse_systemd_env_dropin
inspect_active_user_handoff = _active_user.inspect_active_user_handoff
inspect_gamescope_launch_units = _user_units.inspect_gamescope_launch_units


REQUIRED_BASALT_VIT_EXPORTS: tuple[str, ...] = (
    "vit_api_get_version",
    "vit_tracker_create",
    "vit_tracker_destroy",
    "vit_tracker_start",
    "vit_tracker_stop",
    "vit_tracker_get_supported_extensions",
    "vit_tracker_push_imu_sample",
    "vit_tracker_push_img_sample",
    "vit_tracker_pop_pose",
)

SWAPCHAIN_LAYER_JSON_PATH = (
    "usr/share/vulkan/implicit_layer.d/VkLayer_PICO4_swapchain_usage.json"
)
SWAPCHAIN_LAYER_SO_PATH = "usr/lib/libVkLayer_PICO4_swapchain_usage.so"
SWAPCHAIN_LAYER_NAME = "VK_LAYER_PICO4_swapchain_usage"
DEFAULT_VK_LAYER_NEGOTIATE_EXPORT = "vkNegotiateLoaderLayerInterfaceVersion"
_VULKAN_LAYER_FORMAT_VERSION_RE = re.compile(r"^1\.\d+\.\d+$")

DRM_MASTER_HELPER_PATH = "usr/bin/displays_turn_off_drm_master"
MONADO_WRAPPER_PATH = "usr/libexec/pico4/monado-service"

OPENXR_HIGHER_PRECEDENCE_PATHS: tuple[str, ...] = (
    "etc/xdg/openxr/1/active_runtime.aarch64.json",
    "etc/xdg/openxr/1/active_runtime.json",
    "etc/openxr/1/active_runtime.aarch64.json",
)
OPENXR_IMPLICIT_LAYER_DIRS: tuple[str, ...] = (
    "etc/xdg/openxr/1/api_layers/implicit.d",
    "etc/openxr/1/api_layers/implicit.d",
    "usr/share/openxr/1/api_layers/implicit.d",
)
OPENXR_EXPLICIT_LAYER_DIRS: tuple[str, ...] = (
    "etc/xdg/openxr/1/api_layers/explicit.d",
    "etc/openxr/1/api_layers/explicit.d",
    "usr/share/openxr/1/api_layers/explicit.d",
)
CONFLICTING_OPENXR_FDM_LAYER = "XrApiLayer_VALVE_fdm_injection.json"


_UNSAFE_STATUSES: frozenset[str] = frozenset(
    {"escaping_symlink", "symlink_loop", "unsafe_path"}
)


_EXPECTED_MONADO_OPENXR_VPATH = "usr/share/openxr/1/openxr_monado.json"


STEAM_USER_ENV_DROPIN_REL = ".config/systemd/user/steam.service.d/60-pico4-env.conf"
STEAM_RECOVERY_ARGS_REL = (
    ".config/systemd/user/steam.service.d/disable_bootstrapper.conf"
)

# Only the reviewed recovery fragment can be shadowed without dropping other
# directives. Check the launcher and its unit inputs, never a live user home.
_RECOVERY_INPUTS = {
    "usr/lib/systemd/user/steam.service": "459558a34a695062cf4bc76e78e393e038ddf43921f9ae4be25bd7c10d7f7339",
    "usr/lib/systemd/user/steam.service.d/disable_bootstrapper.conf": "51f9a9b1aecfc405b338ceaa98c28d3abdc1d164a698ad757f8d4db3b47e593b",
    "usr/share/deckard/mesavars.sh": "4c642e067d933154c401b931665b5c64c8f4a1be1bed5975ea14424b65e18938",
    "usr/share/deckard/select_steam.sh": "366640a91bc5595d8deec051d3516d03e22059e3b9c5e84bb0f86faeda705a35",
    "usr/share/deckard/RUNSTEAM.sh": "4bbfbcafad27a886e7be17ba7e18d524fc989043d053146d5d5cfdd50464b01c",
}


def check_recovery_steam(root: TwoLayerRoot, fragment: str) -> list[str]:
    """Verify the recovery launch chain and return distinct user unit roots."""
    return check_steam_inputs(root, fragment, _RECOVERY_INPUTS)


def check_steam_inputs(
    root: TwoLayerRoot, fragment: str, inputs: dict[str, str]
) -> list[str]:
    label = "Frame recovery" if inputs is _RECOVERY_INPUTS else "Frame 0.5.11"
    directories = []
    for name, digest in inputs.items():
        data, entry, _ = root.read_bytes(name, max_bytes=16384)
        if (
            data is None
            or entry.resolved_vpath != name
            or hashlib.sha256(data).hexdigest() != digest
        ):
            raise _paths.SessionAuditError(f"Unrecognized {label} Steam inputs")
    # System-wide portion of the default user-manager search order.
    for prefix in (
        "etc/xdg",
        "etc",
        "run",
        "usr/local/share",
        "usr/share",
        "usr/local/lib",
        "usr/lib",
    ):
        if prefix == "etc/xdg":
            path = "etc/xdg/systemd/user"
            layer = root.lstat_link_raw(path)[0]
            # An empty overlay directory can hide the alias and all its children.
            if layer == "target_overlay":
                base = TwoLayerRoot(root.base_root, root.base_root, strict=True)
                if base.lstat_link_raw(path)[2] == "symlink":
                    raise _paths.SessionAuditError(
                        f"Conflicting {label} Steam override"
                    )
            # The stock XDG alias repeats the /etc directory checked next.
            # A missing child below a valid alias resolves as unresolved_symlink.
            alias = root.resolve(path)
            if (
                alias.status == "dir"
                and alias.resolved_vpath == "etc/systemd/user"
                and alias.symlink_chain
                == (("/etc/xdg/systemd/user", "../../systemd/user"),)
                and layer == "base_root"
            ):
                continue
        unit = f"{prefix}/systemd/user/steam.service"
        directories.append(f"{prefix}/systemd/user")
        paths = [unit + ".d/" + fragment]
        if prefix != "usr/lib":
            paths.append(unit)
        bootstrap = unit + ".d/disable_bootstrapper.conf"
        if bootstrap not in inputs:
            paths.append(bootstrap)
        for path in paths:
            if root.resolve(path).status != "missing":
                raise _paths.SessionAuditError(f"Conflicting {label} Steam override")
    return directories


def recovery_steam_args(root: TwoLayerRoot) -> bytes:
    """Keep the vendor basename so later owner and update overrides still win."""
    check_recovery_steam(root, "60-pico4-env.conf")
    return b'[Service]\nEnvironment="STEAM_EXTRA_ARGS=-skipinitialbootstrap -cef-use-vulkan"\n'


def render_inert_steam_env_dropin(*, separate_args: bool = False) -> bytes:
    """Select only the five PICO client assignments from pico4-session 2026.12.7-1."""
    # Steam is a sibling of Gamescope and SteamVR. Its launcher reads these
    # masks itself; CPUAffinity= would also constrain the client process.
    settings = {
        "STEAM_LAUNCH_WRAPPER_AFFINITY_LIST": "0xf0",
        "STEAM_DESKTOP_APP_AFFINITY_LIST": "0xf0",
        "STEAM_ENABLE_VOLUME_HANDLER": "1",
        "MESA_LOADER_DRIVER_OVERRIDE": "zink",
    }
    if not separate_args:
        settings["STEAM_EXTRA_ARGS"] = "-cef-use-vulkan"
    text = "[Service]\n" + "".join(
        f"Environment={key}={value}\n" for key, value in settings.items()
    )
    parsed = parse_systemd_env_dropin(text, require_inert_env_only=True)
    if not parsed["inert_env_only"] or parsed["env"] != settings:
        raise ValueError("generated Steam client environment failed validation")
    return text.encode("ascii")


def render_inert_steamvr_env_dropin() -> bytes:
    """Render the explicit inert environment-only user drop-in selecting Basalt 6DoF + PICO 4 pacing."""
    lines = [
        "# Frico PICO 4 inert user environment drop-in for owner-supplied steamvr.service.",
        "# Strictly environment-only: no command, activation, or privilege directives.",
        "# Selects FOSS Basalt 6DoF VIO (overriding driver_monado's stock pico4-slamd default)",
        "# and sets reviewed PICO 4 SteamVR compositor pacing defaults.",
        "[Service]",
        *(f"Environment={k}={v}" for k, v in RECOMMENDED_STEAMVR_USER_ENV.items()),
    ]
    text = "\n".join(lines) + "\n"
    parsed = parse_systemd_env_dropin(text, require_inert_env_only=True)
    if not parsed["inert_env_only"] or parsed["env"] != RECOMMENDED_STEAMVR_USER_ENV:
        raise ValueError(
            "internal error: generated inert steamvr env drop-in failed validation"
        )
    return text.encode("utf-8")


def inspect_basalt_slam(
    root: TwoLayerRoot,
    *,
    inspect_binary_entry: InspectBinary,
    check_direct_dt_needed: Callable[
        [str, str, BinaryInspection, str], tuple[dict[str, dict[str, Any]], list[str]]
    ],
    read_json_vpath: Callable[[str, str], tuple[object, list[str]]],
    foss_errors: list[dict[str, str]],
) -> dict[str, Any]:
    """Verify FOSS ``pico4-basalt`` AArch64 DSO, 9 VIT exports, direct ``DT_NEEDED``, and ``pico4-vio.json``."""
    so_lk = root.resolve(BASALT_SO_PATH)
    so_info = inspect_binary_entry(
        root,
        BASALT_SO_PATH,
        expect_shared_object=True,
        parse_dynamic=True,
        check_exports=REQUIRED_BASALT_VIT_EXPORTS,
    )
    basalt_deps: dict[str, dict[str, Any]] = {}
    so_ok = False
    canonical_so_vpath: str | None = None

    if so_info["status"] != "ok_aarch64":
        detail = (
            None
            if so_info["status"] in _UNSAFE_STATUSES
            else (so_info.get("detail") or so_info["status"])
        )
        foss_errors.append(
            {
                "code": f"basalt_so_{so_info['status']}",
                "message": f"/{BASALT_SO_PATH}: {detail or so_info['status']}",
            }
        )
    else:
        resolved_vpath = str(
            so_info.get("resolved_vpath") or f"/{BASALT_SO_PATH}"
        ).lstrip("/")
        base_name = resolved_vpath.rsplit("/", 1)[-1]
        if not resolved_vpath.startswith(("usr/lib/", "lib/")) or not (
            base_name == "libbasalt.so" or base_name.startswith("libbasalt.so.")
        ):
            so_info = {
                **so_info,
                "status": "unexpected_target",
                "detail": f"/{BASALT_SO_PATH} resolved outside /usr/lib/libbasalt.so*",
            }
            foss_errors.append(
                {"code": "basalt_so_unexpected_target", "message": so_info["detail"]}
            )
        elif so_info.get("missing_exports"):
            missing = list(so_info["missing_exports"])
            so_info = {
                **so_info,
                "status": "missing_vit_exports",
                "detail": "missing VIT exports: " + ", ".join(missing),
            }
            foss_errors.append(
                {
                    "code": "basalt_missing_vit_exports",
                    "message": f"/{BASALT_SO_PATH} {so_info['detail']}",
                }
            )
        else:
            basalt_deps, bad_deps = check_direct_dt_needed(
                "libbasalt.so", resolved_vpath, so_info, "basalt_dep"
            )
            if not bad_deps:
                so_ok = True
                canonical_so_vpath = resolved_vpath
            else:
                so_info = {
                    **so_info,
                    "status": "dep_blocked",
                    "detail": "direct DT_NEEDED dependency missing or incompatible",
                }

    vio_lk = root.resolve(BASALT_VIO_CONFIG_PATH)
    vio_st = "directory_decoy" if vio_lk.status == "dir" else vio_lk.status
    vio_report: dict[str, Any] = {
        "path": f"/{BASALT_VIO_CONFIG_PATH}",
        "status": vio_st,
        "layer": vio_lk.layer,
    }
    vio_ok = False
    canonical_vio_vpath: str | None = None
    if vio_lk.status != "file" or vio_lk.resolved_vpath is None:
        foss_errors.append(
            {
                "code": f"basalt_vio_config_{vio_st}",
                "message": f"/{BASALT_VIO_CONFIG_PATH}: {vio_st}",
            }
        )
    else:
        vio_doc, vio_errs = read_json_vpath(BASALT_VIO_CONFIG_PATH, "pico4-vio.json")
        if vio_errs or not isinstance(vio_doc, dict) or not vio_doc:
            vio_report["status"] = "malformed_json"
            vio_report["detail"] = (
                "; ".join(vio_errs)
                if vio_errs
                else "pico4-vio.json must be a non-empty JSON object"
            )
            foss_errors.append(
                {
                    "code": "basalt_vio_config_malformed_json",
                    "message": f"/{BASALT_VIO_CONFIG_PATH}: {vio_report['detail']}",
                }
            )
        else:
            vio_report["status"] = "ok"
            vio_report["resolved_vpath"] = f"/{vio_lk.resolved_vpath}"
            vio_report["key_count"] = len(vio_doc)
            vio_ok = True
            canonical_vio_vpath = vio_lk.resolved_vpath

    overall = (
        "ok_aarch64"
        if (so_ok and vio_ok)
        else (so_info["status"] if not so_ok else vio_report["status"])
    )
    return {
        "status": overall,
        "library": {k: v for k, v in so_info.items() if k != "_raw_bytes_checked"},
        "symlink_chain": [list(p) for p in so_lk.symlink_chain],
        "dependencies": basalt_deps,
        "vio_config": vio_report,
        "_canonical_so_vpath": canonical_so_vpath,
        "_canonical_vio_vpath": canonical_vio_vpath,
    }


def inspect_swapchain_usage_layer(
    root: TwoLayerRoot,
    *,
    inspect_binary_entry: InspectBinary,
    find_library_in_root: FindLibrary,
    validate_icd_library_path: Callable[[object], tuple[str, str]],
    check_direct_dt_needed: Callable[
        [str, str, BinaryInspection, str], tuple[dict[str, dict[str, Any]], list[str]]
    ],
    read_json_vpath: Callable[[str, str], tuple[object, list[str]]],
    foss_errors: list[dict[str, str]],
) -> dict[str, Any]:
    """Verify ``VkLayer_PICO4_swapchain_usage.json`` manifest, AArch64 DSO, negotiate export, and deps."""
    man_lk = root.resolve(SWAPCHAIN_LAYER_JSON_PATH)
    man_st = "directory_decoy" if man_lk.status == "dir" else man_lk.status
    manifest_report: dict[str, Any] = {
        "path": f"/{SWAPCHAIN_LAYER_JSON_PATH}",
        "status": man_st,
        "layer": man_lk.layer,
    }
    lib_report: dict[str, Any] = {
        "path": f"/{SWAPCHAIN_LAYER_SO_PATH}",
        "status": "not_checked",
    }
    deps_report: dict[str, dict[str, Any]] = {}

    def _fail(st: str, code: str, msg: str) -> dict[str, Any]:
        foss_errors.append({"code": code, "message": msg})
        return {
            "status": st,
            "manifest": manifest_report,
            "library": lib_report,
            "dependencies": deps_report,
        }

    if man_lk.status != "file":
        return _fail(
            man_st,
            f"swapchain_layer_manifest_{man_st}",
            f"/{SWAPCHAIN_LAYER_JSON_PATH}: {man_st}",
        )

    doc, jerrs = read_json_vpath(
        SWAPCHAIN_LAYER_JSON_PATH, "VkLayer_PICO4_swapchain_usage.json"
    )
    if jerrs or not isinstance(doc, dict):
        manifest_report["status"] = "malformed_json"
        manifest_report["detail"] = "; ".join(jerrs) or "root JSON must be an object"
        return _fail(
            "malformed_json",
            "swapchain_layer_manifest_malformed_json",
            f"/{SWAPCHAIN_LAYER_JSON_PATH}: {manifest_report['detail']}",
        )

    ffv = doc.get("file_format_version")
    layer_obj = doc.get("layer")
    man_errors: list[str] = []
    if not isinstance(ffv, str) or not _VULKAN_LAYER_FORMAT_VERSION_RE.match(ffv):
        man_errors.append("invalid or missing file_format_version (expected 1.x.y)")
    if not isinstance(layer_obj, dict):
        man_errors.append("missing or non-object 'layer' section")
        layer_obj = {}
    else:
        if layer_obj.get("name") != SWAPCHAIN_LAYER_NAME:
            man_errors.append(f"layer.name must be {SWAPCHAIN_LAYER_NAME!r}")
        if layer_obj.get("type") != "GLOBAL":
            man_errors.append("layer.type must be 'GLOBAL'")
        dis_env = layer_obj.get("disable_environment")
        if (
            not isinstance(dis_env, dict)
            or not isinstance(dis_env.get(SWAPCHAIN_LAYER_DISABLE_ENV), str)
            or not str(dis_env.get(SWAPCHAIN_LAYER_DISABLE_ENV)).strip()
        ):
            man_errors.append(
                f"layer.disable_environment must define {SWAPCHAIN_LAYER_DISABLE_ENV}"
            )

    # Default Vulkan loader negotiate export when layer.functions omits vkNegotiateLoaderLayerInterfaceVersion
    negotiate_sym = DEFAULT_VK_LAYER_NEGOTIATE_EXPORT
    funcs = layer_obj.get("functions")
    if funcs is not None:
        if not isinstance(funcs, dict) or not all(
            isinstance(k, str) and k and isinstance(v, str) and v
            for k, v in funcs.items()
        ):
            man_errors.append(
                "layer.functions must map non-empty strings to non-empty strings"
            )
        elif DEFAULT_VK_LAYER_NEGOTIATE_EXPORT in funcs:
            negotiate_sym = str(funcs[DEFAULT_VK_LAYER_NEGOTIATE_EXPORT])

    pkind, norm_or_reason = validate_icd_library_path(layer_obj.get("library_path"))
    if pkind == "unsafe":
        manifest_report["status"] = "unsafe_path"
        manifest_report["detail"] = "unsafe layer.library_path"
        return _fail(
            "unsafe_path",
            "swapchain_layer_unsafe_path",
            f"/{SWAPCHAIN_LAYER_JSON_PATH}: unsafe layer.library_path",
        )
    if pkind == "malformed":
        man_errors.append("missing or empty layer.library_path")

    if man_errors:
        manifest_report["status"] = "malformed_json"
        manifest_report["detail"] = "; ".join(man_errors)
        return _fail(
            "malformed_json",
            "swapchain_layer_manifest_malformed_json",
            f"/{SWAPCHAIN_LAYER_JSON_PATH}: {manifest_report['detail']}",
        )

    manifest_report.update(
        status="ok",
        file_format_version=ffv,
        layer_name=layer_obj.get("name"),
        library_path=str(layer_obj.get("library_path")),
        negotiate_export=negotiate_sym,
    )

    lib_elf: BinaryInspection
    if pkind == "ok_abs":
        lib_elf = inspect_binary_entry(
            root,
            norm_or_reason,
            expect_shared_object=True,
            parse_dynamic=True,
            check_exports=(negotiate_sym,),
        )
    else:
        lk = find_library_in_root(root, norm_or_reason)
        if lk.status == "file" and lk.resolved_vpath is not None:
            lib_elf = inspect_binary_entry(
                root,
                lk.resolved_vpath,
                expect_shared_object=True,
                parse_dynamic=True,
                check_exports=(negotiate_sym,),
            )
        else:
            st_code = "directory_decoy" if lk.status == "dir" else lk.status
            lib_elf = {
                "path": f"/{lk.requested}",
                "status": st_code,
                "detail": None if st_code in _UNSAFE_STATUSES else lk.detail,
            }

    lib_report = {k: v for k, v in lib_elf.items() if k != "_raw_bytes_checked"}
    if lib_elf["status"] != "ok_aarch64":
        st_code = lib_elf["status"]
        detail = (
            None if st_code in _UNSAFE_STATUSES else (lib_elf.get("detail") or st_code)
        )
        return _fail(
            st_code,
            f"swapchain_layer_so_{st_code}",
            f"{lib_elf.get('path', '/' + SWAPCHAIN_LAYER_SO_PATH)}: {detail or st_code}",
        )

    if lib_elf.get("missing_exports"):
        lib_report["status"] = "missing_negotiate_export"
        lib_report["detail"] = (
            "missing required Vulkan layer negotiate export: "
            + ", ".join(lib_elf["missing_exports"])
        )
        return _fail(
            "missing_negotiate_export",
            "swapchain_layer_missing_negotiate_export",
            f"{lib_report['path']}: {lib_report['detail']}",
        )

    resolved_so_vpath = str(
        lib_elf.get("resolved_vpath") or SWAPCHAIN_LAYER_SO_PATH
    ).lstrip("/")
    deps_report, bad_deps = check_direct_dt_needed(
        "libVkLayer_PICO4_swapchain_usage.so",
        resolved_so_vpath,
        lib_elf,
        "swapchain_layer_dep",
    )
    if bad_deps:
        lib_report["status"] = "dep_blocked"
        return {
            "status": "dep_blocked",
            "manifest": manifest_report,
            "library": lib_report,
            "dependencies": deps_report,
        }

    return {
        "status": "ok_aarch64",
        "manifest": manifest_report,
        "library": lib_report,
        "dependencies": deps_report,
    }


def inspect_required_executables(
    root: TwoLayerRoot,
    *,
    max_text_bytes: int,
    foss_errors: list[dict[str, str]],
) -> dict[str, dict[str, Any]]:
    """Verify required PICO 4 session helper scripts/wrappers exist, stay in-root, and are executable."""
    results: dict[str, dict[str, Any]] = {}
    for key, vpath in (
        ("displays_turn_off_drm_master", DRM_MASTER_HELPER_PATH),
        ("monado_service_wrapper", MONADO_WRAPPER_PATH),
    ):
        lk = root.resolve(vpath)
        if lk.status != "file":
            st_code = "directory_decoy" if lk.status == "dir" else lk.status
            entry: dict[str, Any] = {
                "path": f"/{vpath}",
                "status": st_code,
                "layer": lk.layer,
            }
            if st_code not in _UNSAFE_STATUSES and lk.detail:
                entry["detail"] = lk.detail
            results[key] = entry
            foss_errors.append(
                {
                    "code": f"required_exec_{key}_{st_code}",
                    "message": f"/{vpath}: {st_code}",
                }
            )
            continue
        data, st_mode, _, err = root.read_bytes_with_mode(
            vpath, max_bytes=max_text_bytes
        )
        if data is None or st_mode is None:
            results[key] = {
                "path": f"/{vpath}",
                "status": "unreadable",
                "layer": lk.layer,
                "detail": err,
            }
            foss_errors.append(
                {
                    "code": f"required_exec_{key}_unreadable",
                    "message": f"/{vpath}: {err or 'unreadable'}",
                }
            )
            continue
        mode_str = oct(stat.S_IMODE(st_mode))
        if (st_mode & 0o111) == 0:
            results[key] = {
                "path": f"/{vpath}",
                "status": "not_executable",
                "layer": lk.layer,
                "resolved_vpath": f"/{lk.resolved_vpath}",
                "mode": mode_str,
            }
            foss_errors.append(
                {
                    "code": f"required_exec_{key}_not_executable",
                    "message": f"/{vpath}: mode {mode_str} lacks execute bits",
                }
            )
        elif len(data) == 0:
            results[key] = {
                "path": f"/{vpath}",
                "status": "empty_file",
                "layer": lk.layer,
                "resolved_vpath": f"/{lk.resolved_vpath}",
                "mode": mode_str,
            }
            foss_errors.append(
                {
                    "code": f"required_exec_{key}_empty_file",
                    "message": f"/{vpath}: executable helper is empty (0 bytes)",
                }
            )
        else:
            results[key] = {
                "path": f"/{vpath}",
                "status": "ok_executable",
                "layer": lk.layer,
                "resolved_vpath": f"/{lk.resolved_vpath}",
                "mode": mode_str,
                "size_bytes": len(data),
            }
    return results


def inspect_openxr_and_layer_conflicts(
    root: TwoLayerRoot,
    *,
    foss_errors: list[dict[str, str]],
    foss_warnings: list[dict[str, str]],
) -> dict[str, Any]:
    """Conservatively audit OpenXR active-runtime shadowing and Steam Frame FDM foveation layer conflicts."""
    shadowing: list[dict[str, Any]] = []
    monado_higher_prec: list[str] = []
    unsafe_openxr_paths: list[str] = []

    for vpath in OPENXR_HIGHER_PRECEDENCE_PATHS:
        layer, _, kind = root.lstat_link_raw(vpath)
        if kind == "missing":
            continue
        res = root.resolve(vpath)
        if res.status in _UNSAFE_STATUSES:
            unsafe_openxr_paths.append(f"/{vpath}")
            foss_errors.append(
                {
                    "code": f"openxr_shadow_{res.status}",
                    "message": f"/{vpath}: unsafe symlink ({res.status})",
                }
            )
        elif (
            res.status == "file" and res.resolved_vpath == _EXPECTED_MONADO_OPENXR_VPATH
        ):
            monado_higher_prec.append(f"/{vpath}")
        else:
            shadowing.append(
                {
                    "path": f"/{vpath}",
                    "layer": layer,
                    "kind": kind,
                    "resolved_status": res.status,
                    "resolved_vpath": f"/{res.resolved_vpath}"
                    if res.resolved_vpath
                    else None,
                }
            )
    if shadowing:
        foss_warnings.append(
            {
                "code": "openxr_active_runtime_shadowed",
                "message": "Higher-precedence OpenXR active_runtime manifest(s) shadow /etc/openxr/1/active_runtime.json: "
                + ", ".join(item["path"] for item in shadowing),
            }
        )

    implicit_fdm_hits: list[str] = []
    explicit_fdm_hits: list[str] = []
    for is_implicit, search_dirs in (
        (True, OPENXR_IMPLICIT_LAYER_DIRS),
        (False, OPENXR_EXPLICIT_LAYER_DIRS),
    ):
        for d in search_dirs:
            dlk = root.resolve(d)
            if dlk.status in _UNSAFE_STATUSES:
                unsafe_openxr_paths.append(f"/{d}")
                foss_errors.append(
                    {
                        "code": f"openxr_api_layer_dir_{dlk.status}",
                        "message": f"/{d}: unsafe symlink ({dlk.status})",
                    }
                )
                continue
            if (
                dlk.status != "dir"
                or CONFLICTING_OPENXR_FDM_LAYER not in root.list_merged_dir(d)
            ):
                continue
            layer_vpath = f"{d}/{CONFLICTING_OPENXR_FDM_LAYER}"
            llk = root.resolve(layer_vpath)
            if llk.status in _UNSAFE_STATUSES:
                unsafe_openxr_paths.append(f"/{layer_vpath}")
                foss_errors.append(
                    {
                        "code": f"openxr_api_layer_{llk.status}",
                        "message": f"/{layer_vpath}: unsafe symlink ({llk.status})",
                    }
                )
                continue
            (implicit_fdm_hits if is_implicit else explicit_fdm_hits).append(
                f"/{layer_vpath}"
            )

    if implicit_fdm_hits:
        foss_errors.append(
            {
                "code": "steam_frame_fdm_implicit_layer_conflict",
                "message": "Conflicting Valve Steam Frame eye-tracking implicit OpenXR layer present "
                "(standard PICO 4 has no eye tracking and pico4-swapchain-usage conflicts with it): "
                + ", ".join(implicit_fdm_hits),
            }
        )
    if explicit_fdm_hits:
        foss_warnings.append(
            {
                "code": "steam_frame_fdm_explicit_layer_present",
                "message": "Valve Steam Frame explicit OpenXR foveation layer present (not auto-loaded, "
                "but unsupported on standard PICO 4): " + ", ".join(explicit_fdm_hits),
            }
        )
    return {
        "higher_precedence_openxr_shadowing": shadowing,
        "higher_precedence_openxr_monado": monado_higher_prec,
        "steam_frame_fdm_implicit_layers": implicit_fdm_hits,
        "steam_frame_fdm_explicit_layers": explicit_fdm_hits,
        "unsafe_openxr_paths": unsafe_openxr_paths,
    }
