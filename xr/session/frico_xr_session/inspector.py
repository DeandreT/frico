# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline read-only ARM64 SteamVR + Gamescope session prerequisite inspector.

Audits two read-only layers — a private offline ARM64 OS base (``--base-root``)
and a verified staged ``frico_target`` overlay directory (``--target-stage``) —
without executing any file from either layer, contacting devices, downloading
proprietary binaries, or touching host user configuration.

Reuses ``xr/bridge/validate_steamvr_contract.py`` and ``target/src/frico_target/verifier.py``
read-only rather than duplicating contract or staging validators.
"""

from __future__ import annotations

import argparse
from functools import partial
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
from typing import Any, Protocol, cast

from . import (
    _dependencies,
    _elf,
    _graphics,
    _mesa,
    _paths,
    _report,
    _steamvr,
    _systemd_env,
    handoff,
)
from ._steamvr import SteamVRContract

# Retain the inspector's original entry points and launch-graph imports.
MAX_INSPECT_ELF_BYTES = _paths.MAX_INSPECT_ELF_BYTES
MAX_INSPECT_TEXT_BYTES = _paths.MAX_INSPECT_TEXT_BYTES
MAX_SYMLINK_HOPS = _paths.MAX_SYMLINK_HOPS
_UNSAFE_PATH_STATUSES = _paths._UNSAFE_PATH_STATUSES
SessionAuditError = _paths.SessionAuditError
VirtualLookup = _paths.VirtualLookup
TwoLayerRoot = _paths.TwoLayerRoot
_normalize_vpath = _paths._normalize_vpath
_lookup_status = _paths._lookup_status
_validate_icd_library_path = _paths._validate_icd_library_path
ELF_MAGIC = _elf.ELF_MAGIC
ELFCLASS64 = _elf.ELFCLASS64
ELFDATA2LSB = _elf.ELFDATA2LSB
ET_EXEC = _elf.ET_EXEC
ET_DYN = _elf.ET_DYN
EM_AARCH64 = _elf.EM_AARCH64
inspect_elf64_aarch64_bytes = _elf.inspect_elf64_aarch64_bytes
_expand_elf_rpaths = _elf._expand_elf_rpaths
_find_library_in_root = _elf._find_library_in_root
_find_file_in_dirs = _elf._find_file_in_dirs
_inspect_binary_entry = _elf._inspect_binary_entry
REQUIRED_GRAPHICS_SONAMES = _graphics.REQUIRED_GRAPHICS_SONAMES
GAMESCOPE_OPENVR_MARKERS = _graphics.GAMESCOPE_OPENVR_MARKERS
DRIVER_MONADO_PATH = _steamvr.DRIVER_MONADO_PATH
REMAP_LINK_PATH = _steamvr.REMAP_LINK_PATH
REMAP_DEST_PATH = _steamvr.REMAP_DEST_PATH
REQUIRED_DRIVER_SONAMES = _steamvr.REQUIRED_DRIVER_SONAMES
REQUIRED_EGL_GLX_DISPATCH_SONAMES = _mesa.REQUIRED_EGL_GLX_DISPATCH_SONAMES
EGL_VENDOR_SEARCH_DIRS = _mesa.EGL_VENDOR_SEARCH_DIRS
GBM_BACKEND_SEARCH_DIRS = _mesa.GBM_BACKEND_SEARCH_DIRS
DRI_SEARCH_DIRS = _mesa.DRI_SEARCH_DIRS
redact_report = _report.redact_report
_build_redaction_pairs = _report._build_redaction_pairs
EXPECTED_GAMESCOPE_DROPIN_ENV = _systemd_env.EXPECTED_GAMESCOPE_DROPIN_ENV
BASALT_SO_PATH = handoff.BASALT_SO_PATH
BASALT_VIO_CONFIG_PATH = handoff.BASALT_VIO_CONFIG_PATH
RECOMMENDED_STEAMVR_USER_ENV = handoff.RECOMMENDED_STEAMVR_USER_ENV
REQUIRED_BASALT_VIT_EXPORTS = handoff.REQUIRED_BASALT_VIT_EXPORTS
STEAMVR_USER_ENV_DROPIN_REL = handoff.STEAMVR_USER_ENV_DROPIN_REL
SWAPCHAIN_LAYER_JSON_PATH = handoff.SWAPCHAIN_LAYER_JSON_PATH
SWAPCHAIN_LAYER_SO_PATH = handoff.SWAPCHAIN_LAYER_SO_PATH
inspect_active_user_handoff = handoff.inspect_active_user_handoff
inspect_basalt_slam = handoff.inspect_basalt_slam
inspect_gamescope_launch_units = handoff.inspect_gamescope_launch_units
inspect_openxr_and_layer_conflicts = handoff.inspect_openxr_and_layer_conflicts
inspect_required_executables = handoff.inspect_required_executables
inspect_swapchain_usage_layer = handoff.inspect_swapchain_usage_layer
parse_systemd_env_dropin = handoff.parse_systemd_env_dropin
render_inert_steamvr_env_dropin = handoff.render_inert_steamvr_env_dropin


SESSION_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = SESSION_DIR.parent.parent
DEFAULT_EVIDENCE_PATH = SESSION_DIR / "data" / "gamescope_openvr_evidence.json"


FORBIDDEN_PRIVILEGE_PATHS: tuple[str, ...] = (
    "etc/pam.d/pico4-session",
    "etc/pico4/session.pam-env",
    "usr/lib/sysusers.d/pico4-steamos.conf",
    "usr/lib/systemd/system/pico4-session.service",
    "usr/lib/systemd/system/pico4-vr-performance.service",
    "usr/lib/systemd/system/pico4-kthread-priorities.service",
    "usr/lib/systemd/system/pico4-monado.service",
    "usr/lib/systemd/system/pico4-monado.socket",
    "usr/share/polkit-1/rules.d/50-pico4-timezone.rules",
    "etc/systemd/system/rtkit-daemon.service.d/rtkit-limits.conf",
)


DEFAULT_USER_HOME_REL = "home/steamos"


_FORBIDDEN_SEED_DIRS: frozenset[Path] = frozenset(
    {
        Path("/"),
        Path("/bin"),
        Path("/boot"),
        Path("/dev"),
        Path("/etc"),
        Path("/home"),
        Path("/lib"),
        Path("/lib64"),
        Path("/mnt"),
        Path("/opt"),
        Path("/proc"),
        Path("/root"),
        Path("/run"),
        Path("/sbin"),
        Path("/sys"),
        Path("/tmp"),
        Path("/usr"),
        Path("/var"),
    }
)


def _load_steamvr_contract_module() -> SteamVRContract:
    """Import ``xr/bridge/validate_steamvr_contract.py`` read-only."""
    mod_path = REPO_ROOT / "xr" / "bridge" / "validate_steamvr_contract.py"
    if not mod_path.is_file():
        raise SessionAuditError(f"Required sibling validator missing: {mod_path}")
    mod_name = "_frico_xr_validate_steamvr_contract"
    if mod_name in sys.modules:
        return cast("SteamVRContract", sys.modules[mod_name])
    spec = importlib.util.spec_from_file_location(mod_name, mod_path)
    if spec is None or spec.loader is None:
        raise SessionAuditError(f"Cannot load module spec from {mod_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return cast("SteamVRContract", mod)


class _TargetVerifier(Protocol):
    def verify_staged_target(
        self, path: Path, /, *, validate_xr: bool
    ) -> dict[str, Any]: ...


def _try_import_target_verifier() -> _TargetVerifier | None:
    """Import ``target/src/frico_target/verifier.py`` read-only when available."""
    target_src = str(REPO_ROOT / "target" / "src")
    if target_src not in sys.path:
        sys.path.insert(0, target_src)
    try:
        from frico_target import verifier as target_verifier

        return target_verifier
    except ImportError:
        return None


def load_session_reference(path: Path = DEFAULT_EVIDENCE_PATH) -> dict[str, Any]:
    """Load verified ARM64 Gamescope OpenVR reference data and component-consumer map."""
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SessionAuditError(f"Cannot load session reference {path}: {exc}") from exc
    if not isinstance(doc, dict) or doc.get("schema_version") != 1:
        raise SessionAuditError(f"Malformed session reference JSON: {path}")
    return doc


def _collect_live_home_paths() -> list[Path]:
    home_candidates: list[Path] = []
    try:
        home_candidates.append(Path.home().resolve(strict=False))
    except RuntimeError:
        pass
    env_home = os.environ.get("HOME", "").strip()
    if env_home:
        home_candidates.append(Path(env_home).resolve(strict=False))
    try:
        import pwd

        pw_dir = pwd.getpwuid(os.getuid()).pw_dir
        if pw_dir:
            home_candidates.append(Path(pw_dir).resolve(strict=False))
    except (ImportError, KeyError):
        pass
    return home_candidates


def _validate_read_only_user_config_dir(user_config_dir: Path) -> Path:
    """Validate an explicit read-only ``--user-config-dir`` strictly outside live ``$HOME`` and system roots."""
    resolved = TwoLayerRoot._check_root_dir(user_config_dir, "user_config_dir")
    if resolved in _FORBIDDEN_SEED_DIRS:
        raise SessionAuditError("Refusing broad system directory as user_config_dir")
    for live_home in _collect_live_home_paths():
        if (
            resolved == live_home
            or resolved.is_relative_to(live_home)
            or live_home.is_relative_to(resolved)
        ):
            raise SessionAuditError(
                "Refusing user_config_dir overlapping live user $HOME"
            )
    return resolved


def _inspect_target_stage(
    target_stage: Path, *, verify_manifest: bool
) -> tuple[Path, _report.TargetStageReport]:
    """Open either a complete target stage or a raw overlay directory for audit."""
    target_resolved = TwoLayerRoot._check_root_dir(target_stage, "target_stage")
    target_manifest_report: _report.TargetStageReport = {
        "format": "raw_overlay_dir",
        "verified": None,
        "errors": [],
    }
    if (target_resolved / "manifest.json").is_file() and (
        target_resolved / "overlay"
    ).is_dir():
        overlay_dir = target_resolved / "overlay"
        target_manifest_report["format"] = "frico_target_stage"
        if verify_manifest:
            tv = _try_import_target_verifier()
            if tv is not None:
                try:
                    ver = tv.verify_staged_target(target_resolved, validate_xr=False)
                    target_manifest_report["verified"] = bool(ver.get("verified"))
                    target_manifest_report["errors"] = list(ver.get("errors", []))
                except Exception as exc:  # noqa: BLE001 - verifier failures become audit errors.
                    target_manifest_report["verified"] = False
                    target_manifest_report["errors"] = [str(exc)]
            else:
                target_manifest_report["verified"] = False
                target_manifest_report["errors"] = ["frico_target.verifier unavailable"]
    else:
        overlay_dir = target_resolved

    return overlay_dir, target_manifest_report


def _check_staged_privilege_files(
    root: TwoLayerRoot, foss_errors: list[dict[str, str]]
) -> None:
    forbidden_hits: list[str] = []
    for fpath in FORBIDDEN_PRIVILEGE_PATHS:
        layer, _, kind = root.lstat_link_raw(fpath)
        if kind != "missing" and layer == "target_overlay":
            forbidden_hits.append(f"/{fpath}")
    if forbidden_hits:
        foss_errors.append(
            {
                "code": "forbidden_privilege_or_tuning_staged",
                "message": "Disallowed PAM/autologin/polkit/RT-tuning files in target stage: "
                + ", ".join(forbidden_hits),
            }
        )


@_elf.xr_elf_batch
def inspect_session_prerequisites(
    base_root: Path,
    target_stage: Path,
    *,
    verify_target_manifest: bool = True,
    user_config_dir: Path | None = None,
    user_home_rel: str = DEFAULT_USER_HOME_REL,
    redact_paths: bool = True,
) -> dict[str, Any]:
    """Read-only offline audit of ARM64 OS base + staged ``frico_target`` overlay (+ optional private user-config seed)."""
    contract = _load_steamvr_contract_module()
    if user_home_rel != DEFAULT_USER_HOME_REL:
        raise SessionAuditError(
            f"Unsupported user_home_rel; only {DEFAULT_USER_HOME_REL!r} matches upstream openvrpaths.vrpath"
        )
    resolved_user_cfg = (
        _validate_read_only_user_config_dir(user_config_dir)
        if user_config_dir is not None
        else None
    )
    overlay_dir, target_manifest_report = _inspect_target_stage(
        target_stage, verify_manifest=verify_target_manifest
    )
    root = TwoLayerRoot(base_root=base_root, overlay_root=overlay_dir)

    foss_errors: list[dict[str, str]] = []
    foss_warnings: list[dict[str, str]] = []
    owner_gaps: list[dict[str, str]] = []
    if target_manifest_report["verified"] is False:
        foss_errors.extend(
            {"code": "target_stage_invalid", "message": err}
            for err in target_manifest_report["errors"]
        )
    _check_staged_privilege_files(root, foss_errors)
    steamvr = _steamvr.inspect_steamvr(
        root, contract, _inspect_binary_entry, foss_errors, owner_gaps
    )
    owner_steamvr_present = steamvr.owner_status == "present_aarch64"

    graphics = _graphics.inspect_compositor(root, _inspect_binary_entry, foss_errors)
    graphics["vulkan_icd"] = _graphics.inspect_vulkan_icds(
        root, _inspect_binary_entry, foss_errors
    )
    shared_objects = _dependencies.SharedObjects(
        root, foss_errors, _inspect_binary_entry
    )
    graphics["opengl_egl_zink"] = _mesa.inspect_mesa(shared_objects)
    dropin_report = _systemd_env.inspect_gamescope_dropin(root, foss_errors)
    read_json = partial(_paths.read_json_vpath, root)

    # 6b. FOSS Basalt 6DoF VIO, implicit Vulkan swapchain-usage layer, required executables, and OpenXR conflicts
    basalt_report_raw = inspect_basalt_slam(
        root,
        inspect_binary_entry=_inspect_binary_entry,
        check_direct_dt_needed=shared_objects.check_direct_dt_needed,
        read_json_vpath=read_json,
        foss_errors=foss_errors,
    )
    verified_basalt_so_vpath = basalt_report_raw.get("_canonical_so_vpath")
    verified_vio_config_vpath = basalt_report_raw.get("_canonical_vio_vpath")
    basalt_report = {
        k: v for k, v in basalt_report_raw.items() if not k.startswith("_")
    }

    swapchain_layer_report = inspect_swapchain_usage_layer(
        root,
        inspect_binary_entry=_inspect_binary_entry,
        find_library_in_root=_find_library_in_root,
        validate_icd_library_path=_validate_icd_library_path,
        check_direct_dt_needed=shared_objects.check_direct_dt_needed,
        read_json_vpath=read_json,
        foss_errors=foss_errors,
    )
    required_execs_report = inspect_required_executables(
        root,
        max_text_bytes=MAX_INSPECT_TEXT_BYTES,
        foss_errors=foss_errors,
    )
    openxr_conflicts_report = inspect_openxr_and_layer_conflicts(
        root,
        foss_errors=foss_errors,
        foss_warnings=foss_warnings,
    )

    # 7. Active effective SteamVR user config + inert env drop-in (strictly separate from /usr/share/pico4/* templates)
    home_root = (
        TwoLayerRoot(
            base_root=base_root,
            overlay_root=overlay_dir,
            scoped_overlay=("user_config_dir", resolved_user_cfg, user_home_rel),
        )
        if resolved_user_cfg is not None
        else root
    )
    active_user_report = inspect_active_user_handoff(
        root,
        home_root,
        normalize_vpath=_normalize_vpath,
        contract=contract,
        user_config_dir=resolved_user_cfg,
        home_rel=user_home_rel,
        max_text_bytes=MAX_INSPECT_TEXT_BYTES,
        owner_steamvr_present=owner_steamvr_present,
        verified_basalt_so_vpath=verified_basalt_so_vpath,
        verified_vio_config_vpath=verified_vio_config_vpath,
        owner_gaps=owner_gaps,
        foss_errors=foss_errors,
        foss_warnings=foss_warnings,
    )

    session_units = {
        u: root.resolve(f"usr/lib/systemd/user/{u}").status
        for u in (
            "gamescope-session.target",
            "gamescope-session.service",
            "steamvr.service",
        )
    }
    gamescope_launch = inspect_gamescope_launch_units(
        root,
        home_rel=user_home_rel,
        user_config_dir=resolved_user_cfg,
        max_text_bytes=MAX_INSPECT_TEXT_BYTES,
    )
    _report.report_gamescope_launch(
        gamescope_launch,
        owner_steamvr_present=owner_steamvr_present,
        foss_errors=foss_errors,
        owner_gaps=owner_gaps,
    )

    graphics["swapchain_usage_layer"] = swapchain_layer_report
    graphics["optional_swapchain_usage_layer"] = swapchain_layer_report["status"]
    report = _report.build_report(
        steamvr=steamvr,
        active_user_report=active_user_report,
        gamescope_launch_status=gamescope_launch["status"],
        user_config_dir_provided=resolved_user_cfg is not None,
        redact_paths=redact_paths,
        target_manifest_report=target_manifest_report,
        basalt_report=basalt_report,
        openxr_conflicts_report=openxr_conflicts_report,
        graphics_report=graphics,
        systemd_report=_report.build_systemd_report(
            dropin=dropin_report,
            required_executables=required_execs_report,
            steamvr_env_dropins=active_user_report["steamvr_env_dropins"],
            gamescope_launch=gamescope_launch,
            base_user_units=session_units,
        ),
        foss_errors=foss_errors,
        foss_warnings=foss_warnings,
        owner_gaps=owner_gaps,
    )

    if redact_paths:
        pairs = _build_redaction_pairs(
            base_root=base_root,
            target_stage=target_stage,
            user_config_dir=user_config_dir,
        )
        if resolved_user_cfg is not None:
            pairs.append((str(resolved_user_cfg), "<USER_CONFIG_DIR>"))
        return redact_report(report, pairs)
    return report


def _validate_fresh_seed_dir(
    output_dir: Path,
    *,
    protected_roots: list[Path],
) -> Path:
    """Enforce a fresh private empty output dir strictly outside base, stage, live $HOME, and repo."""
    raw_joined = (
        output_dir if output_dir.is_absolute() else (Path(os.getcwd()) / output_dir)
    )
    cur = Path(raw_joined.anchor)
    for part in raw_joined.parts[1:]:
        if part == ".":
            continue
        if part == "..":
            cur = cur.parent
            continue
        cur = cur / part
        if cur.is_symlink():
            raise SessionAuditError(
                f"seed output_dir must not be or traverse a symlink: {cur}"
            )

    raw_abs = Path(os.path.abspath(os.fspath(raw_joined)))
    for anc in (raw_abs, *raw_abs.parents):
        if anc.is_symlink():
            raise SessionAuditError(
                f"seed output_dir must not be or traverse a symlink: {anc}"
            )

    resolved = raw_abs.resolve(strict=False)
    if resolved in _FORBIDDEN_SEED_DIRS:
        raise SessionAuditError(
            f"Refusing broad system directory as seed output_dir: {resolved}"
        )

    # Refuse live $HOME and anything overlapping live user home directories
    for live_home in _collect_live_home_paths():
        if (
            resolved == live_home
            or resolved.is_relative_to(live_home)
            or live_home.is_relative_to(resolved)
        ):
            raise SessionAuditError(
                "Refusing seed output_dir overlapping live user $HOME"
            )

    # Refuse anything inside the repository tree
    repo_res = REPO_ROOT.resolve()
    if (
        resolved == repo_res
        or resolved.is_relative_to(repo_res)
        or repo_res.is_relative_to(resolved)
    ):
        raise SessionAuditError("Refusing seed output_dir overlapping repository tree")

    for prot in protected_roots:
        prot_res = prot.resolve()
        if (
            resolved == prot_res
            or resolved.is_relative_to(prot_res)
            or prot_res.is_relative_to(resolved)
        ):
            raise SessionAuditError(
                "seed output_dir must not overlap base_root or target_stage"
            )

    if raw_abs.exists() or raw_abs.is_symlink():
        raise SessionAuditError(
            "seed output_dir already exists; pass a brand-new non-existent private path "
            "(never reuse, overwrite, or chmod existing paths)"
        )
    if not raw_abs.parent.exists() or not raw_abs.parent.is_dir():
        raise SessionAuditError(
            "parent directory of seed output_dir must already exist as a directory"
        )

    return resolved


def _write_all(fd: int, payload: bytes, label: str) -> None:
    """Write every byte of payload to fd, handling short writes and failing closed on <= 0."""
    view = memoryview(payload)
    written = 0
    while written < len(view):
        n = os.write(fd, view[written:])
        if n <= 0:
            raise SessionAuditError(
                f"short write while writing {label} ({written}/{len(view)} bytes)"
            )
        written += n


def seed_user_config(
    target_stage: Path,
    output_dir: Path,
    *,
    user_home_rel: str = DEFAULT_USER_HOME_REL,
    base_root: Path | None = None,
    verify_target_manifest: bool = True,
    redact_paths: bool = True,
    steam_client_env: bool = False,
    frame_recovery_steam_client_env: bool = False,
) -> dict[str, Any]:
    """Generate a private owner-provisioning SteamVR user-config seed via upstream config API.

    Reads ``usr/share/pico4/{openvrpaths.vrpath,steamvr.vrsettings}`` strictly read-only from
    ``target_stage``, validates and materializes them through
    ``xr/bridge/validate_steamvr_contract.stage_steamvr_user_config()`` in an isolated temp bridge,
    and writes ONLY the resulting user files into a brand-new ``0700`` ``output_dir`` outside
    ``base_root``, ``target_stage``, ``$HOME``, and the repo. Never writes into base or actual
    home, never reuses or chmods any pre-existing path, and rejects non-default ``user_home_rel``
    values that would conflict with upstream ``/home/steamos`` paths in ``openvrpaths.vrpath``.
    ``steam_client_env`` adds fixed steam.service assignments to this fresh seed.
    ``frame_recovery_steam_client_env`` checks the pinned recovery base instead.
    Neither option reads or merges live owner settings.
    """
    if user_home_rel != DEFAULT_USER_HOME_REL:
        raise SessionAuditError(
            "Refusing non-default user_home_rel: upstream pico4-session openvrpaths.vrpath targets "
            "/home/steamos config/log paths; only 'home/steamos' is supported without mutating authentic fixtures."
        )

    contract = _load_steamvr_contract_module()
    target_res = TwoLayerRoot._check_root_dir(target_stage, "target_stage")
    if (target_res / "manifest.json").is_file() and (target_res / "overlay").is_dir():
        overlay_dir = target_res / "overlay"
        if verify_target_manifest:
            tv = _try_import_target_verifier()
            if tv is None:
                raise SessionAuditError(
                    "frico_target.verifier unavailable to verify target_stage manifest"
                )
            try:
                ver = tv.verify_staged_target(target_res, validate_xr=False)
            except Exception as exc:
                raise SessionAuditError(
                    f"target_stage manifest verification failed: {exc}"
                ) from exc
            if not ver.get("verified"):
                errs = (
                    "; ".join(ver.get("errors", [])) or "manifest verification failed"
                )
                raise SessionAuditError(
                    f"Refusing to seed from unverified target_stage: {errs}"
                )
    else:
        overlay_dir = target_res

    protected = [target_res]
    if base_root is not None:
        protected.append(TwoLayerRoot._check_root_dir(base_root, "base_root"))
    out_res = _validate_fresh_seed_dir(output_dir, protected_roots=protected)
    recovery_args = None
    if frame_recovery_steam_client_env:
        if steam_client_env or base_root is None:
            raise SessionAuditError(
                "Frame recovery requires --base-root and excludes --steam-client-env"
            )
        recovery_args = handoff.recovery_steam_args(
            TwoLayerRoot(base_root, overlay_dir, strict=True)
        )

    # Read-only lookup of the two validated reference configs
    layer = TwoLayerRoot(base_root=overlay_dir, overlay_root=overlay_dir)
    vrpath_bytes, _, e1 = layer.read_bytes("usr/share/pico4/openvrpaths.vrpath")
    vrset_bytes, _, e2 = layer.read_bytes("usr/share/pico4/steamvr.vrsettings")
    if vrpath_bytes is None or vrset_bytes is None:
        raise SessionAuditError(
            "Missing required reference configs in target_stage: "
            + "; ".join(x for x in (e1, e2) if x)
        )

    # Confirm authentic openvrpaths.vrpath config/log entries target /home/steamos/
    try:
        vrpath_parsed = json.loads(vrpath_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SessionAuditError(f"Invalid openvrpaths.vrpath JSON: {exc}") from exc
    if not isinstance(vrpath_parsed, dict):
        raise SessionAuditError("openvrpaths.vrpath root must be a JSON object")
    expected_prefix = f"/{DEFAULT_USER_HOME_REL}/"
    for key in ("config", "log"):
        vals = vrpath_parsed.get(key)
        if (
            not isinstance(vals, list)
            or not vals
            or not all(
                isinstance(v, str) and v.startswith(expected_prefix) for v in vals
            )
        ):
            raise SessionAuditError(
                f"openvrpaths.vrpath {key!r} paths do not match expected {expected_prefix} home prefix"
            )

    # Exercise upstream xr/bridge/validate_steamvr_contract.stage_steamvr_user_config() in temp bridge
    with tempfile.TemporaryDirectory(prefix="frico-seed-bridge-") as tmp_bridge:
        bridge = Path(tmp_bridge)
        os.chmod(bridge, 0o700)
        src_dir = bridge / "usr" / "share" / "pico4"
        src_dir.mkdir(parents=True)
        (src_dir / "openvrpaths.vrpath").write_bytes(vrpath_bytes)
        (src_dir / "steamvr.vrsettings").write_bytes(vrset_bytes)
        try:
            staged = contract.stage_steamvr_user_config(
                bridge, user_home_rel=DEFAULT_USER_HOME_REL
            )
        except ValueError as exc:
            raise SessionAuditError(str(exc)) from exc

        gen_vrpath = Path(staged["openvrpaths"]).read_bytes()
        gen_vrset = Path(staged["steamvr_vrsettings"]).read_bytes()

    # Atomically create a brand-new private 0700 output_dir (never reuse or chmod an existing path)
    home_parts = contract._validate_rel_parts(DEFAULT_USER_HOME_REL, "user_home_rel")
    gen_dropin = render_inert_steamvr_env_dropin()
    dropin_parts = home_parts + tuple(STEAMVR_USER_ENV_DROPIN_REL.split("/"))
    dropins = [(dropin_parts, gen_dropin)]
    if steam_client_env or recovery_args is not None:
        client_parts = home_parts + tuple(handoff.STEAM_USER_ENV_DROPIN_REL.split("/"))
        dropins.append(
            (
                client_parts,
                handoff.render_inert_steam_env_dropin(
                    separate_args=recovery_args is not None
                ),
            )
        )
    if recovery_args is not None:
        args_parts = home_parts + tuple(handoff.STEAM_RECOVERY_ARGS_REL.split("/"))
        dropins.append((args_parts, recovery_args))
    try:
        os.mkdir(out_res, 0o700)
    except FileExistsError as exc:
        raise SessionAuditError(
            "seed output_dir already exists; pass a brand-new non-existent private path"
        ) from exc

    def _ensure_dirs_nofollow(
        base_fd: int, parts: tuple[str, ...]
    ) -> tuple[int, list[int]]:
        cur_fd = base_fd
        opened: list[int] = []
        for part in parts:
            try:
                os.mkdir(part, 0o755, dir_fd=cur_fd)
            except FileExistsError:
                pass
            cur_fd = os.open(
                part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=cur_fd
            )
            opened.append(cur_fd)
        return cur_fd, opened

    try:
        root_fd = os.open(out_res, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fchmod(root_fd, 0o700)
            for rel_parts, payload in (
                (home_parts + (".config", "openvr", "openvrpaths.vrpath"), gen_vrpath),
                (
                    home_parts
                    + (".local", "share", "Steam", "config", "steamvr.vrsettings"),
                    gen_vrset,
                ),
                *dropins,
            ):
                opened: list[int] = []
                try:
                    cur_fd, opened = _ensure_dirs_nofollow(root_fd, rel_parts[:-1])
                    ffd = os.open(
                        rel_parts[-1],
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                        0o644,
                        dir_fd=cur_fd,
                    )
                    opened.append(ffd)
                    _write_all(ffd, payload, "/".join(rel_parts))
                    os.fchmod(ffd, 0o644)
                finally:
                    for fd in reversed(opened):
                        os.close(fd)

            # Steam logs directory declared by openvrpaths.vrpath
            opened_logs: list[int] = []
            try:
                _, opened_logs = _ensure_dirs_nofollow(
                    root_fd, home_parts + (".local", "share", "Steam", "logs")
                )
            finally:
                for fd in reversed(opened_logs):
                    os.close(fd)

            # Safe relative .steam/{steam,root} -> ../.local/share/Steam compatibility symlinks
            opened_steam: list[int] = []
            try:
                steam_fd, opened_steam = _ensure_dirs_nofollow(
                    root_fd, home_parts + (".steam",)
                )
                for link_name in ("steam", "root"):
                    os.symlink("../.local/share/Steam", link_name, dir_fd=steam_fd)
            finally:
                for fd in reversed(opened_steam):
                    os.close(fd)
        finally:
            os.close(root_fd)
    except Exception:
        shutil.rmtree(out_res, ignore_errors=True)
        raise

    result: dict[str, Any] = {
        "seeded": True,
        "output_dir": str(out_res),
        "output_mode": "0700",
        "files": {
            "openvrpaths": f"{DEFAULT_USER_HOME_REL}/.config/openvr/openvrpaths.vrpath",
            "steamvr_vrsettings": f"{DEFAULT_USER_HOME_REL}/.local/share/Steam/config/steamvr.vrsettings",
            "steamvr_env_dropin": f"{DEFAULT_USER_HOME_REL}/{STEAMVR_USER_ENV_DROPIN_REL}",
        },
        "directories": {
            "steam_logs": f"{DEFAULT_USER_HOME_REL}/.local/share/Steam/logs",
        },
        "symlinks": {
            "steam": {
                "path": f"{DEFAULT_USER_HOME_REL}/.steam/steam",
                "target": "../.local/share/Steam",
            },
            "root": {
                "path": f"{DEFAULT_USER_HOME_REL}/.steam/root",
                "target": "../.local/share/Steam",
            },
        },
        "scope_boundaries": {
            "base_modified": False,
            "target_stage_modified": False,
            "host_home_modified": False,
            "session_started": False,
            "inert_env_only_dropin": True,
            "auto_activation_staged": False,
        },
    }
    if recovery_args is not None:
        result["files"]["steam_recovery_args_dropin"] = (
            f"{DEFAULT_USER_HOME_REL}/{handoff.STEAM_RECOVERY_ARGS_REL}"
        )
    if steam_client_env or recovery_args is not None:
        result["files"]["steam_env_dropin"] = (
            f"{DEFAULT_USER_HOME_REL}/{handoff.STEAM_USER_ENV_DROPIN_REL}"
        )
        result["scope_boundaries"].update(
            steam_client_env_merged=False, steam_client_effective_env_verified=False
        )
    if redact_paths:
        pairs = _build_redaction_pairs(
            base_root=base_root, target_stage=target_stage, seed_dir=out_res
        )
        return redact_report(result, pairs)
    return result


def _render_text(cmd: str, payload: dict[str, Any]) -> str:
    if cmd == "reference":
        lines = [
            "Frico ARM64 PICO 4 SteamVR + Gamescope Session Reference",
            "=" * 60,
            "Verified FOSS ARM64 Gamescope Builds:",
        ]
        for g in payload["foss_arm64_gamescope_packages"]:
            lines.append(
                f"  - {g['name']} {g['version']} ({g['license']}): openvr={g['openvr_backend_compiled']}, "
                f"version={g.get('reported_version', 'static-only')}"
            )
        lines.append("\nSession Component Consumers:")
        for c in payload["component_consumers"]:
            lines.append(f"  - {c['path']} -> {', '.join(c['consumers'])}")
        return "\n".join(lines)

    if cmd == "seed-user-config":
        client = payload["files"].get("steam_env_dropin")
        recovery = payload["files"].get("steam_recovery_args_dropin")
        return "\n".join(
            [
                f"User Config Seed : OK ({payload['output_dir']}, mode {payload['output_mode']})",
                f"  - {payload['files']['openvrpaths']}",
                f"  - {payload['files']['steamvr_vrsettings']}",
                f"  - {payload['files']['steamvr_env_dropin']} (inert Environment= only)",
                *(
                    [
                        f"  - {client} (inert Environment= only)",
                        *(
                            [f"  - {recovery} (shadows recovery bootstrap policy)"]
                            if recovery
                            else []
                        ),
                        "Steam client settings replace earlier assignments including STEAM_EXTRA_ARGS; effective overrides unchecked.",
                    ]
                    if client
                    else []
                ),
                f"  - {payload['directories']['steam_logs']}/",
                f"  - {payload['symlinks']['steam']['path']} -> {payload['symlinks']['steam']['target']}",
                f"  - {payload['symlinks']['root']['path']} -> {payload['symlinks']['root']['target']}",
            ]
        )

    lines = [
        "Frico Offline ARM64 SteamVR + Gamescope Session Prerequisite Audit",
        "=" * 66,
        f"Overall Status      : {payload['overall_status']}",
        f"FOSS Integration    : {payload['foss_integration_status']}",
        f"Owner SteamVR (/opt): {payload['owner_steamvr_status']}",
        f"Templates (/usr)    : {payload['template_contracts']['status']}",
        (
            f"Active User Config  : {payload['active_user_config']['status']} "
            f"(mode={payload['active_user_config']['source_mode']})"
        ),
        (
            f"Staged Launch Units : steamvr={payload['systemd_user_session']['steamvr_env_dropins']['launch_status']}, "
            f"gamescope={payload['systemd_user_session']['gamescope_launch_units']['status']}"
        ),
        (
            f"Offline Only        : staged_only={payload['scope_boundaries']['staged_configuration_only']}, "
            f"live_runtime_proven={payload['scope_boundaries']['live_runtime_proven']}, "
            f"hardware_tested={payload['scope_boundaries']['hardware_tested']}"
        ),
        f"driver_monado.so    : {payload['driver_monado']['binary']['status']}",
        f"Basalt 6DoF (VIO)   : {payload['basalt_slam']['status']}",
        f"Swapchain Layer     : {payload['nested_compositor_and_graphics']['swapchain_usage_layer']['status']}",
        (
            f"Controller Remap    : {payload['driver_monado']['controller_remapping']['status']} "
            f"(frame_merged={payload['driver_monado']['controller_remapping']['frame_controller_remap_merged']})"
        ),
        (
            f"Gamescope (--openvr): {payload['nested_compositor_and_graphics']['gamescope']['status']} "
            f"(openvr_supported={payload['nested_compositor_and_graphics']['gamescope']['openvr_backend_supported']})"
        ),
        f"Vulkan ICDs (ARM64) : {len(payload['nested_compositor_and_graphics']['vulkan_icd']['valid_aarch64_icds'])} valid",
        (
            f"EGL/GLX/GBM/Zink    : egl_mesa={len(payload['nested_compositor_and_graphics']['opengl_egl_zink']['egl_vendor']['valid_mesa_aarch64_providers'])} "
            f"glx_mesa={payload['nested_compositor_and_graphics']['opengl_egl_zink']['glx_mesa']['status']} "
            f"gbm={payload['nested_compositor_and_graphics']['opengl_egl_zink']['gbm_backend']['mode']} "
            f"zink={payload['nested_compositor_and_graphics']['opengl_egl_zink']['zink_backing']['mode']}"
        ),
    ]
    if "steam_env_dropin" in payload.get("user_config_seed", {}).get("files", {}):
        lines.append(_render_text("seed-user-config", payload["user_config_seed"]))
    if payload["foss_errors"]:
        lines.append("\nFOSS Prerequisite Errors:")
        for e in payload["foss_errors"]:
            lines.append(f"  - [{e['code']}] {e['message']}")
    if payload["owner_prerequisites"]:
        lines.append("\nOwner-Supplied Restricted Prerequisites:")
        for g in payload["owner_prerequisites"]:
            lines.append(f"  - [{g['code']}] {g['message']}")
    if payload["foss_warnings"]:
        lines.append("\nWarnings:")
        for w in payload["foss_warnings"]:
            lines.append(f"  - [{w['code']}] {w['message']}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="frico-xr-session",
        description=(
            "Offline read-only ARM64 SteamVR + Gamescope (--backend openvr) prerequisite "
            "inspector and private user-config seeder for PICO 4."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_ins = sub.add_parser(
        "inspect",
        help="Read-only two-layer audit of private ARM64 OS base + staged frico_target directory.",
    )
    p_ins.add_argument(
        "--base-root",
        type=Path,
        required=True,
        help="Private offline ARM64 OS base directory",
    )
    p_ins.add_argument(
        "--target-stage",
        type=Path,
        required=True,
        help="Staged frico_target directory (or overlay)",
    )
    p_ins.add_argument(
        "--no-verify-target-manifest",
        action="store_true",
        help="Skip frico_target manifest digest re-check",
    )
    p_ins.add_argument(
        "--user-config-dir",
        type=Path,
        default=None,
        help="Optional read-only private user-config seed directory evaluated strictly under home/steamos/",
    )
    p_ins.add_argument(
        "--seed-user-config-dir",
        type=Path,
        default=None,
        help="Optional brand-new non-existent private directory outside base/home/repo to write owner user-config seed",
    )
    p_ins.add_argument(
        "--user-home-rel",
        default=DEFAULT_USER_HOME_REL,
        help="Relative home path inside seed dir (only 'home/steamos' supported)",
    )
    p_ins.add_argument("--format", choices=("text", "json"), default="text")

    p_seed = sub.add_parser(
        "seed-user-config",
        help="Write validated SteamVR user-config seed into a brand-new private directory outside base/home/repo.",
    )
    for seed_parser in (p_seed, p_ins):
        client = seed_parser.add_mutually_exclusive_group()
        client.add_argument(
            "--steam-client-env",
            action="store_true",
            help="Include a private steam.service environment in a fresh seed. Replaces earlier values including STEAM_EXTRA_ARGS; no merge or effective override check.",
        )
        client.add_argument(
            "--frame-recovery-steam-client-env",
            action="store_true",
            help="Seed the pinned Frame recovery client settings, preserving -skipinitialbootstrap alongside -cef-use-vulkan. Requires --base-root.",
        )
    p_seed.add_argument("--target-stage", type=Path, required=True)
    p_seed.add_argument("--output-dir", type=Path, required=True)
    p_seed.add_argument("--base-root", type=Path, default=None)
    p_seed.add_argument("--user-home-rel", default=DEFAULT_USER_HOME_REL)
    p_seed.add_argument("--format", choices=("text", "json"), default="text")

    p_ref = sub.add_parser(
        "reference",
        help="Display verified FOSS ARM64 Gamescope OpenVR evidence and session component consumers.",
    )
    p_ref.add_argument("--format", choices=("text", "json"), default="text")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "reference":
            payload = load_session_reference()
            print(
                json.dumps(payload, indent=2)
                if args.format == "json"
                else _render_text(args.command, payload)
            )
            return 0

        if args.command == "seed-user-config":
            payload = seed_user_config(
                steam_client_env=args.steam_client_env,
                frame_recovery_steam_client_env=args.frame_recovery_steam_client_env,
                target_stage=args.target_stage,
                output_dir=args.output_dir,
                user_home_rel=args.user_home_rel,
                base_root=args.base_root,
                redact_paths=True,
            )
            print(
                json.dumps(payload, indent=2)
                if args.format == "json"
                else _render_text(args.command, payload)
            )
            return 0

        if args.command == "inspect":
            if (
                args.steam_client_env or args.frame_recovery_steam_client_env
            ) and args.seed_user_config_dir is None:
                option = (
                    "--steam-client-env"
                    if args.steam_client_env
                    else "--frame-recovery-steam-client-env"
                )
                raise SessionAuditError(f"{option} requires --seed-user-config-dir")
            payload = inspect_session_prerequisites(
                base_root=args.base_root,
                target_stage=args.target_stage,
                verify_target_manifest=not args.no_verify_target_manifest,
                user_config_dir=args.user_config_dir,
                user_home_rel=args.user_home_rel,
                redact_paths=True,
            )
            if args.seed_user_config_dir is not None:
                payload["user_config_seed"] = seed_user_config(
                    steam_client_env=args.steam_client_env,
                    frame_recovery_steam_client_env=args.frame_recovery_steam_client_env,
                    target_stage=args.target_stage,
                    output_dir=args.seed_user_config_dir,
                    user_home_rel=args.user_home_rel,
                    base_root=args.base_root,
                    verify_target_manifest=not args.no_verify_target_manifest,
                    redact_paths=True,
                )
            print(
                json.dumps(payload, indent=2)
                if args.format == "json"
                else _render_text(args.command, payload)
            )
            return 0 if payload["overall_status"] != "blocked" else 1

    except (SessionAuditError, ValueError, OSError) as exc:
        pairs = _build_redaction_pairs(
            base_root=getattr(args, "base_root", None),
            target_stage=getattr(args, "target_stage", None),
            seed_dir=getattr(args, "output_dir", None)
            or getattr(args, "seed_user_config_dir", None),
            user_config_dir=getattr(args, "user_config_dir", None),
        )
        raw_home_rel = getattr(args, "user_home_rel", None)
        if (
            isinstance(raw_home_rel, str)
            and raw_home_rel
            and raw_home_rel != DEFAULT_USER_HOME_REL
        ):
            pairs.append((raw_home_rel, "<USER_HOME_REL>"))
        redacted_msg = redact_report(str(exc), pairs)
        print(f"error: {redacted_msg}", file=sys.stderr)
        return 2
    return 1
