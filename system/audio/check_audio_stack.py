# SPDX-License-Identifier: MIT
"""Offline ARM64 PICO 4 audio stack ABI, config, and sandboxed SPA-ALSA diagnostic.

Reuses existing Frico modules read-only (frico_system, target catalog, steamframe
manifest) without duplicating input catalogs, modifying host/hardware state,
accessing real audio/camera devices, or performing runtime network I/O.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Any

AUDIO_DIR = Path(__file__).resolve().parent
REPO_ROOT = AUDIO_DIR.parents[1]
# Reuse existing Frico packages read-only without editing sibling trees.
for _extra_src in (
    AUDIO_DIR,
    REPO_ROOT / "system" / "src",
    REPO_ROOT / "target" / "src",
):
    _s = str(_extra_src)
    if _s not in sys.path and _extra_src.is_dir():
        sys.path.insert(0, _s)

from _frico_audio_contract import (
    _DEPEND_EQ_RE,
    _LIBPW_BASENAME_RE,
    _LIBPW_SONAME_RE,
    DEFAULT_QEMU_CPU,
    MAX_CONFIG_READ_BYTES,
    MAX_OPTIN_PLUGIN_BYTES,
    MAX_PKG_COMPRESSED_BYTES,
    MAX_PKG_UNCOMPRESSED_BYTES,
    OPTIN_DROPIN_FILENAME,
    OPTIN_OPTIONAL_BASE_UNITS,
    OPTIN_OVERLAY_SCHEMA_VERSION,
    OPTIN_REQUIRED_BASE_UNITS,
    OPTIN_SPA_ALSA_REL,
    OPTIN_SPA_PLUGIN_DIR_VALUE,
    OPTIN_SPA_PLUGIN_PREFIX,
    OPTIN_UNIT_DROPIN_RELS,
    PATCHED_SPA_ALSA_STAGED_REL,
    PINS_JSON_PATH,
    PROBE_MANIFEST_PATH,
    STOCK_SPA_ALSA_REL,
    STOCK_SPA_SUPPORT_REL,
    AudioDiagError,
)
from _frico_audio_integration import (
    _check_rel_dir_nofol,
    _conf_maps_alsa_to_stock,
    _read_rel_regular_nofol,
    _scan_dir_for_spa_plugin_dir,
    _verify_pico4_overlay_readonly,
    inspect_integration,
    parse_spa_plugin_dir_dropin,
    render_spa_plugin_dir_dropin,
)
from _frico_audio_ipc import (
    IPC_KEEP_EXACT,
    IPC_KEEP_PREFIXES,
    IPC_REQUIRED_PACKAGES,
    build_ipc_sandbox_command,
)
from _frico_audio_ipc import verify_pipewire_ipc as _verify_pipewire_ipc
from _frico_audio_packages import (
    _ARCH_FOSS_LICENSE_SYNONYMS,
    _SANDBOX_KEEP_EXACT,
    _SANDBOX_KEEP_PREFIXES,
    _decode_libpw_soname_version,
    _decompress_pkg_tar_bounded,
    _is_valid_aarch64_elf,
    _safe_extract_into_private_root,
    _split_epoch_upstream_ver,
    _strip_epoch,
    check_package_abi_compat,
    inspect_arch_pkg_metadata,
    normalize_audio_foss_licenses,
    resolve_audio_pins,
)
from _frico_audio_probe import (
    _discover_qemu_host_binds,
    _find_pico4_sound_card_props,
    _parse_kv_stdout,
    build_audio_sandbox_command,
    compile_arm64_probe,
    validate_pico4_parsed_configs,
)
from _frico_audio_sandbox import verify_audio_sandbox as _verify_audio_sandbox

from frico_system.ext4 import Ext4Error, reject_symlink_ancestry
from frico_system.integrity import (
    IntegrityError,
    verify_overlay_manifest,
)
from frico_system.vfs import (
    VfsError,
)

__all__ = [
    "AUDIO_DIR",
    "DEFAULT_QEMU_CPU",
    "IPC_KEEP_EXACT",
    "IPC_KEEP_PREFIXES",
    "IPC_REQUIRED_PACKAGES",
    "MAX_CONFIG_READ_BYTES",
    "MAX_OPTIN_PLUGIN_BYTES",
    "MAX_PKG_COMPRESSED_BYTES",
    "MAX_PKG_UNCOMPRESSED_BYTES",
    "OPTIN_DROPIN_FILENAME",
    "OPTIN_OPTIONAL_BASE_UNITS",
    "OPTIN_OVERLAY_SCHEMA_VERSION",
    "OPTIN_REQUIRED_BASE_UNITS",
    "OPTIN_SPA_ALSA_REL",
    "OPTIN_SPA_PLUGIN_DIR_VALUE",
    "OPTIN_SPA_PLUGIN_PREFIX",
    "OPTIN_UNIT_DROPIN_RELS",
    "PATCHED_SPA_ALSA_STAGED_REL",
    "PINS_JSON_PATH",
    "PROBE_MANIFEST_PATH",
    "REPO_ROOT",
    "STOCK_SPA_ALSA_REL",
    "STOCK_SPA_SUPPORT_REL",
    "_ARCH_FOSS_LICENSE_SYNONYMS",
    "_DEPEND_EQ_RE",
    "_LIBPW_BASENAME_RE",
    "_LIBPW_SONAME_RE",
    "_SANDBOX_KEEP_EXACT",
    "_SANDBOX_KEEP_PREFIXES",
    "AudioDiagError",
    "_check_rel_dir_nofol",
    "_conf_maps_alsa_to_stock",
    "_decode_libpw_soname_version",
    "_decompress_pkg_tar_bounded",
    "_discover_qemu_host_binds",
    "_find_pico4_sound_card_props",
    "_is_valid_aarch64_elf",
    "_parse_kv_stdout",
    "_read_rel_regular_nofol",
    "_safe_extract_into_private_root",
    "_scan_dir_for_spa_plugin_dir",
    "_split_epoch_upstream_ver",
    "_strip_epoch",
    "_verify_pico4_overlay_readonly",
    "build_bwrap_qemu_cmd",
    "build_ipc_sandbox_command",
    "build_parser",
    "check_package_abi_compat",
    "compile_arm64_probe",
    "inspect_arch_pkg_metadata",
    "inspect_audio_integration_state",
    "load_resolved_pins",
    "main",
    "normalize_audio_foss_licenses",
    "os",
    "parse_spa_plugin_dir_dropin",
    "render_spa_plugin_dir_dropin",
    "shutil",
    "stage_optin_spa_alsa_overlay",
    "subprocess",
    "sys",
    "tempfile",
    "validate_pico4_parsed_configs",
    "verify_audio_sandbox",
    "verify_pipewire_ipc",
]


def load_resolved_pins() -> dict[str, Any]:
    """Merge minimal audio delta pins with read-only pins from target/ and steamframe/."""
    return resolve_audio_pins(PINS_JSON_PATH, REPO_ROOT)


def build_bwrap_qemu_cmd(
    arm64_root: Path,
    guest_argv: list[str],
    *,
    qemu_bin: Path = Path("/usr/bin/qemu-aarch64"),
    bwrap_bin: Path = Path("/usr/bin/bwrap"),
    host_binds: list[str] | None = None,
    wireplumber_config_mode: bool = False,
    extra_ro_binds: list[tuple[Path, str]] | None = None,
    extra_env: dict[str, str] | None = None,
    qemu_cpu: str = DEFAULT_QEMU_CPU,
) -> list[str]:
    """Construct a network-free ``bwrap --unshare-all`` command with zero host audio/camera/config mounts."""
    return build_audio_sandbox_command(
        arm64_root,
        guest_argv,
        qemu_bin=qemu_bin,
        bwrap_bin=bwrap_bin,
        host_binds=host_binds
        if host_binds is not None
        else _discover_qemu_host_binds(qemu_bin),
        wireplumber_config_mode=wireplumber_config_mode,
        extra_ro_binds=extra_ro_binds,
        extra_env=extra_env,
        qemu_cpu=qemu_cpu,
    )


def inspect_audio_integration_state(
    base_root: Path,
    pico4_overlay: Path,
    *,
    optin_overlay: Path | None = None,
    expected_pico4_manifest_sha256: str | None = None,
    expected_optin_manifest_sha256: str | None = None,
    require_pinned_plugin: bool = True,
) -> dict[str, Any]:
    """Check SPA-ALSA compatibility and selection from offline inputs, read-only."""
    report, _ = inspect_integration(
        base_root,
        pico4_overlay,
        optin_overlay=optin_overlay,
        expected_pico4_manifest_sha256=expected_pico4_manifest_sha256,
        expected_optin_manifest_sha256=expected_optin_manifest_sha256,
        require_pinned_plugin=require_pinned_plugin,
        load_resolved_pins=load_resolved_pins,
        parse_spa_plugin_dir_dropin=parse_spa_plugin_dir_dropin,
    )
    return report


def stage_optin_spa_alsa_overlay(
    base_root: Path,
    pico4_overlay: Path,
    out_dir: Path,
    *,
    expected_pico4_manifest_sha256: str | None = None,
    require_pinned_plugin: bool = True,
) -> dict[str, Any]:
    """Create a separate, verified opt-in overlay enabling ``overpressure-spa-alsa`` via ``SPA_PLUGIN_DIR``.

    Strictly read-only on ``base_root`` and ``pico4_overlay``: never modifies stock
    ``/usr/lib/spa-0.2/alsa/libspa-alsa.so``, never creates or enables new services, and
    never installs pacman hooks. Fails closed before creating ``out_dir`` if ``base_root``
    is incompatible, incomplete, or non-pristine, or if ``pico4_overlay`` fails verification.
    """
    try:
        reject_symlink_ancestry(out_dir, label="out_dir")
    except Ext4Error as exc:
        raise AudioDiagError(str(exc)) from exc
    if os.path.lexists(out_dir):
        raise AudioDiagError(
            f"Opt-in output directory already exists (refusing to overwrite): {out_dir}"
        )

    state, plugin = inspect_integration(
        base_root,
        pico4_overlay,
        expected_pico4_manifest_sha256=expected_pico4_manifest_sha256,
        require_pinned_plugin=require_pinned_plugin,
        load_resolved_pins=load_resolved_pins,
        parse_spa_plugin_dir_dropin=parse_spa_plugin_dir_dropin,
        capture_patched_plugin=True,
    )
    if (
        state["selection_status"] != "staged-only"
        or not state["can_use_patched_plugin"]
        or not state["base_pristine"]
    ):
        detail = (
            "; ".join(state["errors"])
            or f"selection_status={state['selection_status']!r}"
        )
        raise AudioDiagError(
            f"Refusing to stage opt-in SPA-ALSA overlay (status={state['selection_status']}): {detail}"
        )

    if (
        plugin is None
        or plugin[1] != state["overlay_checks"]["patched_spa_alsa_sha256"]
    ):
        raise AudioDiagError(f"Failed to read verified /{PATCHED_SPA_ALSA_STAGED_REL}")
    plugin_bytes, plugin_sha = plugin

    dropin_rels = [OPTIN_UNIT_DROPIN_RELS[u] for u in OPTIN_REQUIRED_BASE_UNITS]
    for opt_u in OPTIN_OPTIONAL_BASE_UNITS:
        if f"/{opt_u}" in state["base_checks"]["optional_user_units_present"]:
            dropin_rels.append(OPTIN_UNIT_DROPIN_RELS[opt_u])

    dropin_bytes = render_spa_plugin_dir_dropin().encode("utf-8")
    dropin_sha = hashlib.sha256(dropin_bytes).hexdigest()

    created = False
    try:
        out_dir.mkdir(parents=False, exist_ok=False, mode=0o700)
        os.chmod(out_dir, 0o700)
        created = True

        staged_files: list[dict[str, Any]] = []

        def _write_staged(
            rel: str, payload: bytes, sha: str, mode: int, lic: str, purpose: str
        ) -> None:
            parts = rel.split("/")
            cur = out_dir
            for part in parts[:-1]:
                cur = cur / part
                if not cur.exists():
                    cur.mkdir(mode=0o755)
                os.chmod(cur, 0o755)
            dst = cur / parts[-1]
            dst.write_bytes(payload)
            os.chmod(dst, mode)
            staged_files.append(
                {
                    "relative_path": rel,
                    "size_bytes": len(payload),
                    "sha256": sha,
                    "mode": f"{mode:04o}",
                    "license": lic,
                    "purpose": purpose,
                }
            )

        for drel in sorted(dropin_rels):
            _write_staged(
                drel,
                dropin_bytes,
                dropin_sha,
                0o644,
                "MIT",
                "Scoped SPA_PLUGIN_DIR search-order drop-in for existing PipeWire/WirePlumber user service",
            )
        _write_staged(
            OPTIN_SPA_ALSA_REL,
            plugin_bytes,
            plugin_sha,
            0o755,
            "LGPL-2.1-or-later",
            "Verified overpressure-spa-alsa 1.6.8 plugin placed in separate SPA_PLUGIN_DIR overlay prefix",
        )
        staged_files.sort(key=lambda item: item["relative_path"])

        manifest_doc = {
            "schema_version": OPTIN_OVERLAY_SCHEMA_VERSION,
            "generator": "frico_system_audio.stage_optin_spa_alsa_overlay",
            "mechanism": "SPA_PLUGIN_DIR",
            "spa_plugin_dir": OPTIN_SPA_PLUGIN_DIR_VALUE,
            "abi_lock": {
                "required_pipewire_version": state["required_pipewire_version"],
                "overpressure_spa_alsa_sha256": plugin_sha,
                "base_stock_spa_alsa_sha256": state["base_checks"][
                    "stock_spa_alsa_sha256"
                ],
            },
            "non_destructive": True,
            "stock_files_replaced": [],
            "new_services_created_or_enabled": [],
            "pacman_hooks_installed": [],
            "staged_files": staged_files,
        }
        manifest_bytes = (
            json.dumps(manifest_doc, indent=2, sort_keys=False) + "\n"
        ).encode("utf-8")
        manifest_path = out_dir / "manifest.json"
        manifest_path.write_bytes(manifest_bytes)
        os.chmod(manifest_path, 0o644)
        manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()

        # Self-verify with frico_system's fail-closed manifest verifier and read-only state inspector
        verify_overlay_manifest(out_dir, expected_manifest_sha256=manifest_sha)
        post_state = inspect_audio_integration_state(
            base_root,
            pico4_overlay,
            optin_overlay=out_dir,
            expected_pico4_manifest_sha256=expected_pico4_manifest_sha256,
            expected_optin_manifest_sha256=manifest_sha,
            require_pinned_plugin=require_pinned_plugin,
        )
        if post_state["selection_status"] != "selected":
            raise AudioDiagError(
                f"Post-stage verification failed (status={post_state['selection_status']}): "
                + "; ".join(post_state["errors"])
            )

        return {
            "staged": True,
            "out_dir": str(out_dir),
            "manifest_sha256": manifest_sha,
            "selection_status": post_state["selection_status"],
            "mechanism": "SPA_PLUGIN_DIR",
            "spa_plugin_dir": OPTIN_SPA_PLUGIN_DIR_VALUE,
            "non_destructive": True,
            "staged_files": [f["relative_path"] for f in staged_files],
        }
    except Exception:
        if created:
            shutil.rmtree(out_dir, ignore_errors=True)
        raise


def verify_audio_sandbox(
    pkg_dir: Path,
    work_dir: Path,
    *,
    mismatch_pkg_dir: Path | None = None,
    skip_probe_compile: bool = False,
) -> dict[str, Any]:
    """Run full isolated bwrap + qemu-aarch64 verification of the PICO 4 audio stack."""
    return _verify_audio_sandbox(
        pkg_dir,
        work_dir,
        mismatch_pkg_dir=mismatch_pkg_dir,
        skip_probe_compile=skip_probe_compile,
        load_resolved_pins=load_resolved_pins,
        discover_qemu_host_binds=_discover_qemu_host_binds,
        check_package_abi_compat=check_package_abi_compat,
        extract_pinned_members=_safe_extract_into_private_root,
        build_bwrap_qemu_cmd=build_bwrap_qemu_cmd,
        compile_arm64_probe=compile_arm64_probe,
        inspect_audio_integration_state=inspect_audio_integration_state,
        stage_optin_spa_alsa_overlay=stage_optin_spa_alsa_overlay,
        parse_spa_plugin_dir_dropin=parse_spa_plugin_dir_dropin,
    )


def verify_pipewire_ipc(
    pkg_dir: Path,
    work_dir: Path,
    *,
    target_frames: int = 4096,
) -> dict[str, Any]:
    """Run opt-in isolated ARM64 PipeWire 1:1.6.8 client-to-client stereo IPC verification."""
    return _verify_pipewire_ipc(
        pkg_dir,
        work_dir,
        target_frames=target_frames,
        load_resolved_pins=load_resolved_pins,
        discover_qemu_host_binds=_discover_qemu_host_binds,
        extract_pinned_members=_safe_extract_into_private_root,
        compile_arm64_probe=compile_arm64_probe,
    )


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="check_audio_stack.py",
        description="Frico offline ARM64 PICO 4 audio ABI lock and sandboxed SPA-ALSA diagnostic",
    )
    sub = p.add_subparsers(dest="command", required=True)

    p_pins = sub.add_parser(
        "pins",
        help="Show resolved FOSS audio package pins (reusing target/ and steamframe/ read-only)",
    )
    p_pins.add_argument("--format", choices=("text", "json"), default="text")

    p_cc = sub.add_parser(
        "check-compat",
        help="Offline static ABI/version-lock check on local package archives",
    )
    p_cc.add_argument(
        "--overpressure-spa-alsa",
        required=True,
        help="Path to overpressure-spa-alsa .pkg.tar.zst",
    )
    p_cc.add_argument(
        "--pipewire-audio", required=True, help="Path to pipewire-audio .pkg.tar.zst"
    )
    p_cc.add_argument("--libpipewire", help="Optional path to libpipewire .pkg.tar.zst")
    p_cc.add_argument(
        "--allow-unpinned",
        action="store_true",
        help="Check arbitrary owner-provided archives without enforcing pinned SHA-256",
    )
    p_cc.add_argument("--format", choices=("text", "json"), default="text")

    p_sbx = sub.add_parser(
        "verify-sandbox",
        help="Run isolated bwrap --unshare-all + qemu-aarch64 SPA-ALSA/config/null-PCM/opt-in proof",
    )
    p_sbx.add_argument(
        "--pkg-dir",
        required=True,
        help="Local directory holding independently pinned FOSS .pkg.tar.zst archives",
    )
    p_sbx.add_argument(
        "--mismatch-pkg-dir",
        help="Optional directory holding Holo Core 1:1.4.9-1 mismatch packages (defaults to --pkg-dir)",
    )
    p_sbx.add_argument(
        "--work-dir",
        required=True,
        help="Private scratch parent directory outside the repository",
    )
    p_sbx.add_argument(
        "--skip-probe-compile",
        action="store_true",
        help="Run spa-inspect and pw-config checks without building the ARM64 SPA-ALSA probe",
    )
    p_sbx.add_argument("--format", choices=("text", "json"), default="text")

    p_ipc = sub.add_parser(
        "verify-ipc",
        help="Run opt-in isolated ARM64 PipeWire 1:1.6.8 daemon + two-client stereo IPC proof",
    )
    p_ipc.add_argument(
        "--pkg-dir",
        required=True,
        help="Local directory holding independently pinned FOSS .pkg.tar.zst archives",
    )
    p_ipc.add_argument(
        "--work-dir",
        required=True,
        help="Private scratch parent directory outside the repository",
    )
    p_ipc.add_argument(
        "--target-frames",
        type=int,
        default=4096,
        help="Contiguous verified stereo frame window (supported range: 4096..=65536)",
    )
    p_ipc.add_argument("--format", choices=("text", "json"), default="text")

    p_ins = sub.add_parser(
        "inspect-integration",
        help="Strictly read-only check of offline ARM64 base + verified PICO 4 overlay + optional opt-in overlay",
    )
    p_ins.add_argument(
        "--base-root",
        required=True,
        help="Path to offline ARM64 base rootfs directory (read-only)",
    )
    p_ins.add_argument(
        "--pico4-overlay",
        required=True,
        help="Path to verified PICO 4 overlay (frico_target stage dir or flat manifest dir)",
    )
    p_ins.add_argument(
        "--optin-overlay",
        help="Optional path to staged opt-in SPA-ALSA overlay directory",
    )
    p_ins.add_argument(
        "--expected-pico4-manifest-sha256",
        help="Optional expected SHA-256 pin for PICO 4 overlay manifest.json",
    )
    p_ins.add_argument(
        "--expected-optin-manifest-sha256",
        help="Optional expected SHA-256 pin for opt-in overlay manifest.json",
    )
    p_ins.add_argument(
        "--allow-unpinned-plugin",
        action="store_true",
        help="Allow valid ARM64 ELF libspa-alsa.so whose digest differs from release 2026.12.6 pin",
    )
    p_ins.add_argument("--format", choices=("text", "json"), default="text")

    p_opt = sub.add_parser(
        "stage-optin",
        help="Create a separate verified opt-in overlay selecting overpressure-spa-alsa via SPA_PLUGIN_DIR",
    )
    p_opt.add_argument(
        "--base-root",
        required=True,
        help="Path to pristine matching PipeWire 1:1.6.8 ARM64 base rootfs (read-only)",
    )
    p_opt.add_argument(
        "--pico4-overlay",
        required=True,
        help="Path to verified PICO 4 overlay (read-only)",
    )
    p_opt.add_argument(
        "--out-dir",
        required=True,
        help="Fresh non-existent private output directory for the separate opt-in overlay",
    )
    p_opt.add_argument(
        "--expected-pico4-manifest-sha256",
        help="Optional expected SHA-256 pin for PICO 4 overlay manifest.json",
    )
    p_opt.add_argument(
        "--allow-unpinned-plugin",
        action="store_true",
        help="Allow valid ARM64 ELF libspa-alsa.so whose digest differs from release 2026.12.6 pin",
    )
    p_opt.add_argument("--format", choices=("text", "json"), default="text")

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "pins":
            res = load_resolved_pins()
            if args.format == "json":
                print(json.dumps(res, indent=2))
            else:
                print(
                    f"Resolved PICO 4 Audio ABI Pins ({len(res['packages'])} matching + {len(res['mismatch_fixture_packages'])} mismatch fixtures)"
                )
                for p in res["packages"]:
                    print(
                        f"  - {p['pkgname']:22s} {p['filename']} [{p['source_catalog']}]"
                    )
                print(
                    f"  Required ABI lock: {res['abi_contract']['required_pipewire_audio_depend']}"
                )
            return 0

        if args.command == "check-compat":
            pin_map: dict[str, str] | None = None
            if not args.allow_unpinned:
                pins = load_resolved_pins()
                pin_map = {p["filename"]: p["sha256"] for p in pins["packages"]}
                for mp in pins["mismatch_fixture_packages"]:
                    pin_map[mp["filename"]] = mp["sha256"]
            res = check_package_abi_compat(
                Path(args.overpressure_spa_alsa),
                Path(args.pipewire_audio),
                libpipewire_pkg=Path(args.libpipewire) if args.libpipewire else None,
                expected_pins=pin_map,
            )
            if args.format == "json":
                print(json.dumps(res, indent=2))
            else:
                print(
                    f"Audio ABI compatibility: {'PASS' if res['compatible'] else 'REFUSED'}"
                )
                print(
                    f"  Required: {res['required_pipewire_audio']} | pipewire-audio: {res['supplied_pipewire_audio']} | libpipewire: {res['supplied_libpipewire']} (SONAME {res['libpipewire_soname_version']})"
                )
                for err in res["errors"]:
                    print(f"  ERROR: {err}")
            return 0 if res["compatible"] else 2

        if args.command == "verify-sandbox":
            res = verify_audio_sandbox(
                Path(args.pkg_dir),
                Path(args.work_dir),
                mismatch_pkg_dir=Path(args.mismatch_pkg_dir)
                if args.mismatch_pkg_dir
                else None,
                skip_probe_compile=bool(args.skip_probe_compile),
            )
            if args.format == "json":
                print(json.dumps(res, indent=2))
            else:
                print("PICO 4 ARM64 Audio Stack Sandbox Verification: PASS")
                print(
                    f"  Isolation: {res['isolation']['sandbox']} + {res['isolation']['emulator']}"
                )
                print(
                    f"  SPA-ALSA factories ({len(res['spa_inspect_factories'])}): {', '.join(res['spa_inspect_factories'])}"
                )
                cfg = res["pico4_configs_verified"]
                print(
                    f"  PICO 4 configs (authentic pw-config): min-quantum={cfg['default_clock_min_quantum']}, "
                    f"period={cfg['alsa_period_size']}, headroom={cfg['alsa_headroom']}, disable-batch={cfg['alsa_disable_batch']}, "
                    f"monitor.v4l2={cfg['monitor_v4l2']}, monitor.libcamera={cfg['monitor_libcamera']}"
                )
                pr = res["arm64_runtime_probe"]
                if pr.get("executed"):
                    print(
                        f"  ARM64 probe: libpipewire={pr['pipewire_library_version']}, "
                        f"null-sink={pr['spa_null_sink_init']}, null-source={pr['spa_null_source_init']}, "
                        f"silence-frames={pr['alsa_null_silence_frames']}, ucm2={pr['alsa_ucm2_pico4_parsed']}"
                    )
                op = res.get("optin_context_selection_proof", {})
                if op.get("executed"):
                    print(
                        f"  Opt-in pw_context_load_spa_handle ({op['mechanism']}): "
                        f"baseline_alsa={op['baseline_pw_context_loads']['api.alsa.pcm.sink']}, "
                        f"optin_alsa={op['optin_pw_context_loads']['api.alsa.pcm.sink']}, "
                        f"stock_support={op['optin_pw_context_loads']['support.cpu']}, "
                        f"stock_audioconvert={op['optin_pw_context_loads']['audio.convert']}, "
                        f"stock_unchanged={op['stock_spa_alsa_unchanged']}, "
                        f"refused_1.4.9_base={op['incompatible_1_4_9_base_refused']}"
                    )
                mm = res["version_mismatch_refusal"]
                print(
                    f"  Version mismatch refusal: static_1.4.9={mm['static_1_4_9_refused']}, "
                    f"runtime_1.4.9={mm['runtime_1_4_9_refused']}, runtime_synthetic={mm['runtime_synthetic_refused']}"
                )
            return 0

        if args.command == "verify-ipc":
            res = verify_pipewire_ipc(
                Path(args.pkg_dir),
                Path(args.work_dir),
                target_frames=int(args.target_frames),
            )
            if args.format == "json":
                print(json.dumps(res, indent=2))
            else:
                pos = res["positive_transfer"]
                ctrl = res["negative_controls"]
                print("PICO 4 ARM64 PipeWire IPC Stereo Verification: PASS")
                print(
                    f"  Format: {pos['format']} {pos['rate']}Hz {pos['channels']}ch ({','.join(pos['positions'])}) | "
                    f"quantum={pos['observed_min_quantum']}..{pos['observed_max_quantum']} "
                    f"(requested={pos['requested_latency_frames']}, pico4_min_quantum_enforced={pos['pico4_min_quantum_enforced']})"
                )
                print(
                    f"  Verified window: {pos['verified_frames']} contiguous frames from {pos['start_frame']} "
                    f"(L={pos['left_samples']} sha256={pos['left_sha256'][:12]}..., "
                    f"R={pos['right_samples']} sha256={pos['right_sha256'][:12]}...)"
                )
                print(
                    f"  Negative controls refused: missing-server={ctrl['missing_server']['refused']}, "
                    f"channel-swap={ctrl['channel_swap']['refused']}, "
                    f"missing-channel={ctrl['missing_channel']['refused']}"
                )
            return 0

        if args.command == "inspect-integration":
            res = inspect_audio_integration_state(
                Path(args.base_root),
                Path(args.pico4_overlay),
                optin_overlay=Path(args.optin_overlay) if args.optin_overlay else None,
                expected_pico4_manifest_sha256=args.expected_pico4_manifest_sha256,
                expected_optin_manifest_sha256=args.expected_optin_manifest_sha256,
                require_pinned_plugin=not bool(args.allow_unpinned_plugin),
            )
            if args.format == "json":
                print(json.dumps(res, indent=2))
            else:
                print(
                    f"PICO 4 Audio Integration State: {res['selection_status']} "
                    f"(can_use_patched_plugin={res['can_use_patched_plugin']}, base_pristine={res['base_pristine']})"
                )
                print(f"  Mechanism: {res['mechanism']}={res['spa_plugin_dir']}")
                for w in res["warnings"]:
                    print(f"  WARNING: {w}")
                for err in res["errors"]:
                    print(f"  ERROR: {err}")
            return (
                0
                if (
                    res["can_use_patched_plugin"]
                    and res["selection_status"] in ("staged-only", "selected")
                )
                else 2
            )

        if args.command == "stage-optin":
            res = stage_optin_spa_alsa_overlay(
                Path(args.base_root),
                Path(args.pico4_overlay),
                Path(args.out_dir),
                expected_pico4_manifest_sha256=args.expected_pico4_manifest_sha256,
                require_pinned_plugin=not bool(args.allow_unpinned_plugin),
            )
            if args.format == "json":
                print(json.dumps(res, indent=2))
            else:
                print(f"Staged opt-in PICO 4 SPA-ALSA overlay: {res['out_dir']}")
                print(
                    f"  Status: {res['selection_status']} ({res['mechanism']}={res['spa_plugin_dir']})"
                )
                print(f"  Manifest SHA-256: {res['manifest_sha256']}")
                print(
                    f"  Files ({len(res['staged_files'])}): {', '.join(res['staged_files'])}"
                )
            return 0

        return 1
    except (
        AudioDiagError,
        IntegrityError,
        VfsError,
        Ext4Error,
        ValueError,
        OSError,
    ) as exc:
        if getattr(args, "format", "text") == "json":
            print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
