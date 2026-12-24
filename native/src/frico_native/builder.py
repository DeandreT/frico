# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""End-to-end offline native PICO 4 Linux board bundle planner, builder, and verifier.

Composes existing stable Frico sibling APIs strictly read-only:
  - ``frico_board`` for FDT, Kconfig, board audit, and ARM64 Image verification
  - ``frico_steamframe`` for kernel prerequisites, rootfs audit, and steamos-manager DTB matching/profile
  - ``frico_target`` for curated 12-package FOSS PICO 4 overlay staging & verification
  - ``frico_system`` for bounded SHA-256 verification and optional rootless ext4 assembly

Never downloads over the network, never modifies input or base trees, never copies
host kernel modules or firmware blobs, never runs target/base/manager binaries, and
never produces a flashable boot/partition image or a ``boot_ready: true`` verdict.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
from typing import Any

from ._imports import (
    import_frico_steamframe,
    import_frico_system,
    import_frico_target,
    import_system_audio,
    import_system_network,
)
from .base_compare import BaseCompareError, compare_base_rootfs
from .integrations import (
    IntegrationError,
    audit_standalone_session_kernel,
    audit_wifi_dropin_and_kernel,
    audit_wifi_target_and_kernel,
    evaluate_standalone_session_prerequisites,
    stage_and_verify_audio_overlay,
    stage_verified_wifi_overlay,
    verify_audio_overlay,
    verify_wifi_overlay,
)
from .kernel import KernelVerifyError, plan_kernel_inputs, verify_kernel_inputs
from .pins import (
    KERNEL_PIN,
    NON_READY_BOUNDARIES,
    OPTIN_INTEGRATION_LIMITATIONS,
    UNPRIVILEGED_VS_PRIVILEGED_PREREQUISITES,
    KernelPinSpec,
)
from .safety import (
    PathSafetyError,
    assert_private_dir_mode,
    create_private_bundle_root,
    validate_existing_input_dir,
    validate_offline_base_dir,
    validate_private_work_dir,
    write_confined_new_file,
)

MAX_JSON_READ_BYTES = 16 * 1024 * 1024
COPY_CHUNK_SIZE = 65536
BOARD_NAMES = ("Image.gz", "sm8250-pico4-phoenix.dtb", "config", "version")
REQUIRED_REPORTS = {
    "board_audit": "board-audit.json",
    "kernel_audit": "kernel-audit.json",
    "steamos_manager_dtb_match": "steamos-manager-dtb-match.json",
    "target_verify": "target-verify.json",
}
BASE_REPORTS = {"base_comparison": "base-comparison.json", "merge_plan": "merge-plan.json"}
STANDALONE_SESSION_REPORT = ("power_prereqs", "power-prereqs.json")
WIFI_REPORT = ("wifi_check", "wifi-check.json")
AUDIO_REPORT = ("audio_integration", "audio-integration.json")
ROOTFS_IMAGE = "rootfs/pico4-native-combined.ext4"
ROOTFS_MANIFEST = ROOTFS_IMAGE + ".manifest.json"


class BundleBuildError(RuntimeError):
    """Raised when planning or building the offline native board bundle fails."""


class BundleVerifyError(ValueError):
    """Raised when an existing native board bundle cannot be safely opened for verification."""


def _copy_verified_regular_file(
    src_path: Path,
    dest_dir_fd: int,
    dest_name: str,
    *,
    expected_sha256: str,
    expected_size: int,
    mode: int = 0o600,
) -> None:
    """Copy a verified regular file using O_NOFOLLOW + O_CREAT|O_EXCL while re-checking SHA-256."""
    in_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    out_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    in_fd = os.open(src_path, in_flags)
    try:
        st = os.fstat(in_fd)
        if not stat.S_ISREG(st.st_mode):
            raise BundleBuildError(f"Input is not a regular file: {src_path}")
        out_fd = os.open(dest_name, out_flags, mode, dir_fd=dest_dir_fd)
        try:
            try:
                os.fchmod(out_fd, mode)
            except OSError:
                pass
            hasher = hashlib.sha256()
            total = 0
            with (
                os.fdopen(in_fd, "rb", closefd=False) as in_fh,
                os.fdopen(out_fd, "wb", closefd=False) as out_fh,
            ):
                while True:
                    chunk = in_fh.read(COPY_CHUNK_SIZE)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > expected_size:
                        raise BundleBuildError(
                            f"Input file grew beyond verified size during copy: {src_path}"
                        )
                    hasher.update(chunk)
                    out_fh.write(chunk)
                out_fh.flush()
                os.fsync(out_fd)
            actual_sha = hasher.hexdigest()
            if total != expected_size or actual_sha != expected_sha256:
                raise BundleBuildError(
                    f"TOCTOU mismatch copying {src_path.name}: expected {expected_sha256} ({expected_size} B), "
                    f"got {actual_sha} ({total} B)"
                )
        finally:
            os.close(out_fd)
    finally:
        os.close(in_fd)


def _write_json_report(
    reports_fd: int,
    filename: str,
    payload: dict[str, Any],
) -> dict[str, Any]:
    raw = (json.dumps(payload, indent=2) + "\n").encode("utf-8")
    write_confined_new_file(reports_fd, filename, raw, mode=0o600)
    return {
        "relative_path": f"reports/{filename}",
        "sha256": hashlib.sha256(raw).hexdigest(),
        "size_bytes": len(raw),
    }


def _read_json_nofollow(path: Path, label: str) -> tuple[dict[str, Any], str]:
    def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key!r}")
            result[key] = value
        return result

    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        with os.fdopen(os.open(path, flags), "rb") as fh:
            if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                raise BundleVerifyError(f"{label} is not a regular file: {path}")
            raw = fh.read(MAX_JSON_READ_BYTES + 1)
            if len(raw) > MAX_JSON_READ_BYTES:
                raise BundleVerifyError(f"{label} exceeds the JSON size limit: {path}")
            data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
    except (OSError, ValueError, RecursionError) as exc:
        raise BundleVerifyError(f"Cannot parse {label} ({path}): {exc}") from exc
    if not isinstance(data, dict):
        raise BundleVerifyError(f"{label} must be a JSON object: {path}")
    return data, hashlib.sha256(raw).hexdigest()


def _stage_verified_manager_overlay(
    manager_out_dir: Path,
    *,
    dtb_path: Path,
    source_date_epoch: int,
) -> dict[str, Any]:
    """Stage the opt-in identity-only PICO 4 steamos-manager profile as a separate verified overlay.

    Keeps ``target/`` completely untouched and emits ``<manager_out_dir>/overlay/`` with
    clean ``0644`` file / ``0755`` directory modes (no root ``/manifest.json`` pollution)
    directly compatible with ``frico_system assemble --overlay-dir``.
    """
    _, _, sf_manager = import_frico_steamframe()

    content = sf_manager.render_pico4_identity_profile()
    parsed = sf_manager.validate_device_config_toml(
        f"/{sf_manager.PICO4_PROFILE_RELPATH}", content
    )
    if not parsed.get("valid_schema") or not parsed.get("identity_only") or parsed.get("tuning_sections"):
        raise BundleBuildError(
            "Rendered steamos-manager identity profile failed schema or identity-only validation"
        )

    dtb_match = sf_manager.evaluate_profiles_against_dtb(dtb_path, profiles=[parsed])
    if (
        not dtb_match.get("matched")
        or dtb_match.get("ambiguous_shadowing")
        or dtb_match.get("device_model") != ["pico_4", "phoenix"]
    ):
        raise BundleBuildError(
            "Rendered steamos-manager identity profile failed unique ['pico_4', 'phoenix'] match against bundle DTB"
        )

    root_fd, out_abs = create_private_bundle_root(manager_out_dir)
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    raw = content.encode("utf-8")
    profile_sha = hashlib.sha256(raw).hexdigest()
    rel_path = sf_manager.PICO4_PROFILE_RELPATH

    try:
        os.mkdir("overlay", 0o755, dir_fd=root_fd)
        overlay_fd = os.open("overlay", dir_flags, dir_fd=root_fd)
        open_fds = [overlay_fd]
        try:
            os.fchmod(overlay_fd, 0o755)
            cur_fd = overlay_fd
            parts = rel_path.split("/")
            created_dirs: list[Path] = []
            cur_host = out_abs / "overlay"
            for part in parts[:-1]:
                os.mkdir(part, 0o755, dir_fd=cur_fd)
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
                open_fds.append(next_fd)
                os.fchmod(next_fd, 0o755)
                cur_fd = next_fd
                cur_host = cur_host / part
                created_dirs.append(cur_host)

            write_confined_new_file(cur_fd, parts[-1], raw, mode=0o644)
            profile_host = cur_host / parts[-1]
            os.utime(profile_host, (source_date_epoch, source_date_epoch))
            for d in reversed(created_dirs):
                os.utime(d, (source_date_epoch, source_date_epoch))
            os.utime(out_abs / "overlay", (source_date_epoch, source_date_epoch))
        finally:
            for fd in reversed(open_fds):
                try:
                    os.close(fd)
                except OSError:
                    pass

        manifest: dict[str, Any] = {
            "schema_version": 1,
            "generator": "frico_native",
            "artifact_kind": "verified_steamos_manager_identity_overlay",
            "license": "MIT",
            "opt_in": True,
            "separate_from_target_overlay": True,
            "identity_only": True,
            "auto_tuning": False,
            "contains_sysfs_controls": False,
            "contains_proprietary_blobs": False,
            "target_steamos_manager": dict(sf_manager.STEAMOS_MANAGER_TARGET),
            "offline_dtb_match": {
                "matched": dtb_match["matched"],
                "ambiguous_shadowing": dtb_match["ambiguous_shadowing"],
                "device_model": dtb_match["device_model"],
                "root_compatible": dtb_match["root_compatible"],
                "offline_match_scope": (
                    "Offline FDT property evaluation only; does NOT execute steamos-manager binary, "
                    "D-Bus daemon, or systemd services."
                ),
                "manager_binary_executed": False,
                "manager_service_running": False,
            },
            "output_dir": str(out_abs),
            "overlay_dir": str(out_abs / "overlay"),
            "staged_files": [
                {
                    "relative_path": rel_path,
                    "kind": "file",
                    "mode": "0644",
                    "size_bytes": len(raw),
                    "sha256": profile_sha,
                    "source_package": "frico-steamos-manager-identity",
                    "overlay_source": "manager-profile",
                    "license": "MIT",
                    "identity_only": True,
                }
            ],
            "frico_system_handoff": {
                "overlay_dir": str(out_abs / "overlay"),
                "example_flag": f"--overlay-dir {out_abs / 'overlay'}",
            },
            "boot_ready": False,
            "flashable_image": False,
        }
        man_bytes = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")
        write_confined_new_file(root_fd, "manifest.json", man_bytes, mode=0o600)
        manifest["manifest_sha256"] = hashlib.sha256(man_bytes).hexdigest()
        return manifest
    except BaseException:
        shutil.rmtree(out_abs, ignore_errors=True)
        raise
    finally:
        os.close(root_fd)


def _verify_manager_overlay(
    manager_dir: Path,
    *,
    dtb_path: Path,
    expected_manifest_sha256: str | None = None,
) -> dict[str, Any]:
    """Strictly read-only verification of ``<OUT>/manager-profile/``."""
    _, _, sf_manager = import_frico_steamframe()
    _, _, sys_integrity, _ = import_frico_system()
    errors: list[str] = []

    errors.extend(assert_private_dir_mode(manager_dir, "manager-profile dir"))
    manifest_path = manager_dir / "manifest.json"
    overlay_dir = manager_dir / "overlay"
    if os.path.islink(overlay_dir) or not overlay_dir.is_dir():
        raise BundleVerifyError(f"Missing or invalid manager-profile/overlay/ directory: {overlay_dir}")

    manifest, actual_man_sha = _read_json_nofollow(manifest_path, "manager-profile/manifest.json")
    if expected_manifest_sha256 is not None and actual_man_sha != expected_manifest_sha256:
        errors.append(
            f"manager-profile/manifest.json SHA-256 mismatch: expected {expected_manifest_sha256}, got {actual_man_sha}"
        )

    staged = manifest.get("staged_files")
    if not isinstance(staged, list) or len(staged) != 1 or not isinstance(staged[0], dict):
        errors.append("manager-profile/manifest.json must list exactly 1 staged identity profile")
        return {"verified": False, "manifest_sha256": actual_man_sha, "errors": errors}

    entry = staged[0]
    expected_rel = sf_manager.PICO4_PROFILE_RELPATH
    if entry.get("relative_path") != expected_rel:
        errors.append(
            f"Unexpected manager-profile path {entry.get('relative_path')!r}; expected {expected_rel!r}"
        )

    observed_files: list[str] = []
    actual_sha = None

    def _walk(cur: Path, rel_parts: list[str]) -> None:
        for dirent in sorted(os.scandir(cur), key=lambda e: e.name):
            child = Path(dirent.path)
            st = os.lstat(child)
            parts = rel_parts + [dirent.name]
            rel = "/".join(parts)
            if stat.S_ISDIR(st.st_mode):
                _walk(child, parts)
            elif stat.S_ISREG(st.st_mode):
                observed_files.append(rel)
            else:
                errors.append(f"Disallowed non-regular/symlink entry in manager-profile/overlay/: /{rel}")

    _walk(overlay_dir, [])
    if observed_files != [expected_rel]:
        errors.append(
            f"manager-profile/overlay/ file set mismatch: observed={observed_files}, expected={[expected_rel]}"
        )
    else:
        prof_path = overlay_dir / expected_rel
        st = os.lstat(prof_path)
        actual_mode = f"{stat.S_IMODE(st.st_mode):04o}"
        if actual_mode != "0644":
            errors.append(f"manager-profile file mode mismatch: expected 0644, got {actual_mode}")
        actual_sha, actual_size = sys_integrity.sha256_file_bounded(
            prof_path, max_bytes=256 * 1024, follow_symlinks=False
        )
        if actual_sha != entry.get("sha256"):
            errors.append(
                f"manager-profile SHA-256 mismatch: expected {entry.get('sha256')}, got {actual_sha}"
            )
        if actual_size != entry.get("size_bytes"):
            errors.append(
                f"manager-profile size mismatch: expected {entry.get('size_bytes')}, got {actual_size}"
            )
        fd = os.open(prof_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            with os.fdopen(fd, "rb", closefd=False) as fh:
                txt = fh.read(256 * 1024).decode("utf-8")
        finally:
            os.close(fd)
        parsed = sf_manager.validate_device_config_toml(f"/{expected_rel}", txt)
        if not parsed.get("valid_schema") or not parsed.get("identity_only"):
            errors.append(
                f"manager-profile failed identity-only schema validation: {parsed.get('schema_errors')}"
            )
        else:
            eval_res = sf_manager.evaluate_profiles_against_dtb(dtb_path, profiles=[parsed])
            if (
                not eval_res.get("matched")
                or eval_res.get("ambiguous_shadowing")
                or eval_res.get("device_model") != ["pico_4", "phoenix"]
            ):
                errors.append(
                    f"manager-profile did not uniquely match ['pico_4', 'phoenix'] against board DTB: {eval_res.get('device_model')}"
                )

    return {
        "verified": len(errors) == 0,
        "manager_dir": str(manager_dir),
        "overlay_dir": str(overlay_dir),
        "manifest_sha256": actual_man_sha,
        "profile_relpath": expected_rel,
        "profile_sha256": actual_sha,
        "errors": errors,
    }


def plan_native_bundle(
    *,
    kernel_dir: Path | None = None,
    pkg_dir: Path | None = None,
    sha256sums_path: Path | None = None,
    kernel_pin_spec: KernelPinSpec = KERNEL_PIN,
    target_selections_override: list[Any] | None = None,
    expected_sha256sums_sha256: str | None = None,
) -> dict[str, Any]:
    """Read-only readiness plan across the 4 pinned kernel files and 12 curated target packages."""
    _, target_stager, _ = import_frico_target()

    resolved_kernel_dir: Path | None = None
    if kernel_dir is not None:
        try:
            resolved_kernel_dir = validate_existing_input_dir(kernel_dir, "kernel_dir")
        except PathSafetyError as exc:
            raise BundleBuildError(str(exc)) from exc

    resolved_pkg_dir: Path | None = None
    if pkg_dir is not None:
        try:
            resolved_pkg_dir = validate_existing_input_dir(pkg_dir, "pkg_dir")
        except PathSafetyError as exc:
            raise BundleBuildError(str(exc)) from exc

    effective_sums = sha256sums_path
    if effective_sums is None and resolved_pkg_dir is not None:
        cand_sums = resolved_pkg_dir / "SHA256SUMS"
        if os.path.lexists(cand_sums):
            effective_sums = cand_sums

    kernel_plan = plan_kernel_inputs(resolved_kernel_dir, pin_spec=kernel_pin_spec)

    sums_error: str | None = None
    try:
        target_plan = target_stager.plan_target_staging(
            pkg_dir=resolved_pkg_dir,
            sha256sums_path=effective_sums,
            profile="default",
            selections_override=target_selections_override,
            expected_sha256sums_sha256=expected_sha256sums_sha256,
        )
    except Exception as exc:
        sums_error = str(exc)
        target_plan = target_stager.plan_target_staging(
            pkg_dir=resolved_pkg_dir,
            sha256sums_path=None,
            profile="default",
            selections_override=target_selections_override,
        )
        target_plan["all_inputs_ready"] = False
        target_plan["sha256sums"] = {
            "path": str(effective_sums) if effective_sums else None,
            "verified": False,
            "error": sums_error,
        }

    if resolved_pkg_dir is not None and effective_sums is None:
        target_plan["all_inputs_ready"] = False
        target_plan["sha256sums"] = {
            "path": str(resolved_pkg_dir / "SHA256SUMS"),
            "verified": False,
            "error": f"Required release SHA256SUMS missing in {resolved_pkg_dir}",
        }

    both_supplied = resolved_kernel_dir is not None and resolved_pkg_dir is not None
    all_ready: bool | None = None
    if resolved_kernel_dir is not None or resolved_pkg_dir is not None:
        k_ok = kernel_plan["all_inputs_ready"] is True
        t_ok = target_plan["all_inputs_ready"] is True
        all_ready = bool(both_supplied and k_ok and t_ok)

    return {
        "schema_version": 1,
        "generator": "frico_native",
        "license": "MIT",
        "all_inputs_ready": all_ready,
        "kernel": kernel_plan,
        "target": target_plan,
        "boundaries": dict(NON_READY_BOUNDARIES),
    }


def _collect_bundle_overlay_entries(
    target_manifest: dict[str, Any],
    manager_manifest: dict[str, Any] | None,
    wifi_manifest: dict[str, Any] | None = None,
    audio_manifest: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for item in target_manifest.get("staged_files", []):
        copy = dict(item)
        copy["overlay_source"] = "target"
        entries.append(copy)
    if manager_manifest is not None:
        for item in manager_manifest.get("staged_files", []):
            copy = dict(item)
            copy["overlay_source"] = "manager-profile"
            entries.append(copy)
    if wifi_manifest is not None:
        for item in wifi_manifest.get("staged_files", []):
            copy = dict(item)
            copy["overlay_source"] = "wifi-overlay"
            entries.append(copy)
    if audio_manifest is not None:
        for item in audio_manifest.get("staged_files", []):
            copy = dict(item)
            copy.setdefault("kind", "file")
            copy.setdefault("source_package", "frico-audio-spa-alsa-optin")
            copy["overlay_source"] = "audio-overlay"
            entries.append(copy)
    return entries


def build_native_bundle(
    *,
    kernel_dir: Path,
    pkg_dir: Path,
    out_dir: Path,
    sha256sums_path: Path | None = None,
    work_dir: Path | None = None,
    base_dir: Path | None = None,
    include_manager_profile: bool = False,
    include_standalone_session: bool = False,
    include_wifi: bool = False,
    include_audio: bool = False,
    assemble_rootfs: bool = False,
    allow_overlay_replace: bool = False,
    validate_xr: bool = True,
    kernel_pin_spec: KernelPinSpec = KERNEL_PIN,
    target_selections_override: list[Any] | None = None,
    expected_sha256sums_sha256: str | None = None,
    verify_integration_pins: bool = True,
) -> dict[str, Any]:
    """Build a fresh private (0700) non-flashable native PICO 4 Linux board bundle offline.

    CLI callers always enforce pinned production hashes (``kernel_pin_spec=KERNEL_PIN`` and
    ``verify_integration_pins=True``); override parameters are Python-only test hooks.
    """
    target_catalog, target_stager, target_verifier = import_frico_target()
    sys_assembler, _, sys_integrity, _ = import_frico_system()

    if assemble_rootfs and base_dir is None:
        raise BundleBuildError("--assemble-rootfs requires an explicitly specified --base-dir")
    if allow_overlay_replace and not assemble_rootfs:
        raise BundleBuildError("--allow-overlay-replace requires --assemble-rootfs")
    if include_audio and base_dir is None:
        raise BundleBuildError(
            "--include-audio requires an explicitly specified --base-dir so PipeWire 1:1.6.8 ABI, "
            "pristine stock SPA-ALSA, and existing user units can be verified before staging the scoped "
            "SPA_PLUGIN_DIR overlay"
        )

    try:
        kernel_abs = validate_existing_input_dir(kernel_dir, "kernel_dir")
        pkg_abs = validate_existing_input_dir(pkg_dir, "pkg_dir")
        base_abs = validate_offline_base_dir(base_dir) if base_dir is not None else None
    except PathSafetyError as exc:
        raise BundleBuildError(str(exc)) from exc

    effective_sums = sha256sums_path if sha256sums_path is not None else (pkg_abs / "SHA256SUMS")
    if os.path.islink(effective_sums) or not effective_sums.is_file():
        raise BundleBuildError(
            f"Required pinned SHA256SUMS file is missing, not a regular file, or a symlink: {effective_sums}"
        )

    overlaps: list[tuple[Path, str]] = [
        (kernel_abs, "kernel_dir"),
        (pkg_abs, "pkg_dir"),
    ]
    if base_abs is not None:
        overlaps.append((base_abs, "base_dir"))

    work_abs: Path | None = None
    if work_dir is not None:
        try:
            work_abs = validate_private_work_dir(work_dir, forbidden_overlaps=overlaps)
        except PathSafetyError as exc:
            raise BundleBuildError(str(exc)) from exc
        overlaps.append((work_abs, "work_dir"))

    # 1. Fail-fast read-only verification of all four pinned kernel release files & audits
    try:
        kernel_res = verify_kernel_inputs(kernel_abs, pin_spec=kernel_pin_spec)
    except KernelVerifyError as exc:
        raise BundleBuildError(str(exc)) from exc

    input_config_path = Path(kernel_res["files"]["config"]["input_path"])
    input_dtb_path = Path(kernel_res["files"]["sm8250-pico4-phoenix.dtb"]["input_path"])

    # Fail-fast kernel/DTB integration gates before creating any output directory
    if include_standalone_session:
        try:
            pre_pwr = audit_standalone_session_kernel(
                input_config_path, input_dtb_path, verify_pins=verify_integration_pins
            )
        except IntegrationError as exc:
            raise BundleBuildError(str(exc)) from exc
        if not pre_pwr.get("passed"):
            raise BundleBuildError(
                "Refusing --include-standalone-session: kernel/DTB power & thermal prerequisites failed: "
                + "; ".join(pre_pwr.get("blocking_reasons", []))
            )

    if include_wifi:
        _, _, wifi_pre_errs = audit_wifi_dropin_and_kernel(
            input_config_path, input_dtb_path, verify_pins=verify_integration_pins
        )
        if wifi_pre_errs:
            raise BundleBuildError(
                "Refusing --include-wifi: QCA6390 kernel/DTB or checked-in drop-in audit failed: "
                + "; ".join(wifi_pre_errs)
            )

    # 2. Create fresh private 0700 output root
    try:
        root_fd, out_abs = create_private_bundle_root(out_dir, forbidden_overlaps=overlaps)
    except PathSafetyError as exc:
        raise BundleBuildError(str(exc)) from exc

    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        # 3. Stage verified kernel release files into <OUT>/board/ (mode 0700 / 0600)
        os.mkdir("board", 0o700, dir_fd=root_fd)
        board_fd = os.open("board", dir_flags, dir_fd=root_fd)
        staged_board_files: list[dict[str, Any]] = []
        try:
            for canonical_name in BOARD_NAMES:
                fmeta = kernel_res["files"][canonical_name]
                _copy_verified_regular_file(
                    Path(fmeta["input_path"]),
                    board_fd,
                    canonical_name,
                    expected_sha256=fmeta["sha256"],
                    expected_size=fmeta["size_bytes"],
                    mode=0o600,
                )
                staged_board_files.append(
                    {
                        "canonical_name": canonical_name,
                        "relative_path": f"board/{canonical_name}",
                        "input_filename": fmeta["input_filename"],
                        "sha256": fmeta["sha256"],
                        "size_bytes": fmeta["size_bytes"],
                        "mode": "0600",
                        "upstream_license": fmeta["upstream_license"],
                        "role": fmeta["role"],
                        "url": fmeta["url"],
                    }
                )
        finally:
            os.close(board_fd)

        # 4. Stage curated 12-package FOSS PICO 4 overlay via frico_target (default profile + SHA256SUMS)
        target_out_dir = out_abs / "target"
        try:
            target_manifest = target_stager.stage_pico4_target(
                pkg_abs,
                target_out_dir,
                sha256sums_path=effective_sums,
                profile="default",
                work_dir=work_abs,
                validate_xr=validate_xr,
                include_standalone_session=include_standalone_session,
                selections_override=target_selections_override,
                expected_sha256sums_sha256=expected_sha256sums_sha256,
            )
            target_verify = target_verifier.verify_staged_target(
                target_out_dir, validate_xr=validate_xr
            )
        except Exception as exc:
            raise BundleBuildError(f"frico_target staging/verification failed: {exc}") from exc

        if not target_verify.get("verified"):
            raise BundleBuildError(
                "frico_target post-stage verification failed: "
                + "; ".join(target_verify.get("errors", [])[:5])
            )

        target_man_sha = target_verify["manifest_sha256"]
        epoch = int(
            target_manifest.get("upstream_pin", {}).get(
                "source_date_epoch", target_catalog.UPSTREAM_PIN["source_date_epoch"]
            )
        )
        bundle_dtb_path = out_abs / "board" / "sm8250-pico4-phoenix.dtb"
        bundle_config_path = out_abs / "board" / "config"

        # 5a. Optional standalone session power/thermal & pico4-power prerequisite evaluation
        power_prereqs_report: dict[str, Any] | None = None
        if include_standalone_session:
            try:
                power_prereqs_report = evaluate_standalone_session_prerequisites(
                    bundle_config_path,
                    bundle_dtb_path,
                    target_out_dir,
                    verify_pins=verify_integration_pins,
                )
            except IntegrationError as exc:
                raise BundleBuildError(str(exc)) from exc
            if not power_prereqs_report.get("passed"):
                raise BundleBuildError(
                    "Standalone session power/thermal prerequisites failed: "
                    + "; ".join(power_prereqs_report.get("blocking_reasons", []))
                )
            power_prereqs_report["base_prerequisites_verified"] = False
            power_prereqs_report["base_standalone_session_check"] = None

        # 5b. Optional separate opt-in steamos-manager identity-only overlay (never touches target/)
        manager_manifest: dict[str, Any] | None = None
        if include_manager_profile:
            manager_manifest = _stage_verified_manager_overlay(
                out_abs / "manager-profile",
                dtb_path=bundle_dtb_path,
                source_date_epoch=epoch,
            )
            man_check = _verify_manager_overlay(
                out_abs / "manager-profile",
                dtb_path=bundle_dtb_path,
                expected_manifest_sha256=manager_manifest["manifest_sha256"],
            )
            if not man_check["verified"]:
                raise BundleBuildError(
                    "Post-stage verification of manager-profile overlay failed: "
                    + "; ".join(man_check["errors"])
                )

        # 5c. Optional separate opt-in MIT Wi-Fi backend drop-in overlay (preserves all stock files)
        wifi_manifest: dict[str, Any] | None = None
        wifi_report: dict[str, Any] | None = None
        if include_wifi:
            wifi_report = audit_wifi_target_and_kernel(
                bundle_config_path,
                bundle_dtb_path,
                target_out_dir / "overlay",
                verify_pins=verify_integration_pins,
            )
            if not wifi_report.get("passed"):
                raise BundleBuildError(
                    "Refusing --include-wifi: target/kernel Wi-Fi prerequisites failed: "
                    + "; ".join(wifi_report.get("errors", []))
                )
            try:
                wifi_manifest = stage_verified_wifi_overlay(
                    out_abs / "wifi-overlay",
                    source_date_epoch=epoch,
                    verify_pins=verify_integration_pins,
                )
            except IntegrationError as exc:
                raise BundleBuildError(str(exc)) from exc
            wifi_check = verify_wifi_overlay(
                out_abs / "wifi-overlay",
                config_path=bundle_config_path,
                dtb_path=bundle_dtb_path,
                target_overlay_dir=target_out_dir / "overlay",
                expected_manifest_sha256=wifi_manifest["manifest_sha256"],
                verify_pins=verify_integration_pins,
            )
            if not wifi_check["verified"]:
                raise BundleBuildError(
                    "Post-stage verification of wifi-overlay failed: "
                    + "; ".join(wifi_check["errors"])
                )
            wifi_report["base_prerequisites_verified"] = False
            wifi_report["base_wifi_check"] = None

        # 5d. Optional separate opt-in scoped SPA_PLUGIN_DIR audio overlay (preserves stock SPA-ALSA)
        audio_manifest: dict[str, Any] | None = None
        audio_report: dict[str, Any] | None = None
        if include_audio:
            assert base_abs is not None
            try:
                audio_manifest, audio_report = stage_and_verify_audio_overlay(
                    base_abs,
                    target_out_dir,
                    out_abs / "audio-overlay",
                    expected_target_manifest_sha256=target_man_sha,
                    require_pinned_plugin=verify_integration_pins,
                )
            except IntegrationError as exc:
                raise BundleBuildError(str(exc)) from exc

        # 6. Write structured reports into <OUT>/reports/
        os.mkdir("reports", 0o700, dir_fd=root_fd)
        reports_fd = os.open("reports", dir_flags, dir_fd=root_fd)
        reports_index: dict[str, dict[str, Any]] = {}
        base_comparison: dict[str, Any] | None = None
        merge_plan: dict[str, Any] | None = None
        combined_rootfs_record: dict[str, Any] | None = None

        try:
            reports_index["board_audit"] = _write_json_report(
                reports_fd, REQUIRED_REPORTS["board_audit"], kernel_res["board_audit"]
            )
            reports_index["kernel_audit"] = _write_json_report(
                reports_fd, REQUIRED_REPORTS["kernel_audit"], kernel_res["steamframe_kernel_audit"]
            )
            reports_index["steamos_manager_dtb_match"] = _write_json_report(
                reports_fd, REQUIRED_REPORTS["steamos_manager_dtb_match"], kernel_res["steamos_manager_dtb_match"]
            )
            reports_index["target_verify"] = _write_json_report(
                reports_fd, REQUIRED_REPORTS["target_verify"], target_verify
            )

            # 7. Optional strictly read-only base comparison & merge plan
            if base_abs is not None:
                overlay_entries = _collect_bundle_overlay_entries(
                    target_manifest, manager_manifest, wifi_manifest, audio_manifest
                )
                try:
                    base_comparison = compare_base_rootfs(
                        base_abs,
                        overlay_entries,
                        dtb_path=bundle_dtb_path,
                        include_manager_profile=include_manager_profile,
                        include_standalone_session=include_standalone_session,
                        include_wifi=include_wifi,
                        include_audio=include_audio,
                        target_dir=target_out_dir,
                        audio_overlay_dir=(out_abs / "audio-overlay" if include_audio else None),
                        expected_target_manifest_sha256=target_man_sha,
                        expected_audio_manifest_sha256=(
                            audio_manifest["manifest_sha256"] if audio_manifest is not None else None
                        ),
                        require_pinned_audio_plugin=verify_integration_pins,
                    )
                except BaseCompareError as exc:
                    raise BundleBuildError(str(exc)) from exc

                merge_plan = base_comparison["merge_plan"]
                rt_prereqs = base_comparison["runtime_prerequisites"]

                # Reject unsafe opt-in integration + base combinations cleanly even before ext4 assembly
                if include_standalone_session or include_wifi or include_audio:
                    cred = base_comparison["base_credibility"]
                    if (
                        base_comparison.get("tree_scan_truncated")
                        or not merge_plan["scan_complete"]
                        or base_comparison["vm_test_contamination"]
                        or not cred["credible_arm64_base"]
                        or cred["confirmed_steam_deck_block"]
                        or merge_plan["base_compatibility_blockers"]
                    ):
                        reasons = (
                            merge_plan["base_compatibility_blockers"]
                            or merge_plan["hard_blockers"]
                        )
                        raise BundleBuildError(
                            "Refusing opt-in native integration on unsuitable, inconclusive, or contaminated base rootfs: "
                            + "; ".join(reasons[:5])
                        )
                if include_standalone_session:
                    ss_base = rt_prereqs["standalone_session_integration"]
                    if ss_base["blocking_errors"]:
                        raise BundleBuildError(
                            "Refusing --include-standalone-session on base rootfs: "
                            + "; ".join(ss_base["blocking_errors"])
                        )
                    assert power_prereqs_report is not None
                    power_prereqs_report["base_prerequisites_verified"] = True
                    power_prereqs_report["base_standalone_session_check"] = ss_base
                if include_wifi:
                    wifi_base = rt_prereqs["wifi_network_integration"]
                    if wifi_base["blocking_errors"]:
                        raise BundleBuildError(
                            "Refusing --include-wifi on base rootfs: "
                            + "; ".join(wifi_base["blocking_errors"])
                        )
                    assert wifi_report is not None
                    wifi_report["base_prerequisites_verified"] = True
                    wifi_report["base_wifi_check"] = wifi_base
                if include_audio:
                    aud_base = rt_prereqs["audio_integration"]
                    if aud_base is None or aud_base["blocking_errors"]:
                        errs = aud_base["blocking_errors"] if aud_base else ["audio integration missing"]
                        raise BundleBuildError(
                            "Refusing --include-audio on base rootfs: " + "; ".join(errs)
                        )

                reports_index["base_comparison"] = _write_json_report(
                    reports_fd, BASE_REPORTS["base_comparison"], base_comparison
                )
                reports_index["merge_plan"] = _write_json_report(
                    reports_fd, BASE_REPORTS["merge_plan"], merge_plan
                )

            if power_prereqs_report is not None:
                reports_index[STANDALONE_SESSION_REPORT[0]] = _write_json_report(
                    reports_fd, STANDALONE_SESSION_REPORT[1], power_prereqs_report
                )
            if wifi_report is not None:
                reports_index[WIFI_REPORT[0]] = _write_json_report(
                    reports_fd, WIFI_REPORT[1], wifi_report
                )
            if audio_report is not None:
                reports_index[AUDIO_REPORT[0]] = _write_json_report(
                    reports_fd, AUDIO_REPORT[1], audio_report
                )

            if base_abs is not None:
                # 8. Optional combined rootless ext4 assembly via frico_system
                if assemble_rootfs:
                    assert merge_plan is not None
                    if merge_plan["hard_blockers"]:
                        raise BundleBuildError(
                            "Refusing combined frico_system rootfs assembly due to base suitability blockers: "
                            + "; ".join(merge_plan["hard_blockers"])
                        )
                    replace_cnt = merge_plan["counts"]["replaceable_content_or_symlink_conflicts"]
                    if replace_cnt > 0 and not allow_overlay_replace:
                        conflict_paths = [
                            c["path"]
                            for c in merge_plan["conflicts_requiring_review"]
                            if not c["blocking_type_collision"]
                        ]
                        raise BundleBuildError(
                            f"Refusing to silently replace {replace_cnt} conflicting base file(s) "
                            f"({', '.join(conflict_paths[:5])}). Prefer keeping the separate native overlay "
                            "and reviewing reports/merge-plan.json, or pass --allow-overlay-replace explicitly."
                        )

                    os.mkdir("rootfs", 0o700, dir_fd=root_fd)
                    ext4_path = out_abs / ROOTFS_IMAGE
                    ext4_man_path = out_abs / ROOTFS_MANIFEST
                    overlay_specs = [
                        sys_assembler.DirectoryLayerSpec(
                            path=target_out_dir / "overlay",
                            layer_kind="overlay",
                            preserve_host_ownership=False,
                            default_uid=0,
                            default_gid=0,
                        )
                    ]
                    if manager_manifest is not None:
                        overlay_specs.append(
                            sys_assembler.DirectoryLayerSpec(
                                path=out_abs / "manager-profile" / "overlay",
                                layer_kind="overlay",
                                preserve_host_ownership=False,
                                default_uid=0,
                                default_gid=0,
                            )
                        )
                    if wifi_manifest is not None:
                        overlay_specs.append(
                            sys_assembler.DirectoryLayerSpec(
                                path=out_abs / "wifi-overlay" / "overlay",
                                layer_kind="overlay",
                                preserve_host_ownership=False,
                                default_uid=0,
                                default_gid=0,
                            )
                        )
                    inject_specs: list[Any] = []
                    if audio_manifest is not None:
                        audio_root = out_abs / "audio-overlay"
                        for item in audio_manifest["staged_files"]:
                            inject_specs.append(
                                sys_assembler.InjectFileSpec(
                                    src=audio_root / item["relative_path"],
                                    dest="/" + item["relative_path"],
                                    mode=int(item["mode"], 8),
                                    uid=0,
                                    gid=0,
                                    sha256=item["sha256"],
                                )
                            )

                    optin_desc_parts: list[str] = []
                    if manager_manifest is not None:
                        optin_desc_parts.append("identity-only steamos-manager profile")
                    if include_standalone_session:
                        optin_desc_parts.append("disabled-by-default standalone Monado session")
                    if wifi_manifest is not None:
                        optin_desc_parts.append("NetworkManager iwd backend drop-in")
                    if audio_manifest is not None:
                        optin_desc_parts.append("scoped SPA_PLUGIN_DIR ALSA override")
                    desc_suffix = (
                        " and opt-in " + ", ".join(optin_desc_parts) if optin_desc_parts else ""
                    )

                    asm_cfg = sys_assembler.AssemblyConfig(
                        name="frico-pico4-native-combined",
                        description=(
                            "Offline private rootless ext4 rootfs combining an explicitly supplied "
                            "ARM64 base with Frico's curated FOSS PICO 4 overlay" + desc_suffix
                        ),
                        completeness="base_plus_pico4_overlay",
                        layout="usr-merge",
                        volume_label="frico-pico4-nat",
                        require_aarch64_elf=True,
                        allow_suid=False,
                        base_dir=sys_assembler.DirectoryLayerSpec(
                            path=base_abs,
                            layer_kind="base_dir",
                            preserve_host_ownership=False,
                            default_uid=0,
                            default_gid=0,
                        ),
                        overlays=overlay_specs,
                        inject_files=inject_specs,
                    )
                    try:
                        asm_manifest = sys_assembler.assemble_ext4(
                            asm_cfg,
                            ext4_path,
                            manifest_path=ext4_man_path,
                            work_dir=work_abs,
                            verify=True,
                            check_all_bytes=True,
                        )
                    except Exception as exc:
                        raise BundleBuildError(f"frico_system combined ext4 assembly failed: {exc}") from exc

                    ext4_man_sha, ext4_man_size = sys_integrity.sha256_file_bounded(
                        ext4_man_path, max_bytes=MAX_JSON_READ_BYTES, follow_symlinks=False
                    )
                    combined_rootfs_record = {
                        "relative_path": ROOTFS_IMAGE,
                        "manifest_relative_path": ROOTFS_MANIFEST,
                        "sha256": asm_manifest["image"]["image_sha256"],
                        "size_bytes": asm_manifest["image"]["image_size_bytes"],
                        "tree_sha256": asm_manifest["image"]["tree_sha256"],
                        "manifest_sha256": ext4_man_sha,
                        "manifest_size_bytes": ext4_man_size,
                        "verified": bool(asm_manifest["verification"]["verified"]),
                        "e2fsck_clean": bool(asm_manifest["verification"]["e2fsck_clean"]),
                        "entry_count": asm_manifest["entry_count"],
                        "elf_counts_by_arch": asm_manifest["elf_summary"]["counts_by_arch"],
                        "overridden_paths_count": len(asm_manifest.get("overridden_paths", [])),
                        "allow_overlay_replace_used": allow_overlay_replace,
                        "ownership_policy": "rootless_uid0_gid0_allow_suid_false",
                        "includes_manager_profile": manager_manifest is not None,
                        "includes_standalone_session": include_standalone_session,
                        "includes_wifi_overlay": wifi_manifest is not None,
                        "includes_audio_overlay": audio_manifest is not None,
                        "boot_ready": False,
                        "flashable_image": False,
                    }
        finally:
            os.close(reports_fd)

        # 9. Emit top-level bundle manifest.json (mode 0600)
        target_summary = {
            "stage_dir": "target",
            "overlay_dir": "target/overlay",
            "manifest_relative_path": "target/manifest.json",
            "manifest_sha256": target_man_sha,
            "overlay_tree_sha256": target_manifest["overlay_tree_sha256"],
            "profile": target_manifest["profile"],
            "include_standalone_session": bool(include_standalone_session),
            "upstream_pin": target_manifest["upstream_pin"],
            "sha256sums": target_manifest["sha256sums"],
            "package_count": len(target_manifest["packages"]),
            "packages": [
                {
                    "pkgname": p["pkgname"],
                    "pkgver": p["pkgver"],
                    "filename": p["filename"],
                    "sha256": p["sha256"],
                    "arch": p["arch"],
                    "licenses": p["licenses"],
                    "subsystem": p["subsystem"],
                    "staged_entry_count": p["staged_entry_count"],
                    "omitted_entry_count": p["omitted_entry_count"],
                    **({"copyleft_source": p["copyleft_source"]} if "copyleft_source" in p else {}),
                }
                for p in target_manifest["packages"]
            ],
            "staged_entry_count": target_manifest["staged_entry_count"],
            "omitted_entry_count": target_manifest["omitted_entry_count"],
            "elf_summary": target_manifest["elf_summary"],
            "xr_contract_validation": target_manifest["xr_contract_validation"],
            "verified": target_verify["verified"],
        }

        standalone_session_summary: dict[str, Any] | None = None
        if include_standalone_session:
            assert power_prereqs_report is not None
            standalone_session_summary = {
                "included": True,
                "enabled_by_default": False,
                "services_activated": False,
                "session_launch_ready": False,
                "real_hardware_safety_verified": False,
                "slam_backend": "basalt",
                "helper_relative_path": "usr/libexec/frico/pico4-monado-standalone",
                "user_unit_relative_path": "usr/lib/systemd/user/frico-pico4-monado.service",
                "license": "MIT",
                "base_prerequisites_verified": bool(power_prereqs_report["base_prerequisites_verified"]),
                "power_prereqs_report": f"reports/{STANDALONE_SESSION_REPORT[1]}",
                "required_live_operator_daemons": ["pico4-fan.service", "pico4-battery-guard.service"],
            }

        manager_overlay_summary: dict[str, Any] | None = None
        if manager_manifest is not None:
            manager_overlay_summary = {
                "included": True,
                "stage_dir": "manager-profile",
                "overlay_dir": "manager-profile/overlay",
                "manifest_relative_path": "manager-profile/manifest.json",
                "manifest_sha256": manager_manifest["manifest_sha256"],
                "profile_relative_path": manager_manifest["staged_files"][0]["relative_path"],
                "profile_sha256": manager_manifest["staged_files"][0]["sha256"],
                "license": "MIT",
                "identity_only": True,
                "auto_tuning": False,
                "separate_from_target_overlay": True,
                "frico_system_overlay_flag": f"--overlay-dir {out_abs / 'manager-profile' / 'overlay'}",
            }

        wifi_overlay_summary: dict[str, Any] | None = None
        if wifi_manifest is not None:
            assert wifi_report is not None
            wifi_overlay_summary = {
                "included": True,
                "stage_dir": "wifi-overlay",
                "overlay_dir": "wifi-overlay/overlay",
                "manifest_relative_path": "wifi-overlay/manifest.json",
                "manifest_sha256": wifi_manifest["manifest_sha256"],
                "dropin_relative_path": wifi_manifest["staged_files"][0]["relative_path"],
                "dropin_sha256": wifi_manifest["staged_files"][0]["sha256"],
                "license": "MIT",
                "non_destructive": True,
                "stock_files_replaced": [],
                "wifi_activated": False,
                "auto_connect_enabled": False,
                "services_activated": False,
                "hardware_wifi_bt_verified": False,
                "separate_from_target_overlay": True,
                "base_prerequisites_verified": bool(wifi_report["base_prerequisites_verified"]),
                "wifi_check_report": f"reports/{WIFI_REPORT[1]}",
                "frico_system_overlay_flag": f"--overlay-dir {out_abs / 'wifi-overlay' / 'overlay'}",
            }

        audio_overlay_summary: dict[str, Any] | None = None
        if audio_manifest is not None:
            assert audio_report is not None
            audio_mod = import_system_audio()
            plugin_rec = next(
                item
                for item in audio_manifest["staged_files"]
                if item["relative_path"] == audio_mod.OPTIN_SPA_ALSA_REL
            )
            audio_overlay_summary = {
                "included": True,
                "stage_dir": "audio-overlay",
                "manifest_relative_path": "audio-overlay/manifest.json",
                "manifest_sha256": audio_manifest["manifest_sha256"],
                "mechanism": "SPA_PLUGIN_DIR",
                "spa_plugin_dir": audio_mod.OPTIN_SPA_PLUGIN_DIR_VALUE,
                "required_pipewire_version": audio_report["required_pipewire_version"],
                "plugin_relative_path": audio_mod.OPTIN_SPA_ALSA_REL,
                "plugin_sha256": plugin_rec["sha256"],
                "staged_files": [item["relative_path"] for item in audio_manifest["staged_files"]],
                "non_destructive": True,
                "stock_files_replaced": [],
                "services_activated": False,
                "hardware_audio_verified": False,
                "separate_from_target_overlay": True,
                "audio_integration_report": f"reports/{AUDIO_REPORT[1]}",
            }

        handoff_args = ["python3", "-m", "frico_native"]
        if (
            merge_plan is not None
            and merge_plan["suitable_for_frico_system_clean_assembly"]
            and not merge_plan["semantic_conflicts"]
        ):
            assert base_abs is not None
            handoff_action = "assemble-rootfs"
            handoff_guidance = (
                "Optional rootless subset ext4 assembly. Replace the --output example with a new "
                "private bundle path outside the repository."
            )
            handoff_args.extend(["build", "--base-dir", str(base_abs), "--assemble-rootfs"])
            if kernel_abs == pkg_abs:
                handoff_args.extend(["--inputs-dir", str(kernel_abs)])
            else:
                handoff_args.extend(["--kernel-dir", str(kernel_abs), "--pkg-dir", str(pkg_abs)])
            if sha256sums_path is not None:
                handoff_args.extend(["--sha256sums", str(effective_sums.absolute())])
            if work_abs is not None:
                handoff_args.extend(["--work-dir", str(work_abs)])
            handoff_args.extend(
                flag
                for flag, enabled in (
                    ("--include-manager-profile", include_manager_profile),
                    ("--include-standalone-session", include_standalone_session),
                    ("--include-wifi", include_wifi),
                    ("--include-audio", include_audio),
                )
                if enabled
            )
            handoff_args.extend(["--output", "/path/to/new-private-native-bundle"])
        else:
            handoff_action = "compare-base"
            handoff_guidance = "Keep the overlay separate and inspect the read-only comparison verdict."
            if base_abs is None:
                handoff_guidance += " Replace the --base-dir example with your prepared offline base directory."
            handoff_args.extend([
                "compare-base",
                "--bundle", str(out_abs),
                "--base-dir", str(base_abs) if base_abs is not None else "/path/to/offline-arm64-base",
            ])

        bundle_manifest: dict[str, Any] = {
            "schema_version": 1,
            "generator": "frico_native",
            "license": "MIT",
            "third_party_licensing": (
                "Original Frico code and manifests are MIT-licensed. Verified third-party kernel, "
                "DTB, and curated FOSS userspace payloads retain their upstream licenses."
            ),
            "verdict_status": NON_READY_BOUNDARIES["verdict_status"],
            "boot_ready": False,
            "flashable_image": False,
            "pico4_hardware_booted": False,
            "output_dir": str(out_abs),
            "board": {
                "kernel_pin": kernel_res["pin"],
                "version_text": kernel_res["version_text"],
                "files": staged_board_files,
                "decompressed_image": kernel_res["decompressed_image"],
                "driver_module_analysis": kernel_res["driver_module_analysis"],
                "board_audit_status": kernel_res["board_audit"]["overall_status"],
                "board_audit_counts": kernel_res["board_audit"]["summary_counts"],
                "steamframe_kernel_prereqs_met": kernel_res["steamframe_kernel_audit"][
                    "userspace_prereqs_met"
                ],
                "steamframe_kernel_warnings": kernel_res["steamframe_kernel_audit"]["warnings"],
                "steamos_manager_dtb_match": {
                    "matched": kernel_res["steamos_manager_dtb_match"]["matched"],
                    "ambiguous_shadowing": kernel_res["steamos_manager_dtb_match"][
                        "ambiguous_shadowing"
                    ],
                    "device_model": kernel_res["steamos_manager_dtb_match"]["device_model"],
                    "root_compatible": kernel_res["steamos_manager_dtb_match"]["root_compatible"],
                    "offline_match_scope": kernel_res["steamos_manager_dtb_match"][
                        "offline_match_scope"
                    ],
                    "manager_binary_executed": False,
                    "manager_service_running": False,
                },
            },
            "target": target_summary,
            "standalone_session": standalone_session_summary,
            "manager_profile": manager_overlay_summary,
            "wifi_overlay": wifi_overlay_summary,
            "audio_overlay": audio_overlay_summary,
            "base_comparison_summary": (
                {
                    "base_dir": base_comparison["base_dir"],
                    "scan_complete": merge_plan["scan_complete"],
                    "tree_scan_truncated": merge_plan["tree_scan_truncated"],
                    "os_classification": merge_plan["os_classification"],
                    "recommended_action": merge_plan["recommended_action"],
                    "separate_overlay_review_status": merge_plan["separate_overlay_review_status"],
                    "suitable_for_separate_overlay_review": merge_plan[
                        "suitable_for_separate_overlay_review"
                    ],
                    "suitable_for_frico_system_clean_assembly": merge_plan[
                        "suitable_for_frico_system_clean_assembly"
                    ],
                    "suitable_for_frico_system_with_explicit_replace": merge_plan[
                        "suitable_for_frico_system_with_explicit_replace"
                    ],
                    "base_compatibility_blockers": merge_plan["base_compatibility_blockers"],
                    "rootless_ext4_assembly_blockers": merge_plan["rootless_ext4_assembly_blockers"],
                    "hard_blockers": merge_plan["hard_blockers"],
                    "frico_system_limits_preflight": merge_plan["frico_system_limits_preflight"],
                    "counts": merge_plan["counts"],
                    "missing_runtime_components": base_comparison["runtime_prerequisites"][
                        "missing_runtime_components"
                    ],
                    "device_firmware_missing_count": base_comparison["runtime_prerequisites"][
                        "device_firmware_check"
                    ]["missing_count"],
                }
                if base_comparison is not None and merge_plan is not None
                else None
            ),
            "combined_rootfs": combined_rootfs_record,
            "reports": reports_index,
            "prerequisites_and_omissions": {
                "omitted_upstream_packages": list(target_catalog.OMITTED_UPSTREAM_PACKAGES),
                "omitted_target_entry_count": target_manifest["omitted_entry_count"],
                "firmware_prerequisites": list(target_catalog.FIRMWARE_PREREQUISITES),
                "persist_prerequisites": list(target_catalog.PERSIST_PREREQUISITES),
                "native_session_conditions": list(target_catalog.NATIVE_SESSION_CONDITIONS),
                "unprivileged_vs_privileged": UNPRIVILEGED_VS_PRIVILEGED_PREREQUISITES,
                "optin_integration_limitations": OPTIN_INTEGRATION_LIMITATIONS,
            },
            "system_handoff_interface": {
                "target_overlay_dir": str(target_out_dir / "overlay"),
                "manager_overlay_dir": (
                    str(out_abs / "manager-profile" / "overlay")
                    if manager_manifest is not None
                    else None
                ),
                "wifi_overlay_dir": (
                    str(out_abs / "wifi-overlay" / "overlay")
                    if wifi_manifest is not None
                    else None
                ),
                "audio_overlay_dir": (
                    str(out_abs / "audio-overlay")
                    if audio_manifest is not None
                    else None
                ),
                "action": handoff_action,
                "guidance": handoff_guidance,
                "example_command": "PYTHONPATH=native/src " + shlex.join(handoff_args),
            },
            "boundaries": dict(NON_READY_BOUNDARIES),
        }

        manifest_bytes = (json.dumps(bundle_manifest, indent=2) + "\n").encode("utf-8")
        write_confined_new_file(root_fd, "manifest.json", manifest_bytes, mode=0o600)
        bundle_manifest["manifest_sha256"] = hashlib.sha256(manifest_bytes).hexdigest()
        return bundle_manifest
    except BaseException:
        shutil.rmtree(out_abs, ignore_errors=True)
        raise
    finally:
        os.close(root_fd)


def compare_bundle_to_base(
    bundle_dir: Path,
    base_dir: Path,
    *,
    firmware_stage: Path | None = None,
    check_steam_session: bool = False,
    validate_xr: bool = True,
    kernel_pin_spec: KernelPinSpec = KERNEL_PIN,
    verify_integration_pins: bool = True,
) -> dict[str, Any]:
    """Confine opt-in input paths, then verify the bundle before reading the offline base.

    CLI callers always enforce the pinned production ``KERNEL_PIN`` and integration pins;
    ``kernel_pin_spec`` and ``verify_integration_pins`` are Python-only injection hooks
    for offline synthetic fixture tests.
    """
    if check_steam_session:
        if any(path.anchor == "//" or ".." in path.parts for path in (bundle_dir, base_dir)):
            raise PathSafetyError("Steam session comparison paths must use a single root slash and no '..' components.")
        try:
            bundle_dir = validate_existing_input_dir(bundle_dir, "bundle")
            base_dir = validate_existing_input_dir(base_dir, "base")
        except (PathSafetyError, OSError):
            raise PathSafetyError("Steam session comparison requires confined bundle and base directories without symlink components.") from None
        if base_dir.is_relative_to(bundle_dir) or bundle_dir.is_relative_to(base_dir):
            raise PathSafetyError("Steam session comparison requires separate bundle and base directories.")
    if firmware_stage is not None:
        from .firmware_stage import validate_stage_locations

        bundle_dir, base_dir, firmware_stage = validate_stage_locations(
            bundle=bundle_dir, base=base_dir, stage=firmware_stage,
        )

    verification = verify_native_bundle(
        bundle_dir,
        validate_xr=validate_xr,
        kernel_pin_spec=kernel_pin_spec,
        verify_integration_pins=verify_integration_pins,
    )
    if not verification.get("verified"):
        if check_steam_session:
            raise BundleVerifyError("Refusing Steam session comparison on an invalid or unverified bundle.")
        raise BundleVerifyError(
            "Refusing compare-base on invalid or unverified bundle: "
            + "; ".join(verification.get("errors", [])[:5])
        )

    bundle_manifest, _ = _read_json_nofollow(bundle_dir / "manifest.json", "bundle manifest.json")
    target_manifest, target_man_sha = _read_json_nofollow(
        bundle_dir / "target" / "manifest.json", "target/manifest.json"
    )

    manager_manifest: dict[str, Any] | None = None
    include_manager = bundle_manifest.get("manager_profile") is not None
    if include_manager:
        manager_manifest, _ = _read_json_nofollow(
            bundle_dir / "manager-profile" / "manifest.json",
            "manager-profile/manifest.json",
        )

    wifi_manifest: dict[str, Any] | None = None
    include_wifi = bundle_manifest.get("wifi_overlay") is not None
    if include_wifi:
        wifi_manifest, _ = _read_json_nofollow(
            bundle_dir / "wifi-overlay" / "manifest.json",
            "wifi-overlay/manifest.json",
        )

    audio_manifest: dict[str, Any] | None = None
    audio_man_sha: str | None = None
    include_audio = bundle_manifest.get("audio_overlay") is not None
    if include_audio:
        audio_manifest, audio_man_sha = _read_json_nofollow(
            bundle_dir / "audio-overlay" / "manifest.json",
            "audio-overlay/manifest.json",
        )

    include_standalone = bundle_manifest.get("standalone_session") is not None

    dtb_path = bundle_dir / "board" / "sm8250-pico4-phoenix.dtb"
    overlay_entries = _collect_bundle_overlay_entries(
        target_manifest, manager_manifest, wifi_manifest, audio_manifest
    )
    steam_overlays: tuple[tuple[str, Path], ...] | None = None
    if check_steam_session:
        steam_overlays = tuple(
            (label, bundle_dir / path)
            for enabled, label, path in (
                (include_manager, "manager_profile", "manager-profile/overlay"),
                (include_wifi, "wifi_overlay", "wifi-overlay/overlay"),
                (include_audio, "audio_overlay", "audio-overlay"),
            )
            if enabled
        )
    return compare_base_rootfs(
        base_dir,
        overlay_entries,
        dtb_path=dtb_path,
        include_manager_profile=include_manager,
        include_standalone_session=include_standalone,
        include_wifi=include_wifi,
        include_audio=include_audio,
        target_dir=bundle_dir / "target",
        audio_overlay_dir=(bundle_dir / "audio-overlay" if include_audio else None),
        expected_target_manifest_sha256=target_man_sha,
        expected_audio_manifest_sha256=audio_man_sha,
        require_pinned_audio_plugin=verify_integration_pins,
        firmware_stage=firmware_stage,
        steam_overlays=steam_overlays,
    )


def _validate_bundle_manifest(
    manifest: dict[str, Any],
) -> tuple[dict[str, dict[str, Any]], dict[str, str]]:
    def require(record: Any, expected: dict[str, Any], label: str) -> None:
        if not isinstance(record, dict):
            raise BundleVerifyError(f"{label} must be an object")
        for key, value in expected.items():
            if type(record.get(key)) is not type(value) or record[key] != value:
                raise BundleVerifyError(f"{label}.{key} must be {value!r}")

    def require_digest(record: dict[str, Any], key: str, label: str) -> None:
        value = record.get(key)
        if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
            raise BundleVerifyError(f"{label}.{key} must be a lowercase SHA-256 digest")

    def require_size(record: dict[str, Any], key: str, label: str) -> None:
        value = record.get(key)
        if type(value) is not int or value <= 0:
            raise BundleVerifyError(f"{label}.{key} must be a positive byte count")

    non_ready = {"boot_ready": False, "flashable_image": False}
    require(manifest, {
        "schema_version": 1, "generator": "frico_native", "license": "MIT",
        "verdict_status": NON_READY_BOUNDARIES["verdict_status"],
        "pico4_hardware_booted": False, **non_ready,
    }, "manifest.json")
    require(manifest.get("boundaries"), NON_READY_BOUNDARIES, "boundaries")

    board = manifest.get("board")
    files = board.get("files") if isinstance(board, dict) else None
    if not isinstance(files, list) or len(files) != len(BOARD_NAMES):
        raise BundleVerifyError("board.files must list exactly the four canonical board files")
    board_files = {}
    for item in files:
        name = item.get("canonical_name") if isinstance(item, dict) else None
        if not isinstance(name, str) or name not in BOARD_NAMES or name in board_files:
            raise BundleVerifyError("board.files contains an invalid or duplicate canonical name")
        require(item, {"relative_path": f"board/{name}", "mode": "0600"}, f"board/{name}")
        require_digest(item, "sha256", f"board/{name}")
        require_size(item, "size_bytes", f"board/{name}")
        board_files[name] = item

    target = manifest.get("target")
    require(target, {
        "stage_dir": "target", "overlay_dir": "target/overlay",
        "manifest_relative_path": "target/manifest.json", "verified": True,
    }, "target")
    if type(target.get("include_standalone_session")) is not bool:
        raise BundleVerifyError("target.include_standalone_session must be a boolean")
    require_digest(target, "manifest_sha256", "target")
    require_digest(target, "overlay_tree_sha256", "target")

    for key in (
        "standalone_session",
        "manager_profile",
        "wifi_overlay",
        "audio_overlay",
        "base_comparison_summary",
        "combined_rootfs",
    ):
        if key not in manifest or (manifest[key] is not None and not isinstance(manifest[key], dict)):
            raise BundleVerifyError(f"{key} must be an object or null")

    standalone = manifest["standalone_session"]
    if (standalone is not None) != target["include_standalone_session"]:
        raise BundleVerifyError(
            "standalone_session presence must match target.include_standalone_session"
        )
    if standalone is not None:
        require(standalone, {
            "included": True,
            "enabled_by_default": False,
            "services_activated": False,
            "session_launch_ready": False,
            "real_hardware_safety_verified": False,
            "slam_backend": "basalt",
            "helper_relative_path": "usr/libexec/frico/pico4-monado-standalone",
            "user_unit_relative_path": "usr/lib/systemd/user/frico-pico4-monado.service",
            "license": "MIT",
            "power_prereqs_report": f"reports/{STANDALONE_SESSION_REPORT[1]}",
        }, "standalone_session")
        if type(standalone.get("base_prerequisites_verified")) is not bool:
            raise BundleVerifyError("standalone_session.base_prerequisites_verified must be a boolean")

    manager = manifest["manager_profile"]
    if manager is not None:
        _, _, sf_manager = import_frico_steamframe()
        require(manager, {
            "included": True, "stage_dir": "manager-profile",
            "overlay_dir": "manager-profile/overlay",
            "manifest_relative_path": "manager-profile/manifest.json",
            "profile_relative_path": sf_manager.PICO4_PROFILE_RELPATH,
            "license": "MIT", "identity_only": True, "auto_tuning": False,
            "separate_from_target_overlay": True,
        }, "manager_profile")
        require_digest(manager, "manifest_sha256", "manager_profile")
        require_digest(manager, "profile_sha256", "manager_profile")

    wifi = manifest["wifi_overlay"]
    if wifi is not None:
        net_mod = import_system_network()
        require(wifi, {
            "included": True,
            "stage_dir": "wifi-overlay",
            "overlay_dir": "wifi-overlay/overlay",
            "manifest_relative_path": "wifi-overlay/manifest.json",
            "dropin_relative_path": net_mod.DROPIN_REL_PATH,
            "license": "MIT",
            "non_destructive": True,
            "stock_files_replaced": [],
            "wifi_activated": False,
            "auto_connect_enabled": False,
            "services_activated": False,
            "hardware_wifi_bt_verified": False,
            "separate_from_target_overlay": True,
            "wifi_check_report": f"reports/{WIFI_REPORT[1]}",
        }, "wifi_overlay")
        if type(wifi.get("base_prerequisites_verified")) is not bool:
            raise BundleVerifyError("wifi_overlay.base_prerequisites_verified must be a boolean")
        require_digest(wifi, "manifest_sha256", "wifi_overlay")
        require_digest(wifi, "dropin_sha256", "wifi_overlay")

    has_base = manifest["base_comparison_summary"] is not None
    audio = manifest["audio_overlay"]
    if audio is not None:
        if not has_base:
            raise BundleVerifyError("audio_overlay requires a verified base comparison")
        audio_mod = import_system_audio()
        expected_pw_ver = str(
            audio_mod.load_resolved_pins()["abi_contract"]["required_pipewire_library_version"]
        )
        require(audio, {
            "included": True,
            "stage_dir": "audio-overlay",
            "manifest_relative_path": "audio-overlay/manifest.json",
            "mechanism": "SPA_PLUGIN_DIR",
            "spa_plugin_dir": audio_mod.OPTIN_SPA_PLUGIN_DIR_VALUE,
            "required_pipewire_version": expected_pw_ver,
            "plugin_relative_path": audio_mod.OPTIN_SPA_ALSA_REL,
            "non_destructive": True,
            "stock_files_replaced": [],
            "services_activated": False,
            "hardware_audio_verified": False,
            "separate_from_target_overlay": True,
            "audio_integration_report": f"reports/{AUDIO_REPORT[1]}",
        }, "audio_overlay")
        require_digest(audio, "manifest_sha256", "audio_overlay")
        require_digest(audio, "plugin_sha256", "audio_overlay")

    rootfs = manifest["combined_rootfs"]
    if rootfs is not None:
        if not has_base:
            raise BundleVerifyError("combined_rootfs requires a base comparison")
        require(rootfs, {
            "relative_path": ROOTFS_IMAGE, "manifest_relative_path": ROOTFS_MANIFEST,
            "verified": True, "e2fsck_clean": True,
            "includes_manager_profile": manager is not None,
            "includes_standalone_session": standalone is not None,
            "includes_wifi_overlay": wifi is not None,
            "includes_audio_overlay": audio is not None,
            **non_ready,
        }, "combined_rootfs")
        for key in ("sha256", "manifest_sha256", "tree_sha256"):
            require_digest(rootfs, key, "combined_rootfs")
        for key in ("size_bytes", "manifest_size_bytes"):
            require_size(rootfs, key, "combined_rootfs")

    expected_reports = {
        **REQUIRED_REPORTS,
        **(BASE_REPORTS if has_base else {}),
        **({STANDALONE_SESSION_REPORT[0]: STANDALONE_SESSION_REPORT[1]} if standalone is not None else {}),
        **({WIFI_REPORT[0]: WIFI_REPORT[1]} if wifi is not None else {}),
        **({AUDIO_REPORT[0]: AUDIO_REPORT[1]} if audio is not None else {}),
    }
    reports = manifest.get("reports")
    if not isinstance(reports, dict) or reports.keys() != expected_reports.keys():
        raise BundleVerifyError("reports must contain exactly the expected report keys")
    for key, name in expected_reports.items():
        require(reports[key], {"relative_path": f"reports/{name}"}, f"reports.{key}")
        require_digest(reports[key], "sha256", f"reports.{key}")
        require_size(reports[key], "size_bytes", f"reports.{key}")
    return board_files, expected_reports


def _check_regular_files(directory: Path, expected_names: set[str]) -> None:
    """Refuse noncanonical directory entries before any file in the directory is opened."""
    errors = assert_private_dir_mode(directory, directory.name + "/")
    if errors:
        raise BundleVerifyError(errors[0])
    with os.scandir(directory) as entries:
        observed_names = set()
        for entry in entries:
            observed_names.add(entry.name)
            if not entry.is_file(follow_symlinks=False):
                raise BundleVerifyError(f"Non-regular entry in {directory.name}/: {entry.name}")
    unexpected = sorted(observed_names - expected_names)
    missing = sorted(expected_names - observed_names)
    if unexpected or missing:
        raise BundleVerifyError(
            f"{directory.name}/ file set mismatch: unexpected={unexpected}, missing={missing}"
        )


def verify_native_bundle(
    bundle_dir: Path,
    *,
    validate_xr: bool = True,
    kernel_pin_spec: KernelPinSpec = KERNEL_PIN,
    verify_integration_pins: bool = True,
) -> dict[str, Any]:
    """Strictly read-only verification of an existing ``frico_native`` bundle directory."""
    _, _, target_verifier = import_frico_target()
    _, sys_ext4, sys_integrity, _ = import_frico_system()

    errors: list[str] = []
    try:
        if ".." in bundle_dir.parts:
            raise BundleVerifyError(f"Bundle root path contains '..': {bundle_dir}")
        for parent in reversed(bundle_dir.absolute().parents):
            if parent.is_symlink():
                raise BundleVerifyError(f"Symlink ancestor of bundle root: {parent}")
        errors.extend(assert_private_dir_mode(bundle_dir, "bundle root"))
    except PathSafetyError as exc:
        raise BundleVerifyError(str(exc)) from exc

    result: dict[str, Any] = {
        "schema_version": 1,
        "verified": False,
        "bundle_dir": str(bundle_dir),
        "manifest_sha256": None,
        "verdict_status": NON_READY_BOUNDARIES["verdict_status"],
        "boot_ready": False,
        "flashable_image": False,
        "board_verified": False,
        "target_verified": False,
        "standalone_session_verified": None,
        "manager_profile_verified": None,
        "wifi_overlay_verified": None,
        "audio_overlay_verified": None,
        "combined_rootfs_verified": None,
        "errors": errors,
    }
    if errors:
        return result

    manifest, manifest_sha = _read_json_nofollow(bundle_dir / "manifest.json", "bundle manifest.json")
    result["manifest_sha256"] = manifest_sha
    try:
        man_board_files, expected_reports = _validate_bundle_manifest(manifest)
    except BundleVerifyError as exc:
        errors.append(str(exc))
    if errors:
        return result

    # Reject stray unexpected top-level entries inside bundle_dir (preserving named optional-dir errors below)
    known_optional_top = {"manager-profile", "wifi-overlay", "audio-overlay", "rootfs"}
    allowed_top = {"manifest.json", "board", "target", "reports"} | known_optional_top
    try:
        with os.scandir(bundle_dir) as top_entries:
            for ent in sorted(top_entries, key=lambda e: e.name):
                if ent.name not in allowed_top:
                    errors.append(f"Unexpected top-level entry in bundle root: {ent.name}")
    except OSError as exc:
        errors.append(f"Cannot scan bundle root: {exc}")

    board_dir = bundle_dir / "board"
    reports_dir = bundle_dir / "reports"
    target_dir = bundle_dir / "target"

    # 1. Verify the canonical board file set and rerun pinned kernel/DTB audits.
    try:
        _check_regular_files(board_dir, set(BOARD_NAMES))
        kernel_recheck = verify_kernel_inputs(board_dir, pin_spec=kernel_pin_spec)
        for name, record in man_board_files.items():
            actual = kernel_recheck["files"][name]
            for key in ("sha256", "size_bytes"):
                if record[key] != actual[key]:
                    raise BundleVerifyError(f"board/{name} {key} does not match manifest.json")
        result["board_verified"] = True
    except (BundleVerifyError, PathSafetyError, KernelVerifyError, OSError) as exc:
        errors.append(f"board/ verification error: {exc}")

    # 2. Verify target/ strictly read-only via frico_target.verify_staged_target
    try:
        target_check = target_verifier.verify_staged_target(target_dir, validate_xr=validate_xr)
        if not target_check.get("verified"):
            raise BundleVerifyError("; ".join(target_check["errors"]))
        man_target = manifest["target"]
        for key in ("manifest_sha256", "overlay_tree_sha256"):
            if target_check.get(key) != man_target[key]:
                raise BundleVerifyError(f"target/ {key} does not match bundle manifest.json")
        tgt_man, _ = _read_json_nofollow(target_dir / "manifest.json", "target/manifest.json")
        if bool(tgt_man.get("include_standalone_session", False)) != man_target["include_standalone_session"]:
            raise BundleVerifyError(
                "target/manifest.json include_standalone_session does not match bundle manifest.json"
            )
        result["target_verified"] = True
    except Exception as exc:
        errors.append(f"target/ verification error: {exc}")

    # 2b. Verify opt-in standalone session power/thermal prerequisites if declared
    man_ss = manifest["standalone_session"]
    if man_ss is not None:
        result["standalone_session_verified"] = False
        try:
            if not result["board_verified"] or not result["target_verified"]:
                raise BundleVerifyError(
                    "Cannot verify standalone session without verified board/ and target/"
                )
            ss_recheck = evaluate_standalone_session_prerequisites(
                board_dir / "config",
                board_dir / "sm8250-pico4-phoenix.dtb",
                target_dir,
                verify_pins=verify_integration_pins,
            )
            if not ss_recheck.get("passed"):
                raise BundleVerifyError("; ".join(ss_recheck.get("blocking_reasons", [])))
            result["standalone_session_verified"] = True
        except Exception as exc:
            errors.append(f"standalone_session verification error: {exc}")

    # 3. Verify optional manager-profile/ overlay if present or declared
    man_mgr = manifest["manager_profile"]
    mgr_dir = bundle_dir / "manager-profile"
    if man_mgr is None:
        if os.path.lexists(mgr_dir):
            errors.append("Unexpected manager-profile/ not recorded in bundle manifest.json")
    else:
        result["manager_profile_verified"] = False
        try:
            if not result["board_verified"]:
                raise BundleVerifyError("Cannot verify manager profile without a verified board DTB")
            manager_check = _verify_manager_overlay(
                mgr_dir,
                dtb_path=board_dir / "sm8250-pico4-phoenix.dtb",
                expected_manifest_sha256=man_mgr["manifest_sha256"],
            )
            if not manager_check["verified"]:
                raise BundleVerifyError("; ".join(manager_check["errors"]))
            if manager_check["profile_sha256"] != man_mgr["profile_sha256"]:
                raise BundleVerifyError("Identity profile SHA-256 does not match bundle manifest.json")
            result["manager_profile_verified"] = True
        except Exception as exc:
            errors.append(f"manager-profile/ verification error: {exc}")

    # 3b. Verify optional wifi-overlay/ if present or declared
    man_wifi = manifest["wifi_overlay"]
    wifi_dir = bundle_dir / "wifi-overlay"
    if man_wifi is None:
        if os.path.lexists(wifi_dir):
            errors.append("Unexpected wifi-overlay/ not recorded in bundle manifest.json")
    else:
        result["wifi_overlay_verified"] = False
        try:
            if not result["board_verified"] or not result["target_verified"]:
                raise BundleVerifyError(
                    "Cannot verify wifi-overlay without verified board/ and target/"
                )
            wifi_check = verify_wifi_overlay(
                wifi_dir,
                config_path=board_dir / "config",
                dtb_path=board_dir / "sm8250-pico4-phoenix.dtb",
                target_overlay_dir=target_dir / "overlay",
                expected_manifest_sha256=man_wifi["manifest_sha256"],
                verify_pins=verify_integration_pins,
            )
            if not wifi_check["verified"]:
                raise BundleVerifyError("; ".join(wifi_check["errors"]))
            if wifi_check["dropin_sha256"] != man_wifi["dropin_sha256"]:
                raise BundleVerifyError("Wi-Fi drop-in SHA-256 does not match bundle manifest.json")
            result["wifi_overlay_verified"] = True
        except Exception as exc:
            errors.append(f"wifi-overlay/ verification error: {exc}")

    # 3c. Verify optional audio-overlay/ if present or declared
    man_audio = manifest["audio_overlay"]
    audio_dir = bundle_dir / "audio-overlay"
    if man_audio is None:
        if os.path.lexists(audio_dir):
            errors.append("Unexpected audio-overlay/ not recorded in bundle manifest.json")
    else:
        result["audio_overlay_verified"] = False
        try:
            if not result["target_verified"]:
                raise BundleVerifyError("Cannot verify audio-overlay without a verified target/")
            audio_check = verify_audio_overlay(
                audio_dir,
                target_dir=target_dir,
                expected_manifest_sha256=man_audio["manifest_sha256"],
                expected_plugin_sha256=man_audio["plugin_sha256"],
                require_pinned_plugin=verify_integration_pins,
            )
            if not audio_check["verified"]:
                raise BundleVerifyError("; ".join(audio_check["errors"]))
            result["audio_overlay_verified"] = True
        except Exception as exc:
            errors.append(f"audio-overlay/ verification error: {exc}")

    # 4. Verify recorded report digests
    try:
        _check_regular_files(reports_dir, set(expected_reports.values()))
        for rkey, name in expected_reports.items():
            rmeta = manifest["reports"][rkey]
            r_sha, r_size = sys_integrity.sha256_file_bounded(
                reports_dir / name, max_bytes=MAX_JSON_READ_BYTES, follow_symlinks=False
            )
            if r_sha != rmeta["sha256"] or r_size != rmeta["size_bytes"]:
                errors.append(f"Report reports/{name} digest/size mismatch")
    except Exception as exc:
        errors.append(f"reports/ verification error: {exc}")

    # 5. Verify optional combined rootfs ext4 strictly read-only via frico_system
    man_rootfs = manifest["combined_rootfs"]
    rootfs_dir = bundle_dir / "rootfs"
    if man_rootfs is None:
        if os.path.lexists(rootfs_dir):
            errors.append("Unexpected rootfs/ not recorded in bundle manifest.json")
    else:
        result["combined_rootfs_verified"] = False
        try:
            ext4_path = bundle_dir / ROOTFS_IMAGE
            ext4_man_path = bundle_dir / ROOTFS_MANIFEST
            _check_regular_files(rootfs_dir, {ext4_path.name, ext4_man_path.name})
            ext4_man, ext4_man_sha = _read_json_nofollow(ext4_man_path, "ext4 manifest")
            if (ext4_man_sha != man_rootfs["manifest_sha256"]
                    or ext4_man_path.lstat().st_size != man_rootfs["manifest_size_bytes"]):
                raise BundleVerifyError("Combined rootfs ext4 manifest digest/size mismatch")
            image_record = ext4_man.get("image")
            if not isinstance(image_record, dict) or image_record.get("tree_sha256") != man_rootfs["tree_sha256"]:
                raise BundleVerifyError("Combined rootfs tree SHA-256 does not match its ext4 manifest")
            ext4_sha, ext4_size = sys_integrity.sha256_file_bounded(
                ext4_path, max_bytes=2 * 1024 * 1024 * 1024, follow_symlinks=False
            )
            if ext4_sha != man_rootfs["sha256"] or ext4_size != man_rootfs["size_bytes"]:
                raise BundleVerifyError("Combined rootfs ext4 image SHA-256/size mismatch")
            rootfs_check = sys_ext4.verify_ext4_image(
                ext4_path, manifest=ext4_man, check_all_bytes=True
            )
            if not rootfs_check.get("verified"):
                raise BundleVerifyError("; ".join(rootfs_check["errors"]))
            result["combined_rootfs_verified"] = True
        except Exception as exc:
            errors.append(f"Combined rootfs verification error: {exc}")

    result["verified"] = not errors
    return result
