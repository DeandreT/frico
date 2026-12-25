# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Stage and independently verify the identity-only manager overlay."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
from typing import Any

from ._bundle_files import BundleBuildError, BundleVerifyError, read_pinned_manifest
from ._imports import import_frico_steamframe, import_frico_system
from ._materialized import read_admitted_bytes
from .safety import (
    assert_private_dir_mode,
    create_private_bundle_root,
    write_confined_new_file,
)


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
    if (
        not parsed.get("valid_schema")
        or not parsed.get("identity_only")
        or parsed.get("tuning_sections")
    ):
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
    dir_flags = (
        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    )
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
    expected_manifest_sha256: str,
) -> dict[str, Any]:
    """Strictly read-only verification of ``<OUT>/manager-profile/``."""
    _, _, sf_manager = import_frico_steamframe()
    _, _, sys_integrity, _ = import_frico_system()
    errors: list[str] = []

    errors.extend(assert_private_dir_mode(manager_dir, "manager-profile dir"))
    manifest_path = manager_dir / "manifest.json"
    overlay_dir = manager_dir / "overlay"
    if os.path.islink(overlay_dir) or not overlay_dir.is_dir():
        raise BundleVerifyError(
            f"Missing or invalid manager-profile/overlay/ directory: {overlay_dir}"
        )

    pinned = read_pinned_manifest(
        manifest_path,
        "manager-profile/manifest.json",
        expected_manifest_sha256,
        allow_large=True,
    )
    manifest, actual_man_sha = pinned.document, pinned.sha256
    if not pinned.matched:
        errors.append(
            f"manager-profile/manifest.json SHA-256 mismatch: expected {expected_manifest_sha256}, got {actual_man_sha}"
        )

    staged = manifest.get("staged_files")
    if (
        not isinstance(staged, list)
        or len(staged) != 1
        or not isinstance(staged[0], dict)
    ):
        errors.append(
            "manager-profile/manifest.json must list exactly 1 staged identity profile"
        )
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
                errors.append(
                    f"Disallowed non-regular/symlink entry in manager-profile/overlay/: /{rel}"
                )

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
            errors.append(
                f"manager-profile file mode mismatch: expected 0644, got {actual_mode}"
            )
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
        if not errors:
            txt = read_admitted_bytes(
                prof_path,
                (actual_sha, actual_size),
                max_bytes=256 * 1024,
                label="manager-profile",
            ).decode("utf-8")
            parsed = sf_manager.validate_device_config_toml(f"/{expected_rel}", txt)
            if not parsed.get("valid_schema") or not parsed.get("identity_only"):
                errors.append(
                    f"manager-profile failed identity-only schema validation: {parsed.get('schema_errors')}"
                )
            else:
                eval_res = sf_manager.evaluate_profiles_against_dtb(
                    dtb_path, profiles=[parsed]
                )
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
        "manifest": manifest,
        "errors": errors,
    }
