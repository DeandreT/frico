# SPDX-License-Identifier: MIT
"""Verified, strictly scoped private host backup for standard PICO 4 shared owner files.

Scope boundaries:
- Backs up ONLY regular files inside a conservative, fixed allowlist of standard
  shared-media, PICO screenshot/recording, document, and download folders.
- NEVER performs raw partition dumps, `adb backup`, app-private directory reads
  (`Android/data`, `Android/obb`, `/data/data`), key/calibration/settings extraction,
  or writes/restores onto a headset.
- Reuses Frico's local-only ADB validation, explicit single physical USB selection,
  strict standard PICO 4 identity verification (before any storage query), and
  privacy redaction.
- Requires a brand-new exclusive private host destination (`0700`/`0600`) outside
  the Frico repository, writes a private SHA-256 manifest, and never claims success
  without full independent readback verification.
- Offline restore/export writes ONLY to a different fresh private host directory for
  subsequent owner-controlled transfer.
"""

from __future__ import annotations

from collections.abc import Callable
from contextlib import AbstractContextManager
from datetime import datetime, timezone
from functools import partial
import json
import os
from pathlib import Path
import shutil
from typing import Any, Final, TypeVar

from ._backup_adb import (
    _REMOTE_INVENTORY_SCRIPT,
    _parse_remote_inventory,
    _pull_remote_file_bounded,
    _run_bounded_adb_inventory,
    _verify_pico4_usb_device,
)
from ._backup_author import offline_author, offline_inventory
from ._backup_engine import ArchiveKind
from ._backup_engine import verify_archive as _verify_archive_with_engine
from ._backup_engine import verify_archive_at as _verify_archive_at
from ._backup_engine import verify_export_readback_at as _verify_export_readback_at
from ._backup_files import (
    _copy_verified_payload,
    _create_exclusive_private_dest,
    _ensure_confined_subdirs,
    _move_staged_file_exclusively,
    _output_still_bound,
    _remove_confined_tree,
    _remove_pinned_output,
    _same_directory,
    _validate_new_dest_readonly,
    _write_confined_new_bytes,
)
from ._backup_manifest import (
    _load_and_validate_manifest_from_fd,
    _load_and_validate_snapshot_manifest_from_fd,
    _PinnedArchive,
    _verify_archive_dir,
    _verify_payload_tree_against_entries,
    validate_snapshot_relpath,
)
from ._backup_policy import (
    ALLOWED_SHARED_FOLDERS,
    BACKUP_MANIFEST_SCHEMA_VERSION,
    BACKUP_REPORT_SCHEMA_VERSION,
    MANIFEST_FILENAME,
    MIN_DISK_HEADROOM_BYTES,
    PAYLOAD_DIRNAME,
    REMOTE_STORAGE_ROOT,
    SNAPSHOT_MANIFEST_FILENAME,
    SNAPSHOT_MANIFEST_SCHEMA_VERSION,
    SNAPSHOT_REPORT_SCHEMA_VERSION,
    SNAPSHOT_SOURCE_DIGEST_CHANGED,
    SNAPSHOT_SOURCE_DIGEST_MATCHED,
    STAGING_DIRNAME,
    _assert_allowed_host_location,
    _assert_no_private_leak,
    _assert_non_overlapping,
    _dir_open_flags,
    _summarize_by_folder,
    _validate_basic_host_path,
    _walk_confined_dir_fd,
    validate_allowlisted_relpath,
)
from .adb import SafetyStopError

__all__ = [
    "ALLOWED_SHARED_FOLDERS",
    "BACKUP_MANIFEST_SCHEMA_VERSION",
    "BACKUP_REPORT_SCHEMA_VERSION",
    "MANIFEST_FILENAME",
    "MAX_INVENTORY_BYTES",
    "PAYLOAD_DIRNAME",
    "REMOTE_STORAGE_ROOT",
    "SNAPSHOT_MANIFEST_FILENAME",
    "SNAPSHOT_MANIFEST_SCHEMA_VERSION",
    "SNAPSHOT_REPORT_SCHEMA_VERSION",
    "SNAPSHOT_SOURCE_DIGEST_CHANGED",
    "SNAPSHOT_SOURCE_DIGEST_MATCHED",
    "_REMOTE_INVENTORY_SCRIPT",
    "_parse_remote_inventory",
    "backup_coverage_statement",
    "create_backup",
    "export_backup",
    "export_shared_snapshot",
    "plan_backup",
    "validate_allowlisted_relpath",
    "validate_snapshot_relpath",
    "verify_backup",
    "verify_shared_snapshot",
]

MAX_INVENTORY_BYTES: Final[int] = 16 * 1024 * 1024


def backup_coverage_statement() -> dict[str, Any]:
    """Return a fresh copy of Frico's explicit partial-coverage boundary declaration."""
    return {
        "scope": "partial_owner_shared_files_only",
        "included_folders": list(ALLOWED_SHARED_FOLDERS),
        "included_categories": [
            "Standard Android shared media folders (DCIM, Pictures including Pictures/Screenshots, Movies, Music, Recordings)",
            "Standard document and download folders (Documents, Download, and PICO-documented lowercase download)",
        ],
        "excluded_categories": [
            "Non-standard or vendor-specific folders outside the fixed allowlist (PICO docs do not guarantee a fixed PICO-specific screenshots/recordings folder layout)",
            "Full PICO OS system/vendor/boot partitions or raw block dumps",
            "App installations, APKs, and app-private saves or data (Android/data, Android/obb, /data/data)",
            "Device settings, accounts, Wi-Fi credentials, keys, and sensor/factory calibration",
            "Stock PICO OS recovery or rollback images",
        ],
        "fixed_pico_media_layout_guaranteed": False,
        "full_os_backup": False,
        "app_save_backup": False,
        "supports_stock_os_rollback": False,
        "implies_install_readiness": False,
        "restore_method": "offline_host_export_only_for_owner_controlled_transfer",
    }


BACKUP_COVERAGE_STATEMENT: Final[dict[str, Any]] = backup_coverage_statement()


def _get_free_bytes(path: Path | int) -> int:
    if isinstance(path, int):
        volume = os.fstatvfs(path)
        return volume.f_bavail * volume.f_frsize
    return int(shutil.disk_usage(path).free)


def _check_disk_space(
    parent_dir: Path | int,
    *,
    payload_bytes: int,
    staging_extra_bytes: int = 0,
    reserve_bytes: int = MIN_DISK_HEADROOM_BYTES,
) -> dict[str, int | bool]:
    required_bytes = payload_bytes + staging_extra_bytes + reserve_bytes
    try:
        available_bytes = _get_free_bytes(parent_dir)
    except OSError as exc:
        raise SafetyStopError(
            code="DISK_SPACE_CHECK_FAILED",
            reason="Unable to inspect free disk space on the destination filesystem.",
            remediation="Verify the destination volume is mounted and accessible before retrying.",
        ) from exc

    return {
        "available_bytes": available_bytes,
        "required_bytes": required_bytes,
        "reserve_bytes": reserve_bytes,
        "sufficient": available_bytes >= required_bytes,
    }


def _require_sufficient_disk_space(
    parent_dir: Path | int,
    *,
    payload_bytes: int,
    staging_extra_bytes: int = 0,
) -> dict[str, int | bool]:
    check = _check_disk_space(
        parent_dir,
        payload_bytes=payload_bytes,
        staging_extra_bytes=staging_extra_bytes,
    )
    if not check["sufficient"]:
        raise SafetyStopError(
            code="INSUFFICIENT_DISK_SPACE",
            reason=(
                f"Destination volume has insufficient free space "
                f"({check['available_bytes']} bytes free, need at least {check['required_bytes']} bytes "
                f"including safety headroom)."
            ),
            remediation="Free space on the destination volume or choose another private volume with enough capacity.",
            details={
                "available_bytes": check["available_bytes"],
                "required_bytes": check["required_bytes"],
                "reserve_bytes": check["reserve_bytes"],
            },
        )
    return check


def _validate_source_args(
    *,
    usb: bool,
    serial: str | None,
    from_export: str | Path | None,
    adb_bin: str | None,
) -> str:
    chosen = int(bool(usb)) + int(serial is not None) + int(from_export is not None)
    if chosen == 0:
        raise SafetyStopError(
            code="MISSING_TARGET_SELECTOR",
            reason="Explicit source selection is required (`--usb`, `--serial`, or `--from-export`).",
            remediation="Pass `--usb` for one connected PICO 4, `--serial <USB_SERIAL>`, or `--from-export <DIR>`.",
        )
    if chosen > 1:
        raise SafetyStopError(
            code="CONFLICTING_TARGET_SELECTORS",
            reason="Specify exactly one source selector (`--usb`, `--serial`, or `--from-export`).",
            remediation="Provide only one source option and retry.",
        )
    if from_export is not None:
        if adb_bin is not None:
            raise SafetyStopError(
                code="CONFLICTING_TARGET_SELECTORS",
                reason="`--adb-bin` cannot be combined with `--from-export` offline mode.",
                remediation="Omit `--adb-bin` when backing up an offline exported directory.",
            )
        return "offline_export_dir"
    return "usb_pico4_adb"


def _offline_source(source: str | Path) -> Path:
    path = _validate_basic_host_path(source, "export source")
    _assert_allowed_host_location(path, "export source")
    return path


def _offline_destination(dest: str | Path, source: Path) -> tuple[Path, int, str]:
    try:
        return _validate_new_dest_readonly(
            dest, forbidden_overlaps=((source, "export source"),)
        )
    except OSError:
        raise SafetyStopError(
            code="UNSAFE_PATH",
            reason="The offline backup destination could not be inspected safely.",
            remediation="Provide a new name under an accessible private destination parent.",
        ) from None


def plan_backup(
    *,
    usb: bool = False,
    serial: str | None = None,
    from_export: str | Path | None = None,
    dest: str | Path | None = None,
    adb_bin: str | None = None,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Read-only dry-run inventory and preflight for a partial PICO 4 owner shared-file backup."""
    source_kind = _validate_source_args(
        usb=usb,
        serial=serial,
        from_export=from_export,
        adb_bin=adb_bin,
    )

    raw_serial: str | None = None
    src_abs: Path | None = None
    identity_summary: dict[str, Any] | None = None
    relpaths: list[str] = []
    staging_extra = 0

    if source_kind == "usb_pico4_adb":
        client, validated_serial, verdict = _verify_pico4_usb_device(
            usb=usb,
            serial=serial,
            adb_bin=adb_bin,
            timeout=timeout,
        )
        raw_serial = validated_serial
        identity_summary = {
            "status": verdict.status,
            "matched_signals": list(verdict.matched_signals),
        }
        raw_inventory = _run_bounded_adb_inventory(
            client, validated_serial, max_inventory_bytes=MAX_INVENTORY_BYTES
        )
        planned, excluded_top_level, unreadable_count = _parse_remote_inventory(
            raw_inventory
        )
        file_count = len(planned)
        total_bytes = sum(item.size for item in planned)
        staging_extra = max((item.size for item in planned), default=0)
        folder_summary = _summarize_by_folder(
            (item.relpath, item.size) for item in planned
        )
        relpaths = [item.relpath for item in planned]
    else:
        assert from_export is not None
        src_abs = _offline_source(from_export)
        inventory = offline_inventory(src_abs)
        file_count, total_bytes = inventory.file_count, inventory.total_bytes
        folder_summary = inventory.folders
        excluded_top_level = inventory.excluded_top_level_count
        unreadable_count = inventory.unreadable_count

    dest_preflight: dict[str, Any] | None = None
    dest_abs: Path | None = None
    if dest is not None:
        dest_abs, parent_fd, _leaf = (
            _validate_new_dest_readonly(dest)
            if src_abs is None
            else _offline_destination(dest, src_abs)
        )
        try:
            space = _check_disk_space(
                parent_fd if src_abs is not None else dest_abs.parent,
                payload_bytes=total_bytes,
                staging_extra_bytes=staging_extra,
            )
        finally:
            os.close(parent_fd)
        dest_preflight = {
            "path_confined": True,
            "parent_private": True,
            "destination_is_new": True,
            "disk_space_sufficient": bool(space["sufficient"]),
            "available_bytes": space["available_bytes"],
            "required_bytes": space["required_bytes"],
            "reserve_bytes": space["reserve_bytes"],
        }

    warnings: list[str] = []
    if file_count == 0:
        warnings.append(
            "Selection is empty: no readable regular files were found in the fixed allowlisted shared folders. "
            "`frico backup create` will refuse to claim a verified backup on an empty selection."
        )
    if unreadable_count > 0:
        warnings.append(
            f"Encountered {unreadable_count} unreadable path(s) inside allowlisted folders; "
            "`frico backup create` will stop rather than silently skipping unreadable data."
        )
    if excluded_top_level > 0:
        warnings.append(
            f"Excluded {excluded_top_level} top-level entry/entries outside the fixed shared-folder allowlist."
        )
    if dest_preflight is not None and not dest_preflight["disk_space_sufficient"]:
        warnings.append(
            "Destination volume does not currently have enough free space for this backup."
        )

    ready_for_backup = (
        file_count > 0
        and unreadable_count == 0
        and (dest_preflight is None or bool(dest_preflight["disk_space_sufficient"]))
    )

    result: dict[str, Any] = {
        "schema_version": BACKUP_REPORT_SCHEMA_VERSION,
        "operation": "plan",
        "dry_run": True,
        "source_kind": source_kind,
        "target_selection": (
            "explicit_usb_verified_redacted"
            if source_kind == "usb_pico4_adb"
            else "offline_export_dir_redacted"
        ),
        "target_identity": identity_summary,
        "selection_status": "empty" if file_count == 0 else "non_empty",
        "ready_for_backup": ready_for_backup,
        "file_count": file_count,
        "total_bytes": total_bytes,
        "folder_summary": folder_summary,
        "excluded_top_level_count": excluded_top_level,
        "unreadable_count": unreadable_count,
        "destination_preflight": dest_preflight,
        "coverage": backup_coverage_statement(),
        "implies_install_readiness": False,
        "warnings": warnings,
        "privacy_guarantees": {
            "serial_emitted": False,
            "raw_paths_emitted": False,
            "private_filenames_emitted": False,
            "device_write_attempted": False,
        },
    }

    _assert_no_private_leak(
        result,
        raw_serial=raw_serial,
        raw_paths=(from_export, dest, adb_bin, src_abs, dest_abs),
        relpaths=relpaths,
    )
    return result


def _require_create_selection(count: int, unreadable_count: int) -> None:
    if unreadable_count > 0:
        raise SafetyStopError(
            code="SOURCE_UNREADABLE",
            reason=(
                f"Encountered {unreadable_count} unreadable path(s) inside allowlisted shared folders; "
                "refusing to silently skip unreadable files or claim a complete backup."
            ),
            remediation="Verify permissions/unlock state for allowlisted folders and rerun `frico backup plan`.",
            details={"unreadable_count": unreadable_count},
        )

    if count == 0:
        raise SafetyStopError(
            code="EMPTY_BACKUP_SELECTION",
            reason=(
                "No regular files were found in Frico's allowlisted shared folders; "
                "refusing to create or claim an empty verified backup."
            ),
            remediation=(
                "Verify shared storage is unlocked/populated (or check the offline export layout) "
                "and run `frico backup plan` first."
            ),
        )


def _create_report(
    source_kind: str,
    identity: dict[str, Any] | None,
    entries: list[dict[str, Any]],
    excluded_top_level: int,
) -> dict[str, Any]:
    return {
        "schema_version": BACKUP_REPORT_SCHEMA_VERSION,
        "operation": "create",
        "verified": True,
        "readback_verified": True,
        "source_kind": source_kind,
        "target_identity": identity,
        "file_count": len(entries),
        "total_bytes": sum(int(e["size"]) for e in entries),
        "folder_summary": _summarize_by_folder(
            (e["relpath"], int(e["size"])) for e in entries
        ),
        "excluded_top_level_count": excluded_top_level,
        "unreadable_count": 0,
        "destination_permissions": "0700",
        "manifest_permissions": "0600",
        "coverage": backup_coverage_statement(),
        "implies_install_readiness": False,
        "privacy_guarantees": {
            "serial_emitted": False,
            "raw_paths_emitted": False,
            "private_filenames_emitted": False,
            "manifest_kept_private": True,
            "device_write_attempted": False,
        },
    }


def _create_offline_backup(source: str | Path, dest: str | Path) -> dict[str, Any]:
    src_abs = _offline_source(source)
    owned: tuple[Path, int, int, str] | None = None
    committed = False
    try:
        with offline_author(src_abs) as author:
            inventory = author.inventory
            _require_create_selection(inventory.file_count, inventory.unreadable_count)
            preflight = _offline_destination(dest, src_abs)
            try:
                _require_sufficient_disk_space(
                    preflight[1], payload_bytes=inventory.total_bytes
                )
            except BaseException:
                os.close(preflight[1])
                raise
            owned = _create_exclusive_private_dest(dest, preflight=preflight)
            dest_abs, parent_fd, root_fd, leaf = owned
            created = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            manifest_digest = author.write(dest_abs, os.fstat(root_fd), created)

        with _verify_backup_internal(
            dest_abs, for_export=False, pinned_root_fd=root_fd
        ) as checked:
            result = _create_report(
                "offline_export_dir",
                None,
                checked.entries,
                inventory.excluded_top_level_count,
            )
            manifest = checked.metadata
            parent = _walk_confined_dir_fd(
                dest_abs.parent, "destination parent", require_private_leaf_parent=True
            )
            try:
                bound = _same_directory(
                    os.fstat(parent_fd), os.fstat(parent)
                ) and _output_still_bound(parent, leaf, root_fd)
            finally:
                os.close(parent)
            if (
                not bound
                or checked.manifest_digest != manifest_digest
                or manifest.get("source_kind") != "offline_export_dir"
                or "target_identity" not in manifest
                or manifest["target_identity"] is not None
                or manifest.get("created_utc") != created
                or manifest.get("coverage") != backup_coverage_statement()
                or result["file_count"] != inventory.file_count
                or result["total_bytes"] != inventory.total_bytes
                or result["folder_summary"] != inventory.folders
            ):
                raise SafetyStopError(
                    code="BACKUP_TAMPER_DETECTED",
                    reason="Independent readback did not match the offline backup authoring result.",
                    remediation="Inspect destination storage and retry into a new private directory.",
                )
            paths = (source, dest, src_abs, dest_abs)
            _assert_no_private_leak(manifest, raw_paths=paths)
            _assert_no_private_leak(
                result,
                raw_paths=paths,
                relpaths=(e["relpath"] for e in checked.entries),
            )
            os.fsync(parent_fd)
        committed = True
        return result
    except OSError:
        raise SafetyStopError(
            code="DESTINATION_WRITE_FAILED",
            reason="An offline backup filesystem operation could not complete safely.",
            remediation="Check the destination filesystem and retry into a new private directory.",
        ) from None
    finally:
        if owned is not None:
            _, parent_fd, root_fd, leaf = owned
            if not committed:
                _remove_pinned_output(parent_fd, leaf, root_fd)
            os.close(root_fd)
            os.close(parent_fd)


def create_backup(
    *,
    dest: str | Path,
    usb: bool = False,
    serial: str | None = None,
    from_export: str | Path | None = None,
    adb_bin: str | None = None,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Create a fresh, exclusive, private verified backup and confirm via independent readback."""
    source_kind = _validate_source_args(
        usb=usb, serial=serial, from_export=from_export, adb_bin=adb_bin
    )
    if from_export is not None:
        return _create_offline_backup(from_export, dest)
    client, raw_serial, verdict = _verify_pico4_usb_device(
        usb=usb,
        serial=serial,
        adb_bin=adb_bin,
        timeout=timeout,
    )
    identity_summary = {
        "status": verdict.status,
        "matched_signals": list(verdict.matched_signals),
    }
    planned, excluded_top_level, unreadable_count = _parse_remote_inventory(
        _run_bounded_adb_inventory(
            client, raw_serial, max_inventory_bytes=MAX_INVENTORY_BYTES
        )
    )
    _require_create_selection(len(planned), unreadable_count)
    total_bytes = sum(item.size for item in planned)
    max_file_size = max(item.size for item in planned)

    # Preflight destination and free space BEFORE creating any directory.
    dest_abs_check, check_parent_fd, _ = _validate_new_dest_readonly(
        dest,
        label="destination",
    )
    os.close(check_parent_fd)
    _require_sufficient_disk_space(
        dest_abs_check.parent,
        payload_bytes=total_bytes,
        staging_extra_bytes=max_file_size,
    )

    dest_abs, parent_fd, root_fd, leaf = _create_exclusive_private_dest(
        dest,
        label="destination",
    )
    cleanup_needed = True
    manifest_entries: list[dict[str, Any]] = []

    try:
        os.mkdir(PAYLOAD_DIRNAME, 0o700, dir_fd=root_fd)
        payload_fd = os.open(PAYLOAD_DIRNAME, _dir_open_flags(), dir_fd=root_fd)
        try:
            os.fchmod(payload_fd, 0o700)

            os.mkdir(STAGING_DIRNAME, 0o700, dir_fd=root_fd)
            stage_fd = os.open(STAGING_DIRNAME, _dir_open_flags(), dir_fd=root_fd)
            stage_path = dest_abs / STAGING_DIRNAME
            try:
                os.fchmod(stage_fd, 0o700)
                for idx, item in enumerate(planned):
                    stage_name = f"pull-{idx}.part"
                    actual_size, sha256_hex = _pull_remote_file_bounded(
                        client,
                        raw_serial,
                        relpath=item.relpath,
                        expected_size=item.size,
                        stage_dir_fd=stage_fd,
                        stage_dir_path=stage_path,
                        stage_name=stage_name,
                    )
                    parts = item.relpath.split("/")
                    target_dir_fd = _ensure_confined_subdirs(payload_fd, parts[:-1])
                    try:
                        _move_staged_file_exclusively(
                            stage_dir_fd=stage_fd,
                            stage_name=stage_name,
                            target_dir_fd=target_dir_fd,
                            target_name=parts[-1],
                            expected_size=actual_size,
                        )
                    finally:
                        os.close(target_dir_fd)
                    manifest_entries.append(
                        {
                            "relpath": item.relpath,
                            "size": actual_size,
                            "sha256": sha256_hex,
                        }
                    )
            finally:
                os.close(stage_fd)
                _remove_confined_tree(root_fd, STAGING_DIRNAME)

            # Post-pull remote consistency check (zero filename interpolation).
            post_planned, _post_excluded, post_unreadable = _parse_remote_inventory(
                _run_bounded_adb_inventory(
                    client, raw_serial, max_inventory_bytes=MAX_INVENTORY_BYTES
                )
            )
            if post_unreadable > 0:
                raise SafetyStopError(
                    code="SOURCE_UNREADABLE",
                    reason="Allowlisted shared storage became unreadable during backup; aborting.",
                    remediation="Keep the headset unlocked and idle during backup and retry.",
                    details={"unreadable_count": post_unreadable},
                )
            pre_sig = [(p.relpath, p.size, p.mtime) for p in planned]
            post_sig = [(p.relpath, p.size, p.mtime) for p in post_planned]
            if pre_sig != post_sig:
                raise SafetyStopError(
                    code="SOURCE_MODIFIED_DURING_BACKUP",
                    reason=(
                        "Shared storage changed on the headset while backup was in progress; "
                        "refusing to certify a potentially inconsistent snapshot."
                    ),
                    remediation="Keep the headset idle while backing up and retry into a new destination.",
                )
        finally:
            os.close(payload_fd)

        manifest_entries.sort(key=lambda entry: entry["relpath"])
        manifest: dict[str, Any] = {
            "schema_version": BACKUP_MANIFEST_SCHEMA_VERSION,
            "created_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "source_kind": source_kind,
            "target_identity": identity_summary,
            "payload_root": PAYLOAD_DIRNAME,
            "file_count": len(manifest_entries),
            "total_bytes": sum(int(entry["size"]) for entry in manifest_entries),
            "coverage": backup_coverage_statement(),
            "files": manifest_entries,
        }
        # Manifest itself must never contain raw device serials or host absolute paths.
        _assert_no_private_leak(
            manifest,
            raw_serial=raw_serial,
            raw_paths=(from_export, dest, adb_bin, dest_abs),
        )
        manifest_bytes = (
            json.dumps(manifest, indent=2, sort_keys=False) + "\n"
        ).encode("utf-8")
        _write_confined_new_bytes(root_fd, MANIFEST_FILENAME, manifest_bytes)
        os.fsync(root_fd)

        # Mandatory full independent readback verification before declaring success.
        os.close(root_fd)
        root_fd = -1
        with _verify_backup_internal(dest_abs, for_export=False) as checked_archive:
            result = _create_report(
                source_kind,
                identity_summary,
                checked_archive.entries,
                excluded_top_level,
            )

        _assert_no_private_leak(
            result,
            raw_serial=raw_serial,
            raw_paths=(from_export, dest, adb_bin, dest_abs),
            relpaths=(item.relpath for item in planned),
        )
        cleanup_needed = False
        return result
    finally:
        if root_fd >= 0:
            try:
                os.close(root_fd)
            except OSError:
                pass
        if cleanup_needed:
            _remove_confined_tree(parent_fd, leaf)
        try:
            os.close(parent_fd)
        except OSError:
            pass


_ArchiveMeta = TypeVar("_ArchiveMeta")


def _verify_backup_internal(
    backup_dir: str | Path,
    *,
    for_export: bool = True,
    pinned_root_fd: int | None = None,
) -> AbstractContextManager[_PinnedArchive[dict[str, Any]]]:
    """Verify a backup for descriptor-owned local readback or export."""
    return _verify_archive_dir(
        backup_dir,
        kind="backup",
        manifest_filename=MANIFEST_FILENAME,
        code_prefix="BACKUP",
        load_manifest_fn=_load_and_validate_manifest_from_fd,
        verify_tree=_verify_payload_tree_against_entries,
        verify_pinned=partial(_verify_archive_at, "backup") if for_export else None,
        pinned_root_fd=pinned_root_fd,
    )


def verify_backup(backup_dir: str | Path) -> dict[str, Any]:
    """Offline, strictly read-only verification of a private Frico backup directory."""
    abs_dir = _validate_basic_host_path(backup_dir, "backup directory")
    _assert_allowed_host_location(abs_dir, "backup directory")
    report = _verify_archive_with_engine(abs_dir, "backup")

    result: dict[str, Any] = {
        "schema_version": BACKUP_REPORT_SCHEMA_VERSION,
        "operation": "verify",
        "verified": True,
        "source_kind": report.source_kind,
        "target_identity": report.target_identity,
        "file_count": report.file_count,
        "total_bytes": report.total_bytes,
        "folder_summary": report.folders,
        "checks": {
            "missing_count": 0,
            "unexpected_count": 0,
            "size_mismatch_count": 0,
            "hash_mismatch_count": 0,
            "unsafe_entry_count": 0,
            "permission_issue_count": 0,
        },
        "coverage": backup_coverage_statement(),
        "implies_install_readiness": False,
        "privacy_guarantees": {
            "serial_emitted": False,
            "raw_paths_emitted": False,
            "private_filenames_emitted": False,
            "device_write_attempted": False,
        },
    }
    _assert_no_private_leak(
        result,
        raw_paths=(backup_dir, abs_dir),
    )
    return result


def _run_offline_export_transaction(
    source_dir: str | Path,
    *,
    dest: str | Path,
    kind: ArchiveKind,
    code_prefix: str,
    verify_source_fn: Callable[
        [Path], AbstractContextManager[_PinnedArchive[_ArchiveMeta]]
    ],
    build_report_fn: Callable[
        [Path, Path, _ArchiveMeta, list[dict[str, Any]], dict[str, int]], dict[str, Any]
    ],
) -> dict[str, Any]:
    """Shared offline host-only export transaction with exclusive create, readback, and late-error cleanup."""
    src_label = f"{kind} directory"
    abs_source = _validate_basic_host_path(source_dir, src_label)
    abs_dest_pre = _validate_basic_host_path(dest, "export destination")
    _assert_allowed_host_location(abs_source, src_label)
    _assert_allowed_host_location(abs_dest_pre, "export destination")
    _assert_non_overlapping(abs_dest_pre, "export destination", abs_source, src_label)

    with verify_source_fn(abs_source) as archive:
        entries = archive.entries
        total_bytes = sum(int(e["size"]) for e in entries)
        preflight = _validate_new_dest_readonly(
            dest,
            label="export destination",
            forbidden_overlaps=((archive.path, src_label),),
        )
        try:
            parent = os.fstat(preflight[1])
            source_payload = os.fstat(archive.payload_fd)
            if any(
                _same_directory(info, parent)
                for info in (os.fstat(archive.root_fd), source_payload)
            ):
                raise SafetyStopError(
                    code="OVERLAPPING_PATHS",
                    reason="The export parent aliases the source archive or payload.",
                    remediation="Use a separate private export directory.",
                )
            _require_sufficient_disk_space(preflight[1], payload_bytes=total_bytes)
        except BaseException:
            os.close(preflight[1])
            raise

        dest_abs, parent_fd, root_fd, leaf = _create_exclusive_private_dest(
            dest,
            label="export destination",
            preflight=preflight,
        )
        cleanup_needed = True
        try:
            _copy_verified_payload(
                archive.payload_fd, root_fd, entries, kind, code_prefix
            )
            os.fsync(root_fd)
            tree_counts = _verify_export_readback_at(
                kind,
                archive.root_fd,
                root_fd,
                (source_payload.st_dev, source_payload.st_ino),
                archive.manifest_digest,
            )
            if (tree_counts["verified_files"], tree_counts["verified_bytes"]) != (
                len(entries),
                total_bytes,
            ):
                raise SafetyStopError(
                    code="EXPORT_VERIFICATION_FAILED",
                    reason=f"Independent readback returned inconsistent totals for the exported {kind}.",
                    remediation="Verify destination storage health and retry export into a new directory.",
                )
            result = build_report_fn(
                archive.path, dest_abs, archive.metadata, entries, tree_counts
            )
            if not _output_still_bound(parent_fd, leaf, root_fd):
                raise SafetyStopError(
                    code="EXPORT_VERIFICATION_FAILED",
                    reason="The export destination changed before verified readback completed.",
                    remediation="Retry into a new private directory on a stable volume.",
                )
            cleanup_needed = False
            return result
        finally:
            try:
                if cleanup_needed:
                    _remove_pinned_output(parent_fd, leaf, root_fd)
            finally:
                try:
                    os.close(root_fd)
                finally:
                    os.close(parent_fd)


def export_backup(backup_dir: str | Path, *, dest: str | Path) -> dict[str, Any]:
    """Verify an existing private backup and export its files to a different fresh private host dir.

    Strictly host-to-host offline export for subsequent owner-controlled transfer;
    never communicates with or writes onto any device.
    """

    def _build_v1_export_report(
        verified_backup_abs: Path,
        dest_abs: Path,
        manifest: dict[str, Any],
        entries: list[dict[str, Any]],
        tree_counts: dict[str, int],
    ) -> dict[str, Any]:
        folder_summary = _summarize_by_folder(
            (e["relpath"], int(e["size"])) for e in entries
        )
        source_kind = manifest.get("source_kind")
        result: dict[str, Any] = {
            "schema_version": BACKUP_REPORT_SCHEMA_VERSION,
            "operation": "export",
            "verified": True,
            "readback_verified": True,
            "source_kind": source_kind
            if source_kind in ("offline_export_dir", "usb_pico4_adb")
            else None,
            "exported_files": tree_counts["verified_files"],
            "exported_bytes": tree_counts["verified_bytes"],
            "folder_summary": folder_summary,
            "destination_permissions": "0700",
            "file_permissions": "0600",
            "restore_method": "offline_host_export_only_for_owner_controlled_transfer",
            "device_write_attempted": False,
            "coverage": backup_coverage_statement(),
            "implies_install_readiness": False,
            "privacy_guarantees": {
                "serial_emitted": False,
                "raw_paths_emitted": False,
                "private_filenames_emitted": False,
                "device_write_attempted": False,
            },
        }
        _assert_no_private_leak(
            result,
            raw_paths=(backup_dir, dest, verified_backup_abs, dest_abs),
            relpaths=(e["relpath"] for e in entries),
        )
        return result

    return _run_offline_export_transaction(
        backup_dir,
        dest=dest,
        kind="backup",
        code_prefix="BACKUP",
        verify_source_fn=_verify_backup_internal,
        build_report_fn=_build_v1_export_report,
    )


def snapshot_coverage_statement() -> dict[str, Any]:
    """Return an explicit boundary declaration for an owner shared-storage snapshot."""
    return {
        "scope": "owner_shared_storage_snapshot_only",
        "source_root": REMOTE_STORAGE_ROOT,
        "is_frico_allowlist_backup": False,
        "full_os_or_internal_data_backup": False,
        "full_os_backup": False,
        "private_internal_app_save_backup": False,
        "supports_stock_os_rollback": False,
        "implies_install_readiness": False,
        "eligible_for_frico_assess_backup_gate": False,
        "restore_method": "offline_host_export_only_for_owner_controlled_transfer",
    }


def _verify_snapshot_internal(
    snapshot_dir: str | Path,
) -> AbstractContextManager[_PinnedArchive[dict[str, int]]]:
    """Verify a snapshot for descriptor-owned export."""
    return _verify_archive_dir(
        snapshot_dir,
        kind="snapshot",
        manifest_filename=SNAPSHOT_MANIFEST_FILENAME,
        code_prefix="SNAPSHOT",
        load_manifest_fn=_load_and_validate_snapshot_manifest_from_fd,
        verify_tree=_verify_payload_tree_against_entries,
        verify_pinned=partial(_verify_archive_at, "snapshot"),
    )


def _build_snapshot_warnings(source_digest_summary: dict[str, int]) -> list[str]:
    """Build fixed safe aggregate warnings from recorded capture-time source digest counts."""
    warnings: list[str] = []
    changed = source_digest_summary["changed_on_device_after_pull_count"]
    transient = source_digest_summary["transient_size_changed_count"]
    if changed > 0:
        warnings.append(
            f"Manifest recorded {changed} file(s) with source_digest_status='changed_on_device_after_pull' "
            "(source_sha256_verified=false); local snapshot files match the manifest SHA-256 digests, "
            "but those files changed on the device after pull."
        )
    if transient > 0:
        warnings.append(
            f"Manifest recorded {transient} file(s) with transient_size_changed=true during capture; "
            "verify point-in-time consistency even where post-pull digests matched."
        )
    return warnings


def _build_snapshot_report(
    *,
    operation: str,
    file_count: int,
    total_bytes: int,
    source_digest_summary: dict[str, int],
) -> dict[str, Any]:
    """Construct a fixed-schema aggregate snapshot report that is private by construction.

    Accepts only fixed operation tokens and integer aggregate counts — never host paths,
    relative filenames, folder names, or opaque manifest metadata.
    """
    if operation not in ("verify-snapshot", "export-snapshot"):
        raise ValueError(f"Unsupported snapshot report operation: {operation!r}")
    matched = int(source_digest_summary["matched_count"])
    changed = int(source_digest_summary["changed_on_device_after_pull_count"])
    transient = int(source_digest_summary["transient_size_changed_count"])
    count = int(file_count)
    nbytes = int(total_bytes)

    report: dict[str, Any] = {
        "schema_version": SNAPSHOT_REPORT_SCHEMA_VERSION,
        "manifest_schema_version": SNAPSHOT_MANIFEST_SCHEMA_VERSION,
        "operation": operation,
        "source_kind": "owner_shared_snapshot",
        "local_integrity_verified": True,
        "file_count": count,
        "total_bytes": nbytes,
    }
    if operation == "verify-snapshot":
        report["local_integrity"] = {
            "verified": True,
            "verified_files": count,
            "verified_bytes": nbytes,
            "checks": {
                "missing_count": 0,
                "unexpected_count": 0,
                "size_mismatch_count": 0,
                "hash_mismatch_count": 0,
                "unsafe_entry_count": 0,
                "permission_issue_count": 0,
            },
        }
    else:
        report["readback_verified"] = True
        report["exported_files"] = count
        report["exported_bytes"] = nbytes
        report["local_integrity"] = {
            "source_verified": True,
            "readback_verified": True,
            "exported_files": count,
            "exported_bytes": nbytes,
            "destination_permissions": "0700",
            "file_permissions": "0600",
        }
        report["destination_permissions"] = "0700"
        report["file_permissions"] = "0600"
        report["restore_method"] = (
            "offline_host_export_only_for_owner_controlled_transfer"
        )
        report["device_write_attempted"] = False

    report["recorded_source_digests"] = {
        "rechecked_against_device": False,
        "matched_count": matched,
        "changed_on_device_after_pull_count": changed,
        "transient_size_changed_count": transient,
        "all_source_digests_matched": changed == 0,
    }
    report["coverage"] = snapshot_coverage_statement()
    report["is_frico_allowlist_backup"] = False
    report["implies_install_readiness"] = False
    report["warnings"] = _build_snapshot_warnings(source_digest_summary)
    report["privacy_guarantees"] = {
        "serial_emitted": False,
        "raw_paths_emitted": False,
        "private_filenames_emitted": False,
        "opaque_metadata_emitted": False,
        "device_write_attempted": False,
        "adb_invoked": False,
    }
    return report


def verify_shared_snapshot(snapshot_dir: str | Path) -> dict[str, Any]:
    """Offline, strictly read-only verification of a private owner shared-storage snapshot."""
    abs_dir = _validate_basic_host_path(snapshot_dir, "snapshot directory")
    _assert_allowed_host_location(abs_dir, "snapshot directory")
    report = _verify_archive_with_engine(abs_dir, "snapshot")
    return _build_snapshot_report(
        operation="verify-snapshot",
        file_count=report.file_count,
        total_bytes=report.total_bytes,
        source_digest_summary=report.source_digest_summary,
    )


def export_shared_snapshot(
    snapshot_dir: str | Path, *, dest: str | Path
) -> dict[str, Any]:
    """Verify a private owner shared-storage snapshot and export its files to a fresh private host dir.

    Strictly offline host-to-host export for owner-controlled recovery; never invokes ADB,
    never modifies the source snapshot, and requires independent readback verification.
    """
    return _run_offline_export_transaction(
        snapshot_dir,
        dest=dest,
        kind="snapshot",
        code_prefix="SNAPSHOT",
        verify_source_fn=_verify_snapshot_internal,
        build_report_fn=lambda _src, _dst, source_digest_summary, _entries, tree_counts: (
            _build_snapshot_report(
                operation="export-snapshot",
                file_count=tree_counts["verified_files"],
                total_bytes=tree_counts["verified_bytes"],
                source_digest_summary=source_digest_summary,
            )
        ),
    )
