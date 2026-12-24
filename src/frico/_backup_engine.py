# SPDX-License-Identifier: MIT
"""Typed, privacy-safe bridge to the paired read-only Rust backup verifier."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from typing import Final, Literal, TypedDict

from ._backup_policy import (
    ALLOWED_SHARED_FOLDERS,
    MANIFEST_FILENAME,
    SNAPSHOT_MANIFEST_FILENAME,
)
from ._engine import (
    EngineUnavailable,
    VerifyArchiveAt,
    VerifyExportReadbackAt,
    run_engine,
)
from .adb import SafetyStopError

ArchiveKind = Literal["backup", "snapshot"]
_FORMATS: Final[
    dict[ArchiveKind, Literal["frico_allowlist_backup_v1", "owner_shared_snapshot_v1"]]
] = {
    "backup": "frico_allowlist_backup_v1",
    "snapshot": "owner_shared_snapshot_v1",
}
_CHECK_KEYS: Final = (
    "missing_count",
    "unexpected_count",
    "size_mismatch_count",
    "hash_mismatch_count",
    "unsafe_entry_count",
    "permission_issue_count",
)
_SIGNALS: Final = frozenset(
    {
        "vendor:pico_or_bytedance",
        "model:pico4",
        "model:a8110",
        "codename:phoenix",
        "abi:arm64",
        "platform:qcom_xr2_sm8250_family",
    }
)
_REFUSALS: Final = frozenset(
    {
        "UNSAFE_PATH",
        "SYMLINK_PATH_REFUSED",
        "PATH_NOT_FOUND",
        "PATH_INSIDE_PROJECT_REPO",
        "UNSAFE_PARENT_OWNER",
        "UNSAFE_PARENT_PERMISSIONS",
        "UNSAFE_FILENAME",
        "DISALLOWED_STORAGE_PATH",
        "BACKUP_UNREADABLE",
        "SNAPSHOT_UNREADABLE",
        "BACKUP_MANIFEST_MISSING",
        "SNAPSHOT_MANIFEST_MISSING",
        "BACKUP_MANIFEST_INVALID",
        "SNAPSHOT_MANIFEST_INVALID",
        "BACKUP_MANIFEST_EMPTY",
        "SNAPSHOT_MANIFEST_EMPTY",
        "BACKUP_MANIFEST_UNREADABLE",
        "SNAPSHOT_MANIFEST_UNREADABLE",
        "BACKUP_TAMPER_DETECTED",
        "SNAPSHOT_TAMPER_DETECTED",
        "BACKUP_PERMISSIONS_NOT_PRIVATE",
        "SNAPSHOT_PERMISSIONS_NOT_PRIVATE",
    }
)


class _Identity(TypedDict):
    status: Literal["confirmed_pico4_candidate"]
    matched_signals: list[str]


@dataclass(frozen=True)
class ArchiveVerification:
    file_count: int
    total_bytes: int
    folders: dict[str, dict[str, int]]
    source_kind: Literal["offline_export_dir", "usb_pico4_adb"] | None
    target_identity: _Identity | None
    source_digest_summary: dict[str, int]


def _unavailable() -> SafetyStopError:
    return SafetyStopError(
        code="BACKUP_ENGINE_UNAVAILABLE",
        reason="The paired offline Rust backup verifier is unavailable or incompatible.",
        remediation="Use the matching trusted frico-rs executable and retry verification.",
    )


def _mapping(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        raise TypeError
    mapping: dict[str, object] = {}
    for key, entry in value.items():
        if not isinstance(key, str):
            raise TypeError
        mapping[key] = entry
    return mapping


def _count(value: object) -> int:
    if type(value) is not int or not 0 <= value <= 2**64 - 1:
        raise ValueError
    return value


def _refused(kind: ArchiveKind, code: object, counts: object = None) -> SafetyStopError:
    if not isinstance(code, str) or code not in _REFUSALS:
        return _unavailable()
    if (code.startswith("BACKUP_") and kind != "backup") or (
        code.startswith("SNAPSHOT_") and kind != "snapshot"
    ):
        return _unavailable()
    details: dict[str, object] = {}
    if counts is not None:
        raw = _mapping(counts)
        if raw.keys() != set(_CHECK_KEYS):
            raise ValueError
        details = {key: _count(raw[key]) for key in _CHECK_KEYS}
    if code.endswith("_TAMPER_DETECTED"):
        reason = f"Offline {kind} verification failed: detected missing, extra, modified, symlink, hardlink, or special entries."
        remediation = f"Do not trust or export this {kind}; inspect aggregate counts and recover from another copy."
        if not details:
            details["unsafe_entry_count"] = 1
    elif code.endswith("_PERMISSIONS_NOT_PRIVATE"):
        reason = (
            f"Offline {kind} verification failed: one or more {kind} files or directories "
            "do not have private owner-only permissions (0700/0600)."
        )
        remediation = f"Restrict {kind} permissions to owner-only (`0700` dirs, `0600` files) before retrying."
    elif code.endswith("_MANIFEST_MISSING"):
        filename = MANIFEST_FILENAME if kind == "backup" else SNAPSHOT_MANIFEST_FILENAME
        reason = f"Private {kind} manifest ({filename}) is missing."
        remediation = f"Verify you pointed to a completed {kind} directory."
    elif code == "BACKUP_MANIFEST_EMPTY":
        reason = (
            "Backup manifest has no file entries; refusing to verify an empty backup."
        )
        remediation = "Create a new backup from a non-empty allowlisted source."
    elif code == "SNAPSHOT_MANIFEST_EMPTY":
        reason = "Snapshot manifest has no file entries; refusing to verify an empty snapshot."
        remediation = "Provide a non-empty owner shared-storage snapshot directory."
    elif "_MANIFEST_" in code:
        condition = code.rsplit("_", 1)[-1].lower()
        reason = f"The private {kind} manifest is {condition}."
        remediation = (
            f"Verify the {kind} directory and its expected manifest before retrying."
        )
    else:
        reason = f"The {kind} path or archive could not be verified safely."
        remediation = (
            "Check the owner-only directory, its ancestors, and the allowlisted paths."
        )
    return SafetyStopError(
        code=code, reason=reason, remediation=remediation, details=details
    )


def _report(result: dict[str, object], kind: ArchiveKind) -> ArchiveVerification:
    if result["status"] != "verified" or result["format"] != _FORMATS[kind]:
        raise ValueError
    count, size = _count(result["file_count"]), _count(result["total_bytes"])
    if not 1 <= count <= 50_000:
        raise ValueError
    raw_folders = _mapping(result["folders"])
    if not raw_folders.keys() <= set(ALLOWED_SHARED_FOLDERS):
        raise ValueError
    folders: dict[str, dict[str, int]] = {}
    for folder in ALLOWED_SHARED_FOLDERS:
        if folder in raw_folders:
            entry = _mapping(raw_folders[folder])
            folders[folder] = {
                "file_count": _count(entry["file_count"]),
                "total_bytes": _count(entry["total_bytes"]),
            }
    if kind == "backup" and (
        sum(entry["file_count"] for entry in folders.values()) != count
        or sum(entry["total_bytes"] for entry in folders.values()) != size
    ):
        raise ValueError
    source = _mapping(result["source"])
    raw_kind = source["source_kind"]
    source_kind: Literal["offline_export_dir", "usb_pico4_adb"] | None = None
    if raw_kind == "offline_export_dir":
        source_kind = "offline_export_dir"
    elif raw_kind == "usb_pico4_adb":
        source_kind = "usb_pico4_adb"
    elif raw_kind is not None:
        raise ValueError
    identity: _Identity | None = None
    if source["target_identity"] is not None:
        raw_identity = _mapping(source["target_identity"])
        raw_signals = raw_identity["matched_signals"]
        if raw_identity["status"] != "confirmed_pico4_candidate" or not isinstance(
            raw_signals, list
        ):
            raise ValueError
        signals = []
        for label in raw_signals:
            if not isinstance(label, str) or label not in _SIGNALS:
                raise ValueError
            signals.append(label)
        identity = {"status": "confirmed_pico4_candidate", "matched_signals": signals}
    digests: dict[str, int] = {}
    raw_digests = result["recorded_source_digests"]
    if kind == "snapshot":
        digest_map = _mapping(raw_digests)
        digests = {
            key: _count(digest_map[key])
            for key in (
                "matched_count",
                "changed_on_device_after_pull_count",
                "transient_size_changed_count",
            )
        }
        if (
            digests["matched_count"] + digests["changed_on_device_after_pull_count"]
            != count
            or digests["transient_size_changed_count"] > count
            or digest_map["rechecked_against_device"] is not False
            or folders
            or source_kind is not None
            or identity is not None
        ):
            raise ValueError
    elif raw_digests is not None:
        raise ValueError
    return ArchiveVerification(count, size, folders, source_kind, identity, digests)


def _invoke(
    kind: ArchiveKind,
    *,
    payload: bytes | None = None,
    descriptors: VerifyArchiveAt | VerifyExportReadbackAt | None = None,
) -> dict[str, object]:
    try:
        response = run_engine(
            ("--format", "json", "device", "python-v1"),
            payload=payload,
            timeout=300,
            output_limit=64 * 1024,
            directory_verification=descriptors,
        )
        envelope = _mapping(json.loads(response.stdout))
        if response.returncode == 2:
            if envelope.get("status") != "SAFETY_STOP":
                raise ValueError
            raise _refused(kind, envelope.get("stop_code"))
        if (
            response.returncode != 0
            or envelope.get("protocol") != "frico.assessment.bridge.v1"
        ):
            raise ValueError
        result = _mapping(envelope["result"])
        if result["status"] == "refused":
            raise _refused(kind, result.get("code"), result.get("checks"))
        return result
    except (EngineUnavailable, KeyError, TypeError, ValueError, RecursionError):
        raise _unavailable() from None


def verify_archive(directory: Path, kind: ArchiveKind) -> ArchiveVerification:
    """Run the expected-format verifier with paths kept off the process command line."""
    request = {
        "operation": "backup_verification",
        "directory": str(directory),
        "format": _FORMATS[kind],
    }
    response = _invoke(kind, payload=json.dumps(request).encode("utf-8"))
    try:
        return _report(response, kind)
    except (KeyError, TypeError, ValueError):
        raise _unavailable() from None


def _verify_directory(
    kind: ArchiveKind,
    request: VerifyArchiveAt | VerifyExportReadbackAt,
) -> dict[str, int]:
    result = _invoke(kind, descriptors=request)
    try:
        status = result["status"]
        checks = _mapping(result["checks"])
        if checks.keys() != set(_CHECK_KEYS):
            raise ValueError
        counts = {key: _count(checks[key]) for key in _CHECK_KEYS}
        if status == "verified" and not any(counts.values()):
            return counts | {
                "verified_files": _count(result["verified_files"]),
                "verified_bytes": _count(result["verified_bytes"]),
            }
        if status not in ("permissions_not_private", "integrity_mismatch"):
            raise ValueError
    except (KeyError, TypeError, ValueError):
        raise _unavailable() from None
    if isinstance(request, VerifyExportReadbackAt):
        raise SafetyStopError(
            code="EXPORT_VERIFICATION_FAILED",
            reason=f"Independent readback verification of exported {kind} directory failed.",
            remediation="Verify destination storage health and retry export into a new directory.",
            details=dict(counts),
        )
    category = (
        "PERMISSIONS_NOT_PRIVATE"
        if status == "permissions_not_private"
        else "TAMPER_DETECTED"
    )
    raise _refused(kind, f"{kind.upper()}_{category}", checks)


def verify_archive_at(
    kind: ArchiveKind,
    root_fd: int,
    payload_fd: int,
    manifest_digest: str,
    file_count: int,
    total_bytes: int,
) -> None:
    counts = _verify_directory(
        kind, VerifyArchiveAt(_FORMATS[kind], root_fd, payload_fd, manifest_digest)
    )
    if (counts["verified_files"], counts["verified_bytes"]) != (
        file_count,
        total_bytes,
    ):
        raise _unavailable()


def verify_export_readback_at(
    kind: ArchiveKind,
    root_fd: int,
    output_fd: int,
    source_node: tuple[int, int],
    manifest_digest: str,
) -> dict[str, int]:
    dev, ino = source_node
    return _verify_directory(
        kind,
        VerifyExportReadbackAt(
            _FORMATS[kind], root_fd, output_fd, dev, ino, manifest_digest
        ),
    )
