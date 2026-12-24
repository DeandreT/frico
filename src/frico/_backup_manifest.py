# SPDX-License-Identifier: MIT
"""Manifest validation and descriptor-owned backup export verification."""

from collections.abc import Callable, Generator
from contextlib import contextmanager
from dataclasses import dataclass
import errno
import hashlib
import json
import os
from pathlib import Path
import stat
from typing import Any, Generic, NoReturn, TypeVar

from ._backup_files import (
    _hash_open_regular_fd,
    _same_directory,
)
from ._backup_policy import (
    _SHA256_HEX_RE,
    BACKUP_MANIFEST_SCHEMA_VERSION,
    MANIFEST_FILENAME,
    MAX_BACKUP_FILES,
    MAX_MANIFEST_BYTES,
    MAX_PATH_DEPTH,
    PAYLOAD_DIRNAME,
    REMOTE_STORAGE_ROOT,
    SNAPSHOT_MANIFEST_FILENAME,
    SNAPSHOT_MANIFEST_SCHEMA_VERSION,
    SNAPSHOT_SOURCE_DIGEST_CHANGED,
    SNAPSHOT_SOURCE_DIGEST_MATCHED,
    STREAM_CHUNK_BYTES,
    _assert_allowed_host_location,
    _dir_open_flags,
    _validate_basic_host_path,
    _validate_posix_relpath_parts,
    _walk_confined_dir_fd,
    validate_allowlisted_relpath,
)
from .adb import SafetyStopError


def _reject_json_constant(_token: str) -> NoReturn:
    raise ValueError("Non-standard JSON constant")


def _manifest_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate manifest key")
    return obj


def _read_confined_manifest_json(
    root_fd: int,
    *,
    filename: str,
    kind: str,
    code_prefix: str,
) -> tuple[dict[str, Any], int, str]:
    """Open, permission-check, stream-read, and parse a private manifest JSON inside root_fd.

    Uses O_NOFOLLOW | O_NONBLOCK so symlinks, FIFOs, sockets, device nodes, directories,
    and hardlinks fail closed immediately without blocking, and catches parser ValueError
    (e.g., oversized integers) / RecursionError and mid-stream read OSError safely.
    """
    label = kind.capitalize()
    permission_issues = 0
    open_flags = (
        os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        mfd = os.open(filename, open_flags, dir_fd=root_fd)
    except FileNotFoundError as exc:
        raise SafetyStopError(
            code=f"{code_prefix}_MANIFEST_MISSING",
            reason=f"Private {kind} manifest ({filename}) is missing.",
            remediation=f"Verify you pointed to a completed {kind} directory.",
        ) from exc
    except OSError as exc:
        is_unsafe = exc.errno in (errno.ELOOP, errno.ENXIO, errno.ENODEV, errno.EISDIR)
        if not is_unsafe:
            try:
                lst = os.lstat(filename, dir_fd=root_fd)
                is_unsafe = stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode)
            except OSError:
                is_unsafe = False
        if is_unsafe:
            raise SafetyStopError(
                code=f"{code_prefix}_TAMPER_DETECTED",
                reason=f"{label} manifest is a symlink or non-regular special file.",
                remediation=f"Treat this {kind} directory as untrusted or tampered.",
                details={"unsafe_entry_count": 1},
            ) from exc
        raise SafetyStopError(
            code=f"{code_prefix}_MANIFEST_UNREADABLE",
            reason=f"Unable to open private {kind} manifest.",
            remediation=f"Verify {kind} directory permissions and integrity.",
        ) from exc

    try:
        st = os.fstat(mfd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise SafetyStopError(
                code=f"{code_prefix}_TAMPER_DETECTED",
                reason=f"{label} manifest is not a single-link regular file.",
                remediation=f"Treat this {kind} directory as untrusted or tampered.",
                details={"unsafe_entry_count": 1},
            )
        if st.st_uid != os.geteuid() or (stat.S_IMODE(st.st_mode) & 0o077) != 0:
            permission_issues += 1
        if st.st_size <= 0 or st.st_size > MAX_MANIFEST_BYTES:
            raise SafetyStopError(
                code=f"{code_prefix}_MANIFEST_INVALID",
                reason=f"{label} manifest size is empty or exceeds Frico's bounded manifest limit.",
                remediation=f"Treat this {kind} directory as corrupted.",
            )
        chunks: list[bytes] = []
        total = 0
        while True:
            try:
                chunk = os.read(mfd, STREAM_CHUNK_BYTES)
            except OSError as exc:
                raise SafetyStopError(
                    code=f"{code_prefix}_MANIFEST_UNREADABLE",
                    reason=f"I/O error while reading private {kind} manifest.",
                    remediation="Verify local storage health and retry.",
                ) from exc
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_MANIFEST_BYTES:
                raise SafetyStopError(
                    code=f"{code_prefix}_MANIFEST_INVALID",
                    reason=f"{label} manifest exceeded Frico's bounded manifest read cap.",
                    remediation=f"Treat this {kind} directory as corrupted.",
                )
            chunks.append(chunk)
        raw_bytes = b"".join(chunks)
    finally:
        os.close(mfd)

    try:
        parsed = json.loads(
            raw_bytes.decode("utf-8", errors="strict"),
            parse_constant=_reject_json_constant,
            object_pairs_hook=_manifest_object,
        )
    except (
        UnicodeDecodeError,
        json.JSONDecodeError,
        ValueError,
        RecursionError,
    ) as exc:
        raise SafetyStopError(
            code=f"{code_prefix}_MANIFEST_INVALID",
            reason=f"{label} manifest is not valid bounded UTF-8 JSON.",
            remediation=f"Treat this {kind} directory as corrupted or tampered.",
        ) from exc

    if not isinstance(parsed, dict):
        raise SafetyStopError(
            code=f"{code_prefix}_MANIFEST_INVALID",
            reason=f"{label} manifest root must be a JSON object.",
            remediation=f"Treat this {kind} directory as corrupted.",
        )
    return parsed, permission_issues, hashlib.sha256(raw_bytes).hexdigest()


def _load_and_validate_manifest_from_fd(
    root_fd: int,
) -> tuple[dict[str, Any], list[dict[str, Any]], int, str]:
    """Open, permission-check, parse, and strictly validate backup-manifest.json inside root_fd."""
    parsed, permission_issues, digest = _read_confined_manifest_json(
        root_fd,
        filename=MANIFEST_FILENAME,
        kind="backup",
        code_prefix="BACKUP",
    )
    if parsed.get("schema_version") != BACKUP_MANIFEST_SCHEMA_VERSION:
        raise SafetyStopError(
            code="BACKUP_MANIFEST_INVALID",
            reason="Backup manifest schema_version is missing or unsupported.",
            remediation="Verify this directory was created by a compatible Frico backup version.",
        )
    if parsed.get("payload_root") != PAYLOAD_DIRNAME:
        raise SafetyStopError(
            code="BACKUP_MANIFEST_INVALID",
            reason="Backup manifest payload_root is invalid.",
            remediation="Treat this backup directory as corrupted or tampered.",
        )
    coverage = parsed.get("coverage")
    if (
        not isinstance(coverage, dict)
        or coverage.get("full_os_backup") is not False
        or coverage.get("implies_install_readiness") is not False
    ):
        raise SafetyStopError(
            code="BACKUP_MANIFEST_INVALID",
            reason="Backup manifest coverage metadata is missing or invalid.",
            remediation="Treat this backup directory as corrupted or tampered.",
        )

    raw_files = parsed.get("files")
    if not isinstance(raw_files, list) or len(raw_files) == 0:
        raise SafetyStopError(
            code="BACKUP_MANIFEST_EMPTY",
            reason="Backup manifest has no file entries; refusing to verify an empty backup.",
            remediation="Create a new backup from a non-empty allowlisted source.",
        )
    if len(raw_files) > MAX_BACKUP_FILES:
        raise SafetyStopError(
            code="BACKUP_MANIFEST_INVALID",
            reason="Backup manifest entry count exceeds Frico's bounded safety limit.",
            remediation="Treat this backup directory as corrupted.",
        )

    validated_entries: list[dict[str, Any]] = []
    seen: set[str] = set()
    dir_prefixes: set[str] = set()
    summed_bytes = 0

    for entry in raw_files:
        if not isinstance(entry, dict) or set(entry.keys()) != {
            "relpath",
            "size",
            "sha256",
        }:
            raise SafetyStopError(
                code="BACKUP_MANIFEST_INVALID",
                reason="Backup manifest contains a malformed file entry.",
                remediation="Treat this backup directory as corrupted or tampered.",
            )
        rel = validate_allowlisted_relpath(entry["relpath"])
        size = entry["size"]
        sha = entry["sha256"]
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise SafetyStopError(
                code="BACKUP_MANIFEST_INVALID",
                reason="Backup manifest contains an invalid file byte size.",
                remediation="Treat this backup directory as corrupted or tampered.",
            )
        if not isinstance(sha, str) or not _SHA256_HEX_RE.fullmatch(sha):
            raise SafetyStopError(
                code="BACKUP_MANIFEST_INVALID",
                reason="Backup manifest contains a malformed SHA-256 digest.",
                remediation="Treat this backup directory as corrupted or tampered.",
            )
        if rel in seen:
            raise SafetyStopError(
                code="BACKUP_MANIFEST_INVALID",
                reason="Backup manifest contains duplicate relative file paths.",
                remediation="Treat this backup directory as corrupted or tampered.",
            )
        seen.add(rel)
        parts = rel.split("/")
        for depth in range(1, len(parts)):
            dir_prefixes.add("/".join(parts[:depth]))
        summed_bytes += size
        validated_entries.append({"relpath": rel, "size": size, "sha256": sha})

    if seen & dir_prefixes:
        raise SafetyStopError(
            code="BACKUP_MANIFEST_INVALID",
            reason="Backup manifest contains conflicting file and directory paths.",
            remediation="Treat this backup directory as corrupted or tampered.",
        )

    declared_count = parsed.get("file_count")
    declared_bytes = parsed.get("total_bytes")
    if (
        isinstance(declared_count, bool)
        or not isinstance(declared_count, int)
        or declared_count != len(validated_entries)
        or isinstance(declared_bytes, bool)
        or not isinstance(declared_bytes, int)
        or declared_bytes != summed_bytes
    ):
        raise SafetyStopError(
            code="BACKUP_MANIFEST_INVALID",
            reason="Backup manifest summary totals do not match its file entries.",
            remediation="Treat this backup directory as corrupted or tampered.",
        )

    return parsed, validated_entries, permission_issues, digest


def _verify_payload_tree_against_entries(
    payload_root_fd: int,
    expected_entries: list[dict[str, Any]],
) -> dict[str, int]:
    """Walk payload_root_fd with O_NOFOLLOW and verify every file, dir, size, SHA-256, and mode."""
    expected_map = {entry["relpath"]: entry for entry in expected_entries}
    expected_dirs: set[str] = set()
    for rel in expected_map:
        parts = rel.split("/")
        for depth in range(1, len(parts)):
            expected_dirs.add("/".join(parts[:depth]))

    counts = {
        "verified_files": 0,
        "verified_bytes": 0,
        "missing_count": 0,
        "unexpected_count": 0,
        "size_mismatch_count": 0,
        "hash_mismatch_count": 0,
        "unsafe_entry_count": 0,
        "permission_issue_count": 0,
    }
    seen_files: set[str] = set()
    dir_flags = _dir_open_flags()

    root_st = os.fstat(payload_root_fd)
    if root_st.st_uid != os.geteuid() or (stat.S_IMODE(root_st.st_mode) & 0o077) != 0:
        counts["permission_issue_count"] += 1

    def _walk(dir_fd: int, rel_prefix: str, depth: int) -> None:
        if depth > MAX_PATH_DEPTH + 1:
            counts["unsafe_entry_count"] += 1
            return
        try:
            names = sorted(os.listdir(dir_fd))
        except OSError:
            counts["unsafe_entry_count"] += 1
            return
        for name in names:
            rel = f"{rel_prefix}/{name}" if rel_prefix else name
            try:
                st = os.lstat(name, dir_fd=dir_fd)
            except OSError:
                counts["unsafe_entry_count"] += 1
                continue

            if stat.S_ISLNK(st.st_mode):
                counts["unsafe_entry_count"] += 1
                continue

            if stat.S_ISDIR(st.st_mode):
                if rel not in expected_dirs:
                    counts["unexpected_count"] += 1
                if st.st_uid != os.geteuid() or (stat.S_IMODE(st.st_mode) & 0o077) != 0:
                    counts["permission_issue_count"] += 1
                try:
                    sub_fd = os.open(name, dir_flags, dir_fd=dir_fd)
                except OSError:
                    counts["unsafe_entry_count"] += 1
                    continue
                try:
                    _walk(sub_fd, rel, depth + 1)
                finally:
                    os.close(sub_fd)
                continue

            if not stat.S_ISREG(st.st_mode):
                counts["unsafe_entry_count"] += 1
                continue

            if rel not in expected_map:
                counts["unexpected_count"] += 1
                continue

            seen_files.add(rel)
            expected = expected_map[rel]
            try:
                ffd = os.open(
                    name,
                    os.O_RDONLY
                    | getattr(os, "O_NOFOLLOW", 0)
                    | getattr(os, "O_NONBLOCK", 0),
                    dir_fd=dir_fd,
                )
            except OSError:
                counts["unsafe_entry_count"] += 1
                continue
            try:
                fst = os.fstat(ffd)
                if not stat.S_ISREG(fst.st_mode) or fst.st_nlink != 1:
                    counts["unsafe_entry_count"] += 1
                    continue
                if (
                    fst.st_uid != os.geteuid()
                    or (stat.S_IMODE(fst.st_mode) & 0o077) != 0
                ):
                    counts["permission_issue_count"] += 1
                try:
                    actual_size, actual_sha = _hash_open_regular_fd(ffd)
                except OSError:
                    counts["unsafe_entry_count"] += 1
                    continue
                size_ok = actual_size == expected["size"]
                hash_ok = actual_sha == expected["sha256"]
                if not size_ok:
                    counts["size_mismatch_count"] += 1
                if not hash_ok:
                    counts["hash_mismatch_count"] += 1
                if size_ok and hash_ok:
                    counts["verified_files"] += 1
                    counts["verified_bytes"] += actual_size
            finally:
                os.close(ffd)

    _walk(payload_root_fd, "", 1)
    counts["missing_count"] = len(expected_map) - len(seen_files)
    return counts


_Meta = TypeVar("_Meta")


@dataclass(frozen=True)
class _PinnedArchive(Generic[_Meta]):
    path: Path
    metadata: _Meta
    entries: list[dict[str, Any]]
    root_fd: int
    payload_fd: int
    manifest_digest: str


@contextmanager
def _verify_archive_dir(
    archive_dir: str | Path,
    *,
    kind: str,
    manifest_filename: str,
    code_prefix: str,
    load_manifest_fn: Callable[[int], tuple[_Meta, list[dict[str, Any]], int, str]],
    verify_tree: Callable[[int, list[dict[str, Any]]], dict[str, int]],
    verify_pinned: Callable[[int, int, str, int, int], None] | None = None,
    pinned_root_fd: int | None = None,
) -> Generator[_PinnedArchive[_Meta], None, None]:
    """Verify a private archive and retain custody of the same payload directory for export."""
    label = f"{kind} directory"
    cap = kind.capitalize()
    abs_dir = _validate_basic_host_path(archive_dir, label)
    _assert_allowed_host_location(abs_dir, label)
    root_fd = (
        _walk_confined_dir_fd(abs_dir, label)
        if pinned_root_fd is None
        else os.open(".", _dir_open_flags(), dir_fd=pinned_root_fd)
    )

    payload_fd: int | None = None
    try:
        root_st = os.fstat(root_fd)
        permission_issues = 0
        if (
            root_st.st_uid != os.geteuid()
            or (stat.S_IMODE(root_st.st_mode) & 0o077) != 0
        ):
            permission_issues += 1

        manifest_meta, entries, manifest_perm_issues, digest = load_manifest_fn(root_fd)
        permission_issues += manifest_perm_issues

        try:
            pst = os.lstat(PAYLOAD_DIRNAME, dir_fd=root_fd)
        except FileNotFoundError as exc:
            raise SafetyStopError(
                code=f"{code_prefix}_TAMPER_DETECTED",
                reason=f"{cap} payload directory (`files`) is missing.",
                remediation=f"Treat this {kind} directory as incomplete or tampered.",
                details={"missing_count": len(entries)},
            ) from exc
        except OSError as exc:
            raise SafetyStopError(
                code=f"{code_prefix}_TAMPER_DETECTED",
                reason=f"Unable to inspect {kind} payload directory (`files`).",
                remediation=f"Treat this {kind} directory as untrusted or unreadable.",
                details={"unsafe_entry_count": 1},
            ) from exc

        if stat.S_ISLNK(pst.st_mode) or not stat.S_ISDIR(pst.st_mode):
            raise SafetyStopError(
                code=f"{code_prefix}_TAMPER_DETECTED",
                reason=f"{cap} payload root (`files`) is a symlink or non-directory.",
                remediation=f"Treat this {kind} directory as tampered.",
                details={"unsafe_entry_count": 1},
            )

        try:
            payload_fd = os.open(PAYLOAD_DIRNAME, _dir_open_flags(), dir_fd=root_fd)
        except OSError as exc:
            raise SafetyStopError(
                code=f"{code_prefix}_TAMPER_DETECTED",
                reason=f"Unable to securely open {kind} payload directory (`files`).",
                remediation=f"Treat this {kind} directory as untrusted or tampered.",
                details={"unsafe_entry_count": 1},
            ) from exc
        archive = _PinnedArchive(
            abs_dir, manifest_meta, entries, root_fd, payload_fd, digest
        )
        if verify_pinned is not None:
            payload = os.fstat(payload_fd)
            if not _same_directory(pst, payload):
                raise SafetyStopError(
                    code=f"{code_prefix}_TAMPER_DETECTED",
                    reason=f"The {kind} payload changed while it was being opened.",
                    remediation=f"Re-verify the {kind} directory before retrying export.",
                    details={"unsafe_entry_count": 1},
                )
            if payload.st_uid != os.geteuid() or payload.st_mode & 0o077:
                permission_issues += 1
            # Directory roles must be owner-private before crossing into Rust.
            if permission_issues > manifest_perm_issues:
                raise SafetyStopError(
                    code=f"{code_prefix}_PERMISSIONS_NOT_PRIVATE",
                    reason=f"The {kind} directory or its payload is not private to the owner.",
                    remediation=f"Restrict {kind} directories to owner-only before retrying.",
                    details={"permission_issue_count": permission_issues},
                )
            verify_pinned(
                root_fd,
                payload_fd,
                digest,
                len(entries),
                sum(e["size"] for e in entries),
            )
            yield archive
            return

        try:
            top_entries = set(os.listdir(root_fd))
        except OSError as exc:
            raise SafetyStopError(
                code=f"{code_prefix}_UNREADABLE",
                reason=f"Unable to list {kind} directory entries.",
                remediation=f"Verify owner permissions on the {kind} directory and retry.",
            ) from exc
        unexpected_count = 0
        unsafe_entry_count = 0
        for extra in top_entries - {manifest_filename, PAYLOAD_DIRNAME}:
            try:
                est = os.lstat(extra, dir_fd=root_fd)
                if stat.S_ISREG(est.st_mode) or stat.S_ISDIR(est.st_mode):
                    unexpected_count += 1
                else:
                    unsafe_entry_count += 1
            except OSError:
                unsafe_entry_count += 1
        tree_counts = verify_tree(payload_fd, entries)

        details = {
            "missing_count": tree_counts["missing_count"],
            "unexpected_count": unexpected_count + tree_counts["unexpected_count"],
            "size_mismatch_count": tree_counts["size_mismatch_count"],
            "hash_mismatch_count": tree_counts["hash_mismatch_count"],
            "unsafe_entry_count": unsafe_entry_count
            + tree_counts["unsafe_entry_count"],
            "permission_issue_count": permission_issues
            + tree_counts["permission_issue_count"],
        }

        has_tamper = any(
            details[key] > 0
            for key in (
                "missing_count",
                "unexpected_count",
                "size_mismatch_count",
                "hash_mismatch_count",
                "unsafe_entry_count",
            )
        )
        if has_tamper:
            raise SafetyStopError(
                code=f"{code_prefix}_TAMPER_DETECTED",
                reason=(
                    f"Offline {kind} verification failed: detected missing, extra, modified, "
                    "symlink, hardlink, or special entries."
                ),
                remediation=f"Do not trust or export this {kind}; inspect aggregate counts and recover from another copy.",
                details=dict(details),
            )
        if details["permission_issue_count"] > 0:
            raise SafetyStopError(
                code=f"{code_prefix}_PERMISSIONS_NOT_PRIVATE",
                reason=(
                    f"Offline {kind} verification failed: one or more {kind} files or directories "
                    "do not have private owner-only permissions (0700/0600)."
                ),
                remediation=f"Restrict {kind} permissions to owner-only (`0700` dirs, `0600` files) before retrying.",
                details=dict(details),
            )

        yield archive
    finally:
        if payload_fd is not None:
            os.close(payload_fd)
        os.close(root_fd)


def validate_snapshot_relpath(relpath: str) -> str:
    """Strictly validate a normalized POSIX relative path inside a shared-storage snapshot.

    Snapshots may include top-level files (depth >= 1), hidden files/dirs, and
    `Android/data` or `Android/obb` entries where present without widening v1 allowlists.
    """
    parts = _validate_posix_relpath_parts(
        relpath,
        min_depth=1,
        error_code="SNAPSHOT_MANIFEST_INVALID",
        remediation="Only normalized POSIX relative paths (depth 1..32) are permitted inside snapshots.",
    )
    return "/".join(parts)


def _load_and_validate_snapshot_manifest_from_fd(
    root_fd: int,
) -> tuple[dict[str, int], list[dict[str, Any]], int, str]:
    """Open, permission-check, parse, and validate snapshot-manifest.json inside root_fd.

    Treats optional unrelated top-level and per-record fields as untrusted/opaque and
    never retains or echoes them. Returns (source_digest_summary, validated_entries, permission_issues).
    """

    def _invalid(
        reason: str,
        remediation: str = "Treat this snapshot directory as corrupted or tampered.",
    ) -> SafetyStopError:
        return SafetyStopError(
            code="SNAPSHOT_MANIFEST_INVALID", reason=reason, remediation=remediation
        )

    parsed, permission_issues, digest = _read_confined_manifest_json(
        root_fd,
        filename=SNAPSHOT_MANIFEST_FILENAME,
        kind="snapshot",
        code_prefix="SNAPSHOT",
    )
    if parsed.get("schema_version") != SNAPSHOT_MANIFEST_SCHEMA_VERSION:
        raise _invalid(
            "Snapshot manifest schema_version is missing or unsupported.",
            "Expected schema_version='frico.owner_shared_snapshot.v1'.",
        )
    if parsed.get("payload_root") != PAYLOAD_DIRNAME:
        raise _invalid("Snapshot manifest payload_root must equal 'files'.")
    if parsed.get("source_root") != REMOTE_STORAGE_ROOT:
        raise _invalid(
            "Snapshot manifest source_root must equal '/storage/emulated/0'."
        )
    if (
        parsed.get("full_os_or_internal_data_backup") is not False
        or parsed.get("is_frico_allowlist_backup") is not False
        or parsed.get("implies_install_readiness") is not False
    ):
        raise _invalid(
            "Snapshot manifest boundary flags are missing or invalid.",
            "Snapshot manifests must declare full_os_or_internal_data_backup=false, "
            "is_frico_allowlist_backup=false, and implies_install_readiness=false.",
        )

    raw_files = parsed.get("files")
    if not isinstance(raw_files, list) or len(raw_files) == 0:
        raise SafetyStopError(
            code="SNAPSHOT_MANIFEST_EMPTY",
            reason="Snapshot manifest has no file entries; refusing to verify an empty snapshot.",
            remediation="Provide a non-empty owner shared-storage snapshot directory.",
        )
    if len(raw_files) > MAX_BACKUP_FILES:
        raise _invalid(
            "Snapshot manifest entry count exceeds Frico's bounded safety limit."
        )

    validated_entries: list[dict[str, Any]] = []
    seen: set[str] = set()
    dir_prefixes: set[str] = set()
    summed_bytes = 0
    matched_count = 0
    changed_after_pull_count = 0
    transient_size_changed_count = 0
    required_keys = {
        "relpath",
        "size",
        "sha256",
        "source_digest_status",
        "source_sha256_verified",
    }

    for entry in raw_files:
        if not isinstance(entry, dict) or not required_keys.issubset(entry.keys()):
            raise _invalid(
                "Snapshot manifest contains a malformed or incomplete file record."
            )
        rel = validate_snapshot_relpath(entry["relpath"])
        size = entry["size"]
        sha = entry["sha256"]
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise _invalid("Snapshot manifest contains an invalid file byte size.")
        if not isinstance(sha, str) or not _SHA256_HEX_RE.fullmatch(sha):
            raise _invalid("Snapshot manifest contains a malformed SHA-256 digest.")

        digest_status = entry["source_digest_status"]
        digest_verified = entry["source_sha256_verified"]
        if digest_status == SNAPSHOT_SOURCE_DIGEST_MATCHED and digest_verified is True:
            matched_count += 1
        elif (
            digest_status == SNAPSHOT_SOURCE_DIGEST_CHANGED and digest_verified is False
        ):
            changed_after_pull_count += 1
        else:
            raise _invalid(
                "Snapshot manifest contains an unsupported or contradictory source digest status."
            )

        if "transient_size_changed" in entry:
            raw_transient = entry["transient_size_changed"]
            if not isinstance(raw_transient, bool):
                raise _invalid(
                    "Snapshot manifest transient_size_changed field must be a JSON boolean."
                )
            if raw_transient:
                transient_size_changed_count += 1

        if rel in seen:
            raise _invalid("Snapshot manifest contains duplicate relative file paths.")
        seen.add(rel)
        parts = rel.split("/")
        for depth in range(1, len(parts)):
            dir_prefixes.add("/".join(parts[:depth]))
        summed_bytes += size
        validated_entries.append({"relpath": rel, "size": size, "sha256": sha})

    if seen & dir_prefixes:
        raise _invalid(
            "Snapshot manifest contains conflicting file and directory prefix paths."
        )

    declared_count = parsed.get("file_count")
    declared_bytes = parsed.get("total_bytes")
    if (
        isinstance(declared_count, bool)
        or not isinstance(declared_count, int)
        or declared_count != len(validated_entries)
        or isinstance(declared_bytes, bool)
        or not isinstance(declared_bytes, int)
        or declared_bytes != summed_bytes
    ):
        raise _invalid(
            "Snapshot manifest summary totals do not match its file entries."
        )

    source_digest_summary = {
        "matched_count": matched_count,
        "changed_on_device_after_pull_count": changed_after_pull_count,
        "transient_size_changed_count": transient_size_changed_count,
    }
    return source_digest_summary, validated_entries, permission_issues, digest
