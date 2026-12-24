# SPDX-License-Identifier: MIT
"""Read-only verification of explicitly selected local PICO 4 recovery references."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from .adb import SafetyStopError
from .backup import _dir_open_flags, _walk_confined_dir_fd

SCHEMA_VERSION = "frico.recovery.manifest.v1"
SCOPED_SCHEMA_VERSION = "frico.recovery.manifest.v2"
PARTITION_ROLES = (
    "abl_a", "abl_b", "boot_a", "boot_b", "devinfo", "dtbo_a", "dtbo_b",
    "modemst1", "modemst2", "persist", "vbmeta_a", "vbmeta_b",
)
REFERENCE_ROLES = frozenset({"gpt_layout", "stock_archive"})
ALLOWED_ROLES = REFERENCE_ROLES.union(PARTITION_ROLES, ("abl",))
SCOPED_PARTITION_ROLES = frozenset((
    *PARTITION_ROLES, "abl", "boot", "dtbo", "vbmeta", "recovery", "recovery_a", "recovery_b",
))
SLOTTABLE_ROLES = ("abl", "boot", "dtbo", "vbmeta", "recovery")
MAX_FILES = 15
MAX_MANIFEST_BYTES = 16 * 1024
MAX_TOTAL_BYTES = 32 * 1024**3
PATH_COMPONENT = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
SHA256 = re.compile(r"[0-9a-f]{64}")


class RecoveryError(ValueError):
    """A recovery reference could not be verified. Messages never contain input values."""

    def __init__(self, code: str, reason: str) -> None:
        super().__init__(reason)
        self.code = code


def _invalid() -> RecoveryError:
    return RecoveryError("INVALID_RECOVERY_MANIFEST", "Recovery manifest has an invalid schema or entry.")


def _unsafe() -> RecoveryError:
    return RecoveryError(
        "UNSAFE_RECOVERY_PATH", "A recovery input is missing, unsafe, or not private to the current owner."
    )


def _mismatch() -> RecoveryError:
    return RecoveryError("RECOVERY_REFERENCE_MISMATCH", "A recovery file failed its size or SHA-256 check.")


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise _invalid()
        result[key] = value
    return result


def _requested_roles(value: object) -> list[str]:
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_FILES:
        raise _invalid()
    requested: list[str] = []
    seen: set[str] = set()
    for role in value:
        if not isinstance(role, str) or role not in SCOPED_PARTITION_ROLES or role in seen:
            raise _invalid()
        seen.add(role)
        requested.append(role)
    for role in SLOTTABLE_ROLES:
        if role in seen and (f"{role}_a" in seen or f"{role}_b" in seen):
            raise _invalid()
    return requested


def _parse_manifest(raw: bytes) -> tuple[list[str] | None, list[tuple[str, str, int, str]]]:
    try:
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    except (UnicodeError, ValueError, RecursionError):
        raise _invalid() from None
    if not isinstance(doc, dict):
        raise _invalid()
    requested = None
    version = doc.get("schema_version")
    if version == SCOPED_SCHEMA_VERSION and doc.keys() == {"schema_version", "requested_partition_roles", "files"}:
        requested = _requested_roles(doc["requested_partition_roles"])
        allowed_roles = REFERENCE_ROLES.union(requested)
    elif version == SCHEMA_VERSION and doc.keys() == {"schema_version", "files"}:
        allowed_roles = ALLOWED_ROLES
    else:
        raise _invalid()
    files = doc["files"]
    if not isinstance(files, list) or len(files) > MAX_FILES or (requested is None and not files):
        raise _invalid()
    roles: set[str] = set()
    paths: set[str] = set()
    entries: list[tuple[str, str, int, str]] = []
    total_bytes = 0
    for entry in files:
        if not isinstance(entry, dict) or entry.keys() != {"role", "path", "size", "sha256"}:
            raise _invalid()
        role, path, size, digest = (entry[key] for key in ("role", "path", "size", "sha256"))
        if (
            not isinstance(role, str)
            or role not in allowed_roles
            or role in roles
            or not isinstance(path, str)
            or path in paths
            or len(path) > 192
            or not 1 <= len(path.split("/")) <= 4
            or not all(PATH_COMPONENT.fullmatch(part) for part in path.split("/"))
            or type(size) is not int
            or not 0 < size <= MAX_TOTAL_BYTES
            or not isinstance(digest, str)
            or not SHA256.fullmatch(digest)
        ):
            raise _invalid()
        total_bytes += size
        if total_bytes > MAX_TOTAL_BYTES:
            raise _invalid()
        roles.add(role)
        paths.add(path)
        entries.append((role, path, size, digest))
    return requested, entries


def _check_private(metadata: os.stat_result) -> None:
    if metadata.st_uid != os.geteuid() or metadata.st_mode & 0o077:
        raise _unsafe()


@contextmanager
def _open_input(root_fd: int, relative: str) -> Iterator[tuple[int, os.stat_result]]:
    *dirs, name = relative.split("/")
    parent_fd = os.dup(root_fd)
    try:
        for component in dirs:
            next_fd = os.open(component, _dir_open_flags(), dir_fd=parent_fd)
            os.close(parent_fd)
            parent_fd = next_fd
            _check_private(os.fstat(parent_fd))
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent_fd)
        try:
            metadata = os.fstat(fd)
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
                raise _unsafe()
            _check_private(metadata)
            yield fd, metadata
        finally:
            os.close(fd)
    finally:
        os.close(parent_fd)


def _match_bytes(fd: int, metadata: os.stat_result, size: int, expected: str) -> None:
    if metadata.st_size != size:
        raise _mismatch()
    digest = hashlib.sha256()
    remaining = size
    while remaining:
        block = os.read(fd, min(1024 * 1024, remaining))
        if not block:
            raise _mismatch()
        digest.update(block)
        remaining -= len(block)
    if os.read(fd, 1) or digest.hexdigest() != expected:
        raise _mismatch()


def verify_recovery_manifest(path: Path) -> dict[str, object]:
    """Match the listed bytes, reporting role coverage only after every entry matches."""
    parent = path.absolute().parent
    if ".." in path.parts or not path.name or parent == Path("/"):
        raise _unsafe()
    try:
        root_fd = _walk_confined_dir_fd(parent, "recovery manifest")
        try:
            _check_private(os.fstat(root_fd))
            with _open_input(root_fd, path.name) as (fd, metadata):
                if not 0 < metadata.st_size <= MAX_MANIFEST_BYTES:
                    raise _invalid()
                with os.fdopen(os.dup(fd), "rb") as manifest:
                    raw = manifest.read(MAX_MANIFEST_BYTES + 1)
                if len(raw) != metadata.st_size:
                    raise _invalid()
                seen = {(metadata.st_dev, metadata.st_ino)}
            requested, entries = _parse_manifest(raw)
            for _, relative, size, digest in entries:
                with _open_input(root_fd, relative) as (fd, metadata):
                    identity = metadata.st_dev, metadata.st_ino
                    if identity in seen:
                        raise _unsafe()
                    seen.add(identity)
                    _match_bytes(fd, metadata, size, digest)
        finally:
            os.close(root_fd)
    except (OSError, SafetyStopError):
        raise _unsafe() from None

    roles = {role for role, _, _, _ in entries}
    archive = "stock_archive" in roles
    layout = "gpt_layout" in roles
    if requested is not None:
        missing = [role for role in requested if role not in roles]
        return {
            "scope": "requested_partition_roles",
            "matched_file_count": len(entries),
            "matched_byte_count": sum(size for _, _, size, _ in entries),
            "stock_archive_reference_matched": archive,
            "gpt_layout_reference_matched": layout,
            "requested_partition_roles": requested,
            "matched_partition_roles": [role for role in requested if role in roles],
            "missing_partition_roles": missing,
            "scope_complete": not missing,
            "stock_provenance_verified": False,
            "restore_capability_verified": False,
        }

    missing = [role for role in PARTITION_ROLES if role not in roles]
    return {
        "scope": "listed_reference_bytes_only",
        "matched_file_count": len(entries),
        "matched_byte_count": sum(size for _, _, size, _ in entries),
        "stock_archive_reference_matched": archive,
        "gpt_layout_reference_matched": layout,
        "unslotted_abl_reference_matched": "abl" in roles,
        "matched_partition_role_count": len(PARTITION_ROLES) - len(missing),
        "missing_partition_roles": missing,
        "checklist_complete": archive and layout and not missing,
        "stock_provenance_verified": False,
        "restore_capability_verified": False,
    }
