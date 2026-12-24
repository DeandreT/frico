# SPDX-License-Identifier: MIT
"""Independent SHA-256 pin verification, lockfile parsing, and overlay manifest checks."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import stat
from typing import Any

from . import native_boundary

CHUNK_SIZE = 65536
MAX_LOCKFILE_BYTES = 8 * 1024 * 1024
MAX_MANIFEST_BYTES = 4 * 1024 * 1024
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_LOCK_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})\s+\*?(.+?)\s*$")


class IntegrityError(ValueError):
    """Raised when an input fails independent SHA-256 or safety checks."""


def normalize_sha256(digest: str, *, context: str = "sha256") -> str:
    """Validate and lowercase a 64-character hexadecimal SHA-256 digest."""
    value = digest.strip().lower()
    if not _SHA256_RE.match(value):
        raise IntegrityError(f"Invalid {context}: expected 64 lowercase hex characters, got {digest!r}")
    return value


def sha256_file_bounded(
    path: Path,
    *,
    max_bytes: int | None = None,
    follow_symlinks: bool = False,
) -> tuple[str, int]:
    """Compute SHA-256 and byte length of a regular file within a strict size cap.

    By default refuses symlinks (``O_NOFOLLOW``) and non-regular files (block
    devices, FIFOs, sockets, directories).
    """
    flags = os.O_RDONLY
    if not follow_symlinks and hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW

    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise IntegrityError(f"Cannot safely open {path}: {exc}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise IntegrityError(f"Refusing non-regular file: {path}")
        if max_bytes is not None and st.st_size > max_bytes:
            raise IntegrityError(
                f"File {path} exceeds size limit ({st.st_size} bytes > {max_bytes} bytes)"
            )

        hasher = hashlib.sha256()
        total = 0
        with os.fdopen(fd, "rb", closefd=False) as fh:
            while True:
                chunk = fh.read(CHUNK_SIZE)
                if not chunk:
                    break
                total += len(chunk)
                if max_bytes is not None and total > max_bytes:
                    raise IntegrityError(
                        f"File {path} exceeded size limit while reading (> {max_bytes} bytes)"
                    )
                hasher.update(chunk)
        return hasher.hexdigest(), total
    finally:
        os.close(fd)


def verify_file_sha256(
    path: Path,
    expected_sha256: str,
    *,
    max_bytes: int | None = None,
    label: str = "input",
    follow_symlinks: bool = False,
) -> tuple[str, int]:
    """Verify a regular file matches an independent SHA-256 pin before use."""
    expected = normalize_sha256(expected_sha256, context=f"{label} sha256 pin")
    actual, size = sha256_file_bounded(
        path,
        max_bytes=max_bytes,
        follow_symlinks=follow_symlinks,
    )
    if actual != expected:
        raise IntegrityError(
            f"SHA-256 mismatch for {label} ({path.name}): expected {expected}, got {actual}"
        )
    return actual, size


def load_pinned_lockfile(
    lockfile_path: Path,
    expected_sha256: str,
    *,
    max_bytes: int = MAX_LOCKFILE_BYTES,
) -> dict[str, str]:
    """Verify a lockfile/SHA256SUMS against its independent pin and parse entries.

    Supports standard ``<sha256>  <filename>`` (``packages.lock`` and
    ``SHA256SUMS``) format. Keys are normalized to archive basenames; conflicting
    duplicate entries for the same filename are rejected.
    """
    verify_file_sha256(
        lockfile_path,
        expected_sha256,
        max_bytes=max_bytes,
        label=f"lockfile {lockfile_path.name}",
    )

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(lockfile_path, flags)
    except OSError as exc:
        raise IntegrityError(f"Cannot reopen verified lockfile {lockfile_path}: {exc}") from exc

    try:
        with os.fdopen(fd, "rb", closefd=False) as fh:
            raw = fh.read(max_bytes + 1)
    finally:
        os.close(fd)

    if len(raw) > max_bytes:
        raise IntegrityError(f"Lockfile {lockfile_path} exceeded {max_bytes} bytes")

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise IntegrityError(f"Lockfile {lockfile_path} is not valid UTF-8: {exc}") from exc

    pins: dict[str, str] = {}
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = _LOCK_LINE_RE.match(stripped)
        if not match:
            raise IntegrityError(
                f"Malformed line {lineno} in lockfile {lockfile_path.name}: {stripped!r}"
            )
        digest = match.group(1).lower()
        name = match.group(2).strip()
        if "/" in name or "\\" in name or name in ("", ".", ".."):
            # Allow relative "./filename" in GNU sha256sum output only when single component
            if name.startswith("./") and "/" not in name[2:] and "\\" not in name[2:]:
                name = name[2:]
            else:
                raise IntegrityError(
                    f"Lockfile {lockfile_path.name} line {lineno} contains non-basename path {name!r}"
                )
        prev = pins.get(name)
        if prev is not None and prev != digest:
            raise IntegrityError(
                f"Conflicting SHA-256 entries for {name!r} in lockfile {lockfile_path.name}"
            )
        pins[name] = digest

    if not pins:
        raise IntegrityError(f"Lockfile {lockfile_path.name} contains no SHA-256 entries")
    return pins


def verify_overlay_manifest(
    overlay_dir: Path,
    *,
    expected_manifest_sha256: str | None = None,
) -> dict[str, Any]:
    """Verify a staged overlay in Rust and preserve the Python caller report."""
    try:
        report = native_boundary.verify_overlay_manifest(
            overlay_dir, expected_manifest_sha256
        )
    except (native_boundary.ArtifactRefusal, native_boundary.ArtifactEngineUnavailable) as exc:
        raise IntegrityError(str(exc)) from None

    return {
        **report,
        "allowed_files": {*report["verified_files"], "manifest.json"},
    }
