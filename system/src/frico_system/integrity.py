# SPDX-License-Identifier: MIT
"""Independent SHA-256 pin verification, lockfile parsing, and overlay manifest checks."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from pathlib import Path
from typing import Any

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


def _validate_overlay_rel_path(rel: Any) -> str:
    if not isinstance(rel, str) or not rel:
        raise IntegrityError(
            f"Invalid empty or non-string relative_path in overlay manifest: {rel!r}"
        )
    if "\x00" in rel or "\n" in rel or "\r" in rel or "\\" in rel:
        raise IntegrityError(f"Unsafe character in overlay manifest relative_path: {rel!r}")
    if rel.startswith("/") or rel.endswith("/"):
        raise IntegrityError(f"Non-canonical relative_path in overlay manifest: {rel!r}")
    parts = rel.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise IntegrityError(f"Unsafe relative_path {rel!r} in overlay manifest")
    if rel == "manifest.json":
        raise IntegrityError(
            "Overlay manifest must not list 'manifest.json' inside staged_files"
        )
    return rel


def verify_overlay_manifest(
    overlay_dir: Path,
    *,
    expected_manifest_sha256: str | None = None,
) -> dict[str, Any]:
    """Verify a ``frico_steamframe stage-overlay`` style ``manifest.json`` fail-closed.

    Checks that:
    - ``overlay_dir`` is a non-symlink directory containing a regular ``manifest.json``.
    - ``staged_files`` is a non-empty list with unique, safe canonical relative paths.
    - Every listed file exists without traversing symlinks and matches its SHA-256
      and optional ``size_bytes``.
    - No unlisted regular files, no unlisted directories, and no symlinks or special
      files exist anywhere under ``overlay_dir`` (only listed ``staged_files``,
      their implied parent directories, and the overlay's own ``manifest.json``).
    """
    if os.path.islink(overlay_dir):
        raise IntegrityError(f"Refusing symlink overlay directory: {overlay_dir}")
    if not overlay_dir.is_dir():
        raise IntegrityError(f"Overlay directory does not exist: {overlay_dir}")

    manifest_path = overlay_dir / "manifest.json"
    if not os.path.lexists(manifest_path):
        raise IntegrityError(f"Overlay manifest not found: {manifest_path}")

    if expected_manifest_sha256 is not None:
        manifest_sha, _ = verify_file_sha256(
            manifest_path,
            expected_manifest_sha256,
            max_bytes=MAX_MANIFEST_BYTES,
            label="overlay manifest.json",
        )
    else:
        manifest_sha, _ = sha256_file_bounded(manifest_path, max_bytes=MAX_MANIFEST_BYTES)

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(manifest_path, flags)
    try:
        with os.fdopen(fd, "rb", closefd=False) as fh:
            data = json.loads(fh.read(MAX_MANIFEST_BYTES).decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise IntegrityError(f"Invalid overlay manifest {manifest_path}: {exc}") from exc
    finally:
        os.close(fd)

    if not isinstance(data, dict) or not isinstance(data.get("staged_files"), list):
        raise IntegrityError(
            f"Overlay manifest {manifest_path} does not contain a 'staged_files' list"
        )
    if not data["staged_files"]:
        raise IntegrityError(
            f"Overlay manifest {manifest_path} has an empty 'staged_files' list"
        )

    overlay_real = overlay_dir.resolve()
    listed_files: set[str] = set()
    implied_dirs: set[str] = set()
    verified_files: list[str] = []

    for idx, item in enumerate(data["staged_files"]):
        if not isinstance(item, dict):
            raise IntegrityError(f"Malformed staged_files[{idx}] item in {manifest_path}")
        rel = _validate_overlay_rel_path(item.get("relative_path"))
        if rel in listed_files:
            raise IntegrityError(
                f"Duplicate staged_files entry {rel!r} in overlay manifest {manifest_path}"
            )

        raw_sha = item.get("sha256")
        if not isinstance(raw_sha, str):
            raise IntegrityError(
                f"Missing or non-string sha256 for {rel!r} in overlay manifest {manifest_path}"
            )
        expected_sha = normalize_sha256(raw_sha, context=f"overlay file {rel} sha256")

        expected_size = item.get("size_bytes")
        if expected_size is not None:
            if type(expected_size) is not int or expected_size < 0:
                raise IntegrityError(
                    f"Invalid size_bytes {expected_size!r} for {rel!r} in overlay manifest"
                )

        parts = rel.split("/")
        cur = overlay_real
        for i, part in enumerate(parts[:-1]):
            cur = cur / part
            if os.path.islink(cur):
                raise IntegrityError(f"Overlay manifest traverses symlink directory: {cur}")
            implied_dirs.add("/".join(parts[: i + 1]))

        target = cur / parts[-1]
        if overlay_real not in target.parents:
            raise IntegrityError(f"Overlay manifest path escapes overlay directory: {rel!r}")
        _, actual_size = verify_file_sha256(
            target,
            expected_sha,
            max_bytes=MAX_MANIFEST_BYTES,
            label=f"overlay file {rel}",
        )
        if expected_size is not None and expected_size != actual_size:
            raise IntegrityError(
                f"Size mismatch for overlay file {rel}: expected {expected_size}, got {actual_size}"
            )
        listed_files.add(rel)
        verified_files.append(rel)

    conflict = listed_files & implied_dirs
    if conflict:
        raise IntegrityError(
            f"Overlay manifest path conflict between file and directory: {sorted(conflict)[0]!r}"
        )

    # Walk the entire overlay directory without following symlinks and fail closed on
    # any unlisted file, unlisted directory, symlink, or special node.
    allowed_files = listed_files | {"manifest.json"}

    def _audit_tree(host_dir: Path, rel_parts: list[str]) -> None:
        try:
            entries = sorted(os.scandir(host_dir), key=lambda e: e.name)
        except OSError as exc:
            raise IntegrityError(f"Cannot scan verified overlay directory {host_dir}: {exc}") from exc
        for dirent in entries:
            if dirent.name in (".", ".."):
                continue
            child = Path(dirent.path)
            st = os.lstat(child)
            rel_child = "/".join(rel_parts + [dirent.name])
            if stat.S_ISLNK(st.st_mode):
                raise IntegrityError(
                    f"Verified overlay contains unlisted/disallowed symlink: {rel_child!r}"
                )
            if stat.S_ISDIR(st.st_mode):
                if rel_child not in implied_dirs:
                    raise IntegrityError(
                        f"Verified overlay contains unlisted directory: {rel_child!r}"
                    )
                _audit_tree(child, rel_parts + [dirent.name])
            elif stat.S_ISREG(st.st_mode):
                if rel_child not in allowed_files:
                    raise IntegrityError(
                        f"Verified overlay contains unlisted file: {rel_child!r}"
                    )
            else:
                raise IntegrityError(
                    f"Verified overlay contains non-regular special entry: {rel_child!r}"
                )

    _audit_tree(overlay_dir, [])

    return {
        "manifest_sha256": manifest_sha,
        "verified_files": sorted(verified_files),
        "implied_dirs": sorted(implied_dirs),
        "allowed_files": allowed_files,
        "skeleton_kind": data.get("skeleton_kind"),
    }
