# SPDX-License-Identifier: MIT
"""Pure virtual path and usr-merge normalization rules."""

from __future__ import annotations

from pathlib import PurePosixPath
from typing import Protocol

from ._vfs_records import VfsError

# Canonical Arch Linux / Holo Core / SteamOS usr-merge prefixes and symlinks.
USR_MERGE_PREFIXES: tuple[tuple[str, str], ...] = (
    ("bin", "usr/bin"),
    ("sbin", "usr/bin"),
    ("lib", "usr/lib"),
    ("lib64", "usr/lib"),
    ("usr/sbin", "usr/bin"),
    ("usr/lib64", "usr/lib"),
    ("var/run", "run"),
    ("var/lock", "run/lock"),
)

USR_MERGE_SYMLINKS: tuple[tuple[str, str], ...] = (
    ("bin", "usr/bin"),
    ("sbin", "usr/bin"),
    ("lib", "usr/lib"),
    ("lib64", "usr/lib"),
    ("usr/sbin", "bin"),
    ("usr/lib64", "lib"),
    ("var/run", "../run"),
    ("var/lock", "../run/lock"),
)

_USR_MERGE_CANONICAL_TARGET: dict[str, str] = dict(USR_MERGE_PREFIXES)
_USR_MERGE_SYMLINK_MAP: dict[str, str] = dict(USR_MERGE_SYMLINKS)


# Shared system traversal directories that should not inherit private host umask 0700
# when normalizing a local directory to root ownership.
_SHARED_SYSTEM_DIRS: frozenset[str] = frozenset(
    {
        "usr",
        "usr/bin",
        "usr/lib",
        "usr/libexec",
        "usr/local",
        "usr/local/bin",
        "usr/local/lib",
        "usr/local/share",
        "usr/share",
        "etc",
        "var",
        "var/lib",
        "opt",
        "run",
        "home",
        "mnt",
    }
)


class NormalizePath(Protocol):
    def __call__(self, raw: str, *, max_len: int = 4096) -> str: ...


def normalize_virtual_path(raw: str, *, max_len: int = 4096) -> str:
    """Normalize a tar/overlay path strictly inside the virtual root (no leading '/').

    Returns ``""`` for the root directory itself. Rejects NUL bytes, control
    newlines, and ``..`` traversal components.
    """
    if "\x00" in raw or "\n" in raw or "\r" in raw:
        raise VfsError(f"Unsafe control character in path: {raw!r}")
    if len(raw) > max_len:
        raise VfsError(f"Path exceeds maximum length ({max_len}): {raw[:80]!r}...")

    stripped = raw.strip("/")
    if not stripped or stripped == ".":
        return ""

    parts: list[str] = []
    for part in stripped.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            raise VfsError(f"Path traversal component '..' rejected: {raw!r}")
        parts.append(part)

    normalized = "/".join(parts)
    if len(normalized) > max_len:
        raise VfsError(f"Normalized path exceeds maximum length ({max_len})")
    return normalized


def resolve_virtual_symlink(link_path: str, target: str, *, max_len: int = 4096) -> str:
    """Resolve a symlink target strictly within virtual root ``/``.

    Raises :class:`VfsError` if the target is empty, contains NUL/newlines, or
    escapes above virtual ``/`` via ``..``. Returns the resolved virtual path
    without leading slash (``""`` for root).
    """
    if not target:
        raise VfsError(f"Empty symlink target at /{link_path}")
    if "\x00" in target or "\n" in target or "\r" in target:
        raise VfsError(
            f"Unsafe control character in symlink target at /{link_path}: {target!r}"
        )
    if len(target) > max_len:
        raise VfsError(
            f"Symlink target exceeds maximum length ({max_len}) at /{link_path}"
        )

    if target.startswith("/"):
        stack: list[str] = []
        raw_parts = target.lstrip("/").split("/")
    else:
        parent = str(PurePosixPath(link_path).parent)
        stack = [] if parent in ("", ".") else parent.split("/")
        raw_parts = target.split("/")

    for part in raw_parts:
        if part in ("", "."):
            continue
        if part == "..":
            if not stack:
                raise VfsError(
                    f"Symlink /{link_path} -> {target!r} escapes above virtual root '/'"
                )
            stack.pop()
            continue
        stack.append(part)
    return "/".join(stack)


def _rewrite_usr_merge_path(
    path: str, prefixes: tuple[tuple[str, str], ...]
) -> tuple[str, str | None]:
    """Rewrite paths beneath usr-merge aliases to their canonical locations.

    Returns ``(new_path, matched_alias)``. Does NOT rewrite an exact alias
    itself; callers handle exact alias dir/symlink/file semantics explicitly.
    """
    for alias, target in prefixes:
        prefix = alias + "/"
        if path.startswith(prefix):
            return target + path[len(alias) :], alias
    return path, None


def _compute_relative_symlink(from_link_path: str, to_virtual_path: str) -> str:
    """Compute a clean relative POSIX symlink from ``from_link_path`` to ``to_virtual_path``."""
    from_parent = PurePosixPath(from_link_path).parent
    from_parts = [] if str(from_parent) in ("", ".") else list(from_parent.parts)
    to_parts = [] if not to_virtual_path else to_virtual_path.split("/")

    common = 0
    for a, b in zip(from_parts, to_parts):
        if a != b:
            break
        common += 1
    up = [".."] * (len(from_parts) - common)
    down = to_parts[common:]
    rel = "/".join(up + down)
    return rel if rel else "."


def _normalize_local_dir_mode(
    mode: int,
    mapped_path: str,
    shared_system_dirs: frozenset[str],
    *,
    is_verified_overlay: bool,
    preserve_host_ownership: bool,
) -> int:
    """Prevent restrictive host umasks from breaking known shared system traversal or verified Frico template dirs.

    Preserves operator-chosen private permissions (such as 0700 on /root, private
    user homes, or arbitrary application subdirectories) in unverified overlays
    and local base directories.
    """
    if preserve_host_ownership:
        return mode
    if (mapped_path in shared_system_dirs or is_verified_overlay) and (
        mode & 0o777
    ) in (
        0o700,
        0o750,
    ):
        return mode | 0o055
    return mode
