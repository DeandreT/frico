# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Fail-closed path confinement, private directory creation, and contamination guards."""

from __future__ import annotations

from collections.abc import Iterable
import os
from pathlib import Path, PurePosixPath
import stat
from typing import TYPE_CHECKING

from ._imports import repo_root
from .profiles import (
    EMPTY_FILE_SHA256,
    FORBIDDEN_EXACT_PATHS,
    FORBIDDEN_PATH_SUBSTRINGS,
)

if TYPE_CHECKING:
    from ._base_contract import VfsAPI

_FORBIDDEN_EXACT_DIRS: frozenset[Path] = frozenset(
    {
        Path("/"),
        Path("/bin"),
        Path("/boot"),
        Path("/dev"),
        Path("/etc"),
        Path("/home"),
        Path("/lib"),
        Path("/lib64"),
        Path("/media"),
        Path("/mnt"),
        Path("/opt"),
        Path("/proc"),
        Path("/root"),
        Path("/run"),
        Path("/sbin"),
        Path("/sys"),
        Path("/tmp"),
        Path("/usr"),
        Path("/var"),
    }
)

_FORBIDDEN_SUBTREE_PREFIXES: tuple[Path, ...] = (
    Path("/bin"),
    Path("/boot"),
    Path("/dev"),
    Path("/etc"),
    Path("/home"),
    Path("/lib"),
    Path("/lib64"),
    Path("/media"),
    Path("/proc"),
    Path("/root"),
    Path("/run/media"),
    Path("/sbin"),
    Path("/sys"),
    Path("/usr"),
    Path("/var"),
)


class BaseSafetyError(ValueError):
    """Raised when an input, output, or staged path violates confinement or cleanliness policy."""


def _basic_path_checks(raw_path: Path, label: str) -> Path:
    raw = str(raw_path)
    if not raw or not raw.strip():
        raise BaseSafetyError(f"{label} path must not be empty")
    if "\x00" in raw or "\n" in raw or "\r" in raw:
        raise BaseSafetyError(f"{label} path contains control characters: {raw!r}")
    if ".." in raw_path.parts:
        raise BaseSafetyError(f"Refusing {label} path containing '..': {raw_path}")
    return Path(os.path.abspath(raw))


def _check_no_symlink_components(
    abs_path: Path, label: str, *, require_existing: bool
) -> None:
    cur = Path(abs_path.anchor)
    parts = abs_path.parts[1:]
    for idx, part in enumerate(parts):
        cur = cur / part
        if not os.path.lexists(cur):
            if require_existing:
                raise BaseSafetyError(f"{label} does not exist: {abs_path}")
            if idx != len(parts) - 1:
                raise BaseSafetyError(f"{label} parent directory does not exist: {cur}")
            break
        if os.path.islink(cur):
            raise BaseSafetyError(f"Refusing symlink component in {label} path: {cur}")


def _assert_not_host_home_or_repo(
    abs_path: Path,
    label: str,
    *,
    allow_inside_repo: bool = False,
) -> None:
    if abs_path in _FORBIDDEN_EXACT_DIRS:
        raise BaseSafetyError(f"Refusing broad system directory as {label}: {abs_path}")
    for prefix in _FORBIDDEN_SUBTREE_PREFIXES:
        if abs_path == prefix or abs_path.is_relative_to(prefix):
            raise BaseSafetyError(
                f"Refusing live host/system/home path as {label}: {abs_path}"
            )
    try:
        home_real = Path.home().resolve()
        if abs_path == home_real or abs_path.is_relative_to(home_real):
            raise BaseSafetyError(
                f"Refusing user home directory path as {label}: {abs_path}"
            )
    except RuntimeError:
        pass
    if not allow_inside_repo:
        rroot = repo_root().resolve()
        if (
            abs_path == rroot
            or abs_path.is_relative_to(rroot)
            or rroot.is_relative_to(abs_path)
        ):
            raise BaseSafetyError(
                f"Refusing path inside or containing Frico repository ({rroot}) as {label}: {abs_path}"
            )


def assert_non_overlapping(a: Path, a_label: str, b: Path, b_label: str) -> None:
    if a == b or a.is_relative_to(b) or b.is_relative_to(a):
        raise BaseSafetyError(
            f"{a_label} ({a}) must not equal, lie inside, or contain {b_label} ({b})"
        )


def validate_existing_dir(
    path: Path,
    label: str,
    *,
    allow_inside_repo: bool = False,
) -> Path:
    """Validate an existing non-symlink directory without symlink ancestors."""
    abs_path = _basic_path_checks(path, label)
    _assert_not_host_home_or_repo(abs_path, label, allow_inside_repo=allow_inside_repo)
    _check_no_symlink_components(abs_path, label, require_existing=True)
    if not abs_path.is_dir():
        raise BaseSafetyError(f"{label} is not a directory: {abs_path}")
    return abs_path


def create_private_fresh_dir(
    out_dir: Path,
    *,
    label: str = "output",
    forbidden_overlaps: Iterable[tuple[Path, str]] = (),
) -> tuple[int, Path]:
    """Atomically create a brand-new, mode-0700 private directory outside repo/host/home."""
    abs_path = _basic_path_checks(out_dir, label)
    _assert_not_host_home_or_repo(abs_path, label, allow_inside_repo=False)
    for other, other_label in forbidden_overlaps:
        assert_non_overlapping(abs_path, label, other, other_label)

    if os.path.lexists(abs_path):
        raise BaseSafetyError(
            f"{label} already exists (refusing overwrite): {abs_path}"
        )

    parent_parts = abs_path.parent.parts
    leaf = abs_path.name
    if not leaf or leaf in (".", ".."):
        raise BaseSafetyError(f"Invalid {label} leaf name: {leaf!r}")

    dir_flags = (
        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    )
    try:
        cur_fd = os.open("/", dir_flags)
    except OSError as exc:
        raise BaseSafetyError(f"Cannot open '/': {exc}") from exc

    open_fds = [cur_fd]
    try:
        for part in parent_parts[1:]:
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                raise BaseSafetyError(
                    f"{label} ancestor {part!r} in {abs_path} is missing, not a directory, or a symlink: {exc}"
                ) from exc
            open_fds.append(next_fd)
            cur_fd = next_fd

        try:
            os.mkdir(leaf, 0o700, dir_fd=cur_fd)
        except FileExistsError as exc:
            raise BaseSafetyError(
                f"{label} already exists (refusing overwrite): {abs_path}"
            ) from exc
        except OSError as exc:
            raise BaseSafetyError(
                f"Cannot create private {label} directory {abs_path}: {exc}"
            ) from exc

        root_fd = os.open(leaf, dir_flags, dir_fd=cur_fd)
        try:
            os.fchmod(root_fd, 0o700)
        except OSError:
            os.chmod(abs_path, 0o700)
        return root_fd, abs_path
    finally:
        for fd in reversed(open_fds):
            try:
                os.close(fd)
            except OSError:
                pass


def open_or_mkdir_confined_dir(
    root_fd: int,
    rel_parts: tuple[str, ...],
    *,
    mode: int = 0o755,
) -> tuple[int, list[int]]:
    """Descend/create relative directory segments under ``root_fd`` using O_NOFOLLOW."""
    dir_flags = (
        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    )
    cur_fd = root_fd
    opened: list[int] = []
    acc: list[str] = []
    try:
        for part in rel_parts:
            if (
                not part
                or part in (".", "..")
                or "/" in part
                or "\\" in part
                or "\x00" in part
            ):
                raise BaseSafetyError(f"Unsafe relative directory segment: {part!r}")
            acc.append(part)
            try:
                os.mkdir(part, mode, dir_fd=cur_fd)
            except FileExistsError:
                pass
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                raise BaseSafetyError(
                    f"Refusing symlink or non-directory component {'/'.join(acc)!r}: {exc}"
                ) from exc
            opened.append(next_fd)
            cur_fd = next_fd
        return cur_fd, opened
    except BaseException:
        for fd in reversed(opened):
            try:
                os.close(fd)
            except OSError:
                pass
        raise


def write_confined_new_file(
    parent_fd: int,
    filename: str,
    data: bytes,
    *,
    mode: int = 0o600,
    mtime: int | None = None,
) -> None:
    """Create a brand-new regular file inside ``parent_fd`` using O_CREAT | O_EXCL | O_NOFOLLOW."""
    if (
        not filename
        or "/" in filename
        or "\\" in filename
        or filename in (".", "..")
        or "\x00" in filename
    ):
        raise BaseSafetyError(f"Unsafe filename: {filename!r}")
    if mode & 0o6000:
        raise BaseSafetyError(f"Refusing SUID/SGID mode {mode:04o} on {filename!r}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(filename, flags, mode & 0o1777, dir_fd=parent_fd)
    except OSError as exc:
        raise BaseSafetyError(f"Cannot safely create {filename!r}: {exc}") from exc
    try:
        os.fchmod(fd, mode & 0o1777)
        with os.fdopen(fd, "wb", closefd=False) as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fd)
        if mtime is not None:
            os.utime(fd, (mtime, mtime))
    finally:
        os.close(fd)


def normalize_relpath(raw: str, *, context: str = "path") -> str:
    """Validate and normalize a rootfs-relative POSIX path without leading slash."""
    if not isinstance(raw, str) or not raw:
        raise BaseSafetyError(f"{context} must be a non-empty string")
    if "\x00" in raw or "\\" in raw:
        raise BaseSafetyError(f"{context} contains unsafe characters: {raw!r}")
    cleaned = raw.lstrip("/")
    if not cleaned:
        raise BaseSafetyError(f"{context} resolves to empty root path: {raw!r}")
    parts = PurePosixPath(cleaned).parts
    if any(p in ("", ".", "..") for p in parts):
        raise BaseSafetyError(f"{context} contains unsafe path segment: {raw!r}")
    return "/".join(parts)


def check_clean_entry_policy(
    rel_path: str,
    kind: str,
    mode: int,
    linkname: str | None,
    *,
    sys_vfs: VfsAPI,
    forbidden_target_paths: frozenset[str] = frozenset(),
    allow_empty_machine_id: bool = False,
    size_bytes: int | None = None,
    sha256: str | None = None,
) -> None:
    """Enforce clean non-test, non-Lavapipe, non-SUID, root-confined, target-disjoint policy."""
    norm = normalize_relpath(rel_path, context="staged entry")
    if mode & 0o6000:
        raise BaseSafetyError(f"Refusing SUID/SGID mode {mode:04o} at /{norm}")
    if norm in FORBIDDEN_EXACT_PATHS:
        if (
            norm == "etc/machine-id"
            and allow_empty_machine_id
            and kind == "file"
            and size_bytes == 0
            and sha256 == EMPTY_FILE_SHA256
        ):
            pass
        else:
            raise BaseSafetyError(
                f"Refusing forbidden test/host/policy path in clean base: /{norm}"
            )
    low = norm.lower()
    for token in FORBIDDEN_PATH_SUBSTRINGS:
        if token.lower() in low:
            raise BaseSafetyError(
                f"Refusing forbidden smoke/mock/Lavapipe artifact ({token}) in clean base: /{norm}"
            )
    if norm.startswith("home/"):
        raise BaseSafetyError(
            f"Refusing populated user-home path in clean base: /{norm}"
        )
    if norm in forbidden_target_paths:
        raise BaseSafetyError(
            f"Refusing PICO target/ overlay path inside clean base (must come from target/): /{norm}"
        )
    if kind == "symlink":
        if not linkname or "\x00" in linkname:
            raise BaseSafetyError(f"Invalid symlink target for /{norm}: {linkname!r}")
        low_tgt = linkname.lower()
        for token in FORBIDDEN_PATH_SUBSTRINGS:
            if token.lower() in low_tgt:
                raise BaseSafetyError(
                    f"Refusing symlink pointing at forbidden artifact ({token}): /{norm} -> {linkname!r}"
                )
        if norm.endswith("/default.target") and (
            "smoke" in low_tgt or "poweroff" in low_tgt
        ):
            raise BaseSafetyError(
                f"Refusing non-deployment default.target symlink: /{norm} -> {linkname!r}"
            )
        try:
            sys_vfs.resolve_virtual_symlink(norm, linkname)
        except Exception as exc:
            raise BaseSafetyError(
                f"Symlink /{norm} -> {linkname!r} escapes clean base root: {exc}"
            ) from exc


def assert_private_dir_mode(path: Path, label: str) -> list[str]:
    """Return errors if ``path`` is not a non-symlink mode-0700 private directory."""
    if os.path.islink(path) or not path.is_dir():
        raise BaseSafetyError(
            f"{label} is missing, not a directory, or a symlink: {path}"
        )
    st = os.lstat(path)
    mode = stat.S_IMODE(st.st_mode)
    if mode & 0o077:
        return [f"{label} is not private (mode {mode:04o}; expected 0700)"]
    return []
