# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Fail-closed path confinement and private output helpers for ``frico_native``.

Refuses ``/``, live host configuration/system trees, real user home directories,
device/pseudo-filesystem mounts, symlinked path ancestors, repository writes,
overlapping input/output paths, and overwriting existing outputs.
"""

from __future__ import annotations

from collections.abc import Iterable
import os
from pathlib import Path
import stat

from ._imports import repo_root

# Broad host roots that must never be used as bundle outputs, scratch dirs, or offline base dirs.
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

# Host subtrees that must never be inspected as an offline base or targeted as an output/scratch dir.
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


class PathSafetyError(ValueError):
    """Raised when an input, base, scratch, or output path violates confinement policy."""


def _basic_path_checks(raw_path: Path, label: str) -> Path:
    raw = str(raw_path)
    if not raw or not raw.strip():
        raise PathSafetyError(f"{label} path must not be empty")
    if "\x00" in raw or "\n" in raw or "\r" in raw:
        raise PathSafetyError(f"{label} path contains control characters: {raw!r}")
    if ".." in raw_path.parts:
        raise PathSafetyError(f"Refusing {label} path containing '..': {raw_path}")
    return Path(os.path.abspath(raw))


def _check_no_symlink_components(
    abs_path: Path, label: str, *, require_existing: bool
) -> None:
    cur = Path(abs_path.anchor)
    for idx, part in enumerate(abs_path.parts[1:]):
        cur = cur / part
        exists = os.path.lexists(cur)
        if not exists:
            if require_existing:
                raise PathSafetyError(f"{label} does not exist: {abs_path}")
            # Remaining missing components cannot be symlinks yet; ensure parent exists if leaf.
            is_leaf = idx == len(abs_path.parts[1:]) - 1
            if not is_leaf:
                raise PathSafetyError(f"{label} parent directory does not exist: {cur}")
            break
        if os.path.islink(cur):
            raise PathSafetyError(f"Refusing symlink component in {label} path: {cur}")


def _assert_not_host_or_home_path(
    abs_path: Path, label: str, *, allow_inside_repo: bool = False
) -> None:
    if abs_path in _FORBIDDEN_EXACT_DIRS:
        raise PathSafetyError(f"Refusing broad system directory as {label}: {abs_path}")

    for prefix in _FORBIDDEN_SUBTREE_PREFIXES:
        if abs_path == prefix or abs_path.is_relative_to(prefix):
            raise PathSafetyError(
                f"Refusing live host/system/user-home path as {label}: {abs_path}"
            )

    try:
        home_real = Path.home().resolve()
        if abs_path == home_real or abs_path.is_relative_to(home_real):
            raise PathSafetyError(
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
            raise PathSafetyError(
                f"Refusing path inside or containing Frico repository ({rroot}) as {label}: {abs_path}"
            )


def _assert_non_overlapping(a: Path, a_label: str, b: Path, b_label: str) -> None:
    if a == b or a.is_relative_to(b) or b.is_relative_to(a):
        raise PathSafetyError(
            f"{a_label} ({a}) must not equal, lie inside, or contain {b_label} ({b})"
        )


def validate_existing_input_dir(path: Path, label: str) -> Path:
    """Validate an existing non-symlink local input directory (kernel-dir / pkg-dir)."""
    abs_path = _basic_path_checks(path, label)
    _check_no_symlink_components(abs_path, label, require_existing=True)
    _assert_not_host_or_home_path(abs_path, label, allow_inside_repo=False)

    dir_flags = (
        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    )
    try:
        fd = os.open(abs_path, dir_flags)
    except OSError as exc:
        raise PathSafetyError(
            f"{label} is not an accessible non-symlink directory ({abs_path}): {exc}"
        ) from exc
    os.close(fd)
    return abs_path


def validate_offline_base_dir(path: Path) -> Path:
    """Strictly confine an optional offline prepared ARM64 base directory.

    Refuses ``/``, live host/system directories, user homes, device mounts,
    symlinked ancestors, repository paths, and trees exhibiting live ``/proc/1``
    or ``/sys/kernel`` mounts.
    """
    abs_path = validate_existing_input_dir(path, "base_dir")

    # Refuse live mounted host pseudo-filesystems inside a candidate base rootfs.
    for live_probe in ("proc/1", "proc/self", "sys/kernel", "sys/class"):
        probe_path = abs_path / live_probe
        if os.path.lexists(probe_path):
            raise PathSafetyError(
                f"Refusing base_dir containing active pseudo-filesystem entry /{live_probe}: {abs_path}"
            )

    return abs_path


def validate_private_work_dir(
    path: Path, *, forbidden_overlaps: Iterable[tuple[Path, str]] = ()
) -> Path:
    """Validate a private scratch parent directory outside the repo and system/home roots."""
    abs_path = _basic_path_checks(path, "work_dir")
    _assert_not_host_or_home_path(abs_path, "work_dir", allow_inside_repo=False)

    # Reject symlinks on existing ancestors
    cur = Path(abs_path.anchor)
    for part in abs_path.parts[1:]:
        cur = cur / part
        if os.path.lexists(cur):
            if os.path.islink(cur):
                raise PathSafetyError(
                    f"Refusing symlink component in work_dir path: {cur}"
                )
        else:
            break

    for other, other_label in forbidden_overlaps:
        _assert_non_overlapping(abs_path, "work_dir", other, other_label)

    if os.path.lexists(abs_path) and not abs_path.is_dir():
        raise PathSafetyError(f"work_dir exists and is not a directory: {abs_path}")
    return abs_path


def create_private_bundle_root(
    out_dir: Path,
    *,
    forbidden_overlaps: Iterable[tuple[Path, str]] = (),
) -> tuple[int, Path]:
    """Create a fresh, non-existent, mode-0700 private bundle directory with O_NOFOLLOW confinement."""
    abs_path = _basic_path_checks(out_dir, "output")
    _assert_not_host_or_home_path(abs_path, "output", allow_inside_repo=False)
    for other, other_label in forbidden_overlaps:
        _assert_non_overlapping(abs_path, "output", other, other_label)

    if os.path.lexists(abs_path):
        raise PathSafetyError(
            f"Output directory already exists (refusing overwrite): {abs_path}"
        )

    parent_parts = abs_path.parent.parts
    leaf = abs_path.name
    if not leaf or leaf in (".", ".."):
        raise PathSafetyError(f"Invalid output directory leaf name: {leaf!r}")

    dir_flags = (
        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    )
    try:
        cur_fd = os.open("/", dir_flags)
    except OSError as exc:
        raise PathSafetyError(f"Cannot open '/': {exc}") from exc

    open_fds = [cur_fd]
    try:
        for part in parent_parts[1:]:
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                raise PathSafetyError(
                    f"Output ancestor component {part!r} in {abs_path} is missing, not a directory, or a symlink: {exc}"
                ) from exc
            open_fds.append(next_fd)
            cur_fd = next_fd

        try:
            os.mkdir(leaf, 0o700, dir_fd=cur_fd)
        except FileExistsError as exc:
            raise PathSafetyError(
                f"Output directory already exists (refusing overwrite): {abs_path}"
            ) from exc
        except OSError as exc:
            raise PathSafetyError(
                f"Cannot create private output directory {abs_path}: {exc}"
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


def write_confined_new_file(
    parent_fd: int,
    filename: str,
    data: bytes,
    *,
    mode: int = 0o600,
) -> None:
    """Create a brand-new regular file inside ``parent_fd`` using O_CREAT | O_EXCL | O_NOFOLLOW."""
    if (
        not filename
        or "/" in filename
        or "\\" in filename
        or filename in (".", "..")
        or "\x00" in filename
    ):
        raise PathSafetyError(f"Unsafe confined filename: {filename!r}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(filename, flags, mode, dir_fd=parent_fd)
    except OSError as exc:
        raise PathSafetyError(f"Cannot safely create {filename!r}: {exc}") from exc
    try:
        try:
            os.fchmod(fd, mode)
        except OSError:
            pass
        with os.fdopen(fd, "wb", closefd=False) as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fd)
    finally:
        os.close(fd)


def assert_private_dir_mode(path: Path, label: str) -> list[str]:
    """Check that ``path`` is a non-symlink directory with private mode (no group/other bits)."""
    if os.path.islink(path) or not path.is_dir():
        raise PathSafetyError(
            f"{label} is missing, not a directory, or a symlink: {path}"
        )
    st = os.lstat(path)
    mode = stat.S_IMODE(st.st_mode)
    if mode & 0o077:
        return [f"{label} is not private (mode {mode:04o}; expected 0700)"]
    return []
