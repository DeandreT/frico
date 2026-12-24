# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Bounded offline SteamVR reads and fresh-only descriptor-relative staging."""

from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import struct
from typing import Any

_MAX_CONFIG_BYTES = 1024 * 1024


def _read_regular_fd_bounded(fd: int, max_bytes: int, label: str) -> bytes:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"{label} is not a regular file")
    if st.st_size > max_bytes:
        raise ValueError(f"{label} exceeds size limit ({st.st_size} bytes)")
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = os.read(fd, min(65536, max_bytes - total + 1))
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ValueError(f"{label} exceeds size limit ({max_bytes} bytes)")
        chunks.append(chunk)
    return b"".join(chunks)


def _load_json_safe(path: Path, label: str) -> tuple[Any | None, list[str]]:
    fd = -1
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        raw_bytes = _read_regular_fd_bounded(fd, _MAX_CONFIG_BYTES, f"{label}: {path}")
        raw = raw_bytes.decode("utf-8")
    except (OSError, ValueError) as exc:
        return None, [f"{label}: unable to read {path}: {exc}"]
    except UnicodeDecodeError as exc:
        return None, [f"{label}: invalid UTF-8 in {path}: {exc}"]
    finally:
        if fd >= 0:
            os.close(fd)
    try:
        return json.loads(raw), []
    except json.JSONDecodeError as exc:
        return None, [f"{label}: malformed JSON in {path}: {exc}"]


def inspect_elf_aarch64_so(path: Path) -> list[str]:
    """Verify ELF64 little-endian AArch64 shared object header without external binaries."""
    fd = -1
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return [f"elf: {path} is not a regular file"]
        hdr = os.read(fd, 24)
    except OSError as exc:
        return [f"elf: cannot read {path}: {exc}"]
    finally:
        if fd >= 0:
            os.close(fd)
    if len(hdr) < 20 or hdr[:4] != b"\x7fELF":
        return [f"elf: {path} is not an ELF file"]
    ei_class, ei_data = hdr[4], hdr[5]
    e_type, e_machine = struct.unpack("<HH", hdr[16:20])
    errors: list[str] = []
    if ei_class != 2:
        errors.append(f"elf: {path} expected ELF64 (class=2), got {ei_class}")
    if ei_data != 1:
        errors.append(f"elf: {path} expected little-endian (data=1), got {ei_data}")
    if e_type != 3:  # ET_DYN
        errors.append(
            f"elf: {path} expected ET_DYN shared object (type=3), got {e_type}"
        )
    if e_machine != 183:  # EM_AARCH64
        errors.append(f"elf: {path} expected EM_AARCH64 (machine=183), got {e_machine}")
    return errors


_FORBIDDEN_STAGE_ROOTS: frozenset[Path] = frozenset(
    Path(p)
    for p in (
        "/",
        "/bin",
        "/boot",
        "/dev",
        "/etc",
        "/home",
        "/lib",
        "/lib64",
        "/opt",
        "/proc",
        "/root",
        "/run",
        "/sbin",
        "/sys",
        "/tmp",
        "/usr",
        "/var",
    )
)

_FORBIDDEN_STAGE_ANCESTORS: tuple[Path, ...] = tuple(
    Path(p)
    for p in (
        "/bin",
        "/boot",
        "/dev",
        "/etc",
        "/lib",
        "/lib64",
        "/proc",
        "/sbin",
        "/sys",
        "/usr",
    )
)


def _validate_rel_parts(rel: str, label: str) -> tuple[str, ...]:
    if (
        not isinstance(rel, str)
        or not rel
        or "\x00" in rel
        or "\\" in rel
        or rel.startswith("/")
    ):
        raise ValueError(f"{label} must be a safe non-empty relative path, got {rel!r}")
    parts = tuple(rel.split("/"))
    if any(p in ("", ".", "..") for p in parts):
        raise ValueError(f"{label} contains unsafe path segment: {rel!r}")
    return parts


def _validate_private_stage_root(stage_root: Path) -> Path:
    raw = str(stage_root)
    if not raw or "\x00" in raw:
        raise ValueError(f"invalid stage_root: {raw!r}")
    try:
        st = os.lstat(stage_root)
    except OSError as exc:
        raise ValueError(f"stage_root is not accessible ({stage_root}): {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"refusing symlink stage_root: {stage_root}")
    if not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"stage_root is not a directory: {stage_root}")

    root_resolved = stage_root.resolve(strict=True)
    if root_resolved in _FORBIDDEN_STAGE_ROOTS:
        raise ValueError(f"refusing live or system root as stage_root: {root_resolved}")
    for anc in _FORBIDDEN_STAGE_ANCESTORS:
        if anc in root_resolved.parents:
            raise ValueError(
                f"refusing stage_root inside system tree {anc}: {root_resolved}"
            )

    try:
        live_home = Path.home().resolve()
    except RuntimeError:
        live_home = None
    if live_home is not None:
        if root_resolved == live_home:
            raise ValueError(f"refusing live user home as stage_root: {root_resolved}")
        for sub in (live_home / ".config", live_home / ".local"):
            if root_resolved == sub or sub in root_resolved.parents:
                raise ValueError(
                    f"refusing stage_root inside live user config tree: {root_resolved}"
                )

    return root_resolved


def _read_json_nofollow(
    root_fd: int, rel_parts: tuple[str, ...], label: str
) -> tuple[Any | None, list[str]]:
    cur_fd = root_fd
    opened: list[int] = []
    try:
        for part in rel_parts[:-1]:
            cur_fd = os.open(
                part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=cur_fd
            )
            opened.append(cur_fd)
        file_fd = os.open(
            rel_parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=cur_fd
        )
        opened.append(file_fd)
        raw_bytes = _read_regular_fd_bounded(
            file_fd, _MAX_CONFIG_BYTES, f"{label}: {'/'.join(rel_parts)}"
        )
        text = raw_bytes.decode("utf-8")
    except (OSError, ValueError) as exc:
        return None, [f"{label}: unable to safely read {'/'.join(rel_parts)}: {exc}"]
    except UnicodeDecodeError as exc:
        return None, [f"{label}: invalid UTF-8 in {'/'.join(rel_parts)}: {exc}"]
    finally:
        for fd in reversed(opened):
            os.close(fd)
    try:
        return json.loads(text), []
    except json.JSONDecodeError as exc:
        return None, [f"{label}: malformed JSON in {'/'.join(rel_parts)}: {exc}"]


def _preflight_fresh_target(root_fd: int, rel_parts: tuple[str, ...]) -> None:
    """Verify no ancestor is a symlink/non-dir and the final target does not already exist."""
    cur_fd = root_fd
    opened: list[int] = []
    try:
        for idx, part in enumerate(rel_parts[:-1]):
            try:
                st = os.lstat(part, dir_fd=cur_fd)
            except FileNotFoundError:
                return
            if stat.S_ISLNK(st.st_mode):
                raise ValueError(
                    f"refusing unsafe symlink ancestor in destination path: {'/'.join(rel_parts[: idx + 1])}"
                )
            if not stat.S_ISDIR(st.st_mode):
                raise ValueError(
                    f"refusing non-directory ancestor in destination path: {'/'.join(rel_parts[: idx + 1])}"
                )
            cur_fd = os.open(
                part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=cur_fd
            )
            opened.append(cur_fd)

        try:
            os.lstat(rel_parts[-1], dir_fd=cur_fd)
        except FileNotFoundError:
            return
        raise ValueError(
            f"refusing to overwrite existing destination {'/'.join(rel_parts)}; "
            "stage_steamvr_user_config writes fresh configs into a fresh private user tree only"
        )
    except OSError as exc:
        raise ValueError(
            f"destination preflight failed for {'/'.join(rel_parts)}: {exc}"
        ) from exc
    finally:
        for fd in reversed(opened):
            os.close(fd)


def _write_fresh_json_nofollow(
    root_fd: int, rel_parts: tuple[str, ...], doc: dict[str, Any]
) -> None:
    """Create missing directories without following symlinks and write a fresh file via O_CREAT|O_EXCL|O_NOFOLLOW."""
    payload = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
    cur_fd = root_fd
    opened: list[int] = []
    try:
        for idx, part in enumerate(rel_parts[:-1]):
            try:
                os.mkdir(part, 0o755, dir_fd=cur_fd)
            except FileExistsError:
                pass
            try:
                cur_fd = os.open(
                    part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=cur_fd
                )
            except OSError as exc:
                raise ValueError(
                    f"refusing unsafe destination directory {'/'.join(rel_parts[: idx + 1])}: {exc}"
                ) from exc
            opened.append(cur_fd)

        try:
            file_fd = os.open(
                rel_parts[-1],
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                0o644,
                dir_fd=cur_fd,
            )
        except OSError as exc:
            raise ValueError(
                f"refusing to create {'/'.join(rel_parts)}: {exc}"
            ) from exc
        opened.append(file_fd)

        view = memoryview(payload)
        written = 0
        while written < len(view):
            n = os.write(file_fd, view[written:])
            if n <= 0:
                raise ValueError(f"short write while staging {'/'.join(rel_parts)}")
            written += n
        os.fchmod(file_fd, 0o644)
    finally:
        for fd in reversed(opened):
            os.close(fd)
