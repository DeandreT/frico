# SPDX-License-Identifier: MIT
"""Root-confined lookup, symlink handling and bounded reads."""

from __future__ import annotations

import os
from pathlib import Path, PurePosixPath
import stat
from typing import cast

MAX_TEXT_FILE_BYTES = 1 * 1024 * 1024

MAX_SYMLINK_DEPTH = 16


def _is_within_root(candidate: Path, root_real: Path) -> bool:
    return candidate == root_real or root_real in candidate.parents


def _record_rejected(rejected: list[str], message: str) -> None:
    if message not in rejected:
        rejected.append(message)


def _targets_rootfs_devnull(root_real: Path, current: Path, raw_target: str) -> bool:
    """Return True iff symlink target ``raw_target`` from ``current`` normalizes to rootfs ``/dev/null`` without escaping."""
    if raw_target.startswith("/"):
        norm_parts: list[str] = []
        raw_iter = PurePosixPath(raw_target.lstrip("/")).parts
    else:
        rel_cur = current.relative_to(root_real)
        norm_parts = list(rel_cur.parts) if rel_cur != Path(".") else []
        raw_iter = PurePosixPath(raw_target).parts
    for seg in raw_iter:
        if seg in ("", "."):
            continue
        if seg == "..":
            if not norm_parts:
                return False
            norm_parts.pop()
        else:
            norm_parts.append(seg)
    return norm_parts == ["dev", "null"]


def _resolve_in_root_status(
    root_real: Path,
    rel_path: str,
    rejected: list[str],
    *,
    expect_dir: bool = False,
    detect_devnull_mask: bool = False,
) -> tuple[str, Path | None]:
    """Resolve ``rel_path`` component-by-component strictly inside ``root_real``.

    Never probes the host filesystem outside ``root_real``. Relative symlinks
    escaping above ``root_real``, explicit ``..`` escapes, and symlink loops are
    rejected and recorded in ``rejected``. Absolute symlinks are remapped
    strictly inside ``root_real`` (chroot semantics).

    Returns ``(status, resolved_path)`` where ``status`` is one of:
      - ``"ok"``: resolved inside ``root_real`` with expected kind (dir or regular file)
      - ``"absent"``: entry or non-symlink ancestor cleanly does not exist
      - ``"masked_devnull"``: (when ``detect_devnull_mask=True``) symlink target normalizes to rootfs ``/dev/null``
      - ``"masked_devnull_parent"``: (when ``detect_devnull_mask=True``) an ancestor symlink normalizes to ``/dev/null``
      - ``"dangling_symlink"``: a followed symlink target does not exist inside ``root_real``
      - ``"wrong_kind"``: non-directory ancestor or final file type does not match ``expect_dir``
      - ``"unreadable"``: ``os.lstat``/``os.readlink`` failed (e.g. permission denied)
      - ``"blocked"``: path traversal escape or symlink loop/depth limit exceeded (recorded in ``rejected``)
    """
    clean_label = "/" + rel_path.lstrip("/")
    pending: list[str] = [
        p for p in PurePosixPath(rel_path.lstrip("/")).parts if p not in ("", ".")
    ]
    current: Path = root_real
    hops = 0
    symlink_parts_remaining = 0

    while pending:
        part = pending.pop(0)
        from_symlink = symlink_parts_remaining > 0
        if from_symlink:
            symlink_parts_remaining -= 1
        if part in ("", "."):
            continue
        if part == "..":
            if current == root_real:
                _record_rejected(
                    rejected, f"{clean_label}: path traversal escapes rootfs"
                )
                return "blocked", None
            current = current.parent
            continue

        nxt = current / part
        try:
            st = os.lstat(nxt)
        except FileNotFoundError:
            return ("dangling_symlink" if from_symlink else "absent"), None
        except NotADirectoryError:
            return "wrong_kind", None
        except OSError:
            return "unreadable", None

        if stat.S_ISLNK(st.st_mode):
            hops += 1
            if hops > MAX_SYMLINK_DEPTH:
                _record_rejected(
                    rejected, f"{clean_label}: symlink loop/depth limit exceeded"
                )
                return "blocked", None
            try:
                raw_target = os.readlink(nxt)
            except OSError:
                return "unreadable", None

            if detect_devnull_mask and _targets_rootfs_devnull(
                root_real, current, raw_target
            ):
                return (
                    "masked_devnull" if not pending else "masked_devnull_parent"
                ), None

            if raw_target.startswith("/"):
                current = root_real
                target_parts = [
                    p
                    for p in PurePosixPath(raw_target.lstrip("/")).parts
                    if p not in ("", ".")
                ]
            else:
                target_parts = [
                    p for p in PurePosixPath(raw_target).parts if p not in ("", ".")
                ]
            pending = target_parts + pending
            symlink_parts_remaining += len(target_parts)
            continue

        if pending and not stat.S_ISDIR(st.st_mode):
            return "wrong_kind", None
        current = nxt

    # Every iteration derives a Path from the starting Path via .parent or /.
    resolved = cast("Path", current)
    if not _is_within_root(resolved, root_real):
        _record_rejected(rejected, f"{clean_label}: resolved outside rootfs")
        return "blocked", None

    try:
        final_st = os.lstat(resolved)
    except FileNotFoundError:
        return "absent", None
    except OSError:
        return "unreadable", None
    if expect_dir:
        return (
            ("ok", resolved) if stat.S_ISDIR(final_st.st_mode) else ("wrong_kind", None)
        )
    return ("ok", resolved) if stat.S_ISREG(final_st.st_mode) else ("wrong_kind", None)


def _resolve_in_root(
    root_real: Path,
    rel_path: str,
    rejected: list[str],
    *,
    expect_dir: bool = False,
) -> Path | None:
    """Resolve ``rel_path`` component-by-component strictly inside ``root_real``."""
    status, resolved = _resolve_in_root_status(
        root_real,
        rel_path,
        rejected,
        expect_dir=expect_dir,
        detect_devnull_mask=False,
    )
    return resolved if status == "ok" else None


def _read_bounded_text(
    path: Path, max_bytes: int = MAX_TEXT_FILE_BYTES
) -> tuple[str | None, str | None]:
    """Read a regular file without following symlinks within a strict byte cap."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        return None, f"I/O error opening {path.name}: {exc}"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            os.close(fd)
            return None, f"Skipped non-regular file {path.name}"
        fh = os.fdopen(fd, "rb")
    except OSError as exc:
        try:
            os.close(fd)
        except OSError:
            pass
        return None, f"I/O error inspecting {path.name}: {exc}"

    with fh:
        try:
            raw = fh.read(max_bytes + 1)
        except OSError as exc:
            return None, f"I/O error reading {path.name}: {exc}"

    if len(raw) > max_bytes:
        return None, f"Skipped oversized text file {path.name} (> {max_bytes} bytes)"
    return raw.decode("utf-8", errors="replace"), None


def _safe_read_text(
    root_real: Path, rel_path: str, rejected: list[str], warnings: list[str]
) -> str | None:
    target = _resolve_in_root(root_real, rel_path, rejected, expect_dir=False)
    if target is None:
        return None
    text, err = _read_bounded_text(target, MAX_TEXT_FILE_BYTES)
    if err:
        warnings.append(f"/{rel_path.lstrip('/')}: {err}")
    return text


def _safe_list_regular_files(
    root_real: Path,
    rel_dir: str,
    suffix: str,
    rejected: list[str],
    warnings: list[str],
) -> list[tuple[str, Path]]:
    base = _resolve_in_root(root_real, rel_dir, rejected, expect_dir=True)
    if base is None:
        return []
    try:
        entries = sorted(os.scandir(base), key=lambda e: e.name)
    except OSError as exc:
        warnings.append(f"/{rel_dir.strip('/')}: cannot read directory ({exc})")
        return []

    out: list[tuple[str, Path]] = []
    prefix = rel_dir.strip("/")
    for entry in entries:
        if suffix and not entry.name.endswith(suffix):
            continue
        rel = f"{prefix}/{entry.name}" if prefix else entry.name
        resolved = _resolve_in_root(root_real, rel, rejected, expect_dir=False)
        if resolved is not None:
            out.append((f"/{rel}", resolved))
    return out
