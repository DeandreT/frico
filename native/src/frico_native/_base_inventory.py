# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Bounded base inventory and confined usr-merge lookups."""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
import json
import os
from pathlib import Path
import stat
from types import ModuleType
from typing import Any, TypedDict

from ._imports import repo_root
from .safety import PathSafetyError

MAX_BASE_ENTRIES = 250_000
MAX_BASE_DEPTH = 64
MAX_CONFLICT_HASH_BYTES = 128 * 1024 * 1024
MAX_PASSWD_BYTES = 1 * 1024 * 1024
MAX_TOML_BYTES = 512 * 1024
MAX_UNIT_BYTES = 64 * 1024
MAX_SYMLINK_HOPS = 16

# Representative non-GPU device firmware paths checked read-only (never bundled or copied by Frico).
NON_GPU_KEY_FIRMWARE_CHECK_PATHS: tuple[str, ...] = (
    "usr/lib/firmware/ath11k/QCA6390/hw2.0/amss.bin",
    "usr/lib/firmware/ath11k/QCA6390/hw2.0/m3.bin",
    "usr/lib/firmware/ath11k/QCA6390/hw2.0/board.bin",
    "usr/lib/firmware/qca/htbtfw20.tlv",
    "usr/lib/firmware/qca/htnv20.bin",
    "usr/lib/firmware/slpi.mdt",
    "usr/lib/firmware/adsp.mdt",
    "usr/lib/firmware/venus.mdt",
)

# Representative device firmware paths checked read-only (never bundled or copied by Frico).
# Adreno 650 paths mirror frico_target.catalog.ADRENO_650_FIRMWARE_CONTRACT statically so
# importing base_compare stays lazy wrt frico_target; full lookup evaluation (including
# co-located legacy flat a650_sqe.fw + a650_gmu.bin fallback) runs lazily via frico_target.catalog.
KEY_FIRMWARE_CHECK_PATHS: tuple[str, ...] = (
    "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt",
    "usr/lib/firmware/qcom/a650_sqe.fw",
    "usr/lib/firmware/qcom/a650_gmu.bin",
    *NON_GPU_KEY_FIRMWARE_CHECK_PATHS,
)

# OpenXR active runtime paths that take precedence over /etc/openxr/1/active_runtime.json.
OPENXR_HIGHER_PRECEDENCE_PATHS: tuple[str, ...] = (
    "etc/xdg/openxr/1/active_runtime.aarch64.json",
    "etc/xdg/openxr/1/active_runtime.json",
    "etc/openxr/1/active_runtime.aarch64.json",
)


class BaseCompareError(ValueError):
    """Raised when an offline base rootfs cannot be safely inspected or compared."""


@dataclass(frozen=True)
class _BaseEntry:
    canonical_path: str
    raw_rel_path: str
    host_path: Path
    kind: str  # "dir", "file", "symlink"
    mode: int
    uid: int
    gid: int
    size: int
    linkname: str | None = None


class BaseScan(TypedDict):
    entries: dict[str, _BaseEntry]
    total_scanned: int
    truncated: bool
    regular_file_count: int
    estimated_regular_file_bytes: int
    largest_regular_file_bytes: int
    largest_regular_file_path: str | None
    special_files: list[str]
    suid_sgid_files: list[str]
    escaping_symlinks: list[str]
    escaping_symlink_paths: frozenset[str]
    usr_merge_violations: list[str]
    distinct_uid_gids: list[tuple[int, int]]
    non_empty_home_entries: list[str]
    non_root_passwd_accounts: list[str]


@lru_cache(maxsize=8)
def _load_repo_json(rel_path: str) -> dict[str, Any]:
    """Load a checked-in sibling JSON manifest strictly read-only from inside repo_root."""
    rroot = repo_root().resolve()
    target = (rroot / rel_path).resolve()
    if not target.is_relative_to(rroot):
        raise BaseCompareError(f"Sibling manifest escaped repository root: {rel_path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(target, flags)
    except OSError as exc:
        raise BaseCompareError(
            f"Cannot read sibling manifest {rel_path}: {exc}"
        ) from exc
    try:
        with os.fdopen(fd, "rb", closefd=False) as fh:
            data = json.loads(fh.read(2 * 1024 * 1024).decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BaseCompareError(f"Invalid sibling manifest {rel_path}: {exc}") from exc
    finally:
        os.close(fd)
    if not isinstance(data, dict):
        raise BaseCompareError(f"Sibling manifest {rel_path} must be a JSON object")
    return data


def _map_usr_merge_path(
    rel_path: str,
    kind: str,
    linkname: str | None,
    sys_vfs: ModuleType,
) -> tuple[str | None, str | None]:
    """Map ``rel_path`` through canonical usr-merge rules.

    Returns ``(mapped_path, violation_message)``. ``mapped_path`` is ``None`` when
    a canonical usr-merge alias symlink itself (e.g. ``bin -> usr/bin``) is valid
    and does not represent a colliding regular entry.
    """
    aliases: tuple[tuple[str, str], ...] = sys_vfs.USR_MERGE_PREFIXES
    alias_map = dict(aliases)
    if rel_path in alias_map:
        expected_dir = alias_map[rel_path]
        if kind == "symlink":
            assert linkname is not None
            try:
                resolved = sys_vfs.resolve_virtual_symlink(rel_path, linkname)
            except Exception as exc:  # noqa: BLE001 - Turn sibling lookup failures into confined rejection.
                return None, f"Usr-merge alias /{rel_path} symlink escapes root: {exc}"
            if resolved != expected_dir:
                return None, (
                    f"Usr-merge alias /{rel_path} points to /{resolved}, expected /{expected_dir}"
                )
            return None, None
        if kind == "dir":
            return expected_dir, None
        return (
            None,
            f"Non-directory {kind} sits directly at usr-merge alias /{rel_path}",
        )

    for alias_prefix, canonical_prefix in aliases:
        prefix_slash = alias_prefix + "/"
        if rel_path.startswith(prefix_slash):
            suffix = rel_path[len(prefix_slash) :]
            return f"{canonical_prefix}/{suffix}", None

    return rel_path, None


def _canonicalize_virtual_lookup(rel_path: str, sys_vfs: ModuleType) -> str:
    norm = rel_path.lstrip("/")
    aliases: tuple[tuple[str, str], ...] = sys_vfs.USR_MERGE_PREFIXES
    for alias_prefix, canonical_prefix in aliases:
        if norm == alias_prefix:
            return canonical_prefix
        prefix_slash = alias_prefix + "/"
        if norm.startswith(prefix_slash):
            return f"{canonical_prefix}/{norm[len(prefix_slash) :]}"
    return norm


def _implicit_usr_merge_parents(sys_vfs: ModuleType) -> frozenset[str]:
    """Return strict ancestor directories of canonical usr-merge targets (e.g. 'usr', 'run')."""
    parents: set[str] = set()
    for _, canonical_prefix in sys_vfs.USR_MERGE_PREFIXES:
        parts = [p for p in canonical_prefix.split("/") if p]
        for idx in range(1, len(parts)):
            parents.add("/".join(parts[:idx]))
    return frozenset(parents)


def _resolve_entry_in_base(
    entries: dict[str, _BaseEntry],
    rel_path: str,
    sys_vfs: ModuleType,
    *,
    escaping_symlink_paths: frozenset[str] = frozenset(),
    max_symlink_hops: int = MAX_SYMLINK_HOPS,
) -> tuple[_BaseEntry | None, str | None, str | None]:
    """Follow internal symlinks (leaf and ancestor) strictly inside ``entries`` without touching host paths.

    Accounts for implicit usr-merge parent directories (such as ``usr`` when split-usr
    ``bin/`` or ``lib/`` entries are mapped into ``usr/bin`` or ``usr/lib`` without a
    physical ``usr/`` directory) and re-canonicalizes recombined symlink targets plus
    remaining suffixes against ``sys_vfs.USR_MERGE_PREFIXES`` while preserving strict
    in-root confinement.

    Returns ``(entry, resolved_rel_path, error_reason)``.
    """
    cur_canon = _canonicalize_virtual_lookup(rel_path, sys_vfs)
    pending = [seg for seg in cur_canon.split("/") if seg and seg != "."]
    if not pending:
        return None, None, "missing"

    implicit_parents = _implicit_usr_merge_parents(sys_vfs)

    def _has_mapped_children(dir_rel: str) -> bool:
        prefix = dir_rel + "/"
        return any(k.startswith(prefix) for k in entries)

    resolved: list[str] = []
    hops = 0
    while pending:
        seg = pending.pop(0)
        if seg == "" or seg == ".":
            continue
        if seg == "..":
            if not resolved:
                return None, None, "escaping_symlink"
            resolved.pop()
            if not pending:
                dir_rel = "/".join(resolved)
                if not dir_rel:
                    return None, None, "not_regular_file"
                dir_ent = entries.get(dir_rel)
                if dir_ent is not None:
                    return dir_ent, dir_rel, None
                if dir_rel in implicit_parents and _has_mapped_children(dir_rel):
                    return None, None, "not_regular_file"
                return None, None, "missing"
            recombined = "/".join([*resolved, *pending])
            canon_recombined = _canonicalize_virtual_lookup(recombined, sys_vfs)
            if canon_recombined != recombined:
                resolved = []
                pending = [p for p in canon_recombined.split("/") if p and p != "."]
            continue

        cand_rel = "/".join([*resolved, seg])
        if cand_rel in escaping_symlink_paths:
            return None, None, "escaping_symlink"
        ent = entries.get(cand_rel)
        if ent is None:
            if cand_rel in implicit_parents and _has_mapped_children(cand_rel):
                if not pending:
                    return None, None, "not_regular_file"
                resolved.append(seg)
                continue
            return None, None, "dangling_symlink" if hops > 0 else "missing"
        if ent.kind == "symlink":
            hops += 1
            if hops > max_symlink_hops:
                return None, None, "symlink_loop"
            if not ent.linkname:
                return None, None, "empty_symlink"
            try:
                next_rel = sys_vfs.resolve_virtual_symlink(cand_rel, ent.linkname)
            except Exception:  # noqa: BLE001 - Turn sibling lookup failures into confined rejection.
                return None, None, "escaping_symlink"
            next_parts = [p for p in next_rel.split("/") if p and p != "."]
            combined = "/".join([*next_parts, *pending])
            if not combined:
                return None, None, "not_regular_file"
            canon_combined = _canonicalize_virtual_lookup(combined, sys_vfs)
            resolved = []
            pending = [p for p in canon_combined.split("/") if p and p != "."]
            if not pending:
                return None, None, "not_regular_file"
            continue
        if pending and ent.kind != "dir":
            return None, None, "dangling_symlink" if hops > 0 else "missing"
        resolved.append(seg)
        if not pending:
            return ent, cand_rel, None
    return None, None, "missing"


def _probe_base_firmware_file(
    entries: dict[str, _BaseEntry],
    rel_path: str,
    sys_vfs: ModuleType,
    *,
    escaping_symlink_paths: frozenset[str] = frozenset(),
) -> tuple[str, str | None, str | None]:
    """Inspect ``rel_path`` strictly inside scanned ``entries`` for a regular firmware file."""
    ent, resolved, err = _resolve_entry_in_base(
        entries, rel_path, sys_vfs, escaping_symlink_paths=escaping_symlink_paths
    )
    if ent is None or resolved is None:
        return err or "missing", None, err
    if ent.kind != "file":
        return (
            "not_regular_file",
            "/" + resolved,
            f"expected regular file, got {ent.kind}",
        )
    return "present", "/" + resolved, None


def _verify_confined_aarch64_elf(
    entries: dict[str, _BaseEntry],
    rel_path: str,
    sys_vfs: ModuleType,
    sf_elf: ModuleType,
    *,
    require_executable: bool = False,
    require_world_executable: bool = False,
) -> tuple[bool, str | None, str]:
    """Verify ``rel_path`` resolves inside ``entries`` to a compatible AArch64 ELF64 LE file.

    Follows normal confined in-tree symlinks (e.g. ``usr/bin/python3 -> python3.13``)
    while refusing escaping symlinks and loops. Ordinary shared libraries leave
    ``require_executable=False`` so ``0644`` ``.so`` files remain valid, while executables
    and daemons check execute permission bits on the resolved regular file.
    """
    ent, resolved, err = _resolve_entry_in_base(entries, rel_path, sys_vfs)
    if ent is None or resolved is None:
        return False, None, err or "missing"
    if ent.kind != "file":
        return False, "/" + resolved, f"not_regular_file:{ent.kind}"
    if require_world_executable:
        if (ent.mode & 0o111) == 0:
            return False, "/" + resolved, f"not_executable:mode_{ent.mode:04o}"
        if (ent.mode & 0o111) != 0o111:
            return (
                False,
                "/" + resolved,
                f"not_executable_for_unprivileged_user:mode_{ent.mode:04o}",
            )
    elif require_executable and not (ent.mode & 0o100):
        return False, "/" + resolved, f"not_executable:mode_{ent.mode:04o}"
    try:
        analysis = sf_elf.analyze_elf(
            ent.host_path, display_path="/" + resolved, follow_symlinks=False
        )
    except Exception as exc:  # noqa: BLE001 - Turn sibling lookup failures into confined rejection.
        return False, "/" + resolved, f"not_valid_elf:{exc}"
    if analysis.abi_verdict != "compatible":
        return (
            False,
            "/" + resolved,
            f"incompatible_elf:{analysis.machine_name}:{analysis.abi_verdict}",
        )
    return True, "/" + resolved, "verified_aarch64_elf"


def _read_regular_text_nofollow(path: Path, max_bytes: int) -> str | None:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            return None
        with os.fdopen(fd, "rb", closefd=False) as fh:
            raw = fh.read(max_bytes + 1)
        if len(raw) > max_bytes:
            return None
        return raw.decode("utf-8", errors="replace")
    except OSError:
        return None
    finally:
        os.close(fd)


def _scan_base_metadata(
    base_dir: Path,
    sys_vfs: ModuleType,
    *,
    excluded_paths: frozenset[str] = frozenset(),
    max_entries: int = MAX_BASE_ENTRIES,
    max_depth: int = MAX_BASE_DEPTH,
    max_passwd_bytes: int = MAX_PASSWD_BYTES,
    max_symlink_hops: int = MAX_SYMLINK_HOPS,
) -> BaseScan:
    """Bounded read-only lstat/readlink walk of ``base_dir`` without following symlinks."""
    entries: dict[str, _BaseEntry] = {}
    special_files: list[str] = []
    suid_sgid_files: list[str] = []
    escaping_symlinks: list[str] = []
    escaping_symlink_paths: set[str] = set()
    usr_merge_violations: list[str] = []
    non_empty_home_entries: list[str] = []
    distinct_uid_gids: set[tuple[int, int]] = set()
    total_scanned = 0
    regular_file_count = 0
    estimated_regular_file_bytes = 0
    largest_regular_file_bytes = 0
    largest_regular_file_path: str | None = None
    truncated = False
    excluded_link_parts = {path.rsplit("/", 1)[-1] for path in excluded_paths}

    def _walk(cur_dir: Path, rel_parts: list[str], depth: int) -> None:
        nonlocal total_scanned, regular_file_count, estimated_regular_file_bytes
        nonlocal largest_regular_file_bytes, largest_regular_file_path, truncated
        if depth > max_depth:
            raise BaseCompareError(
                f"Base rootfs directory nesting exceeds safety depth ({max_depth}) at /{'/'.join(rel_parts)}"
            )
        try:
            dirents = sorted(os.scandir(cur_dir), key=lambda e: e.name)
        except OSError as exc:
            raise BaseCompareError(
                f"Cannot scan base rootfs directory {cur_dir}: {exc}"
            ) from exc

        for dirent in dirents:
            if dirent.name in (".", ".."):
                continue
            child_rel_parts = [*rel_parts, dirent.name]
            raw_rel = "/".join(child_rel_parts)
            if raw_rel in excluded_paths:
                continue
            if total_scanned >= max_entries:
                truncated = True
                return
            total_scanned += 1

            child = Path(dirent.path)
            st = os.lstat(child)
            distinct_uid_gids.add((st.st_uid, st.st_gid))

            if (
                raw_rel.startswith("home/")
                and len(child_rel_parts) >= 2
                and len(non_empty_home_entries) < 32
            ):
                non_empty_home_entries.append("/" + raw_rel)

            mode = stat.S_IMODE(st.st_mode)

            if stat.S_ISDIR(st.st_mode):
                if mode & 0o6000:
                    suid_sgid_files.append(f"/{raw_rel} (dir mode {mode:04o})")
                mapped, viol = _map_usr_merge_path(raw_rel, "dir", None, sys_vfs)
                if viol:
                    usr_merge_violations.append(viol)
                elif mapped is not None:
                    entries.setdefault(
                        mapped,
                        _BaseEntry(
                            canonical_path=mapped,
                            raw_rel_path=raw_rel,
                            host_path=child,
                            kind="dir",
                            mode=mode,
                            uid=st.st_uid,
                            gid=st.st_gid,
                            size=0,
                        ),
                    )
                _walk(child, child_rel_parts, depth + 1)
                if truncated:
                    return
            elif stat.S_ISLNK(st.st_mode):
                target = os.readlink(child)
                if excluded_link_parts.intersection(target.split("/")):
                    # The legacy base auditors can follow in-root links. In the
                    # home-free session comparison, refuse aliases before those reads.
                    raise PathSafetyError(
                        "The offline base contains a link that may enter an excluded user tree."
                    )
                try:
                    sys_vfs.resolve_virtual_symlink(raw_rel, target)
                except Exception as exc:  # noqa: BLE001 - Turn sibling lookup failures into confined rejection.
                    escaping_symlinks.append(f"/{raw_rel} -> {target!r} ({exc})")
                    escaping_symlink_paths.add(
                        _canonicalize_virtual_lookup(raw_rel, sys_vfs)
                    )
                    continue
                mapped, viol = _map_usr_merge_path(raw_rel, "symlink", target, sys_vfs)
                if viol:
                    usr_merge_violations.append(viol)
                elif mapped is not None:
                    entries[mapped] = _BaseEntry(
                        canonical_path=mapped,
                        raw_rel_path=raw_rel,
                        host_path=child,
                        kind="symlink",
                        mode=0o777,
                        uid=st.st_uid,
                        gid=st.st_gid,
                        size=len(target.encode("utf-8")),
                        linkname=target,
                    )
            elif stat.S_ISREG(st.st_mode):
                regular_file_count += 1
                estimated_regular_file_bytes += st.st_size
                if (
                    largest_regular_file_path is None
                    or st.st_size > largest_regular_file_bytes
                ):
                    largest_regular_file_bytes = st.st_size
                    largest_regular_file_path = "/" + raw_rel
                if mode & 0o6000:
                    suid_sgid_files.append(f"/{raw_rel} (mode {mode:04o})")
                mapped, viol = _map_usr_merge_path(raw_rel, "file", None, sys_vfs)
                if viol:
                    usr_merge_violations.append(viol)
                elif mapped is not None:
                    entries[mapped] = _BaseEntry(
                        canonical_path=mapped,
                        raw_rel_path=raw_rel,
                        host_path=child,
                        kind="file",
                        mode=mode,
                        uid=st.st_uid,
                        gid=st.st_gid,
                        size=st.st_size,
                    )
            else:
                special_files.append(f"/{raw_rel} (mode {stat.S_IFMT(st.st_mode):#o})")

    _walk(base_dir, [], 0)

    non_root_passwd_accounts: list[str] = []
    passwd_ent = None
    if not excluded_paths:
        passwd_ent, _, _ = _resolve_entry_in_base(
            entries, "etc/passwd", sys_vfs, max_symlink_hops=max_symlink_hops
        )
    if passwd_ent is not None and passwd_ent.kind == "file":
        txt = _read_regular_text_nofollow(passwd_ent.host_path, max_passwd_bytes)
        if txt:
            for line in txt.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split(":")
                if len(parts) >= 3:
                    try:
                        uid_val = int(parts[2])
                    except ValueError:
                        continue
                    if uid_val != 0:
                        non_root_passwd_accounts.append(f"{parts[0]}:{uid_val}")

    return {
        "entries": entries,
        "total_scanned": total_scanned,
        "truncated": truncated,
        "regular_file_count": regular_file_count,
        "estimated_regular_file_bytes": estimated_regular_file_bytes,
        "largest_regular_file_bytes": largest_regular_file_bytes,
        "largest_regular_file_path": largest_regular_file_path,
        "special_files": sorted(special_files),
        "suid_sgid_files": sorted(suid_sgid_files),
        "escaping_symlinks": sorted(escaping_symlinks),
        "escaping_symlink_paths": frozenset(escaping_symlink_paths),
        "usr_merge_violations": sorted(usr_merge_violations),
        "distinct_uid_gids": sorted(distinct_uid_gids),
        "non_empty_home_entries": sorted(non_empty_home_entries),
        "non_root_passwd_accounts": sorted(non_root_passwd_accounts),
    }
