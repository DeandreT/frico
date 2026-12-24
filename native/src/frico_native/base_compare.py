# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Strictly read-only, confined comparison against an offline prepared ARM64 base rootfs.

Reuses ``frico_steamframe.{elf_audit,rootfs_audit,steamos_manager,systemd_vm}``,
``frico_system.{integrity,vfs}``, and pinned sibling metadata manifests read-only
without executing any binaries, manager daemons, or services, and without modifying
the base tree.
"""

from __future__ import annotations

import configparser
from dataclasses import dataclass
from functools import lru_cache
import json
import os
from pathlib import Path
import re
import stat
from typing import Any

from ._imports import (
    import_frico_steamframe,
    import_frico_steamframe_extras,
    import_frico_system,
    import_frico_target,
    import_system_audio,
    import_system_network,
    repo_root,
)
from .pins import KNOWN_OVERLAY_CONFLICT_GUIDANCE
from .safety import PathSafetyError, validate_offline_base_dir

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

_LIBPIPEWIRE_VER_RE = re.compile(r"^libpipewire-0\.3\.so\.0\.(\d+)\.(\d+)$")
_POWEROFF_ACTION_RE = re.compile(
    r"^\s*(?:SuccessAction|FailureAction)\s*=\s*poweroff\b", re.IGNORECASE
)
_DECK_EXPLICIT_VARIANTS = frozenset({"steamdeck", "jupiter", "galileo"})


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
        raise BaseCompareError(f"Cannot read sibling manifest {rel_path}: {exc}") from exc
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
    sys_vfs: Any,
) -> tuple[str | None, str | None]:
    """Map ``rel_path`` through canonical usr-merge rules.

    Returns ``(mapped_path, violation_message)``. ``mapped_path`` is ``None`` when
    a canonical usr-merge alias symlink itself (e.g. ``bin -> usr/bin``) is valid
    and does not represent a colliding regular entry.
    """
    alias_map = dict(sys_vfs.USR_MERGE_PREFIXES)
    if rel_path in alias_map:
        expected_dir = alias_map[rel_path]
        if kind == "symlink":
            assert linkname is not None
            try:
                resolved = sys_vfs.resolve_virtual_symlink(rel_path, linkname)
            except Exception as exc:
                return None, f"Usr-merge alias /{rel_path} symlink escapes root: {exc}"
            if resolved != expected_dir:
                return None, (
                    f"Usr-merge alias /{rel_path} points to /{resolved}, expected /{expected_dir}"
                )
            return None, None
        if kind == "dir":
            return expected_dir, None
        return None, f"Non-directory {kind} sits directly at usr-merge alias /{rel_path}"

    for alias_prefix, canonical_prefix in sys_vfs.USR_MERGE_PREFIXES:
        prefix_slash = alias_prefix + "/"
        if rel_path.startswith(prefix_slash):
            suffix = rel_path[len(prefix_slash) :]
            return f"{canonical_prefix}/{suffix}", None

    return rel_path, None


def _canonicalize_virtual_lookup(rel_path: str, sys_vfs: Any) -> str:
    norm = rel_path.lstrip("/")
    for alias_prefix, canonical_prefix in sys_vfs.USR_MERGE_PREFIXES:
        if norm == alias_prefix:
            return canonical_prefix
        prefix_slash = alias_prefix + "/"
        if norm.startswith(prefix_slash):
            return f"{canonical_prefix}/{norm[len(prefix_slash):]}"
    return norm


def _implicit_usr_merge_parents(sys_vfs: Any) -> frozenset[str]:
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
    sys_vfs: Any,
    *,
    escaping_symlink_paths: frozenset[str] = frozenset(),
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
            if hops > MAX_SYMLINK_HOPS:
                return None, None, "symlink_loop"
            if not ent.linkname:
                return None, None, "empty_symlink"
            try:
                next_rel = sys_vfs.resolve_virtual_symlink(cand_rel, ent.linkname)
            except Exception:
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
    sys_vfs: Any,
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
        return "not_regular_file", "/" + resolved, f"expected regular file, got {ent.kind}"
    return "present", "/" + resolved, None


def _verify_confined_aarch64_elf(
    entries: dict[str, _BaseEntry],
    rel_path: str,
    sys_vfs: Any,
    sf_elf: Any,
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
            return False, "/" + resolved, f"not_executable_for_unprivileged_user:mode_{ent.mode:04o}"
    elif require_executable:
        if not (ent.mode & 0o100):
            return False, "/" + resolved, f"not_executable:mode_{ent.mode:04o}"
    try:
        analysis = sf_elf.analyze_elf(
            ent.host_path, display_path="/" + resolved, follow_symlinks=False
        )
    except Exception as exc:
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
    base_dir: Path, sys_vfs: Any, *, excluded_paths: frozenset[str] = frozenset(),
) -> dict[str, Any]:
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
        if depth > MAX_BASE_DEPTH:
            raise BaseCompareError(
                f"Base rootfs directory nesting exceeds safety depth ({MAX_BASE_DEPTH}) at /{'/'.join(rel_parts)}"
            )
        try:
            dirents = sorted(os.scandir(cur_dir), key=lambda e: e.name)
        except OSError as exc:
            raise BaseCompareError(f"Cannot scan base rootfs directory {cur_dir}: {exc}") from exc

        for dirent in dirents:
            if dirent.name in (".", ".."):
                continue
            child_rel_parts = [*rel_parts, dirent.name]
            raw_rel = "/".join(child_rel_parts)
            if raw_rel in excluded_paths:
                continue
            if total_scanned >= MAX_BASE_ENTRIES:
                truncated = True
                return
            total_scanned += 1

            child = Path(dirent.path)
            st = os.lstat(child)
            distinct_uid_gids.add((st.st_uid, st.st_gid))

            if raw_rel.startswith("home/") and len(child_rel_parts) >= 2:
                if len(non_empty_home_entries) < 32:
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
                    raise PathSafetyError("The offline base contains a link that may enter an excluded user tree.")
                try:
                    sys_vfs.resolve_virtual_symlink(raw_rel, target)
                except Exception as exc:
                    escaping_symlinks.append(f"/{raw_rel} -> {target!r} ({exc})")
                    escaping_symlink_paths.add(_canonicalize_virtual_lookup(raw_rel, sys_vfs))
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
                if largest_regular_file_path is None or st.st_size > largest_regular_file_bytes:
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
        passwd_ent, _, _ = _resolve_entry_in_base(entries, "etc/passwd", sys_vfs)
    if passwd_ent is not None and passwd_ent.kind == "file":
        txt = _read_regular_text_nofollow(passwd_ent.host_path, MAX_PASSWD_BYTES)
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


def _detect_vm_and_smoke_contamination(
    entries: dict[str, _BaseEntry],
    sys_vfs: Any,
    sf_systemd_vm: Any,
) -> list[dict[str, Any]]:
    """Detect Frico VM/QEMU mock XR, synthetic machine-id, smoke units, auto-poweroff, and joint probe."""
    hits: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str]] = set()

    def _add(category: str, path: str, reason: str) -> None:
        key = (category, path)
        if key not in seen_keys:
            seen_keys.add(key)
            hits.append({"category": category, "path": path, "reason": reason})

    synthetic_machine_ids = {
        sf_systemd_vm.DETERMINISTIC_TEST_MACHINE_ID.strip().lower(),
        "0" * 32,
    }

    for rel, ent in sorted(entries.items()):
        base_name = rel.rsplit("/", 1)[-1]

        # 1. Frico VM mock OpenXR manifest/library, CPU Lavapipe ICD, & VM probe binaries
        if (
            rel == "etc/openxr/frico_mock_runtime.json"
            or (
                rel.startswith(("etc/openxr/", "usr/share/openxr/"))
                and "frico_mock_runtime" in base_name
            )
        ):
            _add(
                "vm_mock_openxr",
                "/" + rel,
                "Frico VM/QEMU mock OpenXR runtime manifest must not appear on a native PICO 4 rootfs.",
            )
        if rel.startswith("usr/lib/") and "libfrico_mock_openxr_runtime.so" in base_name:
            _add(
                "vm_mock_openxr",
                "/" + rel,
                "Frico VM/QEMU mock OpenXR shared library must not appear on a native PICO 4 rootfs.",
            )
        if (
            rel.startswith(("usr/share/vulkan/icd.d/", "etc/vulkan/icd.d/"))
            and base_name.startswith("lvp_icd")
            and base_name.endswith(".json")
        ):
            _add(
                "emulation_lavapipe",
                "/" + rel,
                "CPU software Vulkan Lavapipe ICD must not appear on a native PICO 4 rootfs (requires Mesa Turnip).",
            )
        if rel.startswith("usr/lib/") and (
            base_name == "libvulkan_lvp.so" or base_name.startswith("libvulkan_lvp.so.")
        ):
            _add(
                "emulation_lavapipe",
                "/" + rel,
                "CPU software Vulkan Lavapipe library must not appear on a native PICO 4 rootfs (requires Mesa Turnip).",
            )
        if rel in ("usr/bin/frico-xr-probe", "usr/local/bin/frico-xr-probe"):
            _add(
                "vm_joint_probe",
                "/" + rel,
                "Frico VM/QEMU test probe binary must not be baked into a native PICO 4 rootfs.",
            )

        # 2. QEMU smoke targets/services & joint probe units/scripts
        if rel.startswith(("etc/systemd/system/", "usr/lib/systemd/system/")):
            sub_parts = rel.split("/")[3:]
            if any(
                part.startswith(("frico-steamframe-", "frico-vm-"))
                for part in sub_parts
            ):
                category = (
                    "vm_joint_probe"
                    if any("joint-probe" in part for part in sub_parts)
                    else "qemu_smoke_unit"
                )
                _add(
                    category,
                    "/" + rel,
                    "Frico QEMU verification smoke/joint-probe systemd artifact is non-deployment test config.",
                )

            if rel in ("etc/systemd/system/default.target", "usr/lib/systemd/system/default.target"):
                if ent.kind == "symlink" and ent.linkname:
                    low_tgt = ent.linkname.lower()
                    if "frico-steamframe-smoke.target" in low_tgt or "poweroff.target" in low_tgt:
                        _add(
                            "qemu_auto_poweroff",
                            "/" + rel,
                            f"default.target points to non-deployment smoke/poweroff target ({ent.linkname!r}).",
                        )

            # Scan custom units under /etc/systemd/system/ for QEMU auto-poweroff actions
            if (
                rel.startswith("etc/systemd/system/")
                and ent.kind == "file"
                and base_name.endswith((".service", ".target"))
            ):
                txt = _read_regular_text_nofollow(ent.host_path, MAX_UNIT_BYTES)
                if txt:
                    for raw_line in txt.splitlines():
                        line = raw_line.strip()
                        if not line or line.startswith(("#", ";")):
                            continue
                        if _POWEROFF_ACTION_RE.match(line):
                            _add(
                                "qemu_auto_poweroff",
                                "/" + rel,
                                f"Custom systemd unit declares auto-poweroff directive ({line!r}); unsafe for native rootfs.",
                            )
                            break

        if rel.startswith("usr/libexec/frico/") and base_name.startswith(
            ("frico-steamframe-", "frico-vm-")
        ):
            category = "vm_joint_probe" if "joint-probe" in base_name else "qemu_smoke_unit"
            _add(
                category,
                "/" + rel,
                "Frico QEMU verification smoke/joint-probe helper script is non-deployment test code.",
            )

    # 3. Synthetic Frico test /etc/machine-id and VM test /etc/hostname
    mid_ent, mid_resolved, _ = _resolve_entry_in_base(entries, "etc/machine-id", sys_vfs)
    if mid_ent is not None and mid_ent.kind == "file":
        txt = _read_regular_text_nofollow(mid_ent.host_path, 512)
        if txt is not None:
            val = txt.strip().lower()
            if val in synthetic_machine_ids or val.startswith("f1c057ea"):
                _add(
                    "synthetic_machine_id",
                    "/" + (mid_resolved or "etc/machine-id"),
                    f"Synthetic Frico QEMU test machine-id ({val!r}) is forbidden on a native rootfs.",
                )

    host_ent, host_resolved, _ = _resolve_entry_in_base(entries, "etc/hostname", sys_vfs)
    if host_ent is not None and host_ent.kind == "file":
        txt = _read_regular_text_nofollow(host_ent.host_path, 256)
        if txt is not None and txt.strip().lower() == "frico-steamframe-vm":
            _add(
                "qemu_smoke_unit",
                "/" + (host_resolved or "etc/hostname"),
                "Frico QEMU test hostname 'frico-steamframe-vm' detected in base rootfs.",
            )

    # 4. Active OpenXR manifests pointing at Frico mock runtime
    for oxr_rel in (
        "etc/openxr/1/active_runtime.json",
        "etc/openxr/1/active_runtime.aarch64.json",
        "etc/xdg/openxr/1/active_runtime.json",
        "etc/xdg/openxr/1/active_runtime.aarch64.json",
    ):
        raw_ent = entries.get(oxr_rel)
        if raw_ent is not None and raw_ent.kind == "symlink" and raw_ent.linkname:
            if "frico_mock_runtime" in raw_ent.linkname:
                _add(
                    "vm_mock_openxr",
                    "/" + oxr_rel,
                    f"Active OpenXR runtime symlink points to Frico mock runtime ({raw_ent.linkname!r}).",
                )
        res_ent, _, _ = _resolve_entry_in_base(entries, oxr_rel, sys_vfs)
        if res_ent is not None and res_ent.kind == "file":
            txt = _read_regular_text_nofollow(res_ent.host_path, MAX_UNIT_BYTES)
            if txt and "libfrico_mock_openxr_runtime" in txt:
                _add(
                    "vm_mock_openxr",
                    "/" + oxr_rel,
                    "Active OpenXR runtime manifest references libfrico_mock_openxr_runtime.",
                )

    return hits


def _parse_pacman_desc(text: str) -> dict[str, str]:
    """Parse %KEY% single-value sections from a pacman local DB ``desc`` file."""
    out: dict[str, str] = {}
    cur_key: str | None = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            cur_key = None
            continue
        if line.startswith("%") and line.endswith("%") and len(line) > 2:
            cur_key = line[1:-1]
            continue
        if cur_key is not None and cur_key not in out:
            out[cur_key] = line
    return out


def _check_pipewire_abi(
    entries: dict[str, _BaseEntry],
    sys_vfs: Any,
    sys_integrity: Any,
    sf_elf: Any,
) -> dict[str, Any]:
    """Verify PipeWire 1:1.6.8 ABI against ``system/audio/audio_abi_pins.json`` and pacman desc."""
    audio_pins = _load_repo_json("system/audio/audio_abi_pins.json")
    abi_contract = audio_pins.get("abi_contract") or {}
    expected_digests = audio_pins.get("expected_member_digests") or {}

    req_libpw_rel = str(
        abi_contract.get("required_libpipewire_soname_file", "usr/lib/libpipewire-0.3.so.0.1608.0")
    )
    pinned_libpw_sha = (expected_digests.get(req_libpw_rel) or {}).get("sha256")
    pinned_spa_sha = (
        expected_digests.get("usr/lib/spa-0.2/alsa/libspa-alsa.so") or {}
    ).get("sha256")

    # 1. Inspect actual pacman local desc files (never infer from directory name alone)
    pw_local_dirs = sorted(
        path[len("var/lib/pacman/local/") :]
        for path, ent in entries.items()
        if ent.kind == "dir"
        and path.startswith("var/lib/pacman/local/pipewire-audio-")
        and "/" not in path[len("var/lib/pacman/local/") :]
    )
    pacman_desc_versions: list[dict[str, Any]] = []
    pacman_epoch_1_6_8_confirmed = False
    pacman_version_mismatch = False
    for dname in pw_local_dirs:
        desc_rel = f"var/lib/pacman/local/{dname}/desc"
        desc_ent, _, _ = _resolve_entry_in_base(entries, desc_rel, sys_vfs)
        if desc_ent is None or desc_ent.kind != "file":
            pacman_desc_versions.append(
                {
                    "dir": dname,
                    "desc_present": False,
                    "name": None,
                    "version": None,
                    "epoch_1_6_8_match": None,
                }
            )
            continue
        desc_txt = _read_regular_text_nofollow(desc_ent.host_path, MAX_UNIT_BYTES)
        parsed = _parse_pacman_desc(desc_txt or "")
        pkg_name = parsed.get("NAME")
        pkg_ver = parsed.get("VERSION")
        if pkg_name == "pipewire-audio" and isinstance(pkg_ver, str) and pkg_ver:
            is_exact_168 = pkg_ver == "1:1.6.8" or pkg_ver.startswith("1:1.6.8-")
            if is_exact_168:
                pacman_epoch_1_6_8_confirmed = True
            else:
                pacman_version_mismatch = True
            pacman_desc_versions.append(
                {
                    "dir": dname,
                    "desc_present": True,
                    "name": pkg_name,
                    "version": pkg_ver,
                    "epoch_1_6_8_match": is_exact_168,
                }
            )
        else:
            pacman_desc_versions.append(
                {
                    "dir": dname,
                    "desc_present": True,
                    "name": pkg_name,
                    "version": pkg_ver,
                    "epoch_1_6_8_match": None,
                }
            )

    # 2. Check actual runtime AArch64 ELF files under root
    libpw_ok, libpw_resolved, libpw_detail = _verify_confined_aarch64_elf(
        entries, req_libpw_rel, sys_vfs, sf_elf
    )
    libpw_pin_match = False
    if libpw_ok and libpw_resolved and pinned_libpw_sha:
        ent = entries.get(libpw_resolved.lstrip("/"))
        if ent is not None and ent.kind == "file":
            try:
                sha, _ = sys_integrity.sha256_file_bounded(
                    ent.host_path, max_bytes=MAX_CONFLICT_HASH_BYTES, follow_symlinks=False
                )
                libpw_pin_match = sha == pinned_libpw_sha
            except Exception:
                libpw_pin_match = False

    spa_ok, spa_resolved, spa_detail = _verify_confined_aarch64_elf(
        entries, "usr/lib/spa-0.2/alsa/libspa-alsa.so", sys_vfs, sf_elf
    )
    spa_pin_match = False
    if spa_ok and spa_resolved and pinned_spa_sha:
        ent = entries.get(spa_resolved.lstrip("/"))
        if ent is not None and ent.kind == "file":
            try:
                sha, _ = sys_integrity.sha256_file_bounded(
                    ent.host_path, max_bytes=MAX_CONFLICT_HASH_BYTES, follow_symlinks=False
                )
                spa_pin_match = sha == pinned_spa_sha
            except Exception:
                spa_pin_match = False

    # Detect other libpipewire-0.3.so.0.<minor>.<patch> versions indicating ABI mismatch
    other_libpw_versions: list[str] = []
    for path in sorted(entries):
        if not path.startswith("usr/lib/") or "/" in path[len("usr/lib/") :]:
            continue
        fname = path[len("usr/lib/") :]
        m = _LIBPIPEWIRE_VER_RE.match(fname)
        if m and path != req_libpw_rel:
            other_libpw_versions.append("/" + path)

    if pacman_version_mismatch or (other_libpw_versions and not libpw_ok):
        abi_status = "mismatch"
        matches_168: bool | None = False
    elif (libpw_pin_match or spa_pin_match) and not pacman_version_mismatch:
        abi_status = "verified_pin_match"
        matches_168 = True
    elif pacman_epoch_1_6_8_confirmed and libpw_ok and spa_ok:
        abi_status = "compatible_version_unpinned_binary"
        matches_168 = True
    else:
        abi_status = "unknown"
        matches_168 = None

    return {
        "abi_status": abi_status,
        "matches_overpressure_abi_1_6_8": matches_168,
        "required_depend": abi_contract.get("required_pipewire_audio_depend", "pipewire-audio=1:1.6.8"),
        "required_libpipewire_path": "/" + req_libpw_rel,
        "libpipewire_1608_aarch64_verified": libpw_ok,
        "libpipewire_1608_pin_match": libpw_pin_match,
        "libpipewire_detail": libpw_detail,
        "base_spa_alsa_aarch64_verified": spa_ok,
        "base_spa_alsa_pin_match": spa_pin_match,
        "base_spa_alsa_detail": spa_detail,
        "other_libpipewire_versions": other_libpw_versions,
        "pacman_pipewire_audio_desc": pacman_desc_versions,
        "staged_non_destructively": True,
        "abi_pins_source": "system/audio/audio_abi_pins.json",
        "note": (
            "/usr/lib/overpressure-spa-alsa/libspa-alsa.so is staged non-destructively and is ABI-locked "
            "to pipewire-audio=1:1.6.8; only replace /usr/lib/spa-0.2/alsa/libspa-alsa.so when exact "
            "PipeWire epoch 1:1.6.8 runtime ELF/desc evidence is verified."
        ),
    }


def _check_base_credibility_and_os(
    entries: dict[str, _BaseEntry],
    total_scanned: int,
    rootfs_audit: dict[str, Any],
    sys_vfs: Any,
    sys_integrity: Any,
    sf_elf: Any,
    *,
    truncated: bool = False,
) -> dict[str, Any]:
    """Verify minimum credible ARM64 Linux base rootfs and resolve shared SteamOS 3.x branding."""
    sf_manifest = _load_repo_json("steamframe/manifests/steamframe_systemd_257_foss.json")
    pinned_os_rel_sha = (
        (sf_manifest.get("expected_member_digests") or {}).get("usr/lib/os-release") or {}
    ).get("sha256")
    expected_sf_facts = sf_manifest.get("expected_guest_facts") or {}

    os_release = rootfs_audit.get("os_release") or {}
    has_os_release = bool(os_release.get("ID", "").strip())

    # Hash actual os-release file (prefer /usr/lib/os-release, fall back to /etc/os-release)
    os_rel_sha: str | None = None
    os_rel_source: str | None = None
    for cand in ("usr/lib/os-release", "etc/os-release"):
        ent, resolved, _ = _resolve_entry_in_base(entries, cand, sys_vfs)
        if ent is not None and ent.kind == "file" and resolved is not None:
            try:
                os_rel_sha, _ = sys_integrity.sha256_file_bounded(
                    ent.host_path, max_bytes=MAX_UNIT_BYTES, follow_symlinks=False
                )
                os_rel_source = "/" + resolved
                break
            except Exception:
                pass

    os_release_matches_pinned_steamframe = bool(
        pinned_os_rel_sha and os_rel_sha and os_rel_sha == pinned_os_rel_sha
    )

    ld_ok, ld_res, ld_det = _verify_confined_aarch64_elf(
        entries, "usr/lib/ld-linux-aarch64.so.1", sys_vfs, sf_elf
    )
    libc_ok, libc_res, libc_det = _verify_confined_aarch64_elf(
        entries, "usr/lib/libc.so.6", sys_vfs, sf_elf
    )

    init_ok, init_res, init_det = _verify_confined_aarch64_elf(
        entries, "usr/lib/systemd/systemd", sys_vfs, sf_elf, require_executable=True
    )
    if not init_ok:
        alt_ok, alt_res, alt_det = _verify_confined_aarch64_elf(
            entries, "usr/bin/init", sys_vfs, sf_elf, require_executable=True
        )
        if alt_ok:
            init_ok, init_res, init_det = alt_ok, alt_res, alt_det

    credible_arm64_core = bool(
        not truncated and total_scanned > 0 and has_os_release and ld_ok and libc_ok and init_ok
    )

    # Check explicit Steam Deck hardware variant or x86_64 Steam Deck mirror in pacman configs
    variant = os_release.get("VARIANT_ID", "").strip().lower()
    os_id = os_release.get("ID", "").strip().lower()
    codename = os_release.get("VERSION_CODENAME", "").strip().lower()
    ver_id = os_release.get("VERSION_ID", "").strip().lower()

    pacman_servers_text = ""
    for pconf in ("etc/pacman.conf", "etc/pacman.d/mirrorlist"):
        ent, _, _ = _resolve_entry_in_base(entries, pconf, sys_vfs)
        if ent is not None and ent.kind == "file":
            txt = _read_regular_text_nofollow(ent.host_path, MAX_TOML_BYTES) or ""
            for line in txt.splitlines():
                active = line.split("#", 1)[0].strip().lower()
                if active.startswith("server") and "=" in active:
                    pacman_servers_text += " " + active

    explicit_steam_deck_variant = any(tok in variant for tok in _DECK_EXPLICIT_VARIANTS)
    explicit_steam_deck_mirror = "steamdeck-packages.steamos.cloud/archlinux-mirror" in pacman_servers_text

    elf_summary = rootfs_audit.get("elf_summary") or {}
    verdict_counts = elf_summary.get("verdict_counts") or {}
    has_disqualifying_elf_sample = (
        verdict_counts.get("incompatible", 0) > 0
        or verdict_counts.get("compatible", 0) == 0
    )
    has_mixed_sampled_x86 = (
        verdict_counts.get("fex_x86_shard", 0) > 0
        and verdict_counts.get("compatible", 0) > 0
    )

    raw_os_class = rootfs_audit.get("os_classification", "unknown")
    effective_os_class = raw_os_class
    os_class_note: str | None = None
    confirmed_steam_deck_block = False

    if explicit_steam_deck_variant or explicit_steam_deck_mirror:
        confirmed_steam_deck_block = True
        effective_os_class = "steam_deck_os"
        os_class_note = (
            "Base declares an explicit Steam Deck variant and/or x86_64 Steam Deck Pacman mirror; "
            "refusing as Steam Deck OS (incompatible with ARM64 PICO 4)."
        )
    elif raw_os_class == "steam_deck_os":
        shared_steamos3_frame_compatible = (
            not truncated
            and os_id == str(expected_sf_facts.get("os_release_id", "steamos")).lower()
            and credible_arm64_core
            and not has_disqualifying_elf_sample
            and (
                os_release_matches_pinned_steamframe
                or codename == str(expected_sf_facts.get("os_release_codename", "holo")).lower()
                or ver_id.startswith("3.")
            )
        )
        if shared_steamos3_frame_compatible:
            effective_os_class = "steam_frame_os"
            if has_mixed_sampled_x86:
                os_class_note = (
                    "Base /usr/lib/os-release carries shared SteamOS 3.x / holo branding "
                    f"(pinned_frame_os_release_sha256_match={os_release_matches_pinned_steamframe}) "
                    "with verified AArch64 ELF init/loader/libc and zero Steam Deck variant or x86_64 mirror; "
                    "accepted for ARM64 Steam Frame separate overlay review despite sampled mixed x86/x86_64 "
                    "binaries (which still block frico_system rootless subset ext4 assembly)."
                )
            else:
                os_class_note = (
                    "Base /usr/lib/os-release carries shared SteamOS 3.x / holo branding "
                    f"(pinned_frame_os_release_sha256_match={os_release_matches_pinned_steamframe}) "
                    "with verified AArch64 ELF init/loader/libc and zero Steam Deck variant, x86_64 mirror, "
                    "or foreign-arch ELFs; accepted as ARM64 Steam Frame OS rather than x86_64 Steam Deck OS."
                )
        elif truncated:
            os_class_note = (
                "Base rootfs scan was capped/truncated before completion; SteamOS 3.x classification "
                "cannot be confirmed as ARM64 Steam Frame OS and remains inconclusive."
            )
        else:
            confirmed_steam_deck_block = True
    elif truncated:
        os_class_note = (
            "Base rootfs scan was capped/truncated before completion; base credibility is inconclusive."
        )

    return {
        "is_empty": total_scanned == 0,
        "scan_complete": not truncated,
        "tree_scan_truncated": truncated,
        "has_os_release": has_os_release,
        "os_release_path": os_rel_source,
        "os_release_sha256": os_rel_sha,
        "os_release_matches_pinned_steamframe_filesystem": os_release_matches_pinned_steamframe,
        "aarch64_loader": {"verified": ld_ok, "resolved_path": ld_res, "detail": ld_det},
        "aarch64_libc": {"verified": libc_ok, "resolved_path": libc_res, "detail": libc_det},
        "aarch64_init": {"verified": init_ok, "resolved_path": init_res, "detail": init_det},
        "credible_arm64_base": credible_arm64_core,
        "raw_os_classification": raw_os_class,
        "effective_os_classification": effective_os_class,
        "os_classification_note": os_class_note,
        "confirmed_steam_deck_block": confirmed_steam_deck_block,
        "explicit_steam_deck_variant": explicit_steam_deck_variant,
        "explicit_steam_deck_mirror": explicit_steam_deck_mirror,
    }


def _merge_nm_ini_files(
    ordered_files: list[tuple[str, str]],
) -> tuple[dict[str, dict[str, str]], list[str]]:
    """Merge NetworkManager INI files strictly read-only in precedence order."""
    merged: dict[str, dict[str, str]] = {}
    parse_errors: list[str] = []
    for path_label, text in ordered_files:
        cp = configparser.ConfigParser(interpolation=None)
        cp.optionxform = str
        try:
            cp.read_string(text)
        except configparser.Error as exc:
            parse_errors.append(f"Malformed NetworkManager config {path_label}: {exc}")
            continue
        for section in cp.sections():
            sec_map = merged.setdefault(section, {})
            for k, v in cp.items(section):
                sec_map[k.strip()] = v.strip()
    return merged, parse_errors


def _evaluate_base_wifi_integration(
    entries: dict[str, _BaseEntry],
    *,
    nm_ok: bool,
    nm_detail: str,
    iwd_daemon_ok: bool,
    iwd_detail: str,
    bluetoothd_ok: bool,
    include_wifi: bool,
    target_dir: Path | None,
    sys_vfs: Any,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Read-only base NetworkManager/iwd/systemd.link/BlueZ check reusing ``system/network``."""
    net_mod = import_system_network()
    semantic_conflicts: list[dict[str, Any]] = []
    blocking_errors: list[str] = []
    warnings: list[str] = []

    # 1. Collect base NetworkManager config files in NetworkManager.conf(5) precedence
    ordered_nm_files: list[tuple[str, str]] = []
    observed_nm_paths: list[str] = []
    base_dropin_by_name: dict[str, tuple[str, str]] = {}
    has_steamos_defaults = False
    stock_dropin_conflict = False

    main_ent, main_res, _ = _resolve_entry_in_base(entries, "etc/NetworkManager/NetworkManager.conf", sys_vfs)
    if main_ent is not None and main_ent.kind == "file":
        txt = _read_regular_text_nofollow(main_ent.host_path, MAX_TOML_BYTES)
        if txt is not None:
            p = "/" + (main_res or "etc/NetworkManager/NetworkManager.conf")
            ordered_nm_files.append((p, txt))
            observed_nm_paths.append(p)

    for prefix in ("usr/lib/NetworkManager/conf.d/", "etc/NetworkManager/conf.d/"):
        for rel, ent in sorted(entries.items()):
            if not rel.startswith(prefix) or "/" in rel[len(prefix) :] or not rel.endswith(".conf"):
                continue
            if ent.kind != "file":
                continue
            txt = _read_regular_text_nofollow(ent.host_path, MAX_TOML_BYTES)
            if txt is None:
                continue
            name = rel[len(prefix) :]
            if name == "10-steamos-defaults.conf":
                has_steamos_defaults = True
            base_dropin_by_name[name] = ("/" + rel, txt)
            observed_nm_paths.append("/" + rel)

    merged_dropin_by_name = dict(base_dropin_by_name)
    # Layer target/overlay's 50-pico4-wifi-*.conf when target_dir is available
    if target_dir is not None:
        ov_nm_dir = target_dir / "overlay" / "etc" / "NetworkManager" / "conf.d"
        for fname in ("50-pico4-wifi-address.conf", "50-pico4-wifi-autoconnect.conf"):
            cand = ov_nm_dir / fname
            if not os.path.islink(cand) and cand.is_file():
                txt = _read_regular_text_nofollow(cand, MAX_TOML_BYTES)
                if txt is not None:
                    merged_dropin_by_name[fname] = (f"target/overlay:/etc/NetworkManager/conf.d/{fname}", txt)

    dropin_basename = net_mod.DROPIN_REL_PATH.rsplit("/", 1)[-1]
    dropin_text = _read_regular_text_nofollow(net_mod.DROPIN_FILE, MAX_UNIT_BYTES) or ""
    if include_wifi:
        existing_45 = entries.get(net_mod.DROPIN_REL_PATH)
        if existing_45 is not None:
            existing_txt = (
                _read_regular_text_nofollow(existing_45.host_path, MAX_UNIT_BYTES)
                if existing_45.kind == "file"
                else None
            )
            if existing_45.kind != "file" or existing_txt != dropin_text:
                stock_dropin_conflict = True
                msg = (
                    f"Base already contains /{net_mod.DROPIN_REL_PATH} with differing content or kind; "
                    "refusing to replace existing NetworkManager configuration."
                )
                blocking_errors.append(msg)
        merged_dropin_by_name[dropin_basename] = (f"wifi-overlay:/{net_mod.DROPIN_REL_PATH}", dropin_text)

    for fname in sorted(merged_dropin_by_name):
        ordered_nm_files.append(merged_dropin_by_name[fname])

    active_nm, nm_parse_errors = _merge_nm_ini_files(ordered_nm_files)
    parsed_nm = net_mod.ParsedNmConfig(
        header_files=tuple(p for p, _ in ordered_nm_files),
        active=active_nm,
        defaults={"device": {"wifi.backend": "wpa_supplicant"}},
    )
    eff_backend_val, eff_backend_src = parsed_nm.get_effective("device", "wifi.backend")

    nm_validation_errors: list[str] = list(nm_parse_errors)
    if include_wifi:
        nm_validation_errors.extend(
            net_mod.validate_nm_effective_config(
                parsed_nm,
                require_iwd=True,
                check_steamos_defaults=has_steamos_defaults,
            )
        )
        if not has_steamos_defaults:
            warnings.append(
                "Base lacks /usr/lib/NetworkManager/conf.d/10-steamos-defaults.conf; "
                "SteamOS DNS/IPv6-privacy/powersave defaults were not verified."
            )
    elif observed_nm_paths:
        # Read-only safety check even when --include-wifi is off
        polkit_val, _ = parsed_nm.get_effective("main", "auth-polkit")
        if polkit_val is not None and polkit_val.lower() in ("false", "0", "no"):
            nm_validation_errors.append(
                f"[main] auth-polkit={polkit_val!r} weakens NetworkManager authorization controls"
            )
        scan_rand_val, _ = parsed_nm.get_effective("device", "wifi.scan-rand-mac-address")
        if scan_rand_val is not None and scan_rand_val.lower() in ("no", "false", "0"):
            nm_validation_errors.append(
                f"[device] wifi.scan-rand-mac-address={scan_rand_val!r} weakens scan MAC randomization privacy"
            )

    higher_priority_override = [
        src_path
        for name, (src_path, txt) in sorted(base_dropin_by_name.items())
        if name > dropin_basename and "wifi.backend" in txt
    ]
    if higher_priority_override and eff_backend_val != "iwd":
        semantic_conflicts.append(
            {
                "id": "networkmanager_wifi_backend_overridden",
                "severity": "error" if include_wifi else "warning",
                "paths": higher_priority_override,
                "detail": (
                    f"Base NetworkManager drop-in(s) {higher_priority_override} override [device] wifi.backend "
                    f"to {eff_backend_val!r}, defeating 45-frico-pico4-wifi-backend.conf (wifi.backend=iwd)."
                ),
            }
        )

    # 2. Combined systemd.link(5) precedence check
    link_files: dict[str, str] = {}
    for prefix in ("usr/lib/systemd/network/", "etc/systemd/network/"):
        for rel, ent in sorted(entries.items()):
            if not rel.startswith(prefix) or "/" in rel[len(prefix) :] or not rel.endswith(".link"):
                continue
            if ent.kind != "file":
                continue
            txt = _read_regular_text_nofollow(ent.host_path, MAX_UNIT_BYTES)
            if txt is not None:
                link_files[rel[len(prefix) :]] = txt
    if target_dir is not None:
        tlink = target_dir / "overlay" / "usr" / "lib" / "systemd" / "network" / "10-pico4-wlan.link"
        if not os.path.islink(tlink) and tlink.is_file():
            txt = _read_regular_text_nofollow(tlink, MAX_UNIT_BYTES)
            if txt is not None and "10-pico4-wlan.link" not in link_files:
                link_files["10-pico4-wlan.link"] = txt

    link_policy: dict[str, Any] | None = None
    if link_files and ("10-pico4-wlan.link" in link_files or include_wifi):
        link_policy = net_mod.validate_link_policy(link_files)
        if not link_policy.get("passed"):
            semantic_conflicts.append(
                {
                    "id": "systemd_link_wlan0_precedence_conflict",
                    "severity": "error" if include_wifi else "warning",
                    "paths": [f"/usr/lib/systemd/network/{n}" for n in link_policy.get("evaluated_order", [])],
                    "detail": "; ".join(link_policy.get("errors", [])),
                }
            )

    # 3. BlueZ base config validation (when present in base)
    bt_main_ent, _, _ = _resolve_entry_in_base(entries, "etc/bluetooth/main.conf", sys_vfs)
    bt_input_ent, _, _ = _resolve_entry_in_base(entries, "etc/bluetooth/input.conf", sys_vfs)
    bluez_check: dict[str, Any] | None = None
    if (bt_main_ent is not None and bt_main_ent.kind == "file") or (
        bt_input_ent is not None and bt_input_ent.kind == "file"
    ):
        main_txt = (
            _read_regular_text_nofollow(bt_main_ent.host_path, MAX_UNIT_BYTES) or ""
            if bt_main_ent is not None and bt_main_ent.kind == "file"
            else "[General]\nPrivacy = device\n"
        )
        input_txt = (
            _read_regular_text_nofollow(bt_input_ent.host_path, MAX_UNIT_BYTES) or ""
            if bt_input_ent is not None and bt_input_ent.kind == "file"
            else ""
        )
        bluez_check = net_mod.validate_bluez_configs(main_txt, input_txt)
        if not bluez_check.get("passed"):
            semantic_conflicts.append(
                {
                    "id": "bluez_config_incompatibility",
                    "severity": "error" if include_wifi else "warning",
                    "paths": ["/etc/bluetooth/main.conf", "/etc/bluetooth/input.conf"],
                    "detail": "; ".join(bluez_check.get("errors", [])),
                }
            )

    if include_wifi:
        if not nm_ok:
            blocking_errors.append(
                f"--include-wifi requires verified executable AArch64 /usr/bin/NetworkManager daemon in base rootfs ({nm_detail})"
            )
        if not iwd_daemon_ok:
            blocking_errors.append(
                f"--include-wifi requires verified executable AArch64 /usr/lib/iwd/iwd daemon in base rootfs "
                f"({iwd_detail}; CLI tools such as iwctl do not satisfy daemon checks)"
            )
        if nm_validation_errors:
            blocking_errors.append(
                "--include-wifi effective NetworkManager configuration failed validation: "
                + "; ".join(nm_validation_errors)
            )
        if link_policy is not None and not link_policy.get("passed"):
            blocking_errors.append(
                "--include-wifi systemd.link precedence failed: "
                + "; ".join(link_policy.get("errors", []))
            )
        if bluez_check is not None and not bluez_check.get("passed"):
            blocking_errors.append(
                "--include-wifi base BlueZ configuration failed validation: "
                + "; ".join(bluez_check.get("errors", []))
            )
        if not bluetoothd_ok:
            warnings.append(
                "Base lacks verified AArch64 /usr/lib/bluetooth/bluetoothd daemon; "
                "QCA6390 Bluetooth 5.1 support is absent from base."
            )

    return (
        {
            "opt_in_wifi_included": include_wifi,
            "base_daemons": {
                "NetworkManager": nm_ok,
                "iwd": iwd_daemon_ok,
                "bluetoothd": bluetoothd_ok,
            },
            "nm_config_files_observed": sorted(observed_nm_paths),
            "has_steamos_defaults": has_steamos_defaults,
            "effective_wifi_backend": {"value": eff_backend_val, "source": eff_backend_src},
            "stock_dropin_conflict": stock_dropin_conflict,
            "nm_validation_errors": nm_validation_errors,
            "link_policy": link_policy,
            "bluez_config_check": bluez_check,
            "blocking_errors": blocking_errors,
            "warnings": warnings,
            "wifi_activated": False,
            "auto_connect_enabled": False,
            "services_activated": False,
            "hardware_wifi_bt_verified": False,
        },
        semantic_conflicts,
    )


def _evaluate_base_standalone_session_integration(
    entries: dict[str, _BaseEntry],
    *,
    verified_turnip: bool,
    openxr_loader_ok: bool,
    basalt_libs_ok: bool,
    systemctl_ok: bool,
    systemctl_detail: str,
    env_ok: bool,
    env_detail: str,
    python3_ok: bool,
    python3_detail: str,
    include_standalone_session: bool,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Verify actual base runtime prerequisites and safety invariants for standalone Monado+Basalt."""
    semantic_conflicts: list[dict[str, Any]] = []
    blocking_errors: list[str] = []
    warnings: list[str] = []

    pre_enabled_links = sorted(
        "/" + rel
        for rel in entries
        if rel.startswith(("etc/systemd/user/", "usr/lib/systemd/user/"))
        and (".wants/" in rel or ".requires/" in rel)
        and rel.rsplit("/", 1)[-1] == "frico-pico4-monado.service"
    )
    if pre_enabled_links:
        semantic_conflicts.append(
            {
                "id": "standalone_session_pre_enabled",
                "severity": "error" if include_standalone_session else "warning",
                "paths": pre_enabled_links,
                "detail": (
                    "Base rootfs pre-enables frico-pico4-monado.service via systemd user wants/requires symlink; "
                    "standalone session must remain disabled by default."
                ),
            }
        )

    powerkey_conf_present = any(
        p in entries
        for p in (
            "usr/lib/systemd/logind.conf.d/50-pico4-power-key.conf",
            "etc/systemd/logind.conf.d/50-pico4-power-key.conf",
        )
    )
    powerkey_unit_present = any(
        p in entries
        for p in (
            "usr/lib/systemd/system/pico4-powerkey.service",
            "etc/systemd/system/pico4-powerkey.service",
        )
    )
    unsafe_power_key_override = powerkey_conf_present and not powerkey_unit_present
    if unsafe_power_key_override:
        semantic_conflicts.append(
            {
                "id": "unsafe_logind_power_key_override",
                "severity": "error" if include_standalone_session else "warning",
                "paths": ["/usr/lib/systemd/logind.conf.d/50-pico4-power-key.conf"],
                "detail": (
                    "Base sets HandlePowerKey=ignore via 50-pico4-power-key.conf without pico4-powerkey.service; "
                    "power button would be silently ignored."
                ),
            }
        )

    graphics_xr_prereqs_met = bool(
        verified_turnip
        and openxr_loader_ok
        and basalt_libs_ok
        and systemctl_ok
        and env_ok
        and python3_ok
    )

    if include_standalone_session:
        if not verified_turnip:
            blocking_errors.append(
                "--include-standalone-session requires verified AArch64 Mesa Turnip Vulkan ICD "
                "(/usr/share/vulkan/icd.d/freedreno_icd.aarch64.json -> libvulkan_freedreno.so) in base rootfs"
            )
        if not openxr_loader_ok:
            blocking_errors.append(
                "--include-standalone-session requires verified AArch64 /usr/lib/libopenxr_loader.so.1 in base rootfs"
            )
        if not basalt_libs_ok:
            blocking_errors.append(
                "--include-standalone-session requires all pinned AArch64 Basalt runtime shared libraries in base rootfs"
            )
        if not python3_ok:
            blocking_errors.append(
                f"--include-standalone-session requires confined executable AArch64 /usr/bin/python3 in base rootfs ({python3_detail})"
            )
        if not env_ok:
            blocking_errors.append(
                f"--include-standalone-session requires confined executable AArch64 /usr/bin/env in base rootfs ({env_detail})"
            )
        if not systemctl_ok:
            blocking_errors.append(
                f"--include-standalone-session requires confined executable AArch64 /usr/bin/systemctl in base rootfs ({systemctl_detail})"
            )
        if pre_enabled_links:
            blocking_errors.append(
                f"--include-standalone-session refuses pre-enabled frico-pico4-monado.service symlink(s): {pre_enabled_links}"
            )
        if unsafe_power_key_override:
            blocking_errors.append(
                "--include-standalone-session refuses unsafe 50-pico4-power-key.conf without pico4-powerkey.service"
            )
        warnings.append(
            "Standalone session remains disabled by default; live operator provisioning of "
            "pico4-fan.service, pico4-battery-guard.service, firmware, calibration, and DRM panel probe is still required."
        )

    return (
        {
            "opt_in_standalone_session_included": include_standalone_session,
            "enabled_by_default": False,
            "services_activated": False,
            "session_launch_ready": False,
            "real_hardware_safety_verified": False,
            "graphics_xr_prereqs_met": graphics_xr_prereqs_met,
            "python3_runtime_present": python3_ok,
            "env_runtime_present": env_ok,
            "systemctl_runtime_present": systemctl_ok,
            "pre_enabled_unit_links": pre_enabled_links,
            "unsafe_power_key_override": unsafe_power_key_override,
            "blocking_errors": blocking_errors,
            "warnings": warnings,
        },
        semantic_conflicts,
    )


def _check_runtime_prerequisites(
    entries: dict[str, _BaseEntry],
    rootfs_audit: dict[str, Any],
    *,
    base_abs: Path,
    dtb_path: Path | None,
    include_manager_profile: bool,
    include_standalone_session: bool,
    include_wifi: bool,
    include_audio: bool,
    target_dir: Path | None,
    audio_overlay_dir: Path | None,
    expected_target_manifest_sha256: str | None,
    expected_audio_manifest_sha256: str | None,
    require_pinned_audio_plugin: bool,
    scan_truncated: bool = False,
    escaping_symlink_paths: frozenset[str] = frozenset(),
    sf_manager: Any,
    sf_elf: Any,
    sys_vfs: Any,
    sys_integrity: Any,
) -> dict[str, Any]:
    """Check runtime prerequisites and semantic conflicts read-only against ``base_dir``."""
    basalt_delta = _load_repo_json("xr/driver/manifests/pico4_monado_basalt_delta.json")
    required_basalt_sonames: list[str] = list(
        ((basalt_delta.get("expected_linkage_facts") or {}).get("basalt") or {}).get(
            "required_resolved_sonames", []
        )
    )

    def _lib_ok(rel_path: str) -> bool:
        ok, _, _ = _verify_confined_aarch64_elf(
            entries, rel_path, sys_vfs, sf_elf, require_executable=False
        )
        return ok

    def _exec_check(
        rel_path: str, *, require_world_executable: bool = False
    ) -> tuple[bool, str | None, str]:
        return _verify_confined_aarch64_elf(
            entries,
            rel_path,
            sys_vfs,
            sf_elf,
            require_executable=True,
            require_world_executable=require_world_executable,
        )

    verified_turnip = any(
        icd.get("is_turnip_declared") and icd.get("status") == "verified_aarch64_elf"
        for icd in rootfs_audit.get("vulkan_icds", [])
    )

    basalt_present: list[str] = []
    basalt_missing: list[dict[str, str]] = []
    for soname in required_basalt_sonames:
        ok, resolved, detail = _verify_confined_aarch64_elf(
            entries, f"usr/lib/{soname}", sys_vfs, sf_elf, require_executable=False
        )
        if ok:
            basalt_present.append(soname)
        else:
            basalt_missing.append({"soname": soname, "detail": detail})

    nm_ok, _, nm_detail = _exec_check("usr/bin/NetworkManager")
    iwd_daemon_ok, _, iwd_detail = _exec_check("usr/lib/iwd/iwd")
    bluetoothd_ok, _, _ = _exec_check("usr/lib/bluetooth/bluetoothd")
    openxr_loader_ok = _lib_ok("usr/lib/libopenxr_loader.so.1")
    systemd_init_ok, _, _ = _exec_check("usr/lib/systemd/systemd")
    systemctl_ok, systemctl_res, systemctl_detail = _exec_check(
        "usr/bin/systemctl", require_world_executable=True
    )
    env_ok, env_res, env_detail = _exec_check("usr/bin/env", require_world_executable=True)
    python3_ok, python3_res, python3_detail = _exec_check(
        "usr/bin/python3", require_world_executable=True
    )
    pipewire_ok, _, _ = _exec_check("usr/bin/pipewire")
    wireplumber_ok, _, _ = _exec_check("usr/bin/wireplumber")
    gamescope_ok, _, _ = _exec_check("usr/bin/gamescope")

    runtime_components: dict[str, dict[str, Any]] = {
        "glibc_aarch64_loader": {
            "present": _lib_ok("usr/lib/ld-linux-aarch64.so.1") and _lib_ok("usr/lib/libc.so.6"),
            "checked": ["/usr/lib/ld-linux-aarch64.so.1", "/usr/lib/libc.so.6"],
        },
        "systemd_init": {
            "present": systemd_init_ok,
            "checked": ["/usr/lib/systemd/systemd"],
        },
        "systemd_systemctl": {
            "present": systemctl_ok,
            "resolved_path": systemctl_res,
            "detail": systemctl_detail,
            "checked": ["/usr/bin/systemctl"],
        },
        "coreutils_env": {
            "present": env_ok,
            "resolved_path": env_res,
            "detail": env_detail,
            "checked": ["/usr/bin/env"],
        },
        "python3_runtime": {
            "present": python3_ok,
            "resolved_path": python3_res,
            "detail": python3_detail,
            "checked": ["/usr/bin/python3"],
        },
        "mesa_turnip_vulkan_icd": {
            "present": verified_turnip,
            "checked": ["verified aarch64 Freedreno/Turnip ICD ELF via frico_steamframe.audit_rootfs"],
        },
        "openxr_loader": {
            "present": openxr_loader_ok,
            "checked": ["/usr/lib/libopenxr_loader.so.1"],
        },
        "pipewire_wireplumber": {
            "present": pipewire_ok and wireplumber_ok,
            "checked": ["/usr/bin/pipewire", "/usr/bin/wireplumber"],
        },
        "networkmanager_iwd_bluez": {
            "present": nm_ok and iwd_daemon_ok and bluetoothd_ok,
            "daemons": {
                "NetworkManager": nm_ok,
                "iwd": iwd_daemon_ok,
                "bluetoothd": bluetoothd_ok,
            },
            "checked": [
                "/usr/bin/NetworkManager",
                "/usr/lib/iwd/iwd",
                "/usr/lib/bluetooth/bluetoothd",
            ],
            "note": "Checks actual executable AArch64 daemon binaries only; CLI tools (iwctl, bluetoothctl) do not satisfy daemon checks.",
        },
        "gamescope": {
            "present": gamescope_ok,
            "checked": ["/usr/bin/gamescope"],
        },
        "basalt_opencv_runtime_libs": {
            "present": bool(required_basalt_sonames) and len(basalt_missing) == 0,
            "manifest_source": "xr/driver/manifests/pico4_monado_basalt_delta.json",
            "required_sonames": required_basalt_sonames,
            "verified_aarch64_sonames": basalt_present,
            "missing_or_invalid_sonames": basalt_missing,
        },
    }

    missing_runtime_components = sorted(
        k for k, v in runtime_components.items() if not v["present"]
    )

    # Semantic conflict checks
    semantic_conflicts: list[dict[str, Any]] = []

    shadowing_openxr = [
        "/" + p for p in OPENXR_HIGHER_PRECEDENCE_PATHS if p in entries
    ]
    if shadowing_openxr:
        semantic_conflicts.append(
            {
                "id": "openxr_search_order_shadowing",
                "severity": "warning",
                "paths": shadowing_openxr,
                "detail": (
                    "Base rootfs defines higher-precedence OpenXR active_runtime manifest(s) that "
                    "shadow the overlay's /etc/openxr/1/active_runtime.json under Khronos loader search order."
                ),
            }
        )

    fdm_layers = sorted(
        "/" + p
        for p in entries
        if p.endswith("XrApiLayer_VALVE_fdm_injection.json")
    )
    if fdm_layers:
        semantic_conflicts.append(
            {
                "id": "steam_frame_foveation_layer_conflict",
                "severity": "warning",
                "paths": fdm_layers,
                "detail": (
                    "Base rootfs contains Valve Steam Frame eye-tracking foveation OpenXR layer "
                    "(XrApiLayer_VALVE_fdm_injection.json); standard PICO 4 has no eye tracking and "
                    "pico4-swapchain-usage documents a conflict with this layer."
                ),
            }
        )

    pipewire_spa_alsa_status = _check_pipewire_abi(entries, sys_vfs, sys_integrity, sf_elf)

    # SteamOS Manager /usr/share/steamos-manager/devices/*.toml offline DTB shadowing check
    sm_devices_prefix = f"{sf_manager.STEAMOS_MANAGER_DEVICES_DIR}/"
    base_manager_tomls: list[tuple[str, _BaseEntry]] = sorted(
        (path, ent)
        for path, ent in entries.items()
        if path.startswith(sm_devices_prefix)
        and "/" not in path[len(sm_devices_prefix) :]
        and path.endswith(".toml")
        and ent.kind == "file"
    )
    steamos_manager_comparison: dict[str, Any] = {
        "opt_in_manager_profile_included": include_manager_profile,
        "base_profile_files": ["/" + p for p, _ in base_manager_tomls],
        "existing_matching_base_profiles": [],
        "ambiguous_shadowing_with_opt_in_profile": False,
        "offline_match_scope": (
            "Offline TOML/FDT evaluation only; does NOT execute steamos-manager binary, D-Bus, or services."
        ),
        "manager_binary_executed": False,
    }
    if dtb_path is not None and base_manager_tomls:
        parsed_base_profiles: list[dict[str, Any]] = []
        for rel_p, ent in base_manager_tomls:
            txt = _read_regular_text_nofollow(ent.host_path, MAX_TOML_BYTES)
            if txt is None:
                continue
            parsed_base_profiles.append(
                sf_manager.validate_device_config_toml("/" + rel_p, txt)
            )
        if parsed_base_profiles:
            base_only_eval = sf_manager.evaluate_profiles_against_dtb(
                dtb_path, profiles=parsed_base_profiles
            )
            steamos_manager_comparison["existing_matching_base_profiles"] = base_only_eval.get(
                "matched_profiles", []
            )
            if include_manager_profile:
                non_same_path = [
                    p
                    for p in parsed_base_profiles
                    if p.get("path") != f"/{sf_manager.PICO4_PROFILE_RELPATH}"
                ]
                frico_prof = sf_manager.validate_device_config_toml(
                    f"/{sf_manager.PICO4_PROFILE_RELPATH}",
                    sf_manager.render_pico4_identity_profile(),
                )
                combined_eval = sf_manager.evaluate_profiles_against_dtb(
                    dtb_path, profiles=[*non_same_path, frico_prof]
                )
                if combined_eval.get("ambiguous_shadowing"):
                    steamos_manager_comparison["ambiguous_shadowing_with_opt_in_profile"] = True
                    other_paths = [
                        m["profile_path"]
                        for m in combined_eval.get("matched_profiles", [])
                        if m.get("profile_path") != f"/{sf_manager.PICO4_PROFILE_RELPATH}"
                    ]
                    semantic_conflicts.append(
                        {
                            "id": "steamos_manager_profile_shadowing",
                            "severity": "warning",
                            "paths": other_paths,
                            "detail": (
                                "Base rootfs already contains steamos-manager device profile(s) matching "
                                "this PICO 4 DTB. Because steamos-manager scans /usr/share/steamos-manager/devices/*.toml "
                                "in unsorted directory order (first match wins), adding pico-phoenix.toml "
                                "alongside them creates ambiguous shadowing."
                            ),
                        }
                    )

    # Device firmware informational check (presence only; never validates contents or signatures)
    target_catalog, _, _ = import_frico_target()
    adreno_fw = target_catalog.evaluate_adreno650_firmware_paths(
        lambda rel: _probe_base_firmware_file(
            entries, rel, sys_vfs, escaping_symlink_paths=escaping_symlink_paths
        )
    )
    present_fw: list[str] = list(adreno_fw["present_paths"])
    missing_fw: list[str] = list(adreno_fw["missing_paths"])
    for rel_fw in NON_GPU_KEY_FIRMWARE_CHECK_PATHS:
        fw_status, _, _ = _probe_base_firmware_file(
            entries, rel_fw, sys_vfs, escaping_symlink_paths=escaping_symlink_paths
        )
        if fw_status == "present":
            present_fw.append("/" + rel_fw)
        else:
            missing_fw.append("/" + rel_fw)

    # Actual ARM64 SteamVR binary indicator check (distinct from an empty /opt/steamvr directory)
    steamvr_dir_present = "opt/steamvr" in entries and entries["opt/steamvr"].kind == "dir"
    vrserver_ok, vrserver_res, vrserver_det = _verify_confined_aarch64_elf(
        entries, "opt/steamvr/bin/linuxarm64/vrserver", sys_vfs, sf_elf, require_executable=True
    )
    vrcomp_ok, vrcomp_res, vrcomp_det = _verify_confined_aarch64_elf(
        entries, "opt/steamvr/bin/linuxarm64/vrcompositor", sys_vfs, sf_elf, require_executable=True
    )
    steamxr_ent, _, _ = _resolve_entry_in_base(entries, "opt/steamvr/steamxr_linuxarm64.json", sys_vfs)
    steamxr_manifest_present = steamxr_ent is not None and steamxr_ent.kind == "file"

    has_verified_arm64_steamvr = vrserver_ok and vrcomp_ok
    if has_verified_arm64_steamvr:
        steamvr_status = "verified_arm64_steamvr_indicators"
    elif steamvr_dir_present or any(p.startswith("opt/steamvr/") for p in entries):
        steamvr_status = "incomplete_or_empty_directory"
    else:
        steamvr_status = "absent"

    owner_steamvr_check = {
        "status": steamvr_status,
        "directory_present": steamvr_dir_present,
        "arm64_vrserver": {"verified": vrserver_ok, "resolved_path": vrserver_res, "detail": vrserver_det},
        "arm64_vrcompositor": {"verified": vrcomp_ok, "resolved_path": vrcomp_res, "detail": vrcomp_det},
        "steamxr_manifest_present": steamxr_manifest_present,
        "binaries_executed": False,
    }

    wifi_integration, wifi_sem_conflicts = _evaluate_base_wifi_integration(
        entries,
        nm_ok=nm_ok,
        nm_detail=nm_detail,
        iwd_daemon_ok=iwd_daemon_ok,
        iwd_detail=iwd_detail,
        bluetoothd_ok=bluetoothd_ok,
        include_wifi=include_wifi,
        target_dir=target_dir,
        sys_vfs=sys_vfs,
    )
    semantic_conflicts.extend(wifi_sem_conflicts)

    standalone_integration, standalone_sem_conflicts = _evaluate_base_standalone_session_integration(
        entries,
        verified_turnip=verified_turnip,
        openxr_loader_ok=openxr_loader_ok,
        basalt_libs_ok=runtime_components["basalt_opencv_runtime_libs"]["present"],
        systemctl_ok=systemctl_ok,
        systemctl_detail=systemctl_detail,
        env_ok=env_ok,
        env_detail=env_detail,
        python3_ok=python3_ok,
        python3_detail=python3_detail,
        include_standalone_session=include_standalone_session,
    )
    semantic_conflicts.extend(standalone_sem_conflicts)

    audio_integration: dict[str, Any] | None = None
    audio_blocking_errors: list[str] = []
    if target_dir is not None:
        audio_mod = import_system_audio()
        audio_state = audio_mod.inspect_audio_integration_state(
            base_abs,
            target_dir,
            optin_overlay=audio_overlay_dir,
            expected_pico4_manifest_sha256=expected_target_manifest_sha256,
            expected_optin_manifest_sha256=expected_audio_manifest_sha256,
            require_pinned_plugin=require_pinned_audio_plugin,
        )
        missing_audio_cfgs = list(
            (audio_state.get("overlay_checks") or {}).get("pico4_configs_missing", [])
        )
        if include_audio:
            expected_status = "selected" if audio_overlay_dir is not None else "staged-only"
            if missing_audio_cfgs:
                audio_blocking_errors.append(
                    "--include-audio requires core PICO 4 audio configs in target/overlay; missing: "
                    + ", ".join(missing_audio_cfgs)
                )
            if audio_state.get("selection_status") != expected_status:
                detail = "; ".join(audio_state.get("errors", [])) or (
                    f"selection_status={audio_state.get('selection_status')!r}, expected {expected_status!r}"
                )
                audio_blocking_errors.append(f"--include-audio base integration check failed: {detail}")
        audio_integration = {
            **audio_state,
            "opt_in_audio_included": include_audio,
            "blocking_errors": audio_blocking_errors,
            "stock_files_replaced": [],
            "services_activated": False,
            "hardware_audio_verified": False,
        }
    elif include_audio:
        audio_blocking_errors.append(
            "--include-audio requires a verified target/ directory to inspect PipeWire 1:1.6.8 integration"
        )
        audio_integration = {
            "opt_in_audio_included": True,
            "selection_status": "unknown",
            "blocking_errors": audio_blocking_errors,
            "stock_files_replaced": [],
            "services_activated": False,
            "hardware_audio_verified": False,
        }

    if scan_truncated:
        trunc_msg = (
            f"Base rootfs scan was capped at {MAX_BASE_ENTRIES} entries (incomplete/inconclusive); "
            "cannot approve opt-in base integration."
        )
        if include_standalone_session:
            standalone_integration["blocking_errors"].append(trunc_msg)
        if include_wifi:
            wifi_integration["blocking_errors"].append(trunc_msg)
        if include_audio and audio_integration is not None:
            audio_integration["blocking_errors"].append(trunc_msg)

    return {
        "scan_complete": not scan_truncated,
        "runtime_components": runtime_components,
        "missing_runtime_components": missing_runtime_components,
        "semantic_conflicts": semantic_conflicts,
        "pipewire_spa_alsa": pipewire_spa_alsa_status,
        "steamos_manager_profiles_comparison": steamos_manager_comparison,
        "wifi_network_integration": wifi_integration,
        "standalone_session_integration": standalone_integration,
        "audio_integration": audio_integration,
        "device_firmware_check": {
            "present_count": len(present_fw),
            "missing_count": len(missing_fw),
            "present_paths": present_fw,
            "missing_paths": missing_fw,
            "adreno_gpu_firmware": adreno_fw,
            "contents_validated": False,
            "note": (
                "Frico never bundles or downloads proprietary vendor firmware; owners must supply "
                "device-owned firmware separately. Presence checks verify regular files (or safe "
                "in-root symlinks resolving to regular files) at kernel lookup paths only; they do "
                "not validate firmware contents, split-segment completeness, or signatures."
            ),
        },
        "owner_steamvr_check": owner_steamvr_check,
        "owner_steamvr_present_in_base": has_verified_arm64_steamvr,
    }


def compare_base_rootfs(
    base_dir: Path,
    overlay_entries: list[dict[str, Any]],
    *,
    dtb_path: Path | None = None,
    include_manager_profile: bool = False,
    include_standalone_session: bool = False,
    include_wifi: bool = False,
    include_audio: bool = False,
    target_dir: Path | None = None,
    audio_overlay_dir: Path | None = None,
    expected_target_manifest_sha256: str | None = None,
    expected_audio_manifest_sha256: str | None = None,
    require_pinned_audio_plugin: bool = True,
    firmware_stage: Path | None = None,
    steam_overlays: tuple[tuple[str, Path], ...] | None = None,
) -> dict[str, Any]:
    """Compare an explicitly supplied offline prepared ARM64 base rootfs against staged overlays.

    Strictly read-only and root-confined. Produces:
      - ``rootfs_audit`` (from ``frico_steamframe.rootfs_audit.audit_rootfs``)
      - ``base_credibility`` (OS release + verified AArch64 ELF init/loader/libc + shared SteamOS 3.x branding check)
      - ``vm_test_contamination`` (Frico mock XR, synthetic machine-id, QEMU smoke/auto-poweroff/joint probe)
      - exact per-file ``clean_additions``, ``identical_entries``, and ``file_conflicts``
      - ``runtime_prerequisites`` and semantic conflicts
      - ``merge_plan`` with ``frico_system`` suitability gates and ownership/mode fidelity notes
    """
    _, sf_rootfs, sf_manager = import_frico_steamframe()
    sf_elf, sf_systemd_vm = import_frico_steamframe_extras()
    _, _, sys_integrity, sys_vfs = import_frico_system()

    if steam_overlays is not None:
        # The legacy live-root probe uses paths beneath these directories. Don't
        # let it traverse a symlink in the home-free comparison.
        if any((base_dir / prefix).is_symlink() for prefix in ("proc", "sys")):
            raise BaseCompareError("Refusing pseudo-filesystem aliases in the offline base.")
        from ._imports import import_steam_launch_graph

        launch = import_steam_launch_graph()

    try:
        base_abs = validate_offline_base_dir(base_dir)
    except PathSafetyError as exc:
        raise BaseCompareError(str(exc)) from exc

    if steam_overlays is not None:
        scan = _scan_base_metadata(base_abs, sys_vfs, excluded_paths=launch.PRIVATE_TREES)
        if scan["truncated"]:
            raise PathSafetyError("Steam session comparison is inconclusive: the base path screening was incomplete.")

    try:
        rootfs_report = sf_rootfs.audit_rootfs(base_abs).to_dict()
    except Exception as exc:
        raise BaseCompareError(f"frico_steamframe rootfs audit failed on {base_abs}: {exc}") from exc

    if steam_overlays is None:
        scan = _scan_base_metadata(base_abs, sys_vfs)
    base_entries: dict[str, _BaseEntry] = scan["entries"]
    scan_truncated = bool(scan["truncated"])

    base_credibility = _check_base_credibility_and_os(
        base_entries,
        scan["total_scanned"],
        rootfs_report,
        sys_vfs,
        sys_integrity,
        sf_elf,
        truncated=scan_truncated,
    )
    vm_contamination = _detect_vm_and_smoke_contamination(base_entries, sys_vfs, sf_systemd_vm)

    clean_additions: list[dict[str, Any]] = []
    identical_entries: list[dict[str, Any]] = []
    file_conflicts: list[dict[str, Any]] = []
    blocking_type_collisions: list[dict[str, Any]] = []
    unanswered_overlay_paths: list[str] = []

    for ov in sorted(overlay_entries, key=lambda r: r["relative_path"]):
        rel = ov["relative_path"]
        ov_kind = ov["kind"]
        ov_summary = {
            "kind": ov_kind,
            "mode": ov.get("mode"),
            "size_bytes": ov.get("size_bytes"),
            "sha256": ov.get("sha256"),
            "linkname": ov.get("linkname"),
            "source_package": ov.get("source_package"),
            "overlay_source": ov.get("overlay_source", "target"),
            "license": ov.get("license"),
        }

        parent_collision: dict[str, Any] | None = None
        parts = rel.split("/")
        for depth in range(1, len(parts)):
            anc = "/".join(parts[:depth])
            anc_ent = base_entries.get(anc)
            if anc_ent is not None and anc_ent.kind != "dir":
                parent_collision = {
                    "path": "/" + rel,
                    "conflict_kind": "parent_not_dir",
                    "blocking_type_collision": True,
                    "ancestor_path": "/" + anc,
                    "base_entry": {
                        "kind": anc_ent.kind,
                        "mode": f"{anc_ent.mode:04o}",
                        "uid": anc_ent.uid,
                        "gid": anc_ent.gid,
                        "linkname": anc_ent.linkname,
                    },
                    "overlay_entry": ov_summary,
                    "resolution_guidance": (
                        f"Base rootfs has {anc_ent.kind} at /{anc} where overlay requires a directory "
                        f"for /{rel}. Structural type collision cannot be merged cleanly."
                    ),
                }
                break

        if parent_collision is not None:
            file_conflicts.append(parent_collision)
            blocking_type_collisions.append(parent_collision)
            continue

        base_ent = base_entries.get(rel)
        if base_ent is None:
            if scan_truncated:
                unanswered_overlay_paths.append("/" + rel)
            else:
                clean_additions.append(
                    {
                        "path": "/" + rel,
                        "kind": ov_kind,
                        "mode": ov.get("mode"),
                        "source_package": ov.get("source_package"),
                        "overlay_source": ov.get("overlay_source", "target"),
                    }
                )
            continue

        guidance = KNOWN_OVERLAY_CONFLICT_GUIDANCE.get(
            rel,
            "Existing base file differs from curated overlay; inspect both files and prefer the "
            "separate overlay + merge plan rather than silently replacing existing system files.",
        )

        if base_ent.kind != ov_kind:
            rec = {
                "path": "/" + rel,
                "conflict_kind": "kind_mismatch",
                "blocking_type_collision": True,
                "base_entry": {
                    "kind": base_ent.kind,
                    "mode": f"{base_ent.mode:04o}",
                    "uid": base_ent.uid,
                    "gid": base_ent.gid,
                    "size_bytes": base_ent.size,
                    "linkname": base_ent.linkname,
                },
                "overlay_entry": ov_summary,
                "resolution_guidance": (
                    f"Type collision at /{rel}: base has {base_ent.kind} while overlay provides {ov_kind}. "
                    "Must be resolved manually; automated replacement is refused."
                ),
            }
            file_conflicts.append(rec)
            blocking_type_collisions.append(rec)
            continue

        if ov_kind == "symlink":
            if base_ent.linkname == ov.get("linkname"):
                if scan_truncated:
                    unanswered_overlay_paths.append("/" + rel)
                else:
                    identical_entries.append(
                        {
                            "path": "/" + rel,
                            "kind": "symlink",
                            "linkname": base_ent.linkname,
                            "source_package": ov.get("source_package"),
                            "overlay_source": ov.get("overlay_source", "target"),
                        }
                    )
            else:
                file_conflicts.append(
                    {
                        "path": "/" + rel,
                        "conflict_kind": "symlink_target_differs",
                        "blocking_type_collision": False,
                        "base_entry": {
                            "kind": "symlink",
                            "mode": "0777",
                            "uid": base_ent.uid,
                            "gid": base_ent.gid,
                            "linkname": base_ent.linkname,
                        },
                        "overlay_entry": ov_summary,
                        "resolution_guidance": guidance,
                    }
                )
            continue

        try:
            base_sha, base_size = sys_integrity.sha256_file_bounded(
                base_ent.host_path,
                max_bytes=MAX_CONFLICT_HASH_BYTES,
                follow_symlinks=False,
            )
        except Exception as exc:
            raise BaseCompareError(
                f"Cannot hash colliding base file /{rel} ({base_ent.host_path}): {exc}"
            ) from exc

        base_mode_str = f"{base_ent.mode:04o}"
        if base_sha == ov.get("sha256"):
            if scan_truncated:
                unanswered_overlay_paths.append("/" + rel)
            else:
                identical_entries.append(
                    {
                        "path": "/" + rel,
                        "kind": "file",
                        "sha256": base_sha,
                        "size_bytes": base_size,
                        "base_mode": base_mode_str,
                        "overlay_mode": ov.get("mode"),
                        "mode_differs": base_mode_str != ov.get("mode"),
                        "source_package": ov.get("source_package"),
                        "overlay_source": ov.get("overlay_source", "target"),
                    }
                )
        else:
            file_conflicts.append(
                {
                    "path": "/" + rel,
                    "conflict_kind": "content_differs",
                    "blocking_type_collision": False,
                    "base_entry": {
                        "kind": "file",
                        "mode": base_mode_str,
                        "uid": base_ent.uid,
                        "gid": base_ent.gid,
                        "size_bytes": base_size,
                        "sha256": base_sha,
                    },
                    "overlay_entry": ov_summary,
                    "resolution_guidance": guidance,
                }
            )

    runtime_prereqs = _check_runtime_prerequisites(
        base_entries,
        rootfs_report,
        base_abs=base_abs,
        dtb_path=dtb_path,
        include_manager_profile=include_manager_profile,
        include_standalone_session=include_standalone_session,
        include_wifi=include_wifi,
        include_audio=include_audio,
        target_dir=target_dir,
        audio_overlay_dir=audio_overlay_dir,
        expected_target_manifest_sha256=expected_target_manifest_sha256,
        expected_audio_manifest_sha256=expected_audio_manifest_sha256,
        require_pinned_audio_plugin=require_pinned_audio_plugin,
        scan_truncated=scan_truncated,
        escaping_symlink_paths=scan["escaping_symlink_paths"],
        sf_manager=sf_manager,
        sf_elf=sf_elf,
        sys_vfs=sys_vfs,
        sys_integrity=sys_integrity,
    )

    # Separate genuine base compatibility blockers (disqualify read-only separate overlay
    # review AND ext4 assembly) from rootless frico_system subset ext4 assembly-only blockers.
    # Aggregate ``hard_blockers`` preserves strict fail-closed semantics for all existing callers
    # and is NEVER bypassed by ``--allow-overlay-replace``.
    base_compatibility_blockers: list[str] = []
    rootless_ext4_assembly_blockers: list[str] = []

    if scan_truncated:
        base_compatibility_blockers.append(
            f"Base rootfs scan reached safety cap ({MAX_BASE_ENTRIES} entries) before completing; "
            "tree inspection is incomplete and inconclusive — refusing to approve overlay review, "
            "opt-in integration, or ext4 assembly."
        )

    if base_credibility["is_empty"]:
        base_compatibility_blockers.append(
            "Base directory is empty; refusing to treat an empty/non-system tree as a native ARM64 rootfs."
        )
    else:
        if not base_credibility["has_os_release"]:
            base_compatibility_blockers.append(
                "Base rootfs lacks a valid /etc/os-release or /usr/lib/os-release with a non-empty ID."
            )
        missing_core: list[str] = []
        if not base_credibility["aarch64_loader"]["verified"]:
            missing_core.append(
                f"loader /usr/lib/ld-linux-aarch64.so.1 ({base_credibility['aarch64_loader']['detail']})"
            )
        if not base_credibility["aarch64_libc"]["verified"]:
            missing_core.append(
                f"libc /usr/lib/libc.so.6 ({base_credibility['aarch64_libc']['detail']})"
            )
        if not base_credibility["aarch64_init"]["verified"]:
            missing_core.append(
                f"init /usr/lib/systemd/systemd or /usr/bin/init ({base_credibility['aarch64_init']['detail']})"
            )
        if missing_core:
            base_compatibility_blockers.append(
                "Base rootfs lacks credible verified AArch64 ELF OS core: " + "; ".join(missing_core)
            )

    if base_credibility["confirmed_steam_deck_block"]:
        base_compatibility_blockers.append(
            "Base rootfs classifies as Steam Deck OS (x86_64 SteamOS 3.x), incompatible with ARM64 PICO 4."
        )

    elf_summary = rootfs_report.get("elf_summary") or {}
    verdict_counts = elf_summary.get("verdict_counts") or {}
    sampled_elf_count = int(elf_summary.get("sampled_count", 0))
    sampled_elf_cap = int(getattr(sf_rootfs, "DEFAULT_MAX_ELF_SAMPLES", 64))
    if verdict_counts.get("incompatible", 0) > 0:
        base_compatibility_blockers.append(
            f"Base rootfs contains {verdict_counts['incompatible']} non-aarch64/ABI-incompatible ELF "
            f"binary sample(s) (bounded sample of {sampled_elf_count}/{sampled_elf_cap}; "
            f"verdict_counts={verdict_counts})."
        )
    if verdict_counts.get("fex_x86_shard", 0) > 0:
        if verdict_counts.get("compatible", 0) == 0:
            base_compatibility_blockers.append(
                f"Base rootfs sampled system directories contain {verdict_counts['fex_x86_shard']} x86/x86_64 "
                "ELF binary(ies) and zero native aarch64 ELFs (incompatible architecture)."
            )
        else:
            rootless_ext4_assembly_blockers.append(
                f"Base rootfs bounded ELF sampling ({sampled_elf_count}/{sampled_elf_cap} sampled files across "
                f"/usr/bin, /bin, /usr/lib, /usr/libexec, /lib) found {verdict_counts['fex_x86_shard']} mixed "
                "x86/x86_64 ELF binary(ies) alongside native aarch64 ELFs; frico_system require_aarch64_elf=True "
                "refuses foreign-arch ELFs during rootless subset ext4 assembly (does not disqualify a verified "
                "AArch64 core from separate read-only overlay review)."
            )

    for hit in vm_contamination:
        base_compatibility_blockers.append(
            f"Non-deployment VM/QEMU test artifact [{hit['category']}] at {hit['path']}: {hit['reason']}"
        )

    all_escaping = sorted(
        set(scan["escaping_symlinks"]) | set(rootfs_report.get("rejected_symlinks", []))
    )
    if all_escaping:
        base_compatibility_blockers.append(
            f"Base rootfs contains {len(all_escaping)} escaping symlink(s) (first: {all_escaping[0]})."
        )
    if scan["special_files"]:
        base_compatibility_blockers.append(
            f"Base rootfs contains {len(scan['special_files'])} special device/FIFO/socket node(s) "
            f"(first: {scan['special_files'][0]})."
        )
    if scan["non_empty_home_entries"]:
        base_compatibility_blockers.append(
            f"Base rootfs contains user data under /home ({len(scan['non_empty_home_entries'])} entry/entries); "
            "refusing to ingest or bundle personal user-home files."
        )
    if scan["usr_merge_violations"]:
        base_compatibility_blockers.append(
            "Base rootfs violates usr-merge layout: " + "; ".join(scan["usr_merge_violations"][:3])
        )
    if blocking_type_collisions:
        base_compatibility_blockers.append(
            f"Structural type/parent collision(s) between base and overlay ({len(blocking_type_collisions)} path(s), "
            f"first: {blocking_type_collisions[0]['path']})."
        )
    if runtime_prereqs["steamos_manager_profiles_comparison"]["ambiguous_shadowing_with_opt_in_profile"]:
        base_compatibility_blockers.append(
            "Adding opt-in /usr/share/steamos-manager/devices/pico-phoenix.toml would create unsorted "
            "read_dir shadowing alongside existing matching steamos-manager profile(s) in base."
        )
    for err in runtime_prereqs["wifi_network_integration"]["blocking_errors"]:
        base_compatibility_blockers.append(err)
    for err in runtime_prereqs["standalone_session_integration"]["blocking_errors"]:
        base_compatibility_blockers.append(err)
    if runtime_prereqs["audio_integration"] is not None:
        for err in runtime_prereqs["audio_integration"]["blocking_errors"]:
            base_compatibility_blockers.append(err)

    # Assembly-only blockers (expected in real full Steam Frame OS trees; block rootless
    # frico_system subset ext4 assembly without disqualifying read-only overlay review).
    if scan["suid_sgid_files"]:
        rootless_ext4_assembly_blockers.append(
            f"Base rootfs contains {len(scan['suid_sgid_files'])} setuid/setgid entry/entries "
            f"(first: {scan['suid_sgid_files'][0]}); rootless frico_system assembly (allow_suid=False) "
            "cannot preserve SUID/SGID bits without weakening security policy. Keep separate overlay + merge plan."
        )
    if len(scan["distinct_uid_gids"]) > 1:
        rootless_ext4_assembly_blockers.append(
            f"Base rootfs has mixed host UID/GID ownership ({len(scan['distinct_uid_gids'])} distinct pairs); "
            "rootless ext4 normalization (uid=0, gid=0) cannot preserve multi-owner permissions."
        )

    # Check live frico_system ResourceLimits defaults for entries, estimated regular bytes, and largest file.
    sys_limits = sys_vfs.ResourceLimits()
    base_canonical_entries = len(base_entries)
    estimated_combined_entries = (
        base_canonical_entries + len(clean_additions) if not scan_truncated else None
    )
    est_regular_bytes = int(scan["estimated_regular_file_bytes"])
    largest_file_bytes = int(scan["largest_regular_file_bytes"])
    largest_file_path = scan["largest_regular_file_path"]

    if scan_truncated:
        exceeds_max_entries: bool | None = (
            True
            if (scan["total_scanned"] >= sys_limits.max_entries or base_canonical_entries > sys_limits.max_entries)
            else None
        )
        exceeds_max_uncompressed_bytes: bool | None = (
            True if est_regular_bytes > sys_limits.max_uncompressed_bytes else None
        )
        exceeds_max_file_bytes: bool | None = (
            True if largest_file_bytes > sys_limits.max_file_bytes else None
        )
    else:
        exceeds_max_entries = (
            base_canonical_entries > sys_limits.max_entries
            or (estimated_combined_entries is not None and estimated_combined_entries > sys_limits.max_entries)
        )
        exceeds_max_uncompressed_bytes = est_regular_bytes > sys_limits.max_uncompressed_bytes
        exceeds_max_file_bytes = largest_file_bytes > sys_limits.max_file_bytes

    if exceeds_max_entries is True:
        if scan_truncated:
            rootless_ext4_assembly_blockers.append(
                f"Base rootfs scanned entries (>= {scan['total_scanned']}, capped) exceed frico_system "
                f"default ResourceLimits.max_entries ({sys_limits.max_entries}); rootless subset ext4 "
                "assembly would be refused."
            )
        elif base_canonical_entries > sys_limits.max_entries:
            rootless_ext4_assembly_blockers.append(
                f"Base rootfs canonical entries ({base_canonical_entries}) exceed frico_system default "
                f"ResourceLimits.max_entries ({sys_limits.max_entries}); rootless subset ext4 assembly "
                "would be refused."
            )
        else:
            rootless_ext4_assembly_blockers.append(
                f"Estimated combined rootfs entries ({estimated_combined_entries} = {base_canonical_entries} "
                f"base + {len(clean_additions)} additions) exceed frico_system default "
                f"ResourceLimits.max_entries ({sys_limits.max_entries}); rootless subset ext4 assembly "
                "would be refused."
            )
    if exceeds_max_uncompressed_bytes is True:
        rootless_ext4_assembly_blockers.append(
            f"Estimated base regular file bytes ({est_regular_bytes} bytes, lstat sum without hardlink "
            f"deduplication or overlay bytes) exceed frico_system default ResourceLimits.max_uncompressed_bytes "
            f"({sys_limits.max_uncompressed_bytes} bytes); rootless subset ext4 assembly would be refused."
        )
    if exceeds_max_file_bytes is True:
        rootless_ext4_assembly_blockers.append(
            f"Largest base regular file {largest_file_path} ({largest_file_bytes} bytes) exceeds "
            f"frico_system default ResourceLimits.max_file_bytes ({sys_limits.max_file_bytes} bytes); "
            "rootless subset ext4 assembly would be refused."
        )
    if scan_truncated:
        rootless_ext4_assembly_blockers.append(
            f"Base rootfs scan was capped at {MAX_BASE_ENTRIES} entries (incomplete/inconclusive); "
            "cannot verify frico_system subset ResourceLimits or assemble ext4."
        )

    hard_blockers = [*base_compatibility_blockers, *rootless_ext4_assembly_blockers]

    replace_conflicts = [c for c in file_conflicts if not c["blocking_type_collision"]]
    suitable_separate_overlay_review = (not scan_truncated) and len(base_compatibility_blockers) == 0
    suitable_clean = len(hard_blockers) == 0 and len(replace_conflicts) == 0
    suitable_with_explicit_replace = len(hard_blockers) == 0

    if scan_truncated:
        separate_overlay_review_status = "inconclusive_scan_capped"
        recommended_action = "inconclusive_base_scan_capped"
    elif base_compatibility_blockers:
        separate_overlay_review_status = "blocked"
        recommended_action = "keep_separate_overlay_and_resolve_blockers"
    elif rootless_ext4_assembly_blockers:
        if replace_conflicts:
            separate_overlay_review_status = "review_conflicts_separate_overlay_only"
            recommended_action = "keep_separate_overlay_only_and_review_conflicts"
        else:
            separate_overlay_review_status = "eligible_for_separate_overlay_review"
            recommended_action = "keep_separate_overlay_only_ext4_assembly_ineligible"
    elif replace_conflicts:
        separate_overlay_review_status = "review_conflicts_separate_overlay_only"
        recommended_action = "keep_separate_overlay_and_review_conflicts"
    else:
        separate_overlay_review_status = "eligible_for_separate_overlay_review"
        recommended_action = "eligible_for_optional_frico_system_assembly"

    ownership_warnings: list[str] = []
    if scan["non_root_passwd_accounts"]:
        ownership_warnings.append(
            f"Base /etc/passwd declares {len(scan['non_root_passwd_accounts'])} non-root account(s) "
            f"(e.g. {', '.join(scan['non_root_passwd_accounts'][:5])}); rootless frico_system assembly "
            "materializes directory inputs as uid=0, gid=0 and cannot restore non-root service/user UIDs "
            "from an unprivileged extracted directory."
        )
    if scan["suid_sgid_files"] or len(scan["distinct_uid_gids"]) > 1:
        ownership_warnings.append(
            "Rootless frico_system ext4 assembly normalizes directory inputs to uid=0:gid=0 with "
            "allow_suid=False, duplicates local-directory hardlinks, and does not preserve extended "
            "attributes or Linux file capabilities (e.g. security.capability)."
        )

    limits_preflight = {
        "scan_complete": not scan_truncated,
        "tree_scan_truncated": scan_truncated,
        "max_base_entries_scan_cap": MAX_BASE_ENTRIES,
        "resource_limits_defaults": {
            "max_entries": sys_limits.max_entries,
            "max_uncompressed_bytes": sys_limits.max_uncompressed_bytes,
            "max_file_bytes": sys_limits.max_file_bytes,
            "max_image_mib": sys_limits.max_image_mib,
        },
        "observed": {
            "base_entries_scanned": scan["total_scanned"],
            "base_canonical_entries": base_canonical_entries,
            "estimated_combined_entries": estimated_combined_entries,
            "regular_file_count": int(scan["regular_file_count"]),
            "estimated_regular_file_bytes": est_regular_bytes,
            "largest_regular_file_bytes": largest_file_bytes,
            "largest_regular_file_path": largest_file_path,
            "sampled_elf_count": sampled_elf_count,
            "sampled_elf_cap": sampled_elf_cap,
            "sampled_elf_verdict_counts": dict(verdict_counts),
        },
        "exceeded_defaults": {
            "max_entries": exceeds_max_entries,
            "max_uncompressed_bytes": exceeds_max_uncompressed_bytes,
            "max_file_bytes": exceeds_max_file_bytes,
        },
        "accuracy_notes": [
            "estimated_regular_file_bytes sums host lstat st_size across scanned regular files; it does not deduplicate hardlinks, add ext4 metadata/journal overhead, or include overlay bytes.",
            "If tree_scan_truncated is true, all observed counts and byte totals are partial lower bounds only and comparison is inconclusive.",
            f"ELF architecture counts come from bounded sampling (up to {sampled_elf_cap} regular files across /usr/bin, /bin, /usr/lib, /usr/libexec, /lib), not an exhaustive whole-tree ELF scan.",
            "Rootless frico_system subset ext4 assembly normalizes directory inputs to uid=0:gid=0, refuses setuid/setgid and non-aarch64 ELFs, duplicates local-directory hardlinks, and drops extended attributes/Linux file capabilities (e.g. security.capability).",
            "Separate read-only overlay review does not authorize overwriting owner files and does not establish bootability or runtime execution on PICO 4 hardware.",
        ],
    }

    effective_os_class = base_credibility["effective_os_classification"]
    merge_plan = {
        "schema_version": 1,
        "base_dir": str(base_abs),
        "scan_complete": not scan_truncated,
        "tree_scan_truncated": scan_truncated,
        "os_classification": effective_os_class,
        "raw_os_classification": base_credibility["raw_os_classification"],
        "os_classification_note": base_credibility["os_classification_note"],
        "recommended_action": recommended_action,
        "separate_overlay_review_status": separate_overlay_review_status,
        "suitable_for_separate_overlay_review": suitable_separate_overlay_review,
        "suitable_for_frico_system_clean_assembly": suitable_clean,
        "suitable_for_frico_system_with_explicit_replace": suitable_with_explicit_replace,
        "silent_replacement_permitted": False,
        "base_compatibility_blockers": base_compatibility_blockers,
        "rootless_ext4_assembly_blockers": rootless_ext4_assembly_blockers,
        "hard_blockers": hard_blockers,
        "frico_system_limits_preflight": limits_preflight,
        "ownership_and_mode_fidelity": {
            "base_distinct_uid_gid_count": len(scan["distinct_uid_gids"]),
            "base_suid_sgid_count": len(scan["suid_sgid_files"]),
            "base_special_file_count": len(scan["special_files"]),
            "base_escaping_symlink_count": len(all_escaping),
            "rootless_assembly_uid_gid_policy": "uid=0, gid=0 (preserve_host_ownership=False, allow_suid=False)",
            "warnings": ownership_warnings,
        },
        "counts": {
            "overlay_entries_checked": len(overlay_entries),
            "clean_additions": len(clean_additions),
            "identical_entries": len(identical_entries),
            "file_conflicts": len(file_conflicts),
            "unanswered_overlay_entries": len(unanswered_overlay_paths),
            "blocking_type_collisions": len(blocking_type_collisions),
            "replaceable_content_or_symlink_conflicts": len(replace_conflicts),
            "base_compatibility_blockers": len(base_compatibility_blockers),
            "rootless_ext4_assembly_blockers": len(rootless_ext4_assembly_blockers),
            "vm_test_contamination": len(vm_contamination),
            "semantic_conflicts": len(runtime_prereqs["semantic_conflicts"]),
            "missing_runtime_components": len(runtime_prereqs["missing_runtime_components"]),
        },
        "conflicts_requiring_review": file_conflicts,
        "unanswered_overlay_paths": unanswered_overlay_paths,
        "vm_test_contamination": vm_contamination,
        "semantic_conflicts": runtime_prereqs["semantic_conflicts"],
        "boot_ready": False,
    }

    result = {
        "schema_version": 1,
        "base_dir": str(base_abs),
        "read_only": True,
        "base_binaries_executed": False,
        "scan_complete": not scan_truncated,
        "tree_scan_truncated": scan_truncated,
        "base_entries_scanned": scan["total_scanned"],
        "base_credibility": base_credibility,
        "vm_test_contamination": vm_contamination,
        "rootfs_audit": rootfs_report,
        "clean_additions": clean_additions,
        "identical_entries": identical_entries,
        "file_conflicts": file_conflicts,
        "unanswered_overlay_paths": unanswered_overlay_paths,
        "runtime_prerequisites": runtime_prereqs,
        "frico_system_limits_preflight": limits_preflight,
        "merge_plan": merge_plan,
        "boot_ready": False,
    }
    if firmware_stage is not None:
        from .firmware_stage import check_firmware_stage, stage_result

        if not suitable_separate_overlay_review or file_conflicts or runtime_prereqs["semantic_conflicts"]:
            result["firmware_stage"] = stage_result(
                "Resolve base or overlay compatibility blockers and conflicts before checking the firmware stage."
            )
        else:
            overlay_kinds = {item["relative_path"]: item["kind"] for item in overlay_entries}

            def conflicts(path: str, directory: bool) -> bool:
                base_entry = base_entries.get(path)
                kinds = (base_entry.kind if base_entry is not None else None, overlay_kinds.get(path))
                return any(kind is not None and (not directory or kind != "dir") for kind in kinds)

            result["firmware_stage"] = check_firmware_stage(firmware_stage, conflicts=conflicts)
    if steam_overlays is not None:
        # Emit only aggregate baseline evidence in the Steam opt-in. The legacy
        # report includes owner paths, package configuration, and link targets.
        destinations = {}
        ambiguous_overlay = False
        for item in overlay_entries:
            path, kind = item["relative_path"], item["kind"]
            if path in destinations and (kind != "dir" or destinations[path] != "dir"):
                ambiguous_overlay = True
            destinations[path] = kind
        ambiguous_overlay |= any(
            destinations.get(str(parent), "dir") != "dir"
            for path in destinations for parent in Path(path).parents
        )
        if file_conflicts or runtime_prereqs["semantic_conflicts"]:
            steam_session = launch.launch_result("blocked", "overlay_conflict")
        elif not suitable_separate_overlay_review:
            steam_session = launch.launch_result("blocked", "base_incompatible")
        elif target_dir is None or ambiguous_overlay:
            steam_session = launch.launch_result("inconclusive", "overlay_view_ambiguous")
        else:
            steam_session = launch.inspect_static_launch_graph(
                base_abs, target_dir / "overlay", additional_overlays=steam_overlays,
            )
        report = {
            "schema_version": 1,
            "read_only": True,
            "base_binaries_executed": False,
            "boot_ready": False,
            "comparison": {
                "system_tree_scan_complete": not scan_truncated,
                "base_compatibility_blockers": len(base_compatibility_blockers),
                "overlay_conflicts": len(file_conflicts),
                "semantic_conflicts": len(runtime_prereqs["semantic_conflicts"]),
            },
            "steam_session": steam_session,
        }
        if firmware_stage is not None:
            report["firmware_stage"] = result["firmware_stage"]
        return report
    return result
