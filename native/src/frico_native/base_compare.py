# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Strictly read-only, confined comparison against an offline prepared ARM64 base rootfs.

Reuses ``frico_steamframe.{elf_audit,rootfs_audit,steamos_manager,systemd_vm}``,
``frico_system.{integrity,vfs}``, and pinned sibling metadata manifests read-only
without executing any binaries, manager daemons, or services, and without modifying
the base tree.
"""

from __future__ import annotations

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

# Representative device firmware paths checked read-only (never bundled or copied by Frico).
KEY_FIRMWARE_CHECK_PATHS: tuple[str, ...] = (
    "usr/lib/firmware/a650_gmu.bin",
    "usr/lib/firmware/a650_sqe.fw",
    "usr/lib/firmware/a650_zap.mdt",
    "usr/lib/firmware/ath11k/QCA6390/hw2.0/amss.bin",
    "usr/lib/firmware/ath11k/QCA6390/hw2.0/m3.bin",
    "usr/lib/firmware/ath11k/QCA6390/hw2.0/board.bin",
    "usr/lib/firmware/qca/htbtfw20.tlv",
    "usr/lib/firmware/qca/htnv20.bin",
    "usr/lib/firmware/slpi.mdt",
    "usr/lib/firmware/adsp.mdt",
    "usr/lib/firmware/venus.mdt",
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


def _resolve_entry_in_base(
    entries: dict[str, _BaseEntry],
    rel_path: str,
    sys_vfs: Any,
) -> tuple[_BaseEntry | None, str | None, str | None]:
    """Follow internal symlinks strictly inside ``entries`` without touching host paths.

    Returns ``(entry, resolved_rel_path, error_reason)``.
    """
    cur = _canonicalize_virtual_lookup(rel_path, sys_vfs)
    seen: set[str] = set()
    for _ in range(MAX_SYMLINK_HOPS):
        if cur in seen:
            return None, None, "symlink_loop"
        seen.add(cur)
        ent = entries.get(cur)
        if ent is None:
            return None, None, "missing"
        if ent.kind != "symlink":
            return ent, cur, None
        if not ent.linkname:
            return None, None, "empty_symlink"
        try:
            next_rel = sys_vfs.resolve_virtual_symlink(cur, ent.linkname)
        except Exception:
            return None, None, "escaping_symlink"
        cur = _canonicalize_virtual_lookup(next_rel, sys_vfs)
    return None, None, "symlink_depth_exceeded"


def _verify_confined_aarch64_elf(
    entries: dict[str, _BaseEntry],
    rel_path: str,
    sys_vfs: Any,
    sf_elf: Any,
) -> tuple[bool, str | None, str]:
    """Verify ``rel_path`` resolves inside ``entries`` to a compatible AArch64 ELF64 LE file."""
    ent, resolved, err = _resolve_entry_in_base(entries, rel_path, sys_vfs)
    if ent is None or resolved is None:
        return False, None, err or "missing"
    if ent.kind != "file":
        return False, "/" + resolved, f"not_regular_file:{ent.kind}"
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


def _scan_base_metadata(base_dir: Path, sys_vfs: Any) -> dict[str, Any]:
    """Bounded read-only lstat/readlink walk of ``base_dir`` without following symlinks."""
    entries: dict[str, _BaseEntry] = {}
    special_files: list[str] = []
    suid_sgid_files: list[str] = []
    escaping_symlinks: list[str] = []
    usr_merge_violations: list[str] = []
    non_empty_home_entries: list[str] = []
    distinct_uid_gids: set[tuple[int, int]] = set()
    total_scanned = 0
    truncated = False

    def _walk(cur_dir: Path, rel_parts: list[str], depth: int) -> None:
        nonlocal total_scanned, truncated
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
            total_scanned += 1
            if total_scanned > MAX_BASE_ENTRIES:
                truncated = True
                return

            child = Path(dirent.path)
            st = os.lstat(child)
            child_rel_parts = rel_parts + [dirent.name]
            raw_rel = "/".join(child_rel_parts)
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
                try:
                    sys_vfs.resolve_virtual_symlink(raw_rel, target)
                except Exception as exc:
                    escaping_symlinks.append(f"/{raw_rel} -> {target!r} ({exc})")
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
    if truncated:
        raise BaseCompareError(
            f"Base rootfs entry count exceeded safety bound ({MAX_BASE_ENTRIES} entries): {base_dir}"
        )

    non_root_passwd_accounts: list[str] = []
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
        "special_files": sorted(special_files),
        "suid_sgid_files": sorted(suid_sgid_files),
        "escaping_symlinks": sorted(escaping_symlinks),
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

        # 1. Frico VM mock OpenXR manifest/library & VM probe binaries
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
        entries, "usr/lib/systemd/systemd", sys_vfs, sf_elf
    )
    if not init_ok:
        alt_ok, alt_res, alt_det = _verify_confined_aarch64_elf(
            entries, "usr/bin/init", sys_vfs, sf_elf
        )
        if alt_ok:
            init_ok, init_res, init_det = alt_ok, alt_res, alt_det

    credible_arm64_core = bool(total_scanned > 0 and has_os_release and ld_ok and libc_ok and init_ok)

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
    has_foreign_or_incompatible_elf = (
        verdict_counts.get("incompatible", 0) > 0
        or verdict_counts.get("fex_x86_shard", 0) > 0
    )

    raw_os_class = rootfs_audit.get("os_classification", "unknown")
    effective_os_class = raw_os_class
    os_class_note: str | None = None
    confirmed_steam_deck_block = False

    if raw_os_class == "steam_deck_os":
        shared_steamos3_frame_compatible = (
            os_id == str(expected_sf_facts.get("os_release_id", "steamos")).lower()
            and not explicit_steam_deck_variant
            and not explicit_steam_deck_mirror
            and credible_arm64_core
            and not has_foreign_or_incompatible_elf
            and (
                os_release_matches_pinned_steamframe
                or codename == str(expected_sf_facts.get("os_release_codename", "holo")).lower()
                or ver_id.startswith("3.")
            )
        )
        if shared_steamos3_frame_compatible:
            effective_os_class = "steam_frame_os"
            os_class_note = (
                "Base /usr/lib/os-release carries shared SteamOS 3.x / holo branding "
                f"(pinned_frame_os_release_sha256_match={os_release_matches_pinned_steamframe}) "
                "with verified AArch64 ELF init/loader/libc and zero Steam Deck variant, x86_64 mirror, "
                "or foreign-arch ELFs; accepted as ARM64 Steam Frame OS rather than x86_64 Steam Deck OS."
            )
        else:
            confirmed_steam_deck_block = True

    return {
        "is_empty": total_scanned == 0,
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


def _check_runtime_prerequisites(
    entries: dict[str, _BaseEntry],
    rootfs_audit: dict[str, Any],
    *,
    dtb_path: Path | None,
    include_manager_profile: bool,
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

    def _elf_ok(rel_path: str) -> bool:
        ok, _, _ = _verify_confined_aarch64_elf(entries, rel_path, sys_vfs, sf_elf)
        return ok

    verified_turnip = any(
        icd.get("is_turnip_declared") and icd.get("status") == "verified_aarch64_elf"
        for icd in rootfs_audit.get("vulkan_icds", [])
    )

    basalt_present: list[str] = []
    basalt_missing: list[dict[str, str]] = []
    for soname in required_basalt_sonames:
        ok, resolved, detail = _verify_confined_aarch64_elf(
            entries, f"usr/lib/{soname}", sys_vfs, sf_elf
        )
        if ok:
            basalt_present.append(soname)
        else:
            basalt_missing.append({"soname": soname, "detail": detail})

    nm_ok = _elf_ok("usr/bin/NetworkManager")
    iwd_daemon_ok = _elf_ok("usr/lib/iwd/iwd")
    bluetoothd_ok = _elf_ok("usr/lib/bluetooth/bluetoothd")

    runtime_components: dict[str, dict[str, Any]] = {
        "glibc_aarch64_loader": {
            "present": _elf_ok("usr/lib/ld-linux-aarch64.so.1") and _elf_ok("usr/lib/libc.so.6"),
            "checked": ["/usr/lib/ld-linux-aarch64.so.1", "/usr/lib/libc.so.6"],
        },
        "systemd_init": {
            "present": _elf_ok("usr/lib/systemd/systemd"),
            "checked": ["/usr/lib/systemd/systemd"],
        },
        "mesa_turnip_vulkan_icd": {
            "present": verified_turnip,
            "checked": ["verified aarch64 Freedreno/Turnip ICD ELF via frico_steamframe.audit_rootfs"],
        },
        "openxr_loader": {
            "present": _elf_ok("usr/lib/libopenxr_loader.so.1"),
            "checked": ["/usr/lib/libopenxr_loader.so.1"],
        },
        "pipewire_wireplumber": {
            "present": _elf_ok("usr/bin/pipewire") and _elf_ok("usr/bin/wireplumber"),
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
            "note": "Checks actual AArch64 daemon binaries only; CLI tools (iwctl, bluetoothctl) do not satisfy daemon checks.",
        },
        "gamescope": {
            "present": _elf_ok("usr/bin/gamescope"),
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

    # Device firmware informational check
    present_fw = ["/" + p for p in KEY_FIRMWARE_CHECK_PATHS if p in entries]
    missing_fw = ["/" + p for p in KEY_FIRMWARE_CHECK_PATHS if p not in entries]

    # Actual ARM64 SteamVR binary indicator check (distinct from an empty /opt/steamvr directory)
    steamvr_dir_present = "opt/steamvr" in entries and entries["opt/steamvr"].kind == "dir"
    vrserver_ok, vrserver_res, vrserver_det = _verify_confined_aarch64_elf(
        entries, "opt/steamvr/bin/linuxarm64/vrserver", sys_vfs, sf_elf
    )
    vrcomp_ok, vrcomp_res, vrcomp_det = _verify_confined_aarch64_elf(
        entries, "opt/steamvr/bin/linuxarm64/vrcompositor", sys_vfs, sf_elf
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

    return {
        "runtime_components": runtime_components,
        "missing_runtime_components": missing_runtime_components,
        "semantic_conflicts": semantic_conflicts,
        "pipewire_spa_alsa": pipewire_spa_alsa_status,
        "steamos_manager_profiles_comparison": steamos_manager_comparison,
        "device_firmware_check": {
            "present_count": len(present_fw),
            "missing_count": len(missing_fw),
            "present_paths": present_fw,
            "missing_paths": missing_fw,
            "note": (
                "Frico never bundles or downloads proprietary vendor firmware; owners must supply "
                "device-owned firmware separately."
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

    try:
        base_abs = validate_offline_base_dir(base_dir)
    except PathSafetyError as exc:
        raise BaseCompareError(str(exc)) from exc

    try:
        rootfs_report = sf_rootfs.audit_rootfs(base_abs).to_dict()
    except Exception as exc:
        raise BaseCompareError(f"frico_steamframe rootfs audit failed on {base_abs}: {exc}") from exc

    scan = _scan_base_metadata(base_abs, sys_vfs)
    base_entries: dict[str, _BaseEntry] = scan["entries"]

    base_credibility = _check_base_credibility_and_os(
        base_entries,
        scan["total_scanned"],
        rootfs_report,
        sys_vfs,
        sys_integrity,
        sf_elf,
    )
    vm_contamination = _detect_vm_and_smoke_contamination(base_entries, sys_vfs, sf_systemd_vm)

    clean_additions: list[dict[str, Any]] = []
    identical_entries: list[dict[str, Any]] = []
    file_conflicts: list[dict[str, Any]] = []
    blocking_type_collisions: list[dict[str, Any]] = []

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
        dtb_path=dtb_path,
        include_manager_profile=include_manager_profile,
        sf_manager=sf_manager,
        sf_elf=sf_elf,
        sys_vfs=sys_vfs,
        sys_integrity=sys_integrity,
    )

    # Evaluate hard suitability blockers (NEVER bypassed by --allow-overlay-replace).
    hard_blockers: list[str] = []

    if base_credibility["is_empty"]:
        hard_blockers.append(
            "Base directory is empty; refusing to assemble an empty/non-system tree as a native ARM64 rootfs."
        )
    else:
        if not base_credibility["has_os_release"]:
            hard_blockers.append(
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
            hard_blockers.append(
                "Base rootfs lacks credible verified AArch64 ELF OS core: " + "; ".join(missing_core)
            )

    if base_credibility["confirmed_steam_deck_block"]:
        hard_blockers.append(
            "Base rootfs classifies as Steam Deck OS (x86_64 SteamOS 3.x), incompatible with ARM64 PICO 4."
        )

    elf_summary = rootfs_report.get("elf_summary") or {}
    verdict_counts = elf_summary.get("verdict_counts") or {}
    if verdict_counts.get("incompatible", 0) > 0:
        hard_blockers.append(
            f"Base rootfs contains {verdict_counts['incompatible']} non-aarch64/ABI-incompatible ELF "
            f"binary sample(s) (verdict_counts={verdict_counts})."
        )
    if verdict_counts.get("fex_x86_shard", 0) > 0:
        if verdict_counts.get("compatible", 0) == 0:
            hard_blockers.append(
                f"Base rootfs sampled system directories contain {verdict_counts['fex_x86_shard']} x86/x86_64 "
                "ELF binary(ies) and zero native aarch64 ELFs (incompatible architecture)."
            )
        else:
            hard_blockers.append(
                f"Base rootfs sampled system directories contain {verdict_counts['fex_x86_shard']} foreign "
                "x86/x86_64 ELF binary(ies) alongside aarch64 ELFs; frico_system require_aarch64_elf=True "
                "refuses foreign-arch ELFs."
            )

    for hit in vm_contamination:
        hard_blockers.append(
            f"Non-deployment VM/QEMU test artifact [{hit['category']}] at {hit['path']}: {hit['reason']}"
        )

    all_escaping = sorted(
        set(scan["escaping_symlinks"]) | set(rootfs_report.get("rejected_symlinks", []))
    )
    if all_escaping:
        hard_blockers.append(
            f"Base rootfs contains {len(all_escaping)} escaping symlink(s) (first: {all_escaping[0]})."
        )
    if scan["special_files"]:
        hard_blockers.append(
            f"Base rootfs contains {len(scan['special_files'])} special device/FIFO/socket node(s) "
            f"(first: {scan['special_files'][0]})."
        )
    if scan["suid_sgid_files"]:
        hard_blockers.append(
            f"Base rootfs contains {len(scan['suid_sgid_files'])} setuid/setgid entry/entries "
            f"(first: {scan['suid_sgid_files'][0]}); rootless frico_system assembly (allow_suid=False) "
            "cannot preserve SUID/SGID bits without weakening security policy. Keep separate overlay + merge plan."
        )
    if len(scan["distinct_uid_gids"]) > 1:
        hard_blockers.append(
            f"Base rootfs has mixed host UID/GID ownership ({len(scan['distinct_uid_gids'])} distinct pairs); "
            "rootless ext4 normalization (uid=0, gid=0) cannot preserve multi-owner permissions."
        )
    if scan["non_empty_home_entries"]:
        hard_blockers.append(
            f"Base rootfs contains user data under /home ({len(scan['non_empty_home_entries'])} entry/entries); "
            "refusing to ingest or bundle personal user-home files."
        )
    if scan["usr_merge_violations"]:
        hard_blockers.append(
            "Base rootfs violates usr-merge layout: " + "; ".join(scan["usr_merge_violations"][:3])
        )
    if blocking_type_collisions:
        hard_blockers.append(
            f"Structural type/parent collision(s) between base and overlay ({len(blocking_type_collisions)} path(s), "
            f"first: {blocking_type_collisions[0]['path']})."
        )
    if runtime_prereqs["steamos_manager_profiles_comparison"]["ambiguous_shadowing_with_opt_in_profile"]:
        hard_blockers.append(
            "Adding opt-in /usr/share/steamos-manager/devices/pico-phoenix.toml would create unsorted "
            "read_dir shadowing alongside existing matching steamos-manager profile(s) in base."
        )

    replace_conflicts = [c for c in file_conflicts if not c["blocking_type_collision"]]
    suitable_clean = len(hard_blockers) == 0 and len(replace_conflicts) == 0
    suitable_with_explicit_replace = len(hard_blockers) == 0

    if hard_blockers:
        recommended_action = "keep_separate_overlay_and_resolve_blockers"
    elif replace_conflicts:
        recommended_action = "keep_separate_overlay_and_review_conflicts"
    else:
        recommended_action = "eligible_for_optional_frico_system_assembly"

    ownership_warnings: list[str] = []
    if scan["non_root_passwd_accounts"]:
        ownership_warnings.append(
            f"Base /etc/passwd declares {len(scan['non_root_passwd_accounts'])} non-root account(s) "
            f"(e.g. {', '.join(scan['non_root_passwd_accounts'][:5])}); rootless frico_system assembly "
            "materializes directory inputs as uid=0, gid=0 and cannot restore non-root service/user UIDs "
            "from an unprivileged extracted directory."
        )

    effective_os_class = base_credibility["effective_os_classification"]
    merge_plan = {
        "schema_version": 1,
        "base_dir": str(base_abs),
        "os_classification": effective_os_class,
        "raw_os_classification": base_credibility["raw_os_classification"],
        "os_classification_note": base_credibility["os_classification_note"],
        "recommended_action": recommended_action,
        "suitable_for_frico_system_clean_assembly": suitable_clean,
        "suitable_for_frico_system_with_explicit_replace": suitable_with_explicit_replace,
        "silent_replacement_permitted": False,
        "hard_blockers": hard_blockers,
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
            "blocking_type_collisions": len(blocking_type_collisions),
            "replaceable_content_or_symlink_conflicts": len(replace_conflicts),
            "vm_test_contamination": len(vm_contamination),
            "semantic_conflicts": len(runtime_prereqs["semantic_conflicts"]),
            "missing_runtime_components": len(runtime_prereqs["missing_runtime_components"]),
        },
        "conflicts_requiring_review": file_conflicts,
        "vm_test_contamination": vm_contamination,
        "semantic_conflicts": runtime_prereqs["semantic_conflicts"],
        "boot_ready": False,
    }

    return {
        "schema_version": 1,
        "base_dir": str(base_abs),
        "read_only": True,
        "base_binaries_executed": False,
        "base_entries_scanned": scan["total_scanned"],
        "base_credibility": base_credibility,
        "vm_test_contamination": vm_contamination,
        "rootfs_audit": rootfs_report,
        "clean_additions": clean_additions,
        "identical_entries": identical_entries,
        "file_conflicts": file_conflicts,
        "runtime_prerequisites": runtime_prereqs,
        "merge_plan": merge_plan,
        "boot_ready": False,
    }
