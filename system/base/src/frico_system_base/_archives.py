# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Profile-specific extraction and overlay-independent entry merging."""

from __future__ import annotations

from collections.abc import Callable
import hashlib
import json
from pathlib import Path
import stat
from typing import TYPE_CHECKING, Any

from ._base_contract import (
    BaseBuildError,
    StagedMember,
    VfsAPI,
    VmManifestAPI,
    _is_target_path,
    _PackagePinRecord,
    _StagedEntry,
)
from ._imports import _ensure_sys_path, repo_root
from ._pins import _ResolvedPlan
from .profiles import PICO4_RUNTIME_EXACT_EXTRACT, PICO4_RUNTIME_PREFIX_EXTRACT
from .safety import check_clean_entry_policy, normalize_relpath

if TYPE_CHECKING:
    from frico_vm.manifest import RuntimeManifest
    from frico_xr_driver.smoke import DriverClosureManifest

    from frico_steamframe.systemd_vm import SystemdManifest
    from frico_system.package_archive import ArchiveMember
    from frico_system.package_projection import PackageEntry, PackagePin

_ensure_sys_path(repo_root() / "system" / "src")
from frico_system import package_projection as _package_projection


def _as_package_pin(record: _PackagePinRecord | PackagePin) -> PackagePin:
    if isinstance(record, _PackagePinRecord):
        return _package_projection.PackagePin(
            path=record.resolved_path,
            filename=record.filename,
            size=record.size,
            sha256=record.sha256,
        )
    return record


def _extract_exact_record(
    record: _PackagePinRecord,
    allowlist: tuple[str, ...],
) -> list[PackageEntry]:
    """Verify and project exact allowlisted entries through the paired Rust index."""
    pin = _as_package_pin(record)
    try:
        return _package_projection.extract_exact_package(pin, allowlist)
    except _package_projection.ArchiveError as exc:
        raise BaseBuildError(str(exc)) from exc


def _merge_cpio_entry(
    staged: dict[str, _StagedEntry],
    entry: StagedMember,
    *,
    source_label: str,
    sys_vfs: VfsAPI,
    target_exact_paths: frozenset[str],
    target_prefixes: tuple[str, ...],
) -> None:
    norm = normalize_relpath(entry.path, context=f"{source_label} entry")
    if stat.S_ISDIR(entry.mode):
        kind = "dir"
        mode = stat.S_IMODE(entry.mode)
        data = b""
        linkname = None
        digest = None
    elif stat.S_ISLNK(entry.mode):
        kind = "symlink"
        mode = 0o777
        data = b""
        linkname = entry.data.decode("utf-8")
        digest = None
    elif stat.S_ISREG(entry.mode):
        kind = "file"
        mode = stat.S_IMODE(entry.mode)
        data = bytes(entry.data)
        linkname = None
        digest = hashlib.sha256(data).hexdigest()
    else:
        raise BaseBuildError(
            f"Refusing special/unsupported entry mode {entry.mode:#o} at /{norm}"
        )

    if _is_target_path(norm, target_exact_paths, target_prefixes):
        raise BaseBuildError(
            f"Refusing PICO target/ path /{norm} from {source_label} inside clean base"
        )
    check_clean_entry_policy(
        norm,
        kind,
        mode,
        linkname,
        sys_vfs=sys_vfs,
        forbidden_target_paths=target_exact_paths,
    )

    existing = staged.get(norm)
    if existing is None:
        staged[norm] = _StagedEntry(
            path=norm,
            kind=kind,
            mode=mode,
            data=data,
            linkname=linkname,
            sha256=digest,
            sources=[source_label],
        )
        return

    if existing.kind != kind:
        raise BaseBuildError(
            f"Path type collision at /{norm}: {existing.kind} ({existing.sources}) vs {kind} ({source_label})"
        )
    if kind == "dir":
        # Preserve more specific FHS dir modes (e.g. 0555 proc/sys, 0750 root, 1777 tmp)
        # while rejecting conflicting non-default modes.
        if existing.mode != mode:
            if existing.mode == 0o755:
                existing.mode = mode
            elif mode != 0o755:
                raise BaseBuildError(
                    f"Directory mode conflict at /{norm}: {existing.mode:04o} vs {mode:04o}"
                )
        existing.add_source(source_label)
        return
    if kind == "symlink":
        if existing.linkname != linkname:
            raise BaseBuildError(
                f"Symlink target conflict at /{norm}: {existing.linkname!r} ({existing.sources}) "
                f"vs {linkname!r} ({source_label})"
            )
        existing.add_source(source_label)
        return
    if existing.sha256 != digest or existing.mode != mode:
        raise BaseBuildError(
            f"File content/mode conflict at /{norm} (refusing silent overwrite): "
            f"{existing.sources} ({(existing.sha256 or '')[:12]}, mode {existing.mode:04o}) vs "
            f"{source_label} ({(digest or '')[:12]}, mode {mode:04o})"
        )
    existing.add_source(source_label)


def _extract_vm_openxr_loader_entries(
    vm_manifest: RuntimeManifest,
    vm_manifest_mod: VmManifestAPI,
    records_by_name: dict[str, _PackagePinRecord],
) -> tuple[list[tuple[str, PackageEntry]], dict[str, dict[str, Any]]]:
    """Verify and extract real Holo Core OpenXR loader + jsoncpp + libstdc++/libdl."""
    xr_prof = vm_manifest.xr_profile
    assert xr_prof is not None

    extracted: list[tuple[str, PackageEntry]] = []
    verified_members: dict[str, dict[str, Any]] = {}

    for pkg in xr_prof.packages:
        rec = records_by_name[pkg.name]
        for ent in _extract_exact_record(rec, pkg.extract_files):
            extracted.append((f"vm_openxr:{pkg.name}", ent))

    for base_pkg_name, extra_files in sorted(xr_prof.extra_extract_from_base.items()):
        rec = records_by_name.get(base_pkg_name)
        if rec is None:
            raise BaseBuildError(
                f"VM xr_profile references base package {base_pkg_name!r} missing from verified pins"
            )
        for ent in _extract_exact_record(rec, extra_files):
            extracted.append((f"vm_openxr:{base_pkg_name}", ent))

    # Verify every expected OpenXR member digest & AArch64 ELF header in memory.
    by_path = {ent.path: ent for _, ent in extracted}
    for rel, spec in sorted(xr_prof.expected_member_digests.items()):
        ent = by_path.get(rel)
        if ent is None or not stat.S_ISREG(ent.mode):
            raise BaseBuildError(
                f"Expected Holo OpenXR member missing after extraction: /{rel}"
            )
        actual_sha = hashlib.sha256(ent.data).hexdigest()
        if actual_sha != spec.sha256:
            raise BaseBuildError(
                f"Holo OpenXR member SHA-256 mismatch for /{rel}: got {actual_sha}, expected {spec.sha256}"
            )
        if spec.require_aarch64_elf:
            vm_manifest_mod.validate_aarch64_elf_bytes(ent.data, rel)
        verified_members[rel] = {
            "sha256": actual_sha,
            "size_bytes": len(ent.data),
            "source": "vm:holo_core_xr_profile",
        }
    return extracted, verified_members


def _extract_core_clean_expansions(
    sf_manifest: SystemdManifest,
    records_by_name: dict[str, _PackagePinRecord],
    extra_extract_map: dict[str, tuple[str, ...]],
) -> list[tuple[str, PackageEntry]]:
    """Extract clean upstream non-test files/symlinks from the already-verified 19 Frame archives."""
    extracted: list[tuple[str, PackageEntry]] = []
    sf_pkg_names = {p.name for p in sf_manifest.packages}
    for pkg_name in sorted(extra_extract_map):
        if pkg_name not in sf_pkg_names:
            continue
        rec = records_by_name[pkg_name]
        allow = extra_extract_map[pkg_name]
        if not allow:
            continue
        for ent in _extract_exact_record(rec, allow):
            extracted.append((f"steamframe_clean:{pkg_name}", ent))
    return extracted


def _prefix_member_path(raw_name: str, *, kind: str, context: str) -> str | None:
    """Validate one selective TAR member name for prefix extraction without unsafe stripping."""
    if raw_name in (".", "./"):
        return None
    if raw_name.startswith(".") and not raw_name.startswith("./"):
        return None
    if raw_name.startswith("/"):
        raise BaseBuildError(f"{context} must not start with '/': {raw_name!r}")
    rel = raw_name.removeprefix("./")
    if kind == "dir":
        rel = rel.removesuffix("/")
    if not rel:
        return None
    if rel in (".", "..") or rel.startswith("./"):
        raise BaseBuildError(f"{context} contains unsafe path segment: {raw_name!r}")
    if rel.startswith("."):
        return None
    if "\x00" in rel or "\\" in rel or rel.startswith("/"):
        raise BaseBuildError(f"{context} contains unsafe characters: {raw_name!r}")
    parts = rel.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise BaseBuildError(f"{context} contains unsafe path segment: {raw_name!r}")
    return normalize_relpath(rel, context=context)


def _prefix_hardlink_target(raw_target: str, *, context: str) -> str:
    if (
        not raw_target
        or raw_target.startswith("/")
        or "\x00" in raw_target
        or "\\" in raw_target
    ):
        raise BaseBuildError(f"{context} has unsafe hardlink target: {raw_target!r}")
    rel = raw_target.removeprefix("./")
    if (
        not rel
        or rel.startswith("/")
        or any(part in ("", ".", "..") for part in rel.split("/"))
    ):
        raise BaseBuildError(f"{context} has unsafe hardlink target: {raw_target!r}")
    return normalize_relpath(rel, context=context)


def _extract_prefix_filtered_entries(
    record: _PackagePinRecord | PackagePin,
    *,
    allow_prefixes: tuple[str, ...] = (),
    allow_exact: tuple[str, ...] = (),
    strip_suid_exact: tuple[str, ...] = (),
    exclude_prefixes: tuple[str, ...] = (),
    exclude_substrings: tuple[str, ...] = (),
    exclude_suffixes: tuple[str, ...] = (),
) -> list[PackageEntry]:
    """Bounded selective extraction via verified snapshot + Rust index with prefix/exclude filters.

    Handles in-archive tar hardlinks cleanly (including forward and out-of-selection targets, e.g.
    tzdata UTC -> Etc/UCT) without buffering unselected payloads or touching host paths, skips
    package metadata dotfiles (.PKGINFO/.MTREE/.BUILDINFO/.INSTALL), strips SUID/SGID only on
    explicitly allowlisted paths (e.g., util-linux mount/umount for rootless allow_suid=False
    images), and refuses any other SUID/SGID or special device/FIFO members.
    """
    pin = _as_package_pin(record)
    pkg_name = pin.filename
    exact_set = set(allow_exact)
    strip_suid_set = set(strip_suid_exact)
    matched_exact: set[str] = set()
    extracted: list[PackageEntry] = []
    regular_by_path: dict[str, tuple[int, ArchiveMember]] = {}
    deferred_hardlinks: list[tuple[str, str]] = []
    retained: dict[int, bytes] = {}

    try:
        with _package_projection.open_pinned_package(
            pin,
            member_bytes=_package_projection.MAX_DECODED_PACKAGE_BYTES,
            decoded_bytes=_package_projection.MAX_DECODED_PACKAGE_BYTES,
        ) as archive:
            for member in archive.members:
                norm = _prefix_member_path(
                    member.name, kind=member.kind, context=f"{pkg_name} member"
                )
                if norm is None:
                    continue

                # Record regular member metadata for potential in-archive hardlink resolution
                # without reading unselected bytes; never index unexpected SUID targets.
                if member.kind == "file":
                    if (member.mode & 0o6000) and norm not in strip_suid_set:
                        regular_by_path.pop(norm, None)
                    else:
                        eff_mode = (
                            stat.S_IMODE(member.mode) & ~0o6000
                            if norm in strip_suid_set
                            else stat.S_IMODE(member.mode)
                        )
                        regular_by_path[norm] = (eff_mode, member)
                else:
                    regular_by_path.pop(norm, None)

                is_allowed = norm in exact_set or any(
                    norm.startswith(p) for p in allow_prefixes
                )
                if not is_allowed:
                    continue
                if any(norm.startswith(ep) for ep in exclude_prefixes):
                    continue
                if any(sub in norm for sub in exclude_substrings):
                    continue
                if any(norm.endswith(suf) for suf in exclude_suffixes):
                    continue

                if member.kind == "dir":
                    if member.mode & 0o6000:
                        raise BaseBuildError(
                            f"Refusing SUID/SGID directory mode in {pkg_name}: /{norm}"
                        )
                    extracted.append(
                        _package_projection.PackageEntry(
                            path=norm, mode=stat.S_IFDIR | stat.S_IMODE(member.mode)
                        )
                    )
                elif member.kind == "file":
                    if (member.mode & 0o6000) and norm not in strip_suid_set:
                        raise BaseBuildError(
                            f"Refusing SUID/SGID file mode in {pkg_name}: /{norm}"
                        )
                    mode_bits, target_member = regular_by_path[norm]
                    file_bytes = _package_projection.selected_content(
                        archive, target_member, retained
                    )
                    extracted.append(
                        _package_projection.PackageEntry(
                            path=norm, mode=stat.S_IFREG | mode_bits, data=file_bytes
                        )
                    )
                    matched_exact.add(norm)
                elif member.kind == "symlink":
                    assert member.link is not None
                    extracted.append(
                        _package_projection.PackageEntry(
                            path=norm,
                            mode=stat.S_IFLNK | 0o777,
                            data=member.link.encode("utf-8"),
                        )
                    )
                    matched_exact.add(norm)
                elif member.kind == "hardlink":
                    assert member.link is not None
                    tgt_norm = _prefix_hardlink_target(
                        member.link, context=f"{pkg_name} hardlink target"
                    )
                    deferred_hardlinks.append((norm, tgt_norm))
                    matched_exact.add(norm)
                else:
                    raise BaseBuildError(
                        f"Refusing special file type {member.kind!r} in {pkg_name}: /{norm}"
                    )

            for link_path, tgt_norm in deferred_hardlinks:
                target_info = regular_by_path.get(tgt_norm)
                if target_info is None:
                    raise BaseBuildError(
                        f"Unresolved in-archive hardlink /{link_path} -> /{tgt_norm} in {pkg_name}"
                    )
                mode_bits, target_member = target_info
                file_bytes = _package_projection.selected_content(
                    archive, target_member, retained
                )
                extracted.append(
                    _package_projection.PackageEntry(
                        path=link_path, mode=stat.S_IFREG | mode_bits, data=file_bytes
                    )
                )
    except _package_projection.ArchiveError as exc:
        raise BaseBuildError(str(exc)) from exc

    missing_exact = sorted(exact_set - matched_exact)
    if missing_exact:
        raise BaseBuildError(
            f"Expected exact member(s) missing from {pkg_name}: {', '.join(missing_exact)}"
        )
    return extracted


def _extract_pico4_runtime_entries(
    info: _ResolvedPlan,
    vm_manifest_mod: VmManifestAPI,
    records_by_name: dict[str, _PackagePinRecord],
    *,
    exact_extract_override: dict[str, tuple[str, ...]] | None = None,
    prefix_extract_override: dict[str, dict[str, tuple[str, ...]]] | None = None,
) -> tuple[list[tuple[str, PackageEntry]], dict[str, dict[str, Any]]]:
    """Extract & verify native Turnip, audio, network/BT, D-Bus, calib3d, and Python 3.13 entries."""
    exact_map = (
        exact_extract_override
        if exact_extract_override is not None
        else PICO4_RUNTIME_EXACT_EXTRACT
    )
    prefix_map = (
        prefix_extract_override
        if prefix_extract_override is not None
        else PICO4_RUNTIME_PREFIX_EXTRACT
    )
    extracted: list[tuple[str, PackageEntry]] = []

    for pkg_name in sorted(exact_map):
        rec = records_by_name.get(pkg_name)
        if rec is None:
            raise BaseBuildError(
                f"pico4-runtime exact extraction references unverified package {pkg_name!r}"
            )
        allow = exact_map[pkg_name]
        if not allow:
            continue
        for ent in _extract_exact_record(rec, allow):
            extracted.append((f"pico4_runtime:{pkg_name}", ent))

    for pkg_name in sorted(prefix_map):
        rec = records_by_name.get(pkg_name)
        if rec is None:
            raise BaseBuildError(
                f"pico4-runtime prefix extraction references unverified package {pkg_name!r}"
            )
        rule = prefix_map[pkg_name]
        entries = _extract_prefix_filtered_entries(
            rec,
            allow_prefixes=tuple(rule.get("allow_prefixes", ())),
            allow_exact=tuple(rule.get("allow_exact", ())),
            strip_suid_exact=tuple(rule.get("strip_suid_exact", ())),
            exclude_prefixes=tuple(rule.get("exclude_prefixes", ())),
            exclude_substrings=tuple(rule.get("exclude_substrings", ())),
            exclude_suffixes=tuple(rule.get("exclude_suffixes", ())),
        )
        for ent in entries:
            extracted.append((f"pico4_runtime:{pkg_name}", ent))

    by_path = {ent.path: ent for _, ent in extracted}
    verified_members: dict[str, dict[str, Any]] = {}

    # Cross-check stock audio member digests from system/audio/audio_abi_pins.json when present.
    audio_data = info.get("audio_data") or {}
    audio_expected = audio_data.get("expected_member_digests") or {}
    for rel in (
        "usr/lib/spa-0.2/alsa/libspa-alsa.so",
        "usr/lib/libpipewire-0.3.so.0.1608.0",
    ):
        spec = audio_expected.get(rel)
        if not isinstance(spec, dict):
            continue
        ent = by_path.get(rel)
        if ent is None or not stat.S_ISREG(ent.mode):
            if exact_extract_override is not None:
                continue
            raise BaseBuildError(
                f"Expected stock audio ABI member missing after extraction: /{rel}"
            )
        actual_sha = hashlib.sha256(ent.data).hexdigest()
        if actual_sha != str(spec.get("sha256", "")).lower():
            raise BaseBuildError(
                f"Stock audio ABI SHA-256 mismatch for /{rel}: got {actual_sha}, expected {spec['sha256']}"
            )
        if spec.get("require_aarch64_elf"):
            vm_manifest_mod.validate_aarch64_elf_bytes(ent.data, rel)
        verified_members[rel] = {
            "sha256": actual_sha,
            "size_bytes": len(ent.data),
            "source": "system_audio:audio_abi_1.6.8",
        }

    # Verify key runtime members, including stock D-Bus policies from the verified systemd archive.
    key_checks: tuple[tuple[str, bool, str], ...] = (
        (
            "usr/share/vulkan/icd.d/freedreno_icd.aarch64.json",
            False,
            "graphics:steamframe_arm64_turnip",
        ),
        ("usr/lib/libvulkan_freedreno.so", True, "graphics:steamframe_arm64_turnip"),
        ("usr/lib/libdbus-1.so.3.38.3", True, "graphics:steamframe_arm64_turnip"),
        ("usr/bin/dbus-broker", True, "system_base:pico4_runtime_delta"),
        ("usr/bin/pipewire", True, "system_audio:audio_abi_1.6.8"),
        ("usr/bin/wireplumber", True, "system_audio:audio_abi_1.6.8"),
        ("usr/bin/NetworkManager", True, "system_network:network_pins"),
        ("usr/lib/iwd/iwd", True, "system_network:network_pins"),
        ("usr/lib/bluetooth/bluetoothd", True, "system_network:network_pins"),
        (
            "usr/lib/libopencv_calib3d.so.4.12.0",
            True,
            "xr_driver:monado_basalt_base_libs",
        ),
        ("usr/bin/python3.13", True, "system_base:pico4_runtime_delta"),
        ("usr/bin/mount", True, "system_base:pico4_runtime_delta"),
        ("usr/bin/umount", True, "system_base:pico4_runtime_delta"),
        (
            "usr/share/dbus-1/system.d/org.freedesktop.systemd1.conf",
            False,
            "steamframe:systemd_257_foss",
        ),
        (
            "usr/share/dbus-1/system.d/org.freedesktop.login1.conf",
            False,
            "steamframe:systemd_257_foss",
        ),
    )
    for rel, require_elf, src in key_checks:
        ent = by_path.get(rel)
        if ent is None or not stat.S_ISREG(ent.mode):
            if exact_extract_override is not None:
                continue
            raise BaseBuildError(
                f"Required pico4-runtime member missing after extraction: /{rel}"
            )
        if require_elf:
            vm_manifest_mod.validate_aarch64_elf_bytes(ent.data, rel)
        elif rel.endswith(".json"):
            try:
                icd_doc = json.loads(ent.data.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise BaseBuildError(
                    f"Invalid Vulkan ICD JSON at /{rel}: {exc}"
                ) from exc
            lib_path = str((icd_doc.get("ICD") or {}).get("library_path") or "")
            if "lvp" in lib_path.lower() or "freedreno" not in lib_path.lower():
                raise BaseBuildError(
                    f"Vulkan ICD /{rel} must reference native freedreno Turnip library, got {lib_path!r}"
                )
        verified_members[rel] = {
            "sha256": hashlib.sha256(ent.data).hexdigest(),
            "size_bytes": len(ent.data),
            "source": src,
        }

    return extracted, verified_members


def _find_dir_covering_packages(
    inputs_dirs: tuple[Path, ...],
    pkg_names: set[str],
    records_by_name: dict[str, _PackagePinRecord],
) -> Path | None:
    """Return the first inputs_dir containing every archive for ``pkg_names``, or None if split."""
    for d in inputs_dirs:
        if all(records_by_name[n].resolved_path.is_relative_to(d) for n in pkg_names):
            return d
    return None


def _extract_xr_base_entries_split(
    xr_base_manifest: DriverClosureManifest,
    vm_manifest_mod: VmManifestAPI,
    records_by_name: dict[str, _PackagePinRecord],
    *,
    extract_build_id: Callable[[bytes], str | None] | None = None,
) -> list[PackageEntry]:
    """Extract and verify base-only xr/driver entries through the paired selective reader."""
    extracted: list[PackageEntry] = []
    seen_paths: dict[str, int] = {}
    required_parent_dirs: set[str] = set()
    for pkg in xr_base_manifest.packages:
        rec = records_by_name[pkg.name]
        for ent in _extract_exact_record(rec, pkg.extract_files):
            norm = normalize_relpath(
                ent.path, context=f"extracted entry from {pkg.filename}"
            )
            if norm in seen_paths:
                raise BaseBuildError(f"Duplicate staged path collision: {norm}")
            seen_paths[norm] = ent.mode
            parts = norm.split("/")
            for depth in range(1, len(parts)):
                required_parent_dirs.add("/".join(parts[:depth]))
            extracted.append(ent)

    ancestor_collisions = sorted(required_parent_dirs.intersection(seen_paths.keys()))
    if ancestor_collisions:
        raise BaseBuildError(
            "Unsafe entry collision with parent directory path(s): "
            + ", ".join(ancestor_collisions)
        )

    by_path = {ent.path: ent for ent in extracted}
    for rel, spec in sorted(xr_base_manifest.expected_member_digests.items()):
        ent = by_path.get(rel)
        if ent is None or not stat.S_ISREG(ent.mode):
            raise BaseBuildError(f"Expected xr/driver base member missing: /{rel}")
        actual_sha = hashlib.sha256(ent.data).hexdigest()
        if actual_sha != spec.sha256 or (spec.size and len(ent.data) != spec.size):
            raise BaseBuildError(
                f"xr/driver base member digest/size mismatch for /{rel}"
            )
        if spec.require_aarch64_elf:
            vm_manifest_mod.validate_aarch64_elf_bytes(ent.data, rel)
        if spec.elf_build_id and extract_build_id is not None:
            actual_bid = extract_build_id(ent.data)
            if actual_bid != spec.elf_build_id:
                raise BaseBuildError(
                    f"xr/driver base member ELF Build ID mismatch for /{rel}: "
                    f"expected {spec.elf_build_id}, got {actual_bid}"
                )
    return extracted
