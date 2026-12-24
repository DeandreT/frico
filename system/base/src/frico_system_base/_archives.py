# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Profile-specific extraction and overlay-independent entry merging."""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import stat
import tarfile
from typing import TYPE_CHECKING, Any

from ._base_contract import (
    ArchiveAPI,
    BaseBuildError,
    VfsAPI,
    VmManifestAPI,
    _is_target_path,
    _PackagePinRecord,
    _StagedEntry,
)
from ._pins import _ResolvedPlan
from .profiles import PICO4_RUNTIME_EXACT_EXTRACT, PICO4_RUNTIME_PREFIX_EXTRACT
from .safety import check_clean_entry_policy, normalize_relpath

if TYPE_CHECKING:
    from frico_steamframe.systemd_vm import SystemdManifest
    from frico_vm.initramfs import CpioEntry
    from frico_vm.manifest import RuntimeManifest
    from frico_xr_driver.smoke import DriverClosureManifest


def _merge_cpio_entry(
    staged: dict[str, _StagedEntry],
    entry: CpioEntry,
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
    vm_initramfs: ArchiveAPI,
    records_by_name: dict[str, _PackagePinRecord],
) -> tuple[list[tuple[str, CpioEntry]], dict[str, dict[str, Any]]]:
    """Verify and extract real Holo Core OpenXR loader + jsoncpp + libstdc++/libdl via vm/ helpers."""
    xr_prof = vm_manifest.xr_profile
    assert xr_prof is not None

    extracted: list[tuple[str, CpioEntry]] = []
    verified_members: dict[str, dict[str, Any]] = {}

    for pkg in xr_prof.packages:
        rec = records_by_name[pkg.name]
        entries = vm_initramfs.extract_allowlisted_entries(
            rec.resolved_path, pkg.extract_files
        )
        for ent in entries:
            extracted.append((f"vm_openxr:{pkg.name}", ent))

    for base_pkg_name, extra_files in sorted(xr_prof.extra_extract_from_base.items()):
        rec = records_by_name.get(base_pkg_name)
        if rec is None:
            raise BaseBuildError(
                f"VM xr_profile references base package {base_pkg_name!r} missing from verified pins"
            )
        entries = vm_initramfs.extract_allowlisted_entries(
            rec.resolved_path, extra_files
        )
        for ent in entries:
            extracted.append((f"vm_openxr:{base_pkg_name}", ent))

    # Verify every expected OpenXR member digest & AArch64 ELF header in memory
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
    vm_initramfs: ArchiveAPI,
    records_by_name: dict[str, _PackagePinRecord],
    extra_extract_map: dict[str, tuple[str, ...]],
) -> list[tuple[str, CpioEntry]]:
    """Extract clean upstream non-test files/symlinks from the already-verified 19 Frame archives."""
    extracted: list[tuple[str, CpioEntry]] = []
    sf_pkg_names = {p.name for p in sf_manifest.packages}
    for pkg_name in sorted(extra_extract_map):
        if pkg_name not in sf_pkg_names:
            continue
        rec = records_by_name[pkg_name]
        allow = extra_extract_map[pkg_name]
        if not allow:
            continue
        entries = vm_initramfs.extract_allowlisted_entries(rec.resolved_path, allow)
        for ent in entries:
            extracted.append((f"steamframe_clean:{pkg_name}", ent))
    return extracted


def _extract_prefix_filtered_entries(
    pkg_path: Path,
    vm_initramfs: ArchiveAPI,
    *,
    allow_prefixes: tuple[str, ...] = (),
    allow_exact: tuple[str, ...] = (),
    strip_suid_exact: tuple[str, ...] = (),
    exclude_prefixes: tuple[str, ...] = (),
    exclude_substrings: tuple[str, ...] = (),
    exclude_suffixes: tuple[str, ...] = (),
) -> list[CpioEntry]:
    """Bounded tar extraction reusing vm_initramfs decompression & CpioEntry with prefix/exclude filters.

    Handles in-archive tar hardlinks cleanly (e.g. tzdata UTC -> Etc/UCT) without touching host paths,
    skips package metadata dotfiles (.PKGINFO/.MTREE/.BUILDINFO/.INSTALL), strips SUID/SGID only on
    explicitly allowlisted paths (e.g., util-linux mount/umount for rootless allow_suid=False images),
    and refuses any other SUID/SGID or special device/FIFO members.
    """
    tar_bytes = vm_initramfs._decompress_package_tar(pkg_path)
    exact_set = set(allow_exact)
    strip_suid_set = set(strip_suid_exact)
    matched_exact: set[str] = set()
    extracted: list[CpioEntry] = []
    regular_by_path: dict[str, tuple[int, bytes]] = {}
    deferred_hardlinks: list[tuple[str, str]] = []

    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tf:
        for member in tf.getmembers():
            raw_name = member.name
            if (
                raw_name in (".", "./")
                or raw_name.startswith(".")
                and not raw_name.startswith("./")
            ):
                continue
            rel = raw_name.removeprefix("./")
            rel = rel.lstrip("/")
            if not rel or rel.startswith("."):
                continue
            norm = normalize_relpath(rel, context=f"{pkg_path.name} member")

            # Cache regular file bytes for potential in-archive hardlink resolution (e.g., tzdata).
            if member.isfile():
                if (member.mode & 0o6000) and norm not in strip_suid_set:
                    # Only refuse SUID/SGID if matched by allowlist below; never cache unexpected SUID files.
                    pass
                else:
                    fh = tf.extractfile(member)
                    file_bytes = fh.read() if fh is not None else b""
                    eff_mode = (
                        stat.S_IMODE(member.mode) & ~0o6000
                        if norm in strip_suid_set
                        else stat.S_IMODE(member.mode)
                    )
                    regular_by_path[norm] = (eff_mode, file_bytes)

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

            if member.isdir():
                if member.mode & 0o6000:
                    raise BaseBuildError(
                        f"Refusing SUID/SGID directory mode in {pkg_path.name}: /{norm}"
                    )
                extracted.append(
                    vm_initramfs.CpioEntry(
                        path=norm, mode=stat.S_IFDIR | stat.S_IMODE(member.mode)
                    )
                )
            elif member.isfile():
                if (member.mode & 0o6000) and norm not in strip_suid_set:
                    raise BaseBuildError(
                        f"Refusing SUID/SGID file mode in {pkg_path.name}: /{norm}"
                    )
                mode_bits, file_bytes = regular_by_path[norm]
                extracted.append(
                    vm_initramfs.CpioEntry(
                        path=norm, mode=stat.S_IFREG | mode_bits, data=file_bytes
                    )
                )
                matched_exact.add(norm)
            elif member.issym():
                extracted.append(
                    vm_initramfs.CpioEntry(
                        path=norm,
                        mode=stat.S_IFLNK | 0o777,
                        data=member.linkname.encode("utf-8"),
                    )
                )
                matched_exact.add(norm)
            elif member.islnk():
                raw_target = member.linkname
                tgt = raw_target.removeprefix("./")
                tgt_norm = normalize_relpath(
                    tgt.lstrip("/"), context=f"{pkg_path.name} hardlink target"
                )
                deferred_hardlinks.append((norm, tgt_norm))
                matched_exact.add(norm)
            else:
                raise BaseBuildError(
                    f"Refusing special file type {member.type!r} in {pkg_path.name}: /{norm}"
                )

    for link_path, tgt_norm in deferred_hardlinks:
        target_info = regular_by_path.get(tgt_norm)
        if target_info is None:
            raise BaseBuildError(
                f"Unresolved in-archive hardlink /{link_path} -> /{tgt_norm} in {pkg_path.name}"
            )
        mode_bits, file_bytes = target_info
        extracted.append(
            vm_initramfs.CpioEntry(
                path=link_path, mode=stat.S_IFREG | mode_bits, data=file_bytes
            )
        )

    missing_exact = sorted(exact_set - matched_exact)
    if missing_exact:
        raise BaseBuildError(
            f"Expected exact member(s) missing from {pkg_path.name}: {', '.join(missing_exact)}"
        )
    return extracted


def _extract_pico4_runtime_entries(
    info: _ResolvedPlan,
    vm_manifest_mod: VmManifestAPI,
    vm_initramfs: ArchiveAPI,
    records_by_name: dict[str, _PackagePinRecord],
    *,
    exact_extract_override: dict[str, tuple[str, ...]] | None = None,
    prefix_extract_override: dict[str, dict[str, tuple[str, ...]]] | None = None,
) -> tuple[list[tuple[str, CpioEntry]], dict[str, dict[str, Any]]]:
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
    extracted: list[tuple[str, CpioEntry]] = []

    for pkg_name in sorted(exact_map):
        rec = records_by_name.get(pkg_name)
        if rec is None:
            raise BaseBuildError(
                f"pico4-runtime exact extraction references unverified package {pkg_name!r}"
            )
        allow = exact_map[pkg_name]
        if not allow:
            continue
        entries = vm_initramfs.extract_allowlisted_entries(rec.resolved_path, allow)
        for ent in entries:
            extracted.append((f"pico4_runtime:{pkg_name}", ent))

    for pkg_name in sorted(prefix_map):
        rec = records_by_name.get(pkg_name)
        if rec is None:
            raise BaseBuildError(
                f"pico4-runtime prefix extraction references unverified package {pkg_name!r}"
            )
        rule = prefix_map[pkg_name]
        entries = _extract_prefix_filtered_entries(
            rec.resolved_path,
            vm_initramfs,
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
        "usr/lib/libasound.so.2.0.0",
    ):
        spec = audio_expected.get(rel)
        if not isinstance(spec, dict) or not isinstance(spec.get("sha256"), str):
            continue
        ent = by_path.get(rel)
        if ent is None or not stat.S_ISREG(ent.mode):
            raise BaseBuildError(
                f"Expected stock audio ABI member missing in pico4-runtime: /{rel}"
            )
        actual_sha = hashlib.sha256(ent.data).hexdigest()
        if actual_sha != spec["sha256"]:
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
    vm_initramfs: ArchiveAPI,
    records_by_name: dict[str, _PackagePinRecord],
) -> list[CpioEntry]:
    """Extract verified base-only xr/driver entries when archives span multiple read-only inputs_dirs."""
    extracted: list[CpioEntry] = []
    for pkg in xr_base_manifest.packages:
        rec = records_by_name[pkg.name]
        extracted.extend(
            vm_initramfs.extract_allowlisted_entries(
                rec.resolved_path, pkg.extract_files
            )
        )
    by_path = {ent.path: ent for ent in extracted}
    for rel, spec in sorted(xr_base_manifest.expected_member_digests.items()):
        ent = by_path.get(rel)
        if ent is None or not stat.S_ISREG(ent.mode):
            raise BaseBuildError(f"Expected xr/driver base member missing: /{rel}")
        actual_sha = hashlib.sha256(ent.data).hexdigest()
        if actual_sha != spec.sha256 or len(ent.data) != spec.size:
            raise BaseBuildError(
                f"xr/driver base member digest/size mismatch for /{rel}"
            )
        if spec.require_aarch64_elf:
            vm_manifest_mod.validate_aarch64_elf_bytes(ent.data, rel)
    return extracted
