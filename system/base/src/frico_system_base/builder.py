# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Orchestrate clean-base composition, rootless ext4 handoff, and sandbox checks."""

from __future__ import annotations

from collections.abc import Sequence
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import tempfile
from typing import Any

from . import _archives as _archives_module
from . import _base_contract as _base_contract_module
from . import _pins as _pins_module
from . import _verification as _verification_module
from . import _viability as _viability_module
from ._imports import (
    import_frico_steamframe,
    import_frico_system,
    import_frico_target,
    import_frico_vm,
    import_frico_xr_driver,
)
from .profiles import (
    BASE_FHS_DIRS,
    COMPAT_SYMLINKS,
    CORE_CLEAN_EXTRA_EXTRACT,
    DELIBERATE_VERSION_CHOICES,
    EMPTY_FILE_SHA256,
    PICO4_RUNTIME_VERSION_CHOICES,
    PROFILE_MINIMAL,
    PROFILE_PICO4_RUNTIME,
    PROFILE_XR_EXTENDED,
    SYSTEMD_VM_TEST_ONLY_DROP_PATHS,
    known_absent_for_profile,
    profile_metadata,
)
from .safety import (
    BaseSafetyError,
    check_clean_entry_policy,
    create_private_fresh_dir,
    normalize_relpath,
    open_or_mkdir_confined_dir,
    validate_existing_dir,
    write_confined_new_file,
)

# Preserve the existing builder imports while implementation lives with its contract.
BaseBuildError = _base_contract_module.BaseBuildError
BaseVerifyError = _base_contract_module.BaseVerifyError
DEFAULT_QEMU_CPU = _base_contract_module.DEFAULT_QEMU_CPU
DEFAULT_SOURCE_DATE_EPOCH = _base_contract_module.DEFAULT_SOURCE_DATE_EPOCH
MAX_BASE_ENTRIES = _base_contract_module.MAX_BASE_ENTRIES
MAX_BASE_FILE_BYTES = _base_contract_module.MAX_BASE_FILE_BYTES
MAX_JSON_READ_BYTES = _base_contract_module.MAX_JSON_READ_BYTES
MAX_PKG_UNCOMPRESSED_BYTES = _base_contract_module.MAX_PKG_UNCOMPRESSED_BYTES
_ELF_SEARCH_DIRS = _viability_module._ELF_SEARCH_DIRS
_PackagePinRecord = _base_contract_module._PackagePinRecord
_SEARCH_SUBDIRS = _pins_module._SEARCH_SUBDIRS
_StagedEntry = _base_contract_module._StagedEntry
_compute_base_tree_sha256 = _base_contract_module._compute_base_tree_sha256
_extract_core_clean_expansions = _archives_module._extract_core_clean_expansions
_extract_json_pkg_records = _pins_module._extract_json_pkg_records
_extract_pico4_runtime_entries = _archives_module._extract_pico4_runtime_entries
_extract_prefix_filtered_entries = _archives_module._extract_prefix_filtered_entries
_extract_vm_openxr_loader_entries = _archives_module._extract_vm_openxr_loader_entries
_extract_xr_base_entries_split = _archives_module._extract_xr_base_entries_split
_filter_xr_driver_base_manifest = _pins_module._filter_xr_driver_base_manifest
_find_dir_covering_packages = _archives_module._find_dir_covering_packages
_is_exact_int = _verification_module._is_exact_int
_is_hex64 = _verification_module._is_hex64
_is_nonempty_str = _verification_module._is_nonempty_str
_is_nonempty_str_list = _verification_module._is_nonempty_str_list
_is_target_path = _base_contract_module._is_target_path
_is_valid_mode_str = _verification_module._is_valid_mode_str
_load_manifest_pins_only = _pins_module._load_manifest_pins_only
_load_manifests_and_resolve_pins = _pins_module._load_manifests_and_resolve_pins
_locate_package_across_dirs = _pins_module._locate_package_across_dirs
_merge_cpio_entry = _archives_module._merge_cpio_entry
_normalize_inputs_dirs = _pins_module._normalize_inputs_dirs
_parse_shebang_interpreter = _viability_module._parse_shebang_interpreter
_read_json_nofollow = _verification_module._read_json_nofollow
_read_manifest_json_bounded = _pins_module._read_manifest_json_bounded
_resolve_in_merged = _viability_module._resolve_in_merged
_scan_merged_tree = _viability_module._scan_merged_tree
_target_exclusion_sets = _base_contract_module._target_exclusion_sets
_validate_manifest_packages = _verification_module._validate_manifest_packages
_validate_profile = _base_contract_module._validate_profile
check_merged_viability = _viability_module.check_merged_viability
describe_profile_inputs = _pins_module.describe_profile_inputs
plan_clean_base = _pins_module.plan_clean_base
verify_clean_base = _verification_module.verify_clean_base


def build_clean_base(
    inputs_dir: Path | Sequence[Path],
    out_dir: Path,
    *,
    profile: str = PROFILE_MINIMAL,
    source_date_epoch: int = DEFAULT_SOURCE_DATE_EPOCH,
    systemd_manifest_path: Path | None = None,
    vm_manifest_path: Path | None = None,
    xr_driver_manifest_path: Path | None = None,
    xr_delta_manifest_path: Path | None = None,
    turnip_manifest_path: Path | None = None,
    audio_pins_path: Path | None = None,
    network_pins_path: Path | None = None,
    pico4_delta_manifest_path: Path | None = None,
    extra_extract_override: dict[str, tuple[str, ...]] | None = None,
    pico4_exact_extract_override: dict[str, tuple[str, ...]] | None = None,
    pico4_prefix_extract_override: dict[str, dict[str, tuple[str, ...]]] | None = None,
) -> dict[str, Any]:
    """Build a fresh, private (0700), test-free ARM64 SteamOS base tree outside the repo."""
    profile = _validate_profile(profile)
    sf_vm, _, _ = import_frico_steamframe()
    vm_manifest_mod, vm_initramfs = import_frico_vm()
    _, _, _, sys_vfs = import_frico_system()
    needs_xr = profile in (PROFILE_XR_EXTENDED, PROFILE_PICO4_RUNTIME)
    xr_smoke = import_frico_xr_driver() if needs_xr else None

    resolved_inputs_dirs = _normalize_inputs_dirs(inputs_dir)

    info = _load_manifests_and_resolve_pins(
        resolved_inputs_dirs,
        profile=profile,
        systemd_manifest_path=systemd_manifest_path,
        vm_manifest_path=vm_manifest_path,
        xr_driver_manifest_path=xr_driver_manifest_path,
        xr_delta_manifest_path=xr_delta_manifest_path,
        turnip_manifest_path=turnip_manifest_path,
        audio_pins_path=audio_pins_path,
        network_pins_path=network_pins_path,
        pico4_delta_manifest_path=pico4_delta_manifest_path,
    )
    if info["errors"]:
        raise BaseBuildError(
            "Pinned input verification failed:\n  - " + "\n  - ".join(info["errors"])
        )

    sf_manifest = info["sf_manifest"]
    vm_manifest = info["vm_manifest"]
    xr_base_manifest = info["xr_base_manifest"]
    target_exact_paths = info["target_exact_paths"]
    target_prefixes = info["target_prefixes"]
    records_by_name = {r.name: r for r in info["verified_records"]}

    # 1. Core 19-package Frame systemd/bash/filesystem/coreutils via public systemd_vm helper.
    sf_pkg_names = {p.name for p in sf_manifest.packages}
    sf_dir = _find_dir_covering_packages(
        resolved_inputs_dirs, sf_pkg_names, records_by_name
    )
    if sf_dir is None:
        raise BaseBuildError(
            "All 19 Steam Frame systemd packages must reside in one inputs_dir for "
            "frico_steamframe.systemd_vm.verified_systemd_guest_entries"
        )
    try:
        sf_entries = sf_vm.verified_systemd_guest_entries(
            sf_manifest,
            sf_dir,
            include_smoke_units=False,
            include_test_machine_id=False,
        )
    except Exception as exc:
        raise BaseBuildError(
            f"Steam Frame systemd guest verification failed: {exc}"
        ) from exc

    staged: dict[str, _StagedEntry] = {}
    dropped_test_artifacts: list[dict[str, str]] = []

    for ent in sf_entries:
        norm = normalize_relpath(ent.path, context="systemd_vm entry")
        if norm in SYSTEMD_VM_TEST_ONLY_DROP_PATHS:
            dropped_test_artifacts.append(
                {
                    "path": "/" + norm,
                    "reason": (
                        "Test-only VM artifact emitted by systemd_vm.py; omitted (or replaced by "
                        "genuine upstream filesystem package content for /etc/nsswitch.conf)."
                    ),
                }
            )
            continue
        _merge_cpio_entry(
            staged,
            ent,
            source_label="steamframe:verified_systemd_guest_entries",
            sys_vfs=sys_vfs,
            target_exact_paths=target_exact_paths,
            target_prefixes=target_prefixes,
        )

    # 2. Clean upstream non-test expansion from the SAME 19 verified Frame archives.
    extra_map = (
        extra_extract_override
        if extra_extract_override is not None
        else CORE_CLEAN_EXTRA_EXTRACT
    )
    for src_label, ent in _extract_core_clean_expansions(
        sf_manifest, vm_initramfs, records_by_name, extra_map
    ):
        _merge_cpio_entry(
            staged,
            ent,
            source_label=src_label,
            sys_vfs=sys_vfs,
            target_exact_paths=target_exact_paths,
            target_prefixes=target_prefixes,
        )

    # 3. Real Holo Core OpenXR loader (1.1.53) + jsoncpp + libstdc++/libdl via vm/ helpers.
    vm_xr_entries, verified_openxr_members = _extract_vm_openxr_loader_entries(
        vm_manifest, vm_manifest_mod, vm_initramfs, records_by_name
    )
    for src_label, ent in vm_xr_entries:
        _merge_cpio_entry(
            staged,
            ent,
            source_label=src_label,
            sys_vfs=sys_vfs,
            target_exact_paths=target_exact_paths,
            target_prefixes=target_prefixes,
        )

    # 4. Optional extended XR library closure via frico_xr_driver.smoke.verified_driver_guest_entries.
    xr_extended_verified_members: dict[str, dict[str, Any]] = {}
    if needs_xr:
        assert xr_smoke is not None and xr_base_manifest is not None
        xr_pkg_names = {p.name for p in xr_base_manifest.packages}
        xr_dir = _find_dir_covering_packages(
            resolved_inputs_dirs, xr_pkg_names, records_by_name
        )
        try:
            if xr_dir is not None:
                drv_entries = xr_smoke.verified_driver_guest_entries(
                    xr_base_manifest, xr_dir
                )
            else:
                drv_entries = _extract_xr_base_entries_split(
                    xr_base_manifest, vm_manifest_mod, vm_initramfs, records_by_name
                )
        except Exception as exc:
            raise BaseBuildError(
                f"xr/driver verified base library extraction failed: {exc}"
            ) from exc
        for ent in drv_entries:
            _merge_cpio_entry(
                staged,
                ent,
                source_label="xr_driver:verified_driver_guest_entries",
                sys_vfs=sys_vfs,
                target_exact_paths=target_exact_paths,
                target_prefixes=target_prefixes,
            )
        for rel, spec in sorted(xr_base_manifest.expected_member_digests.items()):
            xr_extended_verified_members[rel] = {
                "sha256": spec.sha256,
                "size_bytes": spec.size,
                "elf_build_id": spec.elf_build_id,
                "source": "xr_driver:monado_basalt_base_libs",
            }

    # 4b. Optional pico4-runtime native Turnip, audio, network/BT, D-Bus, calib3d, Python 3.13 & mount stack.
    pico4_runtime_verified_members: dict[str, dict[str, Any]] = {}
    if profile == PROFILE_PICO4_RUNTIME:
        p4_entries, pico4_runtime_verified_members = _extract_pico4_runtime_entries(
            info,
            vm_manifest_mod,
            vm_initramfs,
            records_by_name,
            exact_extract_override=pico4_exact_extract_override,
            prefix_extract_override=pico4_prefix_extract_override,
        )
        for src_label, ent in p4_entries:
            _merge_cpio_entry(
                staged,
                ent,
                source_label=src_label,
                sys_vfs=sys_vfs,
                target_exact_paths=target_exact_paths,
                target_prefixes=target_prefixes,
            )

        # Stage empty zero-byte /etc/machine-id mountpoint (mode 0444) per systemd machine-id(5)
        # so systemd can bind-mount a transient /run/machine-id on read-only roots without any
        # pre-populated/static/test ID. Never emitted in minimal or xr-extended profiles.
        if "etc/machine-id" in staged:
            raise BaseBuildError(
                "Refusing pre-existing /etc/machine-id from upstream package inside pico4-runtime"
            )
        check_clean_entry_policy(
            "etc/machine-id",
            "file",
            0o444,
            None,
            sys_vfs=sys_vfs,
            forbidden_target_paths=target_exact_paths,
            allow_empty_machine_id=True,
            size_bytes=0,
            sha256=EMPTY_FILE_SHA256,
        )
        staged["etc/machine-id"] = _StagedEntry(
            path="etc/machine-id",
            kind="file",
            mode=0o444,
            data=b"",
            size=0,
            sha256=EMPTY_FILE_SHA256,
            sources=["frico_system_base:systemd_ro_machine_id_mountpoint"],
        )
        pico4_runtime_verified_members["etc/machine-id"] = {
            "sha256": EMPTY_FILE_SHA256,
            "size_bytes": 0,
            "source": "frico_system_base:systemd_ro_machine_id_mountpoint",
        }

    # 5. Ensure canonical FHS directories & usr-merge compatibility symlinks (never overriding upstream).
    for dpath, dmode in BASE_FHS_DIRS:
        if dpath in staged:
            if staged[dpath].kind != "dir":
                raise BaseBuildError(
                    f"FHS directory /{dpath} collides with non-directory {staged[dpath].kind}"
                )
            if dmode != 0o755:
                staged[dpath].mode = dmode
            staged[dpath].add_source("frico_system_base:fhs_dir")
        else:
            staged[dpath] = _StagedEntry(
                path=dpath,
                kind="dir",
                mode=dmode,
                sources=["frico_system_base:fhs_dir"],
            )

    for sym_path, sym_target in COMPAT_SYMLINKS:
        if sym_path in staged:
            if (
                staged[sym_path].kind != "symlink"
                or staged[sym_path].linkname != sym_target
            ):
                raise BaseBuildError(
                    f"Compatibility symlink /{sym_path} -> {sym_target!r} conflicts with staged entry"
                )
            staged[sym_path].add_source("frico_system_base:usr_merge_compat")
        else:
            check_clean_entry_policy(
                sym_path,
                "symlink",
                0o777,
                sym_target,
                sys_vfs=sys_vfs,
                forbidden_target_paths=target_exact_paths,
            )
            staged[sym_path] = _StagedEntry(
                path=sym_path,
                kind="symlink",
                mode=0o777,
                linkname=sym_target,
                sources=["frico_system_base:usr_merge_compat"],
            )

    # Ensure every parent directory exists and never collides with a file or symlink.
    for path in list(staged.keys()):
        parts = path.split("/")
        for depth in range(1, len(parts)):
            parent = "/".join(parts[:depth])
            p_ent = staged.get(parent)
            if p_ent is None:
                staged[parent] = _StagedEntry(
                    path=parent,
                    kind="dir",
                    mode=0o755,
                    sources=["frico_system_base:implicit_parent"],
                )
            elif p_ent.kind != "dir":
                raise BaseBuildError(
                    f"Parent path collision: /{path} requires directory /{parent}, found {p_ent.kind}"
                )

    if len(staged) > MAX_BASE_ENTRIES:
        raise BaseBuildError(
            f"Base entry count {len(staged)} exceeds cap ({MAX_BASE_ENTRIES})"
        )

    sorted_entries = sorted(
        staged.values(),
        key=lambda e: (
            {"dir": 0, "file": 1, "symlink": 2}[e.kind],
            e.path.count("/"),
            e.path,
        ),
    )

    # 6. Atomically create fresh private output root outside repo & materialize base/ confined.
    try:
        overlaps = [
            (
                d,
                "inputs_dir"
                if len(resolved_inputs_dirs) == 1
                else f"inputs_dir[{idx}]",
            )
            for idx, d in enumerate(resolved_inputs_dirs)
        ]
        root_fd, abs_out = create_private_fresh_dir(
            out_dir,
            label="output",
            forbidden_overlaps=overlaps,
        )
    except BaseSafetyError as exc:
        raise BaseBuildError(str(exc)) from exc

    created_root = True
    try:
        try:
            os.mkdir("base", 0o755, dir_fd=root_fd)
            dir_flags = (
                os.O_RDONLY
                | getattr(os, "O_DIRECTORY", 0)
                | getattr(os, "O_NOFOLLOW", 0)
            )
            base_fd = os.open("base", dir_flags, dir_fd=root_fd)
            os.fchmod(base_fd, 0o755)
        except OSError as exc:
            raise BaseBuildError(
                f"Failed creating base/ subdirectory under {abs_out}: {exc}"
            ) from exc

        try:
            deferred_dir_modes: list[tuple[tuple[str, ...], int]] = []
            for ent in sorted_entries:
                parts = PurePosixPath(ent.path).parts
                if ent.kind == "dir":
                    d_fd, opened = open_or_mkdir_confined_dir(
                        base_fd, parts, mode=0o755
                    )
                    try:
                        # Defer restrictive modes (e.g. 0555 proc/sys, 0750 root) until children exist.
                        if ent.mode != 0o755:
                            deferred_dir_modes.append((parts, ent.mode))
                        else:
                            os.fchmod(d_fd, 0o755)
                    finally:
                        for fd in reversed(opened):
                            os.close(fd)
                elif ent.kind == "file":
                    parent_fd, opened = open_or_mkdir_confined_dir(
                        base_fd, parts[:-1], mode=0o755
                    )
                    try:
                        write_confined_new_file(
                            parent_fd,
                            parts[-1],
                            ent.data,
                            mode=ent.mode,
                            mtime=source_date_epoch,
                        )
                    finally:
                        for fd in reversed(opened):
                            os.close(fd)
                elif ent.kind == "symlink":
                    assert ent.linkname is not None
                    parent_fd, opened = open_or_mkdir_confined_dir(
                        base_fd, parts[:-1], mode=0o755
                    )
                    try:
                        os.symlink(ent.linkname, parts[-1], dir_fd=parent_fd)
                    finally:
                        for fd in reversed(opened):
                            os.close(fd)

            # Apply special directory permissions bottom-up (e.g., 0555 proc/sys, 1777 tmp, 0750 root).
            for parts, dmode in sorted(
                deferred_dir_modes, key=lambda item: -len(item[0])
            ):
                d_fd, opened = open_or_mkdir_confined_dir(base_fd, parts, mode=0o755)
                try:
                    os.fchmod(d_fd, dmode)
                finally:
                    for fd in reversed(opened):
                        os.close(fd)
        finally:
            os.close(base_fd)

        # Build sorted provenance manifest (outside base/ so base/ stays a pure rootfs tree).
        files_count = sum(1 for e in sorted_entries if e.kind == "file")
        symlinks_count = sum(1 for e in sorted_entries if e.kind == "symlink")
        dirs_count = sum(1 for e in sorted_entries if e.kind == "dir")
        total_file_bytes = sum(len(e.data) for e in sorted_entries if e.kind == "file")
        tree_sha = _compute_base_tree_sha256(sorted_entries, profile=profile)

        dropped_test_artifacts.sort(key=lambda item: item["path"])
        version_choices = list(DELIBERATE_VERSION_CHOICES)
        if profile == PROFILE_PICO4_RUNTIME:
            version_choices.extend(PICO4_RUNTIME_VERSION_CHOICES)
        manifest: dict[str, Any] = {
            "schema_version": 1,
            "generator": "frico_system_base",
            **profile_metadata(profile),
            "is_shipped_default_manifests": info["is_shipped_default"],
            "source_date_epoch": source_date_epoch,
            "output_dir": str(abs_out),
            "base_dir": str(abs_out / "base"),
            "base_tree_sha256": tree_sha,
            "counts": {
                "packages": len(info["verified_records"]),
                "total_entries": len(sorted_entries),
                "directories": dirs_count,
                "regular_files": files_count,
                "symlinks": symlinks_count,
                "regular_file_bytes": total_file_bytes,
            },
            "packages": [r.to_dict() for r in info["verified_records"]],
            "verified_openxr_members": verified_openxr_members,
            "verified_xr_extended_members": xr_extended_verified_members,
            **(
                {"verified_pico4_runtime_members": pico4_runtime_verified_members}
                if profile == PROFILE_PICO4_RUNTIME
                else {}
            ),
            "deliberate_version_choices": version_choices,
            "excluded_test_artifacts": dropped_test_artifacts,
            "excluded_target_packages": info["excluded_target_pkgs"],
            "known_absent": known_absent_for_profile(profile),
            "entries": [
                e.to_manifest_record()
                for e in sorted(sorted_entries, key=lambda x: x.path)
            ],
            "boot_ready": False,
            "flashable_image": False,
            "host_binaries_executed": False,
        }
        raw_manifest = (json.dumps(manifest, indent=2, sort_keys=False) + "\n").encode(
            "utf-8"
        )
        write_confined_new_file(root_fd, "manifest.json", raw_manifest, mode=0o600)
        manifest["manifest_path"] = str(abs_out / "manifest.json")
        manifest["manifest_sha256"] = hashlib.sha256(raw_manifest).hexdigest()
        created_root = False
        return manifest
    except BaseException:
        if created_root:
            shutil.rmtree(abs_out, ignore_errors=True)
        raise
    finally:
        os.close(root_fd)


def assemble_with_target_ext4(
    base_dir: Path,
    target_stage_dir: Path,
    output_ext4: Path,
    work_dir: Path,
    *,
    volume_label: str = "frico-clean-base",
    verify: bool = True,
    check_all_bytes: bool = True,
) -> dict[str, Any]:
    """Verify staged ``frico_target`` overlay and assemble + verify offline ext4 via ``frico_system``."""
    sys_asm, _, _, _ = import_frico_system()
    _, target_verifier = import_frico_target()

    try:
        resolved_base = validate_existing_dir(base_dir, "base_dir")
        resolved_target_stage = validate_existing_dir(
            target_stage_dir, "target_stage_dir"
        )
        resolved_work = validate_existing_dir(work_dir, "work_dir")
    except BaseSafetyError as exc:
        raise BaseBuildError(str(exc)) from exc

    target_check = target_verifier.verify_staged_target(resolved_target_stage)
    if not target_check.get("verified"):
        raise BaseBuildError(
            "frico_target overlay verification failed before ext4 handoff: "
            + "; ".join(target_check.get("errors", []))
        )

    overlay_dir = resolved_target_stage / "overlay"
    cfg = sys_asm.AssemblyConfig(
        name="frico-clean-base-plus-pico4-target",
        description="Offline rootless ext4 assembly of clean ARM64 SteamOS base + verified curated PICO 4 target overlay (zero VM smoke artifacts).",
        completeness="partial_subset",
        layout="usr-merge",
        volume_label=volume_label,
        source_date_epoch=DEFAULT_SOURCE_DATE_EPOCH,
        license_policy="foss-only",
        require_aarch64_elf=True,
        allow_suid=False,
        ensure_runtime_dirs=True,
        embed_manifest=True,
        base_dir=sys_asm.DirectoryLayerSpec(
            path=resolved_base,
            layer_kind="base_dir",
            preserve_host_ownership=False,
            verify_manifest=False,
        ),
        overlays=[
            sys_asm.DirectoryLayerSpec(
                path=overlay_dir,
                layer_kind="overlay",
                preserve_host_ownership=False,
                verify_manifest=False,
            )
        ],
    )
    try:
        ext4_manifest = sys_asm.assemble_ext4(
            cfg,
            output_ext4,
            work_dir=resolved_work,
            verify=verify,
            check_all_bytes=check_all_bytes,
        )
    except Exception as exc:
        raise BaseBuildError(f"frico_system ext4 assembly failed: {exc}") from exc
    return {
        "schema_version": 1,
        "base_dir": str(resolved_base),
        "target_stage_dir": str(resolved_target_stage),
        "target_verification": {
            "verified": target_check["verified"],
            "overlay_tree_sha256": target_check.get("overlay_tree_sha256"),
            "checked_files": target_check.get("checked_files"),
        },
        "ext4_output_path": str(output_ext4),
        "ext4_manifest_path": ext4_manifest.get("manifest_path"),
        "image": ext4_manifest.get("image"),
        "entry_count": ext4_manifest.get("entry_count"),
        "overridden_paths": ext4_manifest.get("overridden_paths", []),
        "suid_paths": ext4_manifest.get("suid_paths", []),
        "elf_summary": ext4_manifest.get("elf_summary"),
        "verification": ext4_manifest.get("verification"),
        "boot_ready": False,
        "flashable_image": False,
    }


def verify_sandbox_binaries(
    base_dir: Path,
    *,
    target_overlay_dir: Path | None = None,
    timeout: int = 30,
    bwrap_bin: str = "bwrap",
    qemu_bin: str = "qemu-aarch64",
    qemu_cpu: str = DEFAULT_QEMU_CPU,
) -> dict[str, Any]:
    """Check real ARM64 binary versions & ld.so linkage strictly inside closed bwrap + qemu-aarch64.

    Never starts daemons, services, or driver Init(). Uses ``bwrap --unshare-all --clearenv``
    with read-only ``/_emu/`` binds for host ``qemu-aarch64``, synthetic ``/dev``, empty
    tmpfs ``/home``/``/tmp``/``/run``, and zero host ``/usr``, ``/etc``, ``/mnt``, hardware, or sockets.
    """
    xr_smoke = import_frico_xr_driver()
    try:
        resolved_base = validate_existing_dir(base_dir, "base_dir")
        resolved_target = (
            validate_existing_dir(target_overlay_dir, "target_overlay_dir")
            if target_overlay_dir is not None
            else None
        )
    except BaseSafetyError as exc:
        raise BaseVerifyError(str(exc)) from exc

    bwrap_path = shutil.which(bwrap_bin)
    qemu_found = shutil.which(qemu_bin)
    if not bwrap_path or not qemu_found:
        raise BaseVerifyError(
            f"Sandbox check requires both bwrap ({bwrap_path!r}) and qemu-aarch64 ({qemu_found!r})"
        )
    qemu_path = Path(qemu_found).resolve()
    interp, emu_libs = xr_smoke._resolve_qemu_host_libs(qemu_path)

    def _run_in_sandbox(
        root_dir: Path,
        target_argv: list[str],
        *,
        env_extra: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        usr_dir = root_dir / "usr"
        etc_dir = root_dir / "etc"
        cmd: list[str] = [
            bwrap_path,
            "--unshare-all",
            "--clearenv",
            "--die-with-parent",
            "--ro-bind",
            str(usr_dir),
            "/usr",
            "--ro-bind",
            str(etc_dir),
            "/etc",
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib",
            "/lib64",
            "--symlink",
            "usr/bin",
            "/bin",
            "--symlink",
            "usr/bin",
            "/sbin",
            "--tmpfs",
            "/tmp",
            "--tmpfs",
            "/run",
            "--tmpfs",
            "/home",
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "--ro-bind",
            str(qemu_path),
            "/_emu/qemu-aarch64",
            "--ro-bind",
            str(interp),
            f"/_emu/{interp.name}",
        ]
        for soname, host_lib in sorted(emu_libs.items()):
            cmd.extend(["--ro-bind", str(host_lib), f"/_emu/lib/{soname}"])
        cmd.extend(["--setenv", "PATH", "/usr/bin:/bin", "--setenv", "LC_ALL", "C"])
        for k, v in sorted((env_extra or {}).items()):
            cmd.extend(["--setenv", k, v])
        cmd.extend(
            [
                f"/_emu/{interp.name}",
                "--library-path",
                "/_emu/lib",
                "/_emu/qemu-aarch64",
                "-cpu",
                qemu_cpu,
                *target_argv,
            ]
        )
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, check=False
        )
        return {
            "argv": target_argv,
            "returncode": proc.returncode,
            "stdout": proc.stdout.strip(),
            "stderr": proc.stderr.strip(),
        }

    # If a target overlay is supplied, create a short-lived private merged read-only view in tmpfs.
    with tempfile.TemporaryDirectory(prefix="frico-base-sbx-") as tmp_str:
        os.chmod(tmp_str, 0o700)
        run_root = resolved_base
        if resolved_target is not None:
            merged_root = Path(tmp_str) / "merged"
            shutil.copytree(resolved_base, merged_root, symlinks=True)
            shutil.copytree(
                resolved_target, merged_root, symlinks=True, dirs_exist_ok=True
            )
            run_root = merged_root

        version_checks: dict[str, Any] = {}
        base_version_probes: list[tuple[str, list[str]]] = [
            ("bash", ["/usr/bin/bash", "--version"]),
            ("systemctl", ["/usr/bin/systemctl", "--version"]),
            ("uname", ["/usr/bin/uname", "--version"]),
            ("getconf_glibc", ["/usr/bin/getconf", "GNU_LIBC_VERSION"]),
        ]
        optional_version_probes: tuple[tuple[str, str, list[str]], ...] = (
            ("python3", "usr/bin/python3", ["/usr/bin/python3", "--version"]),
            ("pipewire", "usr/bin/pipewire", ["/usr/bin/pipewire", "--version"]),
            (
                "wireplumber",
                "usr/bin/wireplumber",
                ["/usr/bin/wireplumber", "--version"],
            ),
            (
                "NetworkManager",
                "usr/bin/NetworkManager",
                ["/usr/bin/NetworkManager", "--version"],
            ),
            (
                "dbus_daemon",
                "usr/bin/dbus-daemon",
                ["/usr/bin/dbus-daemon", "--version"],
            ),
            (
                "dbus_broker",
                "usr/bin/dbus-broker",
                ["/usr/bin/dbus-broker", "--version"],
            ),
            ("iwd", "usr/lib/iwd/iwd", ["/usr/lib/iwd/iwd", "--version"]),
            (
                "bluetoothd",
                "usr/lib/bluetooth/bluetoothd",
                ["/usr/lib/bluetooth/bluetoothd", "--version"],
            ),
            ("mount", "usr/bin/mount", ["/usr/bin/mount", "--version"]),
            ("umount", "usr/bin/umount", ["/usr/bin/umount", "--version"]),
            ("env", "usr/bin/env", ["/usr/bin/env", "--version"]),
        )
        for label, rel_check, argv in optional_version_probes:
            if (run_root / rel_check).exists():
                base_version_probes.append((label, argv))
        for label, argv in base_version_probes:
            res = _run_in_sandbox(run_root, argv)
            first_line = res["stdout"].splitlines()[0] if res["stdout"] else ""
            version_checks[label] = {
                "ok": res["returncode"] == 0,
                "returncode": res["returncode"],
                "first_line": first_line,
                "stderr": res["stderr"],
            }

        ld_checks: dict[str, Any] = {}
        candidates = ["/usr/lib/libopenxr_loader.so.1.1.53", "/usr/lib/systemd/systemd"]
        for extra_base in (
            "/usr/lib/libvulkan_freedreno.so",
            "/usr/bin/pipewire",
            "/usr/bin/wireplumber",
            "/usr/bin/NetworkManager",
            "/usr/lib/iwd/iwd",
            "/usr/lib/bluetooth/bluetoothd",
            "/usr/bin/python3.13",
            "/usr/bin/mount",
            "/usr/bin/umount",
            "/usr/lib/spa-0.2/alsa/libspa-alsa.so",
        ):
            if (run_root / extra_base.lstrip("/")).exists():
                candidates.append(extra_base)
        if resolved_target is not None:
            for extra in (
                "/usr/lib/libopenxr_monado.so",
                "/usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so",
                "/usr/bin/monado-service",
                "/usr/bin/monado-cli",
                "/usr/lib/libbasalt.so.2.0.1",
                "/usr/lib/overpressure-spa-alsa/libspa-alsa.so",
            ):
                if (run_root / extra.lstrip("/")).exists():
                    candidates.append(extra)

        for target_elf in candidates:
            res = _run_in_sandbox(
                run_root,
                ["/usr/lib/ld-linux-aarch64.so.1", "--list", target_elf],
                env_extra={"LD_WARN": "yes", "LD_BIND_NOW": "yes"},
            )
            parsed = xr_smoke.parse_ld_list_output(res["stdout"], res["stderr"])
            ld_checks[target_elf] = {
                "returncode": res["returncode"],
                "resolved_count": parsed["resolved_count"],
                "not_found": parsed["not_found"],
                "undefined_symbols": parsed["undefined_symbols"],
                "non_sysroot_paths": parsed["non_sysroot_paths"],
                "clean_bind_now": (
                    res["returncode"] == 0
                    and not parsed["not_found"]
                    and not parsed["undefined_symbols"]
                    and not parsed["non_sysroot_paths"]
                ),
            }

    return {
        "schema_version": 1,
        "isolation": f"bwrap --unshare-all --clearenv + ro /_emu qemu-aarch64 -cpu {qemu_cpu} + synthetic /dev",
        "qemu_cpu": qemu_cpu,
        "daemons_or_services_started": False,
        "version_checks": version_checks,
        "ld_bind_now_checks": ld_checks,
        "boot_ready": False,
    }
