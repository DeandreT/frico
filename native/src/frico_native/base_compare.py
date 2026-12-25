# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Strictly read-only, confined comparison against an offline prepared ARM64 base rootfs.

Reuses ``frico_steamframe.{elf_audit,rootfs_audit,steamos_manager,systemd_vm}``,
``frico_system.{integrity,vfs}``, and pinned sibling metadata manifests read-only
without executing any binaries, manager daemons, or services, and without modifying
the base tree.
"""

from __future__ import annotations

from collections.abc import Callable
from functools import wraps
from pathlib import Path
from types import ModuleType
from typing import Any, ParamSpec, TypeVar

from . import _base_health, _base_integrations, _base_inventory
from ._base_health import (
    _check_base_credibility_and_os,
    _detect_vm_and_smoke_contamination,
)
from ._base_inventory import (
    MAX_BASE_DEPTH,
    MAX_BASE_ENTRIES,
    MAX_CONFLICT_HASH_BYTES,
    MAX_PASSWD_BYTES,
    MAX_SYMLINK_HOPS,
    BaseCompareError,
    BaseScan,
    _BaseEntry,
)
from ._base_runtime import _check_runtime_prerequisites
from ._imports import (
    import_frico_steamframe,
    import_frico_steamframe_extras,
    import_frico_system,
)
from .pins import KNOWN_OVERLAY_CONFLICT_GUIDANCE
from .safety import PathSafetyError, validate_offline_base_dir

# Keep the original lookup entry points and constants importable.
KEY_FIRMWARE_CHECK_PATHS = _base_inventory.KEY_FIRMWARE_CHECK_PATHS
NON_GPU_KEY_FIRMWARE_CHECK_PATHS = _base_inventory.NON_GPU_KEY_FIRMWARE_CHECK_PATHS
OPENXR_HIGHER_PRECEDENCE_PATHS = _base_inventory.OPENXR_HIGHER_PRECEDENCE_PATHS
MAX_TOML_BYTES = _base_inventory.MAX_TOML_BYTES
MAX_UNIT_BYTES = _base_inventory.MAX_UNIT_BYTES
_canonicalize_virtual_lookup = _base_inventory._canonicalize_virtual_lookup
_check_pipewire_abi = _base_health._check_pipewire_abi
_evaluate_base_standalone_session_integration = (
    _base_integrations._evaluate_base_standalone_session_integration
)
_evaluate_base_wifi_integration = _base_integrations._evaluate_base_wifi_integration
_implicit_usr_merge_parents = _base_inventory._implicit_usr_merge_parents
_load_repo_json = _base_inventory._load_repo_json
_map_usr_merge_path = _base_inventory._map_usr_merge_path
_merge_nm_ini_files = _base_integrations._merge_nm_ini_files
_parse_pacman_desc = _base_health._parse_pacman_desc
_probe_base_firmware_file = _base_inventory._probe_base_firmware_file
_read_regular_text_nofollow = _base_inventory._read_regular_text_nofollow
_verify_confined_aarch64_elf = _base_inventory._verify_confined_aarch64_elf
os = _base_inventory.os


def _scan_base_metadata(
    base_dir: Path,
    sys_vfs: ModuleType,
    *,
    excluded_paths: frozenset[str] = frozenset(),
) -> BaseScan:
    return _base_inventory._scan_base_metadata(
        base_dir,
        sys_vfs,
        excluded_paths=excluded_paths,
        max_entries=MAX_BASE_ENTRIES,
        max_depth=MAX_BASE_DEPTH,
        max_passwd_bytes=MAX_PASSWD_BYTES,
        max_symlink_hops=MAX_SYMLINK_HOPS,
    )


def _resolve_entry_in_base(
    entries: dict[str, _BaseEntry],
    rel_path: str,
    sys_vfs: ModuleType,
    *,
    escaping_symlink_paths: frozenset[str] = frozenset(),
) -> tuple[_BaseEntry | None, str | None, str | None]:
    return _base_inventory._resolve_entry_in_base(
        entries,
        rel_path,
        sys_vfs,
        escaping_symlink_paths=escaping_symlink_paths,
        max_symlink_hops=MAX_SYMLINK_HOPS,
    )


_P = ParamSpec("_P")
_T = TypeVar("_T")


def _batch_elf_audit(audit: Callable[_P, _T]) -> Callable[_P, _T]:
    @wraps(audit)
    def run(*args: _P.args, **kwargs: _P.kwargs) -> _T:
        sf_elf, _ = import_frico_steamframe_extras()
        batched: Callable[_P, _T] = sf_elf.arm64_audit_batch(audit)
        try:
            return batched(*args, **kwargs)
        except sf_elf.ELFParseError as exc:
            raise BaseCompareError(str(exc)) from exc

    return run


@_batch_elf_audit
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

    launch: ModuleType | None = None
    scan: BaseScan | None = None
    if steam_overlays is not None:
        # The legacy live-root probe uses paths beneath these directories. Don't
        # let it traverse a symlink in the home-free comparison.
        if any((base_dir / prefix).is_symlink() for prefix in ("proc", "sys")):
            raise BaseCompareError(
                "Refusing pseudo-filesystem aliases in the offline base."
            )
        from ._imports import import_steam_launch_graph

        launch = import_steam_launch_graph()

    try:
        base_abs = validate_offline_base_dir(base_dir)
    except PathSafetyError as exc:
        raise BaseCompareError(str(exc)) from exc

    if launch is not None:
        scan = _scan_base_metadata(
            base_abs, sys_vfs, excluded_paths=launch.PRIVATE_TREES
        )
        if scan["truncated"]:
            raise PathSafetyError(
                "Steam session comparison is inconclusive: the base path screening was incomplete."
            )

    try:
        rootfs_report = sf_rootfs.audit_rootfs(base_abs).to_dict()
    except Exception as exc:
        raise BaseCompareError(
            f"frico_steamframe rootfs audit failed on {base_abs}: {exc}"
        ) from exc

    if scan is None:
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
    vm_contamination = _detect_vm_and_smoke_contamination(
        base_entries, sys_vfs, sf_systemd_vm
    )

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
        max_base_entries=MAX_BASE_ENTRIES,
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
                "Base rootfs lacks credible verified AArch64 ELF OS core: "
                + "; ".join(missing_core)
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
            "Base rootfs violates usr-merge layout: "
            + "; ".join(scan["usr_merge_violations"][:3])
        )
    if blocking_type_collisions:
        base_compatibility_blockers.append(
            f"Structural type/parent collision(s) between base and overlay ({len(blocking_type_collisions)} path(s), "
            f"first: {blocking_type_collisions[0]['path']})."
        )
    if runtime_prereqs["steamos_manager_profiles_comparison"][
        "ambiguous_shadowing_with_opt_in_profile"
    ]:
        base_compatibility_blockers.append(
            "Adding opt-in /usr/share/steamos-manager/devices/pico-phoenix.toml would create unsorted "
            "read_dir shadowing alongside existing matching steamos-manager profile(s) in base."
        )
    base_compatibility_blockers.extend(
        runtime_prereqs["wifi_network_integration"]["blocking_errors"]
    )
    base_compatibility_blockers.extend(
        runtime_prereqs["standalone_session_integration"]["blocking_errors"]
    )
    if runtime_prereqs["audio_integration"] is not None:
        base_compatibility_blockers.extend(
            runtime_prereqs["audio_integration"]["blocking_errors"]
        )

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
            if (
                scan["total_scanned"] >= sys_limits.max_entries
                or base_canonical_entries > sys_limits.max_entries
            )
            else None
        )
        exceeds_max_uncompressed_bytes: bool | None = (
            True if est_regular_bytes > sys_limits.max_uncompressed_bytes else None
        )
        exceeds_max_file_bytes: bool | None = (
            True if largest_file_bytes > sys_limits.max_file_bytes else None
        )
    else:
        exceeds_max_entries = base_canonical_entries > sys_limits.max_entries or (
            estimated_combined_entries is not None
            and estimated_combined_entries > sys_limits.max_entries
        )
        exceeds_max_uncompressed_bytes = (
            est_regular_bytes > sys_limits.max_uncompressed_bytes
        )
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
    suitable_separate_overlay_review = (not scan_truncated) and len(
        base_compatibility_blockers
    ) == 0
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
            "missing_runtime_components": len(
                runtime_prereqs["missing_runtime_components"]
            ),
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

        if (
            not suitable_separate_overlay_review
            or file_conflicts
            or runtime_prereqs["semantic_conflicts"]
        ):
            result["firmware_stage"] = stage_result(
                "Resolve base or overlay compatibility blockers and conflicts before checking the firmware stage."
            )
        else:
            overlay_kinds = {
                item["relative_path"]: item["kind"] for item in overlay_entries
            }

            def conflicts(path: str, directory: bool) -> bool:
                base_entry = base_entries.get(path)
                kinds = (
                    base_entry.kind if base_entry is not None else None,
                    overlay_kinds.get(path),
                )
                return any(
                    kind is not None and (not directory or kind != "dir")
                    for kind in kinds
                )

            result["firmware_stage"] = check_firmware_stage(
                firmware_stage, conflicts=conflicts
            )
    if steam_overlays is not None:
        assert launch is not None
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
            for path in destinations
            for parent in Path(path).parents
        )
        if file_conflicts or runtime_prereqs["semantic_conflicts"]:
            steam_session = launch.launch_result("blocked", "overlay_conflict")
        elif not suitable_separate_overlay_review:
            steam_session = launch.launch_result("blocked", "base_incompatible")
        elif target_dir is None or ambiguous_overlay:
            steam_session = launch.launch_result(
                "inconclusive", "overlay_view_ambiguous"
            )
        else:
            steam_session = launch.inspect_static_launch_graph(
                base_abs,
                target_dir / "overlay",
                additional_overlays=steam_overlays,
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
