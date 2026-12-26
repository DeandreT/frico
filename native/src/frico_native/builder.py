# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""End-to-end offline native PICO 4 Linux board bundle planner, builder, and verifier.

Composes existing stable Frico sibling APIs strictly read-only:
  - ``frico_board`` for FDT, Kconfig, board audit, and ARM64 Image verification
  - ``frico_steamframe`` for kernel prerequisites, rootfs audit, and steamos-manager DTB matching/profile
  - ``frico_target`` for curated 12-package FOSS PICO 4 overlay staging & verification
  - ``frico_system`` for bounded SHA-256 verification and optional rootless ext4 assembly

Never downloads over the network, never modifies input or base trees, never copies
host kernel modules or firmware blobs, never runs target/base/manager binaries, and
never produces a flashable boot/partition image or a ``boot_ready: true`` verdict.
"""

from __future__ import annotations

from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
from tempfile import TemporaryDirectory
from typing import Any

from . import _bundle_files, _bundle_verify, _manager_overlay, _pico_driver
from ._bundle_files import (
    AUDIO_REPORT,
    BASE_REPORTS,
    BOARD_NAMES,
    MAX_JSON_READ_BYTES,
    REQUIRED_REPORTS,
    STANDALONE_SESSION_REPORT,
    WIFI_REPORT,
    BundleBuildError,
    BundleVerifyError,
    _copy_verified_regular_file,
    _write_json_report,
)
from ._bundle_rootfs import _assemble_combined_rootfs
from ._bundle_verify import NativeManifestReceipt, _validate_bundle_manifest
from ._imports import (
    import_frico_system,
    import_frico_target,
    import_system_audio,
)
from ._manager_overlay import _stage_verified_manager_overlay
from .base_compare import BaseCompareError, compare_base_rootfs
from .integrations import (
    IntegrationError,
    audit_standalone_session_kernel,
    audit_wifi_dropin_and_kernel,
    audit_wifi_target_and_kernel,
    evaluate_standalone_session_prerequisites,
    stage_and_verify_audio_overlay,
    stage_verified_wifi_overlay,
    verify_wifi_overlay,
)
from .kernel import KernelVerifyError, plan_kernel_inputs, verify_kernel_inputs
from .pins import (
    KERNEL_PIN,
    NON_READY_BOUNDARIES,
    OPTIN_INTEGRATION_LIMITATIONS,
    UNPRIVILEGED_VS_PRIVILEGED_PREREQUISITES,
    KernelPinSpec,
)
from .safety import (
    PathSafetyError,
    create_private_bundle_root,
    validate_existing_input_dir,
    validate_offline_base_dir,
    validate_private_work_dir,
    write_confined_new_file,
)

COPY_CHUNK_SIZE = _bundle_files.COPY_CHUNK_SIZE
ROOTFS_IMAGE = _bundle_files.ROOTFS_IMAGE
ROOTFS_MANIFEST = _bundle_files.ROOTFS_MANIFEST
_check_regular_files = _bundle_files._check_regular_files


def _read_json_nofollow(path: Path, label: str) -> tuple[dict[str, Any], str]:
    return _bundle_files._read_json_nofollow(path, label, max_bytes=MAX_JSON_READ_BYTES)


def _verify_manager_overlay(
    manager_dir: Path,
    *,
    dtb_path: Path,
    expected_manifest_sha256: str,
) -> dict[str, Any]:
    return _manager_overlay._verify_manager_overlay(
        manager_dir,
        dtb_path=dtb_path,
        expected_manifest_sha256=expected_manifest_sha256,
    )


def plan_native_bundle(
    *,
    kernel_dir: Path | None = None,
    pkg_dir: Path | None = None,
    sha256sums_path: Path | None = None,
    kernel_pin_spec: KernelPinSpec = KERNEL_PIN,
    target_selections_override: list[Any] | None = None,
    expected_sha256sums_sha256: str | None = None,
) -> dict[str, Any]:
    """Read-only readiness plan across the 4 pinned kernel files and 12 curated target packages."""
    _, target_stager, _ = import_frico_target()

    resolved_kernel_dir: Path | None = None
    if kernel_dir is not None:
        try:
            resolved_kernel_dir = validate_existing_input_dir(kernel_dir, "kernel_dir")
        except PathSafetyError as exc:
            raise BundleBuildError(str(exc)) from exc

    resolved_pkg_dir: Path | None = None
    if pkg_dir is not None:
        try:
            resolved_pkg_dir = validate_existing_input_dir(pkg_dir, "pkg_dir")
        except PathSafetyError as exc:
            raise BundleBuildError(str(exc)) from exc

    effective_sums = sha256sums_path
    if effective_sums is None and resolved_pkg_dir is not None:
        cand_sums = resolved_pkg_dir / "SHA256SUMS"
        if os.path.lexists(cand_sums):
            effective_sums = cand_sums

    kernel_plan = plan_kernel_inputs(resolved_kernel_dir, pin_spec=kernel_pin_spec)

    sums_error: str | None = None
    try:
        target_plan = target_stager.plan_target_staging(
            pkg_dir=resolved_pkg_dir,
            sha256sums_path=effective_sums,
            profile="default",
            selections_override=target_selections_override,
            expected_sha256sums_sha256=expected_sha256sums_sha256,
        )
    except Exception as exc:  # noqa: BLE001 - Report a rejected input plan without staging.
        sums_error = str(exc)
        target_plan = target_stager.plan_target_staging(
            pkg_dir=resolved_pkg_dir,
            sha256sums_path=None,
            profile="default",
            selections_override=target_selections_override,
        )
        target_plan["all_inputs_ready"] = False
        target_plan["sha256sums"] = {
            "path": str(effective_sums) if effective_sums else None,
            "verified": False,
            "error": sums_error,
        }

    if resolved_pkg_dir is not None and effective_sums is None:
        target_plan["all_inputs_ready"] = False
        target_plan["sha256sums"] = {
            "path": str(resolved_pkg_dir / "SHA256SUMS"),
            "verified": False,
            "error": f"Required release SHA256SUMS missing in {resolved_pkg_dir}",
        }

    both_supplied = resolved_kernel_dir is not None and resolved_pkg_dir is not None
    all_ready: bool | None = None
    if resolved_kernel_dir is not None or resolved_pkg_dir is not None:
        k_ok = kernel_plan["all_inputs_ready"] is True
        t_ok = target_plan["all_inputs_ready"] is True
        all_ready = bool(both_supplied and k_ok and t_ok)

    return {
        "schema_version": 1,
        "generator": "frico_native",
        "license": "MIT",
        "all_inputs_ready": all_ready,
        "kernel": kernel_plan,
        "target": target_plan,
        "boundaries": dict(NON_READY_BOUNDARIES),
    }


def _collect_bundle_overlay_entries(
    target_manifest: dict[str, Any],
    manager_manifest: dict[str, Any] | None,
    wifi_manifest: dict[str, Any] | None = None,
    audio_manifest: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for item in target_manifest.get("staged_files", []):
        copy = dict(item)
        copy["overlay_source"] = "target"
        entries.append(copy)
    if manager_manifest is not None:
        for item in manager_manifest.get("staged_files", []):
            copy = dict(item)
            copy["overlay_source"] = "manager-profile"
            entries.append(copy)
    if wifi_manifest is not None:
        for item in wifi_manifest.get("staged_files", []):
            copy = dict(item)
            copy["overlay_source"] = "wifi-overlay"
            entries.append(copy)
    if audio_manifest is not None:
        for item in audio_manifest.get("staged_files", []):
            copy = dict(item)
            copy.setdefault("kind", "file")
            copy.setdefault("source_package", "frico-audio-spa-alsa-optin")
            copy["overlay_source"] = "audio-overlay"
            entries.append(copy)
    return entries


def build_native_bundle(
    *,
    kernel_dir: Path,
    pkg_dir: Path,
    out_dir: Path,
    sha256sums_path: Path | None = None,
    work_dir: Path | None = None,
    base_dir: Path | None = None,
    include_manager_profile: bool = False,
    include_standalone_session: bool = False,
    include_wifi: bool = False,
    include_audio: bool = False,
    assemble_rootfs: bool = False,
    pico_only_driver: Path | None = None,
    allow_overlay_replace: bool = False,
    validate_xr: bool = True,
    kernel_pin_spec: KernelPinSpec = KERNEL_PIN,
    target_selections_override: list[Any] | None = None,
    expected_sha256sums_sha256: str | None = None,
    verify_integration_pins: bool = True,
) -> dict[str, Any]:
    """Build a fresh private (0700) non-flashable native PICO 4 Linux board bundle offline.

    CLI callers always enforce pinned production hashes (``kernel_pin_spec=KERNEL_PIN`` and
    ``verify_integration_pins=True``); override parameters are Python-only test hooks.
    """
    target_catalog, target_stager, target_verifier = import_frico_target()
    sys_assembler, _, sys_integrity, _ = import_frico_system()

    if assemble_rootfs and base_dir is None:
        raise BundleBuildError(
            "--assemble-rootfs requires an explicitly specified --base-dir"
        )
    if allow_overlay_replace and not assemble_rootfs:
        raise BundleBuildError("--allow-overlay-replace requires --assemble-rootfs")
    if include_audio and base_dir is None:
        raise BundleBuildError(
            "--include-audio requires an explicitly specified --base-dir so PipeWire 1:1.6.8 ABI, "
            "pristine stock SPA-ALSA, and existing user units can be verified before staging the scoped "
            "SPA_PLUGIN_DIR overlay"
        )

    try:
        kernel_abs = validate_existing_input_dir(kernel_dir, "kernel_dir")
        pkg_abs = validate_existing_input_dir(pkg_dir, "pkg_dir")
        base_abs = validate_offline_base_dir(base_dir) if base_dir is not None else None
        if pico_only_driver is not None:
            pico_only_driver = _pico_driver.validate_driver_input(
                pico_only_driver, assemble_rootfs, allow_overlay_replace
            )
    except PathSafetyError as exc:
        raise BundleBuildError(str(exc)) from exc

    effective_sums = (
        sha256sums_path if sha256sums_path is not None else (pkg_abs / "SHA256SUMS")
    )
    if os.path.islink(effective_sums) or not effective_sums.is_file():
        raise BundleBuildError(
            f"Required pinned SHA256SUMS file is missing, not a regular file, or a symlink: {effective_sums}"
        )

    overlaps: list[tuple[Path, str]] = [
        (kernel_abs, "kernel_dir"),
        (pkg_abs, "pkg_dir"),
    ]
    if base_abs is not None:
        overlaps.append((base_abs, "base_dir"))

    work_abs: Path | None = None
    if work_dir is not None:
        try:
            work_abs = validate_private_work_dir(work_dir, forbidden_overlaps=overlaps)
        except PathSafetyError as exc:
            raise BundleBuildError(str(exc)) from exc
        overlaps.append((work_abs, "work_dir"))

    # Run fail-fast gates on the same authenticated metadata as the kernel audit.
    with TemporaryDirectory(prefix="frico-native-board-") as work:
        metadata_dir = Path(work)
        try:
            kernel_res = verify_kernel_inputs(
                kernel_abs, pin_spec=kernel_pin_spec, metadata_dir=metadata_dir
            )
        except KernelVerifyError as exc:
            raise BundleBuildError(str(exc)) from exc
        config_snapshot = metadata_dir / "config"
        dtb_snapshot = metadata_dir / "sm8250-pico4-phoenix.dtb"
        if include_standalone_session:
            try:
                pre_pwr = audit_standalone_session_kernel(
                    config_snapshot, dtb_snapshot, verify_pins=verify_integration_pins
                )
            except IntegrationError as exc:
                raise BundleBuildError(
                    str(exc).replace(work, str(kernel_abs))
                ) from None
            if not pre_pwr.get("passed"):
                raise BundleBuildError(
                    "Refusing --include-standalone-session: kernel/DTB power & thermal prerequisites failed: "
                    + "; ".join(pre_pwr.get("blocking_reasons", [])).replace(
                        work, str(kernel_abs)
                    )
                )

        if include_wifi:
            _, _, wifi_pre_errs = audit_wifi_dropin_and_kernel(
                config_snapshot, dtb_snapshot, verify_pins=verify_integration_pins
            )
            if wifi_pre_errs:
                raise BundleBuildError(
                    "Refusing --include-wifi: QCA6390 kernel/DTB or checked-in drop-in audit failed: "
                    + "; ".join(wifi_pre_errs).replace(work, str(kernel_abs))
                )

    # 2. Create fresh private 0700 output root
    try:
        root_fd, out_abs = create_private_bundle_root(
            out_dir, forbidden_overlaps=overlaps
        )
    except PathSafetyError as exc:
        raise BundleBuildError(str(exc)) from exc

    dir_flags = (
        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    )
    try:
        # 3. Stage verified kernel release files into <OUT>/board/ (mode 0700 / 0600)
        os.mkdir("board", 0o700, dir_fd=root_fd)
        board_fd = os.open("board", dir_flags, dir_fd=root_fd)
        staged_board_files: list[dict[str, Any]] = []
        try:
            for canonical_name in BOARD_NAMES:
                fmeta = kernel_res["files"][canonical_name]
                _copy_verified_regular_file(
                    Path(fmeta["input_path"]),
                    board_fd,
                    canonical_name,
                    expected_sha256=fmeta["sha256"],
                    expected_size=fmeta["size_bytes"],
                    mode=0o600,
                )
                staged_board_files.append(
                    {
                        "canonical_name": canonical_name,
                        "relative_path": f"board/{canonical_name}",
                        "input_filename": fmeta["input_filename"],
                        "sha256": fmeta["sha256"],
                        "size_bytes": fmeta["size_bytes"],
                        "mode": "0600",
                        "upstream_license": fmeta["upstream_license"],
                        "role": fmeta["role"],
                        "url": fmeta["url"],
                    }
                )
        finally:
            os.close(board_fd)

        # 4. Stage curated 12-package FOSS PICO 4 overlay via frico_target (default profile + SHA256SUMS)
        target_out_dir = out_abs / "target"
        try:
            target_manifest = target_stager.stage_pico4_target(
                pkg_abs,
                target_out_dir,
                sha256sums_path=effective_sums,
                profile="default",
                work_dir=work_abs,
                validate_xr=validate_xr,
                include_standalone_session=include_standalone_session,
                selections_override=target_selections_override,
                expected_sha256sums_sha256=expected_sha256sums_sha256,
            )
            target_verify = target_verifier.verify_staged_target(
                target_out_dir, validate_xr=validate_xr
            )
        except Exception as exc:
            raise BundleBuildError(
                f"frico_target staging/verification failed: {exc}"
            ) from exc

        if not target_verify.get("verified"):
            raise BundleBuildError(
                "frico_target post-stage verification failed: "
                + "; ".join(target_verify.get("errors", [])[:5])
            )

        target_man_sha = target_verify["manifest_sha256"]
        epoch = int(
            target_manifest.get("upstream_pin", {}).get(
                "source_date_epoch", target_catalog.UPSTREAM_PIN["source_date_epoch"]
            )
        )
        bundle_dtb_path = out_abs / "board" / "sm8250-pico4-phoenix.dtb"
        bundle_config_path = out_abs / "board" / "config"

        # 5a. Optional standalone session power/thermal & pico4-power prerequisite evaluation
        power_prereqs_report: dict[str, Any] | None = None
        if include_standalone_session:
            try:
                power_prereqs_report = evaluate_standalone_session_prerequisites(
                    bundle_config_path,
                    bundle_dtb_path,
                    target_out_dir,
                    verify_pins=verify_integration_pins,
                )
            except IntegrationError as exc:
                raise BundleBuildError(str(exc)) from exc
            if not power_prereqs_report.get("passed"):
                raise BundleBuildError(
                    "Standalone session power/thermal prerequisites failed: "
                    + "; ".join(power_prereqs_report.get("blocking_reasons", []))
                )
            power_prereqs_report["base_prerequisites_verified"] = False
            power_prereqs_report["base_standalone_session_check"] = None

        # 5b. Optional separate opt-in steamos-manager identity-only overlay (never touches target/)
        manager_manifest: dict[str, Any] | None = None
        if include_manager_profile:
            manager_manifest = _stage_verified_manager_overlay(
                out_abs / "manager-profile",
                dtb_path=bundle_dtb_path,
                source_date_epoch=epoch,
            )
            man_check = _verify_manager_overlay(
                out_abs / "manager-profile",
                dtb_path=bundle_dtb_path,
                expected_manifest_sha256=manager_manifest["manifest_sha256"],
            )
            if not man_check["verified"]:
                raise BundleBuildError(
                    "Post-stage verification of manager-profile overlay failed: "
                    + "; ".join(man_check["errors"])
                )

        # 5c. Optional separate opt-in MIT Wi-Fi backend drop-in overlay (preserves all stock files)
        wifi_manifest: dict[str, Any] | None = None
        wifi_report: dict[str, Any] | None = None
        if include_wifi:
            wifi_report = audit_wifi_target_and_kernel(
                bundle_config_path,
                bundle_dtb_path,
                target_out_dir / "overlay",
                verify_pins=verify_integration_pins,
            )
            if not wifi_report.get("passed"):
                raise BundleBuildError(
                    "Refusing --include-wifi: target/kernel Wi-Fi prerequisites failed: "
                    + "; ".join(wifi_report.get("errors", []))
                )
            try:
                wifi_manifest = stage_verified_wifi_overlay(
                    out_abs / "wifi-overlay",
                    source_date_epoch=epoch,
                    verify_pins=verify_integration_pins,
                )
            except IntegrationError as exc:
                raise BundleBuildError(str(exc)) from exc
            wifi_check = verify_wifi_overlay(
                out_abs / "wifi-overlay",
                config_path=bundle_config_path,
                dtb_path=bundle_dtb_path,
                target_overlay_dir=target_out_dir / "overlay",
                expected_manifest_sha256=wifi_manifest["manifest_sha256"],
                verify_pins=verify_integration_pins,
            )
            if not wifi_check["verified"]:
                raise BundleBuildError(
                    "Post-stage verification of wifi-overlay failed: "
                    + "; ".join(wifi_check["errors"])
                )
            wifi_report["base_prerequisites_verified"] = False
            wifi_report["base_wifi_check"] = None

        # 5d. Optional separate opt-in scoped SPA_PLUGIN_DIR audio overlay (preserves stock SPA-ALSA)
        audio_manifest: dict[str, Any] | None = None
        audio_report: dict[str, Any] | None = None
        if include_audio:
            assert base_abs is not None
            try:
                audio_manifest, audio_report = stage_and_verify_audio_overlay(
                    base_abs,
                    target_out_dir,
                    out_abs / "audio-overlay",
                    expected_target_manifest_sha256=target_man_sha,
                    require_pinned_plugin=verify_integration_pins,
                )
            except IntegrationError as exc:
                raise BundleBuildError(str(exc)) from exc

        # 6. Write structured reports into <OUT>/reports/
        os.mkdir("reports", 0o700, dir_fd=root_fd)
        reports_fd = os.open("reports", dir_flags, dir_fd=root_fd)
        reports_index: dict[str, dict[str, Any]] = {}
        base_comparison: dict[str, Any] | None = None
        merge_plan: dict[str, Any] | None = None
        combined_rootfs_record: dict[str, Any] | None = None

        try:
            reports_index["board_audit"] = _write_json_report(
                reports_fd, REQUIRED_REPORTS["board_audit"], kernel_res["board_audit"]
            )
            reports_index["kernel_audit"] = _write_json_report(
                reports_fd,
                REQUIRED_REPORTS["kernel_audit"],
                kernel_res["steamframe_kernel_audit"],
            )
            reports_index["steamos_manager_dtb_match"] = _write_json_report(
                reports_fd,
                REQUIRED_REPORTS["steamos_manager_dtb_match"],
                kernel_res["steamos_manager_dtb_match"],
            )
            reports_index["target_verify"] = _write_json_report(
                reports_fd, REQUIRED_REPORTS["target_verify"], target_verify
            )

            # 7. Optional strictly read-only base comparison & merge plan
            if base_abs is not None:
                overlay_entries = _collect_bundle_overlay_entries(
                    target_manifest, manager_manifest, wifi_manifest, audio_manifest
                )
                try:
                    base_comparison = compare_base_rootfs(
                        base_abs,
                        overlay_entries,
                        dtb_path=bundle_dtb_path,
                        include_manager_profile=include_manager_profile,
                        include_standalone_session=include_standalone_session,
                        include_wifi=include_wifi,
                        include_audio=include_audio,
                        target_dir=target_out_dir,
                        audio_overlay_dir=(
                            out_abs / "audio-overlay" if include_audio else None
                        ),
                        expected_target_manifest_sha256=target_man_sha,
                        expected_audio_manifest_sha256=(
                            audio_manifest["manifest_sha256"]
                            if audio_manifest is not None
                            else None
                        ),
                        require_pinned_audio_plugin=verify_integration_pins,
                    )
                except BaseCompareError as exc:
                    raise BundleBuildError(str(exc)) from exc

                merge_plan = base_comparison["merge_plan"]
                rt_prereqs = base_comparison["runtime_prerequisites"]

                # Reject unsafe opt-in integration + base combinations cleanly even before ext4 assembly
                if include_standalone_session or include_wifi or include_audio:
                    cred = base_comparison["base_credibility"]
                    if (
                        base_comparison.get("tree_scan_truncated")
                        or not merge_plan["scan_complete"]
                        or base_comparison["vm_test_contamination"]
                        or not cred["credible_arm64_base"]
                        or cred["confirmed_steam_deck_block"]
                        or merge_plan["base_compatibility_blockers"]
                    ):
                        reasons = (
                            merge_plan["base_compatibility_blockers"]
                            or merge_plan["hard_blockers"]
                        )
                        raise BundleBuildError(
                            "Refusing opt-in native integration on unsuitable, inconclusive, or contaminated base rootfs: "
                            + "; ".join(reasons[:5])
                        )
                if include_standalone_session:
                    ss_base = rt_prereqs["standalone_session_integration"]
                    if ss_base["blocking_errors"]:
                        raise BundleBuildError(
                            "Refusing --include-standalone-session on base rootfs: "
                            + "; ".join(ss_base["blocking_errors"])
                        )
                    assert power_prereqs_report is not None
                    power_prereqs_report["base_prerequisites_verified"] = True
                    power_prereqs_report["base_standalone_session_check"] = ss_base
                if include_wifi:
                    wifi_base = rt_prereqs["wifi_network_integration"]
                    if wifi_base["blocking_errors"]:
                        raise BundleBuildError(
                            "Refusing --include-wifi on base rootfs: "
                            + "; ".join(wifi_base["blocking_errors"])
                        )
                    assert wifi_report is not None
                    wifi_report["base_prerequisites_verified"] = True
                    wifi_report["base_wifi_check"] = wifi_base
                if include_audio:
                    aud_base = rt_prereqs["audio_integration"]
                    if aud_base is None or aud_base["blocking_errors"]:
                        errs = (
                            aud_base["blocking_errors"]
                            if aud_base
                            else ["audio integration missing"]
                        )
                        raise BundleBuildError(
                            "Refusing --include-audio on base rootfs: "
                            + "; ".join(errs)
                        )

                reports_index["base_comparison"] = _write_json_report(
                    reports_fd, BASE_REPORTS["base_comparison"], base_comparison
                )
                reports_index["merge_plan"] = _write_json_report(
                    reports_fd, BASE_REPORTS["merge_plan"], merge_plan
                )

            if power_prereqs_report is not None:
                reports_index[STANDALONE_SESSION_REPORT[0]] = _write_json_report(
                    reports_fd, STANDALONE_SESSION_REPORT[1], power_prereqs_report
                )
            if wifi_report is not None:
                reports_index[WIFI_REPORT[0]] = _write_json_report(
                    reports_fd, WIFI_REPORT[1], wifi_report
                )
            if audio_report is not None:
                reports_index[AUDIO_REPORT[0]] = _write_json_report(
                    reports_fd, AUDIO_REPORT[1], audio_report
                )

            # 8. Optional combined rootless ext4 assembly via frico_system
            if base_abs is not None and assemble_rootfs:
                assert merge_plan is not None
                if merge_plan["hard_blockers"]:
                    raise BundleBuildError(
                        "Refusing combined frico_system rootfs assembly due to base suitability blockers: "
                        + "; ".join(merge_plan["hard_blockers"])
                    )
                replace_cnt = merge_plan["counts"][
                    "replaceable_content_or_symlink_conflicts"
                ]
                if replace_cnt > 0 and not allow_overlay_replace:
                    conflict_paths = [
                        c["path"]
                        for c in merge_plan["conflicts_requiring_review"]
                        if not c["blocking_type_collision"]
                    ]
                    raise BundleBuildError(
                        f"Refusing to silently replace {replace_cnt} conflicting base file(s) "
                        f"({', '.join(conflict_paths[:5])}). Prefer keeping the separate native overlay "
                        "and reviewing reports/merge-plan.json, or pass --allow-overlay-replace explicitly."
                    )

                combined_rootfs_record = _assemble_combined_rootfs(
                    pico_only_driver=pico_only_driver,
                    root_fd=root_fd,
                    out_abs=out_abs,
                    base_abs=base_abs,
                    target_out_dir=target_out_dir,
                    work_abs=work_abs,
                    include_manager=manager_manifest is not None,
                    include_standalone_session=include_standalone_session,
                    include_wifi=wifi_manifest is not None,
                    audio_manifest=audio_manifest,
                    allow_overlay_replace=allow_overlay_replace,
                    max_json_bytes=MAX_JSON_READ_BYTES,
                    sys_assembler=sys_assembler,
                    sys_integrity=sys_integrity,
                )
        finally:
            os.close(reports_fd)

        # 9. Emit top-level bundle manifest.json (mode 0600)
        target_summary = {
            "stage_dir": "target",
            "overlay_dir": "target/overlay",
            "manifest_relative_path": "target/manifest.json",
            "manifest_sha256": target_man_sha,
            "overlay_tree_sha256": target_manifest["overlay_tree_sha256"],
            "profile": target_manifest["profile"],
            "include_standalone_session": bool(include_standalone_session),
            "upstream_pin": target_manifest["upstream_pin"],
            "sha256sums": target_manifest["sha256sums"],
            "package_count": len(target_manifest["packages"]),
            "packages": [
                {
                    "pkgname": p["pkgname"],
                    "pkgver": p["pkgver"],
                    "filename": p["filename"],
                    "sha256": p["sha256"],
                    "arch": p["arch"],
                    "licenses": p["licenses"],
                    "subsystem": p["subsystem"],
                    "staged_entry_count": p["staged_entry_count"],
                    "omitted_entry_count": p["omitted_entry_count"],
                    **(
                        {"copyleft_source": p["copyleft_source"]}
                        if "copyleft_source" in p
                        else {}
                    ),
                }
                for p in target_manifest["packages"]
            ],
            "staged_entry_count": target_manifest["staged_entry_count"],
            "omitted_entry_count": target_manifest["omitted_entry_count"],
            "elf_summary": target_manifest["elf_summary"],
            "xr_contract_validation": target_manifest["xr_contract_validation"],
            "verified": target_verify["verified"],
        }

        standalone_session_summary: dict[str, Any] | None = None
        if include_standalone_session:
            assert power_prereqs_report is not None
            standalone_session_summary = {
                "included": True,
                "enabled_by_default": False,
                "services_activated": False,
                "session_launch_ready": False,
                "real_hardware_safety_verified": False,
                "slam_backend": "basalt",
                "helper_relative_path": "usr/libexec/frico/pico4-monado-standalone",
                "user_unit_relative_path": "usr/lib/systemd/user/frico-pico4-monado.service",
                "license": "MIT",
                "base_prerequisites_verified": bool(
                    power_prereqs_report["base_prerequisites_verified"]
                ),
                "power_prereqs_report": f"reports/{STANDALONE_SESSION_REPORT[1]}",
                "required_live_operator_daemons": [
                    "pico4-fan.service",
                    "pico4-battery-guard.service",
                ],
            }

        manager_overlay_summary: dict[str, Any] | None = None
        if manager_manifest is not None:
            manager_overlay_summary = {
                "included": True,
                "stage_dir": "manager-profile",
                "overlay_dir": "manager-profile/overlay",
                "manifest_relative_path": "manager-profile/manifest.json",
                "manifest_sha256": manager_manifest["manifest_sha256"],
                "profile_relative_path": manager_manifest["staged_files"][0][
                    "relative_path"
                ],
                "profile_sha256": manager_manifest["staged_files"][0]["sha256"],
                "license": "MIT",
                "identity_only": True,
                "auto_tuning": False,
                "separate_from_target_overlay": True,
                "frico_system_overlay_flag": f"--overlay-dir {out_abs / 'manager-profile' / 'overlay'}",
            }

        wifi_overlay_summary: dict[str, Any] | None = None
        if wifi_manifest is not None:
            assert wifi_report is not None
            wifi_overlay_summary = {
                "included": True,
                "stage_dir": "wifi-overlay",
                "overlay_dir": "wifi-overlay/overlay",
                "manifest_relative_path": "wifi-overlay/manifest.json",
                "manifest_sha256": wifi_manifest["manifest_sha256"],
                "dropin_relative_path": wifi_manifest["staged_files"][0][
                    "relative_path"
                ],
                "dropin_sha256": wifi_manifest["staged_files"][0]["sha256"],
                "license": "MIT",
                "non_destructive": True,
                "stock_files_replaced": [],
                "wifi_activated": False,
                "auto_connect_enabled": False,
                "services_activated": False,
                "hardware_wifi_bt_verified": False,
                "separate_from_target_overlay": True,
                "base_prerequisites_verified": bool(
                    wifi_report["base_prerequisites_verified"]
                ),
                "wifi_check_report": f"reports/{WIFI_REPORT[1]}",
                "frico_system_overlay_flag": f"--overlay-dir {out_abs / 'wifi-overlay' / 'overlay'}",
            }

        audio_overlay_summary: dict[str, Any] | None = None
        if audio_manifest is not None:
            assert audio_report is not None
            audio_mod = import_system_audio()
            plugin_rec = next(
                item
                for item in audio_manifest["staged_files"]
                if item["relative_path"] == audio_mod.OPTIN_SPA_ALSA_REL
            )
            audio_overlay_summary = {
                "included": True,
                "stage_dir": "audio-overlay",
                "manifest_relative_path": "audio-overlay/manifest.json",
                "manifest_sha256": audio_manifest["manifest_sha256"],
                "mechanism": "SPA_PLUGIN_DIR",
                "spa_plugin_dir": audio_mod.OPTIN_SPA_PLUGIN_DIR_VALUE,
                "required_pipewire_version": audio_report["required_pipewire_version"],
                "plugin_relative_path": audio_mod.OPTIN_SPA_ALSA_REL,
                "plugin_sha256": plugin_rec["sha256"],
                "staged_files": [
                    item["relative_path"] for item in audio_manifest["staged_files"]
                ],
                "non_destructive": True,
                "stock_files_replaced": [],
                "services_activated": False,
                "hardware_audio_verified": False,
                "separate_from_target_overlay": True,
                "audio_integration_report": f"reports/{AUDIO_REPORT[1]}",
            }

        handoff_args = ["python3", "-m", "frico_native"]
        if (
            merge_plan is not None
            and merge_plan["suitable_for_frico_system_clean_assembly"]
            and not merge_plan["semantic_conflicts"]
        ):
            assert base_abs is not None
            handoff_action = "assemble-rootfs"
            handoff_guidance = (
                "Optional rootless subset ext4 assembly. Replace the --output example with a new "
                "private bundle path outside the repository."
            )
            handoff_args.extend(
                ["build", "--base-dir", str(base_abs), "--assemble-rootfs"]
            )
            if kernel_abs == pkg_abs:
                handoff_args.extend(["--inputs-dir", str(kernel_abs)])
            else:
                handoff_args.extend(
                    ["--kernel-dir", str(kernel_abs), "--pkg-dir", str(pkg_abs)]
                )
            if sha256sums_path is not None:
                handoff_args.extend(["--sha256sums", str(effective_sums.absolute())])
            if work_abs is not None:
                handoff_args.extend(["--work-dir", str(work_abs)])
            handoff_args.extend(
                flag
                for flag, enabled in (
                    ("--include-manager-profile", include_manager_profile),
                    ("--include-standalone-session", include_standalone_session),
                    ("--include-wifi", include_wifi),
                    ("--include-audio", include_audio),
                )
                if enabled
            )
            if pico_only_driver is not None:
                handoff_args.extend(["--pico-only-driver", str(pico_only_driver)])
            handoff_args.extend(["--output", "/path/to/new-private-native-bundle"])
        else:
            handoff_action = "compare-base"
            handoff_guidance = "Keep the overlay separate and inspect the read-only comparison verdict."
            if base_abs is None:
                handoff_guidance += " Replace the --base-dir example with your prepared offline base directory."
            handoff_args.extend(
                [
                    "compare-base",
                    "--bundle",
                    str(out_abs),
                    "--base-dir",
                    str(base_abs)
                    if base_abs is not None
                    else "/path/to/offline-arm64-base",
                ]
            )

        bundle_manifest: dict[str, Any] = {
            "schema_version": 1,
            "generator": "frico_native",
            "license": "MIT",
            "third_party_licensing": (
                "Original Frico code and manifests are MIT-licensed. Verified third-party kernel, "
                "DTB, and curated FOSS userspace payloads retain their upstream licenses."
            ),
            "verdict_status": NON_READY_BOUNDARIES["verdict_status"],
            "boot_ready": False,
            "flashable_image": False,
            "pico4_hardware_booted": False,
            "output_dir": str(out_abs),
            "board": {
                "kernel_pin": kernel_res["pin"],
                "version_text": kernel_res["version_text"],
                "files": staged_board_files,
                "decompressed_image": kernel_res["decompressed_image"],
                "driver_module_analysis": kernel_res["driver_module_analysis"],
                "board_audit_status": kernel_res["board_audit"]["overall_status"],
                "board_audit_counts": kernel_res["board_audit"]["summary_counts"],
                "steamframe_kernel_prereqs_met": kernel_res["steamframe_kernel_audit"][
                    "userspace_prereqs_met"
                ],
                "steamframe_kernel_warnings": kernel_res["steamframe_kernel_audit"][
                    "warnings"
                ],
                "steamos_manager_dtb_match": {
                    "matched": kernel_res["steamos_manager_dtb_match"]["matched"],
                    "ambiguous_shadowing": kernel_res["steamos_manager_dtb_match"][
                        "ambiguous_shadowing"
                    ],
                    "device_model": kernel_res["steamos_manager_dtb_match"][
                        "device_model"
                    ],
                    "root_compatible": kernel_res["steamos_manager_dtb_match"][
                        "root_compatible"
                    ],
                    "offline_match_scope": kernel_res["steamos_manager_dtb_match"][
                        "offline_match_scope"
                    ],
                    "manager_binary_executed": False,
                    "manager_service_running": False,
                },
            },
            "target": target_summary,
            "standalone_session": standalone_session_summary,
            "manager_profile": manager_overlay_summary,
            "wifi_overlay": wifi_overlay_summary,
            "audio_overlay": audio_overlay_summary,
            "base_comparison_summary": (
                {
                    "base_dir": base_comparison["base_dir"],
                    "scan_complete": merge_plan["scan_complete"],
                    "tree_scan_truncated": merge_plan["tree_scan_truncated"],
                    "os_classification": merge_plan["os_classification"],
                    "recommended_action": merge_plan["recommended_action"],
                    "separate_overlay_review_status": merge_plan[
                        "separate_overlay_review_status"
                    ],
                    "suitable_for_separate_overlay_review": merge_plan[
                        "suitable_for_separate_overlay_review"
                    ],
                    "suitable_for_frico_system_clean_assembly": merge_plan[
                        "suitable_for_frico_system_clean_assembly"
                    ],
                    "suitable_for_frico_system_with_explicit_replace": merge_plan[
                        "suitable_for_frico_system_with_explicit_replace"
                    ],
                    "base_compatibility_blockers": merge_plan[
                        "base_compatibility_blockers"
                    ],
                    "rootless_ext4_assembly_blockers": merge_plan[
                        "rootless_ext4_assembly_blockers"
                    ],
                    "hard_blockers": merge_plan["hard_blockers"],
                    "frico_system_limits_preflight": merge_plan[
                        "frico_system_limits_preflight"
                    ],
                    "counts": merge_plan["counts"],
                    "missing_runtime_components": base_comparison[
                        "runtime_prerequisites"
                    ]["missing_runtime_components"],
                    "device_firmware_missing_count": base_comparison[
                        "runtime_prerequisites"
                    ]["device_firmware_check"]["missing_count"],
                }
                if base_comparison is not None and merge_plan is not None
                else None
            ),
            "combined_rootfs": combined_rootfs_record,
            "reports": reports_index,
            "prerequisites_and_omissions": {
                "omitted_upstream_packages": list(
                    target_catalog.OMITTED_UPSTREAM_PACKAGES
                ),
                "omitted_target_entry_count": target_manifest["omitted_entry_count"],
                "firmware_prerequisites": list(target_catalog.FIRMWARE_PREREQUISITES),
                "persist_prerequisites": list(target_catalog.PERSIST_PREREQUISITES),
                "native_session_conditions": list(
                    target_catalog.NATIVE_SESSION_CONDITIONS
                ),
                "unprivileged_vs_privileged": UNPRIVILEGED_VS_PRIVILEGED_PREREQUISITES,
                "optin_integration_limitations": OPTIN_INTEGRATION_LIMITATIONS,
            },
            "system_handoff_interface": {
                "target_overlay_dir": str(target_out_dir / "overlay"),
                "manager_overlay_dir": (
                    str(out_abs / "manager-profile" / "overlay")
                    if manager_manifest is not None
                    else None
                ),
                "wifi_overlay_dir": (
                    str(out_abs / "wifi-overlay" / "overlay")
                    if wifi_manifest is not None
                    else None
                ),
                "audio_overlay_dir": (
                    str(out_abs / "audio-overlay")
                    if audio_manifest is not None
                    else None
                ),
                "action": handoff_action,
                "guidance": handoff_guidance,
                "example_command": "PYTHONPATH=native/src " + shlex.join(handoff_args),
            },
            "boundaries": dict(NON_READY_BOUNDARIES),
        }

        manifest_bytes = (json.dumps(bundle_manifest, indent=2) + "\n").encode("utf-8")
        write_confined_new_file(root_fd, "manifest.json", manifest_bytes, mode=0o600)
        bundle_manifest["manifest_sha256"] = hashlib.sha256(manifest_bytes).hexdigest()
        return bundle_manifest
    except BaseException:
        shutil.rmtree(out_abs, ignore_errors=True)
        raise
    finally:
        os.close(root_fd)


def compare_bundle_to_base(
    bundle_dir: Path,
    base_dir: Path,
    *,
    firmware_stage: Path | None = None,
    check_steam_session: bool = False,
    validate_xr: bool = True,
    kernel_pin_spec: KernelPinSpec = KERNEL_PIN,
    verify_integration_pins: bool = True,
) -> dict[str, Any]:
    """Confine opt-in input paths, then verify the bundle before reading the offline base.

    CLI callers always enforce the pinned production ``KERNEL_PIN`` and integration pins;
    ``kernel_pin_spec`` and ``verify_integration_pins`` are Python-only injection hooks
    for offline synthetic fixture tests.
    """
    if check_steam_session:
        if any(
            path.anchor == "//" or ".." in path.parts for path in (bundle_dir, base_dir)
        ):
            raise PathSafetyError(
                "Steam session comparison paths must use a single root slash and no '..' components."
            )
        try:
            bundle_dir = validate_existing_input_dir(bundle_dir, "bundle")
            base_dir = validate_existing_input_dir(base_dir, "base")
        except (PathSafetyError, OSError):
            raise PathSafetyError(
                "Steam session comparison requires confined bundle and base directories without symlink components."
            ) from None
        if base_dir.is_relative_to(bundle_dir) or bundle_dir.is_relative_to(base_dir):
            raise PathSafetyError(
                "Steam session comparison requires separate bundle and base directories."
            )
    if firmware_stage is not None:
        from .firmware_stage import validate_stage_locations

        bundle_dir, base_dir, firmware_stage = validate_stage_locations(
            bundle=bundle_dir,
            base=base_dir,
            stage=firmware_stage,
        )

    with TemporaryDirectory(prefix="frico-native-board-") as work:
        return _compare_bundle_to_base(
            bundle_dir,
            base_dir,
            metadata_dir=Path(work),
            firmware_stage=firmware_stage,
            check_steam_session=check_steam_session,
            validate_xr=validate_xr,
            kernel_pin_spec=kernel_pin_spec,
            verify_integration_pins=verify_integration_pins,
        )


def _compare_bundle_to_base(
    bundle_dir: Path,
    base_dir: Path,
    *,
    metadata_dir: Path,
    firmware_stage: Path | None,
    check_steam_session: bool,
    validate_xr: bool,
    kernel_pin_spec: KernelPinSpec,
    verify_integration_pins: bool,
) -> dict[str, Any]:
    receipt = NativeManifestReceipt()
    verification = verify_native_bundle(
        bundle_dir,
        validate_xr=validate_xr,
        kernel_pin_spec=kernel_pin_spec,
        verify_integration_pins=verify_integration_pins,
        _metadata_dir=metadata_dir,
        _manifest_receipt=receipt,
    )
    if not verification.get("verified"):
        if check_steam_session:
            raise BundleVerifyError(
                "Refusing Steam session comparison on an invalid or unverified bundle."
            )
        raise BundleVerifyError(
            "Refusing compare-base on invalid or unverified bundle: "
            + "; ".join(verification.get("errors", [])[:5])
        )

    bundle_manifest = receipt.bundle
    if bundle_manifest is None:
        raise BundleVerifyError("Verified bundle manifest receipt is missing.")
    target = _bundle_files.read_pinned_manifest(
        bundle_dir / "target" / "manifest.json",
        "target/manifest.json",
        bundle_manifest["target"]["manifest_sha256"],
    )
    if not target.matched:
        raise BundleVerifyError(
            "target/ manifest_sha256 does not match bundle manifest.json"
        )

    include_manager = bundle_manifest.get("manager_profile") is not None
    wifi_manifest: dict[str, Any] | None = None
    include_wifi = bundle_manifest.get("wifi_overlay") is not None
    if include_wifi:
        if receipt.wifi_raw is None:
            raise BundleVerifyError("Verified Wi-Fi manifest receipt is missing.")
        wifi_manifest = _bundle_files._parse_json_object(
            receipt.wifi_raw,
            bundle_dir / "wifi-overlay" / "manifest.json",
            "wifi-overlay/manifest.json",
        )

    audio_manifest: dict[str, Any] | None = None
    audio_man_sha: str | None = None
    include_audio = bundle_manifest.get("audio_overlay") is not None
    if include_audio:
        audio = _bundle_files.read_pinned_manifest(
            bundle_dir / "audio-overlay" / "manifest.json",
            "audio-overlay/manifest.json",
            bundle_manifest["audio_overlay"]["manifest_sha256"],
        )
        if not audio.matched:
            raise BundleVerifyError(
                "audio-overlay/ manifest_sha256 does not match bundle manifest.json"
            )
        audio_manifest, audio_man_sha = audio.document, audio.sha256

    include_standalone = bundle_manifest.get("standalone_session") is not None

    dtb_path = metadata_dir / "sm8250-pico4-phoenix.dtb"
    overlay_entries = _collect_bundle_overlay_entries(
        target.document, receipt.manager, wifi_manifest, audio_manifest
    )
    steam_overlays: tuple[tuple[str, Path], ...] | None = None
    if check_steam_session:
        steam_overlays = tuple(
            (label, bundle_dir / path)
            for enabled, label, path in (
                (include_manager, "manager_profile", "manager-profile/overlay"),
                (include_wifi, "wifi_overlay", "wifi-overlay/overlay"),
                (include_audio, "audio_overlay", "audio-overlay"),
            )
            if enabled
        )
    return compare_base_rootfs(
        base_dir,
        overlay_entries,
        dtb_path=dtb_path,
        include_manager_profile=include_manager,
        include_standalone_session=include_standalone,
        include_wifi=include_wifi,
        include_audio=include_audio,
        target_dir=bundle_dir / "target",
        audio_overlay_dir=(bundle_dir / "audio-overlay" if include_audio else None),
        expected_target_manifest_sha256=target.sha256,
        expected_audio_manifest_sha256=audio_man_sha,
        require_pinned_audio_plugin=verify_integration_pins,
        firmware_stage=firmware_stage,
        kernel_release=kernel_pin_spec.expected_version_text,
        steam_overlays=steam_overlays,
    )


def verify_native_bundle(
    bundle_dir: Path,
    *,
    validate_xr: bool = True,
    kernel_pin_spec: KernelPinSpec = KERNEL_PIN,
    verify_integration_pins: bool = True,
    _metadata_dir: Path | None = None,
    _manifest_receipt: NativeManifestReceipt | None = None,
) -> dict[str, Any]:
    """Strictly read-only verification of an existing ``frico_native`` bundle directory."""
    with ExitStack() as snapshots:
        metadata_dir = _metadata_dir
        if metadata_dir is None:
            metadata_dir = Path(
                snapshots.enter_context(
                    TemporaryDirectory(prefix="frico-native-board-")
                )
            )
        return _bundle_verify.verify_native_bundle(
            bundle_dir,
            validate_xr=validate_xr,
            kernel_pin_spec=kernel_pin_spec,
            verify_integration_pins=verify_integration_pins,
            read_json=_read_json_nofollow,
            validate_manifest=_validate_bundle_manifest,
            verify_manager=_verify_manager_overlay,
            max_json_bytes=MAX_JSON_READ_BYTES,
            metadata_dir=metadata_dir,
            receipt=_manifest_receipt,
        )
