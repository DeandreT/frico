# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Read-only native bundle schema and artifact verification."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
import os
from pathlib import Path
import re
from typing import Any, Protocol

from ._bundle_files import (
    AUDIO_REPORT,
    BASE_REPORTS,
    BOARD_NAMES,
    REQUIRED_REPORTS,
    ROOTFS_IMAGE,
    ROOTFS_MANIFEST,
    STANDALONE_SESSION_REPORT,
    WIFI_REPORT,
    BundleVerifyError,
    _check_regular_files,
    read_pinned_manifest,
)
from ._imports import (
    import_frico_steamframe,
    import_frico_system,
    import_frico_target,
    import_system_audio,
    import_system_network,
)
from ._pico_driver import check_selection
from ._staged_reports import ReportPin, staged_report_mismatches
from .integrations import (
    evaluate_standalone_session_prerequisites,
    verify_audio_overlay,
    verify_wifi_overlay,
)
from .kernel import KernelVerifyError, verify_kernel_inputs
from .pins import (
    KERNEL_PIN,
    NON_READY_BOUNDARIES,
    KernelPinSpec,
)
from .safety import (
    PathSafetyError,
    assert_private_dir_mode,
)


class _VerifyManager(Protocol):
    def __call__(
        self, manager_dir: Path, *, dtb_path: Path, expected_manifest_sha256: str
    ) -> dict[str, Any]: ...


@dataclass
class NativeManifestReceipt:
    """Private compare-base inputs; never part of the public verification report."""

    bundle: dict[str, Any] | None = None
    manager: dict[str, Any] | None = None
    wifi_raw: bytes | None = None


def _validate_bundle_manifest(
    manifest: dict[str, Any],
) -> tuple[dict[str, dict[str, Any]], dict[str, str]]:
    def require(record: object, expected: dict[str, Any], label: str) -> dict[str, Any]:
        if not isinstance(record, dict):
            raise BundleVerifyError(f"{label} must be an object")
        for key, value in expected.items():
            if type(record.get(key)) is not type(value) or record[key] != value:
                raise BundleVerifyError(f"{label}.{key} must be {value!r}")
        return record

    def require_digest(record: dict[str, Any], key: str, label: str) -> None:
        value = record.get(key)
        if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
            raise BundleVerifyError(f"{label}.{key} must be a lowercase SHA-256 digest")

    def require_size(record: dict[str, Any], key: str, label: str) -> None:
        value = record.get(key)
        if type(value) is not int or value <= 0:
            raise BundleVerifyError(f"{label}.{key} must be a positive byte count")

    non_ready = {"boot_ready": False, "flashable_image": False}
    require(
        manifest,
        {
            "schema_version": 1,
            "generator": "frico_native",
            "license": "MIT",
            "verdict_status": NON_READY_BOUNDARIES["verdict_status"],
            "pico4_hardware_booted": False,
            **non_ready,
        },
        "manifest.json",
    )
    require(manifest.get("boundaries"), NON_READY_BOUNDARIES, "boundaries")

    board = manifest.get("board")
    files = board.get("files") if isinstance(board, dict) else None
    if not isinstance(files, list) or len(files) != len(BOARD_NAMES):
        raise BundleVerifyError(
            "board.files must list exactly the four canonical board files"
        )
    board_files = {}
    for item in files:
        name = item.get("canonical_name") if isinstance(item, dict) else None
        if not isinstance(name, str) or name not in BOARD_NAMES or name in board_files:
            raise BundleVerifyError(
                "board.files contains an invalid or duplicate canonical name"
            )
        require(
            item, {"relative_path": f"board/{name}", "mode": "0600"}, f"board/{name}"
        )
        require_digest(item, "sha256", f"board/{name}")
        require_size(item, "size_bytes", f"board/{name}")
        board_files[name] = item

    target = require(
        manifest.get("target"),
        {
            "stage_dir": "target",
            "overlay_dir": "target/overlay",
            "manifest_relative_path": "target/manifest.json",
            "verified": True,
        },
        "target",
    )
    if type(target.get("include_standalone_session")) is not bool:
        raise BundleVerifyError("target.include_standalone_session must be a boolean")
    require_digest(target, "manifest_sha256", "target")
    require_digest(target, "overlay_tree_sha256", "target")

    for key in (
        "standalone_session",
        "manager_profile",
        "wifi_overlay",
        "audio_overlay",
        "base_comparison_summary",
        "combined_rootfs",
    ):
        if key not in manifest or (
            manifest[key] is not None and not isinstance(manifest[key], dict)
        ):
            raise BundleVerifyError(f"{key} must be an object or null")

    standalone = manifest["standalone_session"]
    if (standalone is not None) != target["include_standalone_session"]:
        raise BundleVerifyError(
            "standalone_session presence must match target.include_standalone_session"
        )
    if standalone is not None:
        require(
            standalone,
            {
                "included": True,
                "enabled_by_default": False,
                "services_activated": False,
                "session_launch_ready": False,
                "real_hardware_safety_verified": False,
                "slam_backend": "basalt",
                "helper_relative_path": "usr/libexec/frico/pico4-monado-standalone",
                "user_unit_relative_path": "usr/lib/systemd/user/frico-pico4-monado.service",
                "license": "MIT",
                "power_prereqs_report": f"reports/{STANDALONE_SESSION_REPORT[1]}",
            },
            "standalone_session",
        )
        if type(standalone.get("base_prerequisites_verified")) is not bool:
            raise BundleVerifyError(
                "standalone_session.base_prerequisites_verified must be a boolean"
            )

    manager = manifest["manager_profile"]
    if manager is not None:
        _, _, sf_manager = import_frico_steamframe()
        require(
            manager,
            {
                "included": True,
                "stage_dir": "manager-profile",
                "overlay_dir": "manager-profile/overlay",
                "manifest_relative_path": "manager-profile/manifest.json",
                "profile_relative_path": sf_manager.PICO4_PROFILE_RELPATH,
                "license": "MIT",
                "identity_only": True,
                "auto_tuning": False,
                "separate_from_target_overlay": True,
            },
            "manager_profile",
        )
        require_digest(manager, "manifest_sha256", "manager_profile")
        require_digest(manager, "profile_sha256", "manager_profile")

    wifi = manifest["wifi_overlay"]
    if wifi is not None:
        net_mod = import_system_network()
        require(
            wifi,
            {
                "included": True,
                "stage_dir": "wifi-overlay",
                "overlay_dir": "wifi-overlay/overlay",
                "manifest_relative_path": "wifi-overlay/manifest.json",
                "dropin_relative_path": net_mod.DROPIN_REL_PATH,
                "license": "MIT",
                "non_destructive": True,
                "stock_files_replaced": [],
                "wifi_activated": False,
                "auto_connect_enabled": False,
                "services_activated": False,
                "hardware_wifi_bt_verified": False,
                "separate_from_target_overlay": True,
                "wifi_check_report": f"reports/{WIFI_REPORT[1]}",
            },
            "wifi_overlay",
        )
        if type(wifi.get("base_prerequisites_verified")) is not bool:
            raise BundleVerifyError(
                "wifi_overlay.base_prerequisites_verified must be a boolean"
            )
        require_digest(wifi, "manifest_sha256", "wifi_overlay")
        require_digest(wifi, "dropin_sha256", "wifi_overlay")

    has_base = manifest["base_comparison_summary"] is not None
    audio = manifest["audio_overlay"]
    if audio is not None:
        if not has_base:
            raise BundleVerifyError("audio_overlay requires a verified base comparison")
        audio_mod = import_system_audio()
        expected_pw_ver = str(
            audio_mod.load_resolved_pins()["abi_contract"][
                "required_pipewire_library_version"
            ]
        )
        require(
            audio,
            {
                "included": True,
                "stage_dir": "audio-overlay",
                "manifest_relative_path": "audio-overlay/manifest.json",
                "mechanism": "SPA_PLUGIN_DIR",
                "spa_plugin_dir": audio_mod.OPTIN_SPA_PLUGIN_DIR_VALUE,
                "required_pipewire_version": expected_pw_ver,
                "plugin_relative_path": audio_mod.OPTIN_SPA_ALSA_REL,
                "non_destructive": True,
                "stock_files_replaced": [],
                "services_activated": False,
                "hardware_audio_verified": False,
                "separate_from_target_overlay": True,
                "audio_integration_report": f"reports/{AUDIO_REPORT[1]}",
            },
            "audio_overlay",
        )
        require_digest(audio, "manifest_sha256", "audio_overlay")
        require_digest(audio, "plugin_sha256", "audio_overlay")

    rootfs = manifest["combined_rootfs"]
    if rootfs is not None:
        if not has_base:
            raise BundleVerifyError("combined_rootfs requires a base comparison")
        require(
            rootfs,
            {
                "relative_path": ROOTFS_IMAGE,
                "manifest_relative_path": ROOTFS_MANIFEST,
                "verified": True,
                "e2fsck_clean": True,
                "includes_manager_profile": manager is not None,
                "includes_standalone_session": standalone is not None,
                "includes_wifi_overlay": wifi is not None,
                "includes_audio_overlay": audio is not None,
                **non_ready,
            },
            "combined_rootfs",
        )
        for key in ("sha256", "manifest_sha256", "tree_sha256"):
            require_digest(rootfs, key, "combined_rootfs")
        for key in ("size_bytes", "manifest_size_bytes"):
            require_size(rootfs, key, "combined_rootfs")

    expected_reports = {
        **REQUIRED_REPORTS,
        **(BASE_REPORTS if has_base else {}),
        **(
            {STANDALONE_SESSION_REPORT[0]: STANDALONE_SESSION_REPORT[1]}
            if standalone is not None
            else {}
        ),
        **({WIFI_REPORT[0]: WIFI_REPORT[1]} if wifi is not None else {}),
        **({AUDIO_REPORT[0]: AUDIO_REPORT[1]} if audio is not None else {}),
    }
    reports = manifest.get("reports")
    if not isinstance(reports, dict) or reports.keys() != expected_reports.keys():
        raise BundleVerifyError("reports must contain exactly the expected report keys")
    for key, name in expected_reports.items():
        require(reports[key], {"relative_path": f"reports/{name}"}, f"reports.{key}")
        require_digest(reports[key], "sha256", f"reports.{key}")
        require_size(reports[key], "size_bytes", f"reports.{key}")
    return board_files, expected_reports


def verify_native_bundle(
    bundle_dir: Path,
    *,
    read_json: Callable[[Path, str], tuple[dict[str, Any], str]],
    validate_manifest: Callable[
        [dict[str, Any]], tuple[dict[str, dict[str, Any]], dict[str, str]]
    ],
    verify_manager: _VerifyManager,
    max_json_bytes: int,
    metadata_dir: Path,
    validate_xr: bool = True,
    kernel_pin_spec: KernelPinSpec = KERNEL_PIN,
    verify_integration_pins: bool = True,
    receipt: NativeManifestReceipt | None = None,
) -> dict[str, Any]:
    """Strictly read-only verification of an existing ``frico_native`` bundle directory."""
    _, _, target_verifier = import_frico_target()
    _, sys_ext4, sys_integrity, _ = import_frico_system()

    errors: list[str] = []
    try:
        if ".." in bundle_dir.parts:
            raise BundleVerifyError(f"Bundle root path contains '..': {bundle_dir}")
        for parent in reversed(bundle_dir.absolute().parents):
            if parent.is_symlink():
                raise BundleVerifyError(f"Symlink ancestor of bundle root: {parent}")
        errors.extend(assert_private_dir_mode(bundle_dir, "bundle root"))
    except PathSafetyError as exc:
        raise BundleVerifyError(str(exc)) from exc

    result: dict[str, Any] = {
        "schema_version": 1,
        "verified": False,
        "bundle_dir": str(bundle_dir),
        "manifest_sha256": None,
        "verdict_status": NON_READY_BOUNDARIES["verdict_status"],
        "boot_ready": False,
        "flashable_image": False,
        "board_verified": False,
        "target_verified": False,
        "standalone_session_verified": None,
        "manager_profile_verified": None,
        "wifi_overlay_verified": None,
        "audio_overlay_verified": None,
        "combined_rootfs_verified": None,
        "errors": errors,
    }
    if errors:
        return result

    manifest, manifest_sha = read_json(
        bundle_dir / "manifest.json", "bundle manifest.json"
    )
    result["manifest_sha256"] = manifest_sha
    manager_manifest: dict[str, Any] | None = None
    wifi_manifest_raw: bytes | None = None
    try:
        man_board_files, expected_reports = validate_manifest(manifest)
    except BundleVerifyError as exc:
        errors.append(str(exc))
        return result

    # Reject stray unexpected top-level entries inside bundle_dir (preserving named optional-dir errors below)
    known_optional_top = {"manager-profile", "wifi-overlay", "audio-overlay", "rootfs"}
    allowed_top = {"manifest.json", "board", "target", "reports"} | known_optional_top
    try:
        with os.scandir(bundle_dir) as top_entries:
            for ent in sorted(top_entries, key=lambda e: e.name):
                if ent.name not in allowed_top:
                    errors.append(
                        f"Unexpected top-level entry in bundle root: {ent.name}"
                    )
    except OSError as exc:
        errors.append(f"Cannot scan bundle root: {exc}")

    board_dir = bundle_dir / "board"
    config_snapshot = metadata_dir / "config"
    dtb_snapshot = metadata_dir / "sm8250-pico4-phoenix.dtb"
    reports_dir = bundle_dir / "reports"
    target_dir = bundle_dir / "target"

    # 1. Verify the canonical board file set and rerun pinned kernel/DTB audits.
    try:
        _check_regular_files(board_dir, set(BOARD_NAMES))
        kernel_recheck = verify_kernel_inputs(
            board_dir, pin_spec=kernel_pin_spec, metadata_dir=metadata_dir
        )
        for name, record in man_board_files.items():
            actual = kernel_recheck["files"][name]
            for key in ("sha256", "size_bytes"):
                if record[key] != actual[key]:
                    raise BundleVerifyError(
                        f"board/{name} {key} does not match manifest.json"
                    )
        result["board_verified"] = True
    except (BundleVerifyError, PathSafetyError, KernelVerifyError, OSError) as exc:
        errors.append(f"board/ verification error: {exc}")

    # 2. Verify target/ strictly read-only via frico_target.verify_staged_target
    try:
        man_target = manifest["target"]
        target_check = target_verifier.verify_staged_target(
            target_dir,
            validate_xr=validate_xr,
            expected_manifest_sha256=man_target["manifest_sha256"],
            expected_tree_sha256=man_target["overlay_tree_sha256"],
        )
        if not target_check.get("verified"):
            raise BundleVerifyError("; ".join(target_check["errors"]))
        for key in ("manifest_sha256", "overlay_tree_sha256"):
            if target_check.get(key) != man_target[key]:
                raise BundleVerifyError(
                    f"target/ {key} does not match bundle manifest.json"
                )
        include_standalone_session = target_check.get("include_standalone_session")
        if (
            type(include_standalone_session) is not bool
            or include_standalone_session != man_target["include_standalone_session"]
        ):
            raise BundleVerifyError(
                "target/manifest.json include_standalone_session does not match bundle manifest.json"
            )
        result["target_verified"] = True
    except Exception as exc:  # noqa: BLE001 - Record failed sibling verification and keep the overall verdict false.
        errors.append(f"target/ verification error: {exc}")

    # 2b. Verify opt-in standalone session power/thermal prerequisites if declared
    man_ss = manifest["standalone_session"]
    if man_ss is not None:
        result["standalone_session_verified"] = False
        try:
            if not result["board_verified"] or not result["target_verified"]:
                raise BundleVerifyError(
                    "Cannot verify standalone session without verified board/ and target/"
                )
            ss_recheck = evaluate_standalone_session_prerequisites(
                config_snapshot,
                dtb_snapshot,
                target_dir,
                verify_pins=verify_integration_pins,
            )
            if not ss_recheck.get("passed"):
                raise BundleVerifyError(
                    "; ".join(ss_recheck.get("blocking_reasons", []))
                )
            result["standalone_session_verified"] = True
        except Exception as exc:  # noqa: BLE001 - Record failed sibling verification and keep the overall verdict false.
            detail = str(exc).replace(str(metadata_dir), str(board_dir))
            errors.append(f"standalone_session verification error: {detail}")

    # 3. Verify optional manager-profile/ overlay if present or declared
    man_mgr = manifest["manager_profile"]
    mgr_dir = bundle_dir / "manager-profile"
    if man_mgr is None:
        if os.path.lexists(mgr_dir):
            errors.append(
                "Unexpected manager-profile/ not recorded in bundle manifest.json"
            )
    else:
        result["manager_profile_verified"] = False
        try:
            if not result["board_verified"]:
                raise BundleVerifyError(
                    "Cannot verify manager profile without a verified board DTB"
                )
            manager_check = verify_manager(
                mgr_dir,
                dtb_path=dtb_snapshot,
                expected_manifest_sha256=man_mgr["manifest_sha256"],
            )
            if not manager_check["verified"]:
                raise BundleVerifyError("; ".join(manager_check["errors"]))
            if manager_check["profile_sha256"] != man_mgr["profile_sha256"]:
                raise BundleVerifyError(
                    "Identity profile SHA-256 does not match bundle manifest.json"
                )
            manager_manifest = manager_check["manifest"]
            result["manager_profile_verified"] = True
        except Exception as exc:  # noqa: BLE001 - Record failed sibling verification and keep the overall verdict false.
            detail = str(exc).replace(str(metadata_dir), str(board_dir))
            errors.append(f"manager-profile/ verification error: {detail}")

    # 3b. Verify optional wifi-overlay/ if present or declared
    man_wifi = manifest["wifi_overlay"]
    wifi_dir = bundle_dir / "wifi-overlay"
    if man_wifi is None:
        if os.path.lexists(wifi_dir):
            errors.append(
                "Unexpected wifi-overlay/ not recorded in bundle manifest.json"
            )
    else:
        result["wifi_overlay_verified"] = False
        try:
            if not result["board_verified"] or not result["target_verified"]:
                raise BundleVerifyError(
                    "Cannot verify wifi-overlay without verified board/ and target/"
                )
            wifi_check = verify_wifi_overlay(
                wifi_dir,
                config_path=config_snapshot,
                dtb_path=dtb_snapshot,
                target_overlay_dir=target_dir / "overlay",
                expected_manifest_sha256=man_wifi["manifest_sha256"],
                verify_pins=verify_integration_pins,
            )
            if not wifi_check["verified"]:
                raise BundleVerifyError("; ".join(wifi_check["errors"]))
            if wifi_check["dropin_sha256"] != man_wifi["dropin_sha256"]:
                raise BundleVerifyError(
                    "Wi-Fi drop-in SHA-256 does not match bundle manifest.json"
                )
            wifi_manifest_raw = wifi_check["manifest_raw"]
            result["wifi_overlay_verified"] = True
        except Exception as exc:  # noqa: BLE001 - Record failed sibling verification and keep the overall verdict false.
            detail = str(exc).replace(str(metadata_dir), str(board_dir))
            errors.append(f"wifi-overlay/ verification error: {detail}")

    # 3c. Verify optional audio-overlay/ if present or declared
    man_audio = manifest["audio_overlay"]
    audio_dir = bundle_dir / "audio-overlay"
    if man_audio is None:
        if os.path.lexists(audio_dir):
            errors.append(
                "Unexpected audio-overlay/ not recorded in bundle manifest.json"
            )
    else:
        result["audio_overlay_verified"] = False
        try:
            if not result["target_verified"]:
                raise BundleVerifyError(
                    "Cannot verify audio-overlay without a verified target/"
                )
            audio_check = verify_audio_overlay(
                audio_dir,
                target_dir=target_dir,
                expected_manifest_sha256=man_audio["manifest_sha256"],
                expected_plugin_sha256=man_audio["plugin_sha256"],
                require_pinned_plugin=verify_integration_pins,
            )
            if not audio_check["verified"]:
                raise BundleVerifyError("; ".join(audio_check["errors"]))
            result["audio_overlay_verified"] = True
        except Exception as exc:  # noqa: BLE001 - Record failed sibling verification and keep the overall verdict false.
            errors.append(f"audio-overlay/ verification error: {exc}")

    # 4. Verify recorded report digests
    try:
        report_pins: list[ReportPin] = [
            {
                "name": name,
                "sha256": manifest["reports"][key]["sha256"],
                "size_bytes": manifest["reports"][key]["size_bytes"],
            }
            for key, name in expected_reports.items()
        ]
        mismatched = staged_report_mismatches(reports_dir, report_pins, max_json_bytes)
        if mismatched is None:
            # Preserve the existing path-specific diagnostics without returning raw
            # paths over the transport. A later clean view never cancels a refusal.
            _check_regular_files(reports_dir, set(expected_reports.values()))
            error_count = len(errors)
            for pin in report_pins:
                name = pin["name"]
                r_sha, r_size = sys_integrity.sha256_file_bounded(
                    reports_dir / name, max_bytes=max_json_bytes, follow_symlinks=False
                )
                if r_sha != pin["sha256"] or r_size != pin["size_bytes"]:
                    errors.append(f"Report reports/{name} digest/size mismatch")
            if len(errors) == error_count:
                raise BundleVerifyError("Staged report tree changed or was refused")
        else:
            for index in mismatched:
                errors.append(
                    f"Report reports/{report_pins[index]['name']} digest/size mismatch"
                )
    except Exception as exc:  # noqa: BLE001 - Record failed sibling verification and keep the overall verdict false.
        errors.append(f"reports/ verification error: {exc}")

    # 5. Verify optional combined rootfs ext4 strictly read-only via frico_system
    man_rootfs = manifest["combined_rootfs"]
    rootfs_dir = bundle_dir / "rootfs"
    if man_rootfs is None:
        if os.path.lexists(rootfs_dir):
            errors.append("Unexpected rootfs/ not recorded in bundle manifest.json")
    else:
        result["combined_rootfs_verified"] = False
        try:
            ext4_path = bundle_dir / ROOTFS_IMAGE
            ext4_man_path = bundle_dir / ROOTFS_MANIFEST
            _check_regular_files(rootfs_dir, {ext4_path.name, ext4_man_path.name})
            pinned = read_pinned_manifest(
                ext4_man_path,
                "ext4 manifest",
                man_rootfs["manifest_sha256"],
                max_bytes=max_json_bytes,
                allow_large=True,
            )
            if (
                not pinned.matched
                or pinned.size_bytes != man_rootfs["manifest_size_bytes"]
            ):
                raise BundleVerifyError(
                    "Combined rootfs ext4 manifest digest/size mismatch"
                )
            ext4_man = pinned.document
            image_record = ext4_man.get("image")
            if (
                not isinstance(image_record, dict)
                or image_record.get("tree_sha256") != man_rootfs["tree_sha256"]
            ):
                raise BundleVerifyError(
                    "Combined rootfs tree SHA-256 does not match its ext4 manifest"
                )
            if not result["target_verified"]:
                raise BundleVerifyError("Combined rootfs requires a verified target")
            check_selection(target_dir / "overlay", man_rootfs, ext4_man)
            rootfs_check = sys_ext4.verify_ext4_image(
                ext4_path,
                manifest=ext4_man,
                check_all_bytes=True,
                expected_image=sys_ext4.Ext4ImagePin(
                    man_rootfs["sha256"],
                    man_rootfs["size_bytes"],
                    "Combined rootfs ext4 image",
                ),
                max_image_bytes=2 * 1024 * 1024 * 1024,
            )
            if not rootfs_check.get("verified"):
                raise BundleVerifyError("; ".join(rootfs_check["errors"]))
            result["combined_rootfs_identity"] = {
                "sha256": rootfs_check["image_sha256"],
                "size_bytes": rootfs_check["image_size_bytes"],
                "manifest_sha256": pinned.sha256,
                "manifest_size_bytes": pinned.size_bytes,
            }
            result["combined_rootfs_verified"] = True
            if "pico_only_driver" in man_rootfs:
                result["pico_only_driver_verified"] = True
        except Exception as exc:  # noqa: BLE001 - Record failed sibling verification and keep the overall verdict false.
            errors.append(f"Combined rootfs verification error: {exc}")

    result["verified"] = not errors
    if not errors and receipt is not None:
        receipt.bundle = manifest
        receipt.manager = manager_manifest
        receipt.wifi_raw = wifi_manifest_raw
    return result
