# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Opt-in native overlay integration helpers reusing sibling Frico verifiers read-only.

Orchestrates:
  - ``--include-standalone-session`` via ``frico_target`` + ``system/power/check_power_prereqs.py``
  - ``--include-wifi`` via ``system/network/check_network.py`` + checked-in MIT drop-in
  - ``--include-audio`` via ``system/audio/check_audio_stack.py`` (scoped ``SPA_PLUGIN_DIR``)

Never duplicates sibling pin tables or validation logic, never modifies stock base
files, never enables or starts services, and never executes target or base binaries.
"""

from __future__ import annotations

import configparser
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
from typing import Any

from ._imports import (
    import_frico_steamframe_extras,
    import_frico_system,
    import_system_audio,
    import_system_network,
    import_system_power,
)
from ._materialized import parser_snapshot, read_admitted_bytes, read_materialized_bytes
from .pins import OPTIN_INTEGRATION_LIMITATIONS
from .safety import (
    PathSafetyError,
    assert_private_dir_mode,
    create_private_bundle_root,
    write_confined_new_file,
)

MAX_TEXT_READ_BYTES = 256 * 1024
MAX_AUDIO_PLUGIN_BYTES = 4 * 1024 * 1024
MAX_SYMLINK_HOPS = 16

WIFI_REQUIRED_TARGET_FILES: tuple[str, ...] = (
    "etc/iwd/main.conf",
    "etc/NetworkManager/conf.d/50-pico4-wifi-address.conf",
    "etc/NetworkManager/conf.d/50-pico4-wifi-autoconnect.conf",
    "usr/lib/systemd/network/10-pico4-wlan.link",
)

STANDALONE_TARGET_CONDITION_PATHS: tuple[str, ...] = (
    "usr/libexec/frico/pico4-monado-standalone",
    "usr/lib/systemd/user/frico-pico4-monado.service",
    "usr/libexec/pico4/monado-service",
    "usr/bin/monado-service",
    "usr/lib/libbasalt.so",
    "usr/share/pico4-basalt/pico4-vio.json",
    "usr/bin/pico4-fan",
    "usr/libexec/pico4/battery-guard",
)


class IntegrationError(RuntimeError):
    """Raised when an opt-in native integration fails prerequisite or integrity checks."""


def _read_confined_rel_text(
    root_dir: Path,
    rel_path: str,
    *,
    max_bytes: int = MAX_TEXT_READ_BYTES,
    allow_confined_symlink: bool = False,
) -> tuple[str | None, str | None]:
    """Read a UTF-8 file under ``root_dir`` without escaping or following untrusted symlinks."""
    _, _, _, sys_vfs = import_frico_system()
    norm = sys_vfs.normalize_virtual_path(rel_path)
    dir_flags = (
        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    )
    file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)

    seen: set[str] = set()
    cur_rel = norm
    for _ in range(MAX_SYMLINK_HOPS + 1):
        if cur_rel in seen:
            return None, f"/{rel_path}: symlink loop inside overlay"
        seen.add(cur_rel)
        parts = cur_rel.split("/")
        open_fds: list[int] = []
        try:
            dir_fd = os.open(root_dir, dir_flags)
            open_fds.append(dir_fd)
            for comp in parts[:-1]:
                try:
                    nxt = os.open(comp, dir_flags, dir_fd=dir_fd)
                except FileNotFoundError:
                    return None, None
                except OSError as exc:
                    return (
                        None,
                        f"/{cur_rel}: unsafe or non-directory component {comp!r}: {exc}",
                    )
                open_fds.append(nxt)
                dir_fd = nxt

            leaf = parts[-1]
            try:
                st = os.lstat(leaf, dir_fd=dir_fd)
            except FileNotFoundError:
                return None, None
            except OSError as exc:
                return None, f"/{cur_rel}: lstat failed: {exc}"

            if stat.S_ISLNK(st.st_mode):
                if not allow_confined_symlink:
                    return (
                        None,
                        f"/{cur_rel}: unexpected symlink (expected regular file)",
                    )
                target = os.readlink(leaf, dir_fd=dir_fd)
                try:
                    cur_rel = sys_vfs.resolve_virtual_symlink(cur_rel, target)
                except (sys_vfs.VfsError, ValueError) as exc:
                    return None, f"/{cur_rel}: escaping symlink -> {target!r}: {exc}"
                continue

            if not stat.S_ISREG(st.st_mode):
                return None, f"/{cur_rel}: not a regular file"
            if st.st_size > max_bytes:
                return (
                    None,
                    f"/{cur_rel}: exceeds size limit ({st.st_size} > {max_bytes} B)",
                )

            fd = os.open(leaf, file_flags, dir_fd=dir_fd)
            try:
                with os.fdopen(fd, "rb", closefd=False) as fh:
                    raw = fh.read(max_bytes + 1)
            finally:
                os.close(fd)
            if len(raw) > max_bytes:
                return None, f"/{cur_rel}: exceeded size limit while reading"
            try:
                return raw.decode("utf-8"), None
            except UnicodeDecodeError as exc:
                return None, f"/{cur_rel}: invalid UTF-8: {exc}"
        finally:
            for fd in reversed(open_fds):
                try:
                    os.close(fd)
                except OSError:
                    pass
    return None, f"/{rel_path}: too many symlink hops"


def _confined_target_exists_regular(root_dir: Path, rel_path: str) -> tuple[bool, str]:
    """Verify ``rel_path`` resolves inside ``root_dir`` to a regular file (allowing confined symlinks)."""
    _, _, _, sys_vfs = import_frico_system()
    norm = sys_vfs.normalize_virtual_path(rel_path)
    dir_flags = (
        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    )

    seen: set[str] = set()
    cur_rel = norm
    for _ in range(MAX_SYMLINK_HOPS + 1):
        if cur_rel in seen:
            return False, "symlink loop"
        seen.add(cur_rel)
        parts = cur_rel.split("/")
        open_fds: list[int] = []
        try:
            dir_fd = os.open(root_dir, dir_flags)
            open_fds.append(dir_fd)
            for comp in parts[:-1]:
                try:
                    nxt = os.open(comp, dir_flags, dir_fd=dir_fd)
                except FileNotFoundError:
                    return False, "missing"
                except OSError as exc:
                    return False, f"unsafe component {comp!r}: {exc}"
                open_fds.append(nxt)
                dir_fd = nxt

            leaf = parts[-1]
            try:
                st = os.lstat(leaf, dir_fd=dir_fd)
            except FileNotFoundError:
                return False, "missing"
            except OSError as exc:
                return False, str(exc)

            if stat.S_ISREG(st.st_mode):
                return (
                    True,
                    f"regular file (/{cur_rel}, mode {stat.S_IMODE(st.st_mode):04o})",
                )
            if stat.S_ISLNK(st.st_mode):
                target = os.readlink(leaf, dir_fd=dir_fd)
                try:
                    cur_rel = sys_vfs.resolve_virtual_symlink(cur_rel, target)
                except (sys_vfs.VfsError, ValueError) as exc:
                    return False, f"escaping symlink -> {target!r}: {exc}"
                continue
            return False, "not a regular file"
        finally:
            for fd in reversed(open_fds):
                try:
                    os.close(fd)
                except OSError:
                    pass
    return False, "too many symlink hops"


# ---------------------------------------------------------------------------
# Opt-in --include-standalone-session (frico_target + system/power)
# ---------------------------------------------------------------------------


def audit_standalone_session_kernel(
    config_path: Path,
    dtb_path: Path,
    *,
    verify_pins: bool = True,
) -> dict[str, Any]:
    """Run ``system/power/check_power_prereqs.py`` kernel/DTB power & thermal audit."""
    power_mod = import_system_power()
    try:
        return power_mod.assess_kernel_artifacts(
            config_path=config_path,
            dtb_path=dtb_path,
            verify_pinned_hashes=verify_pins,
        )
    except Exception as exc:
        raise IntegrationError(
            f"Power/thermal kernel prerequisite check failed: {exc}"
        ) from exc


def evaluate_standalone_session_prerequisites(
    config_path: Path,
    dtb_path: Path,
    target_dir: Path,
    *,
    verify_pins: bool = True,
) -> dict[str, Any]:
    """Evaluate kernel/DTB power/thermal + staged ``pico4-power`` & standalone target prerequisites."""
    power_mod = import_system_power()
    kernel_audit = audit_standalone_session_kernel(
        config_path, dtb_path, verify_pins=verify_pins
    )
    try:
        overlay_audit = power_mod.assess_staged_overlay(
            overlay_dir=target_dir,
            verify_hashes=verify_pins,
        )
    except Exception as exc:
        raise IntegrationError(
            f"Staged pico4-power overlay assessment failed: {exc}"
        ) from exc

    overlay_root = target_dir / "overlay"
    condition_paths: dict[str, dict[str, Any]] = {}
    blocking_reasons: list[str] = []
    blocking_reasons.extend(kernel_audit.get("blocking_reasons", []))
    blocking_reasons.extend(overlay_audit.get("blocking_reasons", []))

    for rel in STANDALONE_TARGET_CONDITION_PATHS:
        ok, detail = _confined_target_exists_regular(overlay_root, rel)
        condition_paths["/" + rel] = {"present": ok, "detail": detail}
        if not ok:
            blocking_reasons.append(
                f"Standalone session prerequisite /{rel} missing or invalid in target/overlay ({detail})"
            )

    passed = (
        bool(kernel_audit.get("passed"))
        and bool(overlay_audit.get("passed"))
        and len(blocking_reasons) == 0
    )
    return {
        "schema_version": 1,
        "integration": "standalone-session",
        "passed": passed,
        "enabled_by_default": False,
        "services_activated": False,
        "session_launch_ready": False,
        "real_hardware_safety_verified": False,
        "slam_backend": "basalt",
        "required_live_operator_daemons": [
            "pico4-fan.service",
            "pico4-battery-guard.service",
        ],
        "kernel_power_audit": kernel_audit,
        "staged_power_overlay_audit": overlay_audit,
        "target_condition_paths": condition_paths,
        "blocking_reasons": blocking_reasons,
        "limitations": list(OPTIN_INTEGRATION_LIMITATIONS["standalone_session"]),
    }


# ---------------------------------------------------------------------------
# Opt-in --include-wifi (system/network)
# ---------------------------------------------------------------------------


def _expected_pinned_wifi_dropin_sha256() -> str:
    net_mod = import_system_network()
    manifest = net_mod.load_network_pin_manifest()
    return str(manifest["network_contract"]["dropin_sha256"])


def audit_wifi_dropin_and_kernel(
    config_path: Path,
    dtb_path: Path,
    *,
    verify_pins: bool = True,
) -> tuple[dict[str, Any], dict[str, Any], list[str]]:
    """Verify the checked-in NetworkManager iwd drop-in and QCA6390 kernel/DTB enablement."""
    net_mod = import_system_network()
    errors: list[str] = []

    dropin_audit = net_mod.audit_checked_in_dropin()
    if not dropin_audit.get("passed"):
        errors.extend(
            dropin_audit.get("errors", ["Checked-in Wi-Fi drop-in failed audit"])
        )
    elif verify_pins:
        expected_sha = _expected_pinned_wifi_dropin_sha256()
        if dropin_audit.get("sha256") != expected_sha:
            errors.append(
                f"Checked-in {net_mod.DROPIN_REL_PATH} SHA-256 ({dropin_audit.get('sha256')}) "
                f"does not match network_pins.json ({expected_sha})"
            )

    try:
        kernel_dtb = net_mod.validate_kernel_and_dtb_qca6390(
            config_path, dtb_path, verify_pins=verify_pins
        )
    except (net_mod.NetworkCompatError, OSError, ValueError) as exc:
        kernel_dtb = {"passed": False, "errors": [str(exc)]}
        errors.append(f"QCA6390 kernel/DTB validation failed: {exc}")
    else:
        if not kernel_dtb.get("passed"):
            errors.extend(kernel_dtb.get("errors", ["QCA6390 kernel/DTB check failed"]))

    return dropin_audit, kernel_dtb, errors


def _preserve_option_case(optionstr: str) -> str:
    return optionstr


def audit_wifi_target_and_kernel(
    config_path: Path,
    dtb_path: Path,
    target_overlay_dir: Path,
    *,
    verify_pins: bool = True,
) -> dict[str, Any]:
    """Audit QCA6390 kernel/DTB, checked-in NM iwd drop-in, and staged ``pico4-base`` Wi-Fi files."""
    net_mod = import_system_network()
    _, _, _, _, target_safety, _, _, _ = net_mod._import_sibling_apis()

    dropin_audit, kernel_dtb, errors = audit_wifi_dropin_and_kernel(
        config_path, dtb_path, verify_pins=verify_pins
    )

    target_configs: dict[str, dict[str, Any]] = {}
    iwd_text: str | None = None
    link_text: str | None = None

    for rel in WIFI_REQUIRED_TARGET_FILES:
        txt, rerr = _read_confined_rel_text(target_overlay_dir, rel)
        if rerr:
            errors.append(rerr)
            target_configs["/" + rel] = {"present": False, "error": rerr}
            continue
        if txt is None:
            msg = f"Target overlay missing required pico4-base Wi-Fi file /{rel}"
            errors.append(msg)
            target_configs["/" + rel] = {"present": False, "error": msg}
            continue
        target_configs["/" + rel] = {
            "present": True,
            "size_bytes": len(txt.encode("utf-8")),
        }
        if rel == "etc/iwd/main.conf":
            iwd_text = txt
        elif rel == "usr/lib/systemd/network/10-pico4-wlan.link":
            link_text = txt
        elif rel == "etc/NetworkManager/conf.d/50-pico4-wifi-autoconnect.conf":
            s_errs = target_safety.scan_file_content_safety(rel, txt.encode("utf-8"))
            errors.extend(s_errs)
            cp = configparser.ConfigParser(interpolation=None)
            cp.optionxform = _preserve_option_case
            try:
                cp.read_string(txt)
            except configparser.Error as exc:
                errors.append(f"Malformed /{rel}: {exc}")
            else:
                val = (
                    cp.get("device", "wifi.iwd.autoconnect", fallback="")
                    .strip()
                    .lower()
                )
                if val not in ("false", "0", "no"):
                    errors.append(
                        f"/{rel}: expected [device] wifi.iwd.autoconnect=false, got {val!r}"
                    )
        elif rel == "etc/NetworkManager/conf.d/50-pico4-wifi-address.conf":
            s_errs = target_safety.scan_file_content_safety(rel, txt.encode("utf-8"))
            errors.extend(s_errs)
            cp = configparser.ConfigParser(interpolation=None)
            cp.optionxform = _preserve_option_case
            try:
                cp.read_string(txt)
            except configparser.Error as exc:
                errors.append(f"Malformed /{rel}: {exc}")
            else:
                val = cp.get(
                    "connection", "wifi.cloned-mac-address", fallback=""
                ).strip()
                if val != "preserve":
                    errors.append(
                        f"/{rel}: expected [connection] wifi.cloned-mac-address=preserve, got {val!r}"
                    )

    iwd_errors: list[str] = []
    if iwd_text is not None:
        iwd_errors = net_mod.validate_iwd_config(iwd_text)
        errors.extend(iwd_errors)

    link_policy: dict[str, Any] | None = None
    if link_text is not None:
        link_policy = net_mod.validate_link_policy({"10-pico4-wlan.link": link_text})
        if not link_policy.get("passed"):
            errors.extend(link_policy.get("errors", []))

    return {
        "schema_version": 1,
        "integration": "wifi",
        "passed": len(errors) == 0,
        "dropin_relative_path": net_mod.DROPIN_REL_PATH,
        "dropin_audit": dropin_audit,
        "kernel_dtb_qca6390": kernel_dtb,
        "target_wifi_configs": target_configs,
        "target_iwd_errors": iwd_errors,
        "target_link_policy": link_policy,
        "stock_files_replaced": [],
        "wifi_activated": False,
        "auto_connect_enabled": False,
        "services_activated": False,
        "hardware_wifi_bt_verified": False,
        "errors": errors,
        "limitations": list(OPTIN_INTEGRATION_LIMITATIONS["wifi"]),
    }


def stage_verified_wifi_overlay(
    wifi_dir: Path,
    *,
    source_date_epoch: int,
    verify_pins: bool = True,
) -> dict[str, Any]:
    """Stage the separate opt-in MIT NetworkManager iwd drop-in overlay into ``<OUT>/wifi-overlay/``."""
    net_mod = import_system_network()
    dropin_audit = net_mod.audit_checked_in_dropin()
    if not dropin_audit.get("passed"):
        raise IntegrationError(
            "Checked-in Wi-Fi backend drop-in failed audit: "
            + "; ".join(dropin_audit.get("errors", []))
        )
    if verify_pins:
        expected_sha = _expected_pinned_wifi_dropin_sha256()
        if dropin_audit.get("sha256") != expected_sha:
            raise IntegrationError(
                f"Checked-in {net_mod.DROPIN_REL_PATH} SHA-256 ({dropin_audit.get('sha256')}) "
                f"!= pinned {expected_sha}"
            )

    dropin_src: Path = net_mod.DROPIN_FILE
    fd = os.open(dropin_src, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        with os.fdopen(fd, "rb", closefd=False) as fh:
            raw = fh.read(65536)
    finally:
        os.close(fd)

    dropin_sha = hashlib.sha256(raw).hexdigest()
    if dropin_sha != dropin_audit.get("sha256"):
        raise IntegrationError(
            "TOCTOU SHA-256 mismatch reading checked-in Wi-Fi drop-in"
        )

    rel_path: str = net_mod.DROPIN_REL_PATH
    try:
        root_fd, out_abs = create_private_bundle_root(wifi_dir)
    except PathSafetyError as exc:
        raise IntegrationError(str(exc)) from exc

    dir_flags = (
        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    )
    try:
        os.mkdir("overlay", 0o755, dir_fd=root_fd)
        overlay_fd = os.open("overlay", dir_flags, dir_fd=root_fd)
        open_fds = [overlay_fd]
        try:
            os.fchmod(overlay_fd, 0o755)
            cur_fd = overlay_fd
            parts = rel_path.split("/")
            created_dirs: list[Path] = []
            cur_host = out_abs / "overlay"
            for part in parts[:-1]:
                os.mkdir(part, 0o755, dir_fd=cur_fd)
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
                open_fds.append(next_fd)
                os.fchmod(next_fd, 0o755)
                cur_fd = next_fd
                cur_host = cur_host / part
                created_dirs.append(cur_host)

            write_confined_new_file(cur_fd, parts[-1], raw, mode=0o644)
            dropin_host = cur_host / parts[-1]
            os.utime(dropin_host, (source_date_epoch, source_date_epoch))
            for d in reversed(created_dirs):
                os.utime(d, (source_date_epoch, source_date_epoch))
            os.utime(out_abs / "overlay", (source_date_epoch, source_date_epoch))
        finally:
            for open_fd in reversed(open_fds):
                try:
                    os.close(open_fd)
                except OSError:
                    pass

        manifest: dict[str, Any] = {
            "schema_version": 1,
            "generator": "frico_native",
            "artifact_kind": "verified_pico4_wifi_backend_overlay",
            "license": "MIT",
            "opt_in": True,
            "separate_from_target_overlay": True,
            "non_destructive": True,
            "stock_files_replaced": [],
            "wifi_activated": False,
            "auto_connect_enabled": False,
            "services_activated": False,
            "hardware_wifi_bt_verified": False,
            "output_dir": str(out_abs),
            "overlay_dir": str(out_abs / "overlay"),
            "staged_files": [
                {
                    "relative_path": rel_path,
                    "kind": "file",
                    "mode": "0644",
                    "size_bytes": len(raw),
                    "sha256": dropin_sha,
                    "source_package": "frico-network-wifi-backend",
                    "overlay_source": "wifi-overlay",
                    "license": "MIT",
                }
            ],
            "frico_system_handoff": {
                "overlay_dir": str(out_abs / "overlay"),
                "example_flag": f"--overlay-dir {out_abs / 'overlay'}",
            },
            "boot_ready": False,
            "flashable_image": False,
        }
        man_bytes = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")
        write_confined_new_file(root_fd, "manifest.json", man_bytes, mode=0o600)
        manifest["manifest_sha256"] = hashlib.sha256(man_bytes).hexdigest()
        return manifest
    except BaseException:
        shutil.rmtree(out_abs, ignore_errors=True)
        raise
    finally:
        os.close(root_fd)


def _read_wifi_manifest_bytes(path: Path) -> bytes:
    limit = 1024 * 1024
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise IntegrationError(f"Cannot safely open {path}: {exc}") from exc
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise IntegrationError(f"Refusing non-regular file: {path}")
        if info.st_size > limit:
            raise IntegrationError(
                f"File {path} exceeds size limit ({info.st_size} bytes > {limit} bytes)"
            )
        try:
            raw = source.read(limit + 1)
        except OSError as exc:
            raise IntegrationError(f"Cannot read {path}: {exc}") from exc
    if len(raw) > limit:
        raise IntegrationError(
            f"File {path} exceeded size limit while reading (> {limit} bytes)"
        )
    return raw


def verify_wifi_overlay(
    wifi_dir: Path,
    *,
    config_path: Path,
    dtb_path: Path,
    target_overlay_dir: Path,
    expected_manifest_sha256: str,
    verify_pins: bool = True,
) -> dict[str, Any]:
    """Strictly read-only verification of ``<OUT>/wifi-overlay/`` plus QCA6390/target checks."""
    net_mod = import_system_network()
    _, _, sys_integrity, _ = import_frico_system()
    errors: list[str] = []

    errors.extend(assert_private_dir_mode(wifi_dir, "wifi-overlay dir"))
    with os.scandir(wifi_dir) as entries:
        top_names = {e.name for e in entries}
    if top_names != {"manifest.json", "overlay"}:
        errors.append(
            f"wifi-overlay/ entry set mismatch: observed={sorted(top_names)}, expected=['manifest.json', 'overlay']"
        )

    overlay_dir = wifi_dir / "overlay"
    if os.path.islink(overlay_dir) or not overlay_dir.is_dir():
        errors.append(
            f"Missing or invalid wifi-overlay/overlay/ directory: {overlay_dir}"
        )
        return {
            "verified": False,
            "manifest_sha256": None,
            "dropin_sha256": None,
            "errors": errors,
        }

    manifest_path = wifi_dir / "manifest.json"
    if os.path.islink(manifest_path) or not manifest_path.is_file():
        errors.append(f"Missing or invalid wifi-overlay/manifest.json: {manifest_path}")
        return {
            "verified": False,
            "manifest_sha256": None,
            "dropin_sha256": None,
            "errors": errors,
        }

    from frico_system.native_boundary import check_manifest_pin

    manifest_raw = _read_wifi_manifest_bytes(manifest_path)
    actual_man_sha, matched = check_manifest_pin(manifest_raw, expected_manifest_sha256)
    if not matched:
        errors.append(
            f"wifi-overlay/manifest.json SHA-256 mismatch: expected {expected_manifest_sha256}, got {actual_man_sha}"
        )

    try:
        manifest = json.loads(manifest_raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        errors.append(f"Malformed wifi-overlay/manifest.json: {exc}")
        return {
            "verified": False,
            "manifest_sha256": actual_man_sha,
            "dropin_sha256": None,
            "errors": errors,
        }

    if not isinstance(manifest, dict):
        errors.append("wifi-overlay/manifest.json must be a JSON object")
        return {
            "verified": False,
            "manifest_sha256": actual_man_sha,
            "dropin_sha256": None,
            "errors": errors,
        }

    for key, exp in (
        ("schema_version", 1),
        ("generator", "frico_native"),
        ("artifact_kind", "verified_pico4_wifi_backend_overlay"),
        ("license", "MIT"),
        ("non_destructive", True),
        ("stock_files_replaced", []),
        ("wifi_activated", False),
        ("auto_connect_enabled", False),
        ("services_activated", False),
        ("hardware_wifi_bt_verified", False),
        ("boot_ready", False),
        ("flashable_image", False),
    ):
        if type(manifest.get(key)) is not type(exp) or manifest.get(key) != exp:
            errors.append(f"wifi-overlay/manifest.json: {key} must be {exp!r}")

    staged = manifest.get("staged_files")
    expected_rel: str = net_mod.DROPIN_REL_PATH
    if (
        not isinstance(staged, list)
        or len(staged) != 1
        or not isinstance(staged[0], dict)
    ):
        errors.append(
            "wifi-overlay/manifest.json must list exactly 1 staged drop-in file"
        )
        return {
            "verified": False,
            "manifest_sha256": actual_man_sha,
            "dropin_sha256": None,
            "errors": errors,
        }

    entry = staged[0]
    if entry.get("relative_path") != expected_rel:
        errors.append(
            f"Unexpected wifi-overlay path {entry.get('relative_path')!r}; expected {expected_rel!r}"
        )

    observed_files: list[str] = []
    actual_dropin_sha: str | None = None

    if stat.S_IMODE(os.lstat(overlay_dir).st_mode) != 0o755:
        errors.append(
            f"wifi-overlay/overlay/ mode mismatch: expected 0755, got {stat.S_IMODE(os.lstat(overlay_dir).st_mode):04o}"
        )

    def _walk(cur: Path, rel_parts: list[str]) -> None:
        for dirent in sorted(os.scandir(cur), key=lambda e: e.name):
            child = Path(dirent.path)
            st = os.lstat(child)
            parts = rel_parts + [dirent.name]
            rel = "/".join(parts)
            if stat.S_ISDIR(st.st_mode):
                dmode = stat.S_IMODE(st.st_mode)
                if dmode != 0o755:
                    errors.append(
                        f"wifi-overlay/overlay/{rel} dir mode mismatch: expected 0755, got {dmode:04o}"
                    )
                _walk(child, parts)
            elif stat.S_ISREG(st.st_mode):
                observed_files.append(rel)
            else:
                errors.append(
                    f"Disallowed non-regular/symlink entry in wifi-overlay/overlay/: /{rel}"
                )

    _walk(overlay_dir, [])
    if observed_files != [expected_rel]:
        errors.append(
            f"wifi-overlay/overlay/ file set mismatch: observed={observed_files}, expected={[expected_rel]}"
        )
    else:
        dropin_path = overlay_dir / expected_rel
        st = os.lstat(dropin_path)
        actual_mode = f"{stat.S_IMODE(st.st_mode):04o}"
        if actual_mode != "0644":
            errors.append(
                f"wifi-overlay drop-in mode mismatch: expected 0644, got {actual_mode}"
            )
        actual_dropin_sha, actual_size = sys_integrity.sha256_file_bounded(
            dropin_path, max_bytes=64 * 1024, follow_symlinks=False
        )
        if actual_dropin_sha != entry.get("sha256"):
            errors.append(
                f"wifi-overlay drop-in SHA-256 mismatch: expected {entry.get('sha256')}, got {actual_dropin_sha}"
            )
        if actual_size != entry.get("size_bytes"):
            errors.append(
                f"wifi-overlay drop-in size mismatch: expected {entry.get('size_bytes')}, got {actual_size}"
            )
        if verify_pins:
            expected_sha = _expected_pinned_wifi_dropin_sha256()
            if actual_dropin_sha != expected_sha:
                errors.append(
                    f"Staged Wi-Fi drop-in SHA-256 ({actual_dropin_sha}) != pinned {expected_sha}"
                )
        if not errors:
            raw = read_admitted_bytes(
                dropin_path,
                (actual_dropin_sha, actual_size),
                max_bytes=64 * 1024,
                label="wifi-overlay drop-in",
            )
            with parser_snapshot(dropin_path.name, raw, mode=0o644) as snapshot:
                staged_audit = net_mod.audit_checked_in_dropin(snapshot)
            if not staged_audit.get("passed"):
                errors.extend(
                    staged_audit.get("errors", ["Staged Wi-Fi drop-in failed audit"])
                )

    # Re-verify QCA6390 kernel/DTB + target pico4-base Wi-Fi pairing
    tk_audit = audit_wifi_target_and_kernel(
        config_path, dtb_path, target_overlay_dir, verify_pins=verify_pins
    )
    if not tk_audit.get("passed"):
        errors.extend(tk_audit.get("errors", []))

    return {
        "verified": len(errors) == 0,
        "wifi_dir": str(wifi_dir),
        "overlay_dir": str(overlay_dir),
        "manifest_sha256": actual_man_sha,
        "dropin_relpath": expected_rel,
        "dropin_sha256": actual_dropin_sha,
        "manifest_raw": manifest_raw,
        "errors": errors,
    }


# ---------------------------------------------------------------------------
# Opt-in --include-audio (system/audio scoped SPA_PLUGIN_DIR overlay)
# ---------------------------------------------------------------------------


def stage_and_verify_audio_overlay(
    base_dir: Path,
    target_dir: Path,
    audio_dir: Path,
    *,
    expected_target_manifest_sha256: str,
    require_pinned_plugin: bool = True,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Stage & verify non-destructive scoped ``SPA_PLUGIN_DIR`` overlay via ``system/audio``."""
    audio_mod = import_system_audio()

    pre_state = audio_mod.inspect_audio_integration_state(
        base_dir,
        target_dir,
        expected_pico4_manifest_sha256=expected_target_manifest_sha256,
        require_pinned_plugin=require_pinned_plugin,
    )
    missing_cfgs = list(
        (pre_state.get("overlay_checks") or {}).get("pico4_configs_missing", [])
    )
    if missing_cfgs:
        raise IntegrationError(
            "Refusing --include-audio: verified PICO 4 overlay is missing required audio configs: "
            + ", ".join(missing_cfgs)
        )
    if (
        pre_state.get("selection_status") != "staged-only"
        or not pre_state.get("can_use_patched_plugin")
        or not pre_state.get("base_pristine")
    ):
        detail = (
            "; ".join(pre_state.get("errors", []))
            or f"status={pre_state.get('selection_status')!r}"
        )
        raise IntegrationError(f"Refusing --include-audio on base {base_dir}: {detail}")

    try:
        staged = audio_mod.stage_optin_spa_alsa_overlay(
            base_dir,
            target_dir,
            audio_dir,
            expected_pico4_manifest_sha256=expected_target_manifest_sha256,
            require_pinned_plugin=require_pinned_plugin,
        )
    except Exception as exc:
        raise IntegrationError(
            f"Failed to stage opt-in SPA-ALSA audio overlay: {exc}"
        ) from exc

    post_state = audio_mod.inspect_audio_integration_state(
        base_dir,
        target_dir,
        optin_overlay=audio_dir,
        expected_pico4_manifest_sha256=expected_target_manifest_sha256,
        expected_optin_manifest_sha256=staged["manifest_sha256"],
        require_pinned_plugin=require_pinned_plugin,
    )
    if post_state.get("selection_status") != "selected":
        shutil.rmtree(audio_dir, ignore_errors=True)
        raise IntegrationError(
            "Post-stage audio integration verification failed: "
            + "; ".join(post_state.get("errors", []))
        )

    fd = os.open(
        audio_dir / "manifest.json", os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    )
    try:
        with os.fdopen(fd, "rb", closefd=False) as fh:
            audio_manifest = json.loads(fh.read(1024 * 1024).decode("utf-8"))
    finally:
        os.close(fd)
    audio_manifest["manifest_sha256"] = staged["manifest_sha256"]

    report = {
        "schema_version": 1,
        "integration": "audio",
        "selection_status": post_state["selection_status"],
        "can_use_patched_plugin": post_state["can_use_patched_plugin"],
        "base_pristine": post_state["base_pristine"],
        "mechanism": post_state["mechanism"],
        "spa_plugin_dir": post_state["spa_plugin_dir"],
        "required_pipewire_version": post_state["required_pipewire_version"],
        "non_destructive": True,
        "stock_files_replaced": [],
        "services_activated": False,
        "hardware_audio_verified": False,
        "audio_overlay_manifest_sha256": staged["manifest_sha256"],
        "staged_files": list(staged["staged_files"]),
        "base_checks": post_state["base_checks"],
        "overlay_checks": post_state["overlay_checks"],
        "optin_checks": post_state["optin_checks"],
        "errors": list(post_state["errors"]),
        "warnings": list(post_state["warnings"]),
        "limitations": list(OPTIN_INTEGRATION_LIMITATIONS["audio"]),
    }
    return audio_manifest, report


def verify_audio_overlay(
    audio_dir: Path,
    *,
    target_dir: Path,
    expected_manifest_sha256: str | None = None,
    expected_plugin_sha256: str | None = None,
    require_pinned_plugin: bool = True,
) -> dict[str, Any]:
    """Strictly read-only verification of ``<OUT>/audio-overlay/`` without needing ``base_dir``."""
    audio_mod = import_system_audio()
    _, _, sys_integrity, sys_vfs = import_frico_system()
    sf_elf, _ = import_frico_steamframe_extras()
    errors: list[str] = []

    errors.extend(assert_private_dir_mode(audio_dir, "audio-overlay dir"))
    try:
        mv = sys_integrity.verify_overlay_manifest(
            audio_dir, expected_manifest_sha256=expected_manifest_sha256
        )
    except (sys_integrity.IntegrityError, OSError, ValueError) as exc:
        errors.append(f"audio-overlay manifest verification failed: {exc}")
        return {
            "verified": False,
            "manifest_sha256": None,
            "plugin_sha256": None,
            "errors": errors,
        }

    actual_man_sha = mv["manifest_sha256"]
    listed = set(mv["verified_files"])

    fd = os.open(
        audio_dir / "manifest.json", os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    )
    try:
        with os.fdopen(fd, "rb", closefd=False) as fh:
            manifest = json.loads(fh.read(1024 * 1024).decode("utf-8"))
    finally:
        os.close(fd)

    for key, exp in (
        ("schema_version", audio_mod.OPTIN_OVERLAY_SCHEMA_VERSION),
        ("mechanism", "SPA_PLUGIN_DIR"),
        ("spa_plugin_dir", audio_mod.OPTIN_SPA_PLUGIN_DIR_VALUE),
        ("non_destructive", True),
        ("stock_files_replaced", []),
        ("new_services_created_or_enabled", []),
        ("pacman_hooks_installed", []),
    ):
        if type(manifest.get(key)) is not type(exp) or manifest.get(key) != exp:
            errors.append(f"audio-overlay/manifest.json: {key} must be {exp!r}")

    allowed_files = {
        audio_mod.OPTIN_SPA_ALSA_REL,
        *audio_mod.OPTIN_UNIT_DROPIN_RELS.values(),
    }
    required_files = {
        audio_mod.OPTIN_SPA_ALSA_REL,
        *(
            audio_mod.OPTIN_UNIT_DROPIN_RELS[u]
            for u in audio_mod.OPTIN_REQUIRED_BASE_UNITS
        ),
    }
    unexpected = sorted(listed - allowed_files)
    if unexpected:
        errors.append(
            f"audio-overlay contains out-of-scope or destructive files: {unexpected}"
        )
    if audio_mod.STOCK_SPA_ALSA_REL in listed:
        errors.append(
            f"audio-overlay must never replace stock /{audio_mod.STOCK_SPA_ALSA_REL}"
        )
    missing_req = sorted(required_files - listed)
    if missing_req:
        errors.append(f"audio-overlay missing required files: {missing_req}")

    # Verify subdirectory modes are 0755
    for drel in sorted(mv["implied_dirs"]):
        dpath = audio_dir / drel
        dmode = stat.S_IMODE(os.lstat(dpath).st_mode)
        if dmode != 0o755:
            errors.append(
                f"audio-overlay/{drel} dir mode mismatch: expected 0755, got {dmode:04o}"
            )

    plugin_sha: str | None = None
    plugin_path = audio_dir / audio_mod.OPTIN_SPA_ALSA_REL
    if audio_mod.OPTIN_SPA_ALSA_REL in listed:
        pst = os.lstat(plugin_path)
        pmode = stat.S_IMODE(pst.st_mode)
        if pmode != 0o755:
            errors.append(
                f"audio-overlay/{audio_mod.OPTIN_SPA_ALSA_REL} mode mismatch: expected 0755, got {pmode:04o}"
            )
        if expected_plugin_sha256 is None:
            identity = sys_integrity.sha256_file_bounded(
                plugin_path, max_bytes=MAX_AUDIO_PLUGIN_BYTES, follow_symlinks=False
            )
            raw = read_admitted_bytes(
                plugin_path,
                identity,
                max_bytes=MAX_AUDIO_PLUGIN_BYTES,
                label="audio-overlay plugin",
            )
            plugin_sha = identity[0]
        else:
            # Rust already verified the overlay. Compare the actual parser bytes
            # to the bundle's plugin pin without hashing the source path again.
            raw = read_materialized_bytes(
                plugin_path,
                max_bytes=MAX_AUDIO_PLUGIN_BYTES,
                label="audio-overlay plugin",
            )
            plugin_sha = hashlib.sha256(raw).hexdigest()
        if expected_plugin_sha256 is not None and plugin_sha != expected_plugin_sha256:
            errors.append(
                f"audio-overlay plugin SHA-256 ({plugin_sha}) != manifest ({expected_plugin_sha256})"
            )

        target_plugin = target_dir / "overlay" / audio_mod.PATCHED_SPA_ALSA_STAGED_REL
        if os.path.islink(target_plugin) or not target_plugin.is_file():
            errors.append(
                f"target/overlay missing /{audio_mod.PATCHED_SPA_ALSA_STAGED_REL}"
            )
        else:
            t_sha, _ = sys_integrity.sha256_file_bounded(
                target_plugin, max_bytes=MAX_AUDIO_PLUGIN_BYTES, follow_symlinks=False
            )
            if t_sha != plugin_sha:
                errors.append(
                    f"audio-overlay plugin SHA-256 ({plugin_sha}) does not match target/overlay ({t_sha})"
                )

        if require_pinned_plugin:
            pins = audio_mod.load_resolved_pins()
            pinned_sha = pins["expected_member_digests"][
                audio_mod.PATCHED_SPA_ALSA_STAGED_REL
            ]["sha256"]
            if plugin_sha != pinned_sha:
                errors.append(
                    f"audio-overlay plugin SHA-256 ({plugin_sha}) != pinned overpressure-spa-alsa ({pinned_sha})"
                )

        if not errors:
            elf_info = sys_vfs.parse_elf_header(raw[:64])
            if (
                elf_info is None
                or elf_info.get("arch") != "aarch64"
                or elf_info.get("bits") != 64
                or elf_info.get("endian") != "little"
            ):
                errors.append(
                    f"audio-overlay/{audio_mod.OPTIN_SPA_ALSA_REL} is not a valid AArch64 ELF64 binary"
                )
            else:
                with parser_snapshot(plugin_path.name, raw) as snapshot:
                    analysis = sf_elf.analyze_elf(
                        snapshot,
                        display_path="/" + audio_mod.OPTIN_SPA_ALSA_REL,
                        follow_symlinks=False,
                    )
                if analysis.abi_verdict != "compatible":
                    errors.append(
                        f"audio-overlay/{audio_mod.OPTIN_SPA_ALSA_REL} ELF verdict is {analysis.abi_verdict!r}"
                    )

    for drel in sorted(listed - {audio_mod.OPTIN_SPA_ALSA_REL}):
        dpath = audio_dir / drel
        dst = os.lstat(dpath)
        if stat.S_IMODE(dst.st_mode) != 0o644:
            errors.append(
                f"audio-overlay/{drel} mode mismatch: expected 0644, got {stat.S_IMODE(dst.st_mode):04o}"
            )
        val, derrs = audio_mod.parse_spa_plugin_dir_dropin(dpath)
        errors.extend(derrs)
        if val != audio_mod.OPTIN_SPA_PLUGIN_DIR_VALUE:
            errors.append(
                f"audio-overlay/{drel} sets SPA_PLUGIN_DIR={val!r}, expected {audio_mod.OPTIN_SPA_PLUGIN_DIR_VALUE!r}"
            )

    return {
        "verified": len(errors) == 0,
        "audio_dir": str(audio_dir),
        "manifest_sha256": actual_man_sha,
        "plugin_sha256": plugin_sha,
        "staged_files": sorted(listed),
        "errors": errors,
    }
