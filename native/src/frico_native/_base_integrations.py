# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Read-only base networking and standalone-session integration checks."""

from __future__ import annotations

import configparser
import os
from pathlib import Path
from types import ModuleType
from typing import Any

from ._base_inventory import (
    MAX_TOML_BYTES,
    MAX_UNIT_BYTES,
    _BaseEntry,
    _read_regular_text_nofollow,
    _resolve_entry_in_base,
)
from ._imports import import_system_network


def _merge_nm_ini_files(
    ordered_files: list[tuple[str, str]],
) -> tuple[dict[str, dict[str, str]], list[str]]:
    """Merge NetworkManager INI files strictly read-only in precedence order."""
    merged: dict[str, dict[str, str]] = {}
    parse_errors: list[str] = []
    for path_label, text in ordered_files:
        cp = configparser.ConfigParser(interpolation=None)
        cp.optionxform = lambda optionstr: optionstr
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
    sys_vfs: ModuleType,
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

    main_ent, main_res, _ = _resolve_entry_in_base(
        entries, "etc/NetworkManager/NetworkManager.conf", sys_vfs
    )
    if main_ent is not None and main_ent.kind == "file":
        txt = _read_regular_text_nofollow(main_ent.host_path, MAX_TOML_BYTES)
        if txt is not None:
            p = "/" + (main_res or "etc/NetworkManager/NetworkManager.conf")
            ordered_nm_files.append((p, txt))
            observed_nm_paths.append(p)

    for prefix in ("usr/lib/NetworkManager/conf.d/", "etc/NetworkManager/conf.d/"):
        for rel, ent in sorted(entries.items()):
            if (
                not rel.startswith(prefix)
                or "/" in rel[len(prefix) :]
                or not rel.endswith(".conf")
            ):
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
                    merged_dropin_by_name[fname] = (
                        f"target/overlay:/etc/NetworkManager/conf.d/{fname}",
                        txt,
                    )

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
        merged_dropin_by_name[dropin_basename] = (
            f"wifi-overlay:/{net_mod.DROPIN_REL_PATH}",
            dropin_text,
        )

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
        scan_rand_val, _ = parsed_nm.get_effective(
            "device", "wifi.scan-rand-mac-address"
        )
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
            if (
                not rel.startswith(prefix)
                or "/" in rel[len(prefix) :]
                or not rel.endswith(".link")
            ):
                continue
            if ent.kind != "file":
                continue
            txt = _read_regular_text_nofollow(ent.host_path, MAX_UNIT_BYTES)
            if txt is not None:
                link_files[rel[len(prefix) :]] = txt
    if target_dir is not None:
        tlink = (
            target_dir
            / "overlay"
            / "usr"
            / "lib"
            / "systemd"
            / "network"
            / "10-pico4-wlan.link"
        )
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
                    "paths": [
                        f"/usr/lib/systemd/network/{n}"
                        for n in link_policy.get("evaluated_order", [])
                    ],
                    "detail": "; ".join(link_policy.get("errors", [])),
                }
            )

    # 3. BlueZ base config validation (when present in base)
    bt_main_ent, _, _ = _resolve_entry_in_base(
        entries, "etc/bluetooth/main.conf", sys_vfs
    )
    bt_input_ent, _, _ = _resolve_entry_in_base(
        entries, "etc/bluetooth/input.conf", sys_vfs
    )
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
            "effective_wifi_backend": {
                "value": eff_backend_val,
                "source": eff_backend_src,
            },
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
