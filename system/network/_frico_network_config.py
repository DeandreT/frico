# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Parse and assess the offline NetworkManager, iwd, BlueZ, and link configuration."""

from __future__ import annotations

import configparser
from dataclasses import dataclass
import re
from typing import Any

from _frico_network_pins import (
    _import_sibling_apis,
)


class _CaseSensitiveConfigParser(configparser.ConfigParser):
    def optionxform(self, optionstr: str) -> str:
        return optionstr


@dataclass(frozen=True)
class ParsedNmConfig:
    """Structured representation of ``NetworkManager --print-config`` output."""

    header_files: tuple[str, ...]
    active: dict[str, dict[str, str]]
    defaults: dict[str, dict[str, str]]

    def get_effective(self, section: str, key: str) -> tuple[str | None, str]:
        """Return ``(value, source)`` where ``source`` is ``active``, ``default``, or ``absent``."""
        if key in self.active.get(section, {}):
            return self.active[section][key], "active"
        if key in self.defaults.get(section, {}):
            return self.defaults[section][key], "default"
        return None, "absent"


def parse_nm_print_config(text: str) -> ParsedNmConfig:
    """Parse ``NetworkManager --print-config`` output into active keys and commented defaults."""
    header_files: list[str] = []
    active: dict[str, dict[str, str]] = {}
    defaults: dict[str, dict[str, str]] = {}
    section: str | None = None

    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("# NetworkManager configuration:"):
            rest = line.split(":", 1)[1].strip()
            for token in re.split(r",\s*(?![^{}]*\})", rest):
                token = token.strip()
                m = re.match(r"^([^{]+)\{([^}]+)\}$", token)
                if m:
                    prefix, inner = m.group(1), m.group(2)
                    for item in inner.split(","):
                        header_files.append(f"{prefix}{item.strip()}")
                elif token:
                    header_files.append(token)
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
            active.setdefault(section, {})
            defaults.setdefault(section, {})
            continue
        if section is None:
            continue
        if line.startswith("#"):
            comment_body = line.lstrip("#").strip()
            if "=" in comment_body and not comment_body.startswith("no-auto-default"):
                k, v = comment_body.split("=", 1)
                k, v = k.strip(), v.strip()
                if re.fullmatch(r"[A-Za-z0-9._-]+", k):
                    defaults[section][k] = v
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            active[section][k.strip()] = v.strip()

    return ParsedNmConfig(
        header_files=tuple(header_files),
        active=active,
        defaults=defaults,
    )


def validate_nm_effective_config(
    parsed: ParsedNmConfig,
    *,
    require_iwd: bool = True,
    check_steamos_defaults: bool = True,
) -> list[str]:
    """Validate effective NetworkManager settings for PICO 4 QCA6390 + SteamOS safety."""
    errors: list[str] = []

    backend_val, backend_src = parsed.get_effective("device", "wifi.backend")
    if backend_val not in ("iwd", "wpa_supplicant"):
        errors.append(
            f"[device] wifi.backend has invalid value {backend_val!r} (expected 'iwd' or 'wpa_supplicant')"
        )
    elif require_iwd and (backend_val != "iwd" or backend_src != "active"):
        errors.append(
            f"[device] wifi.backend resolved to {backend_val!r} ({backend_src}); "
            "expected active 'iwd' so pico4-base's wifi.iwd.autoconnect and /etc/iwd/main.conf take effect"
        )

    iwd_auto_val, iwd_auto_src = parsed.get_effective("device", "wifi.iwd.autoconnect")
    if iwd_auto_src != "active" or iwd_auto_val not in ("false", "0", "no"):
        errors.append(
            f"[device] wifi.iwd.autoconnect is {iwd_auto_val!r} ({iwd_auto_src}); "
            "expected active 'false' from pico4-base"
        )

    mac_val, mac_src = parsed.get_effective("connection", "wifi.cloned-mac-address")
    if mac_src != "active" or mac_val != "preserve":
        errors.append(
            f"[connection] wifi.cloned-mac-address is {mac_val!r} ({mac_src}); "
            "expected active 'preserve' from pico4-base"
        )

    polkit_val, _ = parsed.get_effective("main", "auth-polkit")
    if polkit_val is not None and polkit_val.lower() in ("false", "0", "no"):
        errors.append(
            f"[main] auth-polkit={polkit_val!r} weakens NetworkManager authorization controls"
        )

    scan_rand_val, _ = parsed.get_effective("device", "wifi.scan-rand-mac-address")
    if scan_rand_val is not None and scan_rand_val.lower() in ("no", "false", "0"):
        errors.append(
            f"[device] wifi.scan-rand-mac-address={scan_rand_val!r} weakens scan MAC randomization privacy"
        )

    if check_steamos_defaults:
        ip6_priv, ip6_src = parsed.get_effective("connection", "ipv6.ip6-privacy")
        if ip6_src != "active" or ip6_priv != "2":
            errors.append(
                f"[connection] ipv6.ip6-privacy is {ip6_priv!r} ({ip6_src}); "
                "expected active '2' from steamos-customizations-deckard"
            )
        dns_val, dns_src = parsed.get_effective("main", "dns")
        if dns_src != "active" or dns_val != "systemd-resolved":
            errors.append(
                f"[main] dns is {dns_val!r} ({dns_src}); expected active 'systemd-resolved'"
            )
        iwd_cfg_val, iwd_cfg_src = parsed.get_effective("main", "iwd-config-path")
        if iwd_cfg_src != "active" or iwd_cfg_val != "auto":
            errors.append(
                f"[main] iwd-config-path is {iwd_cfg_val!r} ({iwd_cfg_src}); expected active 'auto'"
            )
        ps_val, ps_src = parsed.get_effective("connection", "wifi.powersave")
        if ps_src != "active" or ps_val != "2":
            errors.append(
                f"[connection] wifi.powersave is {ps_val!r} ({ps_src}); "
                "expected active '2' from steamos-customizations-deckard"
            )

    unmanaged, _ = parsed.get_effective("keyfile", "unmanaged-devices")
    if unmanaged:
        tokens = [t.strip().lower() for t in re.split(r"[;,]", unmanaged) if t.strip()]
        for tok in tokens:
            if tok in (
                "interface-name:wlan0",
                "interface-name:wlan*",
                "type:wifi",
                "*",
            ):
                errors.append(
                    f"[keyfile] unmanaged-devices={unmanaged!r} would prevent NetworkManager from managing PICO 4 wlan0"
                )

    return errors


def validate_iwd_config(text: str) -> list[str]:
    """Validate ``/etc/iwd/main.conf`` for QCA6390 ``ath11k_pci`` quirk and safety."""
    _, _, _, _, target_safety, _, _, _ = _import_sibling_apis()
    errors: list[str] = []
    errors.extend(
        target_safety.scan_file_content_safety(
            "etc/iwd/main.conf", text.encode("utf-8")
        )
    )

    cp = _CaseSensitiveConfigParser(interpolation=None)
    try:
        cp.read_string(text)
    except configparser.Error as exc:
        return [f"Malformed /etc/iwd/main.conf: {exc}"]

    if cp.has_option("General", "UseDefaultInterface"):
        errors.append(
            "Deprecated [General] UseDefaultInterface set; use [DriverQuirks] DefaultInterface=ath11k_pci"
        )
    if cp.get("General", "EnableNetworkConfiguration", fallback="").strip().lower() in (
        "true",
        "1",
        "yes",
    ):
        errors.append(
            "[General] EnableNetworkConfiguration=true conflicts with NetworkManager IP/DHCP ownership"
        )

    raw_quirk = cp.get("DriverQuirks", "DefaultInterface", fallback="").strip()
    drivers = [d.strip() for d in raw_quirk.split(",") if d.strip()]
    if "ath11k_pci" not in drivers:
        errors.append(
            f"[DriverQuirks] DefaultInterface={raw_quirk!r} does not include 'ath11k_pci' "
            "(iwd would recreate wlan0 and strip persist MAC)"
        )
    return errors


def validate_bluez_configs(main_conf: str, input_conf: str) -> dict[str, Any]:
    """Validate pinned BlueZ 5.79 ``/etc/bluetooth/{main,input}.conf`` for QCA6390 BT 5.1."""
    errors: list[str] = []

    cp_main = _CaseSensitiveConfigParser(interpolation=None)
    try:
        cp_main.read_string(main_conf)
    except configparser.Error as exc:
        errors.append(f"Malformed /etc/bluetooth/main.conf: {exc}")

    cp_input = _CaseSensitiveConfigParser(interpolation=None)
    try:
        cp_input.read_string(input_conf)
    except configparser.Error as exc:
        errors.append(f"Malformed /etc/bluetooth/input.conf: {exc}")

    privacy = cp_main.get("General", "Privacy", fallback="").strip()
    if privacy not in ("device", "network", "on", "limited-device", "limited-network"):
        errors.append(f"BlueZ [General] Privacy={privacy!r} is disabled or missing")

    # BlueZ 5.79 defaults UserspaceHID=true (uses CONFIG_UHID=y because CONFIG_BT_HIDP is unset in phoenix/7.2-15)
    userspace_hid = (
        cp_input.get("General", "UserspaceHID", fallback="true").strip().lower()
    )
    if userspace_hid == "false":
        errors.append(
            "BlueZ input.conf sets UserspaceHID=false, requiring kernel CONFIG_BT_HIDP (unset in phoenix/7.2-15)"
        )

    classic_bonded = (
        cp_input.get("General", "ClassicBondedOnly", fallback="true").strip().lower()
    )
    if classic_bonded == "false":
        errors.append("BlueZ input.conf disables ClassicBondedOnly security policy")

    return {
        "passed": len(errors) == 0,
        "privacy": privacy,
        "fast_connectable": cp_main.get(
            "General", "FastConnectable", fallback=""
        ).strip(),
        "multi_profile": cp_main.get("General", "MultiProfile", fallback="").strip(),
        "kernel_experimental": cp_main.get(
            "General", "KernelExperimental", fallback=""
        ).strip(),
        "userspace_hid_effective": userspace_hid,
        "errors": errors,
    }


def _parse_systemd_link(text: str) -> tuple[dict[str, str], dict[str, str]]:
    match_sec: dict[str, str] = {}
    link_sec: dict[str, str] = {}
    cur: str | None = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            cur = line[1:-1].strip()
            continue
        if "=" not in line or cur is None:
            continue
        k, v = line.split("=", 1)
        if cur == "Match":
            match_sec[k.strip()] = v.strip()
        elif cur == "Link":
            link_sec[k.strip()] = v.strip()
    return match_sec, link_sec


def _link_matches_pico4_wlan0(match_sec: dict[str, str]) -> bool:
    """Evaluate ``systemd.link(5)`` ``[Match]`` for kernel-created ``wlan0`` (``Type=wlan``)."""
    if not match_sec:
        return True
    for k, v in match_sec.items():
        if k == "OriginalName":
            patterns = v.split()
            if not any(
                re.fullmatch(re.escape(p).replace(r"\*", ".*"), "wlan0")
                for p in patterns
            ):
                return False
        elif k == "Type":
            if "wlan" not in v.split():
                return False
        elif k == "Driver":
            if "ath11k_pci" not in v.split():
                return False
        else:
            return False
    return True


def validate_link_policy(link_files: dict[str, str]) -> dict[str, Any]:
    """Evaluate ``systemd.link(5)`` first-match alphanumeric precedence for PICO 4 ``wlan0``."""
    _, _, _, _, target_safety, _, _, _ = _import_sibling_apis()
    errors: list[str] = []
    for name, content in sorted(link_files.items()):
        errors.extend(
            target_safety.scan_file_content_safety(
                f"usr/lib/systemd/network/{name}", content.encode("utf-8")
            )
        )

    winner_name: str | None = None
    winner_link: dict[str, str] = {}
    for name in sorted(link_files):
        match_sec, link_sec = _parse_systemd_link(link_files[name])
        if _link_matches_pico4_wlan0(match_sec):
            winner_name = name
            winner_link = link_sec
            break

    if winner_name is None:
        errors.append(
            "No systemd .link file matched kernel interface OriginalName=wlan0"
        )
    else:
        if winner_name != "10-pico4-wlan.link":
            errors.append(
                f"Expected '10-pico4-wlan.link' to match wlan0 first, but {winner_name!r} won precedence"
            )
        name_policy = winner_link.get("NamePolicy")
        if name_policy is None or name_policy != "":
            errors.append(
                f"{winner_name}: expected empty 'NamePolicy=' to keep wlan0 instead of wlp1s0, got {name_policy!r}"
            )
        mac_policy = winner_link.get("MACAddressPolicy")
        if mac_policy != "none":
            errors.append(
                f"{winner_name}: expected 'MACAddressPolicy=none' to preserve persist MAC, got {mac_policy!r}"
            )

    return {
        "passed": len(errors) == 0,
        "evaluated_order": sorted(link_files),
        "winning_file": winner_name,
        "winning_link": winner_link,
        "errors": errors,
    }
