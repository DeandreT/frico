#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline PICO 4 (QCA6390) SteamOS network compatibility checker and isolated NM runner.

Reuses read-only APIs and pinned manifests from sibling Frico modules
(``frico_system``, ``frico_target``, ``frico_board``, ``frico_native``,
``steamframe``, and ``xr``) plus ``system/network/network_pins.json`` (the
minimal 19-package FOSS delta) without duplicating existing pins.

Strictly offline: performs zero network downloads, zero daemon startup, zero
host ``/etc`` or D-Bus access, zero device access, and zero credential handling.
"""

from __future__ import annotations

import argparse
import configparser
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from typing import Any, Callable, Sequence


NETWORK_DIR = Path(__file__).resolve().parent
REPO_ROOT = NETWORK_DIR.parents[1]
NETWORK_PINS_FILE = NETWORK_DIR / "network_pins.json"
DROPIN_REL_PATH = "etc/NetworkManager/conf.d/45-frico-pico4-wifi-backend.conf"
DROPIN_FILE = NETWORK_DIR / "overlay" / DROPIN_REL_PATH
DEFAULT_QEMU_CPU = "cortex-a76"

_CONFIG_PKG_FILENAMES: frozenset[str] = frozenset(
    {
        "pico4-base-2026.12.4-1-any.pkg.tar.zst",
        "networkmanager-1.52.1-1.1-aarch64.pkg.tar.zst",
        "steamos-customizations-deckard-20260823.1-2-any.pkg.tar.zst",
        "iwd-3.10-1-aarch64.pkg.tar.zst",
        "bluez-5.79-1.3-aarch64.pkg.tar.zst",
        "systemd-257.7-2.2-aarch64.pkg.tar.zst",
    }
)

# Verified additional FOSS SPDX-exception / Arch legacy license tokens used by the
# pinned Holo Core / Steam Frame packages (in addition to frico_system's allowlist).
_ADDITIONAL_VETTED_FOSS_LICENSES: frozenset[str] = frozenset(
    {
        "BSD-3-Clause WITH PCRE2-exception",
        "BSD-4-Clause-UC",
        "GFDL-1.3-or-later",
        "GPL-2.0-or-later WITH Linux-syscall-note",
        "GPL-3.0-with-GCC-exception",
        "LGPLv2+",
        "LicenseRef-PublicDomain",
    }
)

# Required QCA6390 kernel Kconfig symbols for Wi-Fi 6 (ath11k_pci), BT 5.1 (hci_qca),
# PMU power sequencing, userspace HID, and iwd WPA2-PSK/WPA3-SAE crypto.
REQUIRED_QCA6390_KCONFIGS: tuple[str, ...] = (
    "CONFIG_ATH11K",
    "CONFIG_ATH11K_PCI",
    "CONFIG_MHI_BUS",
    "CONFIG_QRTR",
    "CONFIG_QRTR_MHI",
    "CONFIG_QCOM_QMI_HELPERS",
    "CONFIG_PCIE_QCOM",
    "CONFIG_PHY_QCOM_QMP_PCIE",
    "CONFIG_PCI_PWRCTRL",
    "CONFIG_PCI_PWRCTRL_PWRSEQ",
    "CONFIG_POWER_SEQUENCING",
    "CONFIG_POWER_SEQUENCING_QCOM_WCN",
    "CONFIG_CFG80211",
    "CONFIG_MAC80211",
    "CONFIG_RFKILL",
    "CONFIG_FW_LOADER",
    "CONFIG_BT",
    "CONFIG_BT_BREDR",
    "CONFIG_BT_LE",
    "CONFIG_BT_HCIUART",
    "CONFIG_BT_HCIUART_H4",
    "CONFIG_BT_HCIUART_SERDEV",
    "CONFIG_BT_HCIUART_QCA",
    "CONFIG_BT_QCA",
    "CONFIG_SERIAL_DEV_BUS",
    "CONFIG_SERIAL_QCOM_GENI",
    "CONFIG_UHID",
    "CONFIG_CRYPTO_USER_API",
    "CONFIG_CRYPTO_USER_API_HASH",
    "CONFIG_CRYPTO_USER_API_SKCIPHER",
    "CONFIG_CRYPTO_AES",
    "CONFIG_CRYPTO_CMAC",
    "CONFIG_CRYPTO_HMAC",
    "CONFIG_CRYPTO_SHA256",
    "CONFIG_CRYPTO_ECDH",
)

OPTIONAL_NOTABLE_KCONFIGS: dict[str, str] = {
    "CONFIG_KEY_DH_OPERATIONS": "iwd WPS / Diffie-Hellman (not required for WPA2-PSK or WPA3-SAE)",
    "CONFIG_PKCS8_PRIVATE_KEY_PARSER": "iwd WPA-Enterprise TLS private keys (referenced by iwd's pkcs8.conf)",
    "CONFIG_CRYPTO_USER": "referenced by bluez's /usr/lib/modules-load.d/bluez.conf",
    "CONFIG_BT_HIDP": "classic kernel HIDP (BlueZ 5.79 defaults to UserspaceHID=true via CONFIG_UHID)",
    "CONFIG_BT_BNEP": "Bluetooth PAN networking",
    "CONFIG_CFG80211_WEXT": "legacy wireless extensions ioctls (nl80211 is active)",
}

# Only read-only, non-daemon NetworkManager CLI flags are ever permitted in the sandbox.
_ALLOWED_NM_FLAGS: frozenset[str] = frozenset(
    {
        "--print-config",
        "--version",
        "-V",
        "--help",
        "--log-level=WARN",
        "--log-level=ERR",
        "--log-level=OFF",
    }
)

_MAX_PKG_BYTES = 64 * 1024 * 1024
_MAX_UNCOMPRESSED_STREAM_BYTES = 256 * 1024 * 1024


class NetworkCompatError(RuntimeError):
    """Raised when an offline network compatibility check or sandbox invocation fails."""


def _import_sibling_apis() -> tuple[Any, Any, Any, Any, Any, Any, Any, Any]:
    """Import sibling Frico modules read-only without copying or duplicating them."""
    for rel in ("system/src", "target/src", "board", "native/src"):
        p = str(REPO_ROOT / rel)
        if p not in sys.path:
            sys.path.insert(0, p)
    import frico_system.contract as sys_contract  # type: ignore[import-not-found]
    import frico_system.integrity as sys_integrity  # type: ignore[import-not-found]
    import frico_system.vfs as sys_vfs  # type: ignore[import-not-found]
    import frico_target.catalog as target_catalog  # type: ignore[import-not-found]
    import frico_target.safety as target_safety  # type: ignore[import-not-found]
    import frico_board.fdt as board_fdt  # type: ignore[import-not-found]
    import frico_board.kconfig as board_kconfig  # type: ignore[import-not-found]
    import frico_native.pins as native_pins  # type: ignore[import-not-found]

    return (
        sys_contract,
        sys_integrity,
        sys_vfs,
        target_catalog,
        target_safety,
        board_fdt,
        board_kconfig,
        native_pins,
    )


def _resolve_reused_sibling_pins(manifest: dict[str, Any]) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
    """Resolve reused package and kernel/DTB pins read-only from existing sibling manifests."""
    _, _, _, target_catalog, _, _, _, native_pins = _import_sibling_apis()
    reused = manifest.get("reused_sources", {})
    reused_pkgs: dict[str, dict[str, Any]] = {}
    reused_kernel: dict[str, dict[str, Any]] = {}

    for key in ("steamframe_systemd_manifest", "xr_driver_closure_manifest", "xr_monado_basalt_delta_manifest"):
        spec = reused.get(key, {})
        rel = spec.get("path")
        if not rel:
            continue
        raw = json.loads((REPO_ROOT / rel).read_text(encoding="utf-8"))
        by_fn = {p["filename"]: p for p in raw.get("packages", []) if "filename" in p}
        for fn in spec.get("packages", []):
            if fn not in by_fn:
                raise NetworkCompatError(f"Reused package {fn!r} missing from sibling manifest {rel}")
            entry = by_fn[fn]
            reused_pkgs[fn] = {
                "pkgname": entry.get("name") or entry.get("pkgname", ""),
                "version": entry.get("version", ""),
                "filename": fn,
                "url": entry.get("url", ""),
                "sha256": entry["sha256"],
                "size_bytes": entry.get("size") or entry.get("size_bytes"),
                "licenses": entry.get("license") or entry.get("licenses", []),
                "source_manifest": rel,
            }

    target_spec = reused.get("target_catalog", {})
    by_target_fn = {sel.filename: sel for sel in target_catalog.CURATED_PACKAGES}
    for fn in target_spec.get("packages", []):
        if fn not in by_target_fn:
            raise NetworkCompatError(f"Reused package {fn!r} missing from target catalog")
        sel = by_target_fn[fn]
        reused_pkgs[fn] = {
            "pkgname": sel.pkgname,
            "filename": sel.filename,
            "url": sel.origin_url,
            "sha256": sel.sha256,
            "licenses": [sel.upstream_license],
            "source_manifest": target_spec["path"],
        }

    native_spec = reused.get("native_kernel_pins", {})
    kf_by_name = native_pins.KERNEL_PIN.by_canonical_name()
    for fname in native_spec.get("files", []):
        if fname not in kf_by_name:
            raise NetworkCompatError(f"Reused kernel file {fname!r} missing from native pins")
        kf = kf_by_name[fname]
        reused_kernel[fname] = {
            "canonical_name": kf.canonical_name,
            "accepted_input_names": list(kf.accepted_input_names),
            "sha256": kf.sha256,
            "size_bytes": kf.expected_size,
            "url": kf.url,
            "license": kf.upstream_license,
            "source_manifest": native_spec["path"],
        }

    return reused_pkgs, reused_kernel


def load_network_pin_manifest(manifest_path: Path = NETWORK_PINS_FILE) -> dict[str, Any]:
    """Public read-only API returning the minimal delta pins plus resolved sibling pins."""
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    reused_pkgs, reused_kernel = _resolve_reused_sibling_pins(manifest)

    delta_pkgs: dict[str, dict[str, Any]] = {}
    for entry in manifest.get("network_packages", []):
        fn = entry["filename"]
        if fn in reused_pkgs:
            raise NetworkCompatError(f"Duplicate pin {fn!r} in network_pins.json already reused from sibling")
        delta_pkgs[fn] = dict(entry)

    all_pkgs: dict[str, dict[str, Any]] = {}
    all_pkgs.update(reused_pkgs)
    all_pkgs.update(delta_pkgs)

    return {
        "manifest": manifest,
        "delta_packages": delta_pkgs,
        "reused_packages": reused_pkgs,
        "all_packages": all_pkgs,
        "kernel_files": reused_kernel,
        "packages_lock": dict(manifest["packages_lock"]),
        "network_contract": dict(manifest["network_contract"]),
    }


def _load_default_pin_tables() -> tuple[dict[str, Any], dict[str, str], dict[str, str]]:
    resolved = load_network_pin_manifest()
    lock = resolved["packages_lock"]
    contract = resolved["network_contract"]
    kfiles = resolved["kernel_files"]
    _, _, _, target_catalog, _, _, _, native_pins = _import_sibling_apis()

    upstream_pins: dict[str, Any] = {
        "overpressure_packages_tag": lock["tag"],
        "overpressure_packages_commit": lock["commit"],
        "packages_lock_sha256": lock["sha256"],
        "overpressure_sha256sums_sha256": target_catalog.UPSTREAM_PIN["sha256sums_sha256"],
        "kernel_release_tag": native_pins.KERNEL_PIN.tag,
        "kernel_commit": native_pins.KERNEL_PIN.commit,
        "kernel_config_sha256": kfiles["config"]["sha256"],
        "dtb_sha256": kfiles["sm8250-pico4-phoenix.dtb"]["sha256"],
        "expected_nm_version": contract["expected_nm_version"],
    }
    cfg_pins = {
        fn: rec["sha256"]
        for fn, rec in resolved["all_packages"].items()
        if fn in _CONFIG_PKG_FILENAMES
    }
    rt_pins = {
        fn: rec["sha256"]
        for fn, rec in resolved["all_packages"].items()
        if fn not in _CONFIG_PKG_FILENAMES
    }
    return upstream_pins, cfg_pins, rt_pins


UPSTREAM_PINS, PINNED_CONFIG_PACKAGES, PINNED_NM_RUNTIME_PACKAGES = _load_default_pin_tables()
_MIT_KRB5_PINNED_SHA256 = PINNED_NM_RUNTIME_PACKAGES["krb5-1.21.3-2-aarch64.pkg.tar.zst"]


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


@dataclass(frozen=True)
class NmSandboxResult:
    """Result of executing ARM64 ``NetworkManager`` offline in an isolated ``bwrap`` sandbox."""

    returncode: int
    stdout: str
    stderr: str
    argv_inside_sandbox: tuple[str, ...]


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
    elif require_iwd:
        if backend_val != "iwd" or backend_src != "active":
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
        errors.append(f"[main] auth-polkit={polkit_val!r} weakens NetworkManager authorization controls")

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
            if tok in ("interface-name:wlan0", "interface-name:wlan*", "type:wifi", "*"):
                errors.append(
                    f"[keyfile] unmanaged-devices={unmanaged!r} would prevent NetworkManager from managing PICO 4 wlan0"
                )

    return errors


def validate_iwd_config(text: str) -> list[str]:
    """Validate ``/etc/iwd/main.conf`` for QCA6390 ``ath11k_pci`` quirk and safety."""
    _, _, _, _, target_safety, _, _, _ = _import_sibling_apis()
    errors: list[str] = []
    errors.extend(target_safety.scan_file_content_safety("etc/iwd/main.conf", text.encode("utf-8")))

    cp = configparser.ConfigParser(interpolation=None)
    cp.optionxform = str
    try:
        cp.read_string(text)
    except configparser.Error as exc:
        return [f"Malformed /etc/iwd/main.conf: {exc}"]

    if cp.has_option("General", "UseDefaultInterface"):
        errors.append("Deprecated [General] UseDefaultInterface set; use [DriverQuirks] DefaultInterface=ath11k_pci")
    if cp.get("General", "EnableNetworkConfiguration", fallback="").strip().lower() in ("true", "1", "yes"):
        errors.append("[General] EnableNetworkConfiguration=true conflicts with NetworkManager IP/DHCP ownership")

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

    cp_main = configparser.ConfigParser(interpolation=None)
    cp_main.optionxform = str
    try:
        cp_main.read_string(main_conf)
    except configparser.Error as exc:
        errors.append(f"Malformed /etc/bluetooth/main.conf: {exc}")

    cp_input = configparser.ConfigParser(interpolation=None)
    cp_input.optionxform = str
    try:
        cp_input.read_string(input_conf)
    except configparser.Error as exc:
        errors.append(f"Malformed /etc/bluetooth/input.conf: {exc}")

    privacy = cp_main.get("General", "Privacy", fallback="").strip()
    if privacy not in ("device", "network", "on", "limited-device", "limited-network"):
        errors.append(f"BlueZ [General] Privacy={privacy!r} is disabled or missing")

    # BlueZ 5.79 defaults UserspaceHID=true (uses CONFIG_UHID=y because CONFIG_BT_HIDP is unset in phoenix/7.2-15)
    userspace_hid = cp_input.get("General", "UserspaceHID", fallback="true").strip().lower()
    if userspace_hid == "false":
        errors.append(
            "BlueZ input.conf sets UserspaceHID=false, requiring kernel CONFIG_BT_HIDP (unset in phoenix/7.2-15)"
        )

    classic_bonded = cp_input.get("General", "ClassicBondedOnly", fallback="true").strip().lower()
    if classic_bonded == "false":
        errors.append("BlueZ input.conf disables ClassicBondedOnly security policy")

    return {
        "passed": len(errors) == 0,
        "privacy": privacy,
        "fast_connectable": cp_main.get("General", "FastConnectable", fallback="").strip(),
        "multi_profile": cp_main.get("General", "MultiProfile", fallback="").strip(),
        "kernel_experimental": cp_main.get("General", "KernelExperimental", fallback="").strip(),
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
            if not any(re.fullmatch(re.escape(p).replace(r"\*", ".*"), "wlan0") for p in patterns):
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
            target_safety.scan_file_content_safety(f"usr/lib/systemd/network/{name}", content.encode("utf-8"))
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
        errors.append("No systemd .link file matched kernel interface OriginalName=wlan0")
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


def validate_kernel_and_dtb_qca6390(
    config_path: Path,
    dtb_path: Path,
    *,
    verify_pins: bool = True,
) -> dict[str, Any]:
    """Audit ``phoenix/7.2-15`` kernel ``.config`` and ``sm8250-pico4-phoenix.dtb`` for QCA6390."""
    _, sys_integrity, _, _, _, board_fdt, board_kconfig, _ = _import_sibling_apis()
    errors: list[str] = []

    if verify_pins:
        sys_integrity.verify_file_sha256(
            config_path,
            UPSTREAM_PINS["kernel_config_sha256"],
            max_bytes=8 * 1024 * 1024,
            label="phoenix/7.2-15 kernel config",
        )
        sys_integrity.verify_file_sha256(
            dtb_path,
            UPSTREAM_PINS["dtb_sha256"],
            max_bytes=4 * 1024 * 1024,
            label="sm8250-pico4-phoenix.dtb",
        )

    kcfg = board_kconfig.load_kconfig(config_path)
    kconfig_states: dict[str, str] = {}
    for sym in REQUIRED_QCA6390_KCONFIGS:
        val = kcfg.get(sym)
        kconfig_states[sym] = val if val is not None else "unset"
        if val not in ("y", "m"):
            errors.append(f"Required QCA6390 Kconfig {sym} is not enabled (state={val!r})")

    optional_states: dict[str, dict[str, str]] = {}
    for sym, note in OPTIONAL_NOTABLE_KCONFIGS.items():
        val = kcfg.get(sym)
        optional_states[sym] = {"state": val if val is not None else "unset", "impact": note}

    dt = board_fdt.load_devicetree(dtb_path)
    if "pico,phoenix" not in dt.root_compatibles:
        errors.append(f"DTB root compatibles {dt.root_compatibles!r} missing 'pico,phoenix'")

    enabled_compats: dict[str, list[str]] = {}
    for node in dt.nodes:
        if not node.is_enabled:
            continue
        for c in node.compatibles:
            enabled_compats.setdefault(c, []).append(node.path)

    for req_compat in ("pci17cb,1101", "qcom,qca6390-pmu", "qcom,qca6390-bt"):
        if req_compat not in enabled_compats:
            errors.append(f"DTB missing enabled node with compatible {req_compat!r}")

    return {
        "passed": len(errors) == 0,
        "kernel_version": kcfg.kernel_version,
        "ath11k_pci_builtin": kcfg.is_builtin("CONFIG_ATH11K_PCI"),
        "hci_qca_builtin": kcfg.is_builtin("CONFIG_BT_HCIUART_QCA"),
        "rebind_required_for_rootfs_firmware": (
            kcfg.is_builtin("CONFIG_ATH11K_PCI") or kcfg.is_builtin("CONFIG_BT_HCIUART_QCA")
        ),
        "required_kconfigs": kconfig_states,
        "optional_kconfig_gaps": optional_states,
        "dtb_root_compatibles": list(dt.root_compatibles),
        "dtb_qca6390_nodes": {
            c: enabled_compats.get(c, [])
            for c in ("pci17cb,1101", "qcom,qca6390-pmu", "qcom,qca6390-bt")
        },
        "errors": errors,
    }


def audit_checked_in_dropin(dropin_path: Path = DROPIN_FILE) -> dict[str, Any]:
    """Audit Frico's checked-in NetworkManager drop-in offline without external artifacts."""
    _, sys_integrity, _, _, target_safety, _, _, _ = _import_sibling_apis()
    errors: list[str] = []

    st = os.lstat(dropin_path)
    if not stat.S_ISREG(st.st_mode):
        errors.append(f"{dropin_path} must be a regular file")
        return {"passed": False, "path": DROPIN_REL_PATH, "errors": errors}

    sha256, size_bytes = sys_integrity.sha256_file_bounded(dropin_path, max_bytes=64 * 1024)
    raw = dropin_path.read_bytes()
    text = raw.decode("utf-8")

    errors.extend(target_safety.check_path_safety(DROPIN_REL_PATH))
    errors.extend(target_safety.check_entry_mode_and_kind(DROPIN_REL_PATH, "file", st.st_mode))
    errors.extend(target_safety.scan_file_content_safety(DROPIN_REL_PATH, raw))

    cp = configparser.ConfigParser(interpolation=None)
    cp.optionxform = str
    try:
        cp.read_string(text)
    except configparser.Error as exc:
        errors.append(f"Invalid INI syntax in {DROPIN_REL_PATH}: {exc}")
    else:
        sections = cp.sections()
        if sections != ["device"]:
            errors.append(f"Expected only [device] section in {DROPIN_REL_PATH}, got {sections!r}")
        else:
            items = dict(cp.items("device"))
            if items != {"wifi.backend": "iwd"}:
                errors.append(
                    f"Expected exactly {{'wifi.backend': 'iwd'}} in {DROPIN_REL_PATH}, got {items!r}"
                )

    return {
        "passed": len(errors) == 0,
        "path": DROPIN_REL_PATH,
        "sha256": sha256,
        "size_bytes": size_bytes,
        "errors": errors,
    }


def _check_pinned_foss_license(
    pkgname: str,
    licenses: list[str],
    pkg_sha256: str,
    sys_contract: Any,
) -> None:
    if sys_contract.is_prohibited_package_name(pkgname):
        raise NetworkCompatError(f"Refusing prohibited package {pkgname!r}")
    if not licenses:
        raise NetworkCompatError(f"Package {pkgname!r} has no declared license in .PKGINFO")
    for lic in licenses:
        if sys_contract.is_allowed_foss_license(lic):
            continue
        if lic in _ADDITIONAL_VETTED_FOSS_LICENSES:
            continue
        if pkgname == "krb5" and lic == "custom" and pkg_sha256 == _MIT_KRB5_PINNED_SHA256:
            continue
        raise NetworkCompatError(
            f"Package {pkgname!r} declares unvetted license {lic!r} under strict FOSS policy"
        )


def _extract_verified_members(
    pkg_path: Path,
    expected_sha256: str,
    keep_fn: Callable[[str], bool],
    dest_root: Path,
) -> dict[str, Any]:
    """Verify SHA-256 + FOSS license and stream only allowlisted members into private scratch."""
    sys_contract, sys_integrity, sys_vfs, _, _, _, _, _ = _import_sibling_apis()
    actual_sha, comp_bytes = sys_integrity.verify_file_sha256(
        pkg_path,
        expected_sha256,
        max_bytes=_MAX_PKG_BYTES,
        label=f"package {pkg_path.name}",
    )

    budget = [0]
    raw_stream, proc, closable = sys_vfs._open_archive_stream(pkg_path)
    bounded = sys_vfs._BoundedReader(raw_stream, budget, _MAX_UNCOMPRESSED_STREAM_BYTES)
    pkginfo: dict[str, Any] | None = None
    extracted: list[str] = []
    dest_real = dest_root.resolve()

    try:
        with tarfile.open(fileobj=bounded, mode="r|") as tf:
            for member in tf:
                meta_name = member.name[2:] if member.name.startswith("./") else member.name
                if meta_name == ".PKGINFO":
                    if not member.isreg() or member.size > sys_vfs.MAX_PKGINFO_BYTES:
                        raise NetworkCompatError(f"Invalid .PKGINFO in {pkg_path.name}")
                    ef = tf.extractfile(member)
                    assert ef is not None
                    pkginfo = sys_vfs.parse_pkginfo(ef.read(sys_vfs.MAX_PKGINFO_BYTES + 1))
                    _check_pinned_foss_license(
                        pkginfo["pkgname"], pkginfo["licenses"], actual_sha, sys_contract
                    )
                    if pkginfo["arch"] not in ("aarch64", "any"):
                        raise NetworkCompatError(
                            f"Unexpected arch {pkginfo['arch']!r} in {pkg_path.name}"
                        )
                    continue
                if meta_name in sys_vfs.ARCH_PKG_META_FILES:
                    continue

                norm = sys_vfs.normalize_virtual_path(member.name)
                if not norm or not keep_fn(norm):
                    continue
                if member.isdev() or member.isfifo() or member.ischr() or member.isblk():
                    raise NetworkCompatError(f"Refusing special member /{norm} in {pkg_path.name}")

                target = (dest_real / norm).resolve() if not member.issym() else (dest_real / norm)
                if dest_real not in target.parents:
                    raise NetworkCompatError(f"Member /{norm} escapes destination root")
                target.parent.mkdir(parents=True, exist_ok=True)

                if member.issym():
                    sys_vfs.resolve_virtual_symlink(norm, member.linkname)
                    if os.path.lexists(target):
                        target.unlink()
                    os.symlink(member.linkname, target)
                    extracted.append(norm)
                elif member.isreg():
                    if member.mode & 0o6000:
                        raise NetworkCompatError(f"Refusing setuid/setgid member /{norm} in {pkg_path.name}")
                    if member.size > _MAX_PKG_BYTES:
                        raise NetworkCompatError(f"Member /{norm} exceeds size limit in {pkg_path.name}")
                    ef = tf.extractfile(member)
                    assert ef is not None
                    data = ef.read(_MAX_PKG_BYTES + 1)
                    if len(data) > _MAX_PKG_BYTES:
                        raise NetworkCompatError(f"Member /{norm} exceeded size limit while reading")
                    if os.path.lexists(target):
                        target.unlink()
                    target.write_bytes(data)
                    os.chmod(target, 0o755 if (member.mode & 0o111) else 0o644)
                    extracted.append(norm)
    finally:
        if closable is not None:
            closable.close()
        if proc is not None:
            proc.wait(timeout=30)

    if pkginfo is None:
        raise NetworkCompatError(f"Package {pkg_path.name} missing .PKGINFO")
    return {
        "filename": pkg_path.name,
        "pkgname": pkginfo["pkgname"],
        "pkgver": pkginfo["pkgver"],
        "arch": pkginfo["arch"],
        "sha256": actual_sha,
        "compressed_bytes": comp_bytes,
        "extracted_count": len(extracted),
    }


def _normalize_pkg_dirs(pkg_dirs: Path | Sequence[Path]) -> tuple[Path, ...]:
    if isinstance(pkg_dirs, Path):
        return (pkg_dirs,)
    out = tuple(Path(p) for p in pkg_dirs)
    if not out:
        raise NetworkCompatError("At least one --pkg-dir must be provided")
    return out


def _find_staged_file(pkg_dirs: Sequence[Path], candidate_names: Sequence[str]) -> Path | None:
    for d in pkg_dirs:
        for name in candidate_names:
            for cand in (d / name, d / "pkgs" / name):
                if os.path.lexists(cand):
                    return cand
    return None


def _find_staged_pkg(pkg_dirs: Sequence[Path], filename: str) -> Path:
    found = _find_staged_file(pkg_dirs, (filename,))
    if found is None:
        dirs_text = ", ".join(str(d) for d in pkg_dirs)
        raise NetworkCompatError(f"Required pinned FOSS package not found in [{dirs_text}]: {filename}")
    return found


def _resolve_host_qemu_runtime() -> tuple[Path, Path, list[tuple[str, Path]]]:
    qemu_bin = Path(shutil.which("qemu-aarch64") or "/usr/bin/qemu-aarch64")
    if not qemu_bin.is_file() or not os.access(qemu_bin, os.X_OK):
        raise NetworkCompatError("qemu-aarch64 not found on host")
    bwrap_bin = Path(shutil.which("bwrap") or "/usr/bin/bwrap")
    if not bwrap_bin.is_file() or not os.access(bwrap_bin, os.X_OK):
        raise NetworkCompatError("bwrap (bubblewrap) not found on host")

    ldd_out = subprocess.check_output(["ldd", str(qemu_bin)], text=True)
    host_ld: Path | None = None
    host_libs: list[tuple[str, Path]] = []
    seen: set[str] = set()
    for line in ldd_out.splitlines():
        m = re.search(r"(=>\s+)?(/usr/lib\S*|/lib\S*)", line)
        if not m:
            continue
        p = Path(m.group(2))
        if not p.exists():
            continue
        real = p.resolve()
        if "ld-linux-x86-64" in p.name:
            host_ld = real
        elif p.name not in seen:
            host_libs.append((p.name, real))
            seen.add(p.name)
    if host_ld is None:
        raise NetworkCompatError("Could not resolve host x86_64 dynamic loader for qemu-aarch64")
    return bwrap_bin, qemu_bin.resolve(), [(host_ld.name, host_ld), *host_libs]


def build_isolated_bwrap_cmd(
    sysroot_usr: Path,
    etc_dir: Path,
    inner_argv: list[str],
    *,
    qemu_cpu: str = DEFAULT_QEMU_CPU,
) -> list[str]:
    """Construct a hermetic, no-network, no-device, no-host-/etc ``bwrap`` command."""
    bwrap_bin, qemu_real, host_entries = _resolve_host_qemu_runtime()
    host_ld_name, host_ld_real = host_entries[0]
    host_libs = host_entries[1:]

    cmd: list[str] = [
        str(bwrap_bin),
        "--unshare-all",
        "--die-with-parent",
        "--clearenv",
        "--setenv", "LANG", "C",
        "--setenv", "PATH", "/usr/bin",
        "--tmpfs", "/",
        "--dir", "/usr",
        "--dir", "/etc",
        "--dir", "/run",
        "--dir", "/var",
        "--dir", "/var/lib",
        "--dir", "/var/lib/NetworkManager",
        "--dir", "/tmp",
        "--dir", "/opt",
        "--dir", "/opt/host-qemu",
        "--dir", "/opt/host-qemu/lib",
        "--proc", "/proc",
        "--dev", "/dev",
        "--ro-bind", str(sysroot_usr), "/usr",
        "--symlink", "usr/lib", "/lib",
        "--symlink", "usr/bin", "/bin",
        "--ro-bind", str(etc_dir), "/etc",
        "--ro-bind", str(qemu_real), "/opt/host-qemu/qemu-aarch64",
        "--ro-bind", str(host_ld_real), f"/opt/host-qemu/{host_ld_name}",
    ]
    for name, real in host_libs:
        cmd.extend(["--ro-bind", str(real), f"/opt/host-qemu/lib/{name}"])
    cmd.extend([
        f"/opt/host-qemu/{host_ld_name}",
        "--library-path", "/opt/host-qemu/lib",
        "/opt/host-qemu/qemu-aarch64",
        "-cpu", qemu_cpu,
        *inner_argv,
    ])
    return cmd


def run_isolated_nm_print_config(
    sysroot_usr: Path,
    etc_dir: Path,
    *,
    nm_args: tuple[str, ...] = ("--print-config",),
    timeout_s: int = 30,
) -> NmSandboxResult:
    """Execute pinned ARM64 ``/usr/bin/NetworkManager`` offline in a confined ``bwrap`` sandbox.

    Strictly refuses any argument outside :data:`_ALLOWED_NM_FLAGS` so daemon startup,
    D-Bus registration, device probing, or network activation can never occur.
    """
    if not nm_args:
        raise NetworkCompatError("Refusing to invoke NetworkManager with empty arguments")
    for arg in nm_args:
        if arg not in _ALLOWED_NM_FLAGS:
            raise NetworkCompatError(
                f"Refusing disallowed NetworkManager argument {arg!r}; "
                f"only offline read-only flags {sorted(_ALLOWED_NM_FLAGS)} are allowed"
            )
    if not any(a in ("--print-config", "--version", "-V", "--help") for a in nm_args):
        raise NetworkCompatError("NetworkManager invocation must include --print-config, --version, or --help")

    inner = ["/usr/bin/NetworkManager", *nm_args]
    cmd = build_isolated_bwrap_cmd(sysroot_usr, etc_dir, inner)
    proc = subprocess.run(
        cmd,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout_s,
        check=False,
    )
    return NmSandboxResult(
        returncode=proc.returncode,
        stdout=proc.stdout,
        stderr=proc.stderr,
        argv_inside_sandbox=tuple(inner),
    )


def prepare_ephemeral_nm_sandbox(
    pkg_dir: Path | Sequence[Path],
    work_dir: Path,
    *,
    lockfile_path: Path | None = None,
) -> dict[str, Any]:
    """Verify pinned FOSS packages and stage minimal ARM64 NM runtime + configs in ``work_dir``."""
    _, sys_integrity, _, target_catalog, target_safety, _, _, _ = _import_sibling_apis()
    pkg_dirs = _normalize_pkg_dirs(pkg_dir)

    pico4_sel = target_catalog.CURATED_BY_NAME["pico4-base"]
    if PINNED_CONFIG_PACKAGES.get(pico4_sel.filename) != pico4_sel.sha256:
        raise NetworkCompatError(
            f"Catalog pin mismatch for {pico4_sel.filename}: catalog={pico4_sel.sha256}"
        )

    lock_pins: dict[str, str] | None = None
    if lockfile_path is not None:
        lock_pins = sys_integrity.load_pinned_lockfile(
            lockfile_path, UPSTREAM_PINS["packages_lock_sha256"]
        )

    all_pins: dict[str, str] = {}
    all_pins.update(PINNED_CONFIG_PACKAGES)
    all_pins.update(PINNED_NM_RUNTIME_PACKAGES)
    if lock_pins is not None:
        for fn, expected in all_pins.items():
            if fn.startswith("pico4-base-"):
                continue  # overpressure-phoenix package lives in SHA256SUMS, not packages.lock
            if lock_pins.get(fn) != expected:
                raise NetworkCompatError(
                    f"Lockfile SHA-256 mismatch for {fn}: lock={lock_pins.get(fn)} pin={expected}"
                )

    sandbox_root = Path(tempfile.mkdtemp(prefix="frico-nm-sandbox-", dir=str(work_dir)))
    os.chmod(sandbox_root, 0o700)
    sysroot = sandbox_root / "sysroot"
    sysroot.mkdir(mode=0o700)
    records: list[dict[str, Any]] = []

    try:
        # 1. Minimal ARM64 shared-library closure for /usr/bin/NetworkManager
        for fn, sha in sorted(PINNED_NM_RUNTIME_PACKAGES.items()):
            rec = _extract_verified_members(
                _find_staged_pkg(pkg_dirs, fn),
                sha,
                lambda n: n.startswith("usr/lib/") and ".so" in Path(n).name,
                sysroot,
            )
            records.append(rec)

        # 2. Pinned NetworkManager binary, plugins, and package configs
        records.append(
            _extract_verified_members(
                _find_staged_pkg(pkg_dirs, "networkmanager-1.52.1-1.1-aarch64.pkg.tar.zst"),
                PINNED_CONFIG_PACKAGES["networkmanager-1.52.1-1.1-aarch64.pkg.tar.zst"],
                lambda n: n in ("usr/bin/NetworkManager", "etc/NetworkManager/NetworkManager.conf")
                or n.startswith("usr/lib/NetworkManager/"),
                sysroot,
            )
        )

        # 3. Pinned steamos-customizations-deckard NetworkManager conf.d drop-ins
        records.append(
            _extract_verified_members(
                _find_staged_pkg(pkg_dirs, "steamos-customizations-deckard-20260823.1-2-any.pkg.tar.zst"),
                PINNED_CONFIG_PACKAGES["steamos-customizations-deckard-20260823.1-2-any.pkg.tar.zst"],
                lambda n: n.startswith("usr/lib/NetworkManager/conf.d/"),
                sysroot,
            )
        )

        # 4. Pinned pico4-base curated network configs (checked via frico_target.safety)
        pico4_allow = frozenset(
            {
                "etc/NetworkManager/conf.d/50-pico4-wifi-address.conf",
                "etc/NetworkManager/conf.d/50-pico4-wifi-autoconnect.conf",
                "etc/iwd/main.conf",
                "usr/lib/systemd/network/10-pico4-wlan.link",
            }
        )
        records.append(
            _extract_verified_members(
                _find_staged_pkg(pkg_dirs, "pico4-base-2026.12.4-1-any.pkg.tar.zst"),
                PINNED_CONFIG_PACKAGES["pico4-base-2026.12.4-1-any.pkg.tar.zst"],
                lambda n: n in pico4_allow,
                sysroot,
            )
        )
        for rel in sorted(pico4_allow):
            p = sysroot / rel
            if not p.is_file():
                raise NetworkCompatError(f"Expected curated pico4-base file missing: /{rel}")
            v = target_safety.check_path_safety(rel) + target_safety.scan_file_content_safety(
                rel, p.read_bytes()
            )
            if v:
                raise NetworkCompatError(f"Safety policy violation in /{rel}: {v}")

        # 5. Pinned iwd 80-iwd.link, systemd 99-default.link, and BlueZ /etc/bluetooth configs
        records.append(
            _extract_verified_members(
                _find_staged_pkg(pkg_dirs, "iwd-3.10-1-aarch64.pkg.tar.zst"),
                PINNED_CONFIG_PACKAGES["iwd-3.10-1-aarch64.pkg.tar.zst"],
                lambda n: n == "usr/lib/systemd/network/80-iwd.link",
                sysroot,
            )
        )
        records.append(
            _extract_verified_members(
                _find_staged_pkg(pkg_dirs, "systemd-257.7-2.2-aarch64.pkg.tar.zst"),
                PINNED_CONFIG_PACKAGES["systemd-257.7-2.2-aarch64.pkg.tar.zst"],
                lambda n: n == "usr/lib/systemd/network/99-default.link",
                sysroot,
            )
        )
        records.append(
            _extract_verified_members(
                _find_staged_pkg(pkg_dirs, "bluez-5.79-1.3-aarch64.pkg.tar.zst"),
                PINNED_CONFIG_PACKAGES["bluez-5.79-1.3-aarch64.pkg.tar.zst"],
                lambda n: n in ("etc/bluetooth/main.conf", "etc/bluetooth/input.conf"),
                sysroot,
            )
        )
    except Exception:
        shutil.rmtree(sandbox_root, ignore_errors=True)
        raise

    return {
        "sandbox_root": sandbox_root,
        "sysroot": sysroot,
        "usr_dir": sysroot / "usr",
        "etc_dir": sysroot / "etc",
        "verified_packages": records,
    }


def run_staged_verification(
    pkg_dir: Path | Sequence[Path],
    work_dir: Path,
    *,
    lockfile_path: Path | None = None,
    kernel_config_path: Path | None = None,
    dtb_path: Path | None = None,
) -> dict[str, Any]:
    """Run full offline positive + negative verification against staged pinned FOSS inputs."""
    dropin_audit = audit_checked_in_dropin()
    if not dropin_audit["passed"]:
        raise NetworkCompatError(f"Checked-in drop-in audit failed: {dropin_audit['errors']}")

    pkg_dirs = _normalize_pkg_dirs(pkg_dir)
    if lockfile_path is None:
        lockfile_path = _find_staged_file(pkg_dirs, ("packages.lock",))
    if kernel_config_path is None:
        kernel_config_path = _find_staged_file(pkg_dirs, ("config", "phoenix-7.2-15.config"))
    if dtb_path is None:
        dtb_path = _find_staged_file(pkg_dirs, ("sm8250-pico4-phoenix.dtb",))

    staged = prepare_ephemeral_nm_sandbox(pkg_dirs, work_dir, lockfile_path=lockfile_path)
    sandbox_root: Path = staged["sandbox_root"]
    usr_dir: Path = staged["usr_dir"]
    base_etc: Path = staged["etc_dir"]

    try:
        # 1. Version check on real ARM64 NetworkManager
        ver_res = run_isolated_nm_print_config(usr_dir, base_etc, nm_args=("--version",))
        nm_version = ver_res.stdout.strip()
        version_ok = ver_res.returncode == 0 and nm_version == UPSTREAM_PINS["expected_nm_version"]

        # 2. Upstream AS-IS baseline (proves wifi.backend defaults to wpa_supplicant!)
        baseline_res = run_isolated_nm_print_config(usr_dir, base_etc)
        baseline_parsed = parse_nm_print_config(baseline_res.stdout)
        baseline_errors = validate_nm_effective_config(baseline_parsed, require_iwd=True)
        baseline_backend = baseline_parsed.get_effective("device", "wifi.backend")
        baseline_reproduces_gap = (
            baseline_res.returncode == 0
            and baseline_backend == ("wpa_supplicant", "default")
            and len(baseline_errors) > 0
        )

        # 3. Fixed configuration with 45-frico-pico4-wifi-backend.conf
        etc_fixed = sandbox_root / "etc_fixed"
        shutil.copytree(base_etc, etc_fixed)
        shutil.copyfile(DROPIN_FILE, etc_fixed / "NetworkManager/conf.d/45-frico-pico4-wifi-backend.conf")
        fixed_res = run_isolated_nm_print_config(usr_dir, etc_fixed)
        fixed_parsed = parse_nm_print_config(fixed_res.stdout)
        fixed_errors = validate_nm_effective_config(fixed_parsed, require_iwd=True)
        fixed_ok = fixed_res.returncode == 0 and len(fixed_errors) == 0

        # 4. Precedence check: steamos-manager runtime 99-valve-wifi-backend.conf still overrides 45-
        etc_ov99 = sandbox_root / "etc_ov99"
        shutil.copytree(etc_fixed, etc_ov99)
        (etc_ov99 / "NetworkManager/conf.d/99-valve-wifi-backend.conf").write_text(
            "[device]\nwifi.backend=wpa_supplicant\n", encoding="utf-8"
        )
        ov99_res = run_isolated_nm_print_config(usr_dir, etc_ov99)
        ov99_parsed = parse_nm_print_config(ov99_res.stdout)
        ov99_ok = ov99_res.returncode == 0 and ov99_parsed.get_effective("device", "wifi.backend") == (
            "wpa_supplicant",
            "active",
        )

        # 5. Negative: malformed INI rejected by real ARM64 NetworkManager parser
        etc_bad_ini = sandbox_root / "etc_bad_ini"
        shutil.copytree(base_etc, etc_bad_ini)
        (etc_bad_ini / "NetworkManager/conf.d/45-frico-pico4-wifi-backend.conf").write_text(
            "[device\nbroken_line_without_equals\n", encoding="utf-8"
        )
        bad_ini_res = run_isolated_nm_print_config(usr_dir, etc_bad_ini)
        bad_ini_caught = bad_ini_res.returncode != 0 and "Failed to read configuration" in bad_ini_res.stderr

        # 6. Negative: unknown wifi.backend value caught by semantic validation
        etc_bad_val = sandbox_root / "etc_bad_val"
        shutil.copytree(base_etc, etc_bad_val)
        (etc_bad_val / "NetworkManager/conf.d/45-frico-pico4-wifi-backend.conf").write_text(
            "[device]\nwifi.backend=nonexistent\n", encoding="utf-8"
        )
        bad_val_res = run_isolated_nm_print_config(usr_dir, etc_bad_val)
        bad_val_errors = validate_nm_effective_config(parse_nm_print_config(bad_val_res.stdout))
        bad_val_caught = bad_val_res.returncode == 0 and any("invalid value" in e for e in bad_val_errors)

        # 7. Negative: privacy/auth regression caught by semantic validation
        etc_priv_reg = sandbox_root / "etc_priv_reg"
        shutil.copytree(etc_fixed, etc_priv_reg)
        (etc_priv_reg / "NetworkManager/conf.d/90-bad-privacy.conf").write_text(
            "[main]\nauth-polkit=false\n[device]\nwifi.scan-rand-mac-address=no\n[connection]\nipv6.ip6-privacy=0\n",
            encoding="utf-8",
        )
        priv_res = run_isolated_nm_print_config(usr_dir, etc_priv_reg)
        priv_errors = validate_nm_effective_config(parse_nm_print_config(priv_res.stdout))
        priv_caught = len(priv_errors) >= 3

        # 8. Real pico4-base /etc/iwd/main.conf, systemd .link precedence, and BlueZ 5.79 configs
        iwd_errors = validate_iwd_config((base_etc / "iwd/main.conf").read_text(encoding="utf-8"))
        link_dir = usr_dir / "lib/systemd/network"
        link_files = {p.name: p.read_text(encoding="utf-8") for p in sorted(link_dir.glob("*.link"))}
        link_report = validate_link_policy(link_files)
        bluez_report = validate_bluez_configs(
            (base_etc / "bluetooth/main.conf").read_text(encoding="utf-8"),
            (base_etc / "bluetooth/input.conf").read_text(encoding="utf-8"),
        )

        # 9. Optional kernel config + DTB cross-check
        kernel_dtb_report: dict[str, Any] | None = None
        if kernel_config_path is not None and dtb_path is not None:
            kernel_dtb_report = validate_kernel_and_dtb_qca6390(kernel_config_path, dtb_path)

        all_passed = (
            dropin_audit["passed"]
            and version_ok
            and baseline_reproduces_gap
            and fixed_ok
            and ov99_ok
            and bad_ini_caught
            and bad_val_caught
            and priv_caught
            and len(iwd_errors) == 0
            and link_report["passed"]
            and bluez_report["passed"]
            and (kernel_dtb_report is None or kernel_dtb_report["passed"])
        )

        return {
            "passed": all_passed,
            "upstream_pins": UPSTREAM_PINS,
            "verified_package_count": len(staged["verified_packages"]),
            "dropin_audit": dropin_audit,
            "nm_version": {"observed": nm_version, "passed": version_ok},
            "baseline_upstream_as_is": {
                "returncode": baseline_res.returncode,
                "effective_wifi_backend": list(baseline_backend),
                "reproduces_wpa_supplicant_gap": baseline_reproduces_gap,
                "validation_errors": baseline_errors,
            },
            "fixed_with_frico_dropin": {
                "returncode": fixed_res.returncode,
                "passed": fixed_ok,
                "loaded_files": list(fixed_parsed.header_files),
                "effective": {
                    "wifi.backend": list(fixed_parsed.get_effective("device", "wifi.backend")),
                    "wifi.iwd.autoconnect": list(fixed_parsed.get_effective("device", "wifi.iwd.autoconnect")),
                    "wifi.cloned-mac-address": list(
                        fixed_parsed.get_effective("connection", "wifi.cloned-mac-address")
                    ),
                    "ipv6.ip6-privacy": list(fixed_parsed.get_effective("connection", "ipv6.ip6-privacy")),
                    "wifi.powersave": list(fixed_parsed.get_effective("connection", "wifi.powersave")),
                    "dns": list(fixed_parsed.get_effective("main", "dns")),
                    "iwd-config-path": list(fixed_parsed.get_effective("main", "iwd-config-path")),
                    "auth-polkit": list(fixed_parsed.get_effective("main", "auth-polkit")),
                    "unmanaged-devices": list(fixed_parsed.get_effective("keyfile", "unmanaged-devices")),
                },
                "validation_errors": fixed_errors,
            },
            "negative_and_precedence_checks": {
                "override_99_valve_works": ov99_ok,
                "malformed_ini_rejected_by_nm": {
                    "passed": bad_ini_caught,
                    "returncode": bad_ini_res.returncode,
                    "stderr": bad_ini_res.stderr.strip(),
                },
                "invalid_backend_caught": bad_val_caught,
                "privacy_and_polkit_regressions_caught": priv_caught,
            },
            "iwd_main_conf": {"passed": len(iwd_errors) == 0, "errors": iwd_errors},
            "systemd_link_policy": link_report,
            "bluez_configs": bluez_report,
            "kernel_and_dtb": kernel_dtb_report,
        }
    finally:
        shutil.rmtree(sandbox_root, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Offline PICO 4 (QCA6390) SteamOS NetworkManager/iwd/BT compatibility checker."
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_drop = sub.add_parser("audit-dropin", help="Audit Frico's checked-in NM drop-in offline.")
    p_drop.add_argument("--format", choices=("text", "json"), default="text")

    p_man = sub.add_parser(
        "print-manifest",
        help="Print the minimal missing FOSS delta manifest (system/network/network_pins.json) and reused sibling refs.",
    )
    p_man.add_argument("--format", choices=("text", "json"), default="json")

    p_ver = sub.add_parser(
        "verify-staged",
        help="Run real ARM64 NetworkManager --print-config in an isolated bwrap+qemu sandbox against staged FOSS packages.",
    )
    p_ver.add_argument(
        "--pkg-dir",
        type=Path,
        action="append",
        required=True,
        help="Directory holding staged pinned FOSS .pkg.tar.zst files (repeatable for read-only shared + delta dirs).",
    )
    p_ver.add_argument("--lockfile", type=Path, default=None, help="Optional pinned packages.lock to cross-verify.")
    p_ver.add_argument("--kernel-config", type=Path, default=None, help="Optional pinned phoenix/7.2-15 kernel config.")
    p_ver.add_argument("--dtb", type=Path, default=None, help="Optional pinned sm8250-pico4-phoenix.dtb.")
    p_ver.add_argument("--work-dir", type=Path, default=None, help="Private scratch parent directory (default: system temp).")
    p_ver.add_argument("--format", choices=("text", "json"), default="text")

    args = parser.parse_args(argv)

    if args.cmd == "audit-dropin":
        report = audit_checked_in_dropin()
        if args.format == "json":
            print(json.dumps(report, indent=2, sort_keys=True))
        else:
            status = "PASS" if report["passed"] else "FAIL"
            print(f"[{status}] /{report['path']} ({report['size_bytes']} B, sha256={report['sha256']})")
            for err in report["errors"]:
                print(f"  ERROR: {err}")
        return 0 if report["passed"] else 1

    if args.cmd == "print-manifest":
        resolved = load_network_pin_manifest()
        if args.format == "json":
            print(json.dumps(resolved["manifest"], indent=2))
        else:
            delta = resolved["delta_packages"]
            reused = resolved["reused_packages"]
            total_b = sum(int(p["size_bytes"]) for p in delta.values())
            print(
                f"Delta FOSS packages: {len(delta)} ({total_b / (1024 * 1024):.2f} MiB), "
                f"Reused sibling packages: {len(reused)}, "
                f"Kernel/DTB files reused from native/pins.py: {len(resolved['kernel_files'])}"
            )
            for fn, rec in sorted(delta.items()):
                print(f"  {fn} ({rec['size_bytes']} B) {rec['sha256']} {rec['url']}")
        return 0

    work_dir = args.work_dir if args.work_dir is not None else Path(tempfile.gettempdir())
    report = run_staged_verification(
        args.pkg_dir,
        work_dir,
        lockfile_path=args.lockfile,
        kernel_config_path=args.kernel_config,
        dtb_path=args.dtb,
    )
    if args.format == "json":
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        status = "PASS" if report["passed"] else "FAIL"
        print(f"[{status}] Offline PICO 4 QCA6390 NetworkManager {report['nm_version']['observed']} verification")
        print(
            "  Baseline (upstream AS-IS): wifi.backend="
            f"{report['baseline_upstream_as_is']['effective_wifi_backend']} "
            f"(gap reproduced={report['baseline_upstream_as_is']['reproduces_wpa_supplicant_gap']})"
        )
        eff = report["fixed_with_frico_dropin"]["effective"]
        print(
            "  With 45-frico-pico4-wifi-backend.conf: "
            f"wifi.backend={eff['wifi.backend']}, "
            f"wifi.iwd.autoconnect={eff['wifi.iwd.autoconnect']}, "
            f"wifi.cloned-mac-address={eff['wifi.cloned-mac-address']}, "
            f"ipv6.ip6-privacy={eff['ipv6.ip6-privacy']}, "
            f"wifi.powersave={eff['wifi.powersave']}"
        )
        print(
            "  Link policy winner: "
            f"{report['systemd_link_policy']['winning_file']} "
            f"(passed={report['systemd_link_policy']['passed']})"
        )
        print(
            f"  iwd main.conf: passed={report['iwd_main_conf']['passed']}, "
            f"bluez configs: passed={report['bluez_configs']['passed']}"
        )
        if report["kernel_and_dtb"] is not None:
            kd = report["kernel_and_dtb"]
            print(
                f"  Kernel & DTB ({kd['kernel_version']}): passed={kd['passed']}, "
                f"ath11k_pci_builtin={kd['ath11k_pci_builtin']}, "
                f"hci_qca_builtin={kd['hci_qca_builtin']}"
            )
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
