# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Resolve network trust pins from existing Frico catalogs."""

from __future__ import annotations

import json
from pathlib import Path
import sys
from typing import Any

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


class NetworkCompatError(RuntimeError):
    """Raised when an offline network compatibility check or sandbox invocation fails."""


def _import_sibling_apis() -> tuple[Any, Any, Any, Any, Any, Any, Any, Any]:
    """Import sibling Frico modules read-only without copying or duplicating them."""
    for rel in ("system/src", "target/src", "board", "native/src"):
        p = str(REPO_ROOT / rel)
        if p not in sys.path:
            sys.path.insert(0, p)
    import frico_board.fdt as board_fdt
    import frico_board.kconfig as board_kconfig
    import frico_native.pins as native_pins
    import frico_target.catalog as target_catalog
    import frico_target.safety as target_safety

    import frico_system.contract as sys_contract
    import frico_system.integrity as sys_integrity
    import frico_system.vfs as sys_vfs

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


def _resolve_reused_sibling_pins(
    manifest: dict[str, Any],
) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
    """Resolve reused package and kernel/DTB pins read-only from existing sibling manifests."""
    _, _, _, target_catalog, _, _, _, native_pins = _import_sibling_apis()
    reused = manifest.get("reused_sources", {})
    reused_pkgs: dict[str, dict[str, Any]] = {}
    reused_kernel: dict[str, dict[str, Any]] = {}

    for key in (
        "steamframe_systemd_manifest",
        "xr_driver_closure_manifest",
        "xr_monado_basalt_delta_manifest",
    ):
        spec = reused.get(key, {})
        rel = spec.get("path")
        if not rel:
            continue
        raw = json.loads((REPO_ROOT / rel).read_text(encoding="utf-8"))
        by_fn = {p["filename"]: p for p in raw.get("packages", []) if "filename" in p}
        for fn in spec.get("packages", []):
            if fn not in by_fn:
                raise NetworkCompatError(
                    f"Reused package {fn!r} missing from sibling manifest {rel}"
                )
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
            raise NetworkCompatError(
                f"Reused package {fn!r} missing from target catalog"
            )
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
            raise NetworkCompatError(
                f"Reused kernel file {fname!r} missing from native pins"
            )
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


def load_network_pin_manifest(
    manifest_path: Path = NETWORK_PINS_FILE,
) -> dict[str, Any]:
    """Public read-only API returning the minimal delta pins plus resolved sibling pins."""
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    reused_pkgs, reused_kernel = _resolve_reused_sibling_pins(manifest)

    delta_pkgs: dict[str, dict[str, Any]] = {}
    for entry in manifest.get("network_packages", []):
        fn = entry["filename"]
        if fn in reused_pkgs:
            raise NetworkCompatError(
                f"Duplicate pin {fn!r} in network_pins.json already reused from sibling"
            )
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
        "overpressure_sha256sums_sha256": target_catalog.UPSTREAM_PIN[
            "sha256sums_sha256"
        ],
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


UPSTREAM_PINS, PINNED_CONFIG_PACKAGES, PINNED_NM_RUNTIME_PACKAGES = (
    _load_default_pin_tables()
)
_MIT_KRB5_PINNED_SHA256 = PINNED_NM_RUNTIME_PACKAGES[
    "krb5-1.21.3-2-aarch64.pkg.tar.zst"
]
