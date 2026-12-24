# SPDX-License-Identifier: MIT
"""Offline unit & CLI tests for Frico root developer entry points (tools/frico_dev.py & Makefile)."""

from __future__ import annotations

import contextlib
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
from unittest import mock


REPO_ROOT = Path(__file__).resolve().parent.parent
TOOL_PATH = REPO_ROOT / "tools" / "frico_dev.py"


def _load_dev_module():
    spec = importlib.util.spec_from_file_location("frico_dev_under_test", TOOL_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


frico_dev = _load_dev_module()


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_fake_repo(
    root: Path,
    *,
    base_url: str,
    kernel_bytes: bytes,
    pkg_bytes: bytes,
    xr_bytes: bytes,
    sys_bytes: bytes,
    systemd_bytes: bytes | None = None,
    target_bytes: bytes | None = None,
    sums_bytes: bytes | None = None,
    vk_loader_bytes: bytes | None = None,
    dtb_bytes: bytes | None = None,
    kcfg_bytes: bytes | None = None,
    kver_bytes: bytes | None = None,
    drv_extra_bytes: bytes | None = None,
    rt_extra_bytes: bytes | None = None,
    audio_bytes: bytes | None = None,
    audio_mm_bytes: bytes | None = None,
    turnip_mesa_bytes: bytes | None = None,
    turnip_disp_bytes: bytes | None = None,
    lavapipe_bytes: bytes | None = None,
    net_nm_bytes: bytes | None = None,
    net_krb5_bytes: bytes | None = None,
    net_lock_bytes: bytes | None = None,
    pico4_rt_bytes: bytes | None = None,
    gamescope_bytes: bytes | None = None,
    gamescope_svt_bytes: bytes | None = None,
    gamescope_avif_bytes: bytes | None = None,
    sys_pkg_limit: int = 65536,
) -> None:
    (root / "vm" / "manifests").mkdir(parents=True)
    (root / "system" / "recipes").mkdir(parents=True)
    (root / "system" / "audio").mkdir(parents=True)
    (root / "system" / "network").mkdir(parents=True)
    (root / "system" / "base" / "manifests").mkdir(parents=True)
    (root / "system" / "base" / "src" / "frico_system_base").mkdir(parents=True)
    (root / "system" / "gamescope" / "manifests").mkdir(parents=True)
    (root / "system" / "gamescope" / "src" / "frico_system_gamescope").mkdir(parents=True)
    (root / "steamframe" / "manifests").mkdir(parents=True)
    (root / "target" / "src" / "frico_target").mkdir(parents=True)
    (root / "native" / "src" / "frico_native").mkdir(parents=True)
    (root / "xr" / "src").mkdir(parents=True)
    (root / "xr" / "tests").mkdir(parents=True)
    (root / "xr" / "tools").mkdir(parents=True)
    (root / "xr" / "driver" / "manifests").mkdir(parents=True)
    (root / "graphics" / "manifests").mkdir(parents=True)

    systemd_payload = systemd_bytes if systemd_bytes is not None else b"SYSTEMD-BYTES-0123"
    target_payload = target_bytes if target_bytes is not None else b"TARGET-BYTES-0123"
    sums_payload = sums_bytes if sums_bytes is not None else b"deadbeef  pico4-base-test.pkg.tar.zst\n"
    vk_payload = vk_loader_bytes if vk_loader_bytes is not None else b"VULKAN-LOADER-0123"
    dtb_payload = dtb_bytes if dtb_bytes is not None else b"DTB-BYTES-0123"
    kcfg_payload = kcfg_bytes if kcfg_bytes is not None else b"CONFIG_EXT4_FS=y\n"
    kver_payload = kver_bytes if kver_bytes is not None else b"7.2.0-pico4\n"
    drv_payload = drv_extra_bytes if drv_extra_bytes is not None else b"BLAS-BYTES-0123"
    rt_payload = rt_extra_bytes if rt_extra_bytes is not None else b"LIBBSD-BYTES-0123"
    audio_payload = audio_bytes if audio_bytes is not None else b"PIPEWIRE-168-0123"
    audio_mm_payload = audio_mm_bytes if audio_mm_bytes is not None else b"PIPEWIRE-149-MISMATCH"
    turnip_mesa_payload = turnip_mesa_bytes if turnip_mesa_bytes is not None else b"TURNIP-MESA-0123"
    turnip_disp_payload = turnip_disp_bytes if turnip_disp_bytes is not None else b"LIBDISPLAY-INFO-0123"
    lavapipe_payload = lavapipe_bytes if lavapipe_bytes is not None else b"LAVAPIPE-SWRAST-0123"
    net_nm_payload = net_nm_bytes if net_nm_bytes is not None else b"NETWORKMANAGER-152-0123"
    net_krb5_payload = net_krb5_bytes if net_krb5_bytes is not None else b"KRB5-MIT-0123"
    net_lock_payload = net_lock_bytes if net_lock_bytes is not None else b"networkmanager=1.52.1-1.1\n"
    pico4_rt_payload = pico4_rt_bytes if pico4_rt_bytes is not None else b"PYTHON-313-PSF-0123"
    gamescope_payload = gamescope_bytes if gamescope_bytes is not None else b"GAMESCOPE-31628-0123"
    gamescope_svt_payload = gamescope_svt_bytes if gamescope_svt_bytes is not None else b"SVT-AV1-312-0123"
    gamescope_avif_payload = gamescope_avif_bytes if gamescope_avif_bytes is not None else b"LIBAVIF-130-0123"

    vm_manifest = {
        "schema_version": 1,
        "name": "test-manifest",
        "scope_boundaries": {
            "execution_target": "host_qemu_system_aarch64_virt",
            "pico4_hardware_booted": False,
            "steamvr_executed": False,
            "proprietary_or_eula_artifacts": False,
        },
        "kernel": {
            "id": "default-kernel",
            "filename": "default-linux",
            "url": f"{base_url}/default-linux",
            "license": "GPL-2.0-only",
            "size": len(kernel_bytes),
            "sha256": _sha256_bytes(kernel_bytes),
        },
        "alternate_kernels": {
            "phoenix-7.2-15": {
                "id": "phoenix-7.2-15",
                "filename": "phoenix-7.2-15-Image.gz",
                "url": f"{base_url}/redirect-kernel",
                "license": "GPL-2.0-only",
                "size": len(kernel_bytes),
                "sha256": _sha256_bytes(kernel_bytes),
            }
        },
        "packages": [
            {
                "name": "filesystem",
                "repo": "core",
                "arch": "any",
                "filename": "filesystem-test.pkg.tar.zst",
                "url": f"{base_url}/filesystem-test.pkg.tar.zst",
                "license": ["0BSD"],
                "size": len(pkg_bytes),
                "sha256": _sha256_bytes(pkg_bytes),
            }
        ],
        "xr_profile": {
            "packages": [
                {
                    "name": "openxr",
                    "repo": "extra",
                    "arch": "aarch64",
                    "filename": "openxr-test.pkg.tar.zst",
                    "url": f"{base_url}/openxr-test.pkg.tar.zst",
                    "license": ["Apache-2.0"],
                    "size": len(xr_bytes),
                    "sha256": _sha256_bytes(xr_bytes),
                }
            ]
        },
        "ext4_profile": {
            "packages": [
                {
                    "name": "pico4-base",
                    "repo": "overpressure",
                    "arch": "any",
                    "filename": "pico4-base-test.pkg.tar.zst",
                    "url": f"{base_url}/pico4-base-test.pkg.tar.zst",
                    "license": ["Unlicense"],
                    "size": len(sys_bytes),
                    "sha256": _sha256_bytes(sys_bytes),
                }
            ]
        },
    }
    (root / "vm" / "manifests" / "holo_core_aarch64_preview.json").write_text(
        json.dumps(vm_manifest), encoding="utf-8"
    )

    sf_manifest = {
        "schema_version": 1,
        "name": "test-steamframe-systemd",
        "scope_boundaries": {
            "proprietary_or_eula_artifacts": False,
            "steam_client_included": False,
            "firmware_or_keys_included": False,
        },
        "kernel": {
            "id": "debian-trixie-arm64-linux",
            "filename": "debian-trixie-arm64-linux",
            "url": f"{base_url}/debian-trixie-arm64-linux",
            "license": "GPL-2.0-only",
            "size": len(kernel_bytes),
            "sha256": _sha256_bytes(kernel_bytes),
        },
        "packages": [
            {
                "name": "filesystem",
                "repo": "core",
                "arch": "any",
                "filename": "filesystem-test.pkg.tar.zst",
                "url": f"{base_url}/filesystem-test.pkg.tar.zst",
                "license": ["0BSD"],
                "size": len(pkg_bytes),
                "sha256": _sha256_bytes(pkg_bytes),
            },
            {
                "name": "systemd",
                "repo": "archlinux-deckard-hotfixes-0.3.x",
                "arch": "aarch64",
                "filename": "systemd-test.pkg.tar.zst",
                "url": f"{base_url}/systemd-test.pkg.tar.zst",
                "license": ["LGPL-2.1-or-later", "GPL-2.0-or-later WITH Linux-syscall-note"],
                "size": len(systemd_payload),
                "sha256": _sha256_bytes(systemd_payload),
            },
        ],
    }
    (root / "steamframe" / "manifests" / "steamframe_systemd_257_foss.json").write_text(
        json.dumps(sf_manifest), encoding="utf-8"
    )

    catalog_py = f"""from __future__ import annotations
from dataclasses import dataclass

UPSTREAM_PIN = {{
    "release_base_url": {base_url!r},
    "sha256sums_url": {f"{base_url}/SHA256SUMS"!r},
    "sha256sums_sha256": {_sha256_bytes(sums_payload)!r},
}}

@dataclass(frozen=True)
class PackageSelection:
    pkgname: str
    filename: str
    sha256: str
    arch: str
    upstream_license: str

    @property
    def origin_url(self) -> str:
        return f"{{UPSTREAM_PIN['release_base_url']}}/{{self.filename}}"

CURATED_PACKAGES = (
    PackageSelection(
        pkgname="pico4-base",
        filename="pico4-base-test.pkg.tar.zst",
        sha256={_sha256_bytes(sys_bytes)!r},
        arch="any",
        upstream_license="Unlicense",
    ),
    PackageSelection(
        pkgname="pico4-monado",
        filename="pico4-monado-test.pkg.tar.zst",
        sha256={_sha256_bytes(target_payload)!r},
        arch="aarch64",
        upstream_license="BSL-1.0",
    ),
)
"""
    (root / "target" / "src" / "frico_target" / "catalog.py").write_text(
        catalog_py, encoding="utf-8"
    )

    xr_diag_py = f"""from __future__ import annotations
VULKAN_ICD_LOADER_DELTA_PIN = {{
    "name": "vulkan-icd-loader",
    "repo": "extra",
    "arch": "aarch64",
    "filename": "vulkan-icd-loader-test.pkg.tar.zst",
    "url": {f"{base_url}/vulkan-icd-loader-test.pkg.tar.zst"!r},
    "license": ["Apache-2.0"],
    "size": {len(vk_payload)},
    "sha256": {_sha256_bytes(vk_payload)!r},
}}
"""
    (root / "xr" / "tools" / "real_monado_openxr_diag.py").write_text(
        xr_diag_py, encoding="utf-8"
    )

    # Sentinel unfinished native/__init__.py: importing it MUST fail the test!
    (root / "native" / "src" / "frico_native" / "__init__.py").write_text(
        'raise RuntimeError("unfinished native/__init__.py must never be imported")\n',
        encoding="utf-8",
    )
    native_pins_py = f"""from __future__ import annotations
from dataclasses import dataclass

@dataclass(frozen=True)
class KernelFilePin:
    canonical_name: str
    accepted_input_names: tuple[str, ...]
    sha256: str
    expected_size: int | None
    max_bytes: int
    upstream_license: str
    role: str
    url: str

KERNEL_RELEASE_FILES = (
    KernelFilePin(
        canonical_name="Image.gz",
        accepted_input_names=("Image.gz", "phoenix-7.2-15-Image.gz"),
        sha256={_sha256_bytes(kernel_bytes)!r},
        expected_size={len(kernel_bytes)},
        max_bytes=65536,
        upstream_license="GPL-2.0-only",
        role="kernel",
        url={f"{base_url}/redirect-kernel"!r},
    ),
    KernelFilePin(
        canonical_name="sm8250-pico4-phoenix.dtb",
        accepted_input_names=("sm8250-pico4-phoenix.dtb",),
        sha256={_sha256_bytes(dtb_payload)!r},
        expected_size={len(dtb_payload)},
        max_bytes=65536,
        upstream_license="BSD-3-Clause (DTS) / GPL-2.0-only (linked dtsi)",
        role="dtb",
        url={f"{base_url}/sm8250-pico4-phoenix.dtb"!r},
    ),
    KernelFilePin(
        canonical_name="config",
        accepted_input_names=("config",),
        sha256={_sha256_bytes(kcfg_payload)!r},
        expected_size={len(kcfg_payload)},
        max_bytes=65536,
        upstream_license="GPL-2.0-only",
        role="config",
        url={f"{base_url}/config"!r},
    ),
    KernelFilePin(
        canonical_name="version",
        accepted_input_names=("version",),
        sha256={_sha256_bytes(kver_payload)!r},
        expected_size={len(kver_payload)},
        max_bytes=4096,
        upstream_license="GPL-2.0-only",
        role="version",
        url={f"{base_url}/version"!r},
    ),
)
"""
    (root / "native" / "src" / "frico_native" / "pins.py").write_text(
        native_pins_py, encoding="utf-8"
    )

    xr_drv_manifest = {
        "schema_version": 1,
        "name": "test-xr-driver",
        "scope_boundaries": {
            "proprietary_or_eula_artifacts": False,
            "steamvr_included": False,
            "firmware_or_keys_included": False,
        },
        "packages": [
            {
                "name": "blas",
                "repo": "extra",
                "arch": "aarch64",
                "filename": "blas-test.pkg.tar.zst",
                "url": f"{base_url}/blas-test.pkg.tar.zst",
                "license": ["custom"],
                "verified_spdx_license": "BSD-3-Clause",
                "size": len(drv_payload),
                "sha256": _sha256_bytes(drv_payload),
                "overpressure_lock_match": True,
            },
            {
                "name": "pico4-monado",
                "repo": "overpressure-packages-2026.12.6",
                "arch": "aarch64",
                "filename": "pico4-monado-test.pkg.tar.zst",
                "url": f"{base_url}/pico4-monado-test.pkg.tar.zst",
                "license": ["BSL-1.0"],
                "verified_spdx_license": "BSL-1.0",
                "size": len(target_payload),
                "sha256": _sha256_bytes(target_payload),
                "overpressure_lock_match": False,
            },
        ],
    }
    (root / "xr" / "driver" / "manifests" / "pico4_driver_monado_closure.json").write_text(
        json.dumps(xr_drv_manifest), encoding="utf-8"
    )

    xr_rt_manifest = {
        "schema_version": 1,
        "name": "test-xr-runtime-delta",
        "scope_boundaries": {
            "proprietary_or_eula_artifacts": False,
            "firmware_or_keys_included": False,
            "monado_service_launched": False,
            "basalt_tracking_api_called": False,
        },
        "packages": [
            {
                "name": "vulkan-icd-loader",
                "repo": "extra",
                "arch": "aarch64",
                "filename": "vulkan-icd-loader-test.pkg.tar.zst",
                "url": f"{base_url}/vulkan-icd-loader-test.pkg.tar.zst",
                "license": ["Apache-2.0"],
                "verified_spdx_license": "Apache-2.0",
                "size": len(vk_payload),
                "sha256": _sha256_bytes(vk_payload),
                "overpressure_lock_match": True,
            },
            {
                "name": "libbsd",
                "repo": "extra",
                "arch": "aarch64",
                "filename": "libbsd-test.pkg.tar.zst",
                "url": f"{base_url}/libbsd-test.pkg.tar.zst",
                "license": ["custom"],
                "verified_spdx_license": (
                    "BSD-2-Clause AND BSD-3-Clause AND ISC AND MIT AND Beerware AND LicenseRef-Public-Domain"
                ),
                "size": len(rt_payload),
                "sha256": _sha256_bytes(rt_payload),
                "overpressure_lock_match": True,
            },
        ],
    }
    (root / "xr" / "driver" / "manifests" / "pico4_monado_basalt_delta.json").write_text(
        json.dumps(xr_rt_manifest), encoding="utf-8"
    )

    audio_manifest = {
        "schema_version": 1,
        "name": "test-audio",
        "audio_packages": [
            {
                "pkgname": "libpipewire",
                "arch": "aarch64",
                "filename": "libpipewire-1:1.6.8-1.2-aarch64.pkg.tar.zst",
                "url": f"{base_url}/libpipewire-1:1.6.8-1.2-aarch64.pkg.tar.zst",
                "sha256": _sha256_bytes(audio_payload),
                "size_bytes": len(audio_payload),
                "licenses": ["MIT"],
                "overpressure_lock_match": True,
            }
        ],
        "mismatch_fixture_packages": [
            {
                "pkgname": "libpipewire",
                "arch": "aarch64",
                "filename": "libpipewire-1:1.4.9-1-aarch64.pkg.tar.zst",
                "url": f"{base_url}/libpipewire-1:1.4.9-1-aarch64.pkg.tar.zst",
                "sha256": _sha256_bytes(audio_mm_payload),
                "size_bytes": len(audio_mm_payload),
                "licenses": ["MIT"],
                "purpose": "Mismatch refusal diagnostic fixture",
            }
        ],
    }
    (root / "system" / "audio" / "audio_abi_pins.json").write_text(
        json.dumps(audio_manifest), encoding="utf-8"
    )

    sys_recipe = {
        "schema_version": 1,
        "name": "test-subset",
        "license_policy": "foss-only",
        "limits": {"max_compressed_pkg_bytes": sys_pkg_limit},
        "packages": [
            {
                "filename": "filesystem-test.pkg.tar.zst",
                "sha256": _sha256_bytes(pkg_bytes),
                "license": "0BSD",
                "origin_url": f"{base_url}/filesystem-test.pkg.tar.zst",
            },
            {
                "filename": "pico4-base-test.pkg.tar.zst",
                "sha256": _sha256_bytes(sys_bytes),
                "license": "Unlicense",
                "origin_url": f"{base_url}/pico4-base-test.pkg.tar.zst",
            },
        ],
    }
    (root / "system" / "recipes" / "pico4-foss-subset.recipe.json").write_text(
        json.dumps(sys_recipe), encoding="utf-8"
    )

    turnip_manifest = {
        "schema_version": 1,
        "license": "MIT",
        "name": "test-turnip-icd",
        "scope_boundaries": {
            "proprietary_or_eula_artifacts": False,
            "firmware_or_keys_included": False,
            "simulated_gpu_devices": False,
            "kgsl_used": False,
            "scanout_verified": False,
        },
        "primary_sources": {
            "overpressure_release_2026_12_6_sha256sums": {
                "url": f"{base_url}/SHA256SUMS",
                "sha256": _sha256_bytes(sums_payload),
            }
        },
        "fallback_compatible_turnip_reference": {
            "name": "vulkan-freedreno",
            "repo": "extra",
            "arch": "aarch64",
            "filename": "vulkan-freedreno-fallback-test.pkg.tar.zst",
            "url": f"{base_url}/vulkan-freedreno-fallback-test.pkg.tar.zst",
            "size": 16,
            "sha256": "1" * 64,
            "license": ["MIT"],
        },
        "packages": [
            {
                "name": "deckard-mesa-linux-aarch64",
                "repo": "archlinux-deckard-hotfixes-0.3.x",
                "version": "26.3.0-1",
                "arch": "aarch64",
                "filename": "deckard-mesa-test.pkg.tar.zst",
                "url": f"{base_url}/deckard-mesa-test.pkg.tar.zst",
                "size": len(turnip_mesa_payload),
                "sha256": _sha256_bytes(turnip_mesa_payload),
                "license": ["MIT", "SGI-B-2.0"],
                "pkginfo_license": ["custom"],
                "license_file": "usr/share/licenses/deckard-mesa-linux-aarch64/LICENSE",
                "overpressure_lock_match": True,
            },
            {
                "name": "overpressure-libdisplay-info",
                "repo": "overpressure-2026.12.6",
                "version": "0.1.1-1",
                "arch": "aarch64",
                "filename": "overpressure-libdisplay-info-test.pkg.tar.zst",
                "url": f"{base_url}/overpressure-libdisplay-info-test.pkg.tar.zst",
                "size": len(turnip_disp_payload),
                "sha256": _sha256_bytes(turnip_disp_payload),
                "license": ["MIT"],
                "overpressure_release_sha256sums_match": True,
            },
            {
                "name": "vulkan-icd-loader",
                "repo": "extra",
                "version": "1.4.328.1-1",
                "arch": "aarch64",
                "filename": "vulkan-icd-loader-test.pkg.tar.zst",
                "url": f"{base_url}/vulkan-icd-loader-test.pkg.tar.zst",
                "size": len(vk_payload),
                "sha256": _sha256_bytes(vk_payload),
                "license": ["Apache-2.0"],
                "overpressure_lock_match": True,
            },
        ],
    }
    (root / "graphics" / "manifests" / "steamframe_arm64_turnip.json").write_text(
        json.dumps(turnip_manifest), encoding="utf-8"
    )

    lavapipe_manifest = {
        "schema_version": 1,
        "license": "MIT",
        "name": "test-lavapipe",
        "primary_sources": {"holo_core_preview_root": base_url},
        "packages": [
            {
                "name": "vulkan-swrast",
                "repo": "extra",
                "version": "1:25.2.7-1",
                "arch": "aarch64",
                "filename": "vulkan-swrast-test.pkg.tar.zst",
                "url": f"{base_url}/vulkan-swrast-test.pkg.tar.zst",
                "license": ["MIT AND BSD-3-Clause AND SGI-B-2.0"],
                "size": len(lavapipe_payload),
                "sha256": _sha256_bytes(lavapipe_payload),
            }
        ],
    }
    (root / "graphics" / "manifests" / "holo_core_arm64_lavapipe.json").write_text(
        json.dumps(lavapipe_manifest), encoding="utf-8"
    )

    xr_service_diag_py = f"""from __future__ import annotations
import json
from pathlib import Path

def resolve_service_closure_pins(repo_root: Path) -> dict:
    lava = json.loads((repo_root / "graphics" / "manifests" / "holo_core_arm64_lavapipe.json").read_text(encoding="utf-8"))
    pkgs = [
        {{
            "name": "blas",
            "repo": "extra",
            "version": "3.12.1-2",
            "arch": "aarch64",
            "filename": "blas-test.pkg.tar.zst",
            "url": {f"{base_url}/blas-test.pkg.tar.zst"!r},
            "license": ["custom"],
            "size": {len(drv_payload)},
            "sha256": {_sha256_bytes(drv_payload)!r},
        }},
        {{
            "name": "vulkan-icd-loader",
            "repo": "extra",
            "version": "1.4.328.1-1",
            "arch": "aarch64",
            "filename": "vulkan-icd-loader-test.pkg.tar.zst",
            "url": {f"{base_url}/vulkan-icd-loader-test.pkg.tar.zst"!r},
            "license": ["Apache-2.0"],
            "size": {len(vk_payload)},
            "sha256": {_sha256_bytes(vk_payload)!r},
        }},
    ] + list(lava["packages"])
    return {{
        "schema_version": 1,
        "unique_package_count": len(pkgs),
        "total_compressed_bytes": sum(int(p["size"]) for p in pkgs),
        "packages": pkgs,
    }}
"""
    (root / "xr" / "tools" / "real_monado_service_diag.py").write_text(
        xr_service_diag_py, encoding="utf-8"
    )

    network_manifest = {
        "schema_version": 1,
        "name": "test-network-delta",
        "scope_boundaries": {
            "execution_target": "isolated_bwrap_qemu_aarch64_user",
            "network_isolated": True,
            "host_filesystem_exposed_to_target": False,
            "physical_devices": False,
            "networkmanager_daemon_launched": False,
            "iwd_or_bluez_daemon_launched": False,
            "proprietary_or_eula_artifacts": False,
            "firmware_or_keys_included": False,
        },
        "reused_sources": {
            "steamframe_systemd_manifest": {
                "path": "steamframe/manifests/steamframe_systemd_257_foss.json",
                "packages": ["systemd-test.pkg.tar.zst"],
            },
            "xr_driver_closure_manifest": {
                "path": "xr/driver/manifests/pico4_driver_monado_closure.json",
                "packages": ["blas-test.pkg.tar.zst"],
            },
            "xr_monado_basalt_delta_manifest": {
                "path": "xr/driver/manifests/pico4_monado_basalt_delta.json",
                "packages": ["libbsd-test.pkg.tar.zst"],
            },
            "target_catalog": {
                "path": "target/src/frico_target/catalog.py",
                "packages": ["pico4-base-test.pkg.tar.zst"],
            },
            "native_kernel_pins": {
                "path": "native/src/frico_native/pins.py",
                "files": ["config", "sm8250-pico4-phoenix.dtb"],
            },
        },
        "packages_lock": {
            "filename": "packages.lock",
            "url": f"{base_url}/packages.lock",
            "github_raw_url": f"{base_url}/redirect-packages-lock",
            "sha256": _sha256_bytes(net_lock_payload),
            "size_bytes": len(net_lock_payload),
            "licenses": ["Unlicense"],
            "optional_for_offline_verify": True,
        },
        "network_packages": [
            {
                "pkgname": "networkmanager",
                "version": "1.52.1-1.1",
                "arch": "aarch64",
                "filename": "networkmanager-test.pkg.tar.zst",
                "url": f"{base_url}/networkmanager-test.pkg.tar.zst",
                "sha256": _sha256_bytes(net_nm_payload),
                "size_bytes": len(net_nm_payload),
                "licenses": ["LGPL-2.1-or-later", "GPL-2.0-or-later"],
                "verified_spdx_license": "LGPL-2.1-or-later AND GPL-2.0-or-later",
                "overpressure_lock_match": True,
            },
            {
                "pkgname": "krb5",
                "version": "1.21.3-2",
                "arch": "aarch64",
                "filename": "krb5-test.pkg.tar.zst",
                "url": f"{base_url}/krb5-test.pkg.tar.zst",
                "sha256": _sha256_bytes(net_krb5_payload),
                "size_bytes": len(net_krb5_payload),
                "licenses": ["custom"],
                "verified_spdx_license": "MIT",
                "license_note": "MIT Kerberos license verified in archive",
                "overpressure_lock_match": True,
            },
        ],
    }
    (root / "system" / "network" / "network_pins.json").write_text(
        json.dumps(network_manifest), encoding="utf-8"
    )

    pico4_rt_delta = {
        "schema_version": 1,
        "license": "MIT",
        "name": "test-pico4-runtime-delta",
        "scope_boundaries": {
            "lavapipe_included": False,
            "proprietary_or_eula_artifacts": False,
            "firmware_or_keys_included": False,
            "target_overlay_included": False,
            "boot_ready": False,
            "flashable_image": False,
        },
        "packages": [
            {
                "name": "python",
                "repo": "core",
                "version": "3.13.7-1",
                "arch": "aarch64",
                "filename": "python-test.pkg.tar.zst",
                "url": f"{base_url}/python-test.pkg.tar.zst",
                "size_bytes": len(pico4_rt_payload),
                "sha256": _sha256_bytes(pico4_rt_payload),
                "licenses": ["PSF-2.0"],
                "pkginfo_licenses": ["PSF-2.0"],
                "verified_spdx_license": "PSF-2.0",
                "overpressure_lock_match": True,
            }
        ],
    }
    (root / "system" / "base" / "manifests" / "pico4_runtime_delta.json").write_text(
        json.dumps(pico4_rt_delta), encoding="utf-8"
    )

    fake_sb_cli = f"""from __future__ import annotations
import argparse, json, sys
from pathlib import Path

def main(argv=None) -> int:
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    pi = sub.add_parser("profile-inputs")
    pi.add_argument("--profile", required=True)
    pi.add_argument("--format", default="json")
    args = p.parse_args(argv)
    repo = Path(__file__).resolve().parents[4]
    delta_doc = json.loads((repo / "system/base/manifests/pico4_runtime_delta.json").read_text(encoding="utf-8"))
    delta_pkgs = [
        {{
            "name": pkg["name"],
            "repo": pkg["repo"],
            "version": pkg["version"],
            "arch": pkg["arch"],
            "filename": pkg["filename"],
            "url": pkg["url"],
            "size_bytes": pkg["size_bytes"],
            "sha256": pkg["sha256"],
            "licenses": list(pkg["licenses"]),
            "manifest_sources": ["system_base:pico4_runtime_delta"],
        }}
        for pkg in delta_doc["packages"]
    ]
    shared_pkgs = [
        {{
            "name": "systemd",
            "repo": "archlinux-deckard-hotfixes",
            "version": "257.7-2.2",
            "arch": "aarch64",
            "filename": "systemd-test.pkg.tar.zst",
            "url": {f"{base_url}/systemd-test.pkg.tar.zst"!r},
            "size_bytes": {len(systemd_payload)},
            "sha256": {_sha256_bytes(systemd_payload)!r},
            "licenses": ["LGPL-2.1-or-later"],
            "manifest_sources": ["steamframe:systemd_257_foss"],
        }},
        {{
            "name": "krb5",
            "repo": "core",
            "version": "1.21.3-2",
            "arch": "aarch64",
            "filename": "krb5-test.pkg.tar.zst",
            "url": {f"{base_url}/krb5-test.pkg.tar.zst"!r},
            "size_bytes": {len(net_krb5_payload)},
            "sha256": {_sha256_bytes(net_krb5_payload)!r},
            "licenses": ["custom"],
            "manifest_sources": ["system_network:network_pins"],
        }},
    ]
    all_pkgs = shared_pkgs + delta_pkgs
    out = {{
        "schema_version": 1,
        "profile": args.profile,
        "lavapipe_excluded": not bool(delta_doc.get("scope_boundaries", {{}}).get("lavapipe_included", False)),
        "delta_manifest_relpath": "system/base/manifests/pico4_runtime_delta.json",
        "reused_manifests": [
            {{"role": "steamframe_systemd", "repo_relpath": "steamframe/manifests/steamframe_systemd_257_foss.json"}},
            {{"role": "system_network", "repo_relpath": "system/network/network_pins.json"}},
        ],
        "package_count": len(all_pkgs),
        "total_compressed_bytes": sum(p["size_bytes"] for p in all_pkgs),
        "delta_package_count": len(delta_pkgs),
        "delta_compressed_bytes": sum(p["size_bytes"] for p in delta_pkgs),
        "delta_packages": delta_pkgs,
        "all_packages": all_pkgs,
    }}
    print(json.dumps(out))
    return 0
"""
    (root / "system" / "base" / "src" / "frico_system_base" / "__init__.py").write_text("", encoding="utf-8")
    (root / "system" / "base" / "src" / "frico_system_base" / "cli.py").write_text(fake_sb_cli, encoding="utf-8")
    (root / "system" / "base" / "src" / "frico_system_base" / "__main__.py").write_text(
        "from .cli import main\nraise SystemExit(main())\n", encoding="utf-8"
    )

    gamescope_delta = {
        "schema_version": 1,
        "license": "MIT",
        "name": "test-gamescope-delta",
        "compatible_base_profile": {"component": "system/base", "profile": "pico4-runtime"},
        "scope_boundaries": {
            "lavapipe_included": False,
            "proprietary_or_eula_artifacts": False,
            "steamvr_or_steam_client_included": False,
            "firmware_or_keys_included": False,
            "target_overlay_included": False,
            "service_activation_policy_included": False,
            "boot_ready": False,
            "flashable_image": False,
        },
        "primary_sources": {
            "overpressure_release_sha256sums": {
                "url": f"{base_url}/SHA256SUMS",
                "sha256": _sha256_bytes(sums_payload),
            }
        },
        "packages": [
            {
                "name": "overpressure-gamescope",
                "repo": "overpressure-packages-2026.12.6",
                "version": "3.16.28-1",
                "arch": "aarch64",
                "filename": "overpressure-gamescope-test.pkg.tar.zst",
                "url": f"{base_url}/overpressure-gamescope-test.pkg.tar.zst",
                "size_bytes": len(gamescope_payload),
                "sha256": _sha256_bytes(gamescope_payload),
                "licenses": ["BSD-2-Clause"],
                "pkginfo_licenses": ["BSD-2-Clause"],
                "verified_spdx_license": "BSD-2-Clause",
                "overpressure_lock_match": False,
                "overpressure_release_match": True,
            },
            {
                "name": "svt-av1",
                "repo": "holo-core-aarch64-preview/mash-20251118.3/extra",
                "version": "3.1.2-1",
                "arch": "aarch64",
                "filename": "svt-av1-test.pkg.tar.zst",
                "url": f"{base_url}/svt-av1-test.pkg.tar.zst",
                "size_bytes": len(gamescope_svt_payload),
                "sha256": _sha256_bytes(gamescope_svt_payload),
                "licenses": ["BSD-3-Clause"],
                "pkginfo_licenses": ["BSD", "custom: Alliance for Open Media Patent License 1.0"],
                "verified_spdx_license": "BSD-3-Clause-Clear AND AOM-Patent-1.0",
                "overpressure_lock_match": True,
            },
            {
                "name": "libavif",
                "repo": "holo-core-aarch64-preview/mash-20251118.3/extra",
                "version": "1.3.0-2",
                "arch": "aarch64",
                "filename": "libavif-test.pkg.tar.zst",
                "url": f"{base_url}/libavif-test.pkg.tar.zst",
                "size_bytes": len(gamescope_avif_payload),
                "sha256": _sha256_bytes(gamescope_avif_payload),
                "licenses": ["BSD-2-Clause"],
                "pkginfo_licenses": ["LicenseRef-libavif"],
                "verified_spdx_license": "BSD-2-Clause",
                "overpressure_lock_match": True,
            },
        ],
    }
    (root / "system" / "gamescope" / "manifests" / "pico4_gamescope_delta.json").write_text(
        json.dumps(gamescope_delta), encoding="utf-8"
    )

    fake_gs_cli = f"""from __future__ import annotations
import argparse, json
from pathlib import Path

def main(argv=None) -> int:
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    li = sub.add_parser("layer-inputs")
    li.add_argument("--format", default="json")
    p.parse_args(argv)
    repo = Path(__file__).resolve().parents[4]
    delta_doc = json.loads((repo / "system/gamescope/manifests/pico4_gamescope_delta.json").read_text(encoding="utf-8"))
    delta_pkgs = [
        {{
            "name": pkg["name"],
            "role": "delta",
            "repo": pkg["repo"],
            "version": pkg["version"],
            "arch": pkg["arch"],
            "filename": pkg["filename"],
            "url": pkg["url"],
            "size_bytes": pkg["size_bytes"],
            "sha256": pkg["sha256"],
            "licenses": list(pkg["licenses"]),
            "manifest_source": "system/gamescope/manifests/pico4_gamescope_delta.json",
        }}
        for pkg in delta_doc["packages"]
    ]
    reused_pkgs = [
        {{
            "name": "systemd",
            "role": "reused_from_base",
            "repo": "archlinux-deckard-hotfixes",
            "version": "257.7-2.2",
            "arch": "aarch64",
            "filename": "systemd-test.pkg.tar.zst",
            "url": {f"{base_url}/systemd-test.pkg.tar.zst"!r},
            "size_bytes": {len(systemd_payload)},
            "sha256": {_sha256_bytes(systemd_payload)!r},
            "licenses": ["LGPL-2.1-or-later"],
            "manifest_source": "steamframe/manifests/steamframe_systemd_257_foss.json",
        }}
    ]
    all_pkgs = reused_pkgs + delta_pkgs
    scope = delta_doc.get("scope_boundaries", {{}})
    out = {{
        "schema_version": 1,
        "layer_name": "gamescope-xwayland",
        "compatible_base_profile": delta_doc.get("compatible_base_profile", {{}}).get("profile", "pico4-runtime"),
        "lavapipe_excluded": not bool(scope.get("lavapipe_included", False)),
        "proprietary_excluded": not bool(scope.get("proprietary_or_eula_artifacts", False)),
        "steamvr_excluded": not bool(scope.get("steamvr_or_steam_client_included", False)),
        "boot_ready": bool(scope.get("boot_ready", False)),
        "flashable_image": bool(scope.get("flashable_image", False)),
        "delta_manifest_relpath": "system/gamescope/manifests/pico4_gamescope_delta.json",
        "reused_manifests": [
            {{"role": "steamframe_systemd", "repo_relpath": "steamframe/manifests/steamframe_systemd_257_foss.json"}},
        ],
        "package_count": len(all_pkgs),
        "delta_package_count": len(delta_pkgs),
        "reused_package_count": len(reused_pkgs),
        "delta_compressed_bytes": sum(p["size_bytes"] for p in delta_pkgs),
        "delta_packages": delta_pkgs,
        "reused_packages": reused_pkgs,
        "all_packages": all_pkgs,
    }}
    print(json.dumps(out))
    return 0
"""
    (root / "system" / "gamescope" / "src" / "frico_system_gamescope" / "__init__.py").write_text(
        "", encoding="utf-8"
    )
    (root / "system" / "gamescope" / "src" / "frico_system_gamescope" / "cli.py").write_text(
        fake_gs_cli, encoding="utf-8"
    )
    (root / "system" / "gamescope" / "src" / "frico_system_gamescope" / "__main__.py").write_text(
        "from .cli import main\nraise SystemExit(main())\n", encoding="utf-8"
    )


class TestShippedManifestPlan(unittest.TestCase):
    def test_shipped_manifest_phoenix_plus_xr_plan(self) -> None:
        plan = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            kernel_profile="phoenix-7.2-15",
            include_xr=True,
            include_system_subset=False,
        )
        names = [item.filename for item in plan]
        self.assertEqual(len(plan), 10)
        self.assertIn("phoenix-7.2-15-Image.gz", names)
        self.assertIn("openxr-1.1.53-1-aarch64.pkg.tar.zst", names)
        self.assertTrue(all(item.url.startswith("https://") for item in plan))
        self.assertTrue(all(item.expected_size and item.expected_size > 0 for item in plan))

    def test_shipped_manifest_with_system_subset_deduplicates_filesystem(self) -> None:
        plan = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            kernel_profile="phoenix-7.2-15",
            include_xr=True,
            include_system_subset=True,
        )
        names = [item.filename for item in plan]
        self.assertEqual(names.count("filesystem-2025.10.12-1-any.pkg.tar.zst"), 1)
        self.assertEqual(len(plan), 16)
        fs_item = next(i for i in plan if i.filename == "filesystem-2025.10.12-1-any.pkg.tar.zst")
        self.assertEqual(fs_item.expected_size, 15479)
        self.assertIn("pico4-base-2026.12.4-1-any.pkg.tar.zst", names)

    def test_shipped_manifest_steamframe_integrated_plan(self) -> None:
        plan = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            kernel_profile="phoenix-7.2-15",
            include_xr=True,
            include_steamframe=True,
        )
        names = [item.filename for item in plan]
        self.assertEqual(len(plan), 39)
        self.assertEqual(len(names), len(set(names)))
        # Community PICO 4 kernel included; Debian kernel omitted.
        self.assertIn("phoenix-7.2-15-Image.gz", names)
        self.assertNotIn("debian-trixie-arm64-linux", names)
        # Key Steam Frame systemd, vm XR, target packages + SHA256SUMS, and xr vulkan-icd-loader included.
        self.assertIn("systemd-257.7-2.2-aarch64.pkg.tar.zst", names)
        self.assertIn("systemd-libs-257.7-2.2-aarch64.pkg.tar.zst", names)
        self.assertIn("openxr-1.1.53-1-aarch64.pkg.tar.zst", names)
        self.assertIn("pico4-monado-25.1.0-41-aarch64.pkg.tar.zst", names)
        self.assertIn("SHA256SUMS", names)
        self.assertIn("vulkan-icd-loader-1.4.328.1-1-aarch64.pkg.tar.zst", names)
        vk_item = next(
            i for i in plan if i.filename == "vulkan-icd-loader-1.4.328.1-1-aarch64.pkg.tar.zst"
        )
        self.assertEqual(vk_item.expected_size, 201861)
        self.assertEqual(
            vk_item.sha256, "87e4d267ebaa60d73ad2dc03f22b5d2bde21efaeee1265c72e16a72b6e9019ce"
        )
        # Deduplicated shared packages preserve exact pinned size.
        pico4_base = next(i for i in plan if i.filename == "pico4-base-2026.12.4-1-any.pkg.tar.zst")
        self.assertEqual(pico4_base.expected_size, 18410)
        sums_item = next(i for i in plan if i.filename == "SHA256SUMS")
        self.assertEqual(sums_item.max_bytes, frico_dev.MAX_CHECKSUM_FILE_BYTES)
        self.assertTrue(all(item.url.startswith("https://") for item in plan))
        # Importing target catalog and xr diag must not create temp bytecode inside component trees.
        for pycache in (
            REPO_ROOT / "target" / "src" / "frico_target" / "__pycache__",
            REPO_ROOT / "xr" / "tools" / "__pycache__",
        ):
            self.assertEqual(list(pycache.glob("*_frico_shipped_*")) if pycache.exists() else [], [])

    def test_shipped_manifest_steamframe_plus_system_subset_deduplicates(self) -> None:
        plan = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            kernel_profile="phoenix-7.2-15",
            include_xr=True,
            include_steamframe=True,
            include_system_subset=True,
        )
        names = [item.filename for item in plan]
        self.assertEqual(len(plan), 43)
        self.assertEqual(len(names), len(set(names)))
        self.assertIn("overpressure-base-2026.12.4-1-any.pkg.tar.zst", names)
        self.assertIn("vulkan-icd-loader-1.4.328.1-1-aarch64.pkg.tar.zst", names)
        self.assertNotIn("debian-trixie-arm64-linux", names)

    def test_shipped_manifest_native_and_combined_plans(self) -> None:
        # 1. --native alone: 4 kernel release files + 12 target pkgs + SHA256SUMS = 17 files, no Holo/QEMU deps
        native_plan = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_native=True,
        )
        native_names = [i.filename for i in native_plan]
        self.assertEqual(len(native_plan), 17)
        self.assertEqual(len(native_names), len(set(native_names)))
        self.assertIn("phoenix-7.2-15-Image.gz", native_names)
        self.assertNotIn("Image.gz", native_names)
        self.assertIn("sm8250-pico4-phoenix.dtb", native_names)
        self.assertIn("config", native_names)
        self.assertIn("version", native_names)
        self.assertIn("SHA256SUMS", native_names)
        self.assertIn("pico4-monado-25.1.0-41-aarch64.pkg.tar.zst", native_names)
        for excluded in (
            "glibc-2.42+r33+gde1fe81f4714-1-aarch64.pkg.tar.zst",
            "busybox-1.36.1-2.2-aarch64.pkg.tar.zst",
            "openxr-1.1.53-1-aarch64.pkg.tar.zst",
            "systemd-257.7-2.2-aarch64.pkg.tar.zst",
            "vulkan-icd-loader-1.4.328.1-1-aarch64.pkg.tar.zst",
            "debian-trixie-arm64-linux",
        ):
            self.assertNotIn(excluded, native_names)
        dtb_item = next(i for i in native_plan if i.filename == "sm8250-pico4-phoenix.dtb")
        self.assertEqual(dtb_item.licenses, ("BSD-3-Clause", "GPL-2.0-only"))
        self.assertEqual(dtb_item.expected_size, 156848)
        self.assertNotIn("frico_native", sys.modules)
        native_pyc = REPO_ROOT / "native" / "src" / "frico_native" / "__pycache__"
        self.assertEqual(list(native_pyc.glob("*_frico_shipped_*")) if native_pyc.exists() else [], [])

        # 2. --native + --steamframe: 39 + 3 (dtb, config, version) = 42 unique files
        both_plan = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_native=True,
            include_steamframe=True,
        )
        both_names = [i.filename for i in both_plan]
        self.assertEqual(len(both_plan), 42)
        self.assertEqual(len(both_names), len(set(both_names)))
        self.assertIn("sm8250-pico4-phoenix.dtb", both_names)
        self.assertIn("systemd-257.7-2.2-aarch64.pkg.tar.zst", both_names)
        self.assertNotIn("debian-trixie-arm64-linux", both_names)

        # 3. --steamframe --include xr-driver: 39 + 26 extra = 65 unique files
        drv_plan = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_steamframe=True,
            includes=("xr-driver",),
        )
        drv_names = [i.filename for i in drv_plan]
        self.assertEqual(len(drv_plan), 65)
        self.assertEqual(len(drv_names), len(set(drv_names)))
        self.assertIn("opencv-4.12.0-13-aarch64.pkg.tar.zst", drv_names)
        self.assertIn("blas-3.12.1-2-aarch64.pkg.tar.zst", drv_names)
        monado = next(i for i in drv_plan if i.filename == "pico4-monado-25.1.0-41-aarch64.pkg.tar.zst")
        self.assertEqual(monado.expected_size, 2738504)

        # 4. --steamframe --include audio: 39 + 6 matching = 45 flat files (no 1.4.9 fixtures)
        aud_plan = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_steamframe=True,
            includes=("audio",),
        )
        aud_names = [i.filename for i in aud_plan]
        self.assertEqual(len(aud_plan), 45)
        self.assertTrue(all(i.subdir is None for i in aud_plan))
        self.assertIn("pipewire-audio-1:1.6.8-1.2-aarch64.pkg.tar.zst", aud_names)
        self.assertNotIn("pipewire-audio-1:1.4.9-1-aarch64.pkg.tar.zst", aud_names)

        # 5. --steamframe --include audio --include audio-mismatch-fixtures: 45 flat + 2 segregated = 47
        mm_plan = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_steamframe=True,
            includes=("audio", "audio-mismatch-fixtures"),
        )
        self.assertEqual(len(mm_plan), 47)
        segregated = [i for i in mm_plan if i.subdir is not None]
        self.assertEqual(len(segregated), 2)
        self.assertTrue(all(i.subdir == frico_dev.AUDIO_MISMATCH_SUBDIR for i in segregated))
        self.assertEqual(
            sorted(i.filename for i in segregated),
            ["libpipewire-1:1.4.9-1-aarch64.pkg.tar.zst", "pipewire-audio-1:1.4.9-1-aarch64.pkg.tar.zst"],
        )

        # 6. --steamframe --include xr-runtime: 39 + 26 (xr-driver) + 6 (delta) = 71 unique files
        rt_plan = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_steamframe=True,
            includes=("xr-runtime",),
        )
        rt_names = [i.filename for i in rt_plan]
        self.assertEqual(len(rt_plan), 71)
        self.assertEqual(len(rt_names), len(set(rt_names)))
        for expected_delta in (
            "fmt-12.1.0-1-aarch64.pkg.tar.zst",
            "libbsd-0.12.2-2-aarch64.pkg.tar.zst",
            "libdrm-2.4.134-1-aarch64.pkg.tar.zst",
            "libffi-3.5.2-1-aarch64.pkg.tar.zst",
            "libmd-1.1.0-2-aarch64.pkg.tar.zst",
            "wayland-1.26.0-1-aarch64.pkg.tar.zst",
        ):
            self.assertIn(expected_delta, rt_names)
        basalt = next(i for i in rt_plan if i.filename == "pico4-basalt-2.0.1-3-aarch64.pkg.tar.zst")
        self.assertEqual(basalt.expected_size, 849059)
        # Combining xr-driver + xr-runtime deduplicates cleanly to the same 71 files
        rt_dup = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_steamframe=True,
            includes=("xr-driver", "xr-runtime"),
        )
        self.assertEqual(len(rt_dup), 71)

        # 7. Unified folder with xr-runtime + audio + mismatch fixtures: 82 files (80 flat + 2 segregated)
        all_plan = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_native=True,
            include_steamframe=True,
            includes=("xr-runtime", "audio", "audio-mismatch-fixtures"),
        )
        self.assertEqual(len(all_plan), 82)
        self.assertEqual(len([i for i in all_plan if i.subdir is None]), 80)
        self.assertEqual(len([i for i in all_plan if i.subdir == frico_dev.AUDIO_MISMATCH_SUBDIR]), 2)

    def test_shipped_manifest_turnip_and_xr_service_plans(self) -> None:
        # 1. --steamframe --include turnip works alone (54 unique flat files, no Lavapipe/fallback)
        turnip_plan = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_steamframe=True,
            includes=("turnip",),
        )
        turnip_names = [i.filename for i in turnip_plan]
        self.assertEqual(len(turnip_plan), 54)
        self.assertEqual(len(turnip_names), len(set(turnip_names)))
        self.assertTrue(all(i.subdir is None for i in turnip_plan))
        self.assertTrue(all(i.url.startswith("https://") for i in turnip_plan))
        for expected in (
            "deckard-mesa-linux-aarch64-26.3.0_devel+git8aa73b4b-1-aarch64.pkg.tar.zst",
            "overpressure-libdisplay-info-0.1.1-1-aarch64.pkg.tar.zst",
            "dbus-1.16.2-1-aarch64.pkg.tar.zst",
            "libdrm-2.4.134-1-aarch64.pkg.tar.zst",
            "systemd-libs-257.7-2.2-aarch64.pkg.tar.zst",
            "wayland-1.26.0-1-aarch64.pkg.tar.zst",
        ):
            self.assertIn(expected, turnip_names)
        for excluded in (
            "vulkan-freedreno-1:25.2.7-1-aarch64.pkg.tar.zst",
            "vulkan-swrast-1:25.2.7-1-aarch64.pkg.tar.zst",
            "debian-trixie-arm64-linux",
        ):
            self.assertNotIn(excluded, turnip_names)

        # 2. --steamframe --include xr-runtime --include turnip: 77 unique files
        rt_turnip = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_steamframe=True,
            includes=("xr-runtime", "turnip"),
        )
        self.assertEqual(len(rt_turnip), 77)
        self.assertEqual(len({i.filename for i in rt_turnip}), 77)

        # 3. --steamframe --include xr-service implies xr-runtime: 80 unique files, Frame ABI pins, no pollution
        before_sys_path = list(sys.path)
        svc_plan = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_steamframe=True,
            includes=("xr-service",),
        )
        self.assertEqual(list(sys.path), before_sys_path)
        svc_names = [i.filename for i in svc_plan]
        self.assertEqual(len(svc_plan), 80)
        self.assertEqual(len(svc_names), len(set(svc_names)))
        for expected in (
            "pico4-basalt-2.0.1-3-aarch64.pkg.tar.zst",
            "opencv-4.12.0-13-aarch64.pkg.tar.zst",
            "vulkan-swrast-1:25.2.7-1-aarch64.pkg.tar.zst",
            "llvm-libs-21.1.5-1-aarch64.pkg.tar.zst",
            "icu-78.1-1.1-aarch64.pkg.tar.zst",
            "spirv-tools-1:1.4.328.1-1-aarch64.pkg.tar.zst",
            "libdrm-2.4.134-1-aarch64.pkg.tar.zst",
            "systemd-libs-257.7-2.2-aarch64.pkg.tar.zst",
            "wayland-1.26.0-1-aarch64.pkg.tar.zst",
        ):
            self.assertIn(expected, svc_names)
        for older_rejected in (
            "libdrm-2.4.129-1-aarch64.pkg.tar.zst",
            "systemd-libs-258.2-2-aarch64.pkg.tar.zst",
            "wayland-1.24.0-1-aarch64.pkg.tar.zst",
        ):
            self.assertNotIn(older_rejected, svc_names)
        for pycache in (
            REPO_ROOT / "xr" / "tools" / "__pycache__",
            REPO_ROOT / "xr" / "driver" / "frico_xr_driver" / "__pycache__",
        ):
            self.assertEqual(list(pycache.glob("*_frico_shipped_*")) if pycache.exists() else [], [])

        # Deduplicates identically if xr-driver / xr-runtime are also specified explicitly.
        svc_dup = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_steamframe=True,
            includes=("xr-driver", "xr-runtime", "xr-service"),
        )
        self.assertEqual(len(svc_dup), 80)

        # 4. --steamframe --include xr-service --include turnip: 83 unique files
        both_plan = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_steamframe=True,
            includes=("xr-service", "turnip"),
        )
        both_names = [i.filename for i in both_plan]
        self.assertEqual(len(both_plan), 83)
        self.assertEqual(len(both_names), len(set(both_names)))
        self.assertIn(
            "deckard-mesa-linux-aarch64-26.3.0_devel+git8aa73b4b-1-aarch64.pkg.tar.zst",
            both_names,
        )
        self.assertIn("overpressure-libdisplay-info-0.1.1-1-aarch64.pkg.tar.zst", both_names)
        self.assertIn("vulkan-swrast-1:25.2.7-1-aarch64.pkg.tar.zst", both_names)
        known_total = sum(i.expected_size for i in both_plan if i.expected_size is not None)
        self.assertLessEqual(known_total, frico_dev.MAX_TOTAL_FETCH_BYTES)

    def test_native_and_include_mode_combination_refusals(self) -> None:
        with self.assertRaisesRegex(frico_dev.DevToolError, "phoenix-7.2-15"):
            frico_dev.load_staging_plan(repo_root=REPO_ROOT, kernel_profile="default", include_native=True)
        with self.assertRaisesRegex(frico_dev.DevToolError, "--no-xr"):
            frico_dev.load_staging_plan(repo_root=REPO_ROOT, include_xr=False, include_native=True)
        with self.assertRaisesRegex(frico_dev.DevToolError, "--steamframe"):
            frico_dev.load_staging_plan(repo_root=REPO_ROOT, include_native=True, include_system_subset=True)
        with self.assertRaisesRegex(frico_dev.DevToolError, "requires --steamframe"):
            frico_dev.load_staging_plan(repo_root=REPO_ROOT, includes=("xr-driver",))
        with self.assertRaisesRegex(frico_dev.DevToolError, "requires --steamframe"):
            frico_dev.load_staging_plan(repo_root=REPO_ROOT, includes=("turnip",))
        with self.assertRaisesRegex(frico_dev.DevToolError, "requires --steamframe"):
            frico_dev.load_staging_plan(repo_root=REPO_ROOT, includes=("xr-service",))
        with self.assertRaisesRegex(frico_dev.DevToolError, "requires --steamframe"):
            frico_dev.load_staging_plan(repo_root=REPO_ROOT, include_native=True, includes=("turnip",))
        with self.assertRaisesRegex(frico_dev.DevToolError, "requires --steamframe"):
            frico_dev.load_staging_plan(repo_root=REPO_ROOT, include_native=True, includes=("audio",))
        with self.assertRaisesRegex(frico_dev.DevToolError, "requires --include audio"):
            frico_dev.load_staging_plan(
                repo_root=REPO_ROOT,
                include_steamframe=True,
                includes=("audio-mismatch-fixtures",),
            )

    def test_native_xr_driver_and_audio_negative_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake = Path(td) / "repo"
            _write_fake_repo(
                fake,
                base_url="https://github.com/example",
                kernel_bytes=b"k" * 16,
                pkg_bytes=b"p" * 16,
                xr_bytes=b"x" * 16,
                sys_bytes=b"s" * 16,
            )
            # Confirm unfinished native/__init__.py is NEVER imported during valid --native load
            valid_native = frico_dev.load_staging_plan(repo_root=fake, include_native=True)
            self.assertEqual(len(valid_native), 7)

            # Native pins negative guards: modified DTB license, hash conflict with vm, symlinked pins.py
            pins_path = fake / "native" / "src" / "frico_native" / "pins.py"
            pins_orig = pins_path.read_text(encoding="utf-8")
            pins_path.write_text(
                pins_orig.replace(
                    "BSD-3-Clause (DTS) / GPL-2.0-only (linked dtsi)",
                    "BSD-3-Clause (DTS) / Unreviewed-Custom",
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(frico_dev.DevToolError, "unrecognized/non-FOSS license"):
                frico_dev.load_staging_plan(repo_root=fake, include_native=True)

            pins_path.write_text(
                pins_orig.replace(_sha256_bytes(b"k" * 16), "a" * 64),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(frico_dev.DevToolError, "Conflicting SHA-256"):
                frico_dev.load_staging_plan(repo_root=fake, include_native=True, include_steamframe=True)

            outside_pins = Path(td) / "outside_pins.py"
            outside_pins.write_text(pins_orig, encoding="utf-8")
            pins_path.unlink()
            os.symlink(outside_pins, pins_path)
            with self.assertRaisesRegex(frico_dev.DevToolError, "symlinked native pins"):
                frico_dev.load_staging_plan(repo_root=fake, include_native=True)
            pins_path.unlink()
            pins_path.write_text(pins_orig, encoding="utf-8")

            # xr/driver negative guards: unreviewed custom raw license, modified verified_spdx, steamvr_included, arch
            drv_path = fake / "xr" / "driver" / "manifests" / "pico4_driver_monado_closure.json"
            drv_orig = json.loads(drv_path.read_text(encoding="utf-8"))

            drv_bad = json.loads(json.dumps(drv_orig))
            drv_bad["packages"][0]["name"] = "unreviewed-pkg"
            drv_path.write_text(json.dumps(drv_bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "unrecognized/non-FOSS license"):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("xr-driver",)
                )

            drv_bad = json.loads(json.dumps(drv_orig))
            drv_bad["packages"][0]["verified_spdx_license"] = "MIT"
            drv_path.write_text(json.dumps(drv_bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "Unreviewed/modified verified_spdx_license"):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("xr-driver",)
                )

            drv_bad = json.loads(json.dumps(drv_orig))
            drv_bad["packages"][0]["overpressure_lock_match"] = False
            drv_path.write_text(json.dumps(drv_bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "packages.lock"):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("xr-driver",)
                )

            drv_bad = json.loads(json.dumps(drv_orig))
            drv_bad["scope_boundaries"]["steamvr_included"] = True
            drv_path.write_text(json.dumps(drv_bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "steamvr_included=false"):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("xr-driver",)
                )
            drv_path.write_text(json.dumps(drv_orig), encoding="utf-8")

            # xr-runtime delta negative guards: modified libbsd license, monado_service_launched=True
            rt_path = fake / "xr" / "driver" / "manifests" / "pico4_monado_basalt_delta.json"
            rt_orig = json.loads(rt_path.read_text(encoding="utf-8"))

            rt_bad = json.loads(json.dumps(rt_orig))
            rt_bad["packages"][1]["verified_spdx_license"] = "MIT"
            rt_path.write_text(json.dumps(rt_bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "Unreviewed/modified verified_spdx_license"):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("xr-runtime",)
                )

            rt_bad = json.loads(json.dumps(rt_orig))
            rt_bad["scope_boundaries"]["monado_service_launched"] = True
            rt_path.write_text(json.dumps(rt_bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "monado_service_launched=false"):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("xr-runtime",)
                )
            rt_path.write_text(json.dumps(rt_orig), encoding="utf-8")

            # system/audio negative guards: missing lock match, unsupported arch, missing mismatch purpose
            aud_path = fake / "system" / "audio" / "audio_abi_pins.json"
            aud_orig = json.loads(aud_path.read_text(encoding="utf-8"))

            aud_bad = json.loads(json.dumps(aud_orig))
            aud_bad["audio_packages"][0]["overpressure_lock_match"] = False
            aud_path.write_text(json.dumps(aud_bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "overpressure_lock_match=true"):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("audio",)
                )

            aud_bad = json.loads(json.dumps(aud_orig))
            aud_bad["audio_packages"][0]["arch"] = "x86_64"
            aud_path.write_text(json.dumps(aud_bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "arch"):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("audio",)
                )

            aud_bad = json.loads(json.dumps(aud_orig))
            aud_bad["mismatch_fixture_packages"][0]["purpose"] = ""
            aud_path.write_text(json.dumps(aud_bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "diagnostic purpose"):
                frico_dev.load_staging_plan(
                    repo_root=fake,
                    include_steamframe=True,
                    includes=("audio", "audio-mismatch-fixtures"),
                )

    def test_steamframe_rejects_default_kernel_and_no_xr(self) -> None:
        with self.assertRaisesRegex(frico_dev.DevToolError, "phoenix-7.2-15"):
            frico_dev.load_staging_plan(
                repo_root=REPO_ROOT,
                kernel_profile="default",
                include_steamframe=True,
            )
        with self.assertRaisesRegex(frico_dev.DevToolError, "--no-xr"):
            frico_dev.load_staging_plan(
                repo_root=REPO_ROOT,
                kernel_profile="phoenix-7.2-15",
                include_xr=False,
                include_steamframe=True,
            )

    def test_steamframe_negative_guards_scope_conflict_license_arch_and_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake = Path(td) / "repo"
            _write_fake_repo(
                fake,
                base_url="https://github.com/example",
                kernel_bytes=b"k" * 16,
                pkg_bytes=b"p" * 16,
                xr_bytes=b"x" * 16,
                sys_bytes=b"s" * 16,
            )
            sf_path = fake / "steamframe" / "manifests" / "steamframe_systemd_257_foss.json"
            sf_orig = json.loads(sf_path.read_text(encoding="utf-8"))

            # 1. Refuses steam_client_included=True
            sf_bad = json.loads(json.dumps(sf_orig))
            sf_bad["scope_boundaries"]["steam_client_included"] = True
            sf_path.write_text(json.dumps(sf_bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "steam_client_included=false"):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True)

            # 2. Refuses conflicting SHA-256 across vm/ and steamframe/
            sf_bad = json.loads(json.dumps(sf_orig))
            sf_bad["packages"][0]["sha256"] = "0" * 64
            sf_path.write_text(json.dumps(sf_bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "Conflicting SHA-256"):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True)

            # 3. Refuses conflicting size across vm/ and steamframe/
            sf_bad = json.loads(json.dumps(sf_orig))
            sf_bad["packages"][0]["size"] = 999
            sf_path.write_text(json.dumps(sf_bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "Conflicting size"):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True)

            # 4. Refuses ambiguous or compound non-FOSS license
            sf_bad = json.loads(json.dumps(sf_orig))
            sf_bad["packages"][1]["license"] = ["MIT OR UnknownProprietary"]
            sf_path.write_text(json.dumps(sf_bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "non-FOSS"):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True)

            # 5. Refuses foreign arch (x86_64)
            sf_bad = json.loads(json.dumps(sf_orig))
            sf_bad["packages"][1]["arch"] = "x86_64"
            sf_path.write_text(json.dumps(sf_bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "arch"):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True)

            # 6. Refuses disallowed package name (pico4-slamd)
            sf_bad = json.loads(json.dumps(sf_orig))
            sf_bad["packages"][1]["filename"] = "pico4-slamd-1.0-1-aarch64.pkg.tar.zst"
            sf_path.write_text(json.dumps(sf_bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "non-FOSS/proprietary artifact name"):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True)

            # Restore valid steamframe manifest and test target catalog guards
            sf_path.write_text(json.dumps(sf_orig), encoding="utf-8")
            cat_path = fake / "target" / "src" / "frico_target" / "catalog.py"
            cat_orig = cat_path.read_text(encoding="utf-8")

            # 7. Refuses bad SHA256SUMS URL tail
            cat_path.write_text(cat_orig.replace("/SHA256SUMS", "/WRONGFILE"), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "/SHA256SUMS"):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True)

            # 8. Refuses symlinked target catalog
            outside_cat = Path(td) / "outside_catalog.py"
            outside_cat.write_text(cat_orig, encoding="utf-8")
            cat_path.unlink()
            os.symlink(outside_cat, cat_path)
            with self.assertRaisesRegex(frico_dev.DevToolError, "symlinked target catalog"):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True)

            # Restore valid target catalog and test xr monado diag guards
            cat_path.unlink()
            cat_path.write_text(cat_orig, encoding="utf-8")
            xr_path = fake / "xr" / "tools" / "real_monado_openxr_diag.py"
            xr_orig = xr_path.read_text(encoding="utf-8")

            # 9. Refuses disallowed host in xr VULKAN_ICD_LOADER_DELTA_PIN
            xr_path.write_text(xr_orig.replace("github.com", "untrusted.example"), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "allowlist"):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True)

            # 10. Refuses symlinked xr monado diag module
            outside_xr = Path(td) / "outside_xr.py"
            outside_xr.write_text(xr_orig, encoding="utf-8")
            xr_path.unlink()
            os.symlink(outside_xr, xr_path)
            with self.assertRaisesRegex(frico_dev.DevToolError, "symlinked xr monado diagnostic"):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True)

    def test_turnip_and_xr_service_negative_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake = Path(td) / "repo"
            _write_fake_repo(
                fake,
                base_url="https://github.com/example",
                kernel_bytes=b"k" * 16,
                pkg_bytes=b"p" * 16,
                xr_bytes=b"x" * 16,
                sys_bytes=b"s" * 16,
            )
            # Valid baselines on fake repo
            t_plan = frico_dev.load_staging_plan(
                repo_root=fake, include_steamframe=True, includes=("turnip",)
            )
            self.assertEqual(len(t_plan), 10)
            self.assertNotIn("vulkan-freedreno-fallback-test.pkg.tar.zst", [i.filename for i in t_plan])

            s_plan = frico_dev.load_staging_plan(
                repo_root=fake, include_steamframe=True, includes=("xr-service",)
            )
            self.assertEqual(len(s_plan), 11)
            self.assertIn("vulkan-swrast-test.pkg.tar.zst", [i.filename for i in s_plan])

            b_plan = frico_dev.load_staging_plan(
                repo_root=fake, include_steamframe=True, includes=("xr-service", "turnip")
            )
            self.assertEqual(len(b_plan), 13)

            # Turnip manifest negative guards
            turnip_path = fake / "graphics" / "manifests" / "steamframe_arm64_turnip.json"
            turnip_orig = json.loads(turnip_path.read_text(encoding="utf-8"))

            # 1. Refuses kgsl_used=True
            bad = json.loads(json.dumps(turnip_orig))
            bad["scope_boundaries"]["kgsl_used"] = True
            turnip_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "kgsl_used=false"):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True, includes=("turnip",))

            # 2. Refuses proprietary_or_eula_artifacts=True
            bad = json.loads(json.dumps(turnip_orig))
            bad["scope_boundaries"]["proprietary_or_eula_artifacts"] = True
            turnip_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "proprietary_or_eula_artifacts=false"):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True, includes=("turnip",))

            # 3. Refuses package without packages.lock match or approved overpressure-libdisplay-info pin
            bad = json.loads(json.dumps(turnip_orig))
            bad["packages"][0]["overpressure_lock_match"] = False
            turnip_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "packages.lock"):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True, includes=("turnip",))

            # 4. Refuses unreviewed custom pkginfo_license on another package
            bad = json.loads(json.dumps(turnip_orig))
            bad["packages"][1]["pkginfo_license"] = ["custom"]
            turnip_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "unrecognized/non-FOSS license"):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True, includes=("turnip",))

            # 5. Refuses forbidden pkginfo_license token
            bad = json.loads(json.dumps(turnip_orig))
            bad["packages"][0]["pkginfo_license"] = ["Proprietary"]
            turnip_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "non-FOSS pkginfo_license"):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True, includes=("turnip",))

            # 6. Refuses conflicting SHA256SUMS pin with target catalog
            bad = json.loads(json.dumps(turnip_orig))
            bad["primary_sources"]["overpressure_release_2026_12_6_sha256sums"]["sha256"] = "b" * 64
            turnip_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "Conflicting SHA256SUMS"):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True, includes=("turnip",))

            # 7. Refuses SHA-256 conflict on shared vulkan-icd-loader
            bad = json.loads(json.dumps(turnip_orig))
            bad["packages"][2]["sha256"] = "c" * 64
            turnip_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "Conflicting SHA-256"):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True, includes=("turnip",))

            # 8. Refuses foreign arch
            bad = json.loads(json.dumps(turnip_orig))
            bad["packages"][0]["arch"] = "x86_64"
            turnip_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, r"\.arch"):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True, includes=("turnip",))

            # 9. Refuses symlinked Turnip manifest
            outside_turnip = Path(td) / "outside_turnip.json"
            outside_turnip.write_text(json.dumps(turnip_orig), encoding="utf-8")
            turnip_path.unlink()
            os.symlink(outside_turnip, turnip_path)
            with self.assertRaisesRegex(frico_dev.DevToolError, "symlinked manifest"):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True, includes=("turnip",))
            turnip_path.unlink()
            turnip_path.write_text(json.dumps(turnip_orig), encoding="utf-8")

            # xr-service negative guards
            lava_path = fake / "graphics" / "manifests" / "holo_core_arm64_lavapipe.json"
            lava_orig = json.loads(lava_path.read_text(encoding="utf-8"))
            svc_path = fake / "xr" / "tools" / "real_monado_service_diag.py"
            svc_orig = svc_path.read_text(encoding="utf-8")

            # 10. Refuses unreviewed custom license on a new Lavapipe package
            bad_lava = json.loads(json.dumps(lava_orig))
            bad_lava["packages"][0]["license"] = ["custom"]
            lava_path.write_text(json.dumps(bad_lava), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "unrecognized/non-FOSS license"):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True, includes=("xr-service",))

            # 11. Refuses disallowed host in resolved package
            bad_lava = json.loads(json.dumps(lava_orig))
            bad_lava["packages"][0]["url"] = "https://untrusted.example/vulkan-swrast-test.pkg.tar.zst"
            lava_path.write_text(json.dumps(bad_lava), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "allowlist"):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True, includes=("xr-service",))

            # 12. Refuses foreign arch in resolved package
            bad_lava = json.loads(json.dumps(lava_orig))
            bad_lava["packages"][0]["arch"] = "x86_64"
            lava_path.write_text(json.dumps(bad_lava), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, r"\.arch"):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True, includes=("xr-service",))

            # 13. Refuses symlinked holo_core_arm64_lavapipe.json
            outside_lava = Path(td) / "outside_lava.json"
            outside_lava.write_text(json.dumps(lava_orig), encoding="utf-8")
            lava_path.unlink()
            os.symlink(outside_lava, lava_path)
            with self.assertRaisesRegex(frico_dev.DevToolError, "symlinked manifest"):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True, includes=("xr-service",))
            lava_path.unlink()
            lava_path.write_text(json.dumps(lava_orig), encoding="utf-8")

            # 14. Refuses SHA-256 conflict on shared vulkan-icd-loader
            svc_path.write_text(
                svc_orig.replace(_sha256_bytes(b"VULKAN-LOADER-0123"), "d" * 64),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(frico_dev.DevToolError, "Conflicting SHA-256"):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True, includes=("xr-service",))

            # 15. Refuses symlinked real_monado_service_diag.py
            outside_svc = Path(td) / "outside_svc.py"
            outside_svc.write_text(svc_orig, encoding="utf-8")
            svc_path.unlink()
            os.symlink(outside_svc, svc_path)
            with self.assertRaisesRegex(frico_dev.DevToolError, "symlinked xr service diagnostic"):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True, includes=("xr-service",))

    def test_shipped_manifest_network_delta_and_combined_plans(self) -> None:
        # 1. Standalone --network-delta: 19 network_packages + packages.lock = 20 files, zero overlap with shared 92
        delta_plan = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_network_delta=True,
        )
        delta_names = [i.filename for i in delta_plan]
        self.assertEqual(len(delta_plan), 20)
        self.assertEqual(len(delta_names), len(set(delta_names)))
        self.assertIn("networkmanager-1.52.1-1.1-aarch64.pkg.tar.zst", delta_names)
        self.assertIn("steamos-customizations-deckard-20260823.1-2-any.pkg.tar.zst", delta_names)
        self.assertIn("packages.lock", delta_names)
        self.assertNotIn("phoenix-7.2-15-Image.gz", delta_names)
        lock_item = next(i for i in delta_plan if i.filename == "packages.lock")
        self.assertTrue(lock_item.url.startswith("https://github.com/"))
        self.assertEqual(lock_item.expected_size, 74236)

        shared_92 = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_native=True,
            include_steamframe=True,
            includes=("xr-service", "turnip", "audio"),
        )
        shared_names = {i.filename for i in shared_92}
        self.assertEqual(len(shared_92), 92)
        self.assertEqual(set(delta_names) & shared_names, set())

        # 2. Combined --steamframe --include network: 39 + 19 + 6 reused sibling files + packages.lock = 65
        sf_net = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_steamframe=True,
            includes=("network",),
        )
        sf_net_names = [i.filename for i in sf_net]
        self.assertEqual(len(sf_net), 65)
        self.assertEqual(len(sf_net_names), len(set(sf_net_names)))
        for reused_expected in (
            "brotli-1.1.0-3-aarch64.pkg.tar.zst",
            "zlib-1:1.3.1-2-aarch64.pkg.tar.zst",
            "zstd-1.5.7-2-aarch64.pkg.tar.zst",
            "libffi-3.5.2-1-aarch64.pkg.tar.zst",
            "config",
            "sm8250-pico4-phoenix.dtb",
            "packages.lock",
        ):
            self.assertIn(reused_expected, sf_net_names)

        # 3. Full combined plan deduplicates all 6 reused sibling files -> 92 + 20 = 112 unique files
        all_net = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_native=True,
            include_steamframe=True,
            includes=("xr-service", "turnip", "audio", "network"),
        )
        self.assertEqual(len(all_net), 112)
        self.assertEqual(len({i.filename for i in all_net}), 112)
        known_total = sum(i.expected_size for i in all_net if i.expected_size is not None)
        self.assertLessEqual(known_total, frico_dev.MAX_TOTAL_FETCH_BYTES)

        # 4. Mode refusals
        with self.assertRaisesRegex(frico_dev.DevToolError, "requires --steamframe"):
            frico_dev.load_staging_plan(repo_root=REPO_ROOT, includes=("network",))
        with self.assertRaisesRegex(frico_dev.DevToolError, "--network-delta"):
            frico_dev.load_staging_plan(repo_root=REPO_ROOT, include_network_delta=True, include_steamframe=True)
        with self.assertRaisesRegex(frico_dev.DevToolError, "--network-delta"):
            frico_dev.load_staging_plan(repo_root=REPO_ROOT, include_network_delta=True, include_native=True)
        with self.assertRaisesRegex(frico_dev.DevToolError, "--no-xr"):
            frico_dev.load_staging_plan(repo_root=REPO_ROOT, include_network_delta=True, include_xr=False)

    def test_network_manifest_negative_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake = Path(td) / "repo"
            _write_fake_repo(
                fake,
                base_url="https://github.com/example",
                kernel_bytes=b"k" * 16,
                pkg_bytes=b"p" * 16,
                xr_bytes=b"x" * 16,
                sys_bytes=b"s" * 16,
            )
            # Baselines pass on fake repo
            self.assertEqual(len(frico_dev.load_staging_plan(repo_root=fake, include_network_delta=True)), 3)
            self.assertEqual(
                len(frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True, includes=("network",))),
                15,
            )

            net_path = fake / "system" / "network" / "network_pins.json"
            net_orig = json.loads(net_path.read_text(encoding="utf-8"))

            # 1. Refuses networkmanager_daemon_launched=True
            bad = json.loads(json.dumps(net_orig))
            bad["scope_boundaries"]["networkmanager_daemon_launched"] = True
            net_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "networkmanager_daemon_launched=false"):
                frico_dev.load_staging_plan(repo_root=fake, include_network_delta=True)

            # 2. Refuses missing license_note on krb5 custom license
            bad = json.loads(json.dumps(net_orig))
            bad["network_packages"][1].pop("license_note", None)
            net_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "missing license_note"):
                frico_dev.load_staging_plan(repo_root=fake, include_network_delta=True)

            # 3. Refuses unreviewed custom license on another package
            bad = json.loads(json.dumps(net_orig))
            bad["network_packages"][0]["licenses"] = ["custom"]
            net_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "unrecognized/non-FOSS license"):
                frico_dev.load_staging_plan(repo_root=fake, include_network_delta=True)

            # 4. Refuses tampered reused_sources path escape
            bad = json.loads(json.dumps(net_orig))
            bad["reused_sources"]["native_kernel_pins"]["path"] = "../outside.py"
            net_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, r"reused_sources\.native_kernel_pins\.path"):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True, includes=("network",))

            # 5. Refuses duplicate filename between network_packages and reused_sources
            bad = json.loads(json.dumps(net_orig))
            bad["reused_sources"]["target_catalog"]["packages"].append("networkmanager-test.pkg.tar.zst")
            net_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "Duplicate pin"):
                frico_dev.load_staging_plan(repo_root=fake, include_network_delta=True)

            # 6. Refuses symlinked network_pins.json
            outside_net = Path(td) / "outside_net.json"
            outside_net.write_text(json.dumps(net_orig), encoding="utf-8")
            net_path.unlink()
            os.symlink(outside_net, net_path)
            with self.assertRaisesRegex(frico_dev.DevToolError, "symlinked manifest"):
                frico_dev.load_staging_plan(repo_root=fake, include_network_delta=True)

    def test_shipped_manifest_pico4_runtime_matches_canonical_profile_and_excludes_lavapipe(self) -> None:
        # Query canonical frico_system_base profile-inputs read-only for exact comparison
        sb_env = os.environ.copy()
        sb_env["PYTHONPATH"] = str((REPO_ROOT / "system" / "base" / "src").resolve())
        sb_env["PYTHONDONTWRITEBYTECODE"] = "1"
        res = subprocess.run(
            [
                sys.executable,
                "-m",
                "frico_system_base",
                "profile-inputs",
                "--profile",
                "pico4-runtime",
                "--format",
                "json",
            ],
            cwd=str(REPO_ROOT),
            env=sb_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        canonical = json.loads(res.stdout)
        self.assertEqual(canonical["package_count"], 110)
        self.assertEqual(canonical["delta_package_count"], 25)
        self.assertEqual(canonical["total_compressed_bytes"], 226_551_978)
        self.assertTrue(canonical["lavapipe_excluded"])

        # 1. --steamframe --include pico4-runtime: 127 unique files, zero Lavapipe/emulation software
        sf_rt = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_steamframe=True,
            includes=("pico4-runtime",),
        )
        sf_rt_by_name = {i.filename: i for i in sf_rt}
        self.assertEqual(len(sf_rt), 127)
        self.assertEqual(len(sf_rt_by_name), 127)
        for pkg in canonical["all_packages"]:
            fn = pkg["filename"]
            self.assertIn(fn, sf_rt_by_name)
            self.assertEqual(sf_rt_by_name[fn].sha256, pkg["sha256"])
            self.assertEqual(sf_rt_by_name[fn].expected_size, pkg["size_bytes"])
        for forbidden_emu in (
            "vulkan-swrast-1:25.2.7-1-aarch64.pkg.tar.zst",
            "llvm-libs-21.1.5-1-aarch64.pkg.tar.zst",
            "vulkan-freedreno-1:25.2.7-1-aarch64.pkg.tar.zst",
        ):
            self.assertNotIn(forbidden_emu, sf_rt_by_name)

        # 2. --steamframe --native --include pico4-runtime: 130 unique files in one selection, zero Lavapipe
        sf_nat_rt = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_steamframe=True,
            include_native=True,
            includes=("pico4-runtime",),
        )
        sf_nat_rt_names = {i.filename for i in sf_nat_rt}
        self.assertEqual(len(sf_nat_rt), 130)
        self.assertEqual(len(sf_nat_rt_names), 130)
        for required_native in ("sm8250-pico4-phoenix.dtb", "config", "version", "SHA256SUMS", "busybox-1.36.1-2.2-aarch64.pkg.tar.zst"):
            self.assertIn(required_native, sf_nat_rt_names)
        self.assertNotIn("vulkan-swrast-1:25.2.7-1-aarch64.pkg.tar.zst", sf_nat_rt_names)
        known_130 = sum(i.expected_size for i in sf_nat_rt if i.expected_size is not None)
        self.assertLessEqual(known_130, frico_dev.MAX_TOTAL_FETCH_BYTES)

        # 3. Standalone --pico4-runtime-delta matches canonical 25 delta_packages byte-for-byte with 0 overlap vs 112
        delta_plan = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_pico4_runtime_delta=True,
        )
        delta_by_name = {i.filename: i for i in delta_plan}
        self.assertEqual(len(delta_plan), 25)
        for req_delta_fn in (
            "alsa-utils-1.2.14-1-aarch64.pkg.tar.zst",
            "grep-3.12-2.2-aarch64.pkg.tar.zst",
            "iproute2-6.17.0-1-aarch64.pkg.tar.zst",
            "libbpf-1.5.1-1-aarch64.pkg.tar.zst",
            "libelf-0.194-1-aarch64.pkg.tar.zst",
            "libmnl-1.0.5-2-aarch64.pkg.tar.zst",
            "sed-4.9-3-aarch64.pkg.tar.zst",
            "v4l-utils-1.33.0-1-aarch64.pkg.tar.zst",
        ):
            self.assertIn(req_delta_fn, delta_by_name)
        self.assertEqual(
            {p["filename"]: (p["sha256"], p["size_bytes"]) for p in canonical["delta_packages"]},
            {fn: (it.sha256, it.expected_size) for fn, it in delta_by_name.items()},
        )
        all_112 = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_native=True,
            include_steamframe=True,
            includes=("xr-service", "turnip", "audio", "network"),
        )
        self.assertEqual(set(delta_by_name) & {i.filename for i in all_112}, set())

        # 4. Full combined with xr-service + turnip + audio + network + pico4-runtime = 137 unique files <= cap
        all_137 = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_native=True,
            include_steamframe=True,
            includes=("xr-service", "turnip", "audio", "network", "pico4-runtime"),
        )
        self.assertEqual(len(all_137), 137)
        self.assertEqual(len({i.filename for i in all_137}), 137)
        known_137 = sum(i.expected_size for i in all_137 if i.expected_size is not None)
        self.assertLessEqual(known_137, frico_dev.MAX_TOTAL_FETCH_BYTES)

        # 5. Mode refusals
        with self.assertRaisesRegex(frico_dev.DevToolError, "requires --steamframe"):
            frico_dev.load_staging_plan(repo_root=REPO_ROOT, includes=("pico4-runtime",))
        with self.assertRaisesRegex(frico_dev.DevToolError, "--pico4-runtime-delta"):
            frico_dev.load_staging_plan(
                repo_root=REPO_ROOT, include_pico4_runtime_delta=True, include_steamframe=True
            )
        with self.assertRaisesRegex(frico_dev.DevToolError, "Do not combine --network-delta and --pico4-runtime-delta"):
            frico_dev.load_staging_plan(
                repo_root=REPO_ROOT, include_network_delta=True, include_pico4_runtime_delta=True
            )
        with self.assertRaisesRegex(frico_dev.DevToolError, "--no-xr"):
            frico_dev.load_staging_plan(
                repo_root=REPO_ROOT, include_pico4_runtime_delta=True, include_xr=False
            )

    def test_pico4_runtime_negative_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake = Path(td) / "repo"
            _write_fake_repo(
                fake,
                base_url="https://github.com/example",
                kernel_bytes=b"k" * 16,
                pkg_bytes=b"p" * 16,
                xr_bytes=b"x" * 16,
                sys_bytes=b"s" * 16,
            )
            # Baselines pass on fake repo
            self.assertEqual(
                len(frico_dev.load_staging_plan(repo_root=fake, include_pico4_runtime_delta=True)), 1
            )
            self.assertEqual(
                len(
                    frico_dev.load_staging_plan(
                        repo_root=fake, include_steamframe=True, include_native=True, includes=("pico4-runtime",)
                    )
                ),
                13,
            )

            delta_path = fake / "system" / "base" / "manifests" / "pico4_runtime_delta.json"
            delta_orig = json.loads(delta_path.read_text(encoding="utf-8"))

            # 1. Refuses lavapipe_included=True
            bad = json.loads(json.dumps(delta_orig))
            bad["scope_boundaries"]["lavapipe_included"] = True
            delta_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "lavapipe_included=false"):
                frico_dev.load_staging_plan(repo_root=fake, include_pico4_runtime_delta=True)

            # 2. Refuses emulation-only vulkan-swrast smuggled into pico4-runtime
            bad = json.loads(json.dumps(delta_orig))
            bad["packages"][0]["filename"] = "vulkan-swrast-1:25.2.7-1-aarch64.pkg.tar.zst"
            delta_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "emulation-only"):
                frico_dev.load_staging_plan(repo_root=fake, include_pico4_runtime_delta=True)

            # 3. Refuses generic/arbitrary LicenseRef-* token
            bad = json.loads(json.dumps(delta_orig))
            bad["packages"][0]["licenses"] = ["LicenseRef-Arbitrary"]
            bad["packages"][0]["verified_spdx_license"] = "LicenseRef-Arbitrary"
            delta_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "unrecognized/non-FOSS license"):
                frico_dev.load_staging_plan(repo_root=fake, include_pico4_runtime_delta=True)

            # 4. Refuses unreviewed custom pkginfo_licenses
            bad = json.loads(json.dumps(delta_orig))
            bad["packages"][0]["pkginfo_licenses"] = ["custom"]
            delta_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "unrecognized/non-FOSS license"):
                frico_dev.load_staging_plan(repo_root=fake, include_pico4_runtime_delta=True)

            # 5. Refuses modified verified_spdx_license on reviewed pkginfo mapping (sqlite -> LicenseRef-Sqlite)
            bad = json.loads(json.dumps(delta_orig))
            bad["packages"][0]["name"] = "sqlite"
            bad["packages"][0]["pkginfo_licenses"] = ["LicenseRef-Sqlite"]
            bad["packages"][0]["verified_spdx_license"] = "MIT"
            delta_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "Unreviewed/modified verified_spdx_license"):
                frico_dev.load_staging_plan(repo_root=fake, include_pico4_runtime_delta=True)

            # 5b. Refuses legacy LGPL2.1 / GPL3 on unreviewed package (no broad allowlist widening)
            for legacy_token in ("LGPL2.1", "GPL3"):
                bad = json.loads(json.dumps(delta_orig))
                bad["packages"][0]["pkginfo_licenses"] = [legacy_token]
                delta_path.write_text(json.dumps(bad), encoding="utf-8")
                with self.assertRaisesRegex(frico_dev.DevToolError, "unrecognized/non-FOSS license"):
                    frico_dev.load_staging_plan(repo_root=fake, include_pico4_runtime_delta=True)

            # 5c. Refuses narrowed v4l-utils verified_spdx_license omitting GPL-2.0-or-later
            bad = json.loads(json.dumps(delta_orig))
            bad["packages"][0]["name"] = "v4l-utils"
            bad["packages"][0]["pkginfo_licenses"] = ["LGPL"]
            bad["packages"][0]["verified_spdx_license"] = "LGPL-2.1-or-later"
            delta_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "Unreviewed/modified verified_spdx_license"):
                frico_dev.load_staging_plan(repo_root=fake, include_pico4_runtime_delta=True)

            # 6. Refuses disallowed host
            bad = json.loads(json.dumps(delta_orig))
            bad["packages"][0]["url"] = "https://untrusted.example/python-test.pkg.tar.zst"
            delta_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "allowlist"):
                frico_dev.load_staging_plan(repo_root=fake, include_pico4_runtime_delta=True)

            # 7. Refuses foreign arch x86_64
            bad = json.loads(json.dumps(delta_orig))
            bad["packages"][0]["arch"] = "x86_64"
            delta_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, r"\.arch"):
                frico_dev.load_staging_plan(repo_root=fake, include_pico4_runtime_delta=True)

            # 8. Refuses symlinked pico4_runtime_delta.json
            outside = Path(td) / "outside_rt.json"
            outside.write_text(json.dumps(delta_orig), encoding="utf-8")
            delta_path.unlink()
            os.symlink(outside, delta_path)
            with self.assertRaisesRegex(frico_dev.DevToolError, "symlinked manifest"):
                frico_dev.load_staging_plan(repo_root=fake, include_pico4_runtime_delta=True)
            delta_path.unlink()
            delta_path.write_text(json.dumps(delta_orig), encoding="utf-8")

            # 9. Refuses unknown reused_manifests path escape from profile-inputs CLI
            cli_path = fake / "system" / "base" / "src" / "frico_system_base" / "cli.py"
            cli_orig = cli_path.read_text(encoding="utf-8")
            cli_path.write_text(
                cli_orig.replace("system/network/network_pins.json", "../outside/evil.json"),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(frico_dev.DevToolError, "Unsupported reused manifest"):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("pico4-runtime",)
                )
            cli_path.write_text(cli_orig, encoding="utf-8")

            # 10. Refuses SHA-256 conflict on shared systemd package
            cli_path.write_text(
                cli_orig.replace(_sha256_bytes(b"SYSTEMD-BYTES-0123"), "e" * 64),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(frico_dev.DevToolError, "Conflicting SHA-256"):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("pico4-runtime",)
                )
            cli_path.write_text(cli_orig, encoding="utf-8")

            # 11. Refuses missing or empty pkginfo_licenses and empty licenses metadata
            bad = json.loads(json.dumps(delta_orig))
            bad["packages"][0].pop("pkginfo_licenses", None)
            delta_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, r"pkginfo_licenses"):
                frico_dev.load_staging_plan(repo_root=fake, include_pico4_runtime_delta=True)

            bad = json.loads(json.dumps(delta_orig))
            bad["packages"][0]["pkginfo_licenses"] = []
            delta_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, r"pkginfo_licenses must not be empty"):
                frico_dev.load_staging_plan(repo_root=fake, include_pico4_runtime_delta=True)

            bad = json.loads(json.dumps(delta_orig))
            bad["packages"][0]["licenses"] = []
            delta_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, r"\.licenses must not be empty"):
                frico_dev.load_staging_plan(repo_root=fake, include_pico4_runtime_delta=True)
            delta_path.write_text(json.dumps(delta_orig), encoding="utf-8")

            # 12. Refuses delta pin/license mismatch or unverified delta filename from profile-inputs CLI
            cli_path.write_text(
                cli_orig.replace('"sha256": pkg["sha256"],', '"sha256": "a" * 64,'),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(frico_dev.DevToolError, "pico4-runtime delta pin mismatch"):
                frico_dev.load_staging_plan(repo_root=fake, include_pico4_runtime_delta=True)

            cli_path.write_text(
                cli_orig.replace('"filename": pkg["filename"],', '"filename": "rogue-delta.pkg.tar.zst",'),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(frico_dev.DevToolError, "is missing from"):
                frico_dev.load_staging_plan(repo_root=fake, include_pico4_runtime_delta=True)

            cli_path.write_text(
                cli_orig.replace('"licenses": list(pkg["licenses"]),', '"licenses": ["MIT"],'),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(frico_dev.DevToolError, "pico4-runtime delta license mismatch"):
                frico_dev.load_staging_plan(repo_root=fake, include_pico4_runtime_delta=True)
            cli_path.write_text(cli_orig, encoding="utf-8")

    def test_shipped_manifest_gamescope_matches_layer_inputs_implies_pico4_runtime_and_excludes_lavapipe(self) -> None:
        env = os.environ.copy()
        env["PYTHONPATH"] = str((REPO_ROOT / "system" / "gamescope" / "src").resolve())
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        res = subprocess.run(
            [sys.executable, "-m", "frico_system_gamescope", "layer-inputs", "--format", "json"],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        canonical = json.loads(res.stdout)
        self.assertEqual(canonical["layer_name"], "gamescope-xwayland")
        self.assertEqual(canonical["compatible_base_profile"], "pico4-runtime")
        self.assertEqual(canonical["package_count"], 53)
        self.assertEqual(canonical["delta_package_count"], 48)
        self.assertEqual(canonical["reused_package_count"], 5)
        self.assertEqual(canonical["delta_compressed_bytes"], 20_236_957)
        self.assertTrue(canonical["lavapipe_excluded"])
        self.assertTrue(canonical["proprietary_excluded"])
        self.assertTrue(canonical["steamvr_excluded"])

        # 1. --steamframe --include gamescope implies pico4-runtime (127 + 48 = 175 unique files), zero Lavapipe
        sf_gs = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_steamframe=True,
            includes=("gamescope",),
        )
        sf_rt_gs = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_steamframe=True,
            includes=("pico4-runtime", "gamescope"),
        )
        self.assertEqual([(i.filename, i.sha256) for i in sf_gs], [(i.filename, i.sha256) for i in sf_rt_gs])
        sf_gs_by_name = {i.filename: i for i in sf_gs}
        self.assertEqual(len(sf_gs), 175)
        self.assertEqual(len(sf_gs_by_name), 175)
        self.assertIn("lm_sensors-1:3.6.2-1.2-aarch64.pkg.tar.zst", sf_gs_by_name)
        for pkg in canonical["all_packages"]:
            fn = pkg["filename"]
            self.assertIn(fn, sf_gs_by_name)
            self.assertEqual(sf_gs_by_name[fn].sha256, pkg["sha256"])
            self.assertEqual(sf_gs_by_name[fn].expected_size, pkg["size_bytes"])
        for forbidden_emu in (
            "vulkan-swrast-1:25.2.7-1-aarch64.pkg.tar.zst",
            "llvm-libs-21.1.5-1-aarch64.pkg.tar.zst",
        ):
            self.assertNotIn(forbidden_emu, sf_gs_by_name)

        # 2. --steamframe --native --include gamescope: 178 unique files, zero Lavapipe, <= cap
        sf_nat_gs = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_steamframe=True,
            include_native=True,
            includes=("gamescope",),
        )
        sf_nat_gs_names = {i.filename for i in sf_nat_gs}
        self.assertEqual(len(sf_nat_gs), 178)
        self.assertEqual(len(sf_nat_gs_names), 178)
        self.assertNotIn("vulkan-swrast-1:25.2.7-1-aarch64.pkg.tar.zst", sf_nat_gs_names)
        known_178 = sum(i.expected_size for i in sf_nat_gs if i.expected_size is not None)
        self.assertLessEqual(known_178, frico_dev.MAX_TOTAL_FETCH_BYTES)

        # 3. Full combined all-includes (137 + 48 = 185 unique files), <= cap
        all_185 = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_steamframe=True,
            include_native=True,
            includes=("xr-service", "turnip", "audio", "network", "pico4-runtime", "gamescope"),
        )
        self.assertEqual(len(all_185), 185)
        self.assertEqual(len({i.filename for i in all_185}), 185)
        known_185 = sum(i.expected_size for i in all_185 if i.expected_size is not None)
        self.assertLessEqual(known_185, frico_dev.MAX_TOTAL_FETCH_BYTES)

        # 4. Mode refusal without --steamframe
        with self.assertRaisesRegex(frico_dev.DevToolError, "requires --steamframe"):
            frico_dev.load_staging_plan(repo_root=REPO_ROOT, includes=("gamescope",))

    def test_gamescope_negative_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake = Path(td) / "repo"
            _write_fake_repo(
                fake,
                base_url="https://github.com/example",
                kernel_bytes=b"K" * 16,
                pkg_bytes=b"P" * 16,
                xr_bytes=b"X" * 16,
                sys_bytes=b"S" * 16,
            )
            delta_path = fake / "system" / "gamescope" / "manifests" / "pico4_gamescope_delta.json"
            delta_orig = json.loads(delta_path.read_text(encoding="utf-8"))
            cli_path = fake / "system" / "gamescope" / "src" / "frico_system_gamescope" / "cli.py"
            cli_orig = cli_path.read_text(encoding="utf-8")

            # Sanity: valid fake repo succeeds and implies pico4-runtime
            ok_plan = frico_dev.load_staging_plan(
                repo_root=fake, include_steamframe=True, includes=("gamescope",)
            )
            ok_names = {i.filename for i in ok_plan}
            self.assertIn("python-test.pkg.tar.zst", ok_names)
            self.assertIn("overpressure-gamescope-test.pkg.tar.zst", ok_names)
            self.assertIn("svt-av1-test.pkg.tar.zst", ok_names)
            self.assertIn("libavif-test.pkg.tar.zst", ok_names)

            # 1. Refuses lavapipe_included=true in scope_boundaries
            bad = json.loads(json.dumps(delta_orig))
            bad["scope_boundaries"]["lavapipe_included"] = True
            delta_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "lavapipe_included=false"):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True, includes=("gamescope",))

            # 2. Refuses steamvr_or_steam_client_included=true
            bad = json.loads(json.dumps(delta_orig))
            bad["scope_boundaries"]["steamvr_or_steam_client_included"] = True
            delta_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "steamvr_or_steam_client_included=false"):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True, includes=("gamescope",))

            # 3. Refuses smuggled emulation-only package name (vulkan-swrast)
            bad = json.loads(json.dumps(delta_orig))
            bad["packages"][2]["filename"] = "vulkan-swrast-smuggled.pkg.tar.zst"
            delta_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "emulation-only artifact"):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True, includes=("gamescope",))

            # 4. Refuses unapproved overpressure_lock_match=False on non-overpressure-gamescope package
            bad = json.loads(json.dumps(delta_orig))
            bad["packages"][2]["overpressure_lock_match"] = False
            delta_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "overpressure_lock_match=true"):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True, includes=("gamescope",))

            # 5. Refuses arbitrary LicenseRef-* wildcard
            bad = json.loads(json.dumps(delta_orig))
            bad["packages"][2]["pkginfo_licenses"] = ["LicenseRef-Unreviewed"]
            delta_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "unrecognized/non-FOSS"):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True, includes=("gamescope",))

            # 6. Refuses modified verified_spdx_license on reviewed pkginfo mapping (libavif)
            bad = json.loads(json.dumps(delta_orig))
            bad["packages"][2]["verified_spdx_license"] = "MIT"
            delta_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "Unreviewed/modified verified_spdx_license"):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True, includes=("gamescope",))

            # 7. Refuses standalone AOM-Patent-1.0 on an unrelated package
            bad = json.loads(json.dumps(delta_orig))
            bad["packages"][2]["pkginfo_licenses"] = ["BSD-2-Clause"]
            bad["packages"][2]["verified_spdx_license"] = "AOM-Patent-1.0"
            delta_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "unrecognized/non-FOSS"):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True, includes=("gamescope",))

            # 8. Refuses disallowed host
            bad = json.loads(json.dumps(delta_orig))
            bad["packages"][0]["url"] = "https://evil.example.invalid/overpressure-gamescope-test.pkg.tar.zst"
            delta_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "outside the pinned public FOSS allowlist"):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True, includes=("gamescope",))

            # 9. Refuses foreign arch x86_64
            bad = json.loads(json.dumps(delta_orig))
            bad["packages"][0]["arch"] = "x86_64"
            delta_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, r"\.arch"):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True, includes=("gamescope",))

            # 10. Refuses symlinked pico4_gamescope_delta.json
            outside = Path(td) / "outside_gs.json"
            outside.write_text(json.dumps(delta_orig), encoding="utf-8")
            delta_path.unlink()
            os.symlink(outside, delta_path)
            with self.assertRaisesRegex(frico_dev.DevToolError, "symlinked manifest"):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True, includes=("gamescope",))
            delta_path.unlink()
            delta_path.write_text(json.dumps(delta_orig), encoding="utf-8")

            # 11. Refuses unknown reused_manifests escape from layer-inputs CLI
            cli_path.write_text(
                cli_orig.replace(
                    "steamframe/manifests/steamframe_systemd_257_foss.json",
                    "../outside/evil.json",
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(frico_dev.DevToolError, "Unexpected gamescope reused manifest"):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True, includes=("gamescope",))
            cli_path.write_text(cli_orig, encoding="utf-8")

            # 12. Refuses SHA-256 conflict on reused base package
            cli_path.write_text(
                cli_orig.replace(_sha256_bytes(b"SYSTEMD-BYTES-0123"), "f" * 64),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(frico_dev.DevToolError, "Conflicting SHA-256"):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True, includes=("gamescope",))
            cli_path.write_text(cli_orig, encoding="utf-8")

    def test_fetch_cli_rejects_arbitrary_manifest_flag(self) -> None:
        parser = frico_dev.build_parser()
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as ctx:
            parser.parse_args(["fetch-inputs", "--dest", "/tmp/x", "--manifest", "/tmp/evil.json"])
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("--manifest", err.getvalue())

    def test_refuses_proprietary_license_and_disallowed_host(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake = Path(td) / "repo"
            _write_fake_repo(
                fake,
                base_url="https://github.com/example",
                kernel_bytes=b"k" * 16,
                pkg_bytes=b"p" * 16,
                xr_bytes=b"x" * 16,
                sys_bytes=b"s" * 16,
            )
            mpath = fake / "vm" / "manifests" / "holo_core_aarch64_preview.json"
            data = json.loads(mpath.read_text(encoding="utf-8"))
            data["packages"][0]["license"] = ["Proprietary EULA"]
            mpath.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "non-FOSS"):
                frico_dev.load_staging_plan(repo_root=fake)

            data["packages"][0]["license"] = ["0BSD"]
            data["packages"][0]["url"] = "https://untrusted.example/filesystem-test.pkg.tar.zst"
            mpath.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "allowlist"):
                frico_dev.load_staging_plan(repo_root=fake)


class TestFetchInputsLoopback(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.fake_repo = self.root / "repo"
        self.kernel_bytes = b"KERNEL-BYTES-" + os.urandom(64)
        self.pkg_bytes = b"PKG-BYTES-" + os.urandom(64)
        self.xr_bytes = b"XR-BYTES-" + os.urandom(64)
        self.sys_bytes = b"SYS-BYTES-" + os.urandom(64)
        self.systemd_bytes = b"SYSTEMD-BYTES-" + os.urandom(64)
        self.target_bytes = b"TARGET-BYTES-" + os.urandom(64)
        self.vk_loader_bytes = b"VULKAN-LOADER-" + os.urandom(64)
        self.dtb_bytes = b"DTB-BYTES-" + os.urandom(32)
        self.kcfg_bytes = b"CONFIG_EXT4_FS=y\n" + os.urandom(16)
        self.kver_bytes = b"7.2.0-pico4\n"
        self.drv_extra_bytes = b"BLAS-BYTES-" + os.urandom(32)
        self.rt_extra_bytes = b"LIBBSD-BYTES-" + os.urandom(32)
        self.audio_bytes = b"PW-168-" + os.urandom(32)
        self.audio_mm_bytes = b"PW-149-MM-" + os.urandom(32)
        self.turnip_mesa_bytes = b"TURNIP-MESA-" + os.urandom(32)
        self.turnip_disp_bytes = b"LIBDISP-INFO-" + os.urandom(32)
        self.lavapipe_bytes = b"LAVAPIPE-SWRAST-" + os.urandom(32)
        self.net_nm_bytes = b"NM-152-" + os.urandom(32)
        self.net_krb5_bytes = b"KRB5-MIT-" + os.urandom(32)
        self.net_lock_bytes = b"networkmanager=1.52.1-1.1\n" + os.urandom(16)
        self.pico4_rt_bytes = b"PYTHON-313-" + os.urandom(32)
        self.gamescope_bytes = b"GAMESCOPE-31628-" + os.urandom(32)
        self.gamescope_svt_bytes = b"SVT-AV1-312-" + os.urandom(32)
        self.gamescope_avif_bytes = b"LIBAVIF-130-" + os.urandom(32)
        self.sums_bytes = (
            f"{_sha256_bytes(self.sys_bytes)}  pico4-base-test.pkg.tar.zst\n"
            f"{_sha256_bytes(self.target_bytes)}  pico4-monado-test.pkg.tar.zst\n"
        ).encode("utf-8")
        self.routes: dict[str, tuple[int, dict[str, str], bytes]] = {}
        self.seen_requests: list[tuple[str, dict[str, str]]] = []

        test_case = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                test_case.seen_requests.append((self.path, dict(self.headers.items())))
                status, headers, body = test_case.routes.get(
                    self.path, (404, {}, b"not found")
                )
                self.send_response(status)
                for key, val in headers.items():
                    self.send_header(key, val)
                self.end_headers()
                if body:
                    self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:
                return

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{port}"
        self.routes = {
            "/redirect-kernel": (
                302,
                {"Location": f"{self.base_url}/phoenix-7.2-15-Image.gz"},
                b"",
            ),
            "/phoenix-7.2-15-Image.gz": (
                200,
                {"Content-Length": str(len(self.kernel_bytes))},
                self.kernel_bytes,
            ),
            "/filesystem-test.pkg.tar.zst": (
                200,
                {"Content-Length": str(len(self.pkg_bytes))},
                self.pkg_bytes,
            ),
            "/openxr-test.pkg.tar.zst": (
                200,
                {"Content-Length": str(len(self.xr_bytes))},
                self.xr_bytes,
            ),
            "/pico4-base-test.pkg.tar.zst": (
                200,
                {"Content-Length": str(len(self.sys_bytes))},
                self.sys_bytes,
            ),
            "/systemd-test.pkg.tar.zst": (
                200,
                {"Content-Length": str(len(self.systemd_bytes))},
                self.systemd_bytes,
            ),
            "/pico4-monado-test.pkg.tar.zst": (
                200,
                {"Content-Length": str(len(self.target_bytes))},
                self.target_bytes,
            ),
            "/SHA256SUMS": (
                200,
                {"Content-Length": str(len(self.sums_bytes))},
                self.sums_bytes,
            ),
            "/vulkan-icd-loader-test.pkg.tar.zst": (
                200,
                {"Content-Length": str(len(self.vk_loader_bytes))},
                self.vk_loader_bytes,
            ),
            "/sm8250-pico4-phoenix.dtb": (
                200,
                {"Content-Length": str(len(self.dtb_bytes))},
                self.dtb_bytes,
            ),
            "/config": (
                200,
                {"Content-Length": str(len(self.kcfg_bytes))},
                self.kcfg_bytes,
            ),
            "/version": (
                200,
                {"Content-Length": str(len(self.kver_bytes))},
                self.kver_bytes,
            ),
            "/blas-test.pkg.tar.zst": (
                200,
                {"Content-Length": str(len(self.drv_extra_bytes))},
                self.drv_extra_bytes,
            ),
            "/libbsd-test.pkg.tar.zst": (
                200,
                {"Content-Length": str(len(self.rt_extra_bytes))},
                self.rt_extra_bytes,
            ),
            "/libpipewire-1:1.6.8-1.2-aarch64.pkg.tar.zst": (
                200,
                {"Content-Length": str(len(self.audio_bytes))},
                self.audio_bytes,
            ),
            "/libpipewire-1:1.4.9-1-aarch64.pkg.tar.zst": (
                200,
                {"Content-Length": str(len(self.audio_mm_bytes))},
                self.audio_mm_bytes,
            ),
            "/deckard-mesa-test.pkg.tar.zst": (
                200,
                {"Content-Length": str(len(self.turnip_mesa_bytes))},
                self.turnip_mesa_bytes,
            ),
            "/overpressure-libdisplay-info-test.pkg.tar.zst": (
                200,
                {"Content-Length": str(len(self.turnip_disp_bytes))},
                self.turnip_disp_bytes,
            ),
            "/vulkan-swrast-test.pkg.tar.zst": (
                200,
                {"Content-Length": str(len(self.lavapipe_bytes))},
                self.lavapipe_bytes,
            ),
            "/redirect-packages-lock": (
                302,
                {"Location": f"{self.base_url}/packages.lock"},
                b"",
            ),
            "/packages.lock": (
                200,
                {"Content-Length": str(len(self.net_lock_bytes))},
                self.net_lock_bytes,
            ),
            "/networkmanager-test.pkg.tar.zst": (
                200,
                {"Content-Length": str(len(self.net_nm_bytes))},
                self.net_nm_bytes,
            ),
            "/krb5-test.pkg.tar.zst": (
                200,
                {"Content-Length": str(len(self.net_krb5_bytes))},
                self.net_krb5_bytes,
            ),
            "/python-test.pkg.tar.zst": (
                200,
                {"Content-Length": str(len(self.pico4_rt_bytes))},
                self.pico4_rt_bytes,
            ),
            "/overpressure-gamescope-test.pkg.tar.zst": (
                200,
                {"Content-Length": str(len(self.gamescope_bytes))},
                self.gamescope_bytes,
            ),
            "/svt-av1-test.pkg.tar.zst": (
                200,
                {"Content-Length": str(len(self.gamescope_svt_bytes))},
                self.gamescope_svt_bytes,
            ),
            "/libavif-test.pkg.tar.zst": (
                200,
                {"Content-Length": str(len(self.gamescope_avif_bytes))},
                self.gamescope_avif_bytes,
            ),
        }
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

        _write_fake_repo(
            self.fake_repo,
            base_url=self.base_url,
            kernel_bytes=self.kernel_bytes,
            pkg_bytes=self.pkg_bytes,
            xr_bytes=self.xr_bytes,
            sys_bytes=self.sys_bytes,
            systemd_bytes=self.systemd_bytes,
            target_bytes=self.target_bytes,
            sums_bytes=self.sums_bytes,
            vk_loader_bytes=self.vk_loader_bytes,
            dtb_bytes=self.dtb_bytes,
            kcfg_bytes=self.kcfg_bytes,
            kver_bytes=self.kver_bytes,
            drv_extra_bytes=self.drv_extra_bytes,
            rt_extra_bytes=self.rt_extra_bytes,
            audio_bytes=self.audio_bytes,
            audio_mm_bytes=self.audio_mm_bytes,
            turnip_mesa_bytes=self.turnip_mesa_bytes,
            turnip_disp_bytes=self.turnip_disp_bytes,
            lavapipe_bytes=self.lavapipe_bytes,
            net_nm_bytes=self.net_nm_bytes,
            net_krb5_bytes=self.net_krb5_bytes,
            net_lock_bytes=self.net_lock_bytes,
            pico4_rt_bytes=self.pico4_rt_bytes,
            gamescope_bytes=self.gamescope_bytes,
            gamescope_svt_bytes=self.gamescope_svt_bytes,
            gamescope_avif_bytes=self.gamescope_avif_bytes,
            sys_pkg_limit=512,
        )

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self._tmp.cleanup()

    def test_stages_verified_files_into_new_private_dir_and_follows_allowed_redirect(self) -> None:
        dest = self.root / "staged-inputs"
        result = frico_dev.stage_inputs(
            dest=dest,
            repo_root=self.fake_repo,
            kernel_profile="phoenix-7.2-15",
            include_xr=True,
            include_system_subset=True,
            allowed_initial_hosts=frozenset({"127.0.0.1"}),
            allowed_redirect_hosts=frozenset({"127.0.0.1"}),
            allowed_schemes=frozenset({"http"}),
        )
        self.assertEqual(result["mode"], "staged")
        self.assertEqual(result["file_count"], 4)
        self.assertFalse(result["executed_or_installed"])
        self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o700)

        for fname, expected in (
            ("phoenix-7.2-15-Image.gz", self.kernel_bytes),
            ("filesystem-test.pkg.tar.zst", self.pkg_bytes),
            ("openxr-test.pkg.tar.zst", self.xr_bytes),
            ("pico4-base-test.pkg.tar.zst", self.sys_bytes),
        ):
            fpath = dest / fname
            self.assertTrue(fpath.is_file())
            self.assertEqual(stat.S_IMODE(fpath.stat().st_mode), 0o600)
            self.assertEqual(fpath.read_bytes(), expected)

    def test_stages_steamframe_integrated_flat_dir_dedups_and_rolls_back_tampered_sums(self) -> None:
        dest = self.root / "staged-steamframe"
        result = frico_dev.stage_inputs(
            dest=dest,
            repo_root=self.fake_repo,
            kernel_profile="phoenix-7.2-15",
            include_xr=True,
            include_steamframe=True,
            allowed_initial_hosts=frozenset({"127.0.0.1"}),
            allowed_redirect_hosts=frozenset({"127.0.0.1"}),
            allowed_schemes=frozenset({"http"}),
        )
        self.assertEqual(result["mode"], "staged")
        self.assertTrue(result["include_steamframe"])
        self.assertEqual(result["file_count"], 8)
        self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o700)
        self.assertFalse((dest / "debian-trixie-arm64-linux").exists())
        self.assertFalse((self.fake_repo / "target" / "src" / "frico_target" / "__pycache__").exists())
        self.assertFalse((self.fake_repo / "xr" / "tools" / "__pycache__").exists())

        for fname, expected in (
            ("phoenix-7.2-15-Image.gz", self.kernel_bytes),
            ("filesystem-test.pkg.tar.zst", self.pkg_bytes),
            ("openxr-test.pkg.tar.zst", self.xr_bytes),
            ("pico4-base-test.pkg.tar.zst", self.sys_bytes),
            ("systemd-test.pkg.tar.zst", self.systemd_bytes),
            ("pico4-monado-test.pkg.tar.zst", self.target_bytes),
            ("SHA256SUMS", self.sums_bytes),
            ("vulkan-icd-loader-test.pkg.tar.zst", self.vk_loader_bytes),
        ):
            fpath = dest / fname
            self.assertTrue(fpath.is_file())
            self.assertEqual(stat.S_IMODE(fpath.stat().st_mode), 0o600)
            self.assertEqual(fpath.read_bytes(), expected)

        # Tampered SHA256SUMS must fail closed and roll back cleanly.
        self.routes["/SHA256SUMS"] = (200, {}, b"tampered-checksums\n")
        bad_dest = self.root / "staged-steamframe-bad-sums"
        with self.assertRaisesRegex(frico_dev.DevToolError, "SHA-256 mismatch"):
            frico_dev.stage_inputs(
                dest=bad_dest,
                repo_root=self.fake_repo,
                kernel_profile="phoenix-7.2-15",
                include_xr=True,
                include_steamframe=True,
                allowed_initial_hosts=frozenset({"127.0.0.1"}),
                allowed_redirect_hosts=frozenset({"127.0.0.1"}),
                allowed_schemes=frozenset({"http"}),
            )
        self.assertFalse(os.path.lexists(bad_dest))

    def test_stages_native_and_segregated_audio_mismatch_fixtures_with_rollback(self) -> None:
        # 1. Standalone --native skips Holo/QEMU files and uses phoenix-7.2-15-Image.gz alias
        nat_dest = self.root / "staged-native"
        nat_res = frico_dev.stage_inputs(
            dest=nat_dest,
            repo_root=self.fake_repo,
            include_native=True,
            allowed_initial_hosts=frozenset({"127.0.0.1"}),
            allowed_redirect_hosts=frozenset({"127.0.0.1"}),
            allowed_schemes=frozenset({"http"}),
        )
        self.assertEqual(nat_res["file_count"], 7)
        self.assertTrue(nat_res["include_native"])
        self.assertFalse(nat_res["include_xr"])
        self.assertEqual(stat.S_IMODE(nat_dest.stat().st_mode), 0o700)
        self.assertTrue((nat_dest / "phoenix-7.2-15-Image.gz").is_file())
        self.assertTrue((nat_dest / "sm8250-pico4-phoenix.dtb").is_file())
        self.assertTrue((nat_dest / "config").is_file())
        self.assertTrue((nat_dest / "version").is_file())
        self.assertFalse((nat_dest / "filesystem-test.pkg.tar.zst").exists())
        self.assertFalse((nat_dest / "openxr-test.pkg.tar.zst").exists())
        self.assertFalse((self.fake_repo / "native" / "src" / "frico_native" / "__pycache__").exists())

        # 2. Combined --native --steamframe --include xr-runtime --include audio --include audio-mismatch-fixtures
        full_dest = self.root / "staged-unified"
        full_res = frico_dev.stage_inputs(
            dest=full_dest,
            repo_root=self.fake_repo,
            include_native=True,
            include_steamframe=True,
            includes=("xr-runtime", "audio", "audio-mismatch-fixtures"),
            allowed_initial_hosts=frozenset({"127.0.0.1"}),
            allowed_redirect_hosts=frozenset({"127.0.0.1"}),
            allowed_schemes=frozenset({"http"}),
        )
        self.assertEqual(full_res["file_count"], 15)
        self.assertEqual(full_res["includes"], ["xr-runtime", "audio", "audio-mismatch-fixtures"])
        self.assertTrue((full_dest / "blas-test.pkg.tar.zst").is_file())
        self.assertTrue((full_dest / "libbsd-test.pkg.tar.zst").is_file())
        self.assertTrue((full_dest / "libpipewire-1:1.6.8-1.2-aarch64.pkg.tar.zst").is_file())
        # Incompatible 1.4.9 fixture MUST NOT be in flat root, MUST be in segregated 0700 subdir
        self.assertFalse((full_dest / "libpipewire-1:1.4.9-1-aarch64.pkg.tar.zst").exists())
        seg_dir = full_dest / frico_dev.AUDIO_MISMATCH_SUBDIR
        seg_file = seg_dir / "libpipewire-1:1.4.9-1-aarch64.pkg.tar.zst"
        self.assertEqual(stat.S_IMODE(seg_dir.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(seg_file.stat().st_mode), 0o600)
        self.assertEqual(seg_file.read_bytes(), self.audio_mm_bytes)

        # 3. Tampered segregated mismatch fixture rolls back segregated subdirs + flat files cleanly
        self.routes["/libpipewire-1:1.4.9-1-aarch64.pkg.tar.zst"] = (
            200,
            {"Content-Length": str(len(self.audio_mm_bytes))},
            b"X" * len(self.audio_mm_bytes),
        )
        rb_dest = self.root / "staged-unified-rollback"
        with self.assertRaisesRegex(frico_dev.DevToolError, "SHA-256 mismatch"):
            frico_dev.stage_inputs(
                dest=rb_dest,
                repo_root=self.fake_repo,
                include_native=True,
                include_steamframe=True,
                includes=("xr-driver", "audio", "audio-mismatch-fixtures"),
                allowed_initial_hosts=frozenset({"127.0.0.1"}),
                allowed_redirect_hosts=frozenset({"127.0.0.1"}),
                allowed_schemes=frozenset({"http"}),
            )
        self.assertFalse(os.path.lexists(rb_dest))

    def test_stages_steamframe_xr_service_and_turnip_with_perms_and_rollback(self) -> None:
        dest = self.root / "staged-xr-service-turnip"
        result = frico_dev.stage_inputs(
            dest=dest,
            repo_root=self.fake_repo,
            include_steamframe=True,
            includes=("xr-service", "turnip"),
            allowed_initial_hosts=frozenset({"127.0.0.1"}),
            allowed_redirect_hosts=frozenset({"127.0.0.1"}),
            allowed_schemes=frozenset({"http"}),
        )
        self.assertEqual(result["mode"], "staged")
        self.assertEqual(result["file_count"], 13)
        self.assertEqual(result["includes"], ["xr-service", "turnip"])
        self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o700)
        self.assertFalse((self.fake_repo / "xr" / "tools" / "__pycache__").exists())
        for fname, expected in (
            ("deckard-mesa-test.pkg.tar.zst", self.turnip_mesa_bytes),
            ("overpressure-libdisplay-info-test.pkg.tar.zst", self.turnip_disp_bytes),
            ("vulkan-swrast-test.pkg.tar.zst", self.lavapipe_bytes),
            ("blas-test.pkg.tar.zst", self.drv_extra_bytes),
            ("libbsd-test.pkg.tar.zst", self.rt_extra_bytes),
        ):
            fpath = dest / fname
            self.assertTrue(fpath.is_file())
            self.assertEqual(stat.S_IMODE(fpath.stat().st_mode), 0o600)
            self.assertEqual(fpath.read_bytes(), expected)
        self.assertFalse((dest / "vulkan-freedreno-fallback-test.pkg.tar.zst").exists())

        # Tampered Lavapipe archive triggers SHA-256 mismatch and clean rollback.
        self.routes["/vulkan-swrast-test.pkg.tar.zst"] = (
            200,
            {"Content-Length": str(len(self.lavapipe_bytes))},
            b"Z" * len(self.lavapipe_bytes),
        )
        bad_dest = self.root / "staged-xr-service-bad"
        with self.assertRaisesRegex(frico_dev.DevToolError, "SHA-256 mismatch"):
            frico_dev.stage_inputs(
                dest=bad_dest,
                repo_root=self.fake_repo,
                include_steamframe=True,
                includes=("xr-service", "turnip"),
                allowed_initial_hosts=frozenset({"127.0.0.1"}),
                allowed_redirect_hosts=frozenset({"127.0.0.1"}),
                allowed_schemes=frozenset({"http"}),
            )
        self.assertFalse(os.path.lexists(bad_dest))

    def test_stages_network_delta_and_steamframe_network_with_redirect_and_rollback(self) -> None:
        # 1. Delta-only staging (3 files: networkmanager, krb5, redirected packages.lock)
        delta_dest = self.root / "staged-net-delta"
        delta_res = frico_dev.stage_inputs(
            dest=delta_dest,
            repo_root=self.fake_repo,
            include_network_delta=True,
            allowed_initial_hosts=frozenset({"127.0.0.1"}),
            allowed_redirect_hosts=frozenset({"127.0.0.1"}),
            allowed_schemes=frozenset({"http"}),
        )
        self.assertEqual(delta_res["mode"], "staged")
        self.assertTrue(delta_res["include_network_delta"])
        self.assertFalse(delta_res["include_xr"])
        self.assertEqual(delta_res["file_count"], 3)
        self.assertEqual(stat.S_IMODE(delta_dest.stat().st_mode), 0o700)
        for fname, expected in (
            ("networkmanager-test.pkg.tar.zst", self.net_nm_bytes),
            ("krb5-test.pkg.tar.zst", self.net_krb5_bytes),
            ("packages.lock", self.net_lock_bytes),
        ):
            fpath = delta_dest / fname
            self.assertEqual(stat.S_IMODE(fpath.stat().st_mode), 0o600)
            self.assertEqual(fpath.read_bytes(), expected)
        self.assertFalse((delta_dest / "phoenix-7.2-15-Image.gz").exists())

        # 2. Combined --steamframe --include network stages reused sibling files without duplicates
        comb_dest = self.root / "staged-sf-net"
        comb_res = frico_dev.stage_inputs(
            dest=comb_dest,
            repo_root=self.fake_repo,
            include_steamframe=True,
            includes=("network",),
            allowed_initial_hosts=frozenset({"127.0.0.1"}),
            allowed_redirect_hosts=frozenset({"127.0.0.1"}),
            allowed_schemes=frozenset({"http"}),
        )
        self.assertEqual(comb_res["file_count"], 15)
        for reused in ("blas-test.pkg.tar.zst", "libbsd-test.pkg.tar.zst", "config", "sm8250-pico4-phoenix.dtb"):
            self.assertTrue((comb_dest / reused).is_file())

        # 3. Tampered packages.lock triggers SHA-256 mismatch and clean rollback
        self.routes["/packages.lock"] = (
            200,
            {"Content-Length": str(len(self.net_lock_bytes))},
            b"Q" * len(self.net_lock_bytes),
        )
        bad_dest = self.root / "staged-net-bad"
        with self.assertRaisesRegex(frico_dev.DevToolError, "SHA-256 mismatch"):
            frico_dev.stage_inputs(
                dest=bad_dest,
                repo_root=self.fake_repo,
                include_network_delta=True,
                allowed_initial_hosts=frozenset({"127.0.0.1"}),
                allowed_redirect_hosts=frozenset({"127.0.0.1"}),
                allowed_schemes=frozenset({"http"}),
            )
        self.assertFalse(os.path.lexists(bad_dest))

    def test_stages_pico4_runtime_and_delta_with_rollback(self) -> None:
        # 1. Delta-only staging (1 file: python-test.pkg.tar.zst)
        d_dest = self.root / "staged-rt-delta"
        d_res = frico_dev.stage_inputs(
            dest=d_dest,
            repo_root=self.fake_repo,
            include_pico4_runtime_delta=True,
            allowed_initial_hosts=frozenset({"127.0.0.1"}),
            allowed_redirect_hosts=frozenset({"127.0.0.1"}),
            allowed_schemes=frozenset({"http"}),
        )
        self.assertEqual(d_res["file_count"], 1)
        self.assertTrue(d_res["include_pico4_runtime_delta"])
        self.assertFalse(d_res["include_xr"])
        self.assertEqual((d_dest / "python-test.pkg.tar.zst").read_bytes(), self.pico4_rt_bytes)

        # 2. Combined --steamframe --native --include pico4-runtime stages all 13 unique files cleanly
        c_dest = self.root / "staged-sf-nat-rt"
        c_res = frico_dev.stage_inputs(
            dest=c_dest,
            repo_root=self.fake_repo,
            include_steamframe=True,
            include_native=True,
            includes=("pico4-runtime",),
            allowed_initial_hosts=frozenset({"127.0.0.1"}),
            allowed_redirect_hosts=frozenset({"127.0.0.1"}),
            allowed_schemes=frozenset({"http"}),
        )
        self.assertEqual(c_res["file_count"], 13)
        self.assertEqual((c_dest / "python-test.pkg.tar.zst").read_bytes(), self.pico4_rt_bytes)
        self.assertEqual((c_dest / "krb5-test.pkg.tar.zst").read_bytes(), self.net_krb5_bytes)
        self.assertFalse((c_dest / "vulkan-swrast-test.pkg.tar.zst").exists())

        # 3. Tampered python archive rolls back cleanly
        self.routes["/python-test.pkg.tar.zst"] = (
            200,
            {"Content-Length": str(len(self.pico4_rt_bytes))},
            b"P" * len(self.pico4_rt_bytes),
        )
        bad_dest = self.root / "staged-rt-bad"
        with self.assertRaisesRegex(frico_dev.DevToolError, "SHA-256 mismatch"):
            frico_dev.stage_inputs(
                dest=bad_dest,
                repo_root=self.fake_repo,
                include_pico4_runtime_delta=True,
                allowed_initial_hosts=frozenset({"127.0.0.1"}),
                allowed_redirect_hosts=frozenset({"127.0.0.1"}),
                allowed_schemes=frozenset({"http"}),
            )
        self.assertFalse(os.path.lexists(bad_dest))

    def test_stages_gamescope_with_pico4_runtime_and_rollback(self) -> None:
        # 1. --steamframe --native --include gamescope implies pico4-runtime + adds 3 delta files (13 + 3 = 16)
        gs_dest = self.root / "staged-sf-nat-gs"
        gs_res = frico_dev.stage_inputs(
            dest=gs_dest,
            repo_root=self.fake_repo,
            include_steamframe=True,
            include_native=True,
            includes=("gamescope",),
            allowed_initial_hosts=frozenset({"127.0.0.1"}),
            allowed_redirect_hosts=frozenset({"127.0.0.1"}),
            allowed_schemes=frozenset({"http"}),
        )
        self.assertEqual(gs_res["file_count"], 16)
        self.assertEqual(stat.S_IMODE(os.lstat(gs_dest).st_mode), 0o700)
        self.assertEqual((gs_dest / "python-test.pkg.tar.zst").read_bytes(), self.pico4_rt_bytes)
        self.assertEqual((gs_dest / "overpressure-gamescope-test.pkg.tar.zst").read_bytes(), self.gamescope_bytes)
        self.assertEqual((gs_dest / "svt-av1-test.pkg.tar.zst").read_bytes(), self.gamescope_svt_bytes)
        self.assertEqual((gs_dest / "libavif-test.pkg.tar.zst").read_bytes(), self.gamescope_avif_bytes)
        self.assertEqual(stat.S_IMODE(os.lstat(gs_dest / "overpressure-gamescope-test.pkg.tar.zst").st_mode), 0o600)
        self.assertFalse((gs_dest / "vulkan-swrast-test.pkg.tar.zst").exists())

        # 2. Tampered overpressure-gamescope archive rolls back cleanly
        self.routes["/overpressure-gamescope-test.pkg.tar.zst"] = (
            200,
            {"Content-Length": str(len(self.gamescope_bytes))},
            b"G" * len(self.gamescope_bytes),
        )
        bad_dest = self.root / "staged-gs-bad"
        with self.assertRaisesRegex(frico_dev.DevToolError, "SHA-256 mismatch"):
            frico_dev.stage_inputs(
                dest=bad_dest,
                repo_root=self.fake_repo,
                include_steamframe=True,
                includes=("gamescope",),
                allowed_initial_hosts=frozenset({"127.0.0.1"}),
                allowed_redirect_hosts=frozenset({"127.0.0.1"}),
                allowed_schemes=frozenset({"http"}),
            )
        self.assertFalse(os.path.lexists(bad_dest))

    def test_refuses_inside_repo_symlink_existing_and_dangling_destinations(self) -> None:
        inside = self.fake_repo / "sub-inputs"
        with self.assertRaisesRegex(frico_dev.DevToolError, "outside the repository"):
            frico_dev.stage_inputs(
                dest=inside,
                repo_root=self.fake_repo,
                dry_run=True,
                allowed_initial_hosts=frozenset({"127.0.0.1"}),
                allowed_schemes=frozenset({"http"}),
            )

        with self.assertRaisesRegex(frico_dev.DevToolError, "outside the repository"):
            frico_dev.stage_inputs(
                dest=self.fake_repo,
                repo_root=self.fake_repo,
                dry_run=True,
                allowed_initial_hosts=frozenset({"127.0.0.1"}),
                allowed_schemes=frozenset({"http"}),
            )

        link_to_repo = self.root / "alias-repo"
        os.symlink(self.fake_repo, link_to_repo)
        with self.assertRaisesRegex(frico_dev.DevToolError, "outside the repository"):
            frico_dev.stage_inputs(
                dest=link_to_repo / "escaped",
                repo_root=self.fake_repo,
                dry_run=True,
                allowed_initial_hosts=frozenset({"127.0.0.1"}),
                allowed_schemes=frozenset({"http"}),
            )

        existing = self.root / "already-exists"
        existing.mkdir()
        with self.assertRaisesRegex(frico_dev.DevToolError, "already exists"):
            frico_dev.stage_inputs(
                dest=existing,
                repo_root=self.fake_repo,
                dry_run=True,
                allowed_initial_hosts=frozenset({"127.0.0.1"}),
                allowed_schemes=frozenset({"http"}),
            )

        dangling = self.root / "dangling-link"
        os.symlink(self.root / "nonexistent-target", dangling)
        with self.assertRaisesRegex(frico_dev.DevToolError, "already exists"):
            frico_dev.stage_inputs(
                dest=dangling,
                repo_root=self.fake_repo,
                dry_run=True,
                allowed_initial_hosts=frozenset({"127.0.0.1"}),
                allowed_schemes=frozenset({"http"}),
            )
        self.assertEqual(self.seen_requests, [])

    def test_rolls_back_on_sha256_mismatch(self) -> None:
        self.routes["/openxr-test.pkg.tar.zst"] = (
            200,
            {"Content-Length": str(len(self.xr_bytes))},
            b"Z" * len(self.xr_bytes),
        )
        dest = self.root / "bad-hash-dest"
        with self.assertRaisesRegex(frico_dev.DevToolError, "SHA-256 mismatch"):
            frico_dev.stage_inputs(
                dest=dest,
                repo_root=self.fake_repo,
                allowed_initial_hosts=frozenset({"127.0.0.1"}),
                allowed_redirect_hosts=frozenset({"127.0.0.1"}),
                allowed_schemes=frozenset({"http"}),
            )
        self.assertFalse(os.path.lexists(dest))

    def test_rolls_back_on_oversized_stream_without_content_length(self) -> None:
        # Exceeds sys_pkg_limit=512 without sending Content-Length.
        self.routes["/pico4-base-test.pkg.tar.zst"] = (200, {}, b"A" * 2048)
        dest = self.root / "oversized-dest"
        with self.assertRaisesRegex(frico_dev.DevToolError, "exceeded size bound"):
            frico_dev.stage_inputs(
                dest=dest,
                repo_root=self.fake_repo,
                include_system_subset=True,
                allowed_initial_hosts=frozenset({"127.0.0.1"}),
                allowed_redirect_hosts=frozenset({"127.0.0.1"}),
                allowed_schemes=frozenset({"http"}),
            )
        self.assertFalse(os.path.lexists(dest))

    def test_refuses_disallowed_redirect_host(self) -> None:
        self.routes["/redirect-kernel"] = (
            302,
            {"Location": "http://evil.invalid/phoenix-7.2-15-Image.gz"},
            b"",
        )
        dest = self.root / "bad-redirect-dest"
        with self.assertRaisesRegex(frico_dev.DevToolError, "allowlist"):
            frico_dev.stage_inputs(
                dest=dest,
                repo_root=self.fake_repo,
                allowed_initial_hosts=frozenset({"127.0.0.1"}),
                allowed_redirect_hosts=frozenset({"127.0.0.1"}),
                allowed_schemes=frozenset({"http"}),
            )
        self.assertFalse(os.path.lexists(dest))

    def test_refuses_excessive_redirects(self) -> None:
        self.routes["/redirect-kernel"] = (302, {"Location": f"{self.base_url}/r1"}, b"")
        for step in range(1, 7):
            self.routes[f"/r{step}"] = (302, {"Location": f"{self.base_url}/r{step + 1}"}, b"")
        dest = self.root / "loop-redirect-dest"
        with self.assertRaisesRegex(frico_dev.DevToolError, "Too many HTTP redirects"):
            frico_dev.stage_inputs(
                dest=dest,
                repo_root=self.fake_repo,
                allowed_initial_hosts=frozenset({"127.0.0.1"}),
                allowed_redirect_hosts=frozenset({"127.0.0.1"}),
                allowed_schemes=frozenset({"http"}),
            )
        self.assertFalse(os.path.lexists(dest))

    def test_refuses_nonfinite_timeout(self) -> None:
        dest = self.root / "timeout-dest"
        for bad in (float("nan"), float("inf"), 0.0, 999.0):
            with self.assertRaisesRegex(frico_dev.DevToolError, "--timeout"):
                frico_dev.stage_inputs(
                    dest=dest,
                    repo_root=self.fake_repo,
                    timeout=bad,
                    dry_run=True,
                    allowed_initial_hosts=frozenset({"127.0.0.1"}),
                    allowed_schemes=frozenset({"http"}),
                )


class TestNativeEntrypoints(unittest.TestCase):
    def test_native_build_and_verify_forward_options_and_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            inputs = root / "inputs"
            inputs.mkdir()
            output = root / "bundle"
            work = root / "scratch"
            base = root / "base"
            runner = mock.Mock(side_effect=[
                subprocess.CompletedProcess([], 3),
                subprocess.CompletedProcess([], 4),
            ])
            with mock.patch.dict(os.environ, {"PYTHONPATH": "/polluted/path"}):
                build_status = frico_dev.run_native_build(
                    inputs_dir=inputs,
                    output_dir=output,
                    work_dir=work,
                    base_dir=base,
                    include_manager_profile=True,
                    include_standalone_session=True,
                    include_wifi=True,
                    include_audio=True,
                    assemble_rootfs=True,
                    output_format="json",
                    runner=runner,
                )
                verify_status = frico_dev.run_native_verify(
                    bundle_dir=output, output_format="json", runner=runner,
                )

            self.assertEqual((build_status, verify_status), (3, 4))
            build_call, verify_call = runner.call_args_list
            self.assertEqual(build_call.args[0], [
                sys.executable, "-m", "frico_native", "build",
                "--inputs-dir", str(inputs), "--output", str(output), "--format", "json",
                "--work-dir", str(work), "--base-dir", str(base),
                "--include-manager-profile", "--include-standalone-session",
                "--include-wifi", "--include-audio", "--assemble-rootfs",
            ])
            self.assertEqual(verify_call.args[0], [
                sys.executable, "-m", "frico_native", "verify", str(output), "--format", "json",
            ])
            for call in (build_call, verify_call):
                self.assertEqual(call.kwargs["cwd"], str(REPO_ROOT))
                self.assertEqual(call.kwargs["env"]["PYTHONPATH"], str((REPO_ROOT / "native/src").resolve()))
                self.assertEqual(call.kwargs["env"]["PYTHONDONTWRITEBYTECODE"], "1")
                self.assertFalse(call.kwargs["check"])
            self.assertFalse(output.exists())

            # Default offline build omits all opt-in overlays (no activation or replacement)
            default_runner = mock.Mock(return_value=subprocess.CompletedProcess([], 0))
            rc_default = frico_dev.run_native_build(
                inputs_dir=inputs, output_dir=output, runner=default_runner
            )
            self.assertEqual(rc_default, 0)
            default_cmd = default_runner.call_args.args[0]
            for opt_flag in (
                "--include-manager-profile",
                "--include-standalone-session",
                "--include-wifi",
                "--include-audio",
                "--assemble-rootfs",
            ):
                self.assertNotIn(opt_flag, default_cmd)

            # CLI forwarding through main() including --extra-args (Make EXTRA_ARGS path)
            cli_runner = mock.Mock(return_value=subprocess.CompletedProcess([], 5))
            orig_run = frico_dev.run_native_build
            with mock.patch.object(
                frico_dev,
                "run_native_build",
                side_effect=lambda **kwargs: orig_run(runner=cli_runner, **kwargs),
            ):
                rc_cli = frico_dev.main([
                    "--extra-args",
                    f"--base-dir {base} --include-standalone-session --include-wifi --include-audio",
                    "native-build",
                    "--inputs-dir",
                    str(inputs),
                    "--output",
                    str(output),
                ])
            self.assertEqual(rc_cli, 5)
            cli_cmd = cli_runner.call_args.args[0]
            for opt_flag in ("--base-dir", "--include-standalone-session", "--include-wifi", "--include-audio"):
                self.assertIn(opt_flag, cli_cmd)

    def test_native_build_refuses_invalid_paths_and_missing_base_before_running(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            repo.mkdir()
            inputs = root / "inputs"
            inputs.mkdir()
            runner = mock.Mock()
            options = {"inputs_dir": inputs, "output_dir": root / "bundle", "repo_root": repo, "runner": runner}
            for overrides, message in (
                ({"inputs_dir": root / "missing"}, "Offline native inputs directory not found"),
                ({"assemble_rootfs": True}, "--assemble-rootfs requires --base-dir"),
                ({"include_audio": True}, "--include-audio requires --base-dir"),
                ({"output_dir": repo / "bundle"}, "outside"),
                ({"output_dir": inputs}, "already exists"),
                ({"work_dir": repo / "scratch"}, "--work-dir must be outside"),
            ):
                with self.subTest(overrides=overrides):
                    with self.assertRaisesRegex(frico_dev.DevToolError, message):
                        frico_dev.run_native_build(**(options | overrides))
            runner.assert_not_called()

            # Real Make EXTRA_ARGS="--include-audio" without --base-dir fails closed cleanly
            res_make = subprocess.run(
                [
                    "make",
                    "-s",
                    "native-build",
                    f"INPUTS={inputs}",
                    f"OUTPUT={root / 'mk-bundle'}",
                    "EXTRA_ARGS=--include-audio",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res_make.returncode, 0)
            self.assertIn("--include-audio requires --base-dir", res_make.stderr)
            self.assertFalse((root / "mk-bundle").exists())

            # Real CLI native-build --help exposes the 3 confirmed opt-in flags and no auto-replace flag
            res_help = subprocess.run(
                [sys.executable, str(TOOL_PATH), "native-build", "--help"],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_help.returncode, 0, res_help.stderr)
            for flag in ("--include-standalone-session", "--include-wifi", "--include-audio"):
                self.assertIn(flag, res_help.stdout)
            self.assertNotIn("--replace-existing", res_help.stdout)


class TestVmBootAndSuiteIsolation(unittest.TestCase):
    def test_steamframe_cli_no_xr_passes_ext4_and_default_timeout_to_vm(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            _write_fake_repo(
                repo,
                base_url="https://github.com/example",
                kernel_bytes=b"k" * 16,
                pkg_bytes=b"p" * 16,
                xr_bytes=b"x" * 16,
                sys_bytes=b"s" * 16,
            )
            inputs = root / "inputs"
            inputs.mkdir()
            for filename in (
                "phoenix-7.2-15-Image.gz", "filesystem-test.pkg.tar.zst", "systemd-test.pkg.tar.zst",
                "pico4-base-test.pkg.tar.zst", "pico4-monado-test.pkg.tar.zst", "SHA256SUMS",
            ):
                (inputs / filename).touch()

            runner = mock.Mock(return_value=subprocess.CompletedProcess([], 7))
            run_vm_boot = frico_dev.run_vm_boot

            def run_with_fixture(**kwargs):
                return run_vm_boot(repo_root=repo, runner=runner, **kwargs)

            args = ["vm-boot", "--inputs-dir", str(inputs), "--steamframe", "--format", "json"]
            with mock.patch.object(frico_dev, "run_vm_boot", side_effect=run_with_fixture):
                with contextlib.redirect_stdout(io.StringIO()) as out:
                    self.assertEqual(frico_dev.main(args), 2)
                error = json.loads(out.getvalue())
                self.assertEqual(error["missing_inputs"], [
                    "openxr-test.pkg.tar.zst", "vulkan-icd-loader-test.pkg.tar.zst",
                ])
                runner.assert_not_called()
                self.assertEqual(frico_dev.main([*args, "--no-xr"]), 7)

            runner.assert_called_once()
            cmd = runner.call_args.args[0]
            self.assertEqual(cmd[:4], [sys.executable, "-m", "frico_vm", "run"])
            for flag, value in (
                ("--root-mode", "ext4"),
                ("--kernel-profile", "phoenix-7.2-15"),
                ("--timeout", "60.0"),
            ):
                self.assertEqual(cmd[cmd.index(flag) + 1], value)
            self.assertIn("--steamframe", cmd)
            for flag in ("--enable-xr", "--xr-probe-bin", "--xr-mock-runtime", "--allow-unpinned-kernel"):
                self.assertNotIn(flag, cmd)

    def test_steamframe_boot_rejects_non_pinned_kernel_options_before_running(self) -> None:
        runner = mock.Mock()
        for options, message in (
            ({"kernel_profile": "default"}, "requires --kernel-profile phoenix-7.2-15"),
            ({"allow_unpinned_kernel": True}, "--allow-unpinned-kernel is not allowed"),
            ({"timeout": float("nan")}, "--timeout must be a finite number"),
        ):
            with self.subTest(options=options):
                with self.assertRaisesRegex(frico_dev.DevToolError, message):
                    frico_dev.run_vm_boot(inputs_dir=REPO_ROOT, steamframe=True, runner=runner, **options)
        runner.assert_not_called()

    def test_vm_boot_builds_xr_in_scratch_wires_phoenix_and_cleans_up(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_repo = root / "repo"
            _write_fake_repo(
                fake_repo,
                base_url="https://github.com/example",
                kernel_bytes=b"k" * 16,
                pkg_bytes=b"p" * 16,
                xr_bytes=b"x" * 16,
                sys_bytes=b"s" * 16,
            )
            inputs_dir = root / "inputs"
            inputs_dir.mkdir()
            (inputs_dir / "phoenix-7.2-15-Image.gz").write_bytes(b"k" * 16)
            (inputs_dir / "filesystem-test.pkg.tar.zst").write_bytes(b"p" * 16)
            (inputs_dir / "openxr-test.pkg.tar.zst").write_bytes(b"x" * 16)

            oxr_headers = root / "oxr-inc"
            oxr_headers.mkdir()
            (oxr_headers / "openxr.h").write_text("/* mock header */\n", encoding="utf-8")

            scratch_parent = root / "scratch-parent"
            calls: list[tuple[list[str], dict[str, str], str | None]] = []
            observed_scratch_dirs: list[Path] = []

            def fake_runner(cmd, **kwargs):
                env = kwargs.get("env") or {}
                cwd = kwargs.get("cwd")
                calls.append((list(cmd), dict(env), cwd))
                if cmd[0] == "/fake/make":
                    out_arg = next(a for a in cmd if a.startswith("OUT_DIR="))
                    out_dir = Path(out_arg.split("=", 1)[1])
                    observed_scratch_dirs.append(out_dir.parent)
                    (out_dir / "frico-xr-probe-aarch64").write_bytes(b"probe")
                    (out_dir / "oxr_inc").mkdir(parents=True, exist_ok=True)
                    os.symlink(oxr_headers, out_dir / "oxr_inc" / "openxr")
                elif cmd[0] == "/fake/zig":
                    out_idx = cmd.index("-o") + 1
                    Path(cmd[out_idx]).write_bytes(b"mock")
                return subprocess.CompletedProcess(cmd, 0, "", "")

            rc = frico_dev.run_vm_boot(
                inputs_dir=inputs_dir,
                repo_root=fake_repo,
                kernel_profile="phoenix-7.2-15",
                enable_xr=True,
                verify_only=False,
                workdir=scratch_parent,
                openxr_include_dir=str(oxr_headers),
                zig_bin="/fake/zig",
                make_bin="/fake/make",
                runner=fake_runner,
            )
            self.assertEqual(rc, 0)
            self.assertEqual(len(calls), 3)

            # 1. make -C xr linux-arm64 with isolated Zig caches inside scratch
            make_cmd, make_env, _ = calls[0]
            self.assertEqual(make_cmd[:4], ["/fake/make", "-C", str((fake_repo / "xr").resolve()), "linux-arm64"])
            self.assertTrue(Path(make_env["ZIG_LOCAL_CACHE_DIR"]).is_relative_to(scratch_parent))
            self.assertTrue(Path(make_env["ZIG_GLOBAL_CACHE_DIR"]).is_relative_to(scratch_parent))

            # 2. zig cc mock runtime into scratch
            zig_cmd, zig_env, _ = calls[1]
            self.assertEqual(zig_cmd[:3], ["/fake/zig", "cc", "-target"])
            self.assertIn(str((fake_repo / "xr" / "tests" / "mock_openxr_runtime.c").resolve()), zig_cmd)
            self.assertEqual(zig_env["ZIG_LOCAL_CACHE_DIR"], make_env["ZIG_LOCAL_CACHE_DIR"])

            # 3. frico_vm run with isolated PYTHONPATH=vm, phoenix-7.2-15, and --enable-xr
            vm_cmd, vm_env, vm_cwd = calls[2]
            self.assertEqual(vm_cmd[1:4], ["-m", "frico_vm", "run"])
            self.assertIn("phoenix-7.2-15", vm_cmd)
            self.assertIn("--enable-xr", vm_cmd)
            self.assertIn("--xr-probe-bin", vm_cmd)
            self.assertIn("--xr-mock-runtime", vm_cmd)
            self.assertEqual(vm_env["PYTHONPATH"], str((fake_repo / "vm").resolve()))
            self.assertEqual(vm_env["PYTHONDONTWRITEBYTECODE"], "1")
            self.assertEqual(vm_cwd, str(fake_repo))

            # Scratch directory removed on exit, zero files written in xr/
            self.assertEqual(len(observed_scratch_dirs), 1)
            self.assertFalse(observed_scratch_dirs[0].exists())
            self.assertEqual(list((fake_repo / "xr").glob("build*")), [])

    def test_vm_boot_missing_inputs_fails_offline_without_running_tools(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            empty_inputs = Path(td) / "empty"
            empty_inputs.mkdir()
            called = False

            def fail_if_called(*_args, **_kwargs):
                nonlocal called
                called = True
                raise AssertionError("Should not invoke subprocesses when inputs are missing")

            with self.assertRaisesRegex(frico_dev.DevToolError, "Missing pinned offline input"):
                frico_dev.run_vm_boot(
                    inputs_dir=empty_inputs,
                    repo_root=REPO_ROOT,
                    runner=fail_if_called,
                )
            self.assertFalse(called)

    def test_openxr_header_fallback_extracts_from_verified_zst_pkg(self) -> None:
        try:
            from compression import zstd as py_zstd  # type: ignore[import-not-found]
        except ImportError:
            self.skipTest("Python compression.zstd unavailable in this interpreter")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tar_buf = io.BytesIO()
            with tarfile.open(fileobj=tar_buf, mode="w") as tf:
                hdr = b"#define XR_TEST 1\n"
                info = tarfile.TarInfo("usr/include/openxr/openxr.h")
                info.size = len(hdr)
                tf.addfile(info, io.BytesIO(hdr))
            pkg_path = root / "openxr.pkg.tar.zst"
            compressed = py_zstd.compress(tar_buf.getvalue())
            pkg_path.write_bytes(compressed)

            out_dir = root / "extracted" / "openxr"
            resolved = frico_dev._extract_openxr_headers_from_pkg(
                pkg_path,
                expected_size=len(compressed),
                expected_sha256=_sha256_bytes(compressed),
                out_openxr_dir=out_dir,
            )
            self.assertEqual(resolved, out_dir)
            self.assertEqual((out_dir / "openxr.h").read_text(encoding="utf-8"), "#define XR_TEST 1\n")

            with self.assertRaisesRegex(frico_dev.DevToolError, "pinned verification failed"):
                frico_dev._extract_openxr_headers_from_pkg(
                    pkg_path,
                    expected_size=len(compressed),
                    expected_sha256="0" * 64,
                    out_openxr_dir=root / "bad" / "openxr",
                )

    def test_python_suite_runner_isolates_pythonpath_without_duplicating_vm(self) -> None:
        recorded: list[tuple[list[str], dict[str, str], str]] = []

        def fake_runner(cmd, **kwargs):
            env = kwargs["env"]
            recorded.append((list(cmd), dict(env), kwargs["cwd"]))
            return subprocess.CompletedProcess(cmd, 0)

        old_env = {
            k: os.environ.get(k)
            for k in ("PYTHONPATH", "FRICO_NETWORK_STAGED_DIR", "FRICO_NETWORK_WORK_DIR", "FRICO_STAGED_DIR")
        }
        os.environ["PYTHONPATH"] = "/polluted/path"
        os.environ["FRICO_NETWORK_STAGED_DIR"] = "/polluted/live-net"
        os.environ["FRICO_NETWORK_WORK_DIR"] = "/polluted/live-work"
        os.environ["FRICO_STAGED_DIR"] = "/polluted/staged"
        try:
            out = io.StringIO()
            rc = frico_dev.run_python_suites(repo_root=REPO_ROOT, runner=fake_runner, stream=out)
        finally:
            for k, v in old_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

        self.assertEqual(rc, 0)
        test_dirs = [cmd[-1] for cmd, _env, _cwd in recorded]
        self.assertEqual(
            test_dirs,
            [
                "tests",
                "board/tests",
                "native/tests",
                "steamframe/tests",
                "system/tests",
                "system/base/tests",
                "system/gamescope/tests",
                "system/audio",
                "system/power",
                "system/network",
                "target/tests",
                "vm/tests",
                "xr/driver/tests",
                "xr/session/tests",
                "xr/controllers/tests",
                "bringup/init",
            ],
        )
        self.assertEqual(test_dirs.count("vm/tests"), 1)
        native_idx = test_dirs.index("native/tests")
        self.assertEqual(
            recorded[native_idx][1]["PYTHONPATH"],
            os.pathsep.join(str((REPO_ROOT / path).resolve()) for path in ("native/src", "native/tests")),
        )
        target_idx = test_dirs.index("target/tests")
        self.assertEqual(recorded[target_idx][1]["PYTHONPATH"], str((REPO_ROOT / "target" / "src").resolve()))
        base_idx = test_dirs.index("system/base/tests")
        self.assertEqual(
            recorded[base_idx][1]["PYTHONPATH"],
            str((REPO_ROOT / "system" / "base" / "src").resolve()),
        )
        gs_idx = test_dirs.index("system/gamescope/tests")
        self.assertEqual(
            recorded[gs_idx][1]["PYTHONPATH"],
            str((REPO_ROOT / "system" / "gamescope" / "src").resolve()),
        )
        xr_drv_idx = test_dirs.index("xr/driver/tests")
        self.assertEqual(
            recorded[xr_drv_idx][1]["PYTHONPATH"],
            str((REPO_ROOT / "xr" / "driver").resolve()),
        )
        xr_sess_idx = test_dirs.index("xr/session/tests")
        self.assertEqual(
            recorded[xr_sess_idx][1]["PYTHONPATH"],
            str((REPO_ROOT / "xr" / "session").resolve()),
        )
        xr_ctrl_idx = test_dirs.index("xr/controllers/tests")
        self.assertEqual(
            recorded[xr_ctrl_idx][1]["PYTHONPATH"],
            str((REPO_ROOT / "xr" / "controllers").resolve()),
        )
        for sub_dir in ("system/audio", "system/power", "system/network"):
            idx = test_dirs.index(sub_dir)
            self.assertIn("-p", recorded[idx][0])
            self.assertEqual(recorded[idx][0][recorded[idx][0].index("-p") + 1], "test_*.py")
        for _cmd, env, cwd in recorded:
            self.assertNotIn("/polluted/path", env["PYTHONPATH"])
            self.assertEqual(env["PYTHONDONTWRITEBYTECODE"], "1")
            for stripped in frico_dev._LIVE_TEST_ENV_VARS_TO_STRIP:
                self.assertNotIn(stripped, env)
            self.assertEqual(cwd, str(REPO_ROOT))

    def test_bringup_opt_in_suites_isolate_paths_and_drop_real_bundles(self) -> None:
        runner = mock.Mock(return_value=subprocess.CompletedProcess([], 0))
        with mock.patch.dict(os.environ, {
            "PYTHONPATH": "/polluted/path",
            "FRICO_KERNEL_TEST_BUNDLE": "/unused/owner-bundle",
            "FRICO_VIRT_USB_TEST_BUNDLE": "/unused/virt-usb-bundle",
        }):
            rc = frico_dev.run_python_suites(
                repo_root=REPO_ROOT,
                selected=["bringup-image", "bringup-kernel", "bringup-firmware"],
                runner=runner,
                stream=io.StringIO(),
            )
        self.assertEqual(rc, 0)
        dirs = ("bringup/image", "bringup/kernel", "bringup/firmware")
        self.assertEqual(runner.call_count, len(dirs))
        for call, suite_dir in zip(runner.call_args_list, dirs):
            self.assertEqual(call.args[0], [sys.executable, "-m", "unittest", "discover", "-s", suite_dir])
            self.assertEqual(call.kwargs["env"]["PYTHONPATH"], str(REPO_ROOT / suite_dir))
            self.assertNotIn("FRICO_KERNEL_TEST_BUNDLE", call.kwargs["env"])
            self.assertNotIn("FRICO_VIRT_USB_TEST_BUNDLE", call.kwargs["env"])

    def test_real_cli_dry_run_and_list_offline(self) -> None:
        res_list = subprocess.run(
            [sys.executable, str(TOOL_PATH), "test", "--list"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res_list.returncode, 0, res_list.stderr)
        lines = {line.split(maxsplit=1)[0]: line for line in res_list.stdout.splitlines()}
        for name, suffix in (
            ("bringup-init", "bringup/init"),
            ("bringup-image", "bringup/image (opt-in)"),
            ("bringup-kernel", "bringup/kernel (opt-in)"),
            ("bringup-firmware", "bringup/firmware (opt-in)"),
        ):
            self.assertIn(name, lines)
            self.assertTrue(lines[name].endswith(f"-s {suffix}"), lines[name])
        for expected in (
            "system/base/tests",
            "system/gamescope/tests",
            "system/audio",
            "system/power",
            "system/network",
            "target/tests",
            "vm/tests",
            "xr/driver/tests",
            "xr/session/tests",
            "xr/controllers/tests",
        ):
            self.assertIn(expected, res_list.stdout)
        for suite_name, expected_path, expected_tests in (
            ("system-gamescope", "system/gamescope/src", "system/gamescope/tests"),
            ("xr-controllers", "xr/controllers", "xr/controllers/tests"),
        ):
            res_one = subprocess.run(
                [sys.executable, str(TOOL_PATH), "test", "--suite", suite_name, "--list"],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_one.returncode, 0, res_one.stderr)
            lines_one = res_one.stdout.strip().splitlines()
            self.assertEqual(len(lines_one), 1)
            self.assertIn(f"PYTHONPATH={expected_path}", lines_one[0])
            self.assertIn(f"-s {expected_tests}", lines_one[0])

        with tempfile.TemporaryDirectory() as td:
            fresh = Path(td) / "dry-dest"
            res_dry = subprocess.run(
                [
                    sys.executable,
                    str(TOOL_PATH),
                    "fetch-inputs",
                    "--dest",
                    str(fresh),
                    "--dry-run",
                    "--format",
                    "json",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_dry.returncode, 0, res_dry.stderr)
            payload = json.loads(res_dry.stdout)
            self.assertEqual(payload["mode"], "dry-run")
            self.assertEqual(payload["file_count"], 10)
            self.assertFalse(fresh.exists())

            fresh_sf = Path(td) / "dry-dest-sf"
            res_sf = subprocess.run(
                [
                    sys.executable,
                    str(TOOL_PATH),
                    "fetch-inputs",
                    "--dest",
                    str(fresh_sf),
                    "--steamframe",
                    "--dry-run",
                    "--format",
                    "json",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_sf.returncode, 0, res_sf.stderr)
            sf_payload = json.loads(res_sf.stdout)
            self.assertEqual(sf_payload["mode"], "dry-run")
            self.assertTrue(sf_payload["include_steamframe"])
            self.assertEqual(sf_payload["file_count"], 39)
            sf_names = [f["filename"] for f in sf_payload["files"]]
            self.assertNotIn("debian-trixie-arm64-linux", sf_names)
            self.assertIn("SHA256SUMS", sf_names)
            self.assertIn("vulkan-icd-loader-1.4.328.1-1-aarch64.pkg.tar.zst", sf_names)
            self.assertFalse(fresh_sf.exists())

            fresh_xr = Path(td) / "dry-dest-xr-runtime"
            res_xr = subprocess.run(
                [
                    sys.executable, str(TOOL_PATH), "fetch-inputs", "--dest", str(fresh_xr),
                    "--steamframe", "--include", "xr-runtime", "--dry-run", "--format", "json",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_xr.returncode, 0, res_xr.stderr)
            xr_payload = json.loads(res_xr.stdout)
            self.assertEqual(xr_payload["mode"], "dry-run")
            self.assertEqual(xr_payload["includes"], ["xr-runtime"])
            self.assertEqual(xr_payload["file_count"], 71)
            xr_names = [item["filename"] for item in xr_payload["files"]]
            self.assertEqual(len(xr_names), 71)
            self.assertEqual(len(set(xr_names)), 71)
            self.assertFalse(fresh_xr.exists())

            fresh_nat = Path(td) / "dry-dest-native"
            res_nat = subprocess.run(
                [
                    sys.executable,
                    str(TOOL_PATH),
                    "fetch-inputs",
                    "--dest",
                    str(fresh_nat),
                    "--native",
                    "--dry-run",
                    "--format",
                    "json",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_nat.returncode, 0, res_nat.stderr)
            nat_payload = json.loads(res_nat.stdout)
            self.assertEqual(nat_payload["file_count"], 17)
            self.assertTrue(nat_payload["include_native"])
            self.assertFalse(nat_payload["include_xr"])
            self.assertFalse(fresh_nat.exists())

            fresh_all = Path(td) / "dry-dest-all"
            res_all = subprocess.run(
                [
                    sys.executable,
                    str(TOOL_PATH),
                    "fetch-inputs",
                    "--dest",
                    str(fresh_all),
                    "--native",
                    "--steamframe",
                    "--include",
                    "xr-driver",
                    "--include",
                    "audio",
                    "--include",
                    "audio-mismatch-fixtures",
                    "--dry-run",
                    "--format",
                    "json",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_all.returncode, 0, res_all.stderr)
            all_payload = json.loads(res_all.stdout)
            self.assertEqual(all_payload["file_count"], 76)
            seg_files = [f for f in all_payload["files"] if f.get("subdir") == frico_dev.AUDIO_MISMATCH_SUBDIR]
            self.assertEqual(len(seg_files), 2)
            self.assertFalse(fresh_all.exists())

            res_bad = subprocess.run(
                [
                    sys.executable,
                    str(TOOL_PATH),
                    "fetch-inputs",
                    "--dest",
                    str(Path(td) / "bad-inc"),
                    "--include",
                    "xr-driver",
                    "--dry-run",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_bad.returncode, 1)
            self.assertIn("requires --steamframe", res_bad.stderr)

            for slug, extra_flags, expected_count in (
                ("dry-turnip", ["--steamframe", "--include", "turnip"], 54),
                ("dry-xr-rt-turnip", ["--steamframe", "--include", "xr-runtime", "--include", "turnip"], 77),
                ("dry-xr-service", ["--steamframe", "--include", "xr-service"], 80),
                ("dry-xr-service-turnip", ["--steamframe", "--include", "xr-service", "--include", "turnip"], 83),
                ("dry-net-delta", ["--network-delta"], 20),
                ("dry-sf-net", ["--steamframe", "--include", "network"], 65),
                ("dry-rt-delta", ["--pico4-runtime-delta"], 25),
                ("dry-sf-nat-rt", ["--steamframe", "--native", "--include", "pico4-runtime"], 130),
                ("dry-sf-gs", ["--steamframe", "--include", "gamescope"], 175),
                ("dry-sf-nat-gs", ["--steamframe", "--native", "--include", "gamescope"], 178),
                (
                    "dry-sf-nat-all",
                    [
                        "--steamframe",
                        "--native",
                        "--include",
                        "xr-service",
                        "--include",
                        "turnip",
                        "--include",
                        "audio",
                        "--include",
                        "network",
                        "--include",
                        "pico4-runtime",
                        "--include",
                        "gamescope",
                    ],
                    185,
                ),
            ):
                fresh_case = Path(td) / slug
                res_case = subprocess.run(
                    [
                        sys.executable,
                        str(TOOL_PATH),
                        "fetch-inputs",
                        "--dest",
                        str(fresh_case),
                        *extra_flags,
                        "--dry-run",
                        "--format",
                        "json",
                    ],
                    cwd=str(REPO_ROOT),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res_case.returncode, 0, res_case.stderr)
                case_payload = json.loads(res_case.stdout)
                self.assertEqual(case_payload["mode"], "dry-run")
                self.assertEqual(case_payload["file_count"], expected_count)
                case_names = [f["filename"] for f in case_payload["files"]]
                self.assertEqual(len(case_names), expected_count)
                self.assertEqual(len(set(case_names)), expected_count)
                self.assertFalse(fresh_case.exists())

            for bad_inc in ("turnip", "gamescope"):
                res_bad_inc = subprocess.run(
                    [
                        sys.executable,
                        str(TOOL_PATH),
                        "fetch-inputs",
                        "--dest",
                        str(Path(td) / f"bad-{bad_inc}"),
                        "--include",
                        bad_inc,
                        "--dry-run",
                    ],
                    cwd=str(REPO_ROOT),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res_bad_inc.returncode, 1)
                self.assertIn("requires --steamframe", res_bad_inc.stderr)

    def test_vm_boot_verify_only_and_workdir_inside_repo_refused(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_repo = root / "repo"
            _write_fake_repo(
                fake_repo,
                base_url="https://github.com/example",
                kernel_bytes=b"k" * 16,
                pkg_bytes=b"p" * 16,
                xr_bytes=b"x" * 16,
                sys_bytes=b"s" * 16,
            )
            inputs_dir = root / "inputs"
            inputs_dir.mkdir()
            (inputs_dir / "phoenix-7.2-15-Image.gz").write_bytes(b"k" * 16)
            (inputs_dir / "filesystem-test.pkg.tar.zst").write_bytes(b"p" * 16)
            (inputs_dir / "openxr-test.pkg.tar.zst").write_bytes(b"x" * 16)

            with self.assertRaisesRegex(frico_dev.DevToolError, "--workdir must be outside"):
                frico_dev.run_vm_boot(
                    inputs_dir=inputs_dir,
                    repo_root=fake_repo,
                    enable_xr=False,
                    workdir=fake_repo / "bad-scratch",
                )

            calls: list[list[str]] = []

            def fake_runner(cmd, **_kwargs):
                calls.append(list(cmd))
                return subprocess.CompletedProcess(cmd, 0, "", "")

            rc = frico_dev.run_vm_boot(
                inputs_dir=inputs_dir,
                repo_root=fake_repo,
                enable_xr=False,
                verify_only=True,
                runner=fake_runner,
            )
            self.assertEqual(rc, 0)
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0][1:4], ["-m", "frico_vm", "verify-inputs"])
            self.assertNotIn("--workdir", calls[0])

    def test_vm_boot_xr_driver_probe_bin_wiring_and_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_repo = root / "repo"
            _write_fake_repo(
                fake_repo,
                base_url="https://github.com/example",
                kernel_bytes=b"k" * 16,
                pkg_bytes=b"p" * 16,
                xr_bytes=b"x" * 16,
                sys_bytes=b"s" * 16,
            )
            inputs = root / "inputs"
            inputs.mkdir()
            for fname in (
                "phoenix-7.2-15-Image.gz",
                "filesystem-test.pkg.tar.zst",
                "systemd-test.pkg.tar.zst",
                "pico4-base-test.pkg.tar.zst",
                "pico4-monado-test.pkg.tar.zst",
                "SHA256SUMS",
                "openxr-test.pkg.tar.zst",
                "vulkan-icd-loader-test.pkg.tar.zst",
            ):
                (inputs / fname).write_bytes(b"0" * 16)

            probe = root / "frico-driver-smoke-aarch64"
            probe.write_bytes(b"\x7fELF-mock-driver-probe")
            probe_link = root / "probe-symlink"
            os.symlink(probe, probe_link)
            oxr_inc = root / "oxr-inc"
            oxr_inc.mkdir()
            (oxr_inc / "openxr.h").write_text("/* oxr */\n", encoding="utf-8")

            # Refused without --steamframe, with --no-xr, on symlink, or on missing file
            with self.assertRaisesRegex(frico_dev.DevToolError, "requires --steamframe"):
                frico_dev.run_vm_boot(
                    inputs_dir=inputs, repo_root=fake_repo, steamframe=False, xr_driver_probe_bin=str(probe)
                )
            with self.assertRaisesRegex(frico_dev.DevToolError, "requires --steamframe"):
                frico_dev.run_vm_boot(
                    inputs_dir=inputs,
                    repo_root=fake_repo,
                    steamframe=True,
                    enable_xr=False,
                    xr_driver_probe_bin=str(probe),
                )
            with self.assertRaisesRegex(frico_dev.DevToolError, "Refusing symlink"):
                frico_dev.run_vm_boot(
                    inputs_dir=inputs, repo_root=fake_repo, steamframe=True, xr_driver_probe_bin=str(probe_link)
                )
            with self.assertRaisesRegex(frico_dev.DevToolError, "file not found"):
                frico_dev.run_vm_boot(
                    inputs_dir=inputs,
                    repo_root=fake_repo,
                    steamframe=True,
                    xr_driver_probe_bin=str(root / "missing-probe"),
                )

            # Missing xr-runtime closure files fail closed with --include xr-runtime hint
            with self.assertRaisesRegex(frico_dev.DevToolError, "--include xr-runtime"):
                frico_dev.run_vm_boot(
                    inputs_dir=inputs,
                    repo_root=fake_repo,
                    steamframe=True,
                    verify_only=True,
                    xr_driver_probe_bin=str(probe),
                )

            # Adding the remaining xr-runtime files allows verify-inputs pass-through with --xr-driver-probe-bin
            (inputs / "blas-test.pkg.tar.zst").write_bytes(b"b" * 16)
            (inputs / "libbsd-test.pkg.tar.zst").write_bytes(b"l" * 16)
            calls: list[list[str]] = []

            def fake_runner(cmd, **_kwargs):
                calls.append(list(cmd))
                return subprocess.CompletedProcess(cmd, 0, "", "")

            rc = frico_dev.run_vm_boot(
                inputs_dir=inputs,
                repo_root=fake_repo,
                steamframe=True,
                verify_only=True,
                openxr_include_dir=str(oxr_inc),
                zig_bin="/fake/zig",
                make_bin="",
                xr_driver_probe_bin=str(probe),
                runner=fake_runner,
            )
            self.assertEqual(rc, 0)
            vm_cmd = calls[-1]
            self.assertEqual(vm_cmd[1:4], ["-m", "frico_vm", "verify-inputs"])
            self.assertIn("--steamframe", vm_cmd)
            self.assertIn("--enable-xr", vm_cmd)
            self.assertIn("--xr-driver-probe-bin", vm_cmd)
            self.assertEqual(vm_cmd[vm_cmd.index("--xr-driver-probe-bin") + 1], str(probe.resolve()))

    def test_make_bringup_targets_only_route_offline_tests(self) -> None:
        for target, expected in (
            ("test-bringup", "test --suite bringup-init --suite bringup-image"),
            ("test-bringup-kernel", "test --suite bringup-kernel"),
            ("test-bringup-firmware", "test --suite bringup-firmware"),
            ("test-bringup-rust", "nextest run --manifest-path bringup/init/Cargo.toml --offline --locked"),
        ):
            with self.subTest(target=target):
                result = subprocess.run(
                    ["make", "-n", target, "RUST_TARGET_DIR=/unused/private target"],
                    cwd=REPO_ROOT,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(expected, result.stdout)
                if target == "test-bringup-rust":
                    self.assertIn("--target-dir '/unused/private target'", result.stdout)

    def test_makefile_help_missing_inputs_and_zero_shell_injection(self) -> None:
        res_help = subprocess.run(
            ["make", "help"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res_help.returncode, 0, res_help.stderr)
        for token in (
            "make test",
            "make clean-base-plan",
            "make clean-base-build",
            "make clean-base-verify",
            "make vm-boot",
            "make fetch-inputs",
            "--network-delta",
            "XR_DRIVER_PROBE_BIN",
        ):
            self.assertIn(token, res_help.stdout)

        res_no_inputs = subprocess.run(
            ["make", "vm-boot"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(res_no_inputs.returncode, 0)
        self.assertIn("INPUTS=", res_no_inputs.stderr)

        # Shell & Make injection attempts via INPUTS and EXTRA_ARGS must NEVER execute commands
        with tempfile.TemporaryDirectory() as td:
            marker1 = Path(td) / "pwn-make-inputs"
            marker2 = Path(td) / "pwn-sh-inputs"
            marker3 = Path(td) / "pwn-make-extra"
            marker4 = Path(td) / "pwn-sh-extra"
            evil_inputs = f"{td}/dir$(shell touch {marker1})$(touch {marker2});'q'"
            evil_extra = f"--dry-run $(shell touch {marker3}) `touch {marker4}`"
            res_evil = subprocess.run(
                [
                    "make",
                    "fetch-inputs",
                    f"INPUTS={evil_inputs}",
                    f"EXTRA_ARGS={evil_extra}",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res_evil.returncode, 0)
            for marker in (marker1, marker2, marker3, marker4):
                self.assertFalse(marker.exists(), f"Injection executed and created {marker}")

            # Legitimate quoted EXTRA_ARGS and --network-delta dry-run work cleanly through Make
            dry_dest = Path(td) / "mk-net-delta"
            res_ok = subprocess.run(
                [
                    "make",
                    "-s",
                    "fetch-inputs",
                    f"INPUTS={dry_dest}",
                    "EXTRA_ARGS=--network-delta --dry-run --format json",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
            payload = json.loads(res_ok.stdout)
            self.assertEqual(payload["mode"], "dry-run")
            self.assertTrue(payload["include_network_delta"])
            self.assertEqual(payload["file_count"], 20)
            self.assertFalse(dry_dest.exists())


class TestCleanBaseEntrypoints(unittest.TestCase):
    def test_clean_base_plan_build_verify_forwarding_isolation_and_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            inputs = root / "inputs"
            inputs.mkdir()
            fresh_out = root / "clean-base-out"
            calls: list[tuple[list[str], dict[str, str], str]] = []

            def fake_runner(cmd, **kwargs):
                calls.append((list(cmd), dict(kwargs["env"]), kwargs["cwd"]))
                return subprocess.CompletedProcess(cmd, 0)

            old_pp = os.environ.get("PYTHONPATH")
            os.environ["PYTHONPATH"] = "/polluted/clean-base"
            try:
                # 1. plan with existing and future pico4-runtime profile
                for profile in ("minimal", "xr-extended", "pico4-runtime"):
                    rc = frico_dev.run_clean_base_plan(
                        inputs_dir=inputs,
                        profile=profile,
                        output_format="json",
                        repo_root=REPO_ROOT,
                        runner=fake_runner,
                    )
                    self.assertEqual(rc, 0)
                    cmd, env, cwd = calls[-1]
                    self.assertEqual(
                        cmd,
                        [
                            sys.executable,
                            "-m",
                            "frico_system_base",
                            "plan",
                            "--inputs-dir",
                            str(inputs),
                            "--profile",
                            profile,
                            "--format",
                            "json",
                        ],
                    )
                    self.assertEqual(env["PYTHONPATH"], str((REPO_ROOT / "system" / "base" / "src").resolve()))
                    self.assertEqual(env["PYTHONDONTWRITEBYTECODE"], "1")
                    self.assertEqual(cwd, str(REPO_ROOT))

                # 2. build enforces outside-repo fresh output and forwards cleanly
                rc_b = frico_dev.run_clean_base_build(
                    inputs_dir=inputs,
                    output_dir=fresh_out,
                    profile="pico4-runtime",
                    output_format="json",
                    repo_root=REPO_ROOT,
                    runner=fake_runner,
                )
                self.assertEqual(rc_b, 0)
                cmd_b, env_b, _cwd_b = calls[-1]
                self.assertEqual(
                    cmd_b,
                    [
                        sys.executable,
                        "-m",
                        "frico_system_base",
                        "build",
                        "--inputs-dir",
                        str(inputs),
                        "--output",
                        str(fresh_out.resolve()),
                        "--profile",
                        "pico4-runtime",
                        "--format",
                        "json",
                    ],
                )
                self.assertEqual(env_b["PYTHONPATH"], str((REPO_ROOT / "system" / "base" / "src").resolve()))

                # 3. verify forwards strictly read-only
                rc_v = frico_dev.run_clean_base_verify(
                    output_dir=fresh_out,
                    output_format="json",
                    repo_root=REPO_ROOT,
                    runner=fake_runner,
                )
                self.assertEqual(rc_v, 0)
                cmd_v, env_v, _cwd_v = calls[-1]
                self.assertEqual(
                    cmd_v,
                    [
                        sys.executable,
                        "-m",
                        "frico_system_base",
                        "verify",
                        str(fresh_out),
                        "--format",
                        "json",
                    ],
                )
                self.assertEqual(env_v["PYTHONPATH"], str((REPO_ROOT / "system" / "base" / "src").resolve()))
            finally:
                if old_pp is None:
                    os.environ.pop("PYTHONPATH", None)
                else:
                    os.environ["PYTHONPATH"] = old_pp

            # 4. Multiple read-only --inputs-dir paths (including spaces & dedup) + CLI/Make quoting
            inputs_extra = root / "delta with spaces"
            inputs_extra.mkdir()
            inputs_link = root / "inputs-symlink"
            os.symlink(inputs_extra, inputs_link)
            rc_multi = frico_dev.run_clean_base_plan(
                inputs_dir=[inputs, inputs_extra, inputs],
                profile="pico4-runtime",
                output_format="json",
                repo_root=REPO_ROOT,
                runner=fake_runner,
            )
            self.assertEqual(rc_multi, 0)
            self.assertEqual(
                calls[-1][0],
                [
                    sys.executable,
                    "-m",
                    "frico_system_base",
                    "plan",
                    "--inputs-dir",
                    str(inputs.resolve()),
                    "--inputs-dir",
                    str(inputs_extra.resolve()),
                    "--profile",
                    "pico4-runtime",
                    "--format",
                    "json",
                ],
            )
            rc_build_multi = frico_dev.run_clean_base_build(
                inputs_dir=[inputs, inputs_extra],
                output_dir=fresh_out,
                profile="pico4-runtime",
                output_format="json",
                repo_root=REPO_ROOT,
                runner=fake_runner,
            )
            self.assertEqual(rc_build_multi, 0)
            self.assertEqual(
                calls[-1][0],
                [
                    sys.executable,
                    "-m",
                    "frico_system_base",
                    "build",
                    "--inputs-dir",
                    str(inputs.resolve()),
                    "--inputs-dir",
                    str(inputs_extra.resolve()),
                    "--output",
                    str(fresh_out.resolve()),
                    "--profile",
                    "pico4-runtime",
                    "--format",
                    "json",
                ],
            )
            # CLI --extra-args with quoted path containing spaces (Make EXTRA_ARGS path)
            orig_plan = frico_dev.run_clean_base_plan
            with mock.patch.object(
                frico_dev,
                "run_clean_base_plan",
                side_effect=lambda **kwargs: orig_plan(runner=fake_runner, **kwargs),
            ):
                rc_cli_multi = frico_dev.main([
                    "--extra-args",
                    f'--inputs-dir "{inputs_extra}" --format json',
                    "clean-base-plan",
                    "--inputs-dir",
                    str(inputs),
                    "--profile",
                    "pico4-runtime",
                ])
            self.assertEqual(rc_cli_multi, 0)
            self.assertEqual(
                calls[-1][0][4:8],
                ["--inputs-dir", str(inputs.resolve()), "--inputs-dir", str(inputs_extra.resolve())],
            )

            # 5. Negative guards: inside-repo output, existing output, missing/symlink inputs, unknown profile
            with self.assertRaisesRegex(frico_dev.DevToolError, "outside the repository"):
                frico_dev.run_clean_base_build(
                    inputs_dir=inputs, output_dir=REPO_ROOT / "bad-clean-base", repo_root=REPO_ROOT
                )
            existing = root / "already-here"
            existing.mkdir()
            with self.assertRaisesRegex(frico_dev.DevToolError, "already exists"):
                frico_dev.run_clean_base_build(
                    inputs_dir=inputs, output_dir=existing, repo_root=REPO_ROOT
                )
            with self.assertRaisesRegex(frico_dev.DevToolError, "inputs directory not found"):
                frico_dev.run_clean_base_plan(inputs_dir=[inputs, root / "missing-inputs"], repo_root=REPO_ROOT)
            with self.assertRaisesRegex(frico_dev.DevToolError, "Refusing symlink --inputs-dir"):
                frico_dev.run_clean_base_plan(inputs_dir=[inputs, inputs_link], repo_root=REPO_ROOT)
            with self.assertRaisesRegex(frico_dev.DevToolError, "Unknown clean-base profile"):
                frico_dev.run_clean_base_plan(inputs_dir=inputs, profile="bogus", repo_root=REPO_ROOT)

    def test_clean_base_cli_help_and_makefile_targets_offline(self) -> None:
        for subcmd in ("clean-base-plan", "clean-base-build", "clean-base-verify"):
            res = subprocess.run(
                [sys.executable, str(TOOL_PATH), subcmd, "--help"],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            if subcmd != "clean-base-verify":
                self.assertIn("pico4-runtime", res.stdout)
                self.assertNotIn("when available", res.stdout)

        # Missing required Make variables fail closed without running Python
        for target, expected in (
            ("clean-base-plan", "INPUTS="),
            ("clean-base-build", "INPUTS="),
            ("clean-base-verify", "OUTPUT="),
        ):
            res = subprocess.run(
                ["make", target],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn(expected, res.stderr)


class TestNativeBootEntrypoint(unittest.TestCase):
    def test_native_boot_forwarding_verify_only_and_cli_extra_args(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bundle = root / "bundle"
            bundle.mkdir()
            inputs = root / "inputs"
            inputs.mkdir()
            ext4_img = root / "rootfs.ext4"
            ext4_img.write_bytes(b"ext4-placeholder")
            ext4_man = root / "rootfs.manifest.json"
            ext4_man.write_text("{}", encoding="utf-8")
            xr_probe = root / "frico-xr-probe-aarch64"
            xr_probe.write_bytes(b"\x7fELF-xr")
            drv_probe = root / "frico-driver-smoke-aarch64"
            drv_probe.write_bytes(b"\x7fELF-drv")
            work = root / "work"

            calls: list[tuple[list[str], dict[str, str], str]] = []

            def fake_runner(cmd, **kwargs):
                calls.append((list(cmd), dict(kwargs["env"]), kwargs["cwd"]))
                return subprocess.CompletedProcess(cmd, 0)

            old_pp = os.environ.get("PYTHONPATH")
            os.environ["PYTHONPATH"] = "/polluted/native-boot"
            try:
                # 1. Minimal default boot forwarding
                rc = frico_dev.run_native_boot(
                    bundle_dir=bundle,
                    inputs_dir=inputs,
                    repo_root=REPO_ROOT,
                    runner=fake_runner,
                )
                self.assertEqual(rc, 0)
                cmd, env, cwd = calls[-1]
                self.assertEqual(
                    cmd,
                    [
                        sys.executable,
                        "-m",
                        "frico_vm",
                        "native-boot",
                        "--bundle-dir",
                        str(bundle.resolve()),
                        "--inputs-dir",
                        str(inputs.resolve()),
                        "--format",
                        "text",
                    ],
                )
                self.assertEqual(env["PYTHONPATH"], str((REPO_ROOT / "vm").resolve()))
                self.assertEqual(env["PYTHONDONTWRITEBYTECODE"], "1")
                self.assertEqual(cwd, str(REPO_ROOT))
                self.assertNotIn("--ephemeral-overlay", cmd)

                # 2. Verify-only omits runtime QEMU/workdir flags and forwards probes + ext4 (overlay absent by default)
                rc_v = frico_dev.run_native_boot(
                    bundle_dir=bundle,
                    inputs_dir=inputs,
                    ext4_image=ext4_img,
                    ext4_manifest=ext4_man,
                    xr_probe_bin=str(xr_probe),
                    xr_driver_probe_bin=str(drv_probe),
                    verify_only=True,
                    workdir=work,
                    timeout=45.0,
                    output_format="json",
                    repo_root=REPO_ROOT,
                    runner=fake_runner,
                )
                self.assertEqual(rc_v, 0)
                cmd_v = calls[-1][0]
                self.assertIn("--verify-only", cmd_v)
                self.assertIn("--ext4-image", cmd_v)
                self.assertIn("--ext4-manifest", cmd_v)
                self.assertIn("--xr-probe-bin", cmd_v)
                self.assertIn("--xr-driver-probe-bin", cmd_v)
                self.assertNotIn("--ephemeral-overlay", cmd_v)
                self.assertNotIn("--workdir", cmd_v)
                self.assertNotIn("--timeout", cmd_v)

                # 3. Full boot forwards runtime options + probes + workdir
                rc_f = frico_dev.run_native_boot(
                    bundle_dir=bundle,
                    inputs_dir=inputs,
                    xr_probe_bin=str(xr_probe),
                    xr_driver_probe_bin=str(drv_probe),
                    workdir=work,
                    qemu_bin="/fake/qemu-system-aarch64",
                    cpu="cortex-a76",
                    memory_mb=512,
                    smp=2,
                    timeout=75.0,
                    probe_mode="force-fail",
                    nonce="frico-test-nonce",
                    include_console=True,
                    output_format="json",
                    repo_root=REPO_ROOT,
                    runner=fake_runner,
                )
                self.assertEqual(rc_f, 0)
                cmd_f = calls[-1][0]
                for flag, expected in (
                    ("--workdir", str(work.resolve())),
                    ("--qemu-bin", "/fake/qemu-system-aarch64"),
                    ("--cpu", "cortex-a76"),
                    ("--memory-mb", "512"),
                    ("--smp", "2"),
                    ("--timeout", "75.0"),
                    ("--probe-mode", "force-fail"),
                    ("--nonce", "frico-test-nonce"),
                ):
                    self.assertEqual(cmd_f[cmd_f.index(flag) + 1], expected)
                self.assertIn("--include-console", cmd_f)
                self.assertNotIn("--verify-only", cmd_f)
                self.assertNotIn("--ephemeral-overlay", cmd_f)

                # 4. Explicit --ephemeral-overlay forwards for BOTH --verify-only and live
                rc_ov_verify = frico_dev.run_native_boot(
                    bundle_dir=bundle,
                    inputs_dir=inputs,
                    ephemeral_overlay=True,
                    verify_only=True,
                    output_format="json",
                    repo_root=REPO_ROOT,
                    runner=fake_runner,
                )
                self.assertEqual(rc_ov_verify, 0)
                self.assertIn("--ephemeral-overlay", calls[-1][0])
                self.assertIn("--verify-only", calls[-1][0])

                rc_ov_live = frico_dev.run_native_boot(
                    bundle_dir=bundle,
                    inputs_dir=inputs,
                    ephemeral_overlay=True,
                    verify_only=False,
                    workdir=work,
                    output_format="json",
                    repo_root=REPO_ROOT,
                    runner=fake_runner,
                )
                self.assertEqual(rc_ov_live, 0)
                self.assertIn("--ephemeral-overlay", calls[-1][0])
                self.assertNotIn("--verify-only", calls[-1][0])
                self.assertIn("--workdir", calls[-1][0])

                # 5. CLI main() with --extra-args forwards cleanly (default, verify+overlay, live+overlay)
                orig_boot = frico_dev.run_native_boot
                with mock.patch.object(
                    frico_dev,
                    "run_native_boot",
                    side_effect=lambda **kwargs: orig_boot(runner=fake_runner, **kwargs),
                ):
                    rc_cli = frico_dev.main([
                        "--extra-args",
                        f"--verify-only --format json --xr-probe-bin {xr_probe}",
                        "native-boot",
                        "--bundle-dir",
                        str(bundle),
                        "--inputs-dir",
                        str(inputs),
                    ])
                    self.assertEqual(rc_cli, 0)
                    self.assertIn("--verify-only", calls[-1][0])
                    self.assertIn("--xr-probe-bin", calls[-1][0])
                    self.assertNotIn("--ephemeral-overlay", calls[-1][0])

                    rc_cli_ov_v = frico_dev.main([
                        "--extra-args",
                        "--verify-only --ephemeral-overlay --format json",
                        "native-boot",
                        "--bundle-dir",
                        str(bundle),
                        "--inputs-dir",
                        str(inputs),
                    ])
                    self.assertEqual(rc_cli_ov_v, 0)
                    self.assertIn("--verify-only", calls[-1][0])
                    self.assertIn("--ephemeral-overlay", calls[-1][0])

                    rc_cli_ov_live = frico_dev.main([
                        "--extra-args",
                        "--ephemeral-overlay --format json",
                        "native-boot",
                        "--bundle-dir",
                        str(bundle),
                        "--inputs-dir",
                        str(inputs),
                    ])
                    self.assertEqual(rc_cli_ov_live, 0)
                    self.assertNotIn("--verify-only", calls[-1][0])
                    self.assertIn("--ephemeral-overlay", calls[-1][0])
            finally:
                if old_pp is None:
                    os.environ.pop("PYTHONPATH", None)
                else:
                    os.environ["PYTHONPATH"] = old_pp

    def test_native_boot_refuses_invalid_paths_options_and_make_injection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bundle = root / "bundle"
            bundle.mkdir()
            inputs = root / "inputs"
            inputs.mkdir()
            ext4_img = root / "rootfs.ext4"
            ext4_img.write_bytes(b"img")
            ext4_man = root / "rootfs.json"
            ext4_man.write_text("{}", encoding="utf-8")
            probe = root / "probe"
            probe.write_bytes(b"elf")

            bundle_link = root / "bundle-link"
            os.symlink(bundle, bundle_link)
            inputs_link = root / "inputs-link"
            os.symlink(inputs, inputs_link)
            probe_link = root / "probe-link"
            os.symlink(probe, probe_link)
            work_link = root / "work-link"
            os.symlink(root, work_link)

            runner = mock.Mock()
            base_opts = {
                "bundle_dir": bundle,
                "inputs_dir": inputs,
                "repo_root": REPO_ROOT,
                "runner": runner,
            }
            for overrides, pattern in (
                ({"bundle_dir": root / "missing-bundle"}, "bundle directory not found"),
                ({"bundle_dir": bundle_link}, "Refusing symlink --bundle-dir"),
                ({"inputs_dir": root / "missing-inputs"}, "inputs directory not found"),
                ({"inputs_dir": inputs_link}, "Refusing symlink --inputs-dir"),
                ({"ext4_image": ext4_img}, "must be provided together"),
                ({"ext4_manifest": ext4_man}, "must be provided together"),
                ({"ext4_image": root / "no.ext4", "ext4_manifest": ext4_man}, "--ext4-image file not found"),
                ({"ext4_image": probe_link, "ext4_manifest": ext4_man}, "Refusing symlink --ext4-image"),
                ({"ext4_image": ext4_img, "ext4_manifest": probe_link}, "Refusing symlink --ext4-manifest"),
                ({"xr_probe_bin": str(probe_link)}, "Refusing symlink --xr-probe-bin"),
                ({"xr_probe_bin": str(root / "no-probe")}, "--xr-probe-bin file not found"),
                ({"xr_driver_probe_bin": str(probe_link)}, "Refusing symlink --xr-driver-probe-bin"),
                ({"xr_driver_probe_bin": str(root / "no-drv")}, "--xr-driver-probe-bin file not found"),
                ({"workdir": REPO_ROOT / "bad-work"}, "--workdir must be outside"),
                ({"workdir": work_link}, "Refusing symlink --workdir"),
                ({"timeout": float("nan")}, "--timeout must be a finite number"),
                ({"timeout": 121.0}, "--timeout must be a finite number"),
                ({"memory_mb": 64}, "--memory-mb must be between 128 and 1024"),
                ({"smp": 8}, "--smp must be between 1 and 4"),
                ({"probe_mode": "evil"}, "Invalid --probe-mode"),
                ({"nonce": "bad nonce"}, "--nonce must be"),
            ):
                with self.subTest(overrides=overrides):
                    with self.assertRaisesRegex(frico_dev.DevToolError, pattern):
                        frico_dev.run_native_boot(**(base_opts | overrides))
            runner.assert_not_called()

            # Real CLI help + Make help + missing Make vars + zero Make/shell injection
            res_help = subprocess.run(
                [sys.executable, str(TOOL_PATH), "native-boot", "--help"],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_help.returncode, 0, res_help.stderr)
            for flag in (
                "--bundle-dir",
                "--inputs-dir",
                "--ephemeral-overlay",
                "--verify-only",
                "--xr-probe-bin",
                "--xr-driver-probe-bin",
            ):
                self.assertIn(flag, res_help.stdout)

            res_make_help = subprocess.run(
                ["make", "-s", "help"],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_make_help.returncode, 0, res_make_help.stderr)
            self.assertIn("--ephemeral-overlay", res_make_help.stdout)

            # Verify Make EXTRA_ARGS passes --ephemeral-overlay safely to both verify-only and live without running
            for extra_val in ("--ephemeral-overlay", "--verify-only --ephemeral-overlay"):
                res_dry = subprocess.run(
                    [
                        "make",
                        "-n",
                        "native-boot",
                        f"BUNDLE={bundle}",
                        f"INPUTS={inputs}",
                        f"EXTRA_ARGS={extra_val}",
                    ],
                    cwd=str(REPO_ROOT),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res_dry.returncode, 0, res_dry.stderr)
                self.assertIn(f"--extra-args '{extra_val}'", res_dry.stdout)

            # Reject unknown flags combined with --ephemeral-overlay
            res_bad_flag = subprocess.run(
                [
                    sys.executable,
                    str(TOOL_PATH),
                    "--extra-args",
                    "--ephemeral-overlay --bogus-flag",
                    "native-boot",
                    "--bundle-dir",
                    str(bundle),
                    "--inputs-dir",
                    str(inputs),
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_bad_flag.returncode, 2)
            self.assertIn("--bogus-flag", res_bad_flag.stderr)

            res_no_bundle = subprocess.run(
                ["make", "native-boot", f"INPUTS={inputs}"],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res_no_bundle.returncode, 0)
            self.assertIn("BUNDLE=", res_no_bundle.stderr)

            res_no_inputs = subprocess.run(
                ["make", "native-boot", f"BUNDLE={bundle}"],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res_no_inputs.returncode, 0)
            self.assertIn("INPUTS=", res_no_inputs.stderr)

            m1 = root / "pwn-nb-make"
            m2 = root / "pwn-nb-sh"
            m3 = root / "pwn-nb-extra"
            res_inj = subprocess.run(
                [
                    "make",
                    "native-boot",
                    f"BUNDLE={root}/b$(shell touch {m1})$(touch {m2});'q'",
                    f"INPUTS={inputs}",
                    f"EXTRA_ARGS=--verify-only --ephemeral-overlay $(shell touch {m3})",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res_inj.returncode, 0)
            for marker in (m1, m2, m3):
                self.assertFalse(marker.exists(), f"Injection executed and created {marker}")


if __name__ == "__main__":
    unittest.main()
