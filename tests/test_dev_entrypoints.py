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
    sys_pkg_limit: int = 65536,
) -> None:
    (root / "vm" / "manifests").mkdir(parents=True)
    (root / "system" / "recipes").mkdir(parents=True)
    (root / "system" / "audio").mkdir(parents=True)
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
                "--include-manager-profile", "--assemble-rootfs",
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
                ({"output_dir": repo / "bundle"}, "outside"),
                ({"output_dir": inputs}, "already exists"),
                ({"work_dir": repo / "scratch"}, "--work-dir must be outside"),
            ):
                with self.subTest(overrides=overrides):
                    with self.assertRaisesRegex(frico_dev.DevToolError, message):
                        frico_dev.run_native_build(**(options | overrides))
            runner.assert_not_called()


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
        recorded: list[tuple[list[str], str, str, str]] = []

        def fake_runner(cmd, **kwargs):
            env = kwargs["env"]
            recorded.append((list(cmd), env["PYTHONPATH"], env["PYTHONDONTWRITEBYTECODE"], kwargs["cwd"]))
            return subprocess.CompletedProcess(cmd, 0)

        old_pp = os.environ.get("PYTHONPATH")
        os.environ["PYTHONPATH"] = "/polluted/path"
        try:
            out = io.StringIO()
            rc = frico_dev.run_python_suites(repo_root=REPO_ROOT, runner=fake_runner, stream=out)
        finally:
            if old_pp is None:
                os.environ.pop("PYTHONPATH", None)
            else:
                os.environ["PYTHONPATH"] = old_pp

        self.assertEqual(rc, 0)
        test_dirs = [cmd[-1] for cmd, _pp, _nb, _cwd in recorded]
        self.assertEqual(
            test_dirs,
            ["tests", "board/tests", "native/tests", "steamframe/tests", "system/tests", "target/tests", "vm/tests"],
        )
        self.assertEqual(test_dirs.count("vm/tests"), 1)
        native_idx = test_dirs.index("native/tests")
        self.assertEqual(
            recorded[native_idx][1],
            os.pathsep.join(str((REPO_ROOT / path).resolve()) for path in ("native/src", "native/tests")),
        )
        target_idx = test_dirs.index("target/tests")
        self.assertEqual(recorded[target_idx][1], str((REPO_ROOT / "target" / "src").resolve()))
        for _cmd, pypath, no_pyc, cwd in recorded:
            self.assertNotIn("/polluted/path", pypath)
            self.assertEqual(no_pyc, "1")
            self.assertEqual(cwd, str(REPO_ROOT))

    def test_real_cli_dry_run_and_list_offline(self) -> None:
        res_list = subprocess.run(
            [sys.executable, str(TOOL_PATH), "test", "--list"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res_list.returncode, 0, res_list.stderr)
        self.assertIn("target/tests", res_list.stdout)
        self.assertIn("vm/tests", res_list.stdout)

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

            res_bad_turnip = subprocess.run(
                [
                    sys.executable,
                    str(TOOL_PATH),
                    "fetch-inputs",
                    "--dest",
                    str(Path(td) / "bad-turnip"),
                    "--include",
                    "turnip",
                    "--dry-run",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_bad_turnip.returncode, 1)
            self.assertIn("requires --steamframe", res_bad_turnip.stderr)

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

    def test_makefile_help_and_missing_inputs_guard(self) -> None:
        res_help = subprocess.run(
            ["make", "help"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res_help.returncode, 0, res_help.stderr)
        self.assertIn("make vm-boot", res_help.stdout)
        self.assertIn("make fetch-inputs", res_help.stdout)

        res_no_inputs = subprocess.run(
            ["make", "vm-boot"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(res_no_inputs.returncode, 0)
        self.assertIn("INPUTS=", res_no_inputs.stderr)


if __name__ == "__main__":
    unittest.main()
