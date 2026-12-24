# SPDX-License-Identifier: MIT
"""Shared synthetic manifests and file-based entry point loader."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
from types import ModuleType

REPO_ROOT = Path(__file__).resolve().parents[2]
TOOL_PATH = REPO_ROOT / "tools" / "frico_dev.py"


def _load_dev_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("frico_dev_under_test", TOOL_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


frico_dev = _load_dev_module()


class RecordingRunner:
    """Record isolated launches without executing the requested command."""

    def __init__(self) -> None:
        self.calls: list[tuple[list[str], dict[str, str], str]] = []

    def __call__(
        self, cmd: Sequence[str], *, cwd: str, env: Mapping[str, str], check: bool
    ) -> subprocess.CompletedProcess[bytes]:
        self.calls.append((list(cmd), dict(env), cwd))
        return subprocess.CompletedProcess(cmd, 0)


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
    (root / "system" / "gamescope" / "src" / "frico_system_gamescope").mkdir(
        parents=True
    )
    (root / "steamframe" / "manifests").mkdir(parents=True)
    (root / "target" / "src" / "frico_target").mkdir(parents=True)
    (root / "native" / "src" / "frico_native").mkdir(parents=True)
    (root / "xr" / "src").mkdir(parents=True)
    (root / "xr" / "tests").mkdir(parents=True)
    (root / "xr" / "tools").mkdir(parents=True)
    (root / "xr" / "driver" / "manifests").mkdir(parents=True)
    (root / "graphics" / "manifests").mkdir(parents=True)

    systemd_payload = (
        systemd_bytes if systemd_bytes is not None else b"SYSTEMD-BYTES-0123"
    )
    target_payload = target_bytes if target_bytes is not None else b"TARGET-BYTES-0123"
    sums_payload = (
        sums_bytes
        if sums_bytes is not None
        else b"deadbeef  pico4-base-test.pkg.tar.zst\n"
    )
    vk_payload = (
        vk_loader_bytes if vk_loader_bytes is not None else b"VULKAN-LOADER-0123"
    )
    dtb_payload = dtb_bytes if dtb_bytes is not None else b"DTB-BYTES-0123"
    kcfg_payload = kcfg_bytes if kcfg_bytes is not None else b"CONFIG_EXT4_FS=y\n"
    kver_payload = kver_bytes if kver_bytes is not None else b"7.2.0-pico4\n"
    drv_payload = drv_extra_bytes if drv_extra_bytes is not None else b"BLAS-BYTES-0123"
    rt_payload = rt_extra_bytes if rt_extra_bytes is not None else b"LIBBSD-BYTES-0123"
    audio_payload = audio_bytes if audio_bytes is not None else b"PIPEWIRE-168-0123"
    audio_mm_payload = (
        audio_mm_bytes if audio_mm_bytes is not None else b"PIPEWIRE-149-MISMATCH"
    )
    turnip_mesa_payload = (
        turnip_mesa_bytes if turnip_mesa_bytes is not None else b"TURNIP-MESA-0123"
    )
    turnip_disp_payload = (
        turnip_disp_bytes if turnip_disp_bytes is not None else b"LIBDISPLAY-INFO-0123"
    )
    lavapipe_payload = (
        lavapipe_bytes if lavapipe_bytes is not None else b"LAVAPIPE-SWRAST-0123"
    )
    net_nm_payload = (
        net_nm_bytes if net_nm_bytes is not None else b"NETWORKMANAGER-152-0123"
    )
    net_krb5_payload = (
        net_krb5_bytes if net_krb5_bytes is not None else b"KRB5-MIT-0123"
    )
    net_lock_payload = (
        net_lock_bytes if net_lock_bytes is not None else b"networkmanager=1.52.1-1.1\n"
    )
    pico4_rt_payload = (
        pico4_rt_bytes if pico4_rt_bytes is not None else b"PYTHON-313-PSF-0123"
    )
    gamescope_payload = (
        gamescope_bytes if gamescope_bytes is not None else b"GAMESCOPE-31628-0123"
    )
    gamescope_svt_payload = (
        gamescope_svt_bytes if gamescope_svt_bytes is not None else b"SVT-AV1-312-0123"
    )
    gamescope_avif_payload = (
        gamescope_avif_bytes
        if gamescope_avif_bytes is not None
        else b"LIBAVIF-130-0123"
    )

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
                "license": [
                    "LGPL-2.1-or-later",
                    "GPL-2.0-or-later WITH Linux-syscall-note",
                ],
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
    (
        root / "xr" / "driver" / "manifests" / "pico4_driver_monado_closure.json"
    ).write_text(json.dumps(xr_drv_manifest), encoding="utf-8")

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
    (
        root / "xr" / "driver" / "manifests" / "pico4_monado_basalt_delta.json"
    ).write_text(json.dumps(xr_rt_manifest), encoding="utf-8")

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
    (root / "system" / "base" / "src" / "frico_system_base" / "__init__.py").write_text(
        "", encoding="utf-8"
    )
    (root / "system" / "base" / "src" / "frico_system_base" / "cli.py").write_text(
        fake_sb_cli, encoding="utf-8"
    )
    (root / "system" / "base" / "src" / "frico_system_base" / "__main__.py").write_text(
        "from .cli import main\nraise SystemExit(main())\n", encoding="utf-8"
    )

    gamescope_delta = {
        "schema_version": 1,
        "license": "MIT",
        "name": "test-gamescope-delta",
        "compatible_base_profile": {
            "component": "system/base",
            "profile": "pico4-runtime",
        },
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
                "pkginfo_licenses": [
                    "BSD",
                    "custom: Alliance for Open Media Patent License 1.0",
                ],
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
    (
        root / "system" / "gamescope" / "manifests" / "pico4_gamescope_delta.json"
    ).write_text(json.dumps(gamescope_delta), encoding="utf-8")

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
    (
        root / "system" / "gamescope" / "src" / "frico_system_gamescope" / "__init__.py"
    ).write_text("", encoding="utf-8")
    (
        root / "system" / "gamescope" / "src" / "frico_system_gamescope" / "cli.py"
    ).write_text(fake_gs_cli, encoding="utf-8")
    (
        root / "system" / "gamescope" / "src" / "frico_system_gamescope" / "__main__.py"
    ).write_text("from .cli import main\nraise SystemExit(main())\n", encoding="utf-8")
