# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""End-to-end staging, determinism, XR contract validation, and ``frico_system`` ext4 handoff tests."""

from __future__ import annotations

from collections.abc import Callable, Generator
from contextlib import contextmanager, redirect_stdout
from dataclasses import replace as dc_replace
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import shutil
import stat
import subprocess
import sys
import tempfile
from typing import TYPE_CHECKING, Any
import unittest
from unittest import mock

from fixtures import build_arch_pkg, make_minimal_elf64, valid_steamvr_contract_blobs
import frico_target.catalog as catalog_mod
from frico_target.catalog import CURATED_PACKAGES, PackageSelection
from frico_target.cli import main as cli_main
from frico_target.dsp_helper_asset import (
    DSP_RUNTIME_ELF,
    DSP_RUNTIME_HELPER_REL,
    DSP_RUNTIME_INPUT_ENV,
    load_trusted_dsp_runtime_payload,
)
from frico_target.stager import plan_target_staging, stage_pico4_target
import frico_target.verifier as verifier_mod
from frico_target.verifier import verify_staged_target

if TYPE_CHECKING:
    from frico_native.pins import KernelPinSpec

    from frico_system.assembler import AssemblyConfig, DirectoryLayerSpec


@contextmanager
def _synthetic_curated_catalog(
    pkg_dir: Path,
) -> Generator[tuple[Path, str], None, None]:
    """Build synthetic archives for all 12 curated packages and temporarily patch pinned hashes."""
    blobs = valid_steamvr_contract_blobs()
    special_files: dict[str, bytes] = {
        "usr/share/openxr/1/openxr_monado.json": blobs["openxr_manifest"],
        "usr/share/steamvr-monado/driver.vrdrivermanifest": blobs["driver_manifest"],
        "usr/share/steamvr-monado/resources/input/pico4_controller_profile.json": blobs[
            "profile"
        ],
        "usr/share/steamvr-monado/resources/input/pico4_vrcompositor_bindings.json": blobs[
            "bindings"
        ],
        "usr/share/steamvr-monado/resources/input/pico4_vrlink_bindings.json": blobs[
            "bindings"
        ],
        "usr/share/steamvr-monado/resources/input/pico4_hmd_profile.json": blobs[
            "hmd_profile"
        ],
        "usr/share/steamvr-monado/resources/input/pico4_hmd_vrcompositor_bindings.json": blobs[
            "hmd_bindings"
        ],
        "usr/share/pico4/openvrpaths.vrpath": blobs["openvrpaths"],
        "usr/share/pico4/steamvr.vrsettings": blobs["vrsettings"],
        "usr/share/pico4/frame-controller-remapping.json": blobs["remapping"],
        "etc/udev/rules.d/60-persistent-v4l.rules": b"# mask v4l_id\n",
        "usr/lib/systemd/user/gamescope-session.service.d/50-pico4.conf": b"[Service]\nEnvironment=PICO4=1\n",
    }
    patched_by_name: dict[str, PackageSelection] = {}
    sums_lines: list[str] = []

    for pkg in CURATED_PACKAGES:
        paths = list(pkg.required_paths)
        if pkg.pkgname == "pico4-monado":
            for extra in (
                "usr/share/steamvr-monado/resources/input/pico4_vrlink_bindings.json",
                "usr/share/steamvr-monado/resources/input/pico4_hmd_vrcompositor_bindings.json",
            ):
                if extra not in paths:
                    paths.append(extra)
        entries: list[dict[str, object]] = []
        if pkg.pkgname == "pico4-monado":
            entries.append(
                {
                    "name": "usr/share/steamvr-monado/resources/input/default_pico_controller_remapping.json",
                    "kind": "symlink",
                    "target": "/opt/steamvr/resources/input/default_pico_controller_remapping.json",
                }
            )
        for rel in paths:
            if rel == "etc/openxr/1/active_runtime.json":
                entries.append(
                    {
                        "name": rel,
                        "kind": "symlink",
                        "target": "/usr/share/openxr/1/openxr_monado.json",
                    }
                )
            elif rel == "usr/lib/libbasalt.so":
                entries.append(
                    {"name": rel, "kind": "symlink", "target": "libbasalt.so.2.0.1"}
                )
            elif rel in special_files:
                entries.append(
                    {
                        "name": rel,
                        "kind": "file",
                        "data": special_files[rel],
                        "mode": 0o644,
                    }
                )
            elif ".so" in Path(rel).name or (
                pkg.arch == "aarch64" and rel.startswith(("usr/bin/", "usr/libexec/"))
            ):
                entries.append(
                    {
                        "name": rel,
                        "kind": "file",
                        "data": make_minimal_elf64(extra=rel.encode("utf-8")),
                        "mode": 0o755,
                    }
                )
            elif rel.startswith(("usr/bin/", "usr/libexec/", "usr/local/bin/")):
                entries.append(
                    {
                        "name": rel,
                        "kind": "file",
                        "data": b"#!/bin/sh\nexit 0\n",
                        "mode": 0o755,
                    }
                )
            elif rel.endswith(".json"):
                entries.append(
                    {"name": rel, "kind": "file", "data": b"{}\n", "mode": 0o644}
                )
            else:
                entries.append(
                    {"name": rel, "kind": "file", "data": b"synthetic\n", "mode": 0o644}
                )
        if pkg.pkgname in ("pico4-audio", "pico4-power"):
            entries.append(
                {
                    "name": f"usr/lib/systemd/system/{pkg.pkgname}.service",
                    "kind": "file",
                    "data": b"[Unit]\nDescription=Omit\n",
                }
            )
        p_out, sha = build_arch_pkg(
            pkg_dir / pkg.filename,
            pkgname=pkg.pkgname,
            pkgver="1.0-1",
            arch=pkg.arch,
            licenses=[pkg.upstream_license],
            entries=entries,
        )
        patched_by_name[pkg.pkgname] = dc_replace(pkg, sha256=sha)
        sums_lines.append(f"{sha}  {p_out.name}")

    sums_path = pkg_dir / "SHA256SUMS"
    sums_bytes = ("\n".join(sums_lines) + "\n").encode("utf-8")
    sums_path.write_bytes(sums_bytes)
    sums_sha = hashlib.sha256(sums_bytes).hexdigest()

    with (
        mock.patch.dict(catalog_mod.CURATED_BY_NAME, patched_by_name, clear=True),
        mock.patch.dict(verifier_mod.CURATED_BY_NAME, patched_by_name, clear=True),
        mock.patch.dict(catalog_mod.UPSTREAM_PIN, {"sha256sums_sha256": sums_sha}),
    ):
        yield sums_path, sums_sha


def _import_frico_system_assembler() -> tuple[
    type[AssemblyConfig],
    type[DirectoryLayerSpec],
    Callable[..., dict[str, Any]],
]:
    repo_root = Path(__file__).resolve().parents[2]
    sys_src = str(repo_root / "system" / "src")
    if sys_src not in sys.path:
        sys.path.insert(0, sys_src)
    from frico_system.assembler import AssemblyConfig, DirectoryLayerSpec, assemble_ext4

    return AssemblyConfig, DirectoryLayerSpec, assemble_ext4


class TestStagingAndSystemHandoff(unittest.TestCase):
    def test_end_to_end_staging_xr_validation_determinism_and_system_ext4_handoff(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-tgt-e2e-") as td:
            root = Path(td)
            pkg_dir = root / "pkgs"
            blobs = valid_steamvr_contract_blobs()

            # Synthetic curated multi-subsystem packages mimicking the real 2026.12.6 layout
            p_monado, sha_monado = build_arch_pkg(
                pkg_dir / "pico4-monado-25.1.0-41-aarch64.pkg.tar.zst",
                pkgname="pico4-monado",
                pkgver="25.1.0-41",
                arch="aarch64",
                licenses=["BSL-1.0"],
                entries=[
                    {
                        "name": "etc/openxr/1/active_runtime.json",
                        "kind": "symlink",
                        "target": "/usr/share/openxr/1/openxr_monado.json",
                    },
                    {
                        "name": "usr/share/openxr/1/openxr_monado.json",
                        "kind": "file",
                        "data": blobs["openxr_manifest"],
                    },
                    {
                        "name": "usr/bin/monado-service",
                        "kind": "file",
                        "data": make_minimal_elf64(extra=b"MONADO-SVC"),
                        "mode": 0o755,
                    },
                    {
                        "name": "usr/lib/libopenxr_monado.so",
                        "kind": "file",
                        "data": make_minimal_elf64(extra=b"OPENXR-SO"),
                        "mode": 0o755,
                    },
                    {
                        "name": "usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so",
                        "kind": "file",
                        "data": make_minimal_elf64(extra=b"DRV-MONADO"),
                        "mode": 0o755,
                    },
                    {
                        "name": "usr/share/steamvr-monado/driver.vrdrivermanifest",
                        "kind": "file",
                        "data": blobs["driver_manifest"],
                    },
                    {
                        "name": "usr/share/steamvr-monado/resources/input/default_pico_controller_remapping.json",
                        "kind": "symlink",
                        "target": "/opt/steamvr/resources/input/default_pico_controller_remapping.json",
                    },
                    {
                        "name": "usr/share/steamvr-monado/resources/input/pico4_controller_profile.json",
                        "kind": "file",
                        "data": blobs["profile"],
                    },
                    {
                        "name": "usr/share/steamvr-monado/resources/input/pico4_vrcompositor_bindings.json",
                        "kind": "file",
                        "data": blobs["bindings"],
                    },
                    {
                        "name": "usr/share/steamvr-monado/resources/input/pico4_vrlink_bindings.json",
                        "kind": "file",
                        "data": blobs["bindings"],
                    },
                    {
                        "name": "usr/share/steamvr-monado/resources/input/pico4_hmd_profile.json",
                        "kind": "file",
                        "data": blobs["hmd_profile"],
                    },
                    {
                        "name": "usr/share/steamvr-monado/resources/input/pico4_hmd_vrcompositor_bindings.json",
                        "kind": "file",
                        "data": blobs["hmd_bindings"],
                    },
                    {
                        "name": "usr/share/licenses/pico4-monado/BSL-1.0.txt",
                        "kind": "file",
                        "data": b"Boost Software License 1.0\n",
                    },
                    # Omitted project-specific binary must be dropped cleanly
                    {
                        "name": "usr/bin/overpressure-settings",
                        "kind": "file",
                        "data": make_minimal_elf64(extra=b"OMIT-ME"),
                        "mode": 0o755,
                    },
                ],
            )
            p_session, sha_session = build_arch_pkg(
                pkg_dir / "pico4-session-2026.12.7-1-any.pkg.tar.zst",
                pkgname="pico4-session",
                pkgver="2026.12.7-1",
                arch="any",
                licenses=["Unlicense"],
                entries=[
                    {
                        "name": "usr/share/pico4/openvrpaths.vrpath",
                        "kind": "file",
                        "data": blobs["openvrpaths"],
                    },
                    {
                        "name": "usr/share/pico4/steamvr.vrsettings",
                        "kind": "file",
                        "data": blobs["vrsettings"],
                    },
                    {
                        "name": "usr/share/pico4/frame-controller-remapping.json",
                        "kind": "file",
                        "data": blobs["remapping"],
                    },
                    {
                        "name": "usr/lib/systemd/user/gamescope-session.service.d/50-pico4.conf",
                        "kind": "file",
                        "data": b"[Service]\nEnvironment=MESA_LOADER_DRIVER_OVERRIDE=zink\n",
                    },
                    # Omitted autologin & PAM files
                    {
                        "name": "etc/pam.d/pico4-session",
                        "kind": "file",
                        "data": b"session include system-login\n",
                    },
                    {
                        "name": "usr/lib/systemd/system/pico4-session.service",
                        "kind": "file",
                        "data": b"[Service]\nUser=steamos\n",
                    },
                    {
                        "name": "usr/lib/systemd/system-preset/50-pico4-session.preset",
                        "kind": "file",
                        "data": b"enable pico4-session.service\n",
                    },
                ],
            )
            p_audio, sha_audio = build_arch_pkg(
                pkg_dir / "pico4-audio-2026.12.10-1-any.pkg.tar.zst",
                pkgname="pico4-audio",
                pkgver="2026.12.10-1",
                arch="any",
                licenses=["Unlicense"],
                entries=[
                    {
                        "name": "etc/pipewire/pipewire.conf.d/51-pico4-quantum.conf",
                        "kind": "file",
                        "data": b"context.properties = { default.clock.min-quantum = 1024 }\n",
                    },
                    {
                        "name": "usr/share/alsa/ucm2/conf.d/sm8250/PICO4.conf",
                        "kind": "file",
                        "data": b"Syntax 4\n",
                    },
                    {
                        "name": "usr/lib/systemd/system-preset/50-pico4-audio.preset",
                        "kind": "file",
                        "data": b"enable pico4-audio.target\n",
                    },
                    {
                        "name": "usr/libexec/pico4/audiopd",
                        "kind": "file",
                        "data": b"#!/bin/bash\n. /usr/libexec/overpressure/lib.sh\n",
                        "mode": 0o755,
                    },
                ],
            )
            p_hex, sha_hex = build_arch_pkg(
                pkg_dir / "sm8250-hexagonrpc-0.1-1-aarch64.pkg.tar.zst",
                pkgname="sm8250-hexagonrpc",
                pkgver="0.1-1",
                arch="aarch64",
                licenses=["GPL-3.0-or-later"],
                entries=[
                    {
                        "name": "usr/bin/hexagonrpcd",
                        "kind": "file",
                        "data": make_minimal_elf64(extra=b"HEXRPCD"),
                        "mode": 0o755,
                    },
                    {
                        "name": "usr/lib/libhexagonrpc.so.0.5",
                        "kind": "file",
                        "data": make_minimal_elf64(extra=b"LIBHEX"),
                        "mode": 0o755,
                    },
                    {
                        "name": "usr/lib/libhexagonrpc.so",
                        "kind": "symlink",
                        "target": "libhexagonrpc.so.0.5",
                    },
                    {
                        "name": "usr/share/licenses/sm8250-hexagonrpc/hexagonrpc.COPYING",
                        "kind": "file",
                        "data": b"GNU GPL v3\n",
                    },
                ],
            )

            sums_path = root / "SHA256SUMS"
            sums_bytes = (
                f"{sha_monado}  {p_monado.name}\n"
                f"{sha_session}  {p_session.name}\n"
                f"{sha_audio}  {p_audio.name}\n"
                f"{sha_hex}  {p_hex.name}\n"
            ).encode()
            sums_path.write_bytes(sums_bytes)
            sums_sha = hashlib.sha256(sums_bytes).hexdigest()

            selections = [
                PackageSelection(
                    pkgname="pico4-monado",
                    filename=p_monado.name,
                    sha256=sha_monado,
                    repo_layer="overpressure-phoenix",
                    arch="aarch64",
                    upstream_license="BSL-1.0",
                    subsystem="xr",
                    purpose="Monado XR",
                    allow_exact=(
                        "etc/openxr/1/active_runtime.json",
                        "usr/share/openxr/1/openxr_monado.json",
                        "usr/bin/monado-service",
                        "usr/lib/libopenxr_monado.so",
                        "usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so",
                        "usr/share/steamvr-monado/driver.vrdrivermanifest",
                        "usr/share/licenses/pico4-monado/BSL-1.0.txt",
                    ),
                    allow_prefixes=("usr/share/steamvr-monado/resources/",),
                    required_paths=(
                        "etc/openxr/1/active_runtime.json",
                        "usr/bin/monado-service",
                    ),
                ),
                PackageSelection(
                    pkgname="pico4-session",
                    filename=p_session.name,
                    sha256=sha_session,
                    repo_layer="overpressure-phoenix",
                    arch="any",
                    upstream_license="Unlicense",
                    subsystem="session-config",
                    purpose="Session profiles",
                    allow_exact=(
                        "usr/share/pico4/openvrpaths.vrpath",
                        "usr/share/pico4/steamvr.vrsettings",
                        "usr/share/pico4/frame-controller-remapping.json",
                        "usr/lib/systemd/user/gamescope-session.service.d/50-pico4.conf",
                    ),
                    required_paths=(
                        "usr/share/pico4/openvrpaths.vrpath",
                        "usr/share/pico4/steamvr.vrsettings",
                    ),
                ),
                PackageSelection(
                    pkgname="pico4-audio",
                    filename=p_audio.name,
                    sha256=sha_audio,
                    repo_layer="overpressure-phoenix",
                    arch="any",
                    upstream_license="Unlicense",
                    subsystem="audio",
                    purpose="Audio configs",
                    allow_exact=(
                        "etc/pipewire/pipewire.conf.d/51-pico4-quantum.conf",
                        "usr/share/alsa/ucm2/conf.d/sm8250/PICO4.conf",
                    ),
                    required_paths=(
                        "etc/pipewire/pipewire.conf.d/51-pico4-quantum.conf",
                    ),
                ),
                PackageSelection(
                    pkgname="sm8250-hexagonrpc",
                    filename=p_hex.name,
                    sha256=sha_hex,
                    repo_layer="overpressure-sm8250",
                    arch="aarch64",
                    upstream_license="GPL-3.0-or-later",
                    subsystem="sm8250",
                    purpose="Hexagon FastRPC",
                    allow_exact=(
                        "usr/bin/hexagonrpcd",
                        "usr/lib/libhexagonrpc.so",
                        "usr/lib/libhexagonrpc.so.0.5",
                        "usr/share/licenses/sm8250-hexagonrpc/hexagonrpc.COPYING",
                    ),
                    required_paths=("usr/bin/hexagonrpcd", "usr/lib/libhexagonrpc.so"),
                ),
            ]

            out1 = root / "stage1"
            man1 = stage_pico4_target(
                pkg_dir,
                out1,
                sha256sums_path=sums_path,
                selections_override=selections,
                expected_sha256sums_sha256=sums_sha,
                work_dir=root / "work",
                validate_xr=True,
            )

            # Check privacy permissions, XR contract pass, ELF counts, omissions
            self.assertEqual(stat.S_IMODE(out1.stat().st_mode), 0o700)
            self.assertEqual(
                stat.S_IMODE((out1 / "manifest.json").stat().st_mode), 0o600
            )
            self.assertTrue(man1["xr_contract_validation"]["checked"])
            self.assertTrue(man1["xr_contract_validation"]["passed"])
            self.assertEqual(
                man1["xr_contract_validation"]["mode"], "validate_staged_root"
            )
            self.assertEqual(len(man1["xr_contract_validation"]["checked_files"]), 5)
            self.assertEqual(man1["elf_summary"]["counts_by_arch"], {"aarch64": 5})
            self.assertEqual(man1["omitted_entry_count"], 6)
            self.assertFalse(man1["boot_ready"])
            self.assertFalse(man1["flashable_image"])

            # Verify read-only
            ver1 = verify_staged_target(out1, validate_xr=True)
            self.assertTrue(ver1["verified"], ver1["errors"])
            self.assertEqual(ver1["checked_symlinks"], 3)

            # Determinism: second stage produces identical overlay_tree_sha256
            out2 = root / "stage2"
            man2 = stage_pico4_target(
                pkg_dir,
                out2,
                sha256sums_path=sums_path,
                selections_override=selections,
                expected_sha256sums_sha256=sums_sha,
                work_dir=root / "work",
                validate_xr=True,
            )
            self.assertEqual(man1["overlay_tree_sha256"], man2["overlay_tree_sha256"])

            # REAL frico_system handoff: assemble minimal base + staged overlay into verified ext4!
            AssemblyConfig, DirectoryLayerSpec, assemble_ext4 = (
                _import_frico_system_assembler()
            )
            base_dir = root / "base-rootfs"
            (base_dir / "etc").mkdir(parents=True)
            (base_dir / "etc" / "os-release").write_text(
                "ID=steamos\n", encoding="utf-8"
            )

            ext4_out = root / "assembled.ext4"
            asm_cfg = AssemblyConfig(
                name="frico-target-handoff-test",
                completeness="partial_subset",
                layout="usr-merge",
                require_aarch64_elf=True,
                allow_suid=False,
                base_dir=DirectoryLayerSpec(path=base_dir, layer_kind="base_dir"),
                overlays=[
                    DirectoryLayerSpec(path=out1 / "overlay", layer_kind="overlay")
                ],
            )
            asm_manifest = assemble_ext4(
                asm_cfg,
                ext4_out,
                work_dir=root / "sys-work",
                verify=True,
                check_all_bytes=True,
            )
            self.assertTrue(asm_manifest["verification"]["verified"])
            self.assertTrue(asm_manifest["verification"]["e2fsck_clean"])
            self.assertEqual(
                asm_manifest["elf_summary"]["counts_by_arch"], {"aarch64": 5}
            )

            paths_in_ext4 = {e["path"] for e in asm_manifest["entries"]}
            self.assertIn("/etc/os-release", paths_in_ext4)
            self.assertIn("/etc/openxr/1/active_runtime.json", paths_in_ext4)
            self.assertIn("/usr/bin/monado-service", paths_in_ext4)
            self.assertIn("/usr/share/pico4/steamvr.vrsettings", paths_in_ext4)
            self.assertIn("/usr/share/frico/pico4-target-manifest.json", paths_in_ext4)
            # Confirm zero top-level /manifest.json polluted the ext4 rootfs
            self.assertNotIn("/manifest.json", paths_in_ext4)
            # Confirm omitted unsafe files never reached ext4
            self.assertNotIn("/etc/pam.d/pico4-session", paths_in_ext4)
            self.assertNotIn("/usr/bin/overpressure-settings", paths_in_ext4)

    def test_cli_plan_and_prerequisites_json(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["plan", "--format", "json"])
        self.assertEqual(rc, 0)
        plan_doc = json.loads(buf.getvalue())
        self.assertEqual(plan_doc["upstream_pin"]["tag"], "2026.12.6")
        self.assertEqual(len(plan_doc["selected_packages"]), 12)
        self.assertTrue(plan_doc["include_dsp_runtime_helper"])

        buf_xr = io.StringIO()
        with redirect_stdout(buf_xr):
            rc_xr = cli_main(["plan", "--profile", "xr-core", "--format", "json"])
        self.assertEqual(rc_xr, 0)
        self.assertFalse(json.loads(buf_xr.getvalue())["include_dsp_runtime_helper"])

        plan_override = plan_target_staging(
            profile="default", selections_override=[CURATED_PACKAGES[0]]
        )
        self.assertEqual(plan_override["profile"], "custom")
        self.assertFalse(plan_override["include_dsp_runtime_helper"])
        plan_pkgs = plan_target_staging(
            profile="default", package_names=[CURATED_PACKAGES[0].pkgname]
        )
        self.assertEqual(plan_pkgs["profile"], "custom")
        self.assertFalse(plan_pkgs["include_dsp_runtime_helper"])

        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc2 = cli_main(["prerequisites", "--format", "json"])
        self.assertEqual(rc2, 0)
        pre_doc = json.loads(buf2.getvalue())
        self.assertGreaterEqual(len(pre_doc["firmware_prerequisites"]), 7)
        self.assertGreaterEqual(len(pre_doc["persist_prerequisites"]), 6)
        fw_by_sub = {p["subsystem"]: p for p in pre_doc["firmware_prerequisites"]}
        slpi_joined = " ".join(fw_by_sub["dsp-slpi-imu"]["linux_paths"])
        adsp_joined = " ".join(fw_by_sub["dsp-adsp-audio"]["linux_paths"])
        self.assertIn("/usr/share/qcom/pico4/sensors/sns_reg.conf", slpi_joined)
        self.assertIn("/mnt/vendor/persist/sensors/registry/registry", slpi_joined)
        self.assertIn(
            "/usr/share/qcom/pico4-audio/acdb/adsp_avs_config.acdb", adsp_joined
        )
        self.assertIn("/usr/lib/pico4-audio/acdb/*.acdb", adsp_joined)
        self.assertIn("P4AC v2", adsp_joined)
        adsp_fw = fw_by_sub["dsp-adsp-audio"]
        self.assertIn("va_macro (3370000.codec)", adsp_fw["driver"])
        self.assertIn(
            "pico4-q6-calibration (17300000.remoteproc:glink-edge:apr:service@8:calibration",
            adsp_fw["driver"],
        )
        self.assertIn("3370000.codec -> va_macro", adsp_fw["required_for"])
        self.assertIn(
            "17300000.remoteproc:glink-edge:apr:service@8:calibration",
            adsp_fw["required_for"],
        )
        self.assertNotIn("*:calibration", adsp_fw["required_for"])
        persist_paths = {p["path"] for p in pre_doc["persist_prerequisites"]}
        self.assertIn("/mnt/vendor/persist/picoconfig/audiotype", persist_paths)
        self.assertTrue(
            any(
                "/usr/libexec/frico/pico4-dsp-runtime" in c
                for c in pre_doc["native_session_conditions"]
            )
        )
        self.assertTrue(
            any(
                "3370000.codec -> va_macro" in c
                and "17300000.remoteproc:glink-edge:apr:service@8:calibration" in c
                and "pico4-q6-calibration" in c
                and "*:calibration" not in c
                for c in pre_doc["native_session_conditions"]
            )
        )

    def test_default_and_xr_core_profiles_stage_dsp_runtime_helper_deterministically_and_run_cli_standalone(
        self,
    ) -> None:
        trusted_bytes, trusted_sha = load_trusted_dsp_runtime_payload()
        with tempfile.TemporaryDirectory(prefix="frico-tgt-dsp-profiles-") as td:
            root = Path(td)
            pkg_dir = root / "pkgs"
            with _synthetic_curated_catalog(pkg_dir) as (sums_path, sums_sha):
                # 1. Default profile (without & with standalone session) stages inert verified 0755 helper
                for inc_ss in (False, True):
                    out_def = root / f"stage-default-ss-{int(inc_ss)}"
                    man = stage_pico4_target(
                        pkg_dir,
                        out_def,
                        sha256sums_path=sums_path,
                        profile="default",
                        include_standalone_session=inc_ss,
                        work_dir=root / "work",
                        validate_xr=True,
                        expected_sha256sums_sha256=sums_sha,
                    )
                    self.assertTrue(man["include_dsp_runtime_helper"])
                    self.assertEqual(man["dsp_runtime_helper"]["sha256"], trusted_sha)
                    self.assertTrue(man["dsp_runtime_helper"]["manual_only"])
                    self.assertFalse(man["dsp_runtime_helper"]["enabled_by_default"])
                    self.assertFalse(man["dsp_runtime_helper"]["services_activated"])
                    helper_record = next(
                        item
                        for item in man["staged_files"]
                        if item["relative_path"] == DSP_RUNTIME_HELPER_REL
                    )
                    self.assertEqual(
                        (helper_record["elf_arch"], helper_record["size_bytes"]),
                        ("aarch64", DSP_RUNTIME_ELF.size),
                    )

                    helper_path = out_def / "overlay" / DSP_RUNTIME_HELPER_REL
                    self.assertTrue(
                        helper_path.is_file() and not helper_path.is_symlink()
                    )
                    self.assertEqual(stat.S_IMODE(helper_path.stat().st_mode), 0o755)
                    self.assertEqual(helper_path.read_bytes(), trusted_bytes)
                    # Zero systemd system units staged (and no user unit for dsp-runtime)
                    self.assertFalse(
                        (out_def / "overlay/usr/lib/systemd/system").exists()
                    )
                    self.assertFalse(
                        (
                            out_def
                            / "overlay/usr/lib/systemd/user/pico4-dsp-runtime.service"
                        ).exists()
                    )

                    emb = json.loads(
                        (
                            out_def
                            / "overlay/usr/share/frico/pico4-target-manifest.json"
                        ).read_text(encoding="utf-8")
                    )
                    self.assertEqual(
                        emb["dsp_runtime_helper"], man["dsp_runtime_helper"]
                    )

                    with mock.patch.dict(
                        os.environ, {DSP_RUNTIME_INPUT_ENV: "/unused/staging/input"}
                    ):
                        ver = verify_staged_target(out_def, validate_xr=True)
                    self.assertTrue(ver["verified"], ver["errors"])
                    self.assertTrue(ver["include_dsp_runtime_helper"])

                # Determinism check for default profile
                out_def2 = root / "stage-default-det"
                man_det = stage_pico4_target(
                    pkg_dir,
                    out_def2,
                    sha256sums_path=sums_path,
                    profile="default",
                    work_dir=root / "work",
                    validate_xr=True,
                    expected_sha256sums_sha256=sums_sha,
                )
                man_def0 = json.loads(
                    (root / "stage-default-ss-0/manifest.json").read_text(
                        encoding="utf-8"
                    )
                )
                self.assertEqual(
                    man_def0["overlay_tree_sha256"], man_det["overlay_tree_sha256"]
                )

                cli_stage = root / "stage-default-cli"
                buf = io.StringIO()
                with redirect_stdout(buf):
                    self.assertEqual(
                        cli_main(
                            [
                                "stage",
                                "--pkg-dir",
                                str(pkg_dir),
                                "--output",
                                str(cli_stage),
                                "--profile",
                                "default",
                                "--work-dir",
                                str(root / "work"),
                                "--format",
                                "json",
                            ]
                        ),
                        0,
                    )
                cli_manifest = json.loads(buf.getvalue())
                buf = io.StringIO()
                with redirect_stdout(buf):
                    self.assertEqual(
                        cli_main(
                            [
                                "verify",
                                str(cli_stage),
                                "--expected-tree-sha256",
                                cli_manifest["overlay_tree_sha256"],
                                "--format",
                                "json",
                            ]
                        ),
                        0,
                    )
                self.assertEqual(
                    man_def0["dsp_runtime_helper"], cli_manifest["dsp_runtime_helper"]
                )

                # Actual execution of the staged static helper, with no Python package on its path.
                staged_helper = (
                    root / "stage-default-ss-0/overlay" / DSP_RUNTIME_HELPER_REL
                )
                empty_synth = root / "empty-synth-root"
                empty_synth.mkdir(mode=0o700)
                clean_env = {
                    "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                    "PYTHONDONTWRITEBYTECODE": "1",
                }
                staged_command = [str(staged_helper)]
                if platform.machine() not in {"aarch64", "arm64"}:
                    emulator = shutil.which("qemu-aarch64")
                    self.assertIsNotNone(
                        emulator,
                        "qemu-aarch64 is required to exercise the staged AArch64 helper",
                    )
                    assert emulator is not None
                    staged_command.insert(0, emulator)
                p_help = subprocess.run(
                    [*staged_command, "--help"],
                    env=clean_env,
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=20,
                )
                self.assertEqual(p_help.returncode, 0, p_help.stderr)
                p_chk = subprocess.run(
                    [
                        *staged_command,
                        "check",
                        "--root",
                        str(empty_synth),
                        "--format",
                        "json",
                    ],
                    env=clean_env,
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=20,
                )
                self.assertEqual(p_chk.returncode, 2, p_chk.stderr)
                chk_doc = json.loads(p_chk.stdout)
                self.assertFalse(chk_doc["static_requirements_met"])
                self.assertFalse(chk_doc["hardware_verified"])

                # 2. xr-core profile (without & with standalone session) omits DSP helper and stays unchanged
                for inc_ss in (False, True):
                    out_xr = root / f"stage-xrcore-ss-{int(inc_ss)}"
                    man_xr = stage_pico4_target(
                        pkg_dir,
                        out_xr,
                        sha256sums_path=sums_path,
                        profile="xr-core",
                        include_standalone_session=inc_ss,
                        work_dir=root / "work",
                        validate_xr=True,
                        expected_sha256sums_sha256=sums_sha,
                    )
                    self.assertFalse(man_xr["include_dsp_runtime_helper"])
                    self.assertNotIn("dsp_runtime_helper", man_xr)
                    self.assertFalse(
                        (out_xr / "overlay" / DSP_RUNTIME_HELPER_REL).exists()
                    )
                    emb_xr = json.loads(
                        (
                            out_xr
                            / "overlay/usr/share/frico/pico4-target-manifest.json"
                        ).read_text(encoding="utf-8")
                    )
                    self.assertNotIn("dsp_runtime_helper", emb_xr)
                    with mock.patch.dict(
                        os.environ, {DSP_RUNTIME_INPUT_ENV: "/unused/staging/input"}
                    ):
                        ver_xr = verify_staged_target(out_xr, validate_xr=True)
                    self.assertTrue(ver_xr["verified"], ver_xr["errors"])
                    self.assertFalse(ver_xr["include_dsp_runtime_helper"])

                # 3. Native default consumer (build_native_bundle + verify_native_bundle) stages & verifies helper
                self.assertIsNotNone(
                    shutil.which("dtc"),
                    "dtc is required for native staging qualification",
                )
                if shutil.which("dtc") is not None:
                    repo_root = Path(__file__).resolve().parents[2]
                    nat_src = str(repo_root / "native" / "src")
                    added_nat_src = nat_src not in sys.path
                    if added_nat_src:
                        sys.path.insert(0, nat_src)
                    try:
                        import importlib.util

                        from frico_native.builder import (
                            build_native_bundle,
                            verify_native_bundle,
                        )

                        spec = importlib.util.spec_from_file_location(
                            "_native_test_fixtures_ro",
                            repo_root / "native" / "tests" / "fixtures.py",
                        )
                        assert spec is not None and spec.loader is not None
                        nat_fx = importlib.util.module_from_spec(spec)
                        spec.loader.exec_module(nat_fx)

                        kdir = root / "kernel"
                        kpin = nat_fx.build_complete_integration_kernel_dir(kdir)
                        for inc_ss in (False, True):
                            nat_out = root / f"native-default-ss-{int(inc_ss)}"
                            build_native_bundle(
                                kernel_dir=kdir,
                                pkg_dir=pkg_dir,
                                out_dir=nat_out,
                                sha256sums_path=sums_path,
                                work_dir=root / "nat-work",
                                include_standalone_session=inc_ss,
                                kernel_pin_spec=kpin,
                                expected_sha256sums_sha256=sums_sha,
                                verify_integration_pins=False,
                            )
                            nat_helper = (
                                nat_out / "target/overlay" / DSP_RUNTIME_HELPER_REL
                            )
                            self.assertTrue(nat_helper.is_file())
                            self.assertEqual(
                                stat.S_IMODE(nat_helper.stat().st_mode), 0o755
                            )
                            self.assertEqual(nat_helper.read_bytes(), trusted_bytes)
                            nat_ver = verify_native_bundle(
                                nat_out,
                                kernel_pin_spec=kpin,
                                verify_integration_pins=False,
                            )
                            self.assertTrue(nat_ver["verified"], nat_ver["errors"])
                            if not inc_ss:
                                self.check_vm_compose_snapshot(
                                    nat_out,
                                    kpin,
                                    nat_ver["manifest_sha256"],
                                    trusted_bytes,
                                )
                    finally:
                        if added_nat_src and nat_src in sys.path:
                            sys.path.remove(nat_src)

    def check_vm_compose_snapshot(
        self,
        bundle: Path,
        kernel_pin: KernelPinSpec,
        bundle_sha256: str,
        trusted_bytes: bytes,
    ) -> None:
        from functools import partial
        from types import SimpleNamespace

        from frico_native.builder import verify_native_bundle

        vm_src = str(Path(__file__).resolve().parents[2] / "vm")
        with mock.patch.object(sys, "path", [vm_src, *sys.path]):
            from frico_vm import guest_compose

        verify_fixture = partial(
            verify_native_bundle,
            kernel_pin_spec=kernel_pin,
            verify_integration_pins=False,
        )
        with (
            mock.patch.object(
                guest_compose,
                "_import_frico_native",
                return_value=SimpleNamespace(verify_native_bundle=verify_fixture),
            ),
            mock.patch.dict(
                os.environ, {DSP_RUNTIME_INPUT_ENV: "/unused/staging/input"}
            ),
        ):
            entries, index, _, _ = guest_compose.checked_bundle(bundle, bundle_sha256)
        staged = next(
            entry
            for entry in entries
            if entry.path == f"target/{DSP_RUNTIME_HELPER_REL}"
        )
        self.assertEqual(staged.mode, stat.S_IFREG | 0o755)
        self.assertEqual(staged.data, trusted_bytes)
        self.assertIn(
            f"file\t755\t{DSP_RUNTIME_ELF.sha256}\t{DSP_RUNTIME_HELPER_REL}\n".encode(),
            index,
        )


if __name__ == "__main__":
    unittest.main()
