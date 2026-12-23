# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""End-to-end staging, determinism, XR contract validation, and ``frico_system`` ext4 handoff tests."""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

from frico_target.catalog import PackageSelection
from frico_target.cli import main as cli_main
from frico_target.stager import stage_pico4_target
from frico_target.verifier import verify_staged_target
from fixtures import build_arch_pkg, make_minimal_elf64, valid_steamvr_contract_blobs


def _import_frico_system_assembler():
    repo_root = Path(__file__).resolve().parents[2]
    sys_src = str(repo_root / "system" / "src")
    if sys_src not in sys.path:
        sys.path.insert(0, sys_src)
    from frico_system.assembler import AssemblyConfig, DirectoryLayerSpec, assemble_ext4
    return AssemblyConfig, DirectoryLayerSpec, assemble_ext4


class TestStagingAndSystemHandoff(unittest.TestCase):
    def test_end_to_end_staging_xr_validation_determinism_and_system_ext4_handoff(self) -> None:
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
                    {"name": "etc/openxr/1/active_runtime.json", "kind": "symlink", "target": "/usr/share/openxr/1/openxr_monado.json"},
                    {"name": "usr/share/openxr/1/openxr_monado.json", "kind": "file", "data": blobs["openxr_manifest"]},
                    {"name": "usr/bin/monado-service", "kind": "file", "data": make_minimal_elf64(extra=b"MONADO-SVC"), "mode": 0o755},
                    {"name": "usr/lib/libopenxr_monado.so", "kind": "file", "data": make_minimal_elf64(extra=b"OPENXR-SO"), "mode": 0o755},
                    {"name": "usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so", "kind": "file", "data": make_minimal_elf64(extra=b"DRV-MONADO"), "mode": 0o755},
                    {"name": "usr/share/steamvr-monado/driver.vrdrivermanifest", "kind": "file", "data": blobs["driver_manifest"]},
                    {"name": "usr/share/steamvr-monado/resources/input/default_pico_controller_remapping.json", "kind": "symlink", "target": "/opt/steamvr/resources/input/default_pico_controller_remapping.json"},
                    {"name": "usr/share/steamvr-monado/resources/input/pico4_controller_profile.json", "kind": "file", "data": blobs["profile"]},
                    {"name": "usr/share/steamvr-monado/resources/input/pico4_vrcompositor_bindings.json", "kind": "file", "data": blobs["bindings"]},
                    {"name": "usr/share/steamvr-monado/resources/input/pico4_vrlink_bindings.json", "kind": "file", "data": blobs["bindings"]},
                    {"name": "usr/share/steamvr-monado/resources/input/pico4_hmd_profile.json", "kind": "file", "data": blobs["hmd_profile"]},
                    {"name": "usr/share/steamvr-monado/resources/input/pico4_hmd_vrcompositor_bindings.json", "kind": "file", "data": blobs["hmd_bindings"]},
                    {"name": "usr/share/licenses/pico4-monado/BSL-1.0.txt", "kind": "file", "data": b"Boost Software License 1.0\n"},
                    # Omitted project-specific binary must be dropped cleanly
                    {"name": "usr/bin/overpressure-settings", "kind": "file", "data": make_minimal_elf64(extra=b"OMIT-ME"), "mode": 0o755},
                ],
            )
            p_session, sha_session = build_arch_pkg(
                pkg_dir / "pico4-session-2026.12.7-1-any.pkg.tar.zst",
                pkgname="pico4-session",
                pkgver="2026.12.7-1",
                arch="any",
                licenses=["Unlicense"],
                entries=[
                    {"name": "usr/share/pico4/openvrpaths.vrpath", "kind": "file", "data": blobs["openvrpaths"]},
                    {"name": "usr/share/pico4/steamvr.vrsettings", "kind": "file", "data": blobs["vrsettings"]},
                    {"name": "usr/share/pico4/frame-controller-remapping.json", "kind": "file", "data": blobs["remapping"]},
                    {"name": "usr/lib/systemd/user/gamescope-session.service.d/50-pico4.conf", "kind": "file", "data": b"[Service]\nEnvironment=MESA_LOADER_DRIVER_OVERRIDE=zink\n"},
                    # Omitted autologin & PAM files
                    {"name": "etc/pam.d/pico4-session", "kind": "file", "data": b"session include system-login\n"},
                    {"name": "usr/lib/systemd/system/pico4-session.service", "kind": "file", "data": b"[Service]\nUser=steamos\n"},
                    {"name": "usr/lib/systemd/system-preset/50-pico4-session.preset", "kind": "file", "data": b"enable pico4-session.service\n"},
                ],
            )
            p_audio, sha_audio = build_arch_pkg(
                pkg_dir / "pico4-audio-2026.12.10-1-any.pkg.tar.zst",
                pkgname="pico4-audio",
                pkgver="2026.12.10-1",
                arch="any",
                licenses=["Unlicense"],
                entries=[
                    {"name": "etc/pipewire/pipewire.conf.d/51-pico4-quantum.conf", "kind": "file", "data": b"context.properties = { default.clock.min-quantum = 1024 }\n"},
                    {"name": "usr/share/alsa/ucm2/conf.d/sm8250/PICO4.conf", "kind": "file", "data": b'Syntax 4\n'},
                    {"name": "usr/lib/systemd/system-preset/50-pico4-audio.preset", "kind": "file", "data": b"enable pico4-audio.target\n"},
                    {"name": "usr/libexec/pico4/audiopd", "kind": "file", "data": b"#!/bin/bash\n. /usr/libexec/overpressure/lib.sh\n", "mode": 0o755},
                ],
            )
            p_hex, sha_hex = build_arch_pkg(
                pkg_dir / "sm8250-hexagonrpc-0.1-1-aarch64.pkg.tar.zst",
                pkgname="sm8250-hexagonrpc",
                pkgver="0.1-1",
                arch="aarch64",
                licenses=["GPL-3.0-or-later"],
                entries=[
                    {"name": "usr/bin/hexagonrpcd", "kind": "file", "data": make_minimal_elf64(extra=b"HEXRPCD"), "mode": 0o755},
                    {"name": "usr/lib/libhexagonrpc.so.0.5", "kind": "file", "data": make_minimal_elf64(extra=b"LIBHEX"), "mode": 0o755},
                    {"name": "usr/lib/libhexagonrpc.so", "kind": "symlink", "target": "libhexagonrpc.so.0.5"},
                    {"name": "usr/share/licenses/sm8250-hexagonrpc/hexagonrpc.COPYING", "kind": "file", "data": b"GNU GPL v3\n"},
                ],
            )

            sums_path = root / "SHA256SUMS"
            sums_bytes = (
                f"{sha_monado}  {p_monado.name}\n"
                f"{sha_session}  {p_session.name}\n"
                f"{sha_audio}  {p_audio.name}\n"
                f"{sha_hex}  {p_hex.name}\n"
            ).encode("utf-8")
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
                    required_paths=("etc/openxr/1/active_runtime.json", "usr/bin/monado-service"),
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
                    required_paths=("usr/share/pico4/openvrpaths.vrpath", "usr/share/pico4/steamvr.vrsettings"),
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
                    required_paths=("etc/pipewire/pipewire.conf.d/51-pico4-quantum.conf",),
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
            self.assertEqual(stat.S_IMODE((out1 / "manifest.json").stat().st_mode), 0o600)
            self.assertTrue(man1["xr_contract_validation"]["checked"])
            self.assertTrue(man1["xr_contract_validation"]["passed"])
            self.assertEqual(man1["xr_contract_validation"]["mode"], "validate_staged_root")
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
            AssemblyConfig, DirectoryLayerSpec, assemble_ext4 = _import_frico_system_assembler()
            base_dir = root / "base-rootfs"
            (base_dir / "etc").mkdir(parents=True)
            (base_dir / "etc" / "os-release").write_text("ID=steamos\n", encoding="utf-8")

            ext4_out = root / "assembled.ext4"
            asm_cfg = AssemblyConfig(
                name="frico-target-handoff-test",
                completeness="partial_subset",
                layout="usr-merge",
                require_aarch64_elf=True,
                allow_suid=False,
                base_dir=DirectoryLayerSpec(path=base_dir, layer_kind="base_dir"),
                overlays=[DirectoryLayerSpec(path=out1 / "overlay", layer_kind="overlay")],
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
            self.assertEqual(asm_manifest["elf_summary"]["counts_by_arch"], {"aarch64": 5})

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

        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc2 = cli_main(["prerequisites", "--format", "json"])
        self.assertEqual(rc2, 0)
        pre_doc = json.loads(buf2.getvalue())
        self.assertGreaterEqual(len(pre_doc["firmware_prerequisites"]), 7)
        self.assertGreaterEqual(len(pre_doc["persist_prerequisites"]), 5)


if __name__ == "__main__":
    unittest.main()
