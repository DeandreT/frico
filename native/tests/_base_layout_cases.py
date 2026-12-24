# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline firmware paths, alias resolution, and sourceless imports."""

from __future__ import annotations

import os
from pathlib import Path
import py_compile
import subprocess
import sys
import tempfile
from typing import TYPE_CHECKING
import unittest

from frico_native._imports import repo_root

if TYPE_CHECKING or __package__:
    from .fixtures import (
        make_minimal_elf64,
        populate_minimal_steamframe_base,
    )
else:
    from fixtures import (
        make_minimal_elf64,
        populate_minimal_steamframe_base,
    )


class BaseLayoutCases(unittest.TestCase):
    def test_device_firmware_check_adreno650_kernel_dt_contract_and_confinement(
        self,
    ) -> None:
        """Offline base_compare matches DT zap, qcom/legacy SQE+GMU latching, and confined symlinks."""
        from frico_native.base_compare import compare_base_rootfs

        with tempfile.TemporaryDirectory(prefix="frico-nat-adreno-fw-") as td:
            root = Path(td)
            outside = root / "outside-host.bin"
            outside.write_bytes(b"OUTSIDE")

            def _put_file(base: Path, rel: str, content: bytes = b"SYNTH") -> None:
                p = base / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(content)

            def _put_link(base: Path, rel: str, target: str) -> None:
                p = base / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                os.symlink(target, p)

            # 1. Clean base with no firmware reports exact DT zap + preferred qcom ucode missing
            b_empty = populate_minimal_steamframe_base(root / "base-empty")
            fw_empty = compare_base_rootfs(b_empty, [])["runtime_prerequisites"][
                "device_firmware_check"
            ]
            self.assertEqual(fw_empty["present_count"], 0)
            self.assertEqual(fw_empty["missing_count"], 11)
            self.assertFalse(fw_empty["contents_validated"])
            self.assertIn(
                "/usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt",
                fw_empty["missing_paths"],
            )
            self.assertIn(
                "/usr/lib/firmware/qcom/a650_sqe.fw", fw_empty["missing_paths"]
            )
            self.assertIn(
                "/usr/lib/firmware/qcom/a650_gmu.bin", fw_empty["missing_paths"]
            )
            self.assertFalse(fw_empty["adreno_gpu_firmware"]["all_present"])
            self.assertEqual(
                fw_empty["adreno_gpu_firmware"]["ucode_location_mode"], "missing"
            )

            # 2. Preferred qcom/ layout with unsplit .mdt (no .b00..b02) succeeds
            b_qcom = populate_minimal_steamframe_base(root / "base-qcom")
            _put_file(
                b_qcom,
                "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt",
                b"ZAP_UNSPLIT",
            )
            _put_file(b_qcom, "usr/lib/firmware/qcom/a650_sqe.fw", b"SQE")
            _put_file(b_qcom, "usr/lib/firmware/qcom/a650_gmu.bin", b"GMU")
            fw_qcom = compare_base_rootfs(b_qcom, [])["runtime_prerequisites"][
                "device_firmware_check"
            ]
            self.assertEqual(fw_qcom["present_count"], 3)
            self.assertEqual(fw_qcom["missing_count"], 8)
            self.assertTrue(fw_qcom["adreno_gpu_firmware"]["all_present"])
            self.assertEqual(
                fw_qcom["adreno_gpu_firmware"]["ucode_location_mode"], "qcom"
            )
            self.assertFalse(
                fw_qcom["adreno_gpu_firmware"]["zap"][
                    "split_segments_required_for_presence"
                ]
            )
            self.assertFalse(fw_qcom["adreno_gpu_firmware"]["contents_validated"])

            # 3. Co-located legacy flat SQE+GMU fallback with DT zap succeeds
            b_flat = populate_minimal_steamframe_base(root / "base-legacy-flat")
            _put_file(
                b_flat, "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt", b"ZAP"
            )
            _put_file(b_flat, "usr/lib/firmware/a650_sqe.fw", b"SQE")
            _put_file(b_flat, "usr/lib/firmware/a650_gmu.bin", b"GMU")
            fw_flat = compare_base_rootfs(b_flat, [])["runtime_prerequisites"][
                "device_firmware_check"
            ]
            self.assertEqual(fw_flat["present_count"], 3)
            self.assertEqual(fw_flat["missing_count"], 8)
            self.assertTrue(fw_flat["adreno_gpu_firmware"]["all_present"])
            self.assertEqual(
                fw_flat["adreno_gpu_firmware"]["ucode_location_mode"], "legacy_flat"
            )
            self.assertIn("/usr/lib/firmware/a650_sqe.fw", fw_flat["present_paths"])
            self.assertIn("/usr/lib/firmware/a650_gmu.bin", fw_flat["present_paths"])

            # 4. Safe confined in-root symlinks (leaf + ancestor directory symlink) succeed
            b_sym = populate_minimal_steamframe_base(root / "base-confined-sym")
            _put_file(b_sym, "var/lib/pico4-stock/fw/a650_zap.mdt", b"ZAP")
            _put_file(b_sym, "usr/lib/custom-qcom/a650_sqe.fw", b"SQE")
            _put_file(b_sym, "usr/lib/custom-qcom/a650_gmu.bin", b"GMU")
            _put_link(b_sym, "usr/lib/firmware/qcom", "../custom-qcom")
            _put_link(
                b_sym,
                "usr/lib/custom-qcom/sm8250/pico/phoenix/a650_zap.mdt",
                "/var/lib/pico4-stock/fw/a650_zap.mdt",
            )
            fw_sym = compare_base_rootfs(b_sym, [])["runtime_prerequisites"][
                "device_firmware_check"
            ]
            self.assertEqual(fw_sym["present_count"], 3)
            self.assertTrue(fw_sym["adreno_gpu_firmware"]["all_present"])
            self.assertEqual(
                fw_sym["adreno_gpu_firmware"]["zap"]["resolved_path"],
                "/var/lib/pico4-stock/fw/a650_zap.mdt",
            )

            # 5. Stale flat-only a650_zap.mdt MUST NOT satisfy DT zap check
            b_stale = populate_minimal_steamframe_base(root / "base-stale-zap")
            _put_file(b_stale, "usr/lib/firmware/a650_zap.mdt", b"ZAP_FLAT")
            _put_file(b_stale, "usr/lib/firmware/qcom/a650_sqe.fw", b"SQE")
            _put_file(b_stale, "usr/lib/firmware/qcom/a650_gmu.bin", b"GMU")
            fw_stale = compare_base_rootfs(b_stale, [])["runtime_prerequisites"][
                "device_firmware_check"
            ]
            self.assertEqual(fw_stale["present_count"], 2)
            self.assertEqual(fw_stale["missing_count"], 9)
            self.assertFalse(fw_stale["adreno_gpu_firmware"]["all_present"])
            self.assertFalse(fw_stale["adreno_gpu_firmware"]["zap"]["present"])
            self.assertTrue(
                fw_stale["adreno_gpu_firmware"]["zap"]["stale_flat_present"]
            )
            self.assertIn(
                "/usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt",
                fw_stale["missing_paths"],
            )

            # 6. Mixed SQE/GMU locations fail in both directions (kernel fwloc latch)
            b_mix1 = populate_minimal_steamframe_base(root / "base-mix-qcom-sqe")
            _put_file(
                b_mix1, "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt", b"ZAP"
            )
            _put_file(b_mix1, "usr/lib/firmware/qcom/a650_sqe.fw", b"SQE")
            _put_file(b_mix1, "usr/lib/firmware/a650_gmu.bin", b"GMU")
            fw_mix1 = compare_base_rootfs(b_mix1, [])["runtime_prerequisites"][
                "device_firmware_check"
            ]
            self.assertFalse(fw_mix1["adreno_gpu_firmware"]["all_present"])
            self.assertEqual(
                fw_mix1["adreno_gpu_firmware"]["ucode_location_mode"], "mismatched"
            )
            self.assertEqual(
                fw_mix1["adreno_gpu_firmware"]["gmu"]["status"], "mismatched_location"
            )
            self.assertIn(
                "/usr/lib/firmware/qcom/a650_gmu.bin", fw_mix1["missing_paths"]
            )

            b_mix2 = populate_minimal_steamframe_base(root / "base-mix-flat-sqe")
            _put_file(
                b_mix2, "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt", b"ZAP"
            )
            _put_file(b_mix2, "usr/lib/firmware/a650_sqe.fw", b"SQE")
            _put_file(b_mix2, "usr/lib/firmware/qcom/a650_gmu.bin", b"GMU")
            fw_mix2 = compare_base_rootfs(b_mix2, [])["runtime_prerequisites"][
                "device_firmware_check"
            ]
            self.assertFalse(fw_mix2["adreno_gpu_firmware"]["all_present"])
            self.assertEqual(
                fw_mix2["adreno_gpu_firmware"]["ucode_location_mode"], "mismatched"
            )
            self.assertEqual(
                fw_mix2["adreno_gpu_firmware"]["gmu"]["status"], "mismatched_location"
            )
            self.assertIn("/usr/lib/firmware/a650_gmu.bin", fw_mix2["missing_paths"])

            # 7. Dangling symlink, host-escaping symlink, and directory decoy must NOT count as present
            b_bad = populate_minimal_steamframe_base(root / "base-bad-fw")
            _put_link(
                b_bad,
                "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt",
                "../../../../../../../../outside-host.bin",
            )
            _put_link(b_bad, "usr/lib/firmware/qcom/a650_sqe.fw", "../nonexistent.fw")
            (b_bad / "usr/lib/firmware/qcom/a650_gmu.bin").mkdir(
                parents=True, exist_ok=True
            )
            fw_bad = compare_base_rootfs(b_bad, [])["runtime_prerequisites"][
                "device_firmware_check"
            ]
            self.assertEqual(fw_bad["present_count"], 0)
            self.assertEqual(fw_bad["missing_count"], 11)
            self.assertFalse(fw_bad["adreno_gpu_firmware"]["all_present"])
            self.assertEqual(
                fw_bad["adreno_gpu_firmware"]["zap"]["status"], "escaping_symlink"
            )
            self.assertEqual(
                fw_bad["adreno_gpu_firmware"]["sqe"]["status"], "dangling_symlink"
            )
            self.assertEqual(
                fw_bad["adreno_gpu_firmware"]["gmu"]["status"], "not_regular_file"
            )

            # 8. Escaping symlink at qcom/a650_sqe.fw must NOT silently fall back to flat a650_sqe.fw
            b_esc_sqe = populate_minimal_steamframe_base(root / "base-esc-sqe")
            _put_file(
                b_esc_sqe,
                "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt",
                b"ZAP",
            )
            _put_link(
                b_esc_sqe,
                "usr/lib/firmware/qcom/a650_sqe.fw",
                "../../../../../outside-host.bin",
            )
            _put_file(b_esc_sqe, "usr/lib/firmware/a650_sqe.fw", b"SQE")
            _put_file(b_esc_sqe, "usr/lib/firmware/a650_gmu.bin", b"GMU")
            fw_esc_sqe = compare_base_rootfs(b_esc_sqe, [])["runtime_prerequisites"][
                "device_firmware_check"
            ]
            self.assertFalse(fw_esc_sqe["adreno_gpu_firmware"]["all_present"])
            self.assertEqual(
                fw_esc_sqe["adreno_gpu_firmware"]["sqe"]["status"], "escaping_symlink"
            )

    def test_base_compare_lazy_frico_target_import_and_sourceless_pyc(self) -> None:
        """Importing frico_native.base_compare must not eagerly import frico_target and must work sourceless."""
        from frico_native import base_compare as bc_mod
        from frico_native._imports import import_frico_target

        target_catalog, _, _ = import_frico_target()
        contract = target_catalog.ADRENO_650_FIRMWARE_CONTRACT
        self.assertEqual(
            bc_mod.KEY_FIRMWARE_CHECK_PATHS[:3],
            (
                contract["zap_mdt_rel"],
                contract["sqe_preferred_rel"],
                contract["gmu_preferred_rel"],
            ),
        )

        # 1. Clean import of frico_native.base_compare from repo source must NOT pull in frico_target
        native_src = str(repo_root() / "native" / "src")
        lazy_probe = (
            "import sys\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "import frico_native.base_compare as bc\n"
            "loaded = [m for m in sys.modules if m == 'frico_target' or m.startswith('frico_target.')]\n"
            "assert not loaded, f'eager frico_target import detected: {loaded}'\n"
            "assert bc.KEY_FIRMWARE_CHECK_PATHS[0] == 'usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt'\n"
        )
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin"),
            "PYTHONDONTWRITEBYTECODE": "1",
            "LC_ALL": "C",
        }
        proc_lazy = subprocess.run(
            [sys.executable, "-I", "-c", lazy_probe, native_src],
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=20,
        )
        self.assertEqual(proc_lazy.returncode, 0, f"stderr={proc_lazy.stderr!r}")

        # 2. Sourceless .pyc-only import of frico_native.base_compare succeeds without .py or frico_target
        src_pkg = Path(bc_mod.__file__).resolve().parent
        with tempfile.TemporaryDirectory(prefix="frico-sourceless-native-") as td:
            pyc_root = Path(td)
            pkg_dir = pyc_root / "frico_native"
            pkg_dir.mkdir(mode=0o700)
            for mod_name in (
                "_imports.py",
                "pins.py",
                "safety.py",
                "base_compare.py",
                "_base_inventory.py",
                "_base_health.py",
                "_base_integrations.py",
                "_base_runtime.py",
            ):
                py_compile.compile(
                    str(src_pkg / mod_name),
                    cfile=str(pkg_dir / (Path(mod_name).stem + ".pyc")),
                    dfile=f"/sourceless/frico_native/{mod_name}",
                    doraise=True,
                )
            # Minimal package marker .pyc so importing base_compare stays isolated to its module deps
            stub_init = pyc_root / "_stub_init.py"
            stub_init.write_text("# sourceless package init\n", encoding="utf-8")
            py_compile.compile(
                str(stub_init),
                cfile=str(pkg_dir / "__init__.pyc"),
                dfile="/sourceless/frico_native/__init__.py",
                doraise=True,
            )
            stub_init.unlink()
            self.assertEqual(list(pkg_dir.glob("*.py")), [])

            pyc_probe = (
                "import sys\n"
                "from pathlib import Path\n"
                "sys.path.insert(0, sys.argv[1])\n"
                "import frico_native.base_compare as bc\n"
                "p = Path(bc.__file__)\n"
                "assert p.suffix == '.pyc', f'expected .pyc, got {p}'\n"
                "assert not p.with_suffix('.py').exists()\n"
                "assert not any(m == 'frico_target' or m.startswith('frico_target.') for m in sys.modules)\n"
                "assert len(bc.KEY_FIRMWARE_CHECK_PATHS) == 11\n"
            )
            proc_pyc = subprocess.run(
                [sys.executable, "-I", "-c", pyc_probe, str(pyc_root)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=20,
            )
            self.assertEqual(proc_pyc.returncode, 0, f"stderr={proc_pyc.stderr!r}")

    def test_split_usr_implicit_usr_and_recombined_symlink_alias_canonicalization(
        self,
    ) -> None:
        """Split-usr trees lacking physical usr/ and symlinks to / + lib/... or /usr + lib64/... resolve safely."""
        from frico_native._imports import import_frico_system
        from frico_native.base_compare import (
            _probe_base_firmware_file,
            _resolve_entry_in_base,
            _scan_base_metadata,
            compare_base_rootfs,
        )

        _, _, _, sys_vfs = import_frico_system()

        def _put_file(
            base: Path, rel: str, content: bytes = b"SYNTH", mode: int = 0o644
        ) -> None:
            p = base / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(content)
            os.chmod(p, mode)

        def _put_link(base: Path, rel: str, target: str) -> None:
            p = base / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.symlink_to(target)

        with tempfile.TemporaryDirectory(prefix="frico-nat-split-usr-") as td:
            root = Path(td)

            # 1. Real split-usr tree: physical bin/ + lib/ mapped into usr/bin + usr/lib, NO physical usr/ dir
            b_split = root / "base-split-usr"
            _put_file(b_split, "etc/os-release", b"ID=steamos\nVERSION_ID=3.9\n")
            _put_file(
                b_split,
                "bin/sh",
                make_minimal_elf64(machine=183, extra=b"SH"),
                mode=0o755,
            )
            _put_file(
                b_split,
                "lib/ld-linux-aarch64.so.1",
                make_minimal_elf64(machine=183, extra=b"LD"),
                mode=0o755,
            )
            _put_file(
                b_split,
                "lib/libc.so.6",
                make_minimal_elf64(machine=183, extra=b"LIBC"),
                mode=0o755,
            )
            _put_file(
                b_split,
                "lib/systemd/systemd",
                make_minimal_elf64(machine=183, extra=b"INIT"),
                mode=0o755,
            )
            _put_file(
                b_split, "lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt", b"ZAP"
            )
            _put_file(b_split, "lib/firmware/qcom/a650_sqe.fw", b"SQE")
            _put_file(b_split, "lib/firmware/qcom/a650_gmu.bin", b"GMU")
            self.assertFalse((b_split / "usr").exists())

            scan_split = _scan_base_metadata(b_split, sys_vfs)
            self.assertNotIn("usr", scan_split["entries"])
            self.assertEqual(scan_split["usr_merge_violations"], [])

            sh_ent, sh_res, sh_err = _resolve_entry_in_base(
                scan_split["entries"], "usr/bin/sh", sys_vfs
            )
            self.assertIsNone(sh_err)
            self.assertIsNotNone(sh_ent)
            self.assertEqual(sh_res, "usr/bin/sh")

            bin_ent, bin_res, bin_err = _resolve_entry_in_base(
                scan_split["entries"], "bin/sh", sys_vfs
            )
            self.assertIsNone(bin_err)
            self.assertIsNotNone(bin_ent)
            self.assertEqual(bin_res, "usr/bin/sh")

            zap_st, zap_res, zap_err = _probe_base_firmware_file(
                scan_split["entries"],
                "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt",
                sys_vfs,
                escaping_symlink_paths=scan_split["escaping_symlink_paths"],
            )
            self.assertEqual(zap_st, "present", zap_err)
            self.assertEqual(
                zap_res, "/usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt"
            )

            cmp_split = compare_base_rootfs(b_split, [])
            self.assertTrue(cmp_split["base_credibility"]["credible_arm64_base"])
            fw_split = cmp_split["runtime_prerequisites"]["device_firmware_check"]
            self.assertEqual(fw_split["present_count"], 3)
            self.assertTrue(fw_split["adreno_gpu_firmware"]["all_present"])
            self.assertEqual(
                fw_split["adreno_gpu_firmware"]["ucode_location_mode"], "qcom"
            )

            # 2. Usr-merged base (standard alias symlinks stripped by _map_usr_merge_path) with symlinks to / + lib/... and /usr + lib64/...
            b_alias = populate_minimal_steamframe_base(root / "base-alias-symlinks")
            for alias_rel, alias_tgt in (
                ("bin", "usr/bin"),
                ("lib", "usr/lib"),
                ("usr/lib64", "lib"),
                ("usr/sbin", "bin"),
            ):
                ap = b_alias / alias_rel
                if not (ap.exists() or ap.is_symlink()):
                    _put_link(b_alias, alias_rel, alias_tgt)
            _put_file(
                b_alias,
                "usr/bin/sh",
                make_minimal_elf64(machine=183, extra=b"SH"),
                mode=0o755,
            )
            _put_file(b_alias, "usr/lib/custom-fw/a650_zap.mdt", b"ZAP")
            _put_file(b_alias, "usr/lib/custom-fw/a650_sqe.fw", b"SQE")
            _put_file(b_alias, "usr/lib/custom-fw/a650_gmu.bin", b"GMU")
            _put_link(b_alias, "opt/rootlink", "/")
            _put_link(b_alias, "opt/usrlink", "/usr")
            _put_link(
                b_alias,
                "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt",
                "/opt/rootlink/lib/custom-fw/a650_zap.mdt",
            )
            _put_link(
                b_alias,
                "usr/lib/firmware/qcom/a650_sqe.fw",
                "/opt/usrlink/lib64/custom-fw/a650_sqe.fw",
            )
            _put_link(
                b_alias,
                "usr/lib/firmware/qcom/a650_gmu.bin",
                "/opt/usrlink/lib64/custom-fw/a650_gmu.bin",
            )
            scan_alias = _scan_base_metadata(b_alias, sys_vfs)
            self.assertEqual(scan_alias["usr_merge_violations"], [])
            self.assertNotIn("lib", scan_alias["entries"])
            self.assertNotIn("usr/lib64", scan_alias["entries"])

            for lookup, expected_res in (
                (
                    "opt/rootlink/lib/custom-fw/a650_zap.mdt",
                    "usr/lib/custom-fw/a650_zap.mdt",
                ),
                ("opt/rootlink/bin/sh", "usr/bin/sh"),
                (
                    "opt/usrlink/lib64/custom-fw/a650_sqe.fw",
                    "usr/lib/custom-fw/a650_sqe.fw",
                ),
                ("opt/usrlink/sbin/sh", "usr/bin/sh"),
            ):
                ent, res, err = _resolve_entry_in_base(
                    scan_alias["entries"], lookup, sys_vfs
                )
                self.assertIsNone(err, f"lookup={lookup}: {err}")
                self.assertIsNotNone(ent)
                self.assertEqual(res, expected_res)

            fw_alias = compare_base_rootfs(b_alias, [])["runtime_prerequisites"][
                "device_firmware_check"
            ]
            self.assertEqual(fw_alias["present_count"], 3)
            self.assertTrue(fw_alias["adreno_gpu_firmware"]["all_present"])
            self.assertEqual(
                fw_alias["adreno_gpu_firmware"]["zap"]["resolved_path"],
                "/usr/lib/custom-fw/a650_zap.mdt",
            )
            self.assertEqual(
                fw_alias["adreno_gpu_firmware"]["sqe"]["resolved_path"],
                "/usr/lib/custom-fw/a650_sqe.fw",
            )

            # 3. Combined: split-usr (no physical usr/) PLUS symlinks to / + lib/... and /usr + lib64/...
            b_both = root / "base-split-plus-alias"
            _put_file(b_both, "etc/os-release", b"ID=steamos\nVERSION_ID=3.9\n")
            _put_file(b_both, "lib/custom-fw/a650_zap.mdt", b"ZAP")
            _put_file(b_both, "lib/custom-fw/a650_sqe.fw", b"SQE")
            _put_file(b_both, "lib/custom-fw/a650_gmu.bin", b"GMU")
            _put_link(b_both, "opt/rootlink", "/")
            _put_link(b_both, "opt/usrlink", "/usr")
            _put_link(
                b_both,
                "lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt",
                "/opt/rootlink/lib/custom-fw/a650_zap.mdt",
            )
            _put_link(
                b_both,
                "lib/firmware/qcom/a650_sqe.fw",
                "/opt/usrlink/lib64/custom-fw/a650_sqe.fw",
            )
            _put_link(
                b_both,
                "lib/firmware/qcom/a650_gmu.bin",
                "/opt/usrlink/lib64/custom-fw/a650_gmu.bin",
            )
            self.assertFalse((b_both / "usr").exists())

            fw_both = compare_base_rootfs(b_both, [])["runtime_prerequisites"][
                "device_firmware_check"
            ]
            self.assertEqual(fw_both["present_count"], 3)
            self.assertTrue(fw_both["adreno_gpu_firmware"]["all_present"])

            # 4. Confinement negative checks: escaping /usr in split-usr, .. escape after / or /usr link, loop via alias
            _, _, err_esc_root = _resolve_entry_in_base(
                scan_alias["entries"], "opt/rootlink/../outside", sys_vfs
            )
            self.assertEqual(err_esc_root, "escaping_symlink")
            _, _, err_esc_usr = _resolve_entry_in_base(
                scan_alias["entries"], "opt/usrlink/../../outside", sys_vfs
            )
            self.assertEqual(err_esc_usr, "escaping_symlink")

            _put_link(b_both, "lib/loop-fw", "/opt/rootlink/lib/loop-fw")
            _put_link(b_both, "lib/to-implicit-usr", "/usr")
            scan_both = _scan_base_metadata(b_both, sys_vfs)
            st_loop, _, _ = _probe_base_firmware_file(
                scan_both["entries"], "usr/lib/loop-fw", sys_vfs
            )
            self.assertEqual(st_loop, "symlink_loop")
            st_usrdir, _, _ = _probe_base_firmware_file(
                scan_both["entries"], "usr/lib/to-implicit-usr", sys_vfs
            )
            self.assertEqual(st_usrdir, "not_regular_file")

            b_esc_usr = root / "base-split-esc-usr"
            _put_file(b_esc_usr, "etc/os-release", b"ID=steamos\nVERSION_ID=3.9\n")
            _put_file(
                b_esc_usr, "lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt", b"ZAP"
            )
            _put_file(b_esc_usr, "lib/firmware/qcom/a650_sqe.fw", b"SQE")
            _put_file(b_esc_usr, "lib/firmware/qcom/a650_gmu.bin", b"GMU")
            _put_link(b_esc_usr, "usr", "../../outside-usr")
            fw_esc_usr = compare_base_rootfs(b_esc_usr, [])["runtime_prerequisites"][
                "device_firmware_check"
            ]
            self.assertEqual(fw_esc_usr["present_count"], 0)
            self.assertEqual(
                fw_esc_usr["adreno_gpu_firmware"]["zap"]["status"], "escaping_symlink"
            )
            self.assertEqual(
                fw_esc_usr["adreno_gpu_firmware"]["sqe"]["status"], "escaping_symlink"
            )
            self.assertEqual(
                fw_esc_usr["adreno_gpu_firmware"]["gmu"]["status"], "escaping_symlink"
            )
