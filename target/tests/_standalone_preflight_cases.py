# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Standalone runtime, device, and firmware preflight cases."""

from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import unittest

from _standalone_fixture import (
    _OPENXR_MONADO_JSON,
    _TURNIP_ICD_JSON,
    CHAR_NODES,
    DRM_NODES,
    StandaloneFixture,
    _build_complete_pico4_sandbox,
    _failed_checks,
)
from _standalone_matrix import assert_preflight_matrix
from fixtures import make_minimal_elf64


class StandalonePreflightCases(unittest.TestCase):
    def test_camera_file_metadata_and_access(self) -> None:
        now = 1700000100.0
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "root"
            root.mkdir()
            _, env = _build_complete_pico4_sandbox(root, now=now)
            mav = root / "usr/share/qcom/pico4/calibration/pvr/mav0"
            fixture = StandaloneFixture()

            def check(ok: bool) -> None:
                report = fixture.run_preflight(
                    root=root, env=env, machine="aarch64", now=now
                )
                self.assertEqual(
                    _failed_checks(report), set() if ok else {"basalt_6dof_hardware"}
                )
                self.assertEqual(report["ready"], ok)

            check(True)  # Nonempty placeholders suffice; no imu0 or YAML parsing.
            for i in range(4):
                with self.subTest(camera=i):
                    leaf = mav / f"cam{i}/sensor.yaml"
                    leaf.unlink()
                    check(False)
                    leaf.mkdir()
                    check(False)
                    leaf.rmdir()
                    leaf.touch()
                    check(False)
                    leaf.write_bytes(b"x")
                    leaf.chmod(0)
                    check(False)
                    leaf.chmod(0o600)
                    check(True)

            leaf = mav / "cam0/sensor.yaml"
            leaf.unlink()
            outside = Path(td) / "outside"
            outside.write_bytes(b"x")
            leaf.symlink_to(os.path.relpath(outside, leaf.parent))
            check(False)
            leaf.unlink()
            leaf.symlink_to("../cam1/sensor.yaml")
            pvr = mav.parent
            pvr.rename(root / "factory")
            pvr.symlink_to("/factory")
            check(True)

    def test_preflight_positive_baseline_and_honesty_contract(self) -> None:
        """Realistic controlled PICO 4 fixture passes preflight while disclaiming runtime & physical safety proof."""
        fixed_now = 1700000100.0
        with tempfile.TemporaryDirectory(prefix="frico-standalone-pos-") as td:
            sandbox = Path(td)
            _, base_env = _build_complete_pico4_sandbox(sandbox, now=fixed_now)
            mod = StandaloneFixture()

            rep = mod.run_preflight(
                root=sandbox, env=base_env, machine="aarch64", now=fixed_now
            )
            self.assertTrue(rep["ready"], rep["checks"])
            self.assertFalse(rep["proves_runtime_rendering_or_tracking"])
            self.assertFalse(rep["proves_physical_thermal_or_battery_safety"])
            self.assertIn("simulated_prober", rep["upstream_simulated_fallback_note"])
            self.assertEqual(rep["exec_wrapper"], "/usr/libexec/pico4/monado-service")
            self.assertEqual(
                rep["launch_env"]["VK_DRIVER_FILES"],
                "/usr/share/vulkan/icd.d/freedreno_icd.aarch64.json",
            )
            self.assertEqual(rep["launch_env"]["PICO4_SLAM"], "1")
            self.assertEqual(rep["launch_env"]["PICO4_SLAM_BACKEND"], "basalt")
            self.assertEqual(rep["launch_env"]["SIMULATED_ENABLE"], "false")
            self.assertEqual(rep["launch_env"]["QWERTY_ENABLE"], "false")
            self.assertEqual(rep["launch_env"]["XRT_NO_STDIN"], "1")
            self.assertEqual(rep["launch_env"]["XDG_RUNTIME_DIR"], "/run/user/1000")
            self.assertNotIn("HOME", rep["launch_env"])

            # Explicit matching pinned VK_DRIVER_FILES is accepted
            env_pin = dict(
                base_env,
                VK_DRIVER_FILES="/usr/share/vulkan/icd.d/freedreno_icd.aarch64.json",
            )
            self.assertTrue(
                mod.run_preflight(
                    root=sandbox, env=env_pin, machine="aarch64", now=fixed_now
                )["ready"]
            )

            # Relative in-root OpenXR active_runtime.json symlink is also accepted
            active_link = sandbox / "etc/openxr/1/active_runtime.json"
            active_link.unlink()
            active_link.symlink_to("../../../usr/share/openxr/1/openxr_monado.json")
            self.assertTrue(
                mod.run_preflight(
                    root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                )["ready"]
            )

        with tempfile.TemporaryDirectory(prefix="frico-standalone-matrix-") as td:
            assert_preflight_matrix(self, Path(td))

    def test_regression_turnip_icd_pinned_and_arbitrary_vk_driver_files_refused(
        self,
    ) -> None:
        """Removing freedreno_icd + setting VK_DRIVER_FILES=lvp_icd (or bad ICD/ELF) must fail closed."""
        fixed_now = 1700000100.0
        with tempfile.TemporaryDirectory(prefix="frico-standalone-vk-") as td:
            sandbox = Path(td)
            _, base_env = _build_complete_pico4_sandbox(sandbox, now=fixed_now)
            mod = StandaloneFixture()

            lvp_icd = sandbox / "usr/share/vulkan/icd.d/lvp_icd.aarch64.json"
            lvp_so = sandbox / "usr/lib/libvulkan_lvp.so"
            lvp_so.write_bytes(make_minimal_elf64(e_type=3, e_machine=183))
            lvp_icd.write_text(
                json.dumps(
                    {
                        "file_format_version": "1.0.1",
                        "ICD": {
                            "api_version": "1.4.318",
                            "library_arch": "64",
                            "library_path": "/usr/lib/libvulkan_lvp.so",
                        },
                    }
                ),
                encoding="utf-8",
            )
            turnip_icd = sandbox / "usr/share/vulkan/icd.d/freedreno_icd.aarch64.json"
            turnip_icd.unlink()

            env_lvp = dict(
                base_env, VK_DRIVER_FILES="/usr/share/vulkan/icd.d/lvp_icd.aarch64.json"
            )
            rep_lvp = mod.run_preflight(
                root=sandbox, env=env_lvp, machine="aarch64", now=fixed_now
            )
            self.assertFalse(rep_lvp["ready"])
            failed = _failed_checks(rep_lvp)
            self.assertIn("environment_policy", failed)
            self.assertIn("runtime_files", failed)

            turnip_icd.write_bytes(_TURNIP_ICD_JSON)
            for var_name in (
                "VK_DRIVER_FILES",
                "VK_ICD_FILENAMES",
                "VK_ADD_DRIVER_FILES",
            ):
                env_bad = dict(
                    base_env,
                    **{var_name: "/usr/share/vulkan/icd.d/lvp_icd.aarch64.json"},
                )
                rep = mod.run_preflight(
                    root=sandbox, env=env_bad, machine="aarch64", now=fixed_now
                )
                self.assertFalse(rep["ready"], f"Expected failure for {var_name}")
                self.assertIn("environment_policy", _failed_checks(rep))

            turnip_icd.write_text(
                json.dumps(
                    {
                        "file_format_version": "1.0.1",
                        "ICD": {
                            "api_version": "1.4.318",
                            "library_arch": "64",
                            "library_path": "/usr/lib/libvulkan_lvp.so",
                        },
                    }
                ),
                encoding="utf-8",
            )
            self.assertIn(
                "runtime_files",
                _failed_checks(
                    mod.run_preflight(
                        root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                    )
                ),
            )

            turnip_icd.write_bytes(_TURNIP_ICD_JSON)
            freedreno_so = sandbox / "usr/lib/libvulkan_freedreno.so"
            freedreno_so.write_bytes(make_minimal_elf64(e_type=3, e_machine=62))
            self.assertIn(
                "runtime_files",
                _failed_checks(
                    mod.run_preflight(
                        root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                    )
                ),
            )

            freedreno_so.unlink()
            self.assertIn(
                "runtime_files",
                _failed_checks(
                    mod.run_preflight(
                        root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                    )
                ),
            )

    def test_regression_active_openxr_link_dangling_wrong_target_or_escape_refused(
        self,
    ) -> None:
        """Dangling /missing.json, wrong runtime, or escaping active_runtime.json symlink must fail."""
        fixed_now = 1700000100.0
        with tempfile.TemporaryDirectory(prefix="frico-standalone-oxr-") as td:
            sandbox = Path(td)
            _, base_env = _build_complete_pico4_sandbox(sandbox, now=fixed_now)
            mod = StandaloneFixture()

            active_link = sandbox / "etc/openxr/1/active_runtime.json"

            active_link.unlink()
            active_link.symlink_to("/missing.json")
            self.assertIn(
                "runtime_files",
                _failed_checks(
                    mod.run_preflight(
                        root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                    )
                ),
            )

            other_oxr = sandbox / "usr/share/openxr/1/other_runtime.json"
            other_oxr.write_bytes(_OPENXR_MONADO_JSON)
            active_link.unlink()
            active_link.symlink_to("/usr/share/openxr/1/other_runtime.json")
            self.assertIn(
                "runtime_files",
                _failed_checks(
                    mod.run_preflight(
                        root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                    )
                ),
            )

            active_link.unlink()
            active_link.symlink_to("../../../../etc/passwd")
            self.assertIn(
                "runtime_files",
                _failed_checks(
                    mod.run_preflight(
                        root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                    )
                ),
            )

            active_link.unlink()
            active_link.symlink_to("/usr/share/openxr/1/openxr_monado.json")
            (sandbox / "usr/lib/libopenxr_monado.so").write_bytes(b"NOT_AN_ELF")
            self.assertIn(
                "runtime_files",
                _failed_checks(
                    mod.run_preflight(
                        root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                    )
                ),
            )

    def test_regression_connected_dsi_requires_4320x2160_mode(self) -> None:
        """Connected card0-DSI-1 advertising only 1024x768 (or missing modes) must fail gpu_and_panel."""
        fixed_now = 1700000100.0
        with tempfile.TemporaryDirectory(prefix="frico-standalone-dsi-") as td:
            sandbox = Path(td)
            _, base_env = _build_complete_pico4_sandbox(sandbox, now=fixed_now)
            mod = StandaloneFixture()

            dsi_modes = sandbox / "sys/class/drm/card0-DSI-1/modes"
            dsi_status = sandbox / "sys/class/drm/card0-DSI-1/status"

            dsi_modes.write_text("1024x768\n", encoding="utf-8")
            self.assertIn(
                "gpu_and_panel",
                _failed_checks(
                    mod.run_preflight(
                        root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                    )
                ),
            )

            dsi_modes.unlink()
            self.assertIn(
                "gpu_and_panel",
                _failed_checks(
                    mod.run_preflight(
                        root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                    )
                ),
            )

            dsi_modes.write_text("4320x2160\n", encoding="utf-8")
            dsi_status.write_text("unknown\n", encoding="utf-8")
            self.assertIn(
                "gpu_and_panel",
                _failed_checks(
                    mod.run_preflight(
                        root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                    )
                ),
            )

            dsi_status.write_text("connected\n", encoding="utf-8")
            rep_ok = mod.run_preflight(
                root=sandbox, env=base_env, machine="aarch64", now=fixed_now
            )
            self.assertTrue(rep_ok["ready"], rep_ok["checks"])
            gpu_chk = next(c for c in rep_ok["checks"] if c["check"] == "gpu_and_panel")
            self.assertIn(
                "active mode, refresh rate, rendering, and scanout are unverified",
                gpu_chk["detail"],
            )
            self.assertIn(
                "contents, split segments, and signatures unverified", gpu_chk["detail"]
            )
            non_drm = {k: v for k, v in CHAR_NODES.items() if k not in DRM_NODES}
            for metadata, diagnostic in (
                (non_drm, "not a character device"),
                (
                    {**non_drm, "/dev/dri/card0": (226, 7)},
                    "device number does not match",
                ),
            ):
                with self.subTest(drm_metadata=metadata):
                    refusal = mod.run_preflight(
                        root=sandbox, env=base_env, now=fixed_now, char_nodes=metadata
                    )
                    self.assertFalse(refusal["ready"])
                    self.assertIsNone(refusal["_fixture_exec"])
                    failed = {
                        check["check"]: check["detail"]
                        for check in refusal["checks"]
                        if not check["ok"]
                    }
                    self.assertEqual(set(failed), {"gpu_and_panel"}, failed)
                    self.assertIn(diagnostic, failed["gpu_and_panel"])

    def test_adreno650_firmware_lookup_layouts_and_confinement(self) -> None:
        """Verify DT zap path, qcom/legacy SQE+GMU latching, unsplit .mdt, and symlink confinement."""
        from frico_target.catalog import (
            ADRENO_650_FIRMWARE_CONTRACT,
            FIRMWARE_PREREQUISITES,
            evaluate_adreno650_firmware_paths,
        )

        # Catalog prerequisite entry matches canonical DT zap + qcom/legacy SQE+GMU contract
        gpu_prereq = next(
            p for p in FIRMWARE_PREREQUISITES if p["subsystem"] == "gpu-adreno650"
        )
        self.assertEqual(
            gpu_prereq["adreno_lookup_contract"], ADRENO_650_FIRMWARE_CONTRACT
        )
        self.assertTrue(
            any(
                "qcom/sm8250/pico/phoenix/a650_zap.mdt" in p
                for p in gpu_prereq["linux_paths"]
            )
        )

        fixed_now = 1700000100.0
        with tempfile.TemporaryDirectory(prefix="frico-standalone-fw-") as td:
            root_tmp = Path(td)
            outside_file = root_tmp / "outside-secret.bin"
            outside_file.write_bytes(b"OUTSIDE")

            def _fresh_sandbox(
                name: str,
            ) -> tuple[Path, StandaloneFixture, dict[str, str]]:
                sb = root_tmp / name
                _, env = _build_complete_pico4_sandbox(sb, now=fixed_now)
                fw_dir = sb / "usr/lib/firmware"
                for p in (
                    fw_dir / "qcom/sm8250/pico/phoenix/a650_zap.mdt",
                    fw_dir / "qcom/a650_sqe.fw",
                    fw_dir / "qcom/a650_gmu.bin",
                ):
                    if p.exists() or p.is_symlink():
                        p.unlink()
                return sb, StandaloneFixture(), env

            def _put_file(
                sb: Path, rel: str, content: bytes = b"SYNTH", mode: int = 0o644
            ) -> Path:
                p = sb / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(content)
                os.chmod(p, mode)
                return p

            def _put_link(sb: Path, rel: str, target: str) -> Path:
                p = sb / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.symlink_to(target)
                return p

            def _assert_parity(
                sb: Path,
                mod: StandaloneFixture,
                env: dict[str, str],
                expected_ok: bool,
                expected_mode: str,
                substr: str | None = None,
            ) -> None:
                rep = mod.run_preflight(
                    root=sb, env=env, machine="aarch64", now=fixed_now
                )
                gpu_chk = next(
                    c for c in rep["checks"] if c["check"] == "gpu_and_panel"
                )
                inventory = mod.firmware(sb)
                cat_res = evaluate_adreno650_firmware_paths(
                    inventory["probes"].__getitem__
                )
                h_errs = inventory["errors"]
                self.assertEqual(cat_res["all_present"], expected_ok, cat_res)
                self.assertEqual(cat_res["ucode_location_mode"], expected_mode, cat_res)
                self.assertFalse(cat_res["contents_validated"])
                self.assertEqual(bool(h_errs), not expected_ok, h_errs)
                self.assertEqual(
                    len(h_errs), len(cat_res["errors"]), (h_errs, cat_res["errors"])
                )
                if expected_ok:
                    self.assertEqual(
                        inventory["layout"],
                        f"{cat_res['ucode_location_mode']} "
                        f"[{cat_res['sqe']['matched_path']}, {cat_res['gmu']['matched_path']}]",
                    )
                self.assertEqual(gpu_chk["ok"], expected_ok, gpu_chk)
                self.assertEqual(rep["ready"], expected_ok, rep["checks"])
                if substr:
                    self.assertIn(substr, gpu_chk["detail"])

            # 1. Preferred qcom/ layout with unsplit .mdt (no .b00..b02) passes
            sb, mod, env = _fresh_sandbox("preferred-qcom-unsplit")
            _put_file(
                sb,
                "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt",
                b"ZAP_UNSPLIT",
            )
            _put_file(sb, "usr/lib/firmware/qcom/a650_sqe.fw", b"SQE")
            _put_file(sb, "usr/lib/firmware/qcom/a650_gmu.bin", b"GMU")
            _assert_parity(sb, mod, env, True, "qcom", "ucode=qcom")

            # 2. Permitted co-located legacy flat SQE+GMU fallback + DT zap passes
            sb, mod, env = _fresh_sandbox("legacy-flat-ucode")
            _put_file(
                sb, "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt", b"ZAP"
            )
            _put_file(sb, "usr/lib/firmware/a650_sqe.fw", b"SQE")
            _put_file(sb, "usr/lib/firmware/a650_gmu.bin", b"GMU")
            _assert_parity(sb, mod, env, True, "legacy_flat", "ucode=legacy_flat")

            # 3. Safe confined in-root symlinks (overpressure/phoenix relative + absolute in-root chain) pass
            sb, mod, env = _fresh_sandbox("confined-symlinks")
            _put_file(sb, "var/lib/pico4-stock/usr/lib/firmware/a650_zap.mdt", b"ZAP")
            _put_file(sb, "var/lib/pico4-stock/usr/lib/firmware/a650_sqe.fw", b"SQE")
            _put_file(sb, "var/lib/pico4-stock/usr/lib/firmware/a650_gmu.bin", b"GMU")
            _put_link(
                sb,
                "usr/lib/firmware/a650_zap.mdt",
                "/var/lib/pico4-stock/usr/lib/firmware/a650_zap.mdt",
            )
            _put_link(
                sb,
                "usr/lib/firmware/a650_sqe.fw",
                "/var/lib/pico4-stock/usr/lib/firmware/a650_sqe.fw",
            )
            _put_link(
                sb,
                "usr/lib/firmware/a650_gmu.bin",
                "/var/lib/pico4-stock/usr/lib/firmware/a650_gmu.bin",
            )
            _put_link(
                sb,
                "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt",
                "../../../../a650_zap.mdt",
            )
            _put_link(sb, "usr/lib/firmware/qcom/a650_sqe.fw", "../a650_sqe.fw")
            _put_link(sb, "usr/lib/firmware/qcom/a650_gmu.bin", "../a650_gmu.bin")
            _assert_parity(sb, mod, env, True, "qcom", "ucode=qcom")

            # 4. Stale flat-only a650_zap.mdt (missing DT path) MUST fail
            sb, mod, env = _fresh_sandbox("stale-flat-zap")
            _put_file(sb, "usr/lib/firmware/a650_zap.mdt", b"ZAP_FLAT")
            _put_file(sb, "usr/lib/firmware/qcom/a650_sqe.fw", b"SQE")
            _put_file(sb, "usr/lib/firmware/qcom/a650_gmu.bin", b"GMU")
            _assert_parity(sb, mod, env, False, "qcom", "bypasses flat fallback")

            # 5. Missing SQE or missing GMU fails
            sb, mod, env = _fresh_sandbox("missing-sqe")
            _put_file(
                sb, "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt", b"ZAP"
            )
            _put_file(sb, "usr/lib/firmware/qcom/a650_gmu.bin", b"GMU")
            _assert_parity(sb, mod, env, False, "incomplete", "a650_sqe.fw")

            sb, mod, env = _fresh_sandbox("missing-gmu")
            _put_file(
                sb, "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt", b"ZAP"
            )
            _put_file(sb, "usr/lib/firmware/qcom/a650_sqe.fw", b"SQE")
            _assert_parity(sb, mod, env, False, "incomplete", "a650_gmu.bin")

            # 6. Mismatched qcom SQE + flat GMU fails (kernel latches fwloc=qcom)
            sb, mod, env = _fresh_sandbox("mixed-qcom-sqe-flat-gmu")
            _put_file(
                sb, "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt", b"ZAP"
            )
            _put_file(sb, "usr/lib/firmware/qcom/a650_sqe.fw", b"SQE")
            _put_file(sb, "usr/lib/firmware/a650_gmu.bin", b"GMU")
            _assert_parity(sb, mod, env, False, "mismatched", "fwloc=qcom")

            # 7. Reverse mismatched flat SQE + qcom GMU fails (kernel latches fwloc=legacy)
            sb, mod, env = _fresh_sandbox("mixed-flat-sqe-qcom-gmu")
            _put_file(
                sb, "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt", b"ZAP"
            )
            _put_file(sb, "usr/lib/firmware/a650_sqe.fw", b"SQE")
            _put_file(sb, "usr/lib/firmware/qcom/a650_gmu.bin", b"GMU")
            _assert_parity(sb, mod, env, False, "mismatched", "fwloc=legacy")

            # 8. Dangling symlink, escaping symlink, symlink loop, directory decoy, unreadable file all fail
            sb, mod, env = _fresh_sandbox("dangling-zap")
            _put_link(
                sb,
                "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt",
                "../../../../missing_zap.mdt",
            )
            _put_file(sb, "usr/lib/firmware/qcom/a650_sqe.fw", b"SQE")
            _put_file(sb, "usr/lib/firmware/qcom/a650_gmu.bin", b"GMU")
            _assert_parity(sb, mod, env, False, "qcom", "dangling_symlink")

            sb, mod, env = _fresh_sandbox("escaping-zap")
            _put_link(
                sb,
                "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt",
                "../../../../../../../../outside-secret.bin",
            )
            _put_file(sb, "usr/lib/firmware/qcom/a650_sqe.fw", b"SQE")
            _put_file(sb, "usr/lib/firmware/qcom/a650_gmu.bin", b"GMU")
            _assert_parity(sb, mod, env, False, "qcom", "escaping_symlink")

            sb, mod, env = _fresh_sandbox("escaping-sqe-no-fallback")
            _put_file(
                sb, "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt", b"ZAP"
            )
            _put_link(
                sb,
                "usr/lib/firmware/qcom/a650_sqe.fw",
                "../../../../../outside-secret.bin",
            )
            _put_file(sb, "usr/lib/firmware/a650_sqe.fw", b"SQE")
            _put_file(sb, "usr/lib/firmware/a650_gmu.bin", b"GMU")
            _assert_parity(sb, mod, env, False, "incomplete", "escaping_symlink")

            sb, mod, env = _fresh_sandbox("escaping-gmu-under-legacy-flat")
            _put_file(
                sb, "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt", b"ZAP"
            )
            _put_file(sb, "usr/lib/firmware/a650_sqe.fw", b"SQE")
            _put_file(sb, "usr/lib/firmware/a650_gmu.bin", b"GMU")
            _put_link(
                sb,
                "usr/lib/firmware/qcom/a650_gmu.bin",
                "../../../../../outside-secret.bin",
            )
            _assert_parity(sb, mod, env, False, "incomplete", "escaping_symlink")

            sb, mod, env = _fresh_sandbox("loop-zap")
            _put_link(
                sb,
                "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt",
                "a650_zap.mdt",
            )
            _put_file(sb, "usr/lib/firmware/qcom/a650_sqe.fw", b"SQE")
            _put_file(sb, "usr/lib/firmware/qcom/a650_gmu.bin", b"GMU")
            _assert_parity(sb, mod, env, False, "qcom", "symlink_loop")

            sb, mod, env = _fresh_sandbox("dir-decoy-zap")
            (sb / "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt").mkdir(
                parents=True, exist_ok=True
            )
            _put_file(sb, "usr/lib/firmware/qcom/a650_sqe.fw", b"SQE")
            _put_file(sb, "usr/lib/firmware/qcom/a650_gmu.bin", b"GMU")
            _assert_parity(sb, mod, env, False, "qcom", "not_regular_file")

            if os.geteuid() != 0:
                sb, mod, env = _fresh_sandbox("unreadable-zap")
                zap_unr = _put_file(
                    sb,
                    "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt",
                    b"ZAP",
                    0o000,
                )
                _put_file(sb, "usr/lib/firmware/qcom/a650_sqe.fw", b"SQE")
                _put_file(sb, "usr/lib/firmware/qcom/a650_gmu.bin", b"GMU")
                try:
                    _assert_parity(sb, mod, env, False, "qcom", "unreadable")
                finally:
                    os.chmod(zap_unr, 0o600)

    def test_regression_xdg_runtime_dir_requires_exact_0700_non_symlink(self) -> None:
        """XDG_RUNTIME_DIR with chmod 0500 (or 0600/0755/symlink/wrong uid) must fail runtime_dir."""
        fixed_now = 1700000100.0
        with tempfile.TemporaryDirectory(prefix="frico-standalone-xdg-") as td:
            sandbox = Path(td)
            _, base_env = _build_complete_pico4_sandbox(sandbox, now=fixed_now)
            mod = StandaloneFixture()

            xdg_dir = sandbox / "run/user/1000"
            try:
                for bad_mode in (0o500, 0o600, 0o750, 0o755, 0o777):
                    os.chmod(xdg_dir, bad_mode)
                    rep = mod.run_preflight(
                        root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                    )
                    self.assertFalse(
                        rep["ready"], f"Expected failure for mode {bad_mode:04o}"
                    )
                    self.assertIn("runtime_dir", _failed_checks(rep))
                os.chmod(xdg_dir, 0o700)

                rep_uid = mod.run_preflight(
                    root=sandbox,
                    env=base_env,
                    euid=os.geteuid() + 1,
                    machine="aarch64",
                    now=fixed_now,
                )
                self.assertIn("runtime_dir", _failed_checks(rep_uid))

                for bad_xdg in (
                    "",
                    "/",
                    "/run/pico4-monado",
                    "/run/user/../user/1000",
                    "relative/dir",
                ):
                    rep = mod.run_preflight(
                        root=sandbox,
                        env=dict(base_env, XDG_RUNTIME_DIR=bad_xdg),
                        machine="aarch64",
                        now=fixed_now,
                    )
                    self.assertIn("runtime_dir", _failed_checks(rep))

                alt_dir = sandbox / "run/user/real1000"
                alt_dir.mkdir()
                os.chmod(alt_dir, 0o700)
                xdg_dir.rmdir()
                xdg_dir.symlink_to("/run/user/real1000")
                self.assertIn(
                    "runtime_dir",
                    _failed_checks(
                        mod.run_preflight(
                            root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                        )
                    ),
                )
            finally:
                if xdg_dir.exists() and not xdg_dir.is_symlink():
                    os.chmod(xdg_dir, 0o700)

    def test_regression_simulated_and_non_basalt_env_overrides_refused(self) -> None:
        """Caller env requesting simulated/qwerty drivers or non-basalt SLAM must fail preflight."""
        fixed_now = 1700000100.0
        with tempfile.TemporaryDirectory(prefix="frico-standalone-env-") as td:
            sandbox = Path(td)
            _, base_env = _build_complete_pico4_sandbox(sandbox, now=fixed_now)
            mod = StandaloneFixture()

            for extra in (
                {"SIMULATED_ENABLE": "1"},
                {"SIMULATED_ENABLE": "true"},
                {"SIMULATED_ROTATE": "1"},
                {"QWERTY_ENABLE": "1"},
                {"QWERTY_COMBINE": "true"},
                {"PICO4_SLAM": "0"},
                {"PICO4_SLAM_BACKEND": "stock"},
                {"XR_RUNTIME_JSON": "/tmp/fake.json"},
                {"VIT_SYSTEM_LIBRARY_PATH": "/tmp/fake.so"},
                {"PICO4_SLAM_VIO_CONFIG": "/tmp/fake.json"},
            ):
                rep = mod.run_preflight(
                    root=sandbox,
                    env=dict(base_env, **extra),
                    machine="aarch64",
                    now=fixed_now,
                )
                self.assertFalse(
                    rep["ready"], f"Expected failure for env override {extra}"
                )
                self.assertIn("environment_policy", _failed_checks(rep))

    def test_preflight_negative_board_runtime_slpi_and_6dof_hardware(self) -> None:
        """Verify negative safety checks across user, arch, DT/QEMU, competing runtimes, SLPI, and 6DoF."""
        fixed_now = 1700000100.0
        with tempfile.TemporaryDirectory(prefix="frico-standalone-neg-") as td:
            sandbox = Path(td)
            _, base_env = _build_complete_pico4_sandbox(sandbox, now=fixed_now)
            mod = StandaloneFixture()

            self.assertIn(
                "ordinary_user",
                _failed_checks(
                    mod.run_preflight(
                        root=sandbox,
                        env=base_env,
                        euid=0,
                        machine="aarch64",
                        now=fixed_now,
                    )
                ),
            )
            self.assertIn(
                "architecture",
                _failed_checks(
                    mod.run_preflight(
                        root=sandbox, env=base_env, machine="x86_64", now=fixed_now
                    )
                ),
            )

            dt_compat = sandbox / "proc/device-tree/compatible"
            for bad_dt in (
                b"valve,deckard\x00qcom,sm8650\x00",
                b"qcom,kona-mtp\x00qcom,kona\x00",
                b"linux,dummy-virt\x00",
                b"pico,phoenix\x00qcom,sm8250\x00qemu,virt\x00",
            ):
                dt_compat.write_bytes(bad_dt)
                rep = mod.run_preflight(
                    root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                )
                self.assertFalse(rep["ready"])
                self.assertIn("board_identity", _failed_checks(rep))
            dt_compat.write_bytes(b"pico,phoenix\x00qcom,sm8250\x00")

            (sandbox / "proc/device-tree/model").write_text(
                "QEMU Virtual Machine\n", encoding="utf-8"
            )
            self.assertIn(
                "board_identity",
                _failed_checks(
                    mod.run_preflight(
                        root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                    )
                ),
            )
            (sandbox / "proc/device-tree/model").write_text(
                "PICO 4\n", encoding="utf-8"
            )

            fake_proc = sandbox / "proc/424242"
            fake_proc.mkdir(parents=True)
            (fake_proc / "comm").write_text("vrserver\n", encoding="utf-8")
            self.assertIn(
                "exclusive_runtime",
                _failed_checks(
                    mod.run_preflight(
                        root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                    )
                ),
            )
            (fake_proc / "comm").unlink()
            fake_proc.rmdir()

            sys_sock = sandbox / "run/pico4-monado/monado_comp_ipc"
            sys_sock.parent.mkdir(parents=True)
            sys_sock.write_bytes(b"")
            self.assertIn(
                "exclusive_runtime",
                _failed_checks(
                    mod.run_preflight(
                        root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                    )
                ),
            )
            sys_sock.unlink()

            slpi_state = sandbox / "sys/class/remoteproc/remoteproc0/state"
            slpi_state.write_text("offline\n", encoding="utf-8")
            self.assertIn(
                "slpi_sensor_dsp",
                _failed_checks(
                    mod.run_preflight(
                        root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                    )
                ),
            )
            slpi_state.write_text("running\n", encoding="utf-8")

            # SLPI recovery=disabled and mismatched/non-char /dev/fastrpc-sdsp fail closed
            slpi_recovery = sandbox / "sys/class/remoteproc/remoteproc0/recovery"
            slpi_recovery.write_text("disabled\n", encoding="utf-8")
            self.assertIn(
                "slpi_sensor_dsp",
                _failed_checks(
                    mod.run_preflight(
                        root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                    )
                ),
            )
            slpi_recovery.write_text("enabled\n", encoding="utf-8")

            for bad_fastrpc in (
                {k: v for k, v in CHAR_NODES.items() if k != "/dev/fastrpc-sdsp"},
                {**CHAR_NODES, "/dev/fastrpc-sdsp": (10, 123)},
            ):
                rep_slpi = mod.run_preflight(
                    root=sandbox,
                    env=base_env,
                    machine="aarch64",
                    now=fixed_now,
                    char_nodes=bad_fastrpc,
                )
                self.assertEqual(_failed_checks(rep_slpi), {"slpi_sensor_dsp"})

            cam2 = (
                sandbox / "usr/share/qcom/pico4/calibration/pvr/mav0/cam2/sensor.yaml"
            )
            cam2.unlink()
            self.assertIn(
                "basalt_6dof_hardware",
                _failed_checks(
                    mod.run_preflight(
                        root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                    )
                ),
            )
            cam2.write_text("sensor_type: camera\n", encoding="utf-8")

            # Venus video nodes cannot substitute for a missing CAMSS tracking video node
            venus_dev = sandbox / "sys/devices/platform/soc@0/aa00000.video-codec"
            venus_dev.mkdir(parents=True, exist_ok=True)
            venus_drv = sandbox / "sys/bus/platform/drivers/qcom-venus"
            venus_drv.mkdir(parents=True, exist_ok=True)
            (sandbox / "sys/bus/platform/devices/aa00000.video-codec").symlink_to(
                os.path.relpath(venus_dev, sandbox / "sys/bus/platform/devices")
            )
            (venus_dev / "driver").symlink_to(os.path.relpath(venus_drv, venus_dev))
            venus_nodes = dict(CHAR_NODES)
            for idx in range(32, 36):
                vname = f"video{idx}"
                vdir = venus_dev / "video4linux" / vname
                vdir.mkdir(parents=True, exist_ok=True)
                (vdir / "dev").write_text(f"81:{idx}\n", encoding="ascii")
                (vdir / "device").symlink_to(os.path.relpath(venus_dev, vdir))
                (sandbox / "sys/class/video4linux" / vname).symlink_to(
                    os.path.relpath(vdir, sandbox / "sys/class/video4linux")
                )
                (sandbox / f"sys/dev/char/81:{idx}").symlink_to(
                    os.path.relpath(vdir, sandbox / "sys/dev/char")
                )
                vdev = sandbox / "dev" / vname
                vdev.write_bytes(b"")
                os.chmod(vdev, 0o600)
                venus_nodes[f"/dev/{vname}"] = (81, idx)
            self.assertTrue(
                mod.run_preflight(
                    root=sandbox,
                    env=base_env,
                    machine="aarch64",
                    now=fixed_now,
                    char_nodes=venus_nodes,
                )["ready"]
            )

            # Unbinding one OV7251 sensor or dropping one v4l-subdev fails basalt_6dof_hardware
            cam3_drv = sandbox / "sys/devices/platform/camera-3/driver"
            cam3_drv_target = os.readlink(cam3_drv)
            cam3_drv.unlink()
            self.assertEqual(
                _failed_checks(
                    mod.run_preflight(
                        root=sandbox,
                        env=base_env,
                        machine="aarch64",
                        now=fixed_now,
                        char_nodes=venus_nodes,
                    )
                ),
                {"basalt_6dof_hardware"},
            )
            cam3_drv.symlink_to(cam3_drv_target)

            # Regular/mismatched /dev/spidev0.0 or /dev/media0 fails basalt_6dof_hardware
            for bad_hw in (
                {k: v for k, v in venus_nodes.items() if k != "/dev/spidev0.0"},
                {**venus_nodes, "/dev/spidev0.0": (153, 9)},
                {k: v for k, v in venus_nodes.items() if k != "/dev/media0"},
                {**venus_nodes, "/dev/media0": (241, 9)},
            ):
                self.assertEqual(
                    _failed_checks(
                        mod.run_preflight(
                            root=sandbox,
                            env=base_env,
                            machine="aarch64",
                            now=fixed_now,
                            char_nodes=bad_hw,
                        )
                    ),
                    {"basalt_6dof_hardware"},
                )

            (sandbox / "dev/video3").unlink()
            self.assertIn(
                "basalt_6dof_hardware",
                _failed_checks(
                    mod.run_preflight(
                        root=sandbox,
                        env=base_env,
                        machine="aarch64",
                        now=fixed_now,
                        char_nodes=venus_nodes,
                    )
                ),
            )

            # Missing pico4-fan or battery-guard executables on disk fails runtime_files
            (sandbox / "usr/bin/pico4-fan").unlink()
            self.assertIn(
                "runtime_files",
                _failed_checks(
                    mod.run_preflight(
                        root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                    )
                ),
            )
