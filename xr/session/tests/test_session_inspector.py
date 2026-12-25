# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline positive and negative tests for ARM64 SteamVR + Gamescope session inspector."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import getpass
import io
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest

from frico_xr_session.inspector import (
    DEFAULT_EVIDENCE_PATH,
    inspect_elf64_aarch64_bytes,
    inspect_session_prerequisites,
    load_session_reference,
    seed_user_config,
)
from frico_xr_session.inspector import main as cli_main

from tests import (
    _session_graphics_cases,
    _session_packaged_cases,
    _session_user_cases,
)
from tests._session_fixtures import (
    _make_synthetic_elf64,
    _populate_complete_two_layer_fixture,
)


class TestXrSessionInspector(
    _session_graphics_cases.GraphicsCases,
    _session_packaged_cases.PackagedEnvCases,
    _session_user_cases.UserConfigCases,
):
    def test_reference_metadata_and_elf_parser(self) -> None:
        ref = load_session_reference(DEFAULT_EVIDENCE_PATH)
        self.assertEqual(ref["schema_version"], 1)
        self.assertFalse(ref["scope_boundaries"]["proprietary_or_eula_artifacts"])
        self.assertFalse(ref["scope_boundaries"]["live_session_executed"])
        gs_names = {g["name"] for g in ref["foss_arm64_gamescope_packages"]}
        self.assertIn("overpressure-gamescope", gs_names)
        self.assertIn("gamescope", gs_names)

        arm64_elf = _make_synthetic_elf64(
            e_machine=183,
            e_type=3,
            dt_needed=["libopencv_core.so.412"],
            exported_symbols=["HmdDriverFactory"],
        )
        parsed = inspect_elf64_aarch64_bytes(arm64_elf, expect_shared_object=True)
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["dt_needed"], ["libopencv_core.so.412"])
        self.assertTrue(parsed["has_hmd_driver_factory"])

        x86_elf = _make_synthetic_elf64(e_machine=62, e_type=3)
        bad = inspect_elf64_aarch64_bytes(x86_elf, expect_shared_object=True)
        self.assertFalse(bad["ok"])
        self.assertEqual(bad["code"], "wrong_elf_arch")
        self.assertEqual(bad["machine"], "x86_64")

    def test_positive_full_and_foss_only_pending_owner_steamvr_with_redaction(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-xrs-pos-") as tmpdir:
            tmp = Path(tmpdir)
            base = tmp / "arm64-base"
            stage = tmp / "target-stage"
            _populate_complete_two_layer_fixture(
                base, stage, include_owner_steamvr=True
            )

            rep = inspect_session_prerequisites(base, stage, redact_paths=True)
            self.assertEqual(
                rep["overall_status"], "prerequisites-ready-for-owner-bringup"
            )
            self.assertEqual(rep["foss_integration_status"], "ready")
            self.assertEqual(rep["owner_steamvr_status"], "present_aarch64")
            self.assertTrue(rep["scope_boundaries"]["offline_prerequisite_only"])
            self.assertFalse(rep["scope_boundaries"]["session_executed"])
            self.assertFalse(rep["scope_boundaries"]["hardware_tested"])
            self.assertEqual(rep["foss_errors"], [])
            self.assertEqual(rep["owner_prerequisites"], [])
            self.assertEqual(
                rep["systemd_user_session"]["steamvr_env_dropins"]["launch_status"],
                "ok",
            )
            self.assertEqual(
                rep["systemd_user_session"]["gamescope_launch_units"]["status"], "ok"
            )
            self.assertIsNone(
                rep["systemd_user_session"]["gamescope_launch_units"]["target"]
            )
            self.assertFalse((base / "usr/lib/dri/zink_dri.so").exists())
            self.assertFalse((base / "usr/lib/dri/libdril_dri.so").exists())
            glz = rep["nested_compositor_and_graphics"]["opengl_egl_zink"]
            self.assertEqual(glz["egl_vendor"]["status"], "ok_aarch64")
            self.assertEqual(glz["glx_mesa"]["status"], "ok_aarch64")
            self.assertEqual(glz["gbm_backend"]["mode"], "split_dri_gbm_plugin")
            self.assertEqual(glz["zink_backing"]["mode"], "direct_linked_gallium")
            self.assertFalse(glz["zink_backing"]["legacy_dri_required"])
            self.assertIn("libgallium-26.3.0-devel.so", glz["gallium_libraries"])
            self.assertEqual(
                glz["gallium_libraries"]["libgallium-26.3.0-devel.so"]["dependencies"][
                    "libsensors.so.5"
                ]["status"],
                "ok_aarch64",
            )
            self.assertEqual(
                rep["driver_monado"]["controller_remapping"]["status"],
                "resolved_valid_layouts_with_frame_merge",
            )
            self.assertTrue(
                rep["driver_monado"]["controller_remapping"][
                    "frame_controller_remap_merged"
                ]
            )
            self.assertEqual(rep["template_contracts"]["status"], "ok")
            self.assertEqual(rep["active_user_config"]["status"], "ok")
            self.assertEqual(rep["basalt_slam"]["status"], "ok_aarch64")
            self.assertEqual(
                rep["nested_compositor_and_graphics"]["swapchain_usage_layer"][
                    "status"
                ],
                "ok_aarch64",
            )
            self.assertTrue(rep["scope_boundaries"]["staged_configuration_only"])
            self.assertFalse(rep["scope_boundaries"]["live_runtime_proven"])

            # Redaction proof: host temp path and host username must not appear in serialized report
            raw_json = json.dumps(rep)
            self.assertNotIn(str(tmp), raw_json)
            user = getpass.getuser()
            if user not in ("root", "steamos"):
                self.assertNotIn(f"/home/{user}", raw_json)

            # FOSS-only base (owner /opt/steamvr absent) cleanly distinguishes owner prerequisite gap
            base_no_svr = tmp / "arm64-base-no-svr"
            stage2 = tmp / "target-stage-2"
            _populate_complete_two_layer_fixture(
                base_no_svr, stage2, include_owner_steamvr=False
            )
            rep2 = inspect_session_prerequisites(base_no_svr, stage2, redact_paths=True)
            self.assertEqual(rep2["overall_status"], "foss-ready-pending-owner-steamvr")
            self.assertEqual(rep2["foss_integration_status"], "ready")
            self.assertEqual(rep2["owner_steamvr_status"], "absent_owner_prerequisite")
            self.assertEqual(
                rep2["systemd_user_session"]["steamvr_env_dropins"]["launch_status"],
                "missing",
            )
            self.assertEqual(
                rep2["systemd_user_session"]["gamescope_launch_units"]["status"],
                "missing",
            )
            self.assertEqual(
                rep2["driver_monado"]["controller_remapping"]["status"],
                "missing_remap_destination_owner_steamvr",
            )

    def test_effective_launch_units_require_more_than_environment_dropins(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-xrs-units-") as scratch:
            root = Path(scratch)
            base, stage = root / "base", root / "stage"
            _populate_complete_two_layer_fixture(
                base, stage, include_owner_steamvr=True
            )
            vendor = base / "usr/lib/systemd/user"
            local = base / "etc/systemd/user"
            local.mkdir(parents=True)
            home = base / "home/steamos/.config/systemd/user"

            steamvr = vendor / "steamvr.service"
            valid_steamvr = steamvr.read_bytes()
            steamvr.unlink()
            for payload, expected in (
                (None, "missing"),
                (b"", "masked"),
                (
                    b"[Service]\nEnvironment=TOKEN=PRIVATE-SENTINEL\n",
                    "missing_exec_start",
                ),
                (b"[Service]\nExecStart=/no/PRIVATE-SENTINEL\n", "unusable_exec_start"),
                (b"[Service]\nExecStart='PRIVATE-SENTINEL\n", "invalid_exec_start"),
                (b"[Service]\n\xff", "malformed"),
            ):
                with self.subTest(steamvr=expected):
                    if payload is not None:
                        steamvr.write_bytes(payload)
                    report = inspect_session_prerequisites(base, stage)
                    self.assertEqual(report["overall_status"], "blocked")
                    self.assertEqual(report["owner_steamvr_status"], "present_aarch64")
                    self.assertEqual(
                        report["systemd_user_session"]["steamvr_env_dropins"][
                            "launch_status"
                        ],
                        expected,
                    )
                    self.assertIn(
                        f"steamvr_service_{expected}",
                        [g["code"] for g in report["owner_prerequisites"]],
                    )
                    self.assertNotIn("PRIVATE-SENTINEL", json.dumps(report))
                    steamvr.unlink(missing_ok=True)
            steamvr.write_bytes(valid_steamvr)

            # The higher-precedence file wins even when it is not usable.
            override = local / "steamvr.service"
            override.mkdir()
            report = inspect_session_prerequisites(base, stage)
            observed = report["systemd_user_session"]["steamvr_env_dropins"][
                "winning_unit"
            ]
            self.assertEqual(
                (observed["tier"], observed["status"]),
                ("system_etc", "directory_decoy"),
            )
            self.assertEqual(report["overall_status"], "blocked")
            override.rmdir()
            override.symlink_to("/no/staged-service")
            report = inspect_session_prerequisites(base, stage)
            self.assertEqual(report["overall_status"], "blocked")
            self.assertEqual(
                report["systemd_user_session"]["steamvr_env_dropins"]["launch_status"],
                "unresolved_symlink",
            )
            override.unlink()
            override.symlink_to("/dev/null")
            (home / "steamvr.service").write_bytes(valid_steamvr)
            report = inspect_session_prerequisites(base, stage)
            self.assertEqual(
                report["overall_status"], "prerequisites-ready-for-owner-bringup"
            )
            self.assertEqual(
                report["systemd_user_session"]["steamvr_env_dropins"]["winning_unit"][
                    "tier"
                ],
                "user_home",
            )

            dropin = home / "steamvr.service.d/90-launch.conf"
            dropin.write_text("[Service]\nExecStart=\n", encoding="utf-8")
            report = inspect_session_prerequisites(base, stage)
            self.assertEqual(report["overall_status"], "blocked")
            self.assertEqual(
                report["systemd_user_session"]["steamvr_env_dropins"]["launch_status"],
                "missing_exec_start",
            )
            dropin.write_bytes(
                b"[Service]\nExecStart=\n" + valid_steamvr.splitlines(keepends=True)[1]
            )
            self.assertEqual(
                inspect_session_prerequisites(base, stage)["overall_status"],
                "prerequisites-ready-for-owner-bringup",
            )

            gamescope = vendor / "gamescope-session.service"
            gamescope.unlink()
            (vendor / "gamescope-session.target").write_text(
                "[Unit]\nDescription=Fixture\n", encoding="utf-8"
            )
            report = inspect_session_prerequisites(base, stage)
            self.assertEqual(report["overall_status"], "blocked")
            self.assertIn(
                "gamescope_service_missing",
                [g["code"] for g in report["owner_prerequisites"]],
            )
            local_gamescope = local / "gamescope-session.service"
            local_gamescope.write_text(
                "[Service]\nExecStart=/usr/bin/gamescope --backend openvr\n",
                encoding="utf-8",
            )
            report = inspect_session_prerequisites(base, stage)
            self.assertEqual(
                report["overall_status"], "prerequisites-ready-for-owner-bringup"
            )
            self.assertEqual(
                report["systemd_user_session"]["gamescope_launch_units"]["service"][
                    "tier"
                ],
                "system_etc",
            )
            (home / "gamescope-session.service").symlink_to("/dev/null")
            report = inspect_session_prerequisites(base, stage)
            self.assertEqual(report["overall_status"], "blocked")
            self.assertIn(
                "gamescope_service_masked",
                [g["code"] for g in report["owner_prerequisites"]],
            )
            (home / "gamescope-session.service").unlink()

            seed = root / "private-seed"
            seed_user_config(stage, seed, base_root=base)
            (
                seed / "home/steamos/.config/systemd/user/gamescope-session.service"
            ).write_bytes(local_gamescope.read_bytes())
            report = inspect_session_prerequisites(base, stage, user_config_dir=seed)
            self.assertEqual(report["overall_status"], "blocked")
            self.assertIn(
                "gamescope_seed_override_forbidden",
                [e["code"] for e in report["foss_errors"]],
            )

    def test_unsafe_effective_gamescope_launch_paths_block_with_or_without_steamvr(
        self,
    ) -> None:
        unit = "gamescope-session.service"
        with tempfile.TemporaryDirectory(
            prefix="frico-xrs-gamescope-paths-"
        ) as scratch:
            for owner in (False, True):
                root = Path(scratch) / str(owner)
                base, stage = root / "base", root / "stage"
                _populate_complete_two_layer_fixture(
                    base, stage, include_owner_steamvr=owner
                )
                local = base / "etc/systemd/user"
                local.mkdir(parents=True)
                service = local / unit
                dropin_dir = local / f"{unit}.d"
                expected_ready = (
                    "prerequisites-ready-for-owner-bringup"
                    if owner
                    else "foss-ready-pending-owner-steamvr"
                )

                report = inspect_session_prerequisites(base, stage)
                self.assertEqual(report["overall_status"], expected_ready)
                if not owner:
                    self.assertEqual(
                        report["systemd_user_session"]["gamescope_launch_units"][
                            "status"
                        ],
                        "missing",
                    )
                service.symlink_to("/dev/null")
                report = inspect_session_prerequisites(base, stage)
                service.unlink()
                self.assertEqual(
                    report["systemd_user_session"]["gamescope_launch_units"]["status"],
                    "masked",
                )
                self.assertEqual(report["foss_integration_status"], "ready")
                self.assertEqual(
                    report["overall_status"], "blocked" if owner else expected_ready
                )

                # The no-owner fixture has no main unit. Its effective drop-ins must
                # still be inspected, because the staged FOSS layer already has them.
                for kind in ("service", "directory", "dropin"):
                    if kind == "dropin":
                        dropin_dir.mkdir()
                    path = {
                        "service": service,
                        "directory": dropin_dir,
                        "dropin": dropin_dir / "90-private-sentinel.conf",
                    }[kind]
                    for target, status in (
                        ("../../../../../../private-sentinel", "escaping_symlink"),
                        (path.name, "symlink_loop"),
                    ):
                        with self.subTest(owner=owner, kind=kind, status=status):
                            path.symlink_to(target)
                            try:
                                report = inspect_session_prerequisites(base, stage)
                            finally:
                                path.unlink()
                            launch = report["systemd_user_session"][
                                "gamescope_launch_units"
                            ]
                            self.assertEqual(launch["status"], status)
                            self.assertTrue(launch["unsafe"])
                            self.assertEqual(
                                report["foss_integration_status"], "incompatible"
                            )
                            self.assertEqual(report["overall_status"], "blocked")
                            self.assertIn(
                                f"gamescope_service_{status}",
                                [e["code"] for e in report["foss_errors"]],
                            )
                            self.assertNotIn("private-sentinel", json.dumps(report))

                # A same-name drop-in masked in /etc makes a bad vendor link ineffective.
                vendor = base / f"usr/lib/systemd/user/{unit}.d"
                vendor.mkdir(parents=True, exist_ok=True)
                (vendor / "90-extra.conf").symlink_to(
                    "../../../../../../private-sentinel"
                )
                (dropin_dir / "90-extra.conf").symlink_to("/dev/null")
                report = inspect_session_prerequisites(base, stage)
                self.assertEqual(report["overall_status"], expected_ready)
                self.assertFalse(
                    report["systemd_user_session"]["gamescope_launch_units"]["unsafe"]
                )

    def test_negative_wrong_arch_decoys_symlinks_missing_remap_and_incompatible_gamescope(
        self,
    ) -> None:
        x86_elf = _make_synthetic_elf64(e_machine=62, e_type=3)
        with tempfile.TemporaryDirectory(prefix="frico-xrs-neg-") as tmpdir:
            tmp = Path(tmpdir)

            # Case 1: wrong ELF arch (x86_64 driver_monado.so & x86_64 vrserver)
            b1, s1 = tmp / "b1", tmp / "s1"
            _populate_complete_two_layer_fixture(b1, s1, include_owner_steamvr=True)
            (
                s1 / "usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so"
            ).write_bytes(x86_elf)
            (b1 / "opt/steamvr/bin/linuxarm64/vrserver").write_bytes(x86_elf)
            r1 = inspect_session_prerequisites(b1, s1)
            self.assertEqual(r1["overall_status"], "blocked")
            self.assertEqual(r1["foss_integration_status"], "incompatible")
            self.assertEqual(r1["driver_monado"]["binary"]["status"], "wrong_elf_arch")
            self.assertEqual(r1["owner_steamvr_status"], "incompatible")
            self.assertEqual(
                r1["owner_steamvr_runtime"]["vrserver"]["status"], "wrong_elf_arch"
            )

            # Case 2: directory-only decoys (empty /opt/steamvr and empty /usr/share/vulkan/icd.d)
            b2, s2 = tmp / "b2", tmp / "s2"
            _populate_complete_two_layer_fixture(b2, s2, include_owner_steamvr=False)
            (b2 / "opt/steamvr").mkdir(parents=True)
            shutil.rmtree(b2 / "usr/share/vulkan/icd.d")
            (b2 / "usr/share/vulkan/icd.d").mkdir(parents=True)
            r2 = inspect_session_prerequisites(b2, s2)
            self.assertEqual(r2["owner_steamvr_status"], "directory_decoy")
            self.assertEqual(
                r2["nested_compositor_and_graphics"]["vulkan_icd"]["icd_dir_status"],
                "directory_decoy",
            )
            self.assertIn(
                "vulkan_icd_directory_decoy", [e["code"] for e in r2["foss_errors"]]
            )

            # Case 3: unresolved symlink & missing controller remap destination inside present /opt/steamvr
            b3, s3 = tmp / "b3", tmp / "s3"
            _populate_complete_two_layer_fixture(b3, s3, include_owner_steamvr=True)
            (b3 / "usr/lib/libopencv_core.so.412").unlink()
            os.symlink(
                "libopencv_core.so.412.missing", b3 / "usr/lib/libopencv_core.so.412"
            )
            (
                b3
                / "opt/steamvr/resources/input/default_pico_controller_remapping.json"
            ).unlink()
            r3 = inspect_session_prerequisites(b3, s3)
            self.assertEqual(
                r3["driver_monado"]["dependencies"]["libopencv_core.so.412"]["status"],
                "unresolved_symlink",
            )
            self.assertEqual(
                r3["driver_monado"]["controller_remapping"]["status"],
                "missing_remap_destination_in_steamvr",
            )
            self.assertEqual(r3["owner_steamvr_status"], "incompatible")

            # Case 4: Gamescope built WITHOUT OpenVR backend + sdl2-compat missing libSDL3.so.0
            b4, s4 = tmp / "b4", tmp / "s4"
            _populate_complete_two_layer_fixture(
                b4,
                s4,
                include_owner_steamvr=False,
                gamescope_with_openvr=False,
                include_sdl3=False,
            )
            r4 = inspect_session_prerequisites(b4, s4)
            codes4 = {e["code"] for e in r4["foss_errors"]}
            self.assertEqual(r4["foss_integration_status"], "incompatible")
            self.assertIn("gamescope_missing_openvr_backend", codes4)
            self.assertIn("sdl2_compat_missing_libSDL3", codes4)

            # Case 5: conflicting Steam Frame driver enabled + forbidden PAM file staged
            b5, s5 = tmp / "b5", tmp / "s5"
            _populate_complete_two_layer_fixture(b5, s5, include_owner_steamvr=False)
            vrset = json.loads(
                (s5 / "usr/share/pico4/steamvr.vrsettings").read_text(encoding="utf-8")
            )
            vrset["driver_cv"]["enable"] = True
            (s5 / "usr/share/pico4/steamvr.vrsettings").write_text(
                json.dumps(vrset), encoding="utf-8"
            )
            (s5 / "etc/pam.d").mkdir(parents=True)
            (s5 / "etc/pam.d/pico4-session").write_text(
                "auth sufficient pam_permit.so\n", encoding="utf-8"
            )
            r5 = inspect_session_prerequisites(b5, s5)
            codes5 = {e["code"] for e in r5["foss_errors"]}
            self.assertIn("steamvr_contract_error", codes5)
            self.assertIn("forbidden_privilege_or_tuning_staged", codes5)

    def test_cli_reference_and_inspect_exit_codes(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["reference", "--format", "json"])
        self.assertEqual(rc, 0)
        doc = json.loads(buf.getvalue())
        self.assertEqual(len(doc["foss_arm64_gamescope_packages"]), 3)

        with tempfile.TemporaryDirectory(prefix="frico-xrs-cli-") as tmpdir:
            tmp = Path(tmpdir)
            base, stage = tmp / "base", tmp / "stage"
            _populate_complete_two_layer_fixture(
                base, stage, include_owner_steamvr=False
            )
            out = io.StringIO()
            with redirect_stdout(out):
                rc_ok = cli_main(
                    [
                        "inspect",
                        "--base-root",
                        str(base),
                        "--target-stage",
                        str(stage),
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(rc_ok, 0)
            rep = json.loads(out.getvalue())
            self.assertEqual(rep["overall_status"], "foss-ready-pending-owner-steamvr")
            self.assertNotIn(str(tmp), out.getvalue())

            err = io.StringIO()
            missing_base = tmp / "missing-secret-base"
            with redirect_stderr(err):
                rc_err = cli_main(
                    [
                        "inspect",
                        "--base-root",
                        str(missing_base),
                        "--target-stage",
                        str(stage),
                    ]
                )
            self.assertEqual(rc_err, 2)
            self.assertIn("error:", err.getvalue())
            self.assertNotIn(str(tmp), err.getvalue())


if __name__ == "__main__":
    unittest.main()
