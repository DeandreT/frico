# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Graphics providers, runtime dependencies, and staged component regression cases."""

from __future__ import annotations

from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import shutil
import struct
import tempfile
import unittest

from frico_xr_session.inspector import (
    REQUIRED_EGL_GLX_DISPATCH_SONAMES,
    TwoLayerRoot,
    inspect_elf64_aarch64_bytes,
    inspect_session_prerequisites,
)
from frico_xr_session.inspector import main as cli_main

from tests._session_fixtures import (
    _make_synthetic_elf64,
    _populate_complete_two_layer_fixture,
)


class GraphicsCases(unittest.TestCase):
    def test_owner_openvr_client(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base, stage = Path(tmp) / "base", Path(tmp) / "stage"
            _populate_complete_two_layer_fixture(base, stage)
            client = base / "opt/steamvr/bin/linuxarm64/vrclient.so"
            original = client.read_bytes()
            client.unlink()
            for status, image in (
                ("missing", None),
                ("wrong_elf_arch", _make_synthetic_elf64(e_machine=62)),
                ("wrong_elf_type", _make_synthetic_elf64(e_type=2)),
                (
                    "missing_factory_export",
                    _make_synthetic_elf64(extra_strings=[b"VRClientCoreFactory"]),
                ),
            ):
                with self.subTest(status=status):
                    if image is not None:
                        client.write_bytes(image)
                    report = inspect_session_prerequisites(base, stage)
                    self.assertEqual(report["overall_status"], "blocked")
                    self.assertEqual(report["owner_steamvr_status"], "incompatible")
                    self.assertEqual(report["foss_integration_status"], "ready")
                    self.assertEqual(
                        report["owner_steamvr_runtime"]["vrclient.so"]["status"], status
                    )

            client.unlink()
            client.symlink_to("../../../../../outside.so")
            report = inspect_session_prerequisites(base, stage)
            self.assertEqual(report["overall_status"], "blocked")
            self.assertEqual(
                report["owner_steamvr_runtime"]["vrclient.so"]["status"],
                "escaping_symlink",
            )
            client.unlink()
            client.with_suffix(".so.1").write_bytes(original)
            client.symlink_to("vrclient.so.1")
            report = inspect_session_prerequisites(base, stage)
            self.assertEqual(
                report["overall_status"], "prerequisites-ready-for-owner-bringup"
            )

    def test_owner_openvr_client_dependencies(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base, stage = Path(tmp) / "base", Path(tmp) / "stage"
            _populate_complete_two_layer_fixture(base, stage)
            client = base / "opt/steamvr/bin/linuxarm64/vrclient.so"
            dep = client.parent / "private/libclient-test.so"
            dep.parent.mkdir()
            client.write_bytes(
                _make_synthetic_elf64(
                    dt_needed=[dep.name],
                    dt_rpath="$ORIGIN/private",
                    exported_symbols=["VRClientCoreFactory"],
                )
            )
            for machine, status in (
                (None, "missing"),
                (62, "wrong_elf_arch"),
                (183, "ok_aarch64"),
            ):
                with self.subTest(machine=machine):
                    if machine is not None:
                        dep.write_bytes(_make_synthetic_elf64(e_machine=machine))
                    report = inspect_session_prerequisites(base, stage)
                    runtime = report["owner_steamvr_runtime"]
                    self.assertEqual(runtime["vrclient.so"]["mode"], "0o644")
                    self.assertEqual(
                        runtime["dependencies"]["vrclient.so"][dep.name]["status"],
                        status,
                    )
                    self.assertEqual(
                        report["overall_status"],
                        "prerequisites-ready-for-owner-bringup"
                        if machine == 183
                        else "blocked",
                    )

    def test_negative_execute_bits_truncated_elf_and_owner_steamvr_dependencies(
        self,
    ) -> None:
        # Header-only 64-byte ELF64 AArch64 without program headers must fail structural check
        header_only = struct.pack(
            "<16sHHIQQQIHHHHHH",
            b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
            3,
            183,
            1,
            0,
            0,
            0,
            0,
            64,
            0,
            0,
            0,
            0,
            0,
        )
        hdr_res = inspect_elf64_aarch64_bytes(header_only)
        self.assertFalse(hdr_res["ok"])
        self.assertEqual(hdr_res["code"], "invalid_elf_structure")

        with tempfile.TemporaryDirectory(prefix="frico-xrs-exec-") as tmpdir:
            tmp = Path(tmpdir)

            # 1. Non-executable vrserver (chmod 0600) must NOT report ready
            b1, s1 = tmp / "b1", tmp / "s1"
            _populate_complete_two_layer_fixture(b1, s1, include_owner_steamvr=True)
            os.chmod(b1 / "opt/steamvr/bin/linuxarm64/vrserver", 0o600)
            r1 = inspect_session_prerequisites(b1, s1)
            self.assertEqual(r1["overall_status"], "blocked")
            self.assertEqual(r1["owner_steamvr_status"], "incompatible")
            self.assertEqual(
                r1["owner_steamvr_runtime"]["vrserver"]["status"], "not_executable"
            )

            # 2. Truncate vrserver to 64 bytes AND mid-segment truncation must fail
            b2, s2 = tmp / "b2", tmp / "s2"
            _populate_complete_two_layer_fixture(b2, s2, include_owner_steamvr=True)
            vrs2 = b2 / "opt/steamvr/bin/linuxarm64/vrserver"
            orig_vrs = vrs2.read_bytes()
            vrs2.write_bytes(orig_vrs[:64])
            os.chmod(vrs2, 0o755)
            r2 = inspect_session_prerequisites(b2, s2)
            self.assertEqual(r2["overall_status"], "blocked")
            self.assertEqual(r2["owner_steamvr_status"], "incompatible")
            self.assertEqual(
                r2["owner_steamvr_runtime"]["vrserver"]["status"], "truncated_elf"
            )

            # Mid-segment truncation (header + Phdr intact, segment/section cut short)
            vrs2.write_bytes(orig_vrs[:-16])
            os.chmod(vrs2, 0o755)
            r2b = inspect_session_prerequisites(b2, s2)
            self.assertEqual(r2b["overall_status"], "blocked")
            self.assertEqual(
                r2b["owner_steamvr_runtime"]["vrserver"]["status"], "truncated_elf"
            )

            # 3. Non-executable gamescope, Xwayland, and vrcompositor must fail
            for rel_bin, section_key, bin_key in (
                ("usr/bin/gamescope", "nested_compositor_and_graphics", "gamescope"),
                ("usr/bin/Xwayland", "nested_compositor_and_graphics", "xwayland"),
                (
                    "opt/steamvr/bin/linuxarm64/vrcompositor",
                    "owner_steamvr_runtime",
                    "vrcompositor",
                ),
            ):
                bx, sx = tmp / f"b-{bin_key}", tmp / f"s-{bin_key}"
                _populate_complete_two_layer_fixture(bx, sx, include_owner_steamvr=True)
                os.chmod(bx / rel_bin, 0o600)
                rx = inspect_session_prerequisites(bx, sx)
                self.assertEqual(rx["overall_status"], "blocked")
                self.assertEqual(rx[section_key][bin_key]["status"], "not_executable")

            # 4. Owner vrserver missing direct DT_NEEDED dependency must fail; valid $ORIGIN RPATH dep passes
            b4, s4 = tmp / "b4", tmp / "s4"
            _populate_complete_two_layer_fixture(b4, s4, include_owner_steamvr=True)
            vrs4 = b4 / "opt/steamvr/bin/linuxarm64/vrserver"
            vrs4.write_bytes(
                _make_synthetic_elf64(
                    e_machine=183,
                    e_type=3,
                    dt_needed=["libc.so.6", "libsteamvr_private_core.so"],
                    dt_rpath="$ORIGIN/../lib/linuxarm64",
                )
            )
            os.chmod(vrs4, 0o755)
            r4_missing = inspect_session_prerequisites(b4, s4)
            self.assertEqual(r4_missing["overall_status"], "blocked")
            self.assertEqual(r4_missing["owner_steamvr_status"], "incompatible")
            self.assertIn(
                "owner_steamvr_dependencies_incompatible",
                [g["code"] for g in r4_missing["owner_prerequisites"]],
            )

            (b4 / "opt/steamvr/lib/linuxarm64").mkdir(parents=True, exist_ok=True)
            (b4 / "opt/steamvr/lib/linuxarm64/libsteamvr_private_core.so").write_bytes(
                _make_synthetic_elf64(e_machine=183, e_type=3)
            )
            r4_ok = inspect_session_prerequisites(b4, s4)
            self.assertEqual(
                r4_ok["overall_status"], "prerequisites-ready-for-owner-bringup"
            )
            self.assertEqual(
                r4_ok["owner_steamvr_runtime"]["dependencies"]["vrserver"][
                    "libsteamvr_private_core.so"
                ]["status"],
                "ok_aarch64",
            )

    def test_egl_glx_glvnd_gbm_gallium_zink_gates_and_cli(self) -> None:
        x86_so = _make_synthetic_elf64(e_machine=62, e_type=3)
        empty_aarch64_so = _make_synthetic_elf64(e_machine=183, e_type=3)

        with tempfile.TemporaryDirectory(prefix="frico-xrs-glz-") as tmpdir:
            tmp = Path(tmpdir)

            # 1. Positive: modern Mesa 26.3 direct-linked Gallium + split dri_gbm.so (NO usr/lib/dri/zink_dri.so or libdril_dri.so)
            b_mod, s_mod = tmp / "b-mod", tmp / "s-mod"
            _populate_complete_two_layer_fixture(
                b_mod, s_mod, include_owner_steamvr=False
            )
            self.assertFalse((b_mod / "usr/lib/dri").exists())
            out_txt = io.StringIO()
            with redirect_stdout(out_txt):
                rc_mod = cli_main(
                    [
                        "inspect",
                        "--base-root",
                        str(b_mod),
                        "--target-stage",
                        str(s_mod),
                        "--format",
                        "text",
                    ]
                )
            self.assertEqual(rc_mod, 0)
            self.assertIn(
                "Overall Status      : foss-ready-pending-owner-steamvr",
                out_txt.getvalue(),
            )
            self.assertIn(
                "gbm=split_dri_gbm_plugin zink=direct_linked_gallium",
                out_txt.getvalue(),
            )

            # 2. Positive supported alternative: built-in Gallium libgbm.so.1 (NO dri_gbm.so, NO dri/zink_dri.so)
            b_bi, s_bi = tmp / "b-bi", tmp / "s-bi"
            _populate_complete_two_layer_fixture(
                b_bi, s_bi, include_owner_steamvr=False, gbm_mode="builtin_gallium"
            )
            self.assertFalse((b_bi / "usr/lib/gbm").exists())
            r_bi = inspect_session_prerequisites(b_bi, s_bi)
            self.assertEqual(r_bi["overall_status"], "foss-ready-pending-owner-steamvr")
            self.assertEqual(
                r_bi["nested_compositor_and_graphics"]["opengl_egl_zink"][
                    "gbm_backend"
                ]["mode"],
                "builtin_gallium",
            )
            self.assertEqual(
                r_bi["nested_compositor_and_graphics"]["opengl_egl_zink"][
                    "zink_backing"
                ]["mode"],
                "direct_linked_gallium",
            )

            # 3. Positive supported alternative: legacy non-stub usr/lib/dri/zink_dri.so when providers do not link libgallium
            b_leg, s_leg = tmp / "b-leg", tmp / "s-leg"
            _populate_complete_two_layer_fixture(
                b_leg, s_leg, include_owner_steamvr=False
            )
            (b_leg / "usr/lib/libgallium-26.3.0-devel.so").unlink()
            (b_leg / "usr/lib/libEGL_mesa.so.0.0.0").write_bytes(
                _make_synthetic_elf64(
                    e_machine=183,
                    e_type=3,
                    dt_needed=["libgbm.so.1", "libdrm.so.2", "libc.so.6"],
                )
            )
            (b_leg / "usr/lib/libGLX_mesa.so.0.0.0").write_bytes(
                _make_synthetic_elf64(
                    e_machine=183,
                    e_type=3,
                    dt_needed=["libdrm.so.2", "libxcb-glx.so.0", "libc.so.6"],
                )
            )
            (b_leg / "usr/lib/gbm/dri_gbm.so").write_bytes(
                _make_synthetic_elf64(
                    e_machine=183, e_type=3, dt_needed=["libdrm.so.2", "libc.so.6"]
                )
            )
            (b_leg / "usr/lib/dri").mkdir(parents=True, exist_ok=True)
            (b_leg / "usr/lib/dri/zink_dri.so").write_bytes(
                _make_synthetic_elf64(
                    e_machine=183,
                    e_type=3,
                    dt_needed=["libdrm.so.2", "libvulkan.so.1", "libc.so.6"],
                )
            )
            r_leg = inspect_session_prerequisites(b_leg, s_leg)
            self.assertEqual(
                r_leg["overall_status"], "foss-ready-pending-owner-steamvr"
            )
            self.assertEqual(
                r_leg["nested_compositor_and_graphics"]["opengl_egl_zink"][
                    "zink_backing"
                ]["mode"],
                "legacy_dri_zink",
            )

            # 4. Negative regression: completely missing EGL/GLX/GLVND/GBM/Gallium MUST block (FOSS-only AND with SteamVR!)
            for include_svr in (False, True):
                b_none, s_none = (
                    tmp / f"b-none-{include_svr}",
                    tmp / f"s-none-{include_svr}",
                )
                _populate_complete_two_layer_fixture(
                    b_none,
                    s_none,
                    include_owner_steamvr=include_svr,
                    include_egl_glx_zink=False,
                )
                r_none = inspect_session_prerequisites(b_none, s_none)
                self.assertEqual(r_none["overall_status"], "blocked")
                self.assertEqual(r_none["foss_integration_status"], "incomplete")
                codes = {e["code"] for e in r_none["foss_errors"]}
                self.assertIn("glvnd_dispatch_missing", codes)
                self.assertIn("egl_vendor_dir_missing", codes)
                self.assertIn("mesa_glx_missing", codes)
                self.assertIn("gbm_dri_plugin_missing", codes)
                out_cli = io.StringIO()
                with redirect_stdout(out_cli):
                    rc_none = cli_main(
                        [
                            "inspect",
                            "--base-root",
                            str(b_none),
                            "--target-stage",
                            str(s_none),
                            "--format",
                            "json",
                        ]
                    )
                self.assertEqual(rc_none, 1)
                self.assertEqual(
                    json.loads(out_cli.getvalue())["overall_status"], "blocked"
                )

            # 5. Negative: missing dependency behind Gallium (libsensors.so.5) MUST block even with SteamVR present
            for include_svr in (False, True):
                b_sens, s_sens = (
                    tmp / f"b-sens-{include_svr}",
                    tmp / f"s-sens-{include_svr}",
                )
                _populate_complete_two_layer_fixture(
                    b_sens, s_sens, include_owner_steamvr=include_svr
                )
                (b_sens / "usr/lib/libsensors.so.5").unlink()
                r_sens = inspect_session_prerequisites(b_sens, s_sens)
                self.assertEqual(r_sens["overall_status"], "blocked")
                self.assertEqual(r_sens["foss_integration_status"], "incomplete")
                self.assertIn(
                    "mesa_gallium_dep_missing",
                    [e["code"] for e in r_sens["foss_errors"]],
                )
                self.assertEqual(
                    r_sens["nested_compositor_and_graphics"]["opengl_egl_zink"][
                        "gallium_libraries"
                    ]["libgallium-26.3.0-devel.so"]["dependencies"]["libsensors.so.5"][
                        "status"
                    ],
                    "missing",
                )

            # 6. Negative: missing libgallium-26.3.0-devel.so itself MUST block
            b_nogal, s_nogal = tmp / "b-nogal", tmp / "s-nogal"
            _populate_complete_two_layer_fixture(
                b_nogal, s_nogal, include_owner_steamvr=True
            )
            (b_nogal / "usr/lib/libgallium-26.3.0-devel.so").unlink()
            r_nogal = inspect_session_prerequisites(b_nogal, s_nogal)
            self.assertEqual(r_nogal["overall_status"], "blocked")
            codes_ng = {e["code"] for e in r_nogal["foss_errors"]}
            self.assertIn("mesa_egl_dep_missing", codes_ng)
            self.assertIn("mesa_glx_dep_missing", codes_ng)
            self.assertIn("gbm_dri_plugin_dep_missing", codes_ng)

            # 7. Negative: stub libgbm.so.1 without split usr/lib/gbm/dri_gbm.so MUST block
            b_nogbm, s_nogbm = tmp / "b-nogbm", tmp / "s-nogbm"
            _populate_complete_two_layer_fixture(
                b_nogbm, s_nogbm, include_owner_steamvr=False
            )
            (b_nogbm / "usr/lib/gbm/dri_gbm.so").unlink()
            r_nogbm = inspect_session_prerequisites(b_nogbm, s_nogbm)
            self.assertEqual(r_nogbm["overall_status"], "blocked")
            self.assertIn(
                "gbm_dri_plugin_missing", [e["code"] for e in r_nogbm["foss_errors"]]
            )

            # 8. Negative: missing each key GLVND/Wayland-EGL/XCB-GLX dispatcher or libGLX_mesa.so.0 MUST block
            for missing_so in (*REQUIRED_EGL_GLX_DISPATCH_SONAMES, "libGLX_mesa.so.0"):
                bd, sd = tmp / f"b-miss-{missing_so}", tmp / f"s-miss-{missing_so}"
                _populate_complete_two_layer_fixture(
                    bd, sd, include_owner_steamvr=False
                )
                (bd / "usr/lib" / missing_so).unlink()
                rd = inspect_session_prerequisites(bd, sd)
                self.assertEqual(
                    rd["overall_status"],
                    "blocked",
                    f"expected blocked when {missing_so} missing",
                )

            # 9. Negative: empty egl_vendor.d decoy, malformed JSON, non-Mesa vendor JSON, unsafe ICD.library_path
            b_dec, s_dec = tmp / "b-dec", tmp / "s-dec"
            _populate_complete_two_layer_fixture(
                b_dec, s_dec, include_owner_steamvr=False
            )
            (b_dec / "usr/share/glvnd/egl_vendor.d/50_mesa.json").unlink()
            r_dec = inspect_session_prerequisites(b_dec, s_dec)
            self.assertEqual(r_dec["overall_status"], "blocked")
            self.assertEqual(r_dec["foss_integration_status"], "incompatible")
            self.assertIn(
                "egl_vendor_directory_decoy", [e["code"] for e in r_dec["foss_errors"]]
            )

            (b_dec / "usr/share/glvnd/egl_vendor.d/50_mesa.json").write_text(
                "{not-json", encoding="utf-8"
            )
            r_mal = inspect_session_prerequisites(b_dec, s_dec)
            self.assertEqual(r_mal["overall_status"], "blocked")
            self.assertEqual(r_mal["foss_integration_status"], "incompatible")
            self.assertIn(
                "egl_vendor_malformed_json", [e["code"] for e in r_mal["foss_errors"]]
            )

            (b_dec / "usr/lib/libEGL_other.so.0").write_bytes(empty_aarch64_so)
            (b_dec / "usr/share/glvnd/egl_vendor.d/50_mesa.json").write_text(
                json.dumps(
                    {
                        "file_format_version": "1.0.0",
                        "ICD": {"library_path": "libEGL_other.so.0"},
                    }
                ),
                encoding="utf-8",
            )
            r_nonmesa = inspect_session_prerequisites(b_dec, s_dec)
            self.assertEqual(r_nonmesa["overall_status"], "blocked")
            self.assertIn(
                "egl_vendor_no_valid_mesa_aarch64",
                [e["code"] for e in r_nonmesa["foss_errors"]],
            )

            (b_dec / "usr/share/glvnd/egl_vendor.d/50_mesa.json").write_text(
                json.dumps(
                    {
                        "file_format_version": "1.0.0",
                        "ICD": {"library_path": "../../etc/passwd"},
                    }
                ),
                encoding="utf-8",
            )
            r_unsafe = inspect_session_prerequisites(b_dec, s_dec)
            self.assertEqual(r_unsafe["overall_status"], "blocked")
            self.assertEqual(r_unsafe["foss_integration_status"], "incompatible")
            self.assertIn(
                "egl_vendor_unsafe_path", [e["code"] for e in r_unsafe["foss_errors"]]
            )

            # 10. Negative: hollow filename decoys (no Gallium, no dri/zink_dri.so) & libdril_dri.so stub without Gallium
            b_hol, s_hol = tmp / "b-hol", tmp / "s-hol"
            _populate_complete_two_layer_fixture(
                b_hol, s_hol, include_owner_steamvr=False
            )
            (b_hol / "usr/lib/libgallium-26.3.0-devel.so").unlink()
            (b_hol / "usr/lib/libEGL_mesa.so.0.0.0").write_bytes(empty_aarch64_so)
            (b_hol / "usr/lib/libGLX_mesa.so.0.0.0").write_bytes(empty_aarch64_so)
            (b_hol / "usr/lib/gbm/dri_gbm.so").write_bytes(empty_aarch64_so)
            r_hol = inspect_session_prerequisites(b_hol, s_hol)
            self.assertEqual(r_hol["overall_status"], "blocked")
            self.assertIn(
                "mesa_zink_backend_missing", [e["code"] for e in r_hol["foss_errors"]]
            )

            # Add Mesa 26.3 libdril_dri.so stub (links libgbm.so.1 only, no libgallium) -> MUST still reject!
            (b_hol / "usr/lib/dri").mkdir(parents=True, exist_ok=True)
            (b_hol / "usr/lib/dri/libdril_dri.so").write_bytes(
                _make_synthetic_elf64(
                    e_machine=183, e_type=3, dt_needed=["libgbm.so.1", "libc.so.6"]
                )
            )
            os.symlink("libdril_dri.so", b_hol / "usr/lib/dri/zink_dri.so")
            r_dril = inspect_session_prerequisites(b_hol, s_hol)
            self.assertEqual(r_dril["overall_status"], "blocked")
            self.assertEqual(r_dril["foss_integration_status"], "incompatible")
            self.assertIn(
                "mesa_zink_dril_stub_without_gallium",
                [e["code"] for e in r_dril["foss_errors"]],
            )

            # Partial unbacked provider (EGL links Gallium, GLX is hollow stub) -> MUST reject!
            b_part, s_part = tmp / "b-part", tmp / "s-part"
            _populate_complete_two_layer_fixture(
                b_part, s_part, include_owner_steamvr=False
            )
            (b_part / "usr/lib/libGLX_mesa.so.0.0.0").write_bytes(empty_aarch64_so)
            r_part = inspect_session_prerequisites(b_part, s_part)
            self.assertEqual(r_part["overall_status"], "blocked")
            self.assertEqual(r_part["foss_integration_status"], "incompatible")
            self.assertIn(
                "mesa_zink_provider_unbacked",
                [e["code"] for e in r_part["foss_errors"]],
            )

            # 11. Negative: wrong arch (x86_64) on EGL provider, dri_gbm.so, and libsensors.so.5 behind Gallium
            for label, target_rel, exp_code in (
                ("x86-egl", "usr/lib/libEGL_mesa.so.0.0.0", "mesa_egl_wrong_elf_arch"),
                ("x86-gbm", "usr/lib/gbm/dri_gbm.so", "gbm_dri_plugin_wrong_elf_arch"),
                (
                    "x86-sens",
                    "usr/lib/libsensors.so.5",
                    "mesa_gallium_dep_wrong_elf_arch",
                ),
            ):
                bx, sx = tmp / f"b-{label}", tmp / f"s-{label}"
                _populate_complete_two_layer_fixture(bx, sx, include_owner_steamvr=True)
                (bx / target_rel).write_bytes(x86_so)
                rx = inspect_session_prerequisites(bx, sx)
                self.assertEqual(rx["overall_status"], "blocked")
                self.assertEqual(rx["foss_integration_status"], "incompatible")
                self.assertIn(exp_code, [e["code"] for e in rx["foss_errors"]])

            # 12. Negative: unsafe escaping symlinks & directory decoys on GBM plugin, GLX provider, and egl_vendor.d
            b_esc, s_esc = tmp / "b-esc", tmp / "s-esc"
            _populate_complete_two_layer_fixture(
                b_esc, s_esc, include_owner_steamvr=False
            )
            (b_esc / "usr/lib/gbm/dri_gbm.so").unlink()
            os.symlink("../../../../etc/passwd", b_esc / "usr/lib/gbm/dri_gbm.so")
            (b_esc / "usr/lib/libGLX_mesa.so.0").unlink()
            (b_esc / "usr/lib/libGLX_mesa.so.0").mkdir()
            (b_esc / "etc/glvnd").mkdir(parents=True, exist_ok=True)
            os.symlink("../../../../etc", b_esc / "etc/glvnd/egl_vendor.d")
            r_esc = inspect_session_prerequisites(b_esc, s_esc)
            self.assertEqual(r_esc["overall_status"], "blocked")
            self.assertEqual(r_esc["foss_integration_status"], "incompatible")
            codes_esc = {e["code"] for e in r_esc["foss_errors"]}
            self.assertIn("gbm_dri_plugin_escaping_symlink", codes_esc)
            self.assertIn("mesa_glx_directory_decoy", codes_esc)
            self.assertIn("egl_vendor_dir_escaping_symlink", codes_esc)

    def test_review_regressions_list_merged_dir_canary_unsafe_coexistence_and_multi_mesa(
        self,
    ) -> None:
        x86_so = _make_synthetic_elf64(e_machine=62, e_type=3)
        empty_aarch64_so = _make_synthetic_elf64(e_machine=183, e_type=3)

        with tempfile.TemporaryDirectory(prefix="frico-xrs-rev-") as tmpdir:
            tmp = Path(tmpdir)

            # 1. TwoLayerRoot.list_merged_dir must NEVER traverse intermediate symlink in non-winning layer
            host_secret = tmp / "host-secret-sibling"
            (host_secret / "egl_vendor.d").mkdir(parents=True)
            (host_secret / "egl_vendor.d/99_host_canary.json").write_text(
                json.dumps(
                    {
                        "file_format_version": "1.0.0",
                        "ICD": {"library_path": "libEGL_canary.so.0"},
                    }
                ),
                encoding="utf-8",
            )
            b_can, s_can = tmp / "b-can", tmp / "s-can"
            _populate_complete_two_layer_fixture(
                b_can, s_can, include_owner_steamvr=False
            )
            # Winning directory in target_overlay; shadowed intermediate symlink in base_root -> host_secret
            (s_can / "usr/share/glvnd/egl_vendor.d").mkdir(parents=True, exist_ok=True)
            shutil.copyfile(
                b_can / "usr/share/glvnd/egl_vendor.d/50_mesa.json",
                s_can / "usr/share/glvnd/egl_vendor.d/50_mesa.json",
            )
            shutil.rmtree(b_can / "usr/share/glvnd")
            os.symlink(
                os.path.relpath(host_secret, b_can / "usr/share"),
                b_can / "usr/share/glvnd",
            )

            two = TwoLayerRoot(b_can, s_can)
            listed = two.list_merged_dir("usr/share/glvnd/egl_vendor.d")
            self.assertEqual(listed, ["50_mesa.json"])
            self.assertNotIn("99_host_canary.json", listed)

            r_can = inspect_session_prerequisites(b_can, s_can, redact_paths=True)
            self.assertEqual(
                r_can["overall_status"], "foss-ready-pending-owner-steamvr"
            )
            raw_can = json.dumps(r_can)
            self.assertNotIn("99_host_canary", raw_can)
            self.assertNotIn("host-secret-sibling", raw_can)

            # Normal merged directories + legitimate in-root virtual symlinks still work
            b_mrg, s_mrg = tmp / "b-mrg", tmp / "s-mrg"
            _populate_complete_two_layer_fixture(
                b_mrg, s_mrg, include_owner_steamvr=False
            )
            (b_mrg / "usr/lib/libEGL_other.so.0").write_bytes(empty_aarch64_so)
            (s_mrg / "usr/share/glvnd/egl_vendor.d").mkdir(parents=True, exist_ok=True)
            (s_mrg / "usr/share/glvnd/egl_vendor.d/60_other.json").write_text(
                json.dumps(
                    {
                        "file_format_version": "1.0.1",
                        "ICD": {"library_path": "libEGL_other.so.0"},
                    }
                ),
                encoding="utf-8",
            )
            two_mrg = TwoLayerRoot(b_mrg, s_mrg)
            self.assertEqual(
                two_mrg.list_merged_dir("usr/share/glvnd/egl_vendor.d"),
                ["50_mesa.json", "60_other.json"],
            )
            # Coexisting legitimate vendor (with 1.0.1 format version) passes cleanly
            r_coex = inspect_session_prerequisites(b_mrg, s_mrg, redact_paths=True)
            self.assertEqual(
                r_coex["overall_status"], "foss-ready-pending-owner-steamvr"
            )
            glz_coex = r_coex["nested_compositor_and_graphics"]["opengl_egl_zink"]
            self.assertEqual(glz_coex["egl_vendor"]["status"], "ok_aarch64")
            self.assertEqual(len(glz_coex["egl_vendor"]["valid_aarch64_providers"]), 2)
            self.assertEqual(
                len(glz_coex["egl_vendor"]["valid_mesa_aarch64_providers"]), 1
            )

            # Legitimate in-root virtual symlink to egl_vendor.d directory
            b_vsym, s_vsym = tmp / "b-vsym", tmp / "s-vsym"
            _populate_complete_two_layer_fixture(
                b_vsym, s_vsym, include_owner_steamvr=False
            )
            (b_vsym / "usr/share/glvnd/egl_vendor.d").rename(
                b_vsym / "usr/share/glvnd/real_egl_vendor.d"
            )
            os.symlink("real_egl_vendor.d", b_vsym / "usr/share/glvnd/egl_vendor.d")
            r_vsym = inspect_session_prerequisites(b_vsym, s_vsym)
            self.assertEqual(
                r_vsym["overall_status"], "foss-ready-pending-owner-steamvr"
            )

            # 2. Valid 50_mesa.json + extra 60_other.json resolving to escaping/loop symlink MUST fail closed & scrub secrets
            for mode in ("escaping", "loop", "unsafe_field"):
                b_u, s_u = tmp / f"b-u-{mode}", tmp / f"s-u-{mode}"
                _populate_complete_two_layer_fixture(
                    b_u, s_u, include_owner_steamvr=False
                )
                if mode == "escaping":
                    os.symlink(
                        "../../../../secret_host_canary_target",
                        b_u / "usr/lib/libEGL_evil.so.0",
                    )
                    lib_val = "libEGL_evil.so.0"
                    exp_status = "escaping_symlink"
                    exp_code = "egl_vendor_escaping_symlink"
                elif mode == "loop":
                    os.symlink("libEGL_loop_b.so.0", b_u / "usr/lib/libEGL_loop_a.so.0")
                    os.symlink("libEGL_loop_a.so.0", b_u / "usr/lib/libEGL_loop_b.so.0")
                    lib_val = "libEGL_loop_a.so.0"
                    exp_status = "symlink_loop"
                    exp_code = "egl_vendor_symlink_loop"
                else:
                    lib_val = "../../secret_icd_canary_path.so"
                    exp_status = "unsafe_path"
                    exp_code = "egl_vendor_unsafe_path"
                (b_u / "usr/share/glvnd/egl_vendor.d/60_other.json").write_text(
                    json.dumps(
                        {
                            "file_format_version": "1.0.0",
                            "ICD": {"library_path": lib_val},
                        }
                    ),
                    encoding="utf-8",
                )
                r_u = inspect_session_prerequisites(b_u, s_u, redact_paths=True)
                self.assertEqual(r_u["overall_status"], "blocked", mode)
                self.assertEqual(r_u["foss_integration_status"], "incompatible", mode)
                self.assertEqual(
                    r_u["nested_compositor_and_graphics"]["opengl_egl_zink"][
                        "egl_vendor"
                    ]["status"],
                    exp_status,
                    mode,
                )
                self.assertIn(exp_code, [e["code"] for e in r_u["foss_errors"]], mode)
                raw_u = json.dumps(r_u)
                self.assertNotIn("secret_host_canary_target", raw_u)
                self.assertNotIn("secret_icd_canary_path", raw_u)

            # 3. GLVND file_format_version & malformed field vs directory decoy vs unsafe distinction
            for bad_label, bad_doc in (
                ("missing_ver", {"ICD": {"library_path": "libEGL_mesa.so.0"}}),
                (
                    "ver_2_0_0",
                    {
                        "file_format_version": "2.0.0",
                        "ICD": {"library_path": "libEGL_mesa.so.0"},
                    },
                ),
                (
                    "ver_1_1_0",
                    {
                        "file_format_version": "1.1.0",
                        "ICD": {"library_path": "libEGL_mesa.so.0"},
                    },
                ),
                (
                    "empty_lib",
                    {"file_format_version": "1.0.0", "ICD": {"library_path": ""}},
                ),
                ("missing_lib", {"file_format_version": "1.0.0", "ICD": {}}),
            ):
                b_fv, s_fv = tmp / f"b-fv-{bad_label}", tmp / f"s-fv-{bad_label}"
                _populate_complete_two_layer_fixture(
                    b_fv, s_fv, include_owner_steamvr=False
                )
                (b_fv / "usr/share/glvnd/egl_vendor.d/50_mesa.json").write_text(
                    json.dumps(bad_doc), encoding="utf-8"
                )
                r_fv = inspect_session_prerequisites(b_fv, s_fv)
                codes_fv = {e["code"] for e in r_fv["foss_errors"]}
                self.assertEqual(r_fv["overall_status"], "blocked", bad_label)
                self.assertEqual(
                    r_fv["foss_integration_status"], "incompatible", bad_label
                )
                self.assertIn("egl_vendor_malformed_json", codes_fv, bad_label)
                self.assertNotIn("egl_vendor_unsafe_path", codes_fv, bad_label)

            # Directory decoy named 50_mesa.json inside egl_vendor.d (distinct from unsafe)
            b_md, s_md = tmp / "b-md", tmp / "s-md"
            _populate_complete_two_layer_fixture(
                b_md, s_md, include_owner_steamvr=False
            )
            (b_md / "usr/share/glvnd/egl_vendor.d/50_mesa.json").unlink()
            (b_md / "usr/share/glvnd/egl_vendor.d/50_mesa.json").mkdir()
            r_md = inspect_session_prerequisites(b_md, s_md)
            codes_md = {e["code"] for e in r_md["foss_errors"]}
            self.assertEqual(r_md["overall_status"], "blocked")
            self.assertEqual(r_md["foss_integration_status"], "incompatible")
            self.assertIn("mesa_egl_directory_decoy", codes_md)
            self.assertNotIn("egl_vendor_unsafe_path", codes_md)

            # 4. Severity ranking: missing 10_other.json BEFORE x86_64 50_mesa.json MUST report incompatible (wrong_elf_arch)
            b_sev, s_sev = tmp / "b-sev", tmp / "s-sev"
            _populate_complete_two_layer_fixture(
                b_sev, s_sev, include_owner_steamvr=False
            )
            (b_sev / "usr/share/glvnd/egl_vendor.d/10_other.json").write_text(
                json.dumps(
                    {
                        "file_format_version": "1.0.0",
                        "ICD": {"library_path": "libEGL_other_missing.so.0"},
                    }
                ),
                encoding="utf-8",
            )
            (b_sev / "usr/lib/libEGL_mesa.so.0.0.0").write_bytes(x86_so)
            r_sev = inspect_session_prerequisites(b_sev, s_sev)
            self.assertEqual(r_sev["overall_status"], "blocked")
            self.assertEqual(r_sev["foss_integration_status"], "incompatible")
            self.assertEqual(
                r_sev["nested_compositor_and_graphics"]["opengl_egl_zink"][
                    "egl_vendor"
                ]["status"],
                "wrong_elf_arch",
            )
            self.assertIn(
                "mesa_egl_wrong_elf_arch", [e["code"] for e in r_sev["foss_errors"]]
            )

            # 5. Multi-Mesa manifests: second Mesa manifest linking libgallium-alt.so with missing DT_NEEDED MUST block
            b_m2, s_m2 = tmp / "b-m2", tmp / "s-m2"
            _populate_complete_two_layer_fixture(
                b_m2, s_m2, include_owner_steamvr=False
            )
            (b_m2 / "usr/lib/libgallium-alt.so").write_bytes(
                _make_synthetic_elf64(
                    e_machine=183,
                    e_type=3,
                    dt_needed=["libalt_missing_dep.so.1", "libc.so.6"],
                )
            )
            (b_m2 / "usr/lib/libEGL_mesa_alt.so.0").write_bytes(
                _make_synthetic_elf64(
                    e_machine=183,
                    e_type=3,
                    dt_needed=["libgallium-alt.so", "libc.so.6"],
                )
            )
            (b_m2 / "usr/share/glvnd/egl_vendor.d/60_mesa_alt.json").write_text(
                json.dumps(
                    {
                        "file_format_version": "1.0.0",
                        "ICD": {"library_path": "libEGL_mesa_alt.so.0"},
                    }
                ),
                encoding="utf-8",
            )
            r_m2 = inspect_session_prerequisites(b_m2, s_m2)
            self.assertEqual(r_m2["overall_status"], "blocked")
            self.assertEqual(r_m2["foss_integration_status"], "incomplete")
            self.assertIn(
                "mesa_gallium_dep_missing", [e["code"] for e in r_m2["foss_errors"]]
            )
            glz_m2 = r_m2["nested_compositor_and_graphics"]["opengl_egl_zink"]
            self.assertIn("libgallium-alt.so", glz_m2["gallium_libraries"])
            self.assertFalse(glz_m2["gallium_libraries"]["libgallium-alt.so"]["ok"])
            self.assertEqual(
                glz_m2["gallium_libraries"]["libgallium-alt.so"]["status"],
                "dep_missing",
            )
            self.assertEqual(
                glz_m2["zink_backing"]["mode"], "direct_linked_gallium_blocked"
            )
            self.assertFalse(glz_m2["zink_backing"]["ready"])
            self.assertEqual(glz_m2["egl_vendor"]["status"], "gallium_dep_blocked")

            # Also verify missing or wrong-arch libgallium-26.3.0-devel.so never reports zink_backing ready
            for gal_mode in ("missing", "wrong_arch"):
                b_gb, s_gb = tmp / f"b-gb-{gal_mode}", tmp / f"s-gb-{gal_mode}"
                _populate_complete_two_layer_fixture(
                    b_gb, s_gb, include_owner_steamvr=False
                )
                if gal_mode == "missing":
                    (b_gb / "usr/lib/libgallium-26.3.0-devel.so").unlink()
                else:
                    (b_gb / "usr/lib/libgallium-26.3.0-devel.so").write_bytes(x86_so)
                r_gb = inspect_session_prerequisites(b_gb, s_gb)
                self.assertEqual(r_gb["overall_status"], "blocked", gal_mode)
                glz_gb = r_gb["nested_compositor_and_graphics"]["opengl_egl_zink"]
                self.assertEqual(
                    glz_gb["zink_backing"]["mode"],
                    "direct_linked_gallium_blocked",
                    gal_mode,
                )
                self.assertFalse(glz_gb["zink_backing"]["ready"], gal_mode)
                self.assertNotEqual(
                    glz_gb["egl_vendor"]["status"], "ok_aarch64", gal_mode
                )
                self.assertNotEqual(
                    glz_gb["glx_mesa"]["status"], "ok_aarch64", gal_mode
                )
                self.assertNotEqual(
                    glz_gb["gbm_backend"]["status"], "ok_aarch64", gal_mode
                )

            # 6. Hardlink, copy, or hollow DRIL stub as zink_dri.so (only libgbm + C/C++ runtime) MUST NOT report ready
            dril_stub_bytes = _make_synthetic_elf64(
                e_machine=183,
                e_type=3,
                dt_needed=[
                    "libgbm.so.1",
                    "libstdc++.so.6",
                    "libm.so.6",
                    "libgcc_s.so.1",
                    "libc.so.6",
                    "ld-linux-aarch64.so.1",
                ],
            )
            for alias_mode in ("hardlink", "copy", "hollow_empty"):
                b_dr, s_dr = tmp / f"b-dr-{alias_mode}", tmp / f"s-dr-{alias_mode}"
                _populate_complete_two_layer_fixture(
                    b_dr, s_dr, include_owner_steamvr=False
                )
                (b_dr / "usr/lib/libgallium-26.3.0-devel.so").unlink()
                (b_dr / "usr/lib/libEGL_mesa.so.0.0.0").write_bytes(empty_aarch64_so)
                (b_dr / "usr/lib/libGLX_mesa.so.0.0.0").write_bytes(empty_aarch64_so)
                (b_dr / "usr/lib/gbm/dri_gbm.so").write_bytes(empty_aarch64_so)
                (b_dr / "usr/lib/dri").mkdir(parents=True, exist_ok=True)
                if alias_mode == "hardlink":
                    (b_dr / "usr/lib/dri/libdril_dri.so").write_bytes(dril_stub_bytes)
                    os.link(
                        b_dr / "usr/lib/dri/libdril_dri.so",
                        b_dr / "usr/lib/dri/zink_dri.so",
                    )
                    (b_dr / "usr/lib/dri/libdril_dri.so").unlink()
                elif alias_mode == "copy":
                    (b_dr / "usr/lib/dri/zink_dri.so").write_bytes(dril_stub_bytes)
                else:
                    (b_dr / "usr/lib/dri/zink_dri.so").write_bytes(empty_aarch64_so)
                r_dr = inspect_session_prerequisites(b_dr, s_dr)
                self.assertEqual(r_dr["overall_status"], "blocked", alias_mode)
                self.assertEqual(
                    r_dr["foss_integration_status"], "incompatible", alias_mode
                )
                self.assertIn(
                    "mesa_zink_dril_stub_without_gallium",
                    [e["code"] for e in r_dr["foss_errors"]],
                    alias_mode,
                )
                self.assertFalse(
                    r_dr["nested_compositor_and_graphics"]["opengl_egl_zink"][
                        "zink_backing"
                    ]["ready"],
                    alias_mode,
                )

    def test_issue42_remapping_collection_basalt_swapchain_execs_and_conflicts(
        self,
    ) -> None:
        x86_so = _make_synthetic_elf64(e_machine=62, e_type=3)
        with tempfile.TemporaryDirectory(prefix="frico-xrs-42-hw-") as tmpdir:
            tmp = Path(tmpdir)

            # 1. Multi-layout default_pico_controller_remapping.json regressions (no substring bypass!)
            for label, payload, exp_status, exp_owner_status, exp_code in (
                (
                    "empty_obj",
                    {},
                    "destination_invalid_schema",
                    "incompatible",
                    "controller_remap_destination_invalid",
                ),
                (
                    "flat_schema",
                    {
                        "jsonid": "input_remapping",
                        "from_controller_type": "frame_controller",
                        "autoremappings": [],
                    },
                    "destination_invalid_schema",
                    "incompatible",
                    "controller_remap_destination_invalid",
                ),
                (
                    "substring_trick",
                    {
                        "layouts": [
                            {
                                "from_controller_type": "oculus_touch",
                                "comment": "mentions frame_controller only as text",
                                "autoremappings": [
                                    {
                                        "from": "/user/hand/left/input/thumbstick",
                                        "to": "/user/hand/left/input/joystick",
                                    }
                                ],
                            }
                        ]
                    },
                    "resolved_valid_layouts_missing_frame_merge",
                    "present_aarch64",
                    "frame_controller_remap_not_merged",
                ),
                (
                    "invalid_frame_target",
                    {
                        "layouts": [
                            {
                                "from_controller_type": "oculus_touch",
                                "autoremappings": [],
                            },
                            {
                                "from_controller_type": "frame_controller",
                                "autoremappings": [
                                    {
                                        "from": "/user/hand/right/input/thumbstick",
                                        "to": "/user/hand/right/input/does_not_exist",
                                    }
                                ],
                            },
                        ]
                    },
                    "destination_invalid_frame_remapping",
                    "incompatible",
                    "controller_remap_frame_invalid",
                ),
            ):
                bx, sx = tmp / f"b-rm-{label}", tmp / f"s-rm-{label}"
                _populate_complete_two_layer_fixture(bx, sx, include_owner_steamvr=True)
                (
                    bx
                    / "opt/steamvr/resources/input/default_pico_controller_remapping.json"
                ).write_text(json.dumps(payload), encoding="utf-8")
                rx = inspect_session_prerequisites(bx, sx)
                self.assertEqual(rx["overall_status"], "blocked", label)
                self.assertEqual(rx["owner_steamvr_status"], exp_owner_status, label)
                self.assertEqual(
                    rx["driver_monado"]["controller_remapping"]["status"],
                    exp_status,
                    label,
                )
                self.assertFalse(
                    rx["driver_monado"]["controller_remapping"][
                        "frame_controller_remap_merged"
                    ],
                    label,
                )
                self.assertIn(
                    exp_code, [g["code"] for g in rx["owner_prerequisites"]], label
                )

            # 2. Basalt DSO, VIT exports, direct DT_NEEDED (libtbb/libfmt), and pico4-vio.json regressions
            b_btbb, s_btbb = tmp / "b-btbb", tmp / "s-btbb"
            _populate_complete_two_layer_fixture(
                b_btbb, s_btbb, include_owner_steamvr=False
            )
            (b_btbb / "usr/lib/libtbb.so.12").unlink()
            r_btbb = inspect_session_prerequisites(b_btbb, s_btbb)
            self.assertEqual(r_btbb["overall_status"], "blocked")
            self.assertEqual(r_btbb["foss_integration_status"], "incomplete")
            self.assertIn(
                "basalt_dep_missing", [e["code"] for e in r_btbb["foss_errors"]]
            )

            b_bvit, s_bvit = tmp / "b-bvit", tmp / "s-bvit"
            _populate_complete_two_layer_fixture(
                b_bvit, s_bvit, include_owner_steamvr=False
            )
            (s_bvit / "usr/lib/libbasalt.so.2.0.1").write_bytes(
                _make_synthetic_elf64(
                    e_machine=183,
                    e_type=3,
                    dt_needed=["libc.so.6"],
                    exported_symbols=["vit_api_get_version"],
                )
            )
            r_bvit = inspect_session_prerequisites(b_bvit, s_bvit)
            self.assertEqual(r_bvit["overall_status"], "blocked")
            self.assertEqual(r_bvit["foss_integration_status"], "incompatible")
            self.assertIn(
                "basalt_missing_vit_exports", [e["code"] for e in r_bvit["foss_errors"]]
            )

            b_bvio, s_bvio = tmp / "b-bvio", tmp / "s-bvio"
            _populate_complete_two_layer_fixture(
                b_bvio, s_bvio, include_owner_steamvr=False
            )
            (s_bvio / "usr/share/pico4-basalt/pico4-vio.json").write_text(
                "{}\n", encoding="utf-8"
            )
            r_bvio = inspect_session_prerequisites(b_bvio, s_bvio)
            self.assertEqual(r_bvio["overall_status"], "blocked")
            self.assertIn(
                "basalt_vio_config_malformed_json",
                [e["code"] for e in r_bvio["foss_errors"]],
            )

            # 3. Implicit Vulkan swapchain-usage layer manifest + AArch64 ELF + negotiate export checks
            b_sc, s_sc = tmp / "b-sc", tmp / "s-sc"
            _populate_complete_two_layer_fixture(
                b_sc, s_sc, include_owner_steamvr=False
            )
            (s_sc / "usr/lib/libVkLayer_PICO4_swapchain_usage.so").write_bytes(x86_so)
            r_sc_arch = inspect_session_prerequisites(b_sc, s_sc)
            self.assertEqual(r_sc_arch["overall_status"], "blocked")
            self.assertEqual(r_sc_arch["foss_integration_status"], "incompatible")
            self.assertIn(
                "swapchain_layer_so_wrong_elf_arch",
                [e["code"] for e in r_sc_arch["foss_errors"]],
            )

            (s_sc / "usr/lib/libVkLayer_PICO4_swapchain_usage.so").write_bytes(
                _make_synthetic_elf64(
                    e_machine=183,
                    e_type=3,
                    dt_needed=["libc.so.6"],
                    exported_symbols=[],
                )
            )
            r_sc_exp = inspect_session_prerequisites(b_sc, s_sc)
            self.assertEqual(r_sc_exp["overall_status"], "blocked")
            self.assertIn(
                "swapchain_layer_missing_negotiate_export",
                [e["code"] for e in r_sc_exp["foss_errors"]],
            )

            (
                s_sc
                / "usr/share/vulkan/implicit_layer.d/VkLayer_PICO4_swapchain_usage.json"
            ).unlink()
            r_sc_man = inspect_session_prerequisites(b_sc, s_sc)
            self.assertEqual(r_sc_man["overall_status"], "blocked")
            self.assertIn(
                "swapchain_layer_manifest_missing",
                [e["code"] for e in r_sc_man["foss_errors"]],
            )

            # 4. Required session executables (non-executable and empty fail)
            b_ex, s_ex = tmp / "b-ex", tmp / "s-ex"
            _populate_complete_two_layer_fixture(
                b_ex, s_ex, include_owner_steamvr=False
            )
            os.chmod(s_ex / "usr/bin/displays_turn_off_drm_master", 0o644)
            r_ex = inspect_session_prerequisites(b_ex, s_ex)
            self.assertEqual(r_ex["overall_status"], "blocked")
            self.assertEqual(r_ex["foss_integration_status"], "incompatible")
            self.assertIn(
                "required_exec_displays_turn_off_drm_master_not_executable",
                [e["code"] for e in r_ex["foss_errors"]],
            )

            os.chmod(s_ex / "usr/bin/displays_turn_off_drm_master", 0o755)
            (s_ex / "usr/libexec/pico4/monado-service").write_bytes(b"")
            os.chmod(s_ex / "usr/libexec/pico4/monado-service", 0o755)
            r_ex2 = inspect_session_prerequisites(b_ex, s_ex)
            self.assertEqual(r_ex2["overall_status"], "blocked")
            self.assertIn(
                "required_exec_monado_service_wrapper_empty_file",
                [e["code"] for e in r_ex2["foss_errors"]],
            )

            # 5. Conservative OpenXR shadowing and Steam Frame FDM eye-tracking layer conflicts
            b_cf, s_cf = tmp / "b-cf", tmp / "s-cf"
            _populate_complete_two_layer_fixture(
                b_cf, s_cf, include_owner_steamvr=False
            )
            (b_cf / "etc/xdg/openxr/1").mkdir(parents=True, exist_ok=True)
            (b_cf / "etc/xdg/openxr/1/active_runtime.json").write_text(
                '{"runtime": {}}\n', encoding="utf-8"
            )
            (b_cf / "usr/share/openxr/1/api_layers/explicit.d").mkdir(
                parents=True, exist_ok=True
            )
            (
                b_cf
                / "usr/share/openxr/1/api_layers/explicit.d/XrApiLayer_VALVE_fdm_injection.json"
            ).write_text("{}\n", encoding="utf-8")
            r_cf_warn = inspect_session_prerequisites(b_cf, s_cf)
            self.assertEqual(
                r_cf_warn["overall_status"], "foss-ready-pending-owner-steamvr"
            )
            warn_codes = {w["code"] for w in r_cf_warn["foss_warnings"]}
            self.assertIn("openxr_active_runtime_shadowed", warn_codes)
            self.assertIn("steam_frame_fdm_explicit_layer_present", warn_codes)

            # Implicit FDM layer MUST block
            (b_cf / "usr/share/openxr/1/api_layers/implicit.d").mkdir(
                parents=True, exist_ok=True
            )
            (
                b_cf
                / "usr/share/openxr/1/api_layers/implicit.d/XrApiLayer_VALVE_fdm_injection.json"
            ).write_text("{}\n", encoding="utf-8")
            r_cf_blk = inspect_session_prerequisites(b_cf, s_cf)
            self.assertEqual(r_cf_blk["overall_status"], "blocked")
            self.assertEqual(r_cf_blk["foss_integration_status"], "incompatible")
            self.assertIn(
                "steam_frame_fdm_implicit_layer_conflict",
                [e["code"] for e in r_cf_blk["foss_errors"]],
            )
