# SPDX-License-Identifier: MIT
"""End-to-end tests for PICO 4 board enablement, ABL DTBO safety, and Rust-7.2 audits."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from frico_board.audit import audit_board, audit_reserved_memory, audit_rust_readiness
from frico_board.cli import main as cli_main
from frico_board.fdt import load_devicetree, parse_dts_text
from frico_board.kconfig import load_kconfig, parse_kconfig_text

FIXTURES = Path(__file__).resolve().parent / "fixtures"
BOARD_CONFIGS = Path(__file__).resolve().parent.parent / "configs"
HAS_DTC = shutil.which("dtc") is not None


def _compile_dtc(src: Path, out: Path, symbols: bool = False) -> None:
    cmd = ["dtc", "-I", "dts", "-O", "dtb", "-q"]
    if symbols:
        cmd.append("-@")
    cmd.extend(["-o", str(out), str(src)])
    subprocess.run(cmd, check=True, capture_output=True, text=True)


def _make_full_resolved_pico4_config() -> str:
    """Build a synthetic Kbuild-resolved ARM64 LE Linux 7.2 .config for positive-path tests."""
    lines = [
        "# Linux/arm64 7.2.0 Kernel Configuration",
        "CONFIG_ARM64=y",
        "# CONFIG_CPU_BIG_ENDIAN is not set",
        "CONFIG_CC_IS_CLANG=y",
        "CONFIG_HAVE_RUST=y",
        "CONFIG_RUSTC_SUPPORTS_ARM64=y",
        "CONFIG_MODULES=y",
        "CONFIG_RUST=y",
        "CONFIG_RUSTC_VERSION=109200",
        "CONFIG_DEBUG_INFO_BTF=y",
        "CONFIG_PAHOLE_HAS_LANG_EXCLUDE=y",
        "# CONFIG_LTO_CLANG_THIN is not set",
        "# CONFIG_LTO_CLANG_FULL is not set",
        "# CONFIG_RANDSTRUCT is not set",
        "# CONFIG_GCC_PLUGIN_RANDSTRUCT is not set",
        "# CONFIG_VIDEO_QCOM_IRIS is not set",
    ]
    for frag in (
        BOARD_CONFIGS / "pico4-sm8250-base.fragment",
        BOARD_CONFIGS / "pico4-community-drivers.fragment",
        BOARD_CONFIGS / "pico4-rust-kernel.fragment",
    ):
        for raw in frag.read_text(encoding="utf-8").splitlines():
            s = raw.strip()
            if s.startswith("CONFIG_") and s not in lines:
                lines.append(s)
    return "\n".join(lines) + "\n"


class TestBoardEnablementAudit(unittest.TestCase):
    @unittest.skipUnless(HAS_DTC, "dtc required for source/binary parity")
    def test_root_restore_contract(self) -> None:
        base = (FIXTURES / "pico4_linux72_model.dts").read_text(encoding="utf-8")
        saved_model = 'pico4,model = "PICO 4 (phoenix) Test Fixture";'
        saved_compat = 'pico4,compatible = "pico,phoenix", "qcom,sm8250";'
        no_model = base.replace(saved_model, "")
        no_compat = base.replace(saved_compat, "")
        model = 'model = "Kona";'
        compat = 'compatible = "qcom,kona-mtp";'
        metadata = (
            '/dts-v1/; /plugin/; / { model = "Container"; qcom,board-id = <8 0>; '
        )

        def fragment(props: str, target: str = "/") -> str:
            return (
                (metadata if target != "/" else "/dts-v1/; /plugin/; / { ")
                + f'fragment@0 {{ target-path = "{target}"; __overlay__ {{ {props} }}; }}; }};'
            )

        aligned = "board-artifacts-aligned-pending-hardware-gates"
        partial = "partial-board-enablement"
        blocked = "blocked-critical-hazards"
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            cfg = tmp / "resolved.config"
            cfg.write_text(_make_full_resolved_pico4_config(), encoding="utf-8")
            config = load_kconfig(cfg)
            for name, tree, overlay, writes, complete, mitigated, status in (
                ("metadata", base, fragment(model, "/soc@0"), [], True, False, aligned),
                (
                    "nested",
                    base,
                    fragment('child { model = "Child"; };'),
                    [],
                    True,
                    False,
                    aligned,
                ),
                (
                    "both",
                    base,
                    fragment(compat + model),
                    ["compatible", "model"],
                    True,
                    True,
                    aligned,
                ),
                ("missing", no_model, "", [], False, False, partial),
                (
                    "covered",
                    no_model,
                    fragment(compat),
                    ["compatible"],
                    False,
                    True,
                    partial,
                ),
                (
                    "model only",
                    no_compat,
                    fragment(model),
                    ["model"],
                    False,
                    True,
                    partial,
                ),
                (
                    "mixed",
                    no_model,
                    fragment(compat + model),
                    ["compatible", "model"],
                    False,
                    False,
                    blocked,
                ),
                (
                    "shorthand",
                    no_compat,
                    "/dts-v1/; /plugin/; &{/} { " + compat + " };",
                    ["compatible"],
                    False,
                    False,
                    blocked,
                ),
                (
                    "stale",
                    base.replace(saved_model, 'pico4,model = "Other";'),
                    "",
                    [],
                    False,
                    False,
                    blocked,
                ),
                (
                    "model whitespace",
                    base.replace(saved_model, saved_model.replace("PICO 4", "PICO  4")),
                    "",
                    [],
                    False,
                    False,
                    blocked,
                ),
                (
                    "empty",
                    base.replace(saved_model, 'pico4,model = "";'),
                    "",
                    [],
                    False,
                    False,
                    blocked,
                ),
                (
                    "order",
                    base.replace(
                        saved_compat,
                        'pico4,compatible = "qcom,sm8250", "pico,phoenix";',
                    ),
                    "",
                    [],
                    False,
                    False,
                    blocked,
                ),
                (
                    "saved write",
                    base,
                    fragment(model + 'pico4,model = "Other";'),
                    ["model", "pico4,model"],
                    True,
                    False,
                    blocked,
                ),
                (
                    "selection",
                    base,
                    fragment("qcom,board-id = <8 0>;"),
                    ["qcom,board-id"],
                    True,
                    False,
                    partial,
                ),
                (
                    "other",
                    base,
                    fragment(model + "vendor,other;"),
                    ["model", "vendor,other"],
                    True,
                    False,
                    partial,
                ),
            ):
                src = tmp / "base.dts"
                src.write_text(tree, encoding="utf-8")
                dtb = tmp / "base.dtb"
                _compile_dtc(src, dtb)
                dtso = tmp / "overlay.dtso"
                dtbo = tmp / "overlay.dtbo"
                if overlay:
                    dtso.write_text(overlay, encoding="utf-8")
                    _compile_dtc(dtso, dtbo)
                inputs = (
                    [(src, dtso), (dtb, dtso), (dtb, dtbo)]
                    if overlay
                    else [(src, None), (dtb, None)]
                )
                for path, ov in inputs:
                    with self.subTest(
                        case=name, base=path.name, overlay=ov.name if ov else None
                    ):
                        report = audit_board(
                            load_devicetree(path),
                            config=config,
                            overlay_doc=load_devicetree(ov) if ov else None,
                        )
                        abl = report["abl_dtbo_safety"]
                        codes = {f["code"] for f in abl["findings"]}
                        expected = (
                            "dts-source-aligned-compile-dtb-to-verify"
                            if path == src and status == aligned
                            else status
                        )
                        self.assertEqual(report["overall_status"], expected)
                        if overlay:
                            self.assertEqual(
                                abl["overlay_analysis"]["root_properties_overwritten"],
                                writes,
                            )
                            if name == "mixed":
                                self.assertEqual(
                                    abl["overlay_analysis"][
                                        "root_identity_writes_with_matching_backup"
                                    ],
                                    ["compatible"],
                                )
                        self.assertEqual(abl["has_backup_root_identity"], complete)
                        self.assertEqual(
                            "OVERLAY_ROOT_OVERWRITE_MITIGATED" in codes, mitigated
                        )

    def test_sink_lookalike_is_live(self) -> None:
        base = (FIXTURES / "pico4_linux72_model.dts").read_text(encoding="utf-8")
        report = audit_board(
            parse_dts_text(
                base.replace("/pico4-dtbo-sink/tlmm", "/pico4-dtbo-sink-other/tlmm")
            ),
            overlay_doc=parse_dts_text(
                '/dts-v1/; /plugin/; &tlmm { status = "okay"; };'
            ),
        )
        abl = report["abl_dtbo_safety"]
        self.assertIn("tlmm", abl["live_colliding_symbols"])
        self.assertIn("tlmm", abl["overlay_analysis"]["live_base_symbol_hits"])
        self.assertNotIn("tlmm", abl["overlay_analysis"]["safely_sunk_hits"])
        self.assertEqual(report["overall_status"], "blocked-critical-hazards")

    @unittest.skipUnless(
        HAS_DTC, "dtc binary required for compiled DTB/DTBO audit tests"
    )
    def test_generic_sm8250_live_symbols_collide_with_abl_overlay(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-board-audit-") as tmpdir:
            tmp = Path(tmpdir)
            generic_dtb = tmp / "generic.dtb"
            overlay_dtbo = tmp / "abl.dtbo"
            _compile_dtc(
                FIXTURES / "mainline_sm8250_generic.dts", generic_dtb, symbols=True
            )
            _compile_dtc(
                FIXTURES / "abl_kona_mtp_overlay.dtso", overlay_dtbo, symbols=False
            )

            valve_like_cfg = parse_kconfig_text(
                """
                # Linux/arm64 7.2.0 Kernel Configuration
                CONFIG_ARM64=y
                # CONFIG_CPU_BIG_ENDIAN is not set
                CONFIG_CC_IS_GCC=y
                CONFIG_HAVE_RUST=y
                CONFIG_MODULES=y
                CONFIG_RUSTC_SUPPORTS_ARM64=y
                CONFIG_RUSTC_VERSION=0
                CONFIG_DRM_MSM=y
                CONFIG_VIDEO_QCOM_IRIS=y
                CONFIG_VIDEO_QCOM_VENUS=y
                """,
                source="valve-like.config",
            )

            report = audit_board(
                load_devicetree(generic_dtb),
                config=valve_like_cfg,
                overlay_doc=load_devicetree(overlay_dtbo),
            )
            self.assertEqual(report["overall_status"], "blocked-critical-hazards")
            abl_codes = {f["code"] for f in report["abl_dtbo_safety"]["findings"]}
            self.assertIn("LIVE_DTBO_SYMBOL_COLLISION", abl_codes)
            self.assertIn("OVERLAY_TARGETS_LIVE_MAINLINE_LABELS", abl_codes)
            self.assertIn("OVERLAY_OVERWRITES_ROOT_IDENTITY", abl_codes)

            rsv_codes = {f["code"] for f in report["reserved_memory"]["findings"]}
            self.assertIn("ADSP_CARVEOUT_TOO_SMALL", rsv_codes)
            self.assertIn("MISSING_RAMOOPS", rsv_codes)

            venus = next(
                s for s in report["subsystems"] if s["id"] == "video-codec-venus"
            )
            self.assertEqual(venus["kconfig"]["status"], "conflict")
            self.assertIn("CONFIG_VIDEO_QCOM_IRIS", venus["kconfig"]["conflicts"])

    @unittest.skipUnless(
        HAS_DTC, "dtc binary required for compiled DTB/DTBO audit tests"
    )
    def test_pico4_model_dtb_aligned_only_with_resolved_dotconfig(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-board-p4-") as tmpdir:
            tmp = Path(tmpdir)
            pico_dtb = tmp / "pico4.dtb"
            overlay_dtbo = tmp / "abl.dtbo"
            _compile_dtc(FIXTURES / "pico4_linux72_model.dts", pico_dtb, symbols=False)
            _compile_dtc(
                FIXTURES / "abl_kona_mtp_overlay.dtso", overlay_dtbo, symbols=False
            )

            pico_doc = load_devicetree(pico_dtb)
            ov_doc = load_devicetree(overlay_dtbo)

            # 1. Without any .config -> MUST NOT report aligned
            rep_no_cfg = audit_board(pico_doc, config=None, overlay_doc=ov_doc)
            self.assertEqual(
                rep_no_cfg["overall_status"], "devicetree-only-config-unverified"
            )

            # 2. With a single Kbuild-resolved .config -> aligned pending hardware gates
            resolved_cfg_path = tmp / "resolved.config"
            resolved_cfg_path.write_text(
                _make_full_resolved_pico4_config(), encoding="utf-8"
            )
            resolved_cfg = load_kconfig(resolved_cfg_path)
            rep_ok = audit_board(pico_doc, config=resolved_cfg, overlay_doc=ov_doc)
            analysis = rep_ok["abl_dtbo_safety"]["overlay_analysis"]
            self.assertEqual(analysis["live_base_symbol_hits"], {})
            self.assertEqual(set(analysis["safely_sunk_hits"]), {"tlmm", "spmi_bus"})
            self.assertEqual(
                analysis["root_properties_overwritten"], ["compatible", "model"]
            )
            self.assertEqual(
                rep_ok["overall_status"],
                "board-artifacts-aligned-pending-hardware-gates",
            )
            self.assertEqual(
                rep_ok["summary_counts"]["critical_or_error_dt_hazards"], 0
            )
            self.assertEqual(rep_ok["summary_counts"]["kconfig_missing_symbols"], 0)
            self.assertEqual(rep_ok["summary_counts"]["kconfig_conflicts"], 0)
            self.assertEqual(
                rep_ok["summary_counts"]["missing_required_subsystems"], []
            )
            self.assertEqual(
                rep_ok["summary_counts"]["disabled_required_subsystems"], []
            )
            self.assertEqual(rep_ok["dtb_contract_findings"], [])
            self.assertEqual(
                rep_ok["rust_readiness"]["status"],
                "resolved-config-ready-subject-to-subsystem-abstractions",
            )

            # 3. Same resolved config on unpreprocessed .dts -> must NOT claim compiled-DTB aligned
            rep_dts = audit_board(
                load_devicetree(FIXTURES / "pico4_linux72_model.dts"),
                config=resolved_cfg,
            )
            self.assertEqual(
                rep_dts["overall_status"], "dts-source-aligned-compile-dtb-to-verify"
            )

    @unittest.skipUnless(
        HAS_DTC, "dtc binary required for disabled/unresolved-overlay audit tests"
    )
    def test_refuses_aligned_on_disabled_required_node_identity_mismatch_and_unresolved_fixups(
        self,
    ) -> None:
        resolved_cfg = parse_kconfig_text(
            _make_full_resolved_pico4_config(), source="resolved.config"
        )
        base_dts_text = (FIXTURES / "pico4_linux72_model.dts").read_text(
            encoding="utf-8"
        )

        with tempfile.TemporaryDirectory(prefix="frico-board-neg-") as tmpdir:
            tmp = Path(tmpdir)

            # Case A: Disable a required subsystem (panel) -> must flag disabled_required_subsystems
            disabled_panel_dts = tmp / "disabled_panel.dts"
            disabled_panel_dts.write_text(
                base_dts_text.replace(
                    'compatible = "pico,phoenix-ls026b3sa";\n\t\t\t\tpico4,on-command = [05 01 00 00 00 00 01 11];\n\t\t\t\tpico4,off-command = [05 01 00 00 00 00 01 10];\n\t\t\t\tstatus = "okay";',
                    'compatible = "pico,phoenix-ls026b3sa";\n\t\t\t\tpico4,on-command = [05 01 00 00 00 00 01 11];\n\t\t\t\tpico4,off-command = [05 01 00 00 00 00 01 10];\n\t\t\t\tstatus = "disabled";',
                ),
                encoding="utf-8",
            )
            disabled_dtb = tmp / "disabled_panel.dtb"
            _compile_dtc(disabled_panel_dts, disabled_dtb, symbols=False)
            rep_dis = audit_board(load_devicetree(disabled_dtb), config=resolved_cfg)
            self.assertEqual(rep_dis["overall_status"], "partial-board-enablement")
            self.assertIn(
                "display-panel",
                rep_dis["summary_counts"]["disabled_required_subsystems"],
            )

            # Case B: Identity mismatch (wrong qcom,msm-id) -> must NOT report aligned
            bad_id_dts = tmp / "bad_id.dts"
            bad_id_dts.write_text(
                base_dts_text.replace(
                    "qcom,msm-id = <356 0x20001>;", "qcom,msm-id = <557 0x10000>;"
                ),
                encoding="utf-8",
            )
            bad_id_dtb = tmp / "bad_id.dtb"
            _compile_dtc(bad_id_dts, bad_id_dtb, symbols=False)
            rep_id = audit_board(load_devicetree(bad_id_dtb), config=resolved_cfg)
            self.assertEqual(rep_id["overall_status"], "partial-board-enablement")
            self.assertFalse(rep_id["abl_dtbo_safety"]["identity_verified"])

            # Case C: Overlay referencing unresolved label -> blocked-critical-hazards
            pico_dtb = tmp / "pico4.dtb"
            _compile_dtc(FIXTURES / "pico4_linux72_model.dts", pico_dtb, symbols=False)
            unres_dtso = tmp / "unresolved.dtso"
            unres_dtso.write_text(
                '/dts-v1/;\n/plugin/;\n&nonexistent_vendor_label { status = "okay"; };\n',
                encoding="utf-8",
            )
            unres_dtbo = tmp / "unresolved.dtbo"
            _compile_dtc(unres_dtso, unres_dtbo, symbols=False)
            rep_ov = audit_board(
                load_devicetree(pico_dtb),
                config=resolved_cfg,
                overlay_doc=load_devicetree(unres_dtbo),
            )
            self.assertEqual(rep_ov["overall_status"], "blocked-critical-hazards")
            abl_codes = {f["code"] for f in rep_ov["abl_dtbo_safety"]["findings"]}
            self.assertIn("OVERLAY_UNRESOLVED_FIXUPS", abl_codes)

    def test_generic_shared_dma_pool_is_not_accepted_as_adsp_rpc_heap(self) -> None:
        dts = """
        /dts-v1/;
        / {
            reserved-memory {
                #address-cells = <2>;
                #size-cells = <2>;
                adsp_mem: memory@8a100000 {
                    reg = <0x0 0x8a100000 0x0 0x2800000>;
                    no-map;
                };
                ramoops@b0000000 {
                    compatible = "ramoops";
                    reg = <0x0 0xb0000000 0x0 0x200000>;
                };
                linux_cma: cma-pool {
                    compatible = "shared-dma-pool";
                    reusable;
                    size = <0x0 0x4000000>;
                };
            };
        };
        """
        rsv = audit_reserved_memory(parse_dts_text(dts, source_path="generic-cma.dts"))
        self.assertEqual(rsv["valid_adsp_rpc_heap_regions"], [])
        codes = {f["code"] for f in rsv["findings"]}
        self.assertIn("MISSING_ADSP_RPC_HEAP", codes)
        msg = next(
            f["message"]
            for f in rsv["findings"]
            if f["code"] == "MISSING_ADSP_RPC_HEAP"
        )
        self.assertIn("Generic shared-dma-pool", msg)

    def test_stock_downstream_kona_detects_vendor_bindings_and_overlap(self) -> None:
        doc = load_devicetree(FIXTURES / "stock_kona_downstream.dts")
        report = audit_board(doc)
        self.assertEqual(report["overall_status"], "downstream-stock-incompatible")
        hit_compats = {
            h["compatible"] for h in report["downstream_vendor_bindings_detected"]
        }
        self.assertIn("qcom,kona-mtp", hit_compats)
        self.assertIn("qcom,kgsl-3d0", hit_compats)
        self.assertIn("qcom,cnss-qca6390", hit_compats)
        self.assertEqual(len(report["reserved_memory"]["overlaps"]), 1)

    def test_rust_check_evidence_quality_repro_cases(self) -> None:
        # Repro 1: CONFIG_RUST=y alone MUST NOT be config-ready (missing evidence -> unknown)
        only_rust = parse_kconfig_text("CONFIG_RUST=y\n", source="only-rust.fragment")
        r_only = audit_rust_readiness(only_rust)
        self.assertEqual(r_only["status"], "unverified-incomplete-config")
        self.assertEqual(r_only["blockers"], [])
        self.assertGreaterEqual(len(r_only["missing_evidence"]), 5)

        # Repro 2: ARM64 with # CONFIG_MODULES is not set, # CONFIG_HAVE_RUST is not set,
        # and CONFIG_CPU_BIG_ENDIAN=y -> MUST be blocked with all 3 blockers
        bad_arm64 = parse_kconfig_text(
            """
            # Linux/arm64 7.2.0 Kernel Configuration
            CONFIG_ARM64=y
            CONFIG_CC_IS_CLANG=y
            CONFIG_RUST=y
            CONFIG_RUSTC_VERSION=109200
            # CONFIG_MODULES is not set
            # CONFIG_HAVE_RUST is not set
            CONFIG_CPU_BIG_ENDIAN=y
            """,
            source="bad-arm64.config",
        )
        r_bad_arm64 = audit_rust_readiness(bad_arm64)
        self.assertEqual(r_bad_arm64["status"], "blocked")
        joined = "\n".join(r_bad_arm64["blockers"])
        self.assertIn("CONFIG_CPU_BIG_ENDIAN=y", joined)
        self.assertIn("CONFIG_HAVE_RUST", joined)
        self.assertIn("CONFIG_MODULES", joined)

        # Repro 3: Stock 4.19 with MODULE_SIG_FORCE -> blocked on 4.19, trusted-signing note only
        stock_419 = parse_kconfig_text(
            """
            # Linux/arm64 4.19.81 Kernel Configuration
            CONFIG_ARM64=y
            CONFIG_CC_IS_CLANG=y
            CONFIG_MODULE_SIG_FORCE=y
            """,
            source="stock-4.19.config",
        )
        r_stock = audit_rust_readiness(stock_419)
        self.assertEqual(r_stock["status"], "blocked")
        self.assertTrue(any("4.19.81" in b for b in r_stock["blockers"]))
        self.assertTrue(any("trusted" in n.lower() for n in r_stock["notes"]))
        self.assertFalse(any("disable" in n.lower() for n in r_stock["notes"]))

        # Repro 4: Conflicting Linux 7.2 init/Kconfig gates (MODVERSIONS w/o GENDWARFKSYMS, BTF+LTO, RANDSTRUCT)
        bad_72 = parse_kconfig_text(
            """
            # Linux/arm64 7.2.0 Kernel Configuration
            CONFIG_ARM64=y
            # CONFIG_CPU_BIG_ENDIAN is not set
            CONFIG_CC_IS_CLANG=y
            CONFIG_HAVE_RUST=y
            CONFIG_MODULES=y
            CONFIG_RUST=y
            CONFIG_RUSTC_VERSION=109200
            CONFIG_MODVERSIONS=y
            CONFIG_DEBUG_INFO_BTF=y
            CONFIG_LTO_CLANG_THIN=y
            CONFIG_RANDSTRUCT=y
            """,
            source="bad-7.2.config",
        )
        r_bad = audit_rust_readiness(bad_72)
        self.assertEqual(r_bad["status"], "blocked")
        self.assertTrue(any("GENDWARFKSYMS" in b for b in r_bad["blockers"]))
        self.assertTrue(any("LTO" in b for b in r_bad["blockers"]))
        self.assertTrue(any("RANDSTRUCT" in b for b in r_bad["blockers"]))

    def test_cli_json_commands(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(
                [
                    "audit",
                    str(FIXTURES / "pico4_linux72_model.dts"),
                    "--config",
                    str(BOARD_CONFIGS / "pico4-sm8250-base.fragment"),
                    "--format",
                    "json",
                ]
            )
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed["target_board"]["model_code"], "A8110")

        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc2 = cli_main(["catalog", "--format", "json"])
        self.assertEqual(rc2, 0)
        cat = json.loads(buf2.getvalue())
        self.assertEqual(cat["target_board"]["codename"], "phoenix")

        buf3 = io.StringIO()
        with redirect_stdout(buf3):
            rc3 = cli_main(
                [
                    "rust-check",
                    str(BOARD_CONFIGS / "pico4-sm8250-base.fragment"),
                    str(BOARD_CONFIGS / "pico4-rust-kernel.fragment"),
                    "--format",
                    "json",
                ]
            )
        self.assertEqual(rc3, 0)
        rust_out = json.loads(buf3.getvalue())
        self.assertEqual(rust_out["status"], "unverified-incomplete-config")

        buf4 = io.StringIO()
        with redirect_stdout(buf4):
            rc4 = cli_main(
                [
                    "merge-config",
                    str(BOARD_CONFIGS / "pico4-sm8250-base.fragment"),
                    str(BOARD_CONFIGS / "pico4-community-drivers.fragment"),
                    str(BOARD_CONFIGS / "pico4-rust-kernel.fragment"),
                    "--format",
                    "json",
                ]
            )
        self.assertEqual(rc4, 0)
        merged_out = json.loads(buf4.getvalue())
        self.assertEqual(merged_out["evidence_kind"], "merged-unresolved-request")
        self.assertGreater(merged_out["symbol_count"], 45)

        err_buf = io.StringIO()
        with redirect_stderr(err_buf):
            rc_err = cli_main(["audit", "/nonexistent/path/missing.dtb"])
        self.assertEqual(rc_err, 2)
        self.assertIn("error:", err_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
