# SPDX-License-Identifier: MIT
"""Tests for pure-Python FDT v17 binary (.dtb/.dtbo) and DTS source parsing."""

from __future__ import annotations

from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest

from frico_board.fdt import (
    FDT_MAGIC,
    FdtParseError,
    load_devicetree,
    parse_dtb_bytes,
    parse_dts_text,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures"
HAS_DTC = shutil.which("dtc") is not None


def _compile_dtc(src: Path, out: Path, symbols: bool = False) -> None:
    cmd = ["dtc", "-I", "dts", "-O", "dtb", "-q"]
    if symbols:
        cmd.append("-@")
    cmd.extend(["-o", str(out), str(src)])
    subprocess.run(cmd, check=True, capture_output=True, text=True)


class TestFdtAndDtsParsing(unittest.TestCase):
    def test_parse_pico4_dts_source(self) -> None:
        doc = load_devicetree(FIXTURES / "pico4_linux72_model.dts")
        self.assertEqual(doc.source_kind, "dts")
        self.assertFalse(doc.is_overlay)
        self.assertEqual(doc.root_compatibles, ["pico,phoenix", "qcom,sm8250"])
        self.assertEqual(doc.backup_compatibles, ["pico,phoenix", "qcom,sm8250"])
        self.assertEqual(doc.qcom_msm_id, [(356, 0x20001)])
        self.assertEqual(doc.qcom_board_id, [(0, 0)])
        self.assertGreaterEqual(len(doc.reserved_regions), 6)
        ramoops = [r for r in doc.reserved_regions if "ramoops" in r.compatibles]
        self.assertEqual(len(ramoops), 1)
        self.assertEqual(ramoops[0].base, 0xB0000000)
        self.assertEqual(ramoops[0].size, 0x200000)

    def test_parse_dts_macro_and_disabled_status(self) -> None:
        dts = """
        /dts-v1/;
        #include "sm8250.dtsi"
        / {
            model = "Macro Test";
            compatible = "pico,phoenix", "qcom,sm8250";
            qcom,msm-id = <QCOM_ID_SM8250 0x20001>;
            disabled-node {
                compatible = "pico,phoenix-ov7251";
                status = "disabled";
            };
        };
        &{/soc@0} {
            restart@c264000 {
                compatible = "qcom,pshold";
            };
        };
        &venus {
            firmware-name = "venus.mdt";
            status = "okay";
        };
        """
        doc = parse_dts_text(dts, source_path="macro-test.dts")
        self.assertEqual(doc.qcom_msm_id, [(356, 0x20001)])
        self.assertIn("sm8250.dtsi", doc.includes)
        disabled = [n for n in doc.nodes if "pico,phoenix-ov7251" in n.compatibles]
        self.assertEqual(len(disabled), 1)
        self.assertFalse(disabled[0].is_enabled)
        pshold = [n for n in doc.nodes if "qcom,pshold" in n.compatibles]
        self.assertEqual(len(pshold), 1)
        self.assertIn("venus", doc.node_refs)

    @unittest.skipUnless(HAS_DTC, "dtc binary required for compiled DTB/DTBO tests")
    def test_compile_and_parse_binary_dtb_and_dtbo(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-board-fdt-") as tmpdir:
            tmp = Path(tmpdir)
            pico_dtb = tmp / "pico4.dtb"
            generic_dtb = tmp / "generic.dtb"
            overlay_dtbo = tmp / "abl_overlay.dtbo"

            _compile_dtc(FIXTURES / "pico4_linux72_model.dts", pico_dtb, symbols=False)
            _compile_dtc(
                FIXTURES / "mainline_sm8250_generic.dts", generic_dtb, symbols=True
            )
            _compile_dtc(
                FIXTURES / "abl_kona_mtp_overlay.dtso", overlay_dtbo, symbols=False
            )

            pico_doc = load_devicetree(pico_dtb)
            self.assertEqual(pico_doc.source_kind, "dtb")
            self.assertEqual(pico_doc.fdt_version, 17)
            self.assertEqual(pico_doc.root_compatibles, ["pico,phoenix", "qcom,sm8250"])
            self.assertEqual(pico_doc.qcom_msm_id, [(356, 0x20001)])
            self.assertEqual(pico_doc.symbols.get("tlmm"), "/pico4-dtbo-sink/tlmm")
            self.assertEqual(
                pico_doc.symbols.get("spmi_bus"), "/pico4-dtbo-sink/spmi-bus"
            )

            generic_doc = load_devicetree(generic_dtb)
            self.assertEqual(generic_doc.symbols.get("tlmm"), "/soc@0/pinctrl@f100000")
            self.assertEqual(generic_doc.symbols.get("spmi_bus"), "/soc@0/spmi@c440000")

            ov_doc = load_devicetree(overlay_dtbo)
            self.assertEqual(ov_doc.source_kind, "dtb")
            self.assertTrue(ov_doc.is_overlay)
            self.assertIn("tlmm", ov_doc.fixups)
            self.assertIn("spmi_bus", ov_doc.fixups)
            self.assertIn("compatible", ov_doc.overlay_root_writes)
            self.assertIn("model", ov_doc.overlay_root_writes)

    def test_reject_corrupt_and_truncated_dtb(self) -> None:
        with self.assertRaises(FdtParseError):
            parse_dtb_bytes(b"short")
        bad_magic = struct.pack(">10I", 0xDEADBEEF, 40, 40, 40, 40, 17, 16, 0, 0, 0)
        with self.assertRaises(FdtParseError):
            parse_dtb_bytes(bad_magic)
        bad_size = struct.pack(">10I", FDT_MAGIC, 4096, 40, 40, 40, 17, 16, 0, 0, 0)
        with self.assertRaises(FdtParseError):
            parse_dtb_bytes(bad_size)
        missing_end = (
            struct.pack(">10I", FDT_MAGIC, 44, 40, 44, 40, 17, 16, 0, 0, 4)
            + b"\x00\x00\x00\x04"
        )
        with self.assertRaises(FdtParseError):
            parse_dtb_bytes(missing_end)


if __name__ == "__main__":
    unittest.main()
