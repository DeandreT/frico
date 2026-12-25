# SPDX-License-Identifier: MIT
"""Bounded offline tests for cpp + dtc DTB compilation (build-dtb)."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import shutil
import tempfile
import unittest

from frico_board.cli import main as cli_main
from frico_board.dtb_build import DtbBuildError, build_dtb_offline

MOCK_TREE = Path(__file__).resolve().parent / "fixtures" / "mock_tree"
HAS_TOOLS = bool(
    shutil.which("dtc")
    and (shutil.which("cpp") or shutil.which("gcc") or shutil.which("clang"))
)


class TestOfflineDtbBuild(unittest.TestCase):
    @unittest.skipUnless(
        HAS_TOOLS, "cpp/gcc and dtc binaries required for offline build-dtb tests"
    )
    def test_build_dtb_offline_with_includes_and_macro_expansion(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-build-dtb-test-") as tmpdir:
            out_dtb = Path(tmpdir) / "sm8250-pico4-phoenix.dtb"
            res = build_dtb_offline(output_dtb=out_dtb, kernel_tree=MOCK_TREE)

            self.assertTrue(out_dtb.is_file())
            self.assertGreater(res.dtb_size_bytes, 64)
            self.assertEqual(len(res.dtb_sha256), 64)
            self.assertEqual(res.dtc_warnings, [])
            doc = res.parsed_document
            self.assertIsNotNone(doc)
            assert doc is not None
            self.assertEqual(doc.source_kind, "dtb")
            self.assertEqual(doc.fdt_version, 17)
            self.assertEqual(doc.root_compatibles, ["pico,phoenix", "qcom,sm8250"])
            # Macro MOCK_QCOM_ID_SM8250 resolved by cpp from include/dt-bindings/arm/mock_ids.h
            self.assertEqual(doc.qcom_msm_id, [(356, 0x20001)])
            # .dtsi override took effect: adsp_mem expanded from 0x1d00000 to 0x2800000
            adsp = [r for r in doc.reserved_regions if r.base == 0x8A100000]
            self.assertEqual(len(adsp), 1)
            self.assertEqual(adsp[0].size, 0x2800000)
            # Compiled without -@ so explicit /__symbols__ DTBO sink is preserved untouched
            self.assertEqual(doc.symbols, {"tlmm": "/pico4-dtbo-sink/tlmm"})

    @unittest.skipUnless(
        HAS_TOOLS, "cpp/gcc and dtc binaries required for offline build-dtb tests"
    )
    def test_cli_build_dtb_with_audit_json(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-build-dtb-cli-") as tmpdir:
            out_dtb = Path(tmpdir) / "mock.dtb"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(
                    [
                        "build-dtb",
                        "--kernel-tree",
                        str(MOCK_TREE),
                        "--output",
                        str(out_dtb),
                        "--audit",
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual(
                payload["build"]["parsed_fdt_summary"]["qcom_msm_id"],
                [[356, "0x20001"]],
            )
            self.assertEqual(
                payload["audit"]["evidence_levels"]["devicetree"]["kind"],
                "compiled-fdt-binary",
            )
            self.assertEqual(
                payload["build"]["tested_upstream_reference"]["commit"],
                "dc26a086d9744a3fbc6f0adedd0927ea4422a67f",
            )

    def test_build_dtb_rejects_missing_inputs(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-build-dtb-err-") as tmpdir:
            out_dtb = Path(tmpdir) / "out.dtb"
            with self.assertRaises(DtbBuildError):
                build_dtb_offline(
                    output_dtb=out_dtb, kernel_tree=Path("/nonexistent/tree")
                )
            err = io.StringIO()
            with redirect_stderr(err):
                rc = cli_main(
                    [
                        "build-dtb",
                        "--kernel-tree",
                        "/nonexistent/tree",
                        "-o",
                        str(out_dtb),
                    ]
                )
            self.assertEqual(rc, 2)
            self.assertIn("error:", err.getvalue())


if __name__ == "__main__":
    unittest.main()
