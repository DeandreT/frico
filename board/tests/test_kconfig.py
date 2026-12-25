# SPDX-License-Identifier: MIT
"""Tests for Linux .config parsing, evidence classification, and fragment merging."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from frico_board.kconfig import load_kconfig, merge_kconfigs, parse_kconfig_text

BOARD_CONFIGS = Path(__file__).resolve().parent.parent / "configs"


class TestKconfigParsingAndMerge(unittest.TestCase):
    def test_parse_resolved_dotconfig_vs_fragment_request(self) -> None:
        resolved_text = """
        # Linux/arm64 7.2.0 Kernel Configuration
        CONFIG_CC_IS_GCC=y
        CONFIG_ARM64=y
        CONFIG_VIDEO_QCOM_IRIS=y
        # CONFIG_ATH11K is not set
        CONFIG_LOCALVERSION="-deckard"
        """
        cfg = parse_kconfig_text(resolved_text, source="sample.config")
        self.assertEqual(cfg.evidence_kind, "resolved-dotconfig")
        self.assertEqual(cfg.arch, "arm64")
        self.assertEqual(cfg.kernel_version, "7.2.0")
        self.assertEqual(cfg.version_tuple(), (7, 2))
        self.assertTrue(cfg.is_builtin("CONFIG_VIDEO_QCOM_IRIS"))
        self.assertTrue(cfg.is_explicitly_disabled("CONFIG_ATH11K"))
        self.assertFalse(cfg.is_enabled("CONFIG_ATH11K"))
        self.assertEqual(cfg.get("CONFIG_LOCALVERSION"), '"-deckard"')

        frag = parse_kconfig_text("CONFIG_RUST=y\n", source="only-rust.fragment")
        self.assertEqual(frag.evidence_kind, "kconfig-fragment-request")

    def test_merge_fragments_marks_unresolved_request_and_tracks_overrides(
        self,
    ) -> None:
        base_text = """
        # Linux/arm64 7.2.0 Kernel Configuration
        CONFIG_CC_IS_GCC=y
        CONFIG_ARM64=y
        CONFIG_HAVE_RUST=y
        CONFIG_RUSTC_SUPPORTS_ARM64=y
        CONFIG_VIDEO_QCOM_IRIS=y
        CONFIG_RDS=y
        CONFIG_LTO_CLANG_THIN=y
        # CONFIG_ATH11K is not set
        """
        with tempfile.TemporaryDirectory(prefix="frico-board-kcfg-") as tmpdir:
            base = Path(tmpdir) / "gabe_base.config"
            base.write_text(base_text, encoding="utf-8")

            merged = merge_kconfigs(
                [
                    base,
                    BOARD_CONFIGS / "pico4-sm8250-base.fragment",
                    BOARD_CONFIGS / "pico4-community-drivers.fragment",
                    BOARD_CONFIGS / "pico4-rust-kernel.fragment",
                ]
            )
            self.assertEqual(merged.evidence_kind, "merged-unresolved-request")
            self.assertTrue(merged.is_builtin("CONFIG_PINCTRL_SM8250"))
            self.assertTrue(merged.is_builtin("CONFIG_ATH11K_PCI"))
            self.assertTrue(merged.is_builtin("CONFIG_VIDEO_QCOM_VENUS"))
            self.assertTrue(merged.is_builtin("CONFIG_DRM_PANEL_PICO4_LS026B3SA"))
            self.assertTrue(merged.is_explicitly_disabled("CONFIG_VIDEO_QCOM_IRIS"))
            self.assertTrue(merged.is_explicitly_disabled("CONFIG_RDS"))
            self.assertTrue(merged.is_builtin("CONFIG_RUST"))
            self.assertTrue(merged.is_explicitly_disabled("CONFIG_LTO_CLANG_THIN"))

            overridden_syms = {o.symbol for o in merged.overrides}
            self.assertIn("CONFIG_VIDEO_QCOM_IRIS", overridden_syms)
            self.assertIn("CONFIG_RDS", overridden_syms)
            self.assertIn("CONFIG_LTO_CLANG_THIN", overridden_syms)

            serialized = merged.format_kconfig()
            reparsed = parse_kconfig_text(serialized, source="reparsed")
            self.assertEqual(reparsed.get("CONFIG_VIDEO_QCOM_VENUS"), "y")
            self.assertTrue(reparsed.is_explicitly_disabled("CONFIG_VIDEO_QCOM_IRIS"))

    def test_repo_fragments_load_cleanly_as_requests(self) -> None:
        sm8250 = load_kconfig(BOARD_CONFIGS / "pico4-sm8250-base.fragment")
        community = load_kconfig(BOARD_CONFIGS / "pico4-community-drivers.fragment")
        rust = load_kconfig(BOARD_CONFIGS / "pico4-rust-kernel.fragment")
        self.assertEqual(sm8250.evidence_kind, "kconfig-fragment-request")
        self.assertEqual(community.evidence_kind, "kconfig-fragment-request")
        self.assertEqual(rust.evidence_kind, "kconfig-fragment-request")
        self.assertTrue(sm8250.is_builtin("CONFIG_DRM_MSM"))
        self.assertTrue(sm8250.is_builtin("CONFIG_SND_SOC_SM8250"))
        self.assertTrue(community.is_builtin("CONFIG_BATTERY_PICO4_PM8150B"))
        self.assertTrue(rust.is_builtin("CONFIG_RUST"))


if __name__ == "__main__":
    unittest.main()
