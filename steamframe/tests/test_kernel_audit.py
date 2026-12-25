# SPDX-License-Identifier: MIT
"""Unit tests for Linux kernel .config prerequisite auditor."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from frico_steamframe.kernel_audit import KernelAuditError, audit_kernel_config

STOCK_PICO4_419_CONFIG = """\
#
# Automatically generated file; DO NOT EDIT.
# Linux/arm64 4.19.81 Kernel Configuration
#
CONFIG_ARM64=y
# CONFIG_CPU_BIG_ENDIAN is not set
CONFIG_ARM64_4K_PAGES=y
CONFIG_ARCH_QCOM=y
CONFIG_QCOM_RPMH=y
CONFIG_QCOM_Q6V5_PAS=y
CONFIG_CGROUPS=y
# CONFIG_CGROUP_BPF is not set
# CONFIG_BPF_SYSCALL is not set
CONFIG_NAMESPACES=y
# CONFIG_USER_NS is not set
CONFIG_OVERLAY_FS=y
CONFIG_SECCOMP=y
CONFIG_ANDROID_BINDER_IPC=y
# CONFIG_ANDROID_BINDERFS is not set
CONFIG_DRM=y
# CONFIG_DRM_MSM is not set
# CONFIG_DRM_MSM_DSI is not set
CONFIG_QCOM_KGSL=y
CONFIG_SYNC_FILE=y
CONFIG_ZRAM=y
CONFIG_ZSMALLOC=y
# CONFIG_RUST is not set
"""

CANDIDATE_MAINLINE_618_SM8250_CONFIG = """\
#
# Linux/arm64 6.18.0 Kernel Configuration
#
CONFIG_ARM64=y
# CONFIG_CPU_BIG_ENDIAN is not set
CONFIG_ARM64_4K_PAGES=y
CONFIG_ARCH_QCOM=y
CONFIG_QCOM_RPMH=y
CONFIG_QCOM_Q6V5_PAS=y
CONFIG_CGROUPS=y
CONFIG_CGROUP_BPF=y
CONFIG_BPF_SYSCALL=y
CONFIG_NAMESPACES=y
CONFIG_USER_NS=y
CONFIG_OVERLAY_FS=m
CONFIG_SECCOMP=y
CONFIG_ANDROID_BINDER_IPC=y
CONFIG_ANDROID_BINDERFS=y
CONFIG_DRM=y
CONFIG_DRM_MSM=y
CONFIG_DRM_MSM_DSI=y
CONFIG_SYNC_FILE=y
CONFIG_ZRAM=m
CONFIG_ZSMALLOC=y
CONFIG_RUST=y
"""


class TestKernelAudit(unittest.TestCase):
    def test_stock_419_kernel_fails_versioned_and_subsystem_gates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "pico4_stock.config"
            p.write_text(STOCK_PICO4_419_CONFIG, encoding="utf-8")
            rep = audit_kernel_config(p)

        self.assertEqual(rep.detected_arch, "arm64")
        self.assertEqual(rep.detected_version, "4.19.81")
        self.assertFalse(rep.userspace_prereqs_met)
        self.assertFalse(rep.boot_ready)

        by_id = {c.id: c for c in rep.checks}
        self.assertEqual(by_id["kernel_version_baseline"].status, "fail")
        self.assertIn("v258+", by_id["kernel_version_baseline"].detail)
        self.assertIn("v257", by_id["kernel_version_baseline"].detail)
        self.assertEqual(by_id["containers_cgroups_namespaces"].status, "fail")
        self.assertEqual(by_id["lepton_binderfs"].status, "fail")
        self.assertEqual(by_id["graphics_drm_msm_turnip"].status, "fail")
        self.assertIn("KGSL", by_id["graphics_drm_msm_turnip"].detail)

    def test_54_kernel_warns_accurately_between_v257_v258_and_v262(self) -> None:
        cfg54 = CANDIDATE_MAINLINE_618_SM8250_CONFIG.replace("6.18.0", "5.4.120")
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "k54.config"
            p.write_text(cfg54, encoding="utf-8")
            rep = audit_kernel_config(p)

        by_id = {c.id: c for c in rep.checks}
        self.assertEqual(by_id["kernel_version_baseline"].status, "warn")
        self.assertIn("v257", by_id["kernel_version_baseline"].detail)
        self.assertIn("5.10", by_id["kernel_version_baseline"].detail)

    def test_candidate_mainline_sm8250_config_meets_userspace_prereqs_but_not_boot_ready(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "sm8250_mainline.config"
            p.write_text(CANDIDATE_MAINLINE_618_SM8250_CONFIG, encoding="utf-8")
            rep = audit_kernel_config(p)

        self.assertTrue(rep.userspace_prereqs_met)
        self.assertEqual(rep.hard_failures, 0)
        self.assertEqual(rep.warnings, 0)
        self.assertFalse(rep.boot_ready)
        self.assertGreaterEqual(len(rep.remaining_hard_blockers), 4)

    def test_16k_pages_and_x86_kernel_rejected(self) -> None:
        bad_16k = CANDIDATE_MAINLINE_618_SM8250_CONFIG.replace(
            "CONFIG_ARM64_4K_PAGES=y", "CONFIG_ARM64_16K_PAGES=y"
        )
        bad_x86 = "# Linux/x86 6.18.0 Kernel Configuration\nCONFIG_X86_64=y\nCONFIG_CGROUPS=y\n"
        with tempfile.TemporaryDirectory() as td:
            p1 = Path(td) / "bad16k.config"
            p2 = Path(td) / "badx86.config"
            p1.write_text(bad_16k, encoding="utf-8")
            p2.write_text(bad_x86, encoding="utf-8")
            rep1 = audit_kernel_config(p1)
            rep2 = audit_kernel_config(p2)

        self.assertEqual(
            {c.id: c for c in rep1.checks}["arm64_4k_pages"].status, "fail"
        )
        self.assertEqual({c.id: c for c in rep2.checks}["arch_arm64_le"].status, "fail")

    def test_non_config_and_directory_raise_cleanly_without_traceback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "junk.txt"
            p.write_text("hello world\nno config lines here\n", encoding="utf-8")
            with self.assertRaises(KernelAuditError):
                audit_kernel_config(p)
            with self.assertRaises(KernelAuditError):
                audit_kernel_config(Path(td))


if __name__ == "__main__":
    unittest.main()
