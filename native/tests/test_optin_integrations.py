# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline synthetic tests for Issue #5 opt-in native overlay integrations.

Covers disabled-by-default invariance and positive/negative gates for:
  - ``--include-standalone-session`` (guarded Monado+Basalt + pico4-power/thermal)
  - ``--include-wifi`` (separate MIT NetworkManager iwd backend drop-in, stock preserved)
  - ``--include-audio`` (scoped SPA_PLUGIN_DIR ALSA override, stock libspa-alsa preserved)
  - CPU Lavapipe / mock OpenXR exclusion and verification-before-compare
"""

from __future__ import annotations

from contextlib import redirect_stderr
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import tempfile
import unittest
from unittest import mock

from fixtures import (
    build_complete_integration_kernel_dir,
    build_full_integration_target_pkg_dir,
    make_minimal_elf64,
    populate_full_pico4_runtime_base,
)
from frico_native import (
    BundleBuildError,
    BundleVerifyError,
    build_native_bundle,
    compare_base_rootfs,
    compare_bundle_to_base,
    verify_native_bundle,
)
from frico_native import builder as native_builder
from frico_native._imports import import_frico_system, import_system_audio
from frico_native.cli import main as cli_main


def _require_dtc() -> None:
    if shutil.which("dtc") is None:
        raise unittest.SkipTest("dtc not available in PATH")


def _require_e2fsprogs() -> None:
    for tool in ("mke2fs", "e2fsck", "debugfs"):
        if not (Path("/usr/bin") / tool).is_file() and shutil.which(tool) is None:
            raise unittest.SkipTest(f"Required e2fsprogs tool {tool!r} unavailable")


class TestOptInNativeIntegrations(unittest.TestCase):
    def test_default_build_invariance_and_separate_optin_overlays_preserve_target_hash(
        self,
    ) -> None:
        _require_dtc()
        with tempfile.TemporaryDirectory(prefix="frico-nat-inv-") as td:
            root = Path(td)
            kdir, pdir = root / "kernel", root / "pkgs"
            kpin = build_complete_integration_kernel_dir(kdir)
            selections, sums_path, sums_sha, _ = build_full_integration_target_pkg_dir(
                pdir
            )
            base_dir, _ = populate_full_pico4_runtime_base(root / "base")

            out_def = root / "bundle-default"
            man_def = build_native_bundle(
                kernel_dir=kdir,
                pkg_dir=pdir,
                out_dir=out_def,
                sha256sums_path=sums_path,
                work_dir=root / "work",
                kernel_pin_spec=kpin,
                target_selections_override=selections,
                expected_sha256sums_sha256=sums_sha,
            )
            self.assertFalse(man_def["target"]["include_standalone_session"])
            self.assertIsNone(man_def["standalone_session"])
            self.assertIsNone(man_def["manager_profile"])
            self.assertIsNone(man_def["wifi_overlay"])
            self.assertIsNone(man_def["audio_overlay"])
            self.assertFalse((out_def / "wifi-overlay").exists())
            self.assertFalse((out_def / "audio-overlay").exists())
            self.assertFalse(
                (
                    out_def / "target/overlay/usr/libexec/frico/pico4-monado-standalone"
                ).exists()
            )
            self.assertFalse(
                (
                    out_def
                    / "target/overlay/usr/lib/systemd/user/frico-pico4-monado.service"
                ).exists()
            )
            self.assertEqual(
                set(man_def["reports"].keys()),
                {
                    "board_audit",
                    "kernel_audit",
                    "steamos_manager_dtb_match",
                    "target_verify",
                },
            )
            ver_def = verify_native_bundle(out_def, kernel_pin_spec=kpin)
            self.assertTrue(ver_def["verified"], ver_def["errors"])

            # Separate opt-ins (--include-manager-profile --include-wifi --include-audio) keep target/ hash IDENTICAL!
            out_sep = root / "bundle-separate-optins"
            man_sep = build_native_bundle(
                kernel_dir=kdir,
                pkg_dir=pdir,
                out_dir=out_sep,
                sha256sums_path=sums_path,
                work_dir=root / "work",
                base_dir=base_dir,
                include_manager_profile=True,
                include_wifi=True,
                include_audio=True,
                kernel_pin_spec=kpin,
                target_selections_override=selections,
                expected_sha256sums_sha256=sums_sha,
                verify_integration_pins=False,
            )
            self.assertEqual(
                man_def["target"]["overlay_tree_sha256"],
                man_sep["target"]["overlay_tree_sha256"],
            )
            self.assertEqual(
                man_def["target"]["staged_entry_count"],
                man_sep["target"]["staged_entry_count"],
            )
            self.assertEqual(
                (
                    out_def
                    / "target/overlay/usr/share/frico/pico4-target-manifest.json"
                ).read_bytes(),
                (
                    out_sep
                    / "target/overlay/usr/share/frico/pico4-target-manifest.json"
                ).read_bytes(),
            )
            # Stray unrecorded wifi-overlay/ or audio-overlay/ or top-level file rejected by verify
            (out_def / "wifi-overlay").mkdir()
            (out_def / "audio-overlay").mkdir()
            (out_def / "stray.txt").write_text("bad\n", encoding="utf-8")
            ver_stray = verify_native_bundle(out_def, kernel_pin_spec=kpin)
            self.assertFalse(ver_stray["verified"])
            for expected in (
                "Unexpected wifi-overlay/",
                "Unexpected audio-overlay/",
                "Unexpected top-level entry",
            ):
                self.assertTrue(
                    any(expected in e for e in ver_stray["errors"]), ver_stray["errors"]
                )

    def test_optin_standalone_session_positive_and_negative_gates(self) -> None:
        _require_dtc()
        with tempfile.TemporaryDirectory(prefix="frico-nat-ss-") as td:
            root = Path(td)
            kdir, pdir = root / "kernel", root / "pkgs"
            kpin = build_complete_integration_kernel_dir(kdir)
            selections, sums_path, sums_sha, _ = build_full_integration_target_pkg_dir(
                pdir
            )

            # 1. Positive standalone build without --base-dir (disabled by default, honest limits)
            out_nobase = root / "bundle-ss-nobase"
            man = build_native_bundle(
                kernel_dir=kdir,
                pkg_dir=pdir,
                out_dir=out_nobase,
                sha256sums_path=sums_path,
                work_dir=root / "work",
                include_standalone_session=True,
                kernel_pin_spec=kpin,
                target_selections_override=selections,
                expected_sha256sums_sha256=sums_sha,
                verify_integration_pins=False,
            )
            ss = man["standalone_session"]
            self.assertIsNotNone(ss)
            self.assertTrue(man["target"]["include_standalone_session"])
            self.assertFalse(ss["enabled_by_default"])
            self.assertFalse(ss["services_activated"])
            self.assertFalse(ss["session_launch_ready"])
            self.assertFalse(ss["real_hardware_safety_verified"])
            self.assertFalse(ss["base_prerequisites_verified"])
            helper = (
                out_nobase / "target/overlay/usr/libexec/frico/pico4-monado-standalone"
            )
            unit = (
                out_nobase
                / "target/overlay/usr/lib/systemd/user/frico-pico4-monado.service"
            )
            self.assertEqual(stat.S_IMODE(helper.stat().st_mode), 0o755)
            self.assertEqual(stat.S_IMODE(unit.stat().st_mode), 0o644)
            unit_sections = [
                line.strip()
                for line in unit.read_text(encoding="utf-8").splitlines()
                if line.strip().startswith("[")
            ]
            self.assertEqual(unit_sections, ["[Unit]", "[Service]"])
            self.assertIn("power_prereqs", man["reports"])
            # Privileged pico4-power units & 50-pico4-power-key.conf must stay omitted
            self.assertFalse(
                (
                    out_nobase
                    / "target/overlay/usr/lib/systemd/system/pico4-fan.service"
                ).exists()
            )
            self.assertFalse(
                (
                    out_nobase
                    / "target/overlay/usr/lib/systemd/logind.conf.d/50-pico4-power-key.conf"
                ).exists()
            )
            ver = verify_native_bundle(
                out_nobase, kernel_pin_spec=kpin, verify_integration_pins=False
            )
            self.assertTrue(ver["verified"], ver["errors"])
            self.assertTrue(ver["standalone_session_verified"])

            # 2. Positive with Turnip+OpenXR+Basalt (0644 ordinary shared libs) + executable env/systemctl + python3->python3.13
            base_full, _ = populate_full_pico4_runtime_base(
                root / "base-ss-ok", python3_symlink=True, shared_lib_mode=0o644
            )
            out_ok = root / "bundle-ss-ok"
            man_ok = build_native_bundle(
                kernel_dir=kdir,
                pkg_dir=pdir,
                out_dir=out_ok,
                sha256sums_path=sums_path,
                work_dir=root / "work",
                base_dir=base_full,
                include_standalone_session=True,
                kernel_pin_spec=kpin,
                target_selections_override=selections,
                expected_sha256sums_sha256=sums_sha,
                verify_integration_pins=False,
            )
            self.assertTrue(man_ok["standalone_session"]["base_prerequisites_verified"])
            pwr_doc = json.loads(
                (out_ok / "reports/power-prereqs.json").read_text(encoding="utf-8")
            )
            self.assertTrue(
                pwr_doc["base_standalone_session_check"]["python3_runtime_present"]
            )
            self.assertTrue(
                pwr_doc["base_standalone_session_check"]["env_runtime_present"]
            )
            self.assertTrue(
                pwr_doc["base_standalone_session_check"]["systemctl_runtime_present"]
            )
            bc_doc = json.loads(
                (out_ok / "reports/base-comparison.json").read_text(encoding="utf-8")
            )
            self.assertEqual(
                bc_doc["runtime_prerequisites"]["runtime_components"][
                    "python3_runtime"
                ]["resolved_path"],
                "/usr/bin/python3.13",
            )

            # 2b. Negative: missing or non-executable python3 / env / systemctl -> hard-blocked with --base-dir
            for case_name, mutator, expected_substr in (
                (
                    "missing-python3",
                    lambda b: (
                        (b / "usr/bin/python3").unlink(),
                        (b / "usr/bin/python3.13").unlink(),
                    ),
                    "/usr/bin/python3",
                ),
                (
                    "chmod-0644-python3",
                    lambda b: os.chmod(b / "usr/bin/python3.13", 0o644),
                    "not_executable:mode_0644",
                ),
                (
                    "chmod-0700-python3",
                    lambda b: os.chmod(b / "usr/bin/python3.13", 0o700),
                    "not_executable_for_unprivileged_user:mode_0700",
                ),
                (
                    "escaping-python3-symlink",
                    lambda b: (
                        (b / "usr/bin/python3").unlink(),
                        os.symlink(
                            "../../../../usr/bin/python3", b / "usr/bin/python3"
                        ),
                    ),
                    "/usr/bin/python3",
                ),
                (
                    "missing-env",
                    lambda b: (b / "usr/bin/env").unlink(),
                    "/usr/bin/env",
                ),
                (
                    "chmod-0644-env",
                    lambda b: os.chmod(b / "usr/bin/env", 0o644),
                    "not_executable:mode_0644",
                ),
                (
                    "chmod-0644-systemctl",
                    lambda b: os.chmod(b / "usr/bin/systemctl", 0o644),
                    "not_executable:mode_0644",
                ),
            ):
                with self.subTest(standalone_exec_case=case_name):
                    b_bad, _ = populate_full_pico4_runtime_base(
                        root / f"base-ss-{case_name}"
                    )
                    mutator(b_bad)
                    with self.assertRaises(BundleBuildError) as ctx:
                        build_native_bundle(
                            kernel_dir=kdir,
                            pkg_dir=pdir,
                            out_dir=root / f"out-ss-{case_name}",
                            sha256sums_path=sums_path,
                            base_dir=b_bad,
                            include_standalone_session=True,
                            kernel_pin_spec=kpin,
                            target_selections_override=selections,
                            expected_sha256sums_sha256=sums_sha,
                            verify_integration_pins=False,
                        )
                    self.assertIn(expected_substr, str(ctx.exception))
                    self.assertFalse((root / f"out-ss-{case_name}").exists())
                    cmp_bad = compare_bundle_to_base(
                        out_nobase,
                        b_bad,
                        kernel_pin_spec=kpin,
                        verify_integration_pins=False,
                    )
                    self.assertFalse(
                        cmp_bad["merge_plan"][
                            "suitable_for_frico_system_with_explicit_replace"
                        ]
                    )
                    if case_name == "escaping-python3-symlink":
                        self.assertTrue(
                            any(
                                "escaping symlink" in b
                                for b in cmp_bad["merge_plan"]["hard_blockers"]
                            ),
                            cmp_bad["merge_plan"]["hard_blockers"],
                        )

            # 3. Negative: DTB missing battery JEITA properties -> refused before creating output
            kdir_no_jeita = root / "k-no-jeita"
            kpin_no_jeita = build_complete_integration_kernel_dir(
                kdir_no_jeita, drop_jeita=True
            )
            with self.assertRaises(BundleBuildError) as ctx:
                build_native_bundle(
                    kernel_dir=kdir_no_jeita,
                    pkg_dir=pdir,
                    out_dir=root / "out-no-jeita",
                    sha256sums_path=sums_path,
                    include_standalone_session=True,
                    kernel_pin_spec=kpin_no_jeita,
                    target_selections_override=selections,
                    expected_sha256sums_sha256=sums_sha,
                    verify_integration_pins=False,
                )
            self.assertIn("JEITA", str(ctx.exception))
            self.assertFalse((root / "out-no-jeita").exists())

            # 4. Negative: missing pico4-power package -> refused cleanly
            pdir_no_pwr = root / "pkgs-no-pwr"
            sel_np, sums_np, sums_np_sha, _ = build_full_integration_target_pkg_dir(
                pdir_no_pwr, include_power=False
            )
            with self.assertRaises(BundleBuildError):
                build_native_bundle(
                    kernel_dir=kdir,
                    pkg_dir=pdir_no_pwr,
                    out_dir=root / "out-no-pwr",
                    sha256sums_path=sums_np,
                    include_standalone_session=True,
                    kernel_pin_spec=kpin,
                    target_selections_override=sel_np,
                    expected_sha256sums_sha256=sums_np_sha,
                    verify_integration_pins=False,
                )
            self.assertFalse((root / "out-no-pwr").exists())

            # 5. Negative: base missing Turnip ICD or Basalt libs -> refused on build AND hard-blocked in compare-base
            base_no_turnip, _ = populate_full_pico4_runtime_base(
                root / "base-noturnip", include_turnip=False
            )
            with self.assertRaises(BundleBuildError) as ctx:
                build_native_bundle(
                    kernel_dir=kdir,
                    pkg_dir=pdir,
                    out_dir=root / "out-noturnip",
                    sha256sums_path=sums_path,
                    base_dir=base_no_turnip,
                    include_standalone_session=True,
                    kernel_pin_spec=kpin,
                    target_selections_override=selections,
                    expected_sha256sums_sha256=sums_sha,
                    verify_integration_pins=False,
                )
            self.assertIn("Turnip", str(ctx.exception))
            cmp_noturnip = compare_bundle_to_base(
                out_nobase,
                base_no_turnip,
                kernel_pin_spec=kpin,
                verify_integration_pins=False,
            )
            self.assertFalse(
                cmp_noturnip["merge_plan"][
                    "suitable_for_frico_system_with_explicit_replace"
                ]
            )

            # 6. Negative: pre-enabled frico-pico4-monado.service symlink OR unsafe 50-pico4-power-key.conf in base
            base_pre, _ = populate_full_pico4_runtime_base(root / "base-preenabled")
            wants = base_pre / "etc/systemd/user/default.target.wants"
            wants.mkdir(parents=True)
            os.symlink(
                "/usr/lib/systemd/user/frico-pico4-monado.service",
                wants / "frico-pico4-monado.service",
            )
            with self.assertRaises(BundleBuildError) as ctx:
                build_native_bundle(
                    kernel_dir=kdir,
                    pkg_dir=pdir,
                    out_dir=root / "out-preenabled",
                    sha256sums_path=sums_path,
                    base_dir=base_pre,
                    include_standalone_session=True,
                    kernel_pin_spec=kpin,
                    target_selections_override=selections,
                    expected_sha256sums_sha256=sums_sha,
                    verify_integration_pins=False,
                )
            self.assertIn("pre-enabled", str(ctx.exception))

            base_pkey, _ = populate_full_pico4_runtime_base(root / "base-pkey")
            pk_conf = (
                base_pkey / "usr/lib/systemd/logind.conf.d/50-pico4-power-key.conf"
            )
            pk_conf.parent.mkdir(parents=True, exist_ok=True)
            pk_conf.write_text("[Login]\nHandlePowerKey=ignore\n", encoding="utf-8")
            with self.assertRaises(BundleBuildError) as ctx:
                build_native_bundle(
                    kernel_dir=kdir,
                    pkg_dir=pdir,
                    out_dir=root / "out-pkey",
                    sha256sums_path=sums_path,
                    base_dir=base_pkey,
                    include_standalone_session=True,
                    kernel_pin_spec=kpin,
                    target_selections_override=selections,
                    expected_sha256sums_sha256=sums_sha,
                    verify_integration_pins=False,
                )
            self.assertIn("50-pico4-power-key.conf", str(ctx.exception))

            # 7. Tampering manifest standalone_session.enabled_by_default=True rejected before compare
            man_path = out_nobase / "manifest.json"
            orig_man = man_path.read_bytes()
            tampered = json.loads(orig_man)
            tampered["standalone_session"]["enabled_by_default"] = True
            man_path.write_text(json.dumps(tampered), encoding="utf-8")
            try:
                with mock.patch.object(
                    native_builder, "compare_base_rootfs"
                ) as cmp_spy:
                    with self.assertRaises(BundleVerifyError):
                        compare_bundle_to_base(
                            out_nobase,
                            base_full,
                            kernel_pin_spec=kpin,
                            verify_integration_pins=False,
                        )
                    cmp_spy.assert_not_called()
            finally:
                man_path.write_bytes(orig_man)

    def test_optin_wifi_positive_umask077_stock_preservation_and_negative_gates(
        self,
    ) -> None:
        _require_dtc()
        with tempfile.TemporaryDirectory(prefix="frico-nat-wifi-") as td:
            root = Path(td)
            kdir, pdir = root / "kernel", root / "pkgs"
            kpin = build_complete_integration_kernel_dir(kdir)
            selections, sums_path, sums_sha, _ = build_full_integration_target_pkg_dir(
                pdir
            )
            base_dir, _ = populate_full_pico4_runtime_base(root / "base")
            stock_nm = (
                base_dir / "usr/lib/NetworkManager/conf.d/10-steamos-defaults.conf"
            )
            stock_nm_sha = hashlib.sha256(stock_nm.read_bytes()).hexdigest()

            # 1. Positive under umask 077: outer 0700, overlay/subdirs 0755, dropin 0644, stock untouched
            out_wifi = root / "bundle-wifi"
            prev_umask = os.umask(0o077)
            try:
                man = build_native_bundle(
                    kernel_dir=kdir,
                    pkg_dir=pdir,
                    out_dir=out_wifi,
                    sha256sums_path=sums_path,
                    work_dir=root / "work",
                    base_dir=base_dir,
                    include_wifi=True,
                    kernel_pin_spec=kpin,
                    target_selections_override=selections,
                    expected_sha256sums_sha256=sums_sha,
                    verify_integration_pins=False,
                )
            finally:
                os.umask(prev_umask)

            wf = man["wifi_overlay"]
            self.assertIsNotNone(wf)
            self.assertTrue(wf["non_destructive"])
            self.assertEqual(wf["stock_files_replaced"], [])
            self.assertFalse(wf["wifi_activated"])
            self.assertFalse(wf["auto_connect_enabled"])
            self.assertFalse(wf["services_activated"])
            self.assertTrue(wf["base_prerequisites_verified"])
            self.assertEqual(
                hashlib.sha256(stock_nm.read_bytes()).hexdigest(), stock_nm_sha
            )

            wifi_dir = out_wifi / "wifi-overlay"
            dropin_file = (
                wifi_dir
                / "overlay/etc/NetworkManager/conf.d/45-frico-pico4-wifi-backend.conf"
            )
            self.assertEqual(stat.S_IMODE(wifi_dir.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(dropin_file.stat().st_mode), 0o644)
            for parent in dropin_file.parents:
                if parent == wifi_dir:
                    break
                self.assertEqual(stat.S_IMODE(parent.stat().st_mode), 0o755, parent)

            ver = verify_native_bundle(
                out_wifi, kernel_pin_spec=kpin, verify_integration_pins=False
            )
            self.assertTrue(ver["verified"], ver["errors"])
            self.assertTrue(ver["wifi_overlay_verified"])

            # 2. Negative: DTB missing QCA6390 BT node -> refused before output created
            kdir_nobt = root / "k-nobt"
            kpin_nobt = build_complete_integration_kernel_dir(
                kdir_nobt, drop_qca_bt=True
            )
            with self.assertRaises(BundleBuildError) as ctx:
                build_native_bundle(
                    kernel_dir=kdir_nobt,
                    pkg_dir=pdir,
                    out_dir=root / "out-nobt",
                    sha256sums_path=sums_path,
                    include_wifi=True,
                    kernel_pin_spec=kpin_nobt,
                    target_selections_override=selections,
                    expected_sha256sums_sha256=sums_sha,
                    verify_integration_pins=False,
                )
            self.assertIn("qcom,qca6390-bt", str(ctx.exception))
            self.assertFalse((root / "out-nobt").exists())

            # 3. Negative: target missing pico4-base Wi-Fi files -> refused cleanly
            pdir_nowifi = root / "pkgs-nowifi"
            sel_nw, sums_nw, sums_nw_sha, _ = build_full_integration_target_pkg_dir(
                pdir_nowifi, include_wifi_files=False
            )
            with self.assertRaises(BundleBuildError) as ctx:
                build_native_bundle(
                    kernel_dir=kdir,
                    pkg_dir=pdir_nowifi,
                    out_dir=root / "out-nowifi-target",
                    sha256sums_path=sums_nw,
                    include_wifi=True,
                    kernel_pin_spec=kpin,
                    target_selections_override=sel_nw,
                    expected_sha256sums_sha256=sums_nw_sha,
                    verify_integration_pins=False,
                )
            self.assertIn("50-pico4-wifi", str(ctx.exception))

            # 4. Negative: base has ONLY iwctl client (no /usr/lib/iwd/iwd daemon) -> refused!
            base_iwctl, _ = populate_full_pico4_runtime_base(
                root / "base-iwctl", include_nm_iwd=False
            )
            nm_p = base_iwctl / "usr/bin/NetworkManager"
            nm_p.write_bytes(make_minimal_elf64(extra=b"NM"))
            os.chmod(nm_p, 0o755)
            iwctl_p = base_iwctl / "usr/bin/iwctl"
            iwctl_p.write_bytes(make_minimal_elf64(extra=b"IWCTL-CLIENT"))
            os.chmod(iwctl_p, 0o755)
            with self.assertRaises(BundleBuildError) as ctx:
                build_native_bundle(
                    kernel_dir=kdir,
                    pkg_dir=pdir,
                    out_dir=root / "out-iwctl",
                    sha256sums_path=sums_path,
                    base_dir=base_iwctl,
                    include_wifi=True,
                    kernel_pin_spec=kpin,
                    target_selections_override=selections,
                    expected_sha256sums_sha256=sums_sha,
                    verify_integration_pins=False,
                )
            self.assertIn("iwd", str(ctx.exception))

            # 4b. Negative: non-executable (0644) NetworkManager or iwd daemon -> refused!
            for daemon_case, rel_bin in (
                ("nm-0644", "usr/bin/NetworkManager"),
                ("iwd-0644", "usr/lib/iwd/iwd"),
            ):
                with self.subTest(daemon_exec_case=daemon_case):
                    b_nox, _ = populate_full_pico4_runtime_base(
                        root / f"base-{daemon_case}"
                    )
                    os.chmod(b_nox / rel_bin, 0o644)
                    with self.assertRaises(BundleBuildError) as ctx:
                        build_native_bundle(
                            kernel_dir=kdir,
                            pkg_dir=pdir,
                            out_dir=root / f"out-{daemon_case}",
                            sha256sums_path=sums_path,
                            base_dir=b_nox,
                            include_wifi=True,
                            kernel_pin_spec=kpin,
                            target_selections_override=selections,
                            expected_sha256sums_sha256=sums_sha,
                            verify_integration_pins=False,
                        )
                    self.assertIn("not_executable:mode_0644", str(ctx.exception))
                    self.assertFalse((root / f"out-{daemon_case}").exists())

            # 5. Negative: base 99-valve-wifi-backend.conf overrides wifi.backend=wpa_supplicant -> refused!
            base_ovr, _ = populate_full_pico4_runtime_base(root / "base-ovr")
            ovr_conf = base_ovr / "etc/NetworkManager/conf.d/99-valve-wifi-backend.conf"
            ovr_conf.parent.mkdir(parents=True, exist_ok=True)
            ovr_conf.write_text(
                "[device]\nwifi.backend=wpa_supplicant\n", encoding="utf-8"
            )
            with self.assertRaises(BundleBuildError) as ctx:
                build_native_bundle(
                    kernel_dir=kdir,
                    pkg_dir=pdir,
                    out_dir=root / "out-ovr",
                    sha256sums_path=sums_path,
                    base_dir=base_ovr,
                    include_wifi=True,
                    kernel_pin_spec=kpin,
                    target_selections_override=selections,
                    expected_sha256sums_sha256=sums_sha,
                    verify_integration_pins=False,
                )
            self.assertIn("wpa_supplicant", str(ctx.exception))

            # 6. Negative: base already has conflicting 45-frico-pico4-wifi-backend.conf -> refused (stock preserved!)
            base_conf45, _ = populate_full_pico4_runtime_base(root / "base-conf45")
            c45 = (
                base_conf45
                / "etc/NetworkManager/conf.d/45-frico-pico4-wifi-backend.conf"
            )
            c45.parent.mkdir(parents=True, exist_ok=True)
            c45.write_text("[device]\nwifi.backend=wpa_supplicant\n", encoding="utf-8")
            with self.assertRaises(BundleBuildError) as ctx:
                build_native_bundle(
                    kernel_dir=kdir,
                    pkg_dir=pdir,
                    out_dir=root / "out-conf45",
                    sha256sums_path=sums_path,
                    base_dir=base_conf45,
                    include_wifi=True,
                    kernel_pin_spec=kpin,
                    target_selections_override=selections,
                    expected_sha256sums_sha256=sums_sha,
                    verify_integration_pins=False,
                )
            self.assertIn("45-frico-pico4-wifi-backend.conf", str(ctx.exception))

            # 7. Negative: base 05-early-wlan.link shadows 10-pico4-wlan.link -> refused!
            base_link, _ = populate_full_pico4_runtime_base(root / "base-link")
            l05 = base_link / "usr/lib/systemd/network/05-early-wlan.link"
            l05.write_text(
                "[Match]\nOriginalName=wlan0\n\n[Link]\nNamePolicy=path\n",
                encoding="utf-8",
            )
            with self.assertRaises(BundleBuildError) as ctx:
                build_native_bundle(
                    kernel_dir=kdir,
                    pkg_dir=pdir,
                    out_dir=root / "out-link",
                    sha256sums_path=sums_path,
                    base_dir=base_link,
                    include_wifi=True,
                    kernel_pin_spec=kpin,
                    target_selections_override=selections,
                    expected_sha256sums_sha256=sums_sha,
                    verify_integration_pins=False,
                )
            self.assertIn("05-early-wlan.link", str(ctx.exception))

            # 8. Negative: BlueZ input.conf sets UserspaceHID=false (requires unset CONFIG_BT_HIDP) -> refused!
            base_bt, _ = populate_full_pico4_runtime_base(root / "base-bt")
            (base_bt / "etc/bluetooth/input.conf").write_text(
                "[General]\nUserspaceHID=false\n", encoding="utf-8"
            )
            with self.assertRaises(BundleBuildError) as ctx:
                build_native_bundle(
                    kernel_dir=kdir,
                    pkg_dir=pdir,
                    out_dir=root / "out-bt",
                    sha256sums_path=sums_path,
                    base_dir=base_bt,
                    include_wifi=True,
                    kernel_pin_spec=kpin,
                    target_selections_override=selections,
                    expected_sha256sums_sha256=sums_sha,
                    verify_integration_pins=False,
                )
            self.assertIn("UserspaceHID=false", str(ctx.exception))

            # 9. Tampered wifi-overlay drop-in rejected by verify and compare-base before reading base
            orig_dropin = dropin_file.read_bytes()
            dropin_file.write_bytes(b"[device]\nwifi.backend=wpa_supplicant\n")
            try:
                ver_bad = verify_native_bundle(
                    out_wifi, kernel_pin_spec=kpin, verify_integration_pins=False
                )
                self.assertFalse(ver_bad["verified"])
                with mock.patch.object(
                    native_builder, "compare_base_rootfs"
                ) as cmp_spy:
                    with self.assertRaises(BundleVerifyError):
                        compare_bundle_to_base(
                            out_wifi,
                            base_dir,
                            kernel_pin_spec=kpin,
                            verify_integration_pins=False,
                        )
                    cmp_spy.assert_not_called()
            finally:
                dropin_file.write_bytes(orig_dropin)

    def test_optin_audio_positive_ext4_stock_preservation_and_negative_gates(
        self,
    ) -> None:
        _require_dtc()
        _require_e2fsprogs()
        audio_mod = import_system_audio()
        _, sys_ext4, _, _ = import_frico_system()

        with tempfile.TemporaryDirectory(prefix="frico-nat-aud-") as td:
            root = Path(td)
            kdir, pdir = root / "kernel", root / "pkgs"
            kpin = build_complete_integration_kernel_dir(kdir)
            selections, sums_path, sums_sha, patched_spa_bytes = (
                build_full_integration_target_pkg_dir(pdir)
            )
            patched_sha = hashlib.sha256(patched_spa_bytes).hexdigest()

            # 1. Negative: CLI --include-audio without --base-dir -> exit code 2
            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                rc = cli_main(
                    [
                        "build",
                        "--kernel-dir",
                        str(kdir),
                        "--pkg-dir",
                        str(pdir),
                        "--output",
                        str(root / "out-aud-nobase"),
                        "--include-audio",
                    ]
                )
            self.assertEqual(rc, 2)
            self.assertIn("--base-dir", err_buf.getvalue())

            # 2. Negative: PipeWire 1.4.9 ABI mismatch base -> refused cleanly
            b149, _ = populate_full_pico4_runtime_base(
                root / "base-pw149", pw_soname="libpipewire-0.3.so.0.1409.0"
            )
            with self.assertRaises(BundleBuildError) as ctx:
                build_native_bundle(
                    kernel_dir=kdir,
                    pkg_dir=pdir,
                    out_dir=root / "out-pw149",
                    sha256sums_path=sums_path,
                    base_dir=b149,
                    include_audio=True,
                    kernel_pin_spec=kpin,
                    target_selections_override=selections,
                    expected_sha256sums_sha256=sums_sha,
                    verify_integration_pins=False,
                )
            self.assertIn("1.4.9", str(ctx.exception))
            self.assertFalse((root / "out-pw149").exists())

            # 3. Negative: non-pristine bases (existing opt-in dir, ALPM hook, SPA_PLUGIN_DIR override, stock overwritten)
            for case_name, mutate in (
                (
                    "existing-optin-dir",
                    lambda b: (b / audio_mod.OPTIN_SPA_PLUGIN_PREFIX).mkdir(
                        parents=True
                    ),
                ),
                (
                    "alpm-hook",
                    lambda b: (
                        (b / "usr/share/libalpm/hooks").mkdir(
                            parents=True, exist_ok=True
                        ),
                        (
                            b / "usr/share/libalpm/hooks/overpressure-spa-alsa.hook"
                        ).write_text("[Trigger]\n", encoding="utf-8"),
                    ),
                ),
                (
                    "spa-plugin-dir-dropin",
                    lambda b: (
                        (b / "etc/systemd/user/pipewire.service.d").mkdir(
                            parents=True, exist_ok=True
                        ),
                        (
                            b / "etc/systemd/user/pipewire.service.d/99-custom.conf"
                        ).write_text(
                            "[Service]\nEnvironment=SPA_PLUGIN_DIR=/tmp/x\n",
                            encoding="utf-8",
                        ),
                    ),
                ),
                (
                    "stock-overwritten",
                    lambda b: (b / audio_mod.STOCK_SPA_ALSA_REL).write_bytes(
                        patched_spa_bytes
                    ),
                ),
                (
                    "missing-wireplumber-unit",
                    lambda b: (b / "usr/lib/systemd/user/wireplumber.service").unlink(),
                ),
            ):
                with self.subTest(non_pristine_case=case_name):
                    b_bad, _ = populate_full_pico4_runtime_base(
                        root / f"base-{case_name}"
                    )
                    mutate(b_bad)
                    with self.assertRaises(BundleBuildError):
                        build_native_bundle(
                            kernel_dir=kdir,
                            pkg_dir=pdir,
                            out_dir=root / f"out-{case_name}",
                            sha256sums_path=sums_path,
                            base_dir=b_bad,
                            include_audio=True,
                            kernel_pin_spec=kpin,
                            target_selections_override=selections,
                            expected_sha256sums_sha256=sums_sha,
                            verify_integration_pins=False,
                        )
                    self.assertFalse((root / f"out-{case_name}").exists())

            # 4. Negative: target missing core PICO 4 audio configs -> refused cleanly
            pdir_no_acfg = root / "pkgs-no-acfg"
            sel_na, sums_na, sums_na_sha, _ = build_full_integration_target_pkg_dir(
                pdir_no_acfg, include_audio_configs=False
            )
            b_ok_check, _ = populate_full_pico4_runtime_base(root / "base-ok-check")
            with self.assertRaises(BundleBuildError) as ctx:
                build_native_bundle(
                    kernel_dir=kdir,
                    pkg_dir=pdir_no_acfg,
                    out_dir=root / "out-no-acfg",
                    sha256sums_path=sums_na,
                    base_dir=b_ok_check,
                    include_audio=True,
                    kernel_pin_spec=kpin,
                    target_selections_override=sel_na,
                    expected_sha256sums_sha256=sums_na_sha,
                    verify_integration_pins=False,
                )
            self.assertIn("51-pico4-quantum.conf", str(ctx.exception))

            # 5. Positive + ext4 assembly under umask 077: stock SPA-ALSA untouched, ZERO /manifest.json in ext4!
            base_pristine, stock_spa_bytes = populate_full_pico4_runtime_base(
                root / "base-pristine-168", include_wireplumber_template=True
            )
            stock_sha = hashlib.sha256(stock_spa_bytes).hexdigest()
            out_aud = root / "bundle-audio-ext4"
            prev_umask = os.umask(0o077)
            try:
                man = build_native_bundle(
                    kernel_dir=kdir,
                    pkg_dir=pdir,
                    out_dir=out_aud,
                    sha256sums_path=sums_path,
                    work_dir=root / "work",
                    base_dir=base_pristine,
                    include_audio=True,
                    assemble_rootfs=True,
                    kernel_pin_spec=kpin,
                    target_selections_override=selections,
                    expected_sha256sums_sha256=sums_sha,
                    verify_integration_pins=False,
                )
            finally:
                os.umask(prev_umask)

            au = man["audio_overlay"]
            self.assertIsNotNone(au)
            self.assertEqual(au["mechanism"], "SPA_PLUGIN_DIR")
            self.assertEqual(au["required_pipewire_version"], "1.6.8")
            self.assertTrue(au["non_destructive"])
            self.assertEqual(au["stock_files_replaced"], [])
            self.assertFalse(au["services_activated"])
            self.assertFalse(au["hardware_audio_verified"])
            self.assertEqual(au["plugin_sha256"], patched_sha)
            self.assertEqual(
                len(au["staged_files"]), 4
            )  # plugin + 3 user unit drop-ins
            self.assertTrue(man["combined_rootfs"]["includes_audio_overlay"])

            # Verify base stock plugin untouched on disk
            self.assertEqual(
                hashlib.sha256(
                    (base_pristine / audio_mod.STOCK_SPA_ALSA_REL).read_bytes()
                ).hexdigest(),
                stock_sha,
            )

            # Verify ext4 entries: BOTH stock and scoped overpressure-spa-0.2 coexist, ZERO /manifest.json!
            ext4_man = json.loads(
                (out_aud / man["combined_rootfs"]["manifest_relative_path"]).read_text(
                    encoding="utf-8"
                )
            )
            entries_by_path = {e["path"]: e for e in ext4_man["entries"]}
            self.assertNotIn("/manifest.json", entries_by_path)
            self.assertEqual(
                entries_by_path[f"/{audio_mod.STOCK_SPA_ALSA_REL}"]["sha256"], stock_sha
            )
            self.assertEqual(
                entries_by_path[f"/{audio_mod.OPTIN_SPA_ALSA_REL}"]["sha256"],
                patched_sha,
            )
            self.assertEqual(
                entries_by_path[f"/{audio_mod.OPTIN_SPA_ALSA_REL}"]["mode"], "0755"
            )
            self.assertIn(
                "/etc/systemd/user/pipewire.service.d/52-pico4-overpressure-spa-alsa.conf",
                entries_by_path,
            )
            self.assertIn(
                "/etc/systemd/user/wireplumber@.service.d/52-pico4-overpressure-spa-alsa.conf",
                entries_by_path,
            )

            ext4_check = sys_ext4.verify_ext4_image(
                out_aud / man["combined_rootfs"]["relative_path"],
                manifest=ext4_man,
                check_all_bytes=True,
            )
            self.assertTrue(ext4_check["verified"], ext4_check["errors"])

            ver = verify_native_bundle(
                out_aud, kernel_pin_spec=kpin, verify_integration_pins=False
            )
            self.assertTrue(ver["verified"], ver["errors"])
            self.assertTrue(ver["audio_overlay_verified"])

            # 6. compare-base of this valid audio bundle against PipeWire 1.4.9 base flags ABI mismatch as hard blocker!
            cmp_149 = compare_bundle_to_base(
                out_aud, b149, kernel_pin_spec=kpin, verify_integration_pins=False
            )
            self.assertFalse(
                cmp_149["merge_plan"]["suitable_for_frico_system_with_explicit_replace"]
            )
            self.assertTrue(
                any("1.4.9" in b for b in cmp_149["merge_plan"]["hard_blockers"]),
                cmp_149["merge_plan"]["hard_blockers"],
            )

            # 7. Tampering an audio drop-in fails verify_native_bundle
            pw_dropin = (
                out_aud
                / "audio-overlay"
                / "etc/systemd/user/pipewire.service.d/52-pico4-overpressure-spa-alsa.conf"
            )
            orig_drop = pw_dropin.read_bytes()
            pw_dropin.write_bytes(b"[Service]\nEnvironment=SPA_PLUGIN_DIR=/tmp/evil\n")
            try:
                ver_bad = verify_native_bundle(
                    out_aud, kernel_pin_spec=kpin, verify_integration_pins=False
                )
                self.assertFalse(ver_bad["verified"])
                self.assertFalse(ver_bad["audio_overlay_verified"])
            finally:
                pw_dropin.write_bytes(orig_drop)

    def test_all_optin_integrations_combined_ext4_and_lavapipe_exclusion(self) -> None:
        _require_dtc()
        _require_e2fsprogs()
        with tempfile.TemporaryDirectory(prefix="frico-nat-all-") as td:
            root = Path(td)
            kdir, pdir = root / "kernel", root / "pkgs"
            kpin = build_complete_integration_kernel_dir(kdir)
            selections, sums_path, sums_sha, _ = build_full_integration_target_pkg_dir(
                pdir
            )
            base_full, _ = populate_full_pico4_runtime_base(root / "base-full")

            # 1. All four opt-ins combined with ext4 assembly on clean pristine base
            out_all = root / "bundle-all"
            man = build_native_bundle(
                kernel_dir=kdir,
                pkg_dir=pdir,
                out_dir=out_all,
                sha256sums_path=sums_path,
                work_dir=root / "work",
                base_dir=base_full,
                include_manager_profile=True,
                include_standalone_session=True,
                include_wifi=True,
                include_audio=True,
                assemble_rootfs=True,
                kernel_pin_spec=kpin,
                target_selections_override=selections,
                expected_sha256sums_sha256=sums_sha,
                verify_integration_pins=False,
            )
            self.assertFalse(man["boot_ready"])
            self.assertFalse(man["flashable_image"])
            self.assertTrue(man["combined_rootfs"]["verified"])
            self.assertTrue(man["combined_rootfs"]["includes_manager_profile"])
            self.assertTrue(man["combined_rootfs"]["includes_standalone_session"])
            self.assertTrue(man["combined_rootfs"]["includes_wifi_overlay"])
            self.assertTrue(man["combined_rootfs"]["includes_audio_overlay"])

            ver = verify_native_bundle(
                out_all, kernel_pin_spec=kpin, verify_integration_pins=False
            )
            self.assertTrue(ver["verified"], ver["errors"])
            self.assertTrue(ver["standalone_session_verified"])
            self.assertTrue(ver["manager_profile_verified"])
            self.assertTrue(ver["wifi_overlay_verified"])
            self.assertTrue(ver["audio_overlay_verified"])
            self.assertTrue(ver["combined_rootfs_verified"])

            cmp_ok = compare_bundle_to_base(
                out_all, base_full, kernel_pin_spec=kpin, verify_integration_pins=False
            )
            self.assertTrue(
                cmp_ok["merge_plan"]["suitable_for_frico_system_clean_assembly"]
            )

            # 2. CPU Lavapipe emulation ICD/library is hard-blocked on native rootfs (even with --allow-overlay-replace)
            for lvp_case, rel, payload in (
                (
                    "lvp-icd",
                    "usr/share/vulkan/icd.d/lvp_icd.aarch64.json",
                    b'{"file_format_version":"1.0.0","ICD":{"library_path":"/usr/lib/libvulkan_lvp.so"}}\n',
                ),
                (
                    "lvp-so",
                    "usr/lib/libvulkan_lvp.so",
                    make_minimal_elf64(extra=b"LAVAPIPE-CPU"),
                ),
            ):
                with self.subTest(lavapipe_case=lvp_case):
                    b_lvp, _ = populate_full_pico4_runtime_base(
                        root / f"base-{lvp_case}"
                    )
                    p = b_lvp / rel
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_bytes(payload)

                    cmp_lvp = compare_base_rootfs(b_lvp, [])
                    self.assertFalse(
                        cmp_lvp["merge_plan"][
                            "suitable_for_frico_system_with_explicit_replace"
                        ]
                    )
                    self.assertTrue(
                        any(
                            h["category"] == "emulation_lavapipe"
                            for h in cmp_lvp["vm_test_contamination"]
                        ),
                        cmp_lvp["vm_test_contamination"],
                    )
                    with self.assertRaises(BundleBuildError):
                        build_native_bundle(
                            kernel_dir=kdir,
                            pkg_dir=pdir,
                            out_dir=root / f"out-{lvp_case}",
                            sha256sums_path=sums_path,
                            base_dir=b_lvp,
                            include_standalone_session=True,
                            assemble_rootfs=True,
                            allow_overlay_replace=True,
                            kernel_pin_spec=kpin,
                            target_selections_override=selections,
                            expected_sha256sums_sha256=sums_sha,
                            verify_integration_pins=False,
                        )
                    self.assertFalse((root / f"out-{lvp_case}").exists())

            # 3. Default production pin mode rejects synthetic unpinned inputs via CLI
            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                rc = cli_main(
                    [
                        "build",
                        "--kernel-dir",
                        str(kdir),
                        "--pkg-dir",
                        str(pdir),
                        "--base-dir",
                        str(base_full),
                        "--include-standalone-session",
                        "--include-wifi",
                        "--include-audio",
                        "--output",
                        str(root / "out-cli-unpinned"),
                    ]
                )
            self.assertEqual(rc, 2)
            self.assertFalse((root / "out-cli-unpinned").exists())


if __name__ == "__main__":
    unittest.main()
