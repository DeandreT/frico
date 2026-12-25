# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline unit and staged ARM64 NetworkManager integration tests for PICO 4 QCA6390."""

from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

NETWORK_DIR = Path(__file__).resolve().parent
if str(NETWORK_DIR) not in sys.path:
    sys.path.insert(0, str(NETWORK_DIR))

import check_network as cn

SAMPLE_FIXED_NM_OUTPUT = """\
# NetworkManager configuration: /etc/NetworkManager/NetworkManager.conf, /usr/lib/NetworkManager/conf.d/{10-steamos-defaults.conf,20-connectivity.conf,20-wlanap-unmanaged.conf,30-wifi-no-power-save.conf}, /etc/NetworkManager/conf.d/{45-frico-pico4-wifi-backend.conf,50-pico4-wifi-address.conf,50-pico4-wifi-autoconnect.conf}

[main]
# plugins=keyfile
# rc-manager=symlink
# migrate-ifcfg-rh=false
# auth-polkit=true
# dhcp=internal
dns=systemd-resolved
iwd-config-path=auto
configure-and-quit=no

[keyfile]
unmanaged-devices=interface-name:wlanap

[device]
wifi.backend=iwd
wifi.iwd.autoconnect=false

[connection]
ipv6.ip6-privacy=2
wifi.powersave=2
wifi.cloned-mac-address=preserve
"""

SAMPLE_AS_IS_NM_OUTPUT = SAMPLE_FIXED_NM_OUTPUT.replace(
    "wifi.backend=iwd", "# wifi.backend=wpa_supplicant"
).replace("45-frico-pico4-wifi-backend.conf,", "")

SAMPLE_PICO4_IWD_CONF = """\
[DriverQuirks]
DefaultInterface=ath11k_pci
"""

SAMPLE_PICO4_LINK = """\
[Match]
OriginalName=wlan0

[Link]
NamePolicy=
MACAddressPolicy=none
"""

SAMPLE_IWD_LINK = """\
[Match]
Type=wlan

[Link]
NamePolicy=keep kernel
"""

SAMPLE_DEFAULT_LINK = """\
[Match]
OriginalName=*

[Link]
NamePolicy=keep kernel database onboard slot path
AlternativeNamesPolicy=database onboard slot path mac
MACAddressPolicy=persistent
"""

SAMPLE_BLUEZ_MAIN = """\
[General]
MultiProfile = multiple
FastConnectable = true
Privacy = device
KernelExperimental = 15c0a148-c273-11ea-b3de-0242ac130004
"""

SAMPLE_BLUEZ_INPUT = """\
[General]
#UserspaceHID=true
#ClassicBondedOnly=true
"""


class OfflineUnitTests(unittest.TestCase):
    """Strictly offline checks with zero external packages or network access."""

    def test_network_pin_manifest_is_deduplicated_and_complete(self) -> None:
        resolved = cn.load_network_pin_manifest()
        delta = resolved["delta_packages"]
        reused = resolved["reused_packages"]
        self.assertEqual(len(delta), 19)
        self.assertEqual(len(reused), 14)
        self.assertFalse(set(delta) & set(reused))
        self.assertEqual(
            set(resolved["kernel_files"]), {"config", "sm8250-pico4-phoenix.dtb"}
        )
        for fn, rec in delta.items():
            self.assertRegex(rec["sha256"], re.compile(r"^[0-9a-f]{64}$"), fn)
            self.assertIsInstance(rec["size_bytes"], int)
            self.assertGreater(rec["size_bytes"], 0)
            self.assertTrue(
                rec["url"].startswith("https://holo-packages.steamos.cloud/"), fn
            )
            self.assertTrue(rec["overpressure_lock_match"], fn)
            self.assertTrue(rec["licenses"], fn)
        self.assertEqual(
            resolved["network_contract"]["dropin_sha256"],
            cn.audit_checked_in_dropin()["sha256"],
        )

    def test_checked_in_dropin_passes_safety_and_schema_audit(self) -> None:
        report = cn.audit_checked_in_dropin()
        self.assertTrue(report["passed"], report["errors"])
        self.assertEqual(report["path"], cn.DROPIN_REL_PATH)
        upstream_names = {
            "NetworkManager.conf",
            "10-steamos-defaults.conf",
            "20-connectivity.conf",
            "20-wlanap-unmanaged.conf",
            "30-wifi-no-power-save.conf",
            "50-pico4-wifi-address.conf",
            "50-pico4-wifi-autoconnect.conf",
            "99-valve-wifi-backend.conf",
        }
        self.assertNotIn(Path(report["path"]).name, upstream_names)

    def test_nm_parser_and_validator_accept_fixed_and_reject_as_is(self) -> None:
        fixed = cn.parse_nm_print_config(SAMPLE_FIXED_NM_OUTPUT)
        self.assertEqual(cn.validate_nm_effective_config(fixed), [])
        self.assertIn(
            "/etc/NetworkManager/conf.d/45-frico-pico4-wifi-backend.conf",
            fixed.header_files,
        )

        as_is = cn.parse_nm_print_config(SAMPLE_AS_IS_NM_OUTPUT)
        self.assertEqual(
            as_is.get_effective("device", "wifi.backend"), ("wpa_supplicant", "default")
        )
        errs = cn.validate_nm_effective_config(as_is, require_iwd=True)
        self.assertTrue(
            any("wifi.backend" in e and "wpa_supplicant" in e for e in errs), errs
        )

    def test_nm_validator_rejects_security_privacy_and_device_regressions(self) -> None:
        cases = [
            ("wifi.backend=iwd", "wifi.backend=bogus", "invalid value"),
            (
                "wifi.iwd.autoconnect=false",
                "wifi.iwd.autoconnect=true",
                "wifi.iwd.autoconnect",
            ),
            (
                "wifi.cloned-mac-address=preserve",
                "wifi.cloned-mac-address=random",
                "cloned-mac-address",
            ),
            ("# auth-polkit=true", "auth-polkit=false", "auth-polkit"),
            ("ipv6.ip6-privacy=2", "ipv6.ip6-privacy=0", "ipv6.ip6-privacy"),
            ("wifi.powersave=2", "wifi.powersave=3", "wifi.powersave"),
            (
                "unmanaged-devices=interface-name:wlanap",
                "unmanaged-devices=interface-name:wlan0",
                "unmanaged-devices",
            ),
            (
                "wifi.iwd.autoconnect=false",
                "wifi.iwd.autoconnect=false\nwifi.scan-rand-mac-address=no",
                "scan-rand-mac-address",
            ),
        ]
        for old, new, expected_sub in cases:
            with self.subTest(expected=expected_sub):
                parsed = cn.parse_nm_print_config(
                    SAMPLE_FIXED_NM_OUTPUT.replace(old, new, 1)
                )
                errs = cn.validate_nm_effective_config(parsed)
                self.assertTrue(
                    any(expected_sub in e for e in errs),
                    f"Expected {expected_sub!r} in {errs}",
                )

    def test_iwd_and_bluez_configs_positive_and_negative(self) -> None:
        self.assertEqual(cn.validate_iwd_config(SAMPLE_PICO4_IWD_CONF), [])
        self.assertTrue(
            cn.validate_iwd_config("[DriverQuirks]\nDefaultInterface=ath12k\n")
        )
        self.assertTrue(
            cn.validate_iwd_config(
                "[General]\nUseDefaultInterface=true\n[DriverQuirks]\nDefaultInterface=ath11k_pci\n"
            )
        )
        self.assertTrue(
            cn.validate_iwd_config(
                "[General]\nEnableNetworkConfiguration=true\n[DriverQuirks]\nDefaultInterface=ath11k_pci\n"
            )
        )
        self.assertTrue(
            cn.validate_iwd_config(
                "[DriverQuirks]\nDefaultInterface=ath11k_pci\n[Security]\nPassphrase=do-not-store\n"
            )
        )

        bz_ok = cn.validate_bluez_configs(SAMPLE_BLUEZ_MAIN, SAMPLE_BLUEZ_INPUT)
        self.assertTrue(bz_ok["passed"], bz_ok["errors"])
        bz_bad = cn.validate_bluez_configs(
            SAMPLE_BLUEZ_MAIN.replace("Privacy = device", "Privacy = off"),
            "[General]\nUserspaceHID=false\nClassicBondedOnly=false\n",
        )
        self.assertFalse(bz_bad["passed"])
        self.assertEqual(len(bz_bad["errors"]), 3)

    def test_systemd_link_precedence_positive_and_negative(self) -> None:
        rep = cn.validate_link_policy(
            {
                "10-pico4-wlan.link": SAMPLE_PICO4_LINK,
                "80-iwd.link": SAMPLE_IWD_LINK,
                "99-default.link": SAMPLE_DEFAULT_LINK,
            }
        )
        self.assertTrue(rep["passed"], rep["errors"])
        self.assertEqual(rep["winning_file"], "10-pico4-wlan.link")

        missing = cn.validate_link_policy(
            {"80-iwd.link": SAMPLE_IWD_LINK, "99-default.link": SAMPLE_DEFAULT_LINK}
        )
        self.assertFalse(missing["passed"])
        self.assertEqual(missing["winning_file"], "80-iwd.link")

        misordered = cn.validate_link_policy(
            {
                "80-iwd.link": SAMPLE_IWD_LINK,
                "95-pico4-wlan.link": SAMPLE_PICO4_LINK,
                "99-default.link": SAMPLE_DEFAULT_LINK,
            }
        )
        self.assertFalse(misordered["passed"])
        self.assertEqual(misordered["winning_file"], "80-iwd.link")

        bad_mac = cn.validate_link_policy(
            {
                "10-pico4-wlan.link": SAMPLE_PICO4_LINK.replace(
                    "MACAddressPolicy=none", "MACAddressPolicy=persistent"
                )
            }
        )
        self.assertFalse(bad_mac["passed"])

    def test_kernel_and_dtb_validation_on_synthetic_fixture(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-net-unit-") as td:
            tdp = Path(td)
            cfg_lines = ["# Linux/arm64 7.2.0 Kernel Configuration"] + [
                f"{sym}=y" for sym in cn.REQUIRED_QCA6390_KCONFIGS
            ]
            cfg = tdp / "good.config"
            cfg.write_text("\n".join(cfg_lines) + "\n", encoding="utf-8")

            dts = tdp / "pico4.dts"
            dts.write_text(
                '/dts-v1/;\n/ {\n  compatible = "pico,phoenix", "qcom,sm8250";\n'
                '  qca6390-pmu { compatible = "qcom,qca6390-pmu"; };\n'
                '  wifi { compatible = "pci17cb,1101"; };\n'
                '  bluetooth { compatible = "qcom,qca6390-bt"; };\n'
                "};\n",
                encoding="utf-8",
            )
            rep = cn.validate_kernel_and_dtb_qca6390(cfg, dts, verify_pins=False)
            self.assertTrue(rep["passed"], rep["errors"])
            self.assertTrue(rep["ath11k_pci_builtin"])
            self.assertTrue(rep["hci_qca_builtin"])

            bad_cfg = tdp / "bad.config"
            bad_cfg.write_text(
                "\n".join(
                    l
                    for l in cfg_lines
                    if not l.startswith("CONFIG_POWER_SEQUENCING_QCOM_WCN=")
                )
                + "\n",
                encoding="utf-8",
            )
            bad_dts = tdp / "bad.dts"
            bad_dts.write_text(
                dts.read_text(encoding="utf-8").replace(
                    'compatible = "qcom,qca6390-bt";',
                    'compatible = "qcom,qca6390-bt"; status = "disabled";',
                ),
                encoding="utf-8",
            )
            bad_rep = cn.validate_kernel_and_dtb_qca6390(
                bad_cfg, bad_dts, verify_pins=False
            )
            self.assertFalse(bad_rep["passed"])
            self.assertTrue(
                any("CONFIG_POWER_SEQUENCING_QCOM_WCN" in e for e in bad_rep["errors"])
            )
            self.assertTrue(any("qcom,qca6390-bt" in e for e in bad_rep["errors"]))

    def test_sandbox_runner_refuses_daemon_or_disallowed_flags(self) -> None:
        dummy = Path("/nonexistent")
        for bad_args in (
            (),
            ("--no-daemon",),
            ("--print-config", "--no-daemon"),
            ("--pid-file=/tmp/x",),
        ):
            with self.subTest(args=bad_args), self.assertRaises(cn.NetworkCompatError):
                cn.run_isolated_nm_print_config(dummy, dummy, nm_args=bad_args)

    def test_overlay_ingests_cleanly_into_frico_system_vfs(self) -> None:
        _, _, sys_vfs, _, _, _, _, _ = cn._import_sibling_apis()
        with tempfile.TemporaryDirectory(prefix="frico-net-vfs-") as td:
            vfs = sys_vfs.VirtualRootFS(Path(td) / "blobs", ensure_runtime_dirs=False)
            vfs.add_local_directory(NETWORK_DIR / "overlay", layer_kind="overlay_dir")
            entry = vfs.entries.get(cn.DROPIN_REL_PATH)
            self.assertIsNotNone(entry)
            assert entry is not None
            self.assertEqual(entry.kind, "file")
            self.assertEqual(entry.mode & 0o7777, 0o644)
            self.assertEqual(entry.sha256, cn.audit_checked_in_dropin()["sha256"])


class StagedArm64NetworkManagerIntegrationTests(unittest.TestCase):
    """Optional offline integration tests exercising real pinned ARM64 NetworkManager 1.52.1-1.1.

    Activated only when ``FRICO_NETWORK_STAGED_DIR`` points to one or more
    ``os.pathsep``-separated directories holding verified public FOSS packages
    (zero network downloads during test runs).
    """

    staged_dirs: tuple[Path, ...] = ()

    @classmethod
    def setUpClass(cls) -> None:
        raw = os.environ.get("FRICO_NETWORK_STAGED_DIR", "").strip()
        if not raw:
            raise unittest.SkipTest(
                "Set FRICO_NETWORK_STAGED_DIR to run staged ARM64 NetworkManager integration tests"
            )
        dirs = tuple(Path(p) for p in raw.split(os.pathsep) if p.strip())
        if not dirs or not all(d.is_dir() for d in dirs):
            raise unittest.SkipTest(
                f"FRICO_NETWORK_STAGED_DIR contains missing directory: {raw}"
            )
        if not shutil.which("bwrap") or not shutil.which("qemu-aarch64"):
            raise unittest.SkipTest(
                "bwrap and qemu-aarch64 are required for ARM64 sandbox integration tests"
            )
        cls.staged_dirs = dirs

    def _work_dir(self) -> Path:
        raw = os.environ.get("FRICO_NETWORK_WORK_DIR", "").strip()
        return Path(raw) if raw else Path(tempfile.gettempdir())

    def test_end_to_end_real_arm64_networkmanager_and_kernel_dtb(self) -> None:
        report = cn.run_staged_verification(self.staged_dirs, self._work_dir())
        self.assertTrue(report["passed"], report)
        self.assertEqual(report["verified_package_count"], 33)
        self.assertEqual(report["nm_version"]["observed"], "1.52.1-1.1")
        self.assertTrue(
            report["baseline_upstream_as_is"]["reproduces_wpa_supplicant_gap"]
        )
        self.assertEqual(
            report["fixed_with_frico_dropin"]["effective"]["wifi.backend"],
            ["iwd", "active"],
        )
        self.assertEqual(
            report["fixed_with_frico_dropin"]["effective"]["wifi.iwd.autoconnect"],
            ["false", "active"],
        )
        self.assertEqual(
            report["fixed_with_frico_dropin"]["effective"]["wifi.cloned-mac-address"],
            ["preserve", "active"],
        )
        self.assertEqual(
            report["fixed_with_frico_dropin"]["effective"]["ipv6.ip6-privacy"],
            ["2", "active"],
        )
        self.assertTrue(
            report["negative_and_precedence_checks"]["override_99_valve_works"]
        )
        self.assertTrue(
            report["negative_and_precedence_checks"]["malformed_ini_rejected_by_nm"][
                "passed"
            ]
        )
        self.assertTrue(
            report["negative_and_precedence_checks"]["invalid_backend_caught"]
        )
        self.assertTrue(
            report["negative_and_precedence_checks"][
                "privacy_and_polkit_regressions_caught"
            ]
        )
        self.assertTrue(report["iwd_main_conf"]["passed"])
        self.assertTrue(report["systemd_link_policy"]["passed"])
        self.assertTrue(report["bluez_configs"]["passed"])
        self.assertIsNotNone(report["kernel_and_dtb"])
        assert report["kernel_and_dtb"] is not None
        self.assertTrue(report["kernel_and_dtb"]["passed"])
        self.assertTrue(report["kernel_and_dtb"]["ath11k_pci_builtin"])
        self.assertTrue(report["kernel_and_dtb"]["hci_qca_builtin"])

    def test_sandbox_confinement_blocks_host_etc_sys_dbus_and_network(self) -> None:
        staged = cn.prepare_ephemeral_nm_sandbox(self.staged_dirs, self._work_dir())
        sandbox_root: Path = staged["sandbox_root"]
        try:
            bwrap_cmd = cn.build_isolated_bwrap_cmd(
                staged["usr_dir"],
                staged["etc_dir"],
                ["/usr/bin/NetworkManager", "--print-config"],
            )
            self.assertIn("--unshare-all", bwrap_cmd)
            self.assertIn("--clearenv", bwrap_cmd)
            self.assertNotIn("/sys", bwrap_cmd)
            self.assertNotIn("/home", bwrap_cmd)
            self.assertNotIn("/run/dbus", bwrap_cmd)

            res = cn.run_isolated_nm_print_config(staged["usr_dir"], staged["etc_dir"])
            self.assertEqual(res.returncode, 0, res.stderr)
            parsed = cn.parse_nm_print_config(res.stdout)
            self.assertEqual(
                set(parsed.header_files),
                {
                    "/etc/NetworkManager/NetworkManager.conf",
                    "/usr/lib/NetworkManager/conf.d/10-steamos-defaults.conf",
                    "/usr/lib/NetworkManager/conf.d/20-connectivity.conf",
                    "/usr/lib/NetworkManager/conf.d/20-wlanap-unmanaged.conf",
                    "/usr/lib/NetworkManager/conf.d/30-wifi-no-power-save.conf",
                    "/etc/NetworkManager/conf.d/50-pico4-wifi-address.conf",
                    "/etc/NetworkManager/conf.d/50-pico4-wifi-autoconnect.conf",
                },
            )
            empty_etc = sandbox_root / "empty_etc"
            (empty_etc / "NetworkManager/conf.d").mkdir(parents=True)
            (empty_etc / "NetworkManager/NetworkManager.conf").write_text(
                "# empty\n", encoding="utf-8"
            )
            empty_res = cn.run_isolated_nm_print_config(staged["usr_dir"], empty_etc)
            self.assertEqual(empty_res.returncode, 0, empty_res.stderr)
            empty_parsed = cn.parse_nm_print_config(empty_res.stdout)
            etc_loaded = [f for f in empty_parsed.header_files if f.startswith("/etc/")]
            self.assertEqual(etc_loaded, ["/etc/NetworkManager/NetworkManager.conf"])

            net_check = subprocess.run(
                [
                    "bwrap",
                    "--unshare-all",
                    "--die-with-parent",
                    "--clearenv",
                    "--tmpfs",
                    "/",
                    "--proc",
                    "/proc",
                    "--ro-bind",
                    "/usr",
                    "/usr",
                    "--symlink",
                    "usr/lib",
                    "/lib",
                    "--symlink",
                    "usr/lib64",
                    "/lib64",
                    "/usr/bin/python3",
                    "-c",
                    (
                        "import os; print(sorted(os.listdir('/proc/net/dev_snmp6') if os.path.isdir('/proc/net/dev_snmp6') else []));"
                        "print('etc_passwd=', os.path.exists('/etc/passwd'), 'sys=', os.path.exists('/sys'), 'dbus=', os.path.exists('/run/dbus/system_bus_socket'))"
                    ),
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("etc_passwd= False sys= False dbus= False", net_check.stdout)
            self.assertIn("['lo']", net_check.stdout)
        finally:
            shutil.rmtree(sandbox_root, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
