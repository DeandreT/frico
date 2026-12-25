# SPDX-License-Identifier: MIT
"""Offline tests for verified steamos-manager 26.4.1-2 PICO 4 identity profile & DTB matching."""

from __future__ import annotations

import contextlib
import hashlib
import inspect
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import unittest
from unittest import mock

from frico_steamframe import steamos_manager as manager
from frico_steamframe.cli import main as cli_main
from frico_steamframe.elf_audit import EM_AARCH64, ELFAnalysis
from frico_steamframe.rootfs_audit import audit_rootfs
from frico_steamframe.steamos_manager import (
    DEVICE_MODEL_RE,
    PICO4_PROFILE_RELPATH,
    PINNED_STEAMOS_MANAGER_BIN_RELPATH,
    PINNED_STEAMOSCTL_BIN_RELPATH,
    STEAMOS_MANAGER_TARGET,
    SteamosManagerError,
    _build_bwrap_sandbox_command,
    _resolve_host_elf_closure,
    build_pico4_steamos_manager_cpio_entry,
    evaluate_profiles_against_dtb,
    parse_fdt_devicetree_identity,
    render_pico4_identity_profile,
    stage_pico4_steamos_manager_profile,
    validate_device_config_toml,
    verify_automatic_selection_in_sandbox,
    verify_profile_with_manager_binary,
)
from tests.fixtures import build_elf64_bytes
from tests.test_rootfs_and_overlay import _populate_valid_base_rootfs, _write

REPO_ROOT = Path(__file__).resolve().parents[2]
BOARD_FIXTURES = REPO_ROOT / "board" / "tests" / "fixtures"

SHIPPED_STEAM_FRAME_TOML = """\
[[device]]
dt.compatible = "qcom,sm8650"
dt.present = ["board-info/board_revision"]
device = "steam_frame"
variant = "Deckard"
friendly_name = "Steam Frame"
oui = "e0-31-9e"

[gpu_performance]
driver = "devfreq"
sysfs_path = "/sys/devices/platform/soc@0/3d00000.gpu/devfreq/3d00000.gpu"
min_freq = 500
"""

GENERIC_SM8250_TOML = """\
[[device]]
dt.compatible = "qcom,sm8250"
device = "generic_sm8250"
variant = "generic"
"""

AMBIGUOUS_KONA_MTP_TOML = """\
[[device]]
dt.compatible = "qcom,kona-mtp"
device = "kona_mtp"
variant = "mtp"
"""


def _compile_dts_to_dtb(dts_path: Path, dtb_path: Path) -> None:
    dtc = shutil.which("dtc")
    if dtc is None:
        raise unittest.SkipTest("dtc not available in PATH")
    res = subprocess.run(
        [dtc, "-q", "-I", "dts", "-O", "dtb", "-o", str(dtb_path), str(dts_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        raise AssertionError(f"dtc failed for {dts_path}: {res.stderr}")


class SteamosManagerIntegrationTests(unittest.TestCase):
    def test_identity_profile_is_minimal_schema_valid_and_free_of_tuning(self) -> None:
        txt = render_pico4_identity_profile()
        parsed = validate_device_config_toml(f"/{PICO4_PROFILE_RELPATH}", txt)
        self.assertTrue(parsed["valid_schema"], parsed["schema_errors"])
        self.assertTrue(parsed["identity_only"])
        self.assertEqual(parsed["tuning_sections"], [])
        self.assertEqual(parsed["dt_compatible"], ["pico,phoenix"])
        self.assertEqual(parsed["dt_matchers"][0]["device"], "pico_4")
        self.assertEqual(parsed["dt_matchers"][0]["variant"], "phoenix")
        non_comment = "\n".join(
            line for line in txt.splitlines() if not line.lstrip().startswith("#")
        )
        for forbidden in (
            "[tdp_limit",
            "[fan_speed",
            "[gpu_performance",
            "[gpu_power_profile",
            "[battery_charge_limit",
            "[performance_profile",
            "[inputplumber",
            "3d00000.gpu",
            "cpufreq",
            "qcom,sm8250",
            "qcom,sm8650",
            "qcom,kona-mtp",
            "sysfs_path",
        ):
            self.assertNotIn(forbidden, non_comment)
        self.assertEqual(STEAMOS_MANAGER_TARGET["package_version"], "26.4.1-2")
        self.assertFalse(STEAMOS_MANAGER_TARGET["shipped_pico4_profile_exists"])

    def test_schema_validator_matches_shipped_26_4_1_2_rules(self) -> None:
        ok_frame = validate_device_config_toml(
            "steam-frame.toml", SHIPPED_STEAM_FRAME_TOML
        )
        self.assertTrue(ok_frame["valid_schema"], ok_frame["schema_errors"])
        self.assertFalse(ok_frame["identity_only"])
        self.assertIn("gpu_performance", ok_frame["tuning_sections"])

        bad_cases = [
            ("empty_file", ""),
            (
                "missing_device",
                '[[device]]\ndt.compatible = "pico,phoenix"\nvariant = "phoenix"\n',
            ),
            (
                "missing_variant",
                '[[device]]\ndt.compatible = "pico,phoenix"\ndevice = "pico_4"\n',
            ),
            (
                "missing_dt_compat",
                '[[device]]\ndt.present = ["a"]\ndevice = "pico_4"\nvariant = "phoenix"\n',
            ),
            (
                "bad_oui",
                '[[device]]\ndt.compatible = "pico,phoenix"\ndevice = "pico_4"\nvariant = "phoenix"\noui = "not-an-oui"\n',
            ),
            (
                "dmi_missing_vendor",
                '[[device]]\ndmi.board_name = "Jupiter"\ndevice = "x"\nvariant = "y"\n',
            ),
            (
                "dt_matches_nonstring",
                '[[device]]\ndt.compatible = "pico,phoenix"\ndt.matches = { m = 123 }\ndevice = "pico_4"\nvariant = "phoenix"\n',
            ),
            ("no_matcher", '[[device]]\ndevice = "pico_4"\nvariant = "phoenix"\n'),
            (
                "escaping_present",
                '[[device]]\ndt.compatible = "pico,phoenix"\ndt.present = ["../escape"]\ndevice = "pico_4"\nvariant = "phoenix"\n',
            ),
        ]
        for label, toml_text in bad_cases:
            with self.subTest(case=label):
                res = validate_device_config_toml(f"{label}.toml", toml_text)
                self.assertFalse(
                    res["valid_schema"], f"Expected {label} to fail validation"
                )
                self.assertTrue(res["schema_errors"])

    def test_dtb_matching_with_real_compiled_board_fixtures(self) -> None:
        pico_dts = BOARD_FIXTURES / "pico4_linux72_model.dts"
        generic_dts = BOARD_FIXTURES / "mainline_sm8250_generic.dts"
        kona_dts = BOARD_FIXTURES / "stock_kona_downstream.dts"
        self.assertTrue(
            pico_dts.is_file(), f"Expected read-only board fixture: {pico_dts}"
        )

        pico_prof = validate_device_config_toml(
            f"/{PICO4_PROFILE_RELPATH}", render_pico4_identity_profile()
        )
        frame_prof = validate_device_config_toml(
            "/usr/share/steamos-manager/devices/steam-frame.toml",
            SHIPPED_STEAM_FRAME_TOML,
        )
        generic_prof = validate_device_config_toml(
            "/usr/share/steamos-manager/devices/generic-sm8250.toml",
            GENERIC_SM8250_TOML,
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pico_dtb = root / "pico4.dtb"
            generic_dtb = root / "generic_sm8250.dtb"
            kona_dtb = root / "stock_kona.dtb"
            frame_dts = root / "steam_frame_model.dts"
            frame_dtb = root / "steam_frame.dtb"
            abl_overwritten_dts = root / "pico4_abl_overwritten.dts"
            abl_overwritten_dtb = root / "pico4_abl_overwritten.dtb"

            _compile_dts_to_dtb(pico_dts, pico_dtb)
            _compile_dts_to_dtb(generic_dts, generic_dtb)
            _compile_dts_to_dtb(kona_dts, kona_dtb)

            frame_dts.write_text(
                "/dts-v1/;\n/ {\n"
                '  model = "Steam Frame Synthetic Test Fixture";\n'
                '  compatible = "qcom,sm8650";\n'
                '  board-info { board_revision = "evt"; };\n'
                "};\n",
                encoding="utf-8",
            )
            _compile_dts_to_dtb(frame_dts, frame_dtb)

            # PICO 4 tree if ABL overwrote root compatible to kona-mtp without early-boot restore
            abl_overwritten_dts.write_text(
                "/dts-v1/;\n/ {\n"
                '  model = "ABL Kona MTP Overlay Fixture";\n'
                '  compatible = "qcom,kona-mtp", "qcom,kona";\n'
                '  pico4,compatible = "pico,phoenix", "qcom,sm8250";\n'
                "};\n",
                encoding="utf-8",
            )
            _compile_dts_to_dtb(abl_overwritten_dts, abl_overwritten_dtb)

            # 1. PICO 4 Linux 7.2 DTB matches ONLY pico-phoenix.toml (not steam-frame.toml)
            rep_pico = evaluate_profiles_against_dtb(
                pico_dtb, profiles=[pico_prof, frame_prof]
            )
            self.assertEqual(
                rep_pico["root_compatible"], ["pico,phoenix", "qcom,sm8250"]
            )
            self.assertTrue(rep_pico["matched"])
            self.assertFalse(rep_pico["ambiguous_shadowing"])
            self.assertEqual(rep_pico["device_model"], ["pico_4", "phoenix"])

            # 2. Ambiguous shadowing detected if generic qcom,sm8250 profile coexists
            rep_shadow = evaluate_profiles_against_dtb(
                pico_dtb, profiles=[pico_prof, generic_prof]
            )
            self.assertFalse(rep_shadow["matched"])
            self.assertTrue(rep_shadow["ambiguous_shadowing"])
            self.assertEqual(len(rep_shadow["matched_profiles"]), 2)

            # 3. Generic SM8250 DTB excluded
            rep_gen = evaluate_profiles_against_dtb(
                generic_dtb, profiles=[pico_prof, frame_prof]
            )
            self.assertEqual(
                rep_gen["root_compatible"], ["qcom,sm8250-mtp", "qcom,sm8250"]
            )
            self.assertFalse(rep_gen["matched"])
            self.assertEqual(rep_gen["device_model"], ["unknown", "unknown"])

            # 4. Stock downstream kona-mtp DTB excluded
            rep_kona = evaluate_profiles_against_dtb(
                kona_dtb, profiles=[pico_prof, frame_prof]
            )
            self.assertEqual(
                rep_kona["root_compatible"], ["qcom,kona-mtp", "qcom,kona"]
            )
            self.assertFalse(rep_kona["matched"])
            self.assertEqual(rep_kona["device_model"], ["unknown", "unknown"])

            # 5. ABL-overwritten kona-mtp root compatible (before early-boot restore) excluded
            rep_abl = evaluate_profiles_against_dtb(
                abl_overwritten_dtb, profiles=[pico_prof]
            )
            self.assertFalse(rep_abl["matched"])
            self.assertEqual(rep_abl["device_model"], ["unknown", "unknown"])

            # 6. Steam Frame SM8650 DTB matches steam-frame.toml, NOT pico-phoenix.toml
            rep_frame_only_pico = evaluate_profiles_against_dtb(
                frame_dtb, profiles=[pico_prof]
            )
            self.assertFalse(rep_frame_only_pico["matched"])
            rep_frame_both = evaluate_profiles_against_dtb(
                frame_dtb, profiles=[pico_prof, frame_prof]
            )
            self.assertTrue(rep_frame_both["matched"])
            self.assertEqual(rep_frame_both["device_model"], ["steam_frame", "Deckard"])

            # 7. CLI verify-steamos-manager-dtb returns 0 on PICO 4 DTB, 2 on generic SM8250 DTB
            out_ok = io.StringIO()
            with contextlib.redirect_stdout(out_ok):
                rc_ok = cli_main(
                    [
                        "verify-steamos-manager-dtb",
                        "--dtb",
                        str(pico_dtb),
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(rc_ok, 0)
            self.assertTrue(json.loads(out_ok.getvalue())["matched"])

            out_miss = io.StringIO()
            with contextlib.redirect_stdout(out_miss):
                rc_miss = cli_main(
                    [
                        "verify-steamos-manager-dtb",
                        "--dtb",
                        str(generic_dtb),
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(rc_miss, 2)
            self.assertFalse(json.loads(out_miss.getvalue())["matched"])

    def test_private_staging_and_cpio_entry_and_host_path_refusal(self) -> None:
        # Must refuse host system paths
        for bad_host in (
            Path("/usr/share/steamos-manager/devices"),
            Path("/etc/steamos-manager/devices"),
            Path("/var/frico-should-fail"),
            Path("/"),
        ):
            with self.assertRaises(SteamosManagerError):
                stage_pico4_steamos_manager_profile(bad_host)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Symlinked ancestor refused
            (root / "real_dir").mkdir()
            (root / "alias").symlink_to(root / "real_dir")
            with self.assertRaises(SteamosManagerError):
                stage_pico4_steamos_manager_profile(root / "alias" / "staged")

            # Clean opt-in private staging
            out_dir = root / "pico4-sm-stage"
            manifest = stage_pico4_steamos_manager_profile(out_dir)
            self.assertTrue(manifest["identity_only"])
            self.assertFalse(manifest["auto_tuning"])
            self.assertFalse(manifest["contains_sysfs_controls"])
            self.assertFalse(manifest["boot_ready"])
            self.assertEqual(stat.S_IMODE(out_dir.stat().st_mode), 0o700)
            staged_toml = out_dir / PICO4_PROFILE_RELPATH
            self.assertTrue(staged_toml.is_file())
            self.assertEqual(stat.S_IMODE(staged_toml.stat().st_mode), 0o600)
            self.assertEqual(
                hashlib.sha256(staged_toml.read_bytes()).hexdigest(),
                manifest["staged_files"][0]["sha256"],
            )

            # Existing dir refused
            with self.assertRaises(SteamosManagerError):
                stage_pico4_steamos_manager_profile(out_dir)

            # CLI staging works into fresh private dir
            cli_out = root / "cli-sm-stage"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli_main(
                    [
                        "stage-steamos-manager-profile",
                        "--out",
                        str(cli_out),
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertTrue((cli_out / PICO4_PROFILE_RELPATH).is_file())

        # Modular CpioEntry for ext4 / initramfs composition
        entry = build_pico4_steamos_manager_cpio_entry()
        self.assertEqual(entry.path, PICO4_PROFILE_RELPATH)
        self.assertTrue(stat.S_ISREG(entry.mode))
        self.assertIn(b'dt.compatible = "pico,phoenix"', entry.data)

    def test_rootfs_audit_catches_shadowing_etc_misplacement_bad_oui_and_tuning_warnings(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            # 1. Generic qcom,sm8250 shadowing alongside pico-phoenix.toml MUST be flagged as a gap
            r_shadow = Path(td) / "shadow"
            _populate_valid_base_rootfs(
                r_shadow,
                os_release='ID=steamos\nVERSION_ID="0.5"\nVARIANT_ID=steamframe\n',
            )
            _write(
                r_shadow,
                "usr/share/steamos-manager/devices/generic-sm8250.toml",
                GENERIC_SM8250_TOML,
            )
            rep_shadow = audit_rootfs(r_shadow)
            self.assertTrue(
                any(
                    "unguarded ambiguous compatible 'qcom,sm8250'" in g
                    for g in rep_shadow.compatibility_gaps
                )
            )

            # 2. Ambiguous kona-mtp matcher flagged as gap
            r_kona = Path(td) / "kona"
            _populate_valid_base_rootfs(
                r_kona,
                os_release='ID=steamos\nVERSION_ID="0.5"\nVARIANT_ID=steamframe\n',
            )
            _write(
                r_kona,
                "usr/share/steamos-manager/devices/kona.toml",
                AMBIGUOUS_KONA_MTP_TOML,
            )
            rep_kona = audit_rootfs(r_kona)
            self.assertTrue(
                any(
                    "unguarded ambiguous compatible 'qcom,kona-mtp'" in g
                    for g in rep_kona.compatibility_gaps
                )
            )

            # 3. Profile misplaced under /etc/steamos-manager/devices/ is NOT active and emits warning + gap
            r_etc = Path(td) / "etc-only"
            _populate_valid_base_rootfs(
                r_etc,
                os_release='ID=steamos\nVERSION_ID="0.5"\nVARIANT_ID=steamframe\n',
            )
            (r_etc / "usr/share/steamos-manager/devices/pico-phoenix.toml").unlink()
            _write(
                r_etc,
                "etc/steamos-manager/devices/pico-phoenix.toml",
                render_pico4_identity_profile(),
            )
            rep_etc = audit_rootfs(r_etc)
            self.assertTrue(
                any(
                    "Missing schema-valid active steamos-manager" in g
                    for g in rep_etc.compatibility_gaps
                )
            )
            self.assertTrue(
                any(
                    "ignores /etc/steamos-manager/devices" in w
                    for w in rep_etc.warnings
                )
            )

            # 4. Bad OUI fails schema check cleanly
            r_oui = Path(td) / "bad-oui"
            _populate_valid_base_rootfs(
                r_oui,
                os_release='ID=steamos\nVERSION_ID="0.5"\nVARIANT_ID=steamframe\n',
            )
            _write(
                r_oui,
                "usr/share/steamos-manager/devices/pico-phoenix.toml",
                '[[device]]\ndt.compatible = "pico,phoenix"\ndevice = "pico_4"\nvariant = "phoenix"\noui = "bad"\n',
            )
            rep_oui = audit_rootfs(r_oui)
            self.assertTrue(
                any(
                    "oui must be 3 hyphen-separated hex octets" in g
                    for g in rep_oui.compatibility_gaps
                )
            )

            # 5. Unverified tuning sections on a pico,phoenix profile emit an explicit warning
            r_tune = Path(td) / "tuned"
            _populate_valid_base_rootfs(
                r_tune,
                os_release='ID=steamos\nVERSION_ID="0.5"\nVARIANT_ID=steamframe\n',
            )
            _write(
                r_tune,
                "usr/share/steamos-manager/devices/pico-phoenix.toml",
                render_pico4_identity_profile()
                + '\n[gpu_performance]\ndriver = "devfreq"\n',
            )
            rep_tune = audit_rootfs(r_tune)
            self.assertEqual(rep_tune.compatibility_gaps, [])
            self.assertTrue(
                any(
                    "hardware tuning section(s) (gpu_performance)" in w
                    for w in rep_tune.warnings
                )
            )

    def test_malformed_fdt_rejected_cleanly(self) -> None:
        with self.assertRaises(SteamosManagerError):
            parse_fdt_devicetree_identity(b"not a dtb")

    def test_verifier_signature_forbids_arbitrary_binary_or_native_override(
        self,
    ) -> None:
        sig = inspect.signature(verify_profile_with_manager_binary)
        self.assertEqual(
            set(sig.parameters.keys()), {"profile_path", "sysroot_dir", "timeout_sec"}
        )
        self.assertNotIn("manager_bin", sig.parameters)
        self.assertNotIn("qemu_bin", sig.parameters)

    def test_verifier_fails_closed_when_sandbox_tools_missing_or_binary_unpinned(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            profile = root / "pico-phoenix.toml"
            profile.write_text(render_pico4_identity_profile(), encoding="utf-8")

            sysroot = root / "sysroot"
            (sysroot / "usr" / "lib").mkdir(parents=True)
            (sysroot / "usr" / "bin").mkdir(parents=True)
            (sysroot / PINNED_STEAMOS_MANAGER_BIN_RELPATH).write_bytes(
                b"\x7fELFtampered"
            )
            (sysroot / PINNED_STEAMOSCTL_BIN_RELPATH).write_bytes(b"\x7fELFtampered")

            # Missing bwrap MUST fail closed with zero fallback
            with mock.patch(
                "frico_steamframe.steamos_manager.shutil.which", return_value=None
            ):
                with self.assertRaisesRegex(
                    SteamosManagerError, "refusing unisolated fallback"
                ):
                    verify_profile_with_manager_binary(profile, sysroot_dir=sysroot)
                with self.assertRaisesRegex(
                    SteamosManagerError, "refusing unisolated fallback"
                ):
                    verify_automatic_selection_in_sandbox(
                        sysroot_dir=sysroot, compatible_list=["pico,phoenix"]
                    )

            # Missing qemu-aarch64 MUST also fail closed
            def _only_bwrap(name: str) -> str | None:
                return "/usr/bin/bwrap" if name == "bwrap" else None

            with (
                mock.patch(
                    "frico_steamframe.steamos_manager.shutil.which",
                    side_effect=_only_bwrap,
                ),
                self.assertRaisesRegex(SteamosManagerError, "qemu-aarch64"),
            ):
                verify_profile_with_manager_binary(profile, sysroot_dir=sysroot)

            # Unpinned/tampered binary inside sysroot MUST be rejected before bwrap runs
            with mock.patch(
                "frico_steamframe.steamos_manager._require_host_sandbox_tool",
                side_effect=lambda name: Path(f"/nonexistent/{name}"),
            ):
                with self.assertRaisesRegex(SteamosManagerError, "integrity mismatch"):
                    verify_profile_with_manager_binary(profile, sysroot_dir=sysroot)
                with self.assertRaisesRegex(SteamosManagerError, "integrity mismatch"):
                    verify_automatic_selection_in_sandbox(
                        sysroot_dir=sysroot, compatible_list=["pico,phoenix"]
                    )

                # Host system paths as sysroot MUST be rejected
                with self.assertRaisesRegex(SteamosManagerError, "Refusing"):
                    verify_profile_with_manager_binary(profile, sysroot_dir=Path("/"))
                with self.assertRaisesRegex(SteamosManagerError, "Refusing"):
                    verify_profile_with_manager_binary(
                        profile, sysroot_dir=Path("/usr")
                    )

                # Symlink escape inside sysroot MUST be rejected
                esc_sysroot = root / "esc_sysroot"
                esc_sysroot.mkdir()
                (esc_sysroot / "usr").symlink_to("/usr")
                with self.assertRaisesRegex(SteamosManagerError, "missing real usr/"):
                    verify_profile_with_manager_binary(profile, sysroot_dir=esc_sysroot)

    def test_bwrap_command_enforces_minimal_host_allowlist_and_unshare_all(
        self,
    ) -> None:
        sh_path = shutil.which("sh")
        if sh_path is None:
            self.skipTest("sh not found in PATH")
        sh_real = Path(sh_path).resolve(strict=True)
        interp, libs = _resolve_host_elf_closure([sh_real])
        self.assertTrue(interp.is_file())
        self.assertGreater(len(libs), 0)

        cmd, _ = _build_bwrap_sandbox_command(
            bwrap_bin=Path("/usr/bin/bwrap"),
            host_bins={"sh": sh_real},
            extra_bwrap_args=[],
            inner_argv=[
                f"/host-emu/lib/{interp.name}",
                "--library-path",
                "/host-emu/lib",
                "/host-emu/bin/sh",
            ],
        )
        self.assertIn("--unshare-all", cmd)
        self.assertIn("--die-with-parent", cmd)
        self.assertIn("--new-session", cmd)
        self.assertIn("--clearenv", cmd)
        self.assertNotIn("--share-net", cmd)
        self.assertNotIn("--bind", cmd)
        self.assertNotIn("--dev-bind", cmd)

        # Verify every --ro-bind target is strictly inside /host-emu/{bin,lib}
        ro_targets: list[str] = []
        for idx, tok in enumerate(cmd):
            if tok == "--ro-bind":
                ro_targets.append(cmd[idx + 2])
        self.assertGreater(len(ro_targets), 1)
        for target in ro_targets:
            self.assertTrue(
                target.startswith(("/host-emu/bin/", "/host-emu/lib/")),
                f"Unexpected host bind target: {target}",
            )

        # Verify non-ELF input to _resolve_host_elf_closure fails cleanly
        with tempfile.TemporaryDirectory() as td:
            not_elf = Path(td) / "not-elf"
            not_elf.write_text("#!/bin/sh\n", encoding="utf-8")
            with self.assertRaises(SteamosManagerError):
                _resolve_host_elf_closure([not_elf])

    def test_bwrap_live_isolation_hides_host_fs_sysfs_and_network(self) -> None:
        bwrap_path = shutil.which("bwrap")
        sh_path = shutil.which("sh")
        if bwrap_path is None or sh_path is None:
            self.skipTest("bwrap or sh not available in PATH")
        sh_real = Path(sh_path).resolve(strict=True)
        interp, _ = _resolve_host_elf_closure([sh_real])
        probe = (
            'echo "home=$([ -e /home ] && echo yes || echo no)"; '
            'echo "usr=$([ -e /usr ] && echo yes || echo no)"; '
            'echo "sys_class=$([ -e /sys/class ] && echo yes || echo no)"; '
            'echo "etc_os=$([ -e /etc/os-release ] && echo yes || echo no)"; '
            'echo "dev_dri=$([ -e /dev/dri ] && echo yes || echo no)"; '
            'echo "net=$(while IFS=: read -r i _; do case "$i" in *Inter*|*face*) ;; *) printf "%s," "${i#"${i%%[![:space:]]*}"}";; esac; done </proc/net/dev)"'
        )
        cmd, _ = _build_bwrap_sandbox_command(
            bwrap_bin=Path(bwrap_path).resolve(strict=True),
            host_bins={"sh": sh_real},
            extra_bwrap_args=[],
            inner_argv=[
                f"/host-emu/lib/{interp.name}",
                "--library-path",
                "/host-emu/lib",
                "/host-emu/bin/sh",
                "-c",
                probe,
            ],
        )
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if proc.returncode != 0 and "bwrap:" in proc.stderr:
            self.skipTest(
                f"Unprivileged bwrap --unshare-all unavailable in this environment: {proc.stderr.strip()}"
            )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        for inv in (
            "home=no",
            "usr=no",
            "sys_class=no",
            "etc_os=no",
            "dev_dri=no",
            "net=lo,",
        ):
            self.assertIn(inv, proc.stdout)

    def test_auto_selection_argument_validation_and_device_model_parser(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sysroot = root / "sysroot"
            (sysroot / "usr" / "share" / "steamos-manager" / "devices").mkdir(
                parents=True
            )
            (
                sysroot
                / "usr"
                / "share"
                / "steamos-manager"
                / "devices"
                / "steam-frame.toml"
            ).write_text(SHIPPED_STEAM_FRAME_TOML, encoding="utf-8")

            # Must specify exactly one of dtb_path or compatible_list
            with self.assertRaisesRegex(SteamosManagerError, "exactly one"):
                verify_automatic_selection_in_sandbox(sysroot_dir=sysroot)
            with self.assertRaisesRegex(SteamosManagerError, "exactly one"):
                verify_automatic_selection_in_sandbox(
                    sysroot_dir=sysroot,
                    dtb_path=root / "x.dtb",
                    compatible_list=["pico,phoenix"],
                )
            with self.assertRaisesRegex(SteamosManagerError, "empty"):
                verify_automatic_selection_in_sandbox(
                    sysroot_dir=sysroot, compatible_list=[]
                )
            with self.assertRaisesRegex(
                SteamosManagerError, "Invalid Devicetree compatible"
            ):
                verify_automatic_selection_in_sandbox(
                    sysroot_dir=sysroot, compatible_list=["pico,phoenix\x00evil"]
                )

            # Unsafe extra_profiles filenames rejected even when binaries & tools are mocked
            sh_path = shutil.which("sh")
            if sh_path is not None:
                sh_real = Path(sh_path).resolve(strict=True)
                with (
                    mock.patch(
                        "frico_steamframe.steamos_manager._require_host_sandbox_tool",
                        return_value=sh_real,
                    ),
                    mock.patch(
                        "frico_steamframe.steamos_manager._verify_pinned_guest_binary"
                    ),
                ):
                    for bad_name in (
                        "../escape.toml",
                        "sub/a.toml",
                        "not-toml.txt",
                        "/abs.toml",
                    ):
                        with self.assertRaisesRegex(
                            SteamosManagerError, "Unsafe extra_profiles"
                        ):
                            verify_automatic_selection_in_sandbox(
                                sysroot_dir=sysroot,
                                compatible_list=["pico,phoenix"],
                                extra_profiles={
                                    bad_name: render_pico4_identity_profile()
                                },
                            )

                    # Missing DeviceModel output fails closed (never mistaken for negative control)
                    fake_proc = subprocess.CompletedProcess(
                        args=["bwrap"], returncode=0, stdout="", stderr=""
                    )
                    with (
                        mock.patch(
                            "frico_steamframe.steamos_manager.subprocess.run",
                            return_value=fake_proc,
                        ),
                        self.assertRaisesRegex(
                            SteamosManagerError, "did not return Manager2.DeviceModel"
                        ),
                    ):
                        verify_automatic_selection_in_sandbox(
                            sysroot_dir=sysroot, compatible_list=["pico,phoenix"]
                        )

        m_pos = DEVICE_MODEL_RE.search('Manager2.DeviceModel: ("pico_4", "phoenix")\n')
        self.assertIsNotNone(m_pos)
        assert m_pos is not None
        self.assertEqual([m_pos.group(1), m_pos.group(2)], ["pico_4", "phoenix"])
        m_neg = DEVICE_MODEL_RE.search('Manager2.DeviceModel: ("unknown", "unknown")\n')
        self.assertIsNotNone(m_neg)
        assert m_neg is not None
        self.assertEqual([m_neg.group(1), m_neg.group(2)], ["unknown", "unknown"])


class SteamOSManagerSnapshotTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.sysroot = self.root / "sysroot"
        self.profile = self.root / "profile.toml"
        self.profile.write_text(render_pico4_identity_profile(), encoding="utf-8")
        _write(
            self.sysroot,
            f"{manager.STEAMOS_MANAGER_DEVICES_DIR}/steam-frame.toml",
            SHIPPED_STEAM_FRAME_TOML,
        )
        self.manager = self.sysroot / PINNED_STEAMOS_MANAGER_BIN_RELPATH
        self.ctl = self.sysroot / PINNED_STEAMOSCTL_BIN_RELPATH
        self.expected = {
            self.manager: build_elf64_bytes(
                machine=EM_AARCH64, needed_libs=["libc.so.6"]
            ),
            self.ctl: build_elf64_bytes(machine=EM_AARCH64, needed_libs=["libm.so.6"]),
        }
        for binary, data in self.expected.items():
            binary.parent.mkdir(parents=True, exist_ok=True)
            binary.write_bytes(data)
        self.enterContext(
            mock.patch.multiple(
                manager,
                PINNED_STEAMOS_MANAGER_BIN_SIZE=len(self.expected[self.manager]),
                PINNED_STEAMOS_MANAGER_BIN_SHA256=hashlib.sha256(
                    self.expected[self.manager]
                ).hexdigest(),
                PINNED_STEAMOSCTL_BIN_SIZE=len(self.expected[self.ctl]),
                PINNED_STEAMOSCTL_BIN_SHA256=hashlib.sha256(
                    self.expected[self.ctl]
                ).hexdigest(),
            )
        )
        tool = self.root / "mock-tool"
        tool.touch()
        self.enterContext(
            mock.patch.object(manager, "_require_host_sandbox_tool", return_value=tool)
        )
        self.enterContext(
            mock.patch.object(
                manager, "_resolve_host_elf_closure", return_value=(tool, [])
            )
        )

    def _verify_profile(self) -> dict[str, object]:
        return verify_profile_with_manager_binary(
            self.profile, sysroot_dir=self.sysroot
        )

    def _verify_auto(self) -> dict[str, object]:
        return verify_automatic_selection_in_sandbox(
            sysroot_dir=self.sysroot, compatible_list=["pico,phoenix"]
        )

    def _assert_private_launch(self, *, automatic: bool) -> None:
        inspect_elf = manager.analyze_elf
        inspected: dict[str, Path] = {}

        def inspect_snapshot(
            path: Path, display_path: str, *, follow_symlinks: bool
        ) -> ELFAnalysis:
            source = self.sysroot / display_path.lstrip("/")
            replacement = b"x" * len(self.expected[source])
            if source == self.manager:
                new_file = source.with_suffix(".replacement")
                new_file.write_bytes(replacement)
                new_file.replace(source)
            else:
                source.write_bytes(replacement)
            self.assertEqual(path.read_bytes(), self.expected[source])
            inspected[source.name] = path
            return inspect_elf(path, display_path, follow_symlinks=follow_symlinks)

        def launch(
            cmd: list[str], **kwargs: object
        ) -> subprocess.CompletedProcess[str]:
            self.assertNotIn("pass_fds", kwargs)
            self.assertIn("--unshare-all", cmd)
            self.assertIn("--clearenv", cmd)
            binds = {
                cmd[i + 2]: Path(cmd[i + 1])
                for i, arg in enumerate(cmd[:-2])
                if arg == "--ro-bind"
            }
            argv = cmd[cmd.index("--") + 1 :]
            if automatic:
                script = binds["/tmp/run-auto-select.sh"].read_text(encoding="utf-8")
                self.assertIn("-L /guest /frico-pinned/steamos-manager -r", script)
                self.assertIn(
                    "-L /guest /frico-pinned/steamosctl get-all-properties", script
                )
            else:
                self.assertIn("/frico-pinned/steamos-manager", argv)
                self.assertNotIn("/frico-pinned/steamosctl", binds)
            self.assertEqual(binds["/guest/usr"], self.sysroot / "usr")
            for source in self.expected if automatic else (self.manager,):
                bound = binds[f"/frico-pinned/{source.name}"]
                self.assertEqual(bound, inspected[source.name])
                self.assertEqual(stat.S_IMODE(bound.stat().st_mode), 0o500)
                self.assertEqual(stat.S_IMODE(bound.parent.stat().st_mode), 0o700)
                self.assertEqual(bound.read_bytes(), self.expected[source])
                self.assertNotEqual(source.read_bytes(), self.expected[source])
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout='Manager2.DeviceModel: ("pico_4", "phoenix")\n',
                stderr="Error connecting to DBus",
            )

        with (
            mock.patch.object(manager, "analyze_elf", side_effect=inspect_snapshot),
            mock.patch.object(
                manager.subprocess, "run", side_effect=launch
            ) as launched,
        ):
            report = self._verify_auto() if automatic else self._verify_profile()
        launched.assert_called_once()
        self.assertTrue(report["selected" if automatic else "toml_accepted"])
        self.assertFalse(report["boot_ready"])
        for path in inspected.values():
            self.assertFalse(path.exists())
            self.assertNotIn(str(path.parent), json.dumps(report))

    def test_profile_launch_uses_exact_private_elf_after_path_replacement(self) -> None:
        self._assert_private_launch(automatic=False)

    def test_automatic_launch_uses_exact_private_elfs_after_both_replacements(
        self,
    ) -> None:
        self._assert_private_launch(automatic=True)

    def test_binary_refusals_precede_launch(self) -> None:
        with mock.patch.object(manager.subprocess, "run") as launch:
            self.ctl.write_bytes(b"x" * len(self.expected[self.ctl]))
            with self.assertRaisesRegex(
                SteamosManagerError, "SHA-256 mismatch.*steamosctl"
            ):
                self._verify_auto()
            self.ctl.unlink()
            target = self.root / "outside-ctl"
            target.write_bytes(self.expected[self.ctl])
            self.ctl.symlink_to(target)
            with self.assertRaisesRegex(
                SteamosManagerError, "Cannot access steamosctl"
            ):
                self._verify_auto()
            self.manager.parent.rename(self.sysroot / "lib-moved")
            self.manager.parent.symlink_to(
                self.sysroot / "lib-moved", target_is_directory=True
            )
            with self.assertRaisesRegex(
                SteamosManagerError, "without following symlinks"
            ):
                self._verify_profile()
        launch.assert_not_called()

    def test_matching_non_elf_and_missing_or_incompatible_pairing_refuse(self) -> None:
        invalid = b"x" * len(self.expected[self.manager])
        with mock.patch.object(manager.subprocess, "run") as launch:
            self.manager.write_bytes(invalid)
            with (
                mock.patch.object(
                    manager,
                    "PINNED_STEAMOS_MANAGER_BIN_SHA256",
                    hashlib.sha256(invalid).hexdigest(),
                ),
                self.assertRaisesRegex(SteamosManagerError, "failed ELF check"),
            ):
                self._verify_profile()
            self.manager.write_bytes(self.expected[self.manager])
            with (
                mock.patch.dict(
                    os.environ, FRICO_RS_BIN=str(self.root / "missing" / "frico-rs")
                ),
                self.assertRaisesRegex(SteamosManagerError, "engine is unavailable"),
            ):
                self._verify_profile()
            from frico_system import native_boundary

            old_reply = b'{"protocol":"frico.artifact.bridge.v0","result":[]}'
            with (
                mock.patch.object(
                    native_boundary, "_run_request", return_value=(0, old_reply)
                ),
                self.assertRaisesRegex(
                    SteamosManagerError, "engine is unavailable or incompatible"
                ),
            ):
                self._verify_auto()
        launch.assert_not_called()

    def test_auto_selection_uses_one_bounded_dtb_read(self) -> None:
        dts = self.root / "fixture.dts"
        dtb = self.root / "fixture.dtb"
        dts.write_text(
            '/dts-v1/; / { compatible = "pico,phoenix"; model = "Fixture"; };',
            encoding="utf-8",
        )
        _compile_dts_to_dtb(dts, dtb)
        original = dtb.read_bytes()
        read_regular = manager._read_regular_file

        def read_then_replace(
            path: Path, label: str, *, limit: int, dir_fd: int | None = None
        ) -> bytes:
            data = read_regular(path, label, limit=limit, dir_fd=dir_fd)
            if path == dtb:
                dtb.write_bytes(b"changed after read")
            return data

        with (
            mock.patch.object(
                manager, "_read_regular_file", side_effect=read_then_replace
            ) as read,
            mock.patch.object(
                manager.subprocess,
                "run",
                return_value=subprocess.CompletedProcess(
                    ["mock-bwrap"], 0, 'Manager2.DeviceModel: ("pico_4", "phoenix")', ""
                ),
            ) as launch,
        ):
            report = verify_automatic_selection_in_sandbox(
                sysroot_dir=self.sysroot, dtb_path=dtb
            )
        launch.assert_called_once()
        self.assertEqual(
            [call for call in read.call_args_list if call.args[0] == dtb],
            [mock.call(dtb, "DTB file", limit=manager.MAX_DTB_BYTES)],
        )
        self.assertEqual(report["dtb_sha256"], hashlib.sha256(original).hexdigest())
        self.assertEqual(report["synthetic_root_compatible"], ["pico,phoenix"])
        self.assertEqual(report["dtb_model"], "Fixture")

        alias = self.root / "alias.dtb"
        alias.symlink_to(dtb)
        with mock.patch.object(manager.subprocess, "run") as launch:
            with self.assertRaisesRegex(SteamosManagerError, "Cannot access DTB"):
                verify_automatic_selection_in_sandbox(
                    sysroot_dir=self.sysroot, dtb_path=alias
                )
            dtb.unlink()
            os.mkfifo(dtb)
            with self.assertRaisesRegex(
                SteamosManagerError, "regular non-symlink file"
            ):
                verify_automatic_selection_in_sandbox(
                    sysroot_dir=self.sysroot, dtb_path=dtb
                )
            dtb.unlink()
            dtb.write_bytes(original)
            with (
                mock.patch.object(manager, "MAX_DTB_BYTES", 1),
                self.assertRaisesRegex(SteamosManagerError, "DTB file exceeds"),
            ):
                verify_automatic_selection_in_sandbox(
                    sysroot_dir=self.sysroot, dtb_path=dtb
                )
        launch.assert_not_called()


if __name__ == "__main__":
    unittest.main()
