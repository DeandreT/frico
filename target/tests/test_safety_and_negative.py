# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Negative safety, integrity, policy, and confinement tests for ``frico_target``."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest

from frico_target.catalog import CURATED_PACKAGES, PackageSelection, resolve_package_selection
from frico_target.safety import (
    SafetyPolicyError,
    check_entry_mode_and_kind,
    check_path_safety,
    scan_file_content_safety,
)
from frico_target.stager import StageError, stage_pico4_target
from frico_target.verifier import verify_staged_target
from fixtures import build_arch_pkg, make_minimal_elf64, valid_steamvr_contract_blobs


class TestSafetyPolicyAndNegativeCases(unittest.TestCase):
    def test_catalog_has_no_safety_policy_violations_in_allowlists(self) -> None:
        """Every exact allowlist path in CURATED_PACKAGES must pass safety.py."""
        for pkg in CURATED_PACKAGES:
            for rel in pkg.allow_exact:
                self.assertEqual(
                    check_path_safety(rel),
                    [],
                    f"Catalog allowlist path /{rel} in {pkg.pkgname} violates safety policy",
                )
            for req in pkg.required_paths:
                self.assertTrue(
                    pkg.is_path_allowed(req),
                    f"Required path /{req} in {pkg.pkgname} is not covered by its allowlist",
                )

    def test_unknown_or_prohibited_package_rejected_by_catalog_selector(self) -> None:
        for bad in ("overpressure-base", "pico4-slamd", "deckard-steam-rel", "deckard-steamvr-rel"):
            with self.assertRaises(ValueError):
                resolve_package_selection(package_names=[bad])

    def test_path_safety_blocks_auth_autologin_creds_services_perms_updaters_and_blobs(self) -> None:
        forbidden_samples = [
            "etc/pam.d/pico4-session",
            "etc/pico4/session.pam-env",
            "etc/ssh/sshd_config.d/50-overpressure.conf",
            "etc/shadow",
            "etc/sudoers.d/steamos",
            "usr/lib/sysusers.d/pico4-steamos.conf",
            "usr/lib/systemd/system-preset/50-pico4-session.preset",
            "usr/lib/systemd/system/pico4-session.service",
            "usr/lib/systemd/system/pico4-monado.socket",
            "usr/lib/systemd/system-sleep/pico4-fan",
            "usr/lib/systemd/logind.conf.d/50-pico4-power-key.conf",
            "usr/lib/systemd/user/pico4-onboarding.service",
            "usr/lib/systemd/user/steam.service.d/50-pico4.conf",
            "usr/lib/systemd/user/steamvr.service.d/50-pico4.conf",
            "usr/share/polkit-1/rules.d/50-pico4-timezone.rules",
            "usr/bin/steamos-polkit-helpers/steamos-set-timezone",
            "usr/lib/udev/rules.d/70-pico4-xr.rules",
            "etc/NetworkManager/system-connections/home-wifi.nmconnection",
            "var/lib/iwd/my-ssid.psk",
            "usr/lib/systemd/network/50-overpressure-usb.network",
            "usr/libexec/overpressure/preinit",
            "usr/bin/overpressure-settings",
            "usr/bin/atomupd-manager",
            "usr/share/libalpm/hooks/overpressure-spa-alsa.hook",
            "etc/systemd/coredump.conf.d/50-pico4-limit.conf",
            "etc/sysctl.d/50-pico4-memory.conf",
            "usr/lib/firmware/a650_zap.mdt",
            "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt",
            "usr/lib/firmware/qcom/a650_sqe.fw",
            "usr/lib/firmware/qcom/a650_gmu.bin",
            "usr/lib/pico4-stock-slam/pico4/pico4-slamd",
            "opt/steamvr/bin/vrserver",
            "home/steamos/.config/openvr/openvrpaths.vrpath",
            "root/.ssh/authorized_keys",
            "../etc/passwd",
        ]
        for path in forbidden_samples:
            errs = check_path_safety(path)
            self.assertTrue(errs, f"Expected safety policy to block /{path}")

    def test_content_scanner_blocks_udev_grants_creds_privileged_dropins_and_broken_libsh(self) -> None:
        # 1. Empty/comment-only udev override passes; permission grant fails
        self.assertEqual(
            scan_file_content_safety("etc/udev/rules.d/60-persistent-v4l.rules", b"# comment only\n"),
            [],
        )
        self.assertTrue(
            scan_file_content_safety(
                "etc/udev/rules.d/60-persistent-v4l.rules",
                b'SUBSYSTEM=="drm", GROUP="video", MODE="0660"\n',
            )
        )
        self.assertTrue(
            scan_file_content_safety(
                "etc/udev/rules.d/60-persistent-v4l.rules",
                b'ACTION=="add", RUN+="/bin/chmod 0666 /dev/foo"\n',
            )
        )

        # 2. Network config with credentials or DHCP server fails; ath11k quirk passes
        self.assertEqual(
            scan_file_content_safety("etc/iwd/main.conf", b"[DriverQuirks]\nDefaultInterface=ath11k_pci\n"),
            [],
        )
        self.assertTrue(
            scan_file_content_safety("etc/iwd/main.conf", b"[Security]\nPassphrase=secret123\n")
        )
        self.assertTrue(
            scan_file_content_safety(
                "usr/lib/systemd/network/10-pico4-wlan.link",
                b"[Network]\nDHCPServer=yes\n",
            )
        )

        # 3. User drop-in allowing only Environment= passes; ExecStart=/User=/Wants= fails
        self.assertEqual(
            scan_file_content_safety(
                "usr/lib/systemd/user/gamescope-session.service.d/50-pico4.conf",
                b"[Service]\nEnvironment=MESA_LOADER_DRIVER_OVERRIDE=zink\n",
            ),
            [],
        )
        self.assertTrue(
            scan_file_content_safety(
                "usr/lib/systemd/user/gamescope-session.service.d/50-pico4.conf",
                b"[Service]\nExecStart=/usr/bin/evil\n",
            )
        )

        # 4. Script sourcing unshipped /usr/libexec/overpressure/lib.sh or invoking sudo fails
        self.assertTrue(
            scan_file_content_safety(
                "usr/libexec/pico4/demo",
                b"#!/bin/bash\n. /usr/libexec/overpressure/lib.sh\n",
            )
        )
        self.assertTrue(
            scan_file_content_safety("usr/bin/demo", b"#!/bin/sh\nsudo rm -rf /tmp/x\n")
        )

    def test_mode_and_kind_checks_block_suid_world_writable_and_specials(self) -> None:
        self.assertTrue(check_entry_mode_and_kind("usr/bin/x", "file", 0o4755))
        self.assertTrue(check_entry_mode_and_kind("usr/bin/x", "file", 0o2755))
        self.assertTrue(check_entry_mode_and_kind("usr/bin/x", "file", 0o0666))
        self.assertTrue(check_entry_mode_and_kind("dev/null", "chr", 0o0600))
        self.assertEqual(check_entry_mode_and_kind("usr/bin/x", "file", 0o0755), [])

    def test_stager_rejects_bad_sha256_bad_sha256sums_proprietary_foreign_arch_and_suid(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-tgt-neg-") as td:
            root = Path(td)
            pkg_dir = root / "pkgs"
            pkg_dir.mkdir()

            # 1. Tampered package SHA-256
            p_good, sha_good = build_arch_pkg(
                pkg_dir / "demo-1.0-1-aarch64.pkg.tar.zst",
                pkgname="demo",
                entries=[{"name": "usr/bin/tool", "kind": "file", "data": make_minimal_elf64(), "mode": 0o755}],
            )
            sel_bad_sha = PackageSelection(
                pkgname="demo",
                filename=p_good.name,
                sha256="0" * 64,
                repo_layer="test",
                arch="aarch64",
                upstream_license="Unlicense",
                subsystem="xr",
                purpose="test",
                allow_exact=("usr/bin/tool",),
                required_paths=("usr/bin/tool",),
            )
            with self.assertRaises(StageError):
                stage_pico4_target(
                    pkg_dir, root / "out-bad-sha", selections_override=[sel_bad_sha], validate_xr=False
                )
            self.assertFalse((root / "out-bad-sha").exists())

            # 2. Tampered SHA256SUMS lockfile
            sums_file = root / "SHA256SUMS"
            sums_file.write_text(f"{sha_good}  {p_good.name}\n", encoding="utf-8")
            sel_good = PackageSelection(
                pkgname="demo",
                filename=p_good.name,
                sha256=sha_good,
                repo_layer="test",
                arch="aarch64",
                upstream_license="Unlicense",
                subsystem="xr",
                purpose="test",
                allow_exact=("usr/bin/tool",),
                required_paths=("usr/bin/tool",),
            )
            with self.assertRaises(Exception):
                stage_pico4_target(
                    pkg_dir,
                    root / "out-bad-sums",
                    sha256sums_path=sums_file,
                    selections_override=[sel_good],
                    expected_sha256sums_sha256="f" * 64,
                    validate_xr=False,
                )
            self.assertFalse((root / "out-bad-sums").exists())

            # 3. Proprietary license rejected by frico_system foss-only policy
            p_prop, sha_prop = build_arch_pkg(
                pkg_dir / "prop-1.0-1-aarch64.pkg.tar.zst",
                pkgname="prop",
                licenses=["custom:Valve-EULA"],
                entries=[{"name": "usr/bin/prop", "kind": "file", "data": make_minimal_elf64(), "mode": 0o755}],
            )
            sel_prop = PackageSelection(
                pkgname="prop",
                filename=p_prop.name,
                sha256=sha_prop,
                repo_layer="test",
                arch="aarch64",
                upstream_license="custom:Valve-EULA",
                subsystem="xr",
                purpose="test",
                allow_exact=("usr/bin/prop",),
                required_paths=("usr/bin/prop",),
            )
            with self.assertRaises(StageError):
                stage_pico4_target(
                    pkg_dir, root / "out-prop", selections_override=[sel_prop], validate_xr=False
                )

            # 4. Foreign x86_64 ELF disguised inside an arch=any package rejected
            p_x86, sha_x86 = build_arch_pkg(
                pkg_dir / "x86sneak-1.0-1-any.pkg.tar.zst",
                pkgname="x86sneak",
                arch="any",
                entries=[
                    {
                        "name": "usr/bin/sneaky",
                        "kind": "file",
                        "data": make_minimal_elf64(e_machine=62),  # EM_X86_64
                        "mode": 0o755,
                    }
                ],
            )
            sel_x86 = PackageSelection(
                pkgname="x86sneak",
                filename=p_x86.name,
                sha256=sha_x86,
                repo_layer="test",
                arch="any",
                upstream_license="Unlicense",
                subsystem="xr",
                purpose="test",
                allow_exact=("usr/bin/sneaky",),
                required_paths=("usr/bin/sneaky",),
            )
            with self.assertRaises(SafetyPolicyError):
                stage_pico4_target(
                    pkg_dir, root / "out-x86", selections_override=[sel_x86], validate_xr=False
                )
            self.assertFalse((root / "out-x86").exists())

            # 5. Setuid binary inside package rejected and cleaned up
            p_suid, sha_suid = build_arch_pkg(
                pkg_dir / "suidpkg-1.0-1-aarch64.pkg.tar.zst",
                pkgname="suidpkg",
                entries=[
                    {"name": "usr/bin/elev", "kind": "file", "data": make_minimal_elf64(), "mode": 0o4755}
                ],
            )
            sel_suid = PackageSelection(
                pkgname="suidpkg",
                filename=p_suid.name,
                sha256=sha_suid,
                repo_layer="test",
                arch="aarch64",
                upstream_license="Unlicense",
                subsystem="xr",
                purpose="test",
                allow_exact=("usr/bin/elev",),
                required_paths=("usr/bin/elev",),
            )
            with self.assertRaises(StageError):
                stage_pico4_target(
                    pkg_dir, root / "out-suid", selections_override=[sel_suid], validate_xr=False
                )

    def test_stager_never_executes_install_script_and_strips_unsafe_files(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-tgt-inst-") as td:
            root = Path(td)
            pkg_dir = root / "pkgs"
            canary = root / "install-ran-canary"
            p_mixed, sha_mixed = build_arch_pkg(
                pkg_dir / "mixed-1.0-1-any.pkg.tar.zst",
                pkgname="mixed",
                arch="any",
                install_script=f"post_install() {{ touch '{canary}'; }}\n",
                entries=[
                    {"name": "usr/bin/safe-tool", "kind": "file", "data": b"#!/bin/sh\necho ok\n", "mode": 0o755},
                    {"name": "etc/pam.d/pico4-session", "kind": "file", "data": b"session include system-login\n"},
                    {"name": "usr/lib/systemd/system-preset/50-bad.preset", "kind": "file", "data": b"enable bad.service\n"},
                    {"name": "usr/share/polkit-1/rules.d/50-bad.rules", "kind": "file", "data": b"polkit.addRule(...)\n"},
                    {"name": "usr/lib/udev/rules.d/70-pico4-xr.rules", "kind": "file", "data": b'SUBSYSTEM=="drm", MODE="0666"\n'},
                ],
            )
            sel = PackageSelection(
                pkgname="mixed",
                filename=p_mixed.name,
                sha256=sha_mixed,
                repo_layer="test",
                arch="any",
                upstream_license="Unlicense",
                subsystem="xr",
                purpose="test",
                allow_exact=("usr/bin/safe-tool",),
                required_paths=("usr/bin/safe-tool",),
            )
            out_dir = root / "staged"
            manifest = stage_pico4_target(
                pkg_dir, out_dir, selections_override=[sel], validate_xr=False
            )
            self.assertFalse(canary.exists(), ".INSTALL script must NEVER be executed")
            self.assertEqual(len(manifest["skipped_install_scripts"]), 1)
            self.assertEqual(manifest["omitted_entry_count"], 4)
            # Only safe-tool + frico provenance manifest exist in overlay
            self.assertTrue((out_dir / "overlay" / "usr/bin/safe-tool").is_file())
            self.assertFalse((out_dir / "overlay" / "etc/pam.d/pico4-session").exists())
            self.assertFalse((out_dir / "overlay" / "usr/lib/systemd/system-preset/50-bad.preset").exists())
            self.assertFalse((out_dir / "overlay" / "usr/share/polkit-1/rules.d/50-bad.rules").exists())
            self.assertFalse((out_dir / "overlay" / "usr/lib/udev/rules.d/70-pico4-xr.rules").exists())

    def test_refuses_existing_or_symlinked_output_and_detects_tampering_in_verify(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-tgt-conf-") as td:
            root = Path(td)
            pkg_dir = root / "pkgs"
            p_ok, sha_ok = build_arch_pkg(
                pkg_dir / "ok-1.0-1-any.pkg.tar.zst",
                pkgname="ok",
                arch="any",
                entries=[{"name": "etc/iwd/main.conf", "kind": "file", "data": b"[DriverQuirks]\nDefaultInterface=ath11k_pci\n"}],
            )
            sel = PackageSelection(
                pkgname="ok",
                filename=p_ok.name,
                sha256=sha_ok,
                repo_layer="test",
                arch="any",
                upstream_license="Unlicense",
                subsystem="network",
                purpose="test",
                allow_exact=("etc/iwd/main.conf",),
                required_paths=("etc/iwd/main.conf",),
            )
            out_dir = root / "fresh-out"
            stage_pico4_target(pkg_dir, out_dir, selections_override=[sel], validate_xr=False)

            # Existing output refused
            with self.assertRaises(StageError):
                stage_pico4_target(pkg_dir, out_dir, selections_override=[sel], validate_xr=False)

            # Symlinked ancestor refused
            real_sub = root / "real-sub"
            real_sub.mkdir()
            sym_sub = root / "sym-sub"
            sym_sub.symlink_to(real_sub)
            with self.assertRaises(StageError):
                stage_pico4_target(pkg_dir, sym_sub / "child", selections_override=[sel], validate_xr=False)

            # Clean verify passes first
            ver_ok = verify_staged_target(out_dir, validate_xr=False)
            self.assertTrue(ver_ok["verified"], ver_ok["errors"])

            # Injecting an untracked file fails verify
            (out_dir / "overlay" / "etc/iwd/extra.conf").write_text("bad\n", encoding="utf-8")
            ver_extra = verify_staged_target(out_dir, validate_xr=False)
            self.assertFalse(ver_extra["verified"])
            self.assertTrue(any("Unexpected" in e for e in ver_extra["errors"]))
            (out_dir / "overlay" / "etc/iwd/extra.conf").unlink()

            # Tampering with file bytes fails verify
            (out_dir / "overlay" / "etc/iwd/main.conf").write_text("[Security]\nPassphrase=oops\n", encoding="utf-8")
            ver_bad = verify_staged_target(out_dir, validate_xr=False)
            self.assertFalse(ver_bad["verified"])
            self.assertTrue(any("SHA-256 mismatch" in e for e in ver_bad["errors"]))
            self.assertTrue(any("credentials" in e for e in ver_bad["errors"]))

    def test_xr_contract_validator_catches_conflicting_steam_frame_driver(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-tgt-xrneg-") as td:
            root = Path(td)
            pkg_dir = root / "pkgs"
            blobs = valid_steamvr_contract_blobs()
            bad_settings = json.loads(blobs["vrsettings"].decode("utf-8"))
            bad_settings["driver_cv"]["enable"] = True  # Conflicting Steam Frame driver!

            p_sess, sha_sess = build_arch_pkg(
                pkg_dir / "pico4-session-1.0-1-any.pkg.tar.zst",
                pkgname="pico4-session",
                arch="any",
                entries=[
                    {"name": "usr/share/pico4/openvrpaths.vrpath", "kind": "file", "data": blobs["openvrpaths"]},
                    {
                        "name": "usr/share/pico4/steamvr.vrsettings",
                        "kind": "file",
                        "data": json.dumps(bad_settings).encode("utf-8"),
                    },
                ],
            )
            sel = PackageSelection(
                pkgname="pico4-session",
                filename=p_sess.name,
                sha256=sha_sess,
                repo_layer="test",
                arch="any",
                upstream_license="Unlicense",
                subsystem="session-config",
                purpose="test",
                allow_exact=("usr/share/pico4/openvrpaths.vrpath", "usr/share/pico4/steamvr.vrsettings"),
                required_paths=("usr/share/pico4/openvrpaths.vrpath", "usr/share/pico4/steamvr.vrsettings"),
            )
            out_dir = root / "bad-xr-out"
            with self.assertRaises(StageError) as ctx:
                stage_pico4_target(pkg_dir, out_dir, selections_override=[sel], validate_xr=True)
            self.assertIn("driver_cv", str(ctx.exception))
            # Cleaned up on failure!
            self.assertFalse(out_dir.exists())

    def test_verify_rejects_empty_overlay_and_malformed_manifests_cleanly(self) -> None:
        """Regression tests for false-success empty overlays and unhandled AttributeError/KeyError."""
        empty_sha = hashlib.sha256(b"").hexdigest()

        with tempfile.TemporaryDirectory(prefix="frico-tgt-malformed-") as td:
            root = Path(td)

            def _make_stage(name: str, payload: object) -> Path:
                d = root / name
                d.mkdir(mode=0o700)
                os.chmod(d, 0o700)
                ov = d / "overlay"
                ov.mkdir(mode=0o755)
                os.chmod(ov, 0o755)
                (d / "manifest.json").write_text(json.dumps(payload), encoding="utf-8")
                os.chmod(d / "manifest.json", 0o600)
                return d

            # 1. Exact reported false-success case: empty overlay + empty staged_files + empty sha256
            s_empty = _make_stage(
                "empty-false-success",
                {"staged_files": [], "overlay_tree_sha256": empty_sha},
            )
            res_empty = verify_staged_target(s_empty, validate_xr=False)
            self.assertFalse(res_empty["verified"])
            self.assertEqual(res_empty["checked_files"], 0)
            self.assertFalse(res_empty["proves_release_authenticity"])
            self.assertEqual(res_empty["verification_scope"], "self_supplied_manifest_and_policy")
            self.assertTrue(any("empty" in e.lower() or "non-empty" in e.lower() for e in res_empty["errors"]))

            # 2. [null] in staged_files must fail cleanly without AttributeError
            s_null = _make_stage(
                "null-entry",
                {"staged_files": [None], "overlay_tree_sha256": empty_sha},
            )
            res_null = verify_staged_target(s_null, validate_xr=False)
            self.assertFalse(res_null["verified"])
            self.assertTrue(any("staged_files[0]" in e for e in res_null["errors"]))

            # 3. Incomplete staged_files dict must fail cleanly without KeyError
            s_partial = _make_stage(
                "partial-entry",
                {"staged_files": [{"relative_path": "usr/bin/foo"}], "overlay_tree_sha256": empty_sha},
            )
            res_partial = verify_staged_target(s_partial, validate_xr=False)
            self.assertFalse(res_partial["verified"])
            self.assertTrue(any("kind" in e for e in res_partial["errors"]))

            # 4. Non-object JSON root ([]) fails cleanly
            s_list = _make_stage("list-root", [])
            res_list = verify_staged_target(s_list, validate_xr=False)
            self.assertFalse(res_list["verified"])

            # 5. Declared profile='default' with forged minimal payload must fail completeness checks
            s_forged_default = _make_stage(
                "forged-default",
                {
                    "schema_version": 1,
                    "generator": "frico_target",
                    "frico_license": "MIT",
                    "profile": "default",
                    "boot_ready": False,
                    "flashable_image": False,
                    "upstream_pin": {
                        "repository": "overpressure/packages",
                        "tag": "2026.12.6",
                        "commit": "a78867170d00cbc4cfc6854eb6968813da10eaf3",
                        "sha256sums_sha256": "f9537f85957a8a3dda7c318dff34c28239671c569184147c8dc86588921882e8",
                    },
                    "packages": [
                        {
                            "pkgname": "sm8250-base",
                            "pkgver": "2026.11.25-1",
                            "filename": "sm8250-base-2026.11.25-1-any.pkg.tar.zst",
                            "sha256": "f467067cac82e293e897177f89d11111b6789bf0ec009b164ad7af998694fb08",
                            "arch": "any",
                            "licenses": ["Unlicense"],
                            "staged_entry_count": 1,
                        }
                    ],
                    "staged_entry_count": 1,
                    "staged_files": [
                        {
                            "relative_path": "usr/libexec/sm8250/persist",
                            "kind": "file",
                            "mode": "0755",
                            "size_bytes": 4,
                            "sha256": hashlib.sha256(b"test").hexdigest(),
                            "source_package": "sm8250-base",
                            "license": "Unlicense",
                        }
                    ],
                    "overlay_tree_sha256": empty_sha,
                },
            )
            res_forged = verify_staged_target(s_forged_default, validate_xr=False)
            self.assertFalse(res_forged["verified"])
            self.assertTrue(any("missing required packages" in e for e in res_forged["errors"]))
            self.assertTrue(any("embedded provenance" in e for e in res_forged["errors"]))

    def test_verify_embedded_provenance_tamper_and_authenticity_scope(self) -> None:
        """Verify checks embedded provenance coherence and distinguishes self-supplied vs pinned scope."""
        with tempfile.TemporaryDirectory(prefix="frico-tgt-prov-") as td:
            root = Path(td)
            pkg_dir = root / "pkgs"
            p_ok, sha_ok = build_arch_pkg(
                pkg_dir / "ok-1.0-1-any.pkg.tar.zst",
                pkgname="ok",
                arch="any",
                entries=[{"name": "etc/iwd/main.conf", "kind": "file", "data": b"[DriverQuirks]\nDefaultInterface=ath11k_pci\n"}],
            )
            sel = PackageSelection(
                pkgname="ok",
                filename=p_ok.name,
                sha256=sha_ok,
                repo_layer="test",
                arch="any",
                upstream_license="Unlicense",
                subsystem="network",
                purpose="test",
                allow_exact=("etc/iwd/main.conf",),
                required_paths=("etc/iwd/main.conf",),
            )
            out_dir = root / "staged"
            man = stage_pico4_target(pkg_dir, out_dir, selections_override=[sel], validate_xr=False)

            # Self-supplied manifest verification: honest scope, never claims release authenticity
            v_self = verify_staged_target(out_dir, validate_xr=False)
            self.assertTrue(v_self["verified"], v_self["errors"])
            self.assertEqual(v_self["verification_scope"], "self_supplied_manifest_and_policy")
            self.assertFalse(v_self["proves_release_authenticity"])

            # Matching an explicit independent tree pin switches scope to pinned_manifest_and_policy
            v_pin = verify_staged_target(
                out_dir,
                validate_xr=False,
                expected_tree_sha256=man["overlay_tree_sha256"],
            )
            self.assertTrue(v_pin["verified"], v_pin["errors"])
            self.assertEqual(v_pin["verification_scope"], "pinned_manifest_and_policy")
            self.assertFalse(v_pin["proves_release_authenticity"])

            # Wrong expected tree pin fails
            v_bad_pin = verify_staged_target(
                out_dir,
                validate_xr=False,
                expected_tree_sha256="0" * 64,
            )
            self.assertFalse(v_bad_pin["verified"])
            self.assertTrue(any("expected pin" in e for e in v_bad_pin["errors"]))

            # Tampering embedded provenance JSON (even if outer manifest sha256 is recomputed!) fails coherence
            emb_path = out_dir / "overlay" / "usr/share/frico/pico4-target-manifest.json"
            emb = json.loads(emb_path.read_text(encoding="utf-8"))
            emb["packages"][0]["sha256"] = "a" * 64
            new_emb_bytes = (json.dumps(emb, indent=2) + "\n").encode("utf-8")
            emb_path.write_bytes(new_emb_bytes)
            # Re-sign outer manifest to simulate self-consistent forged manifest with mismatched provenance
            outer = json.loads((out_dir / "manifest.json").read_text(encoding="utf-8"))
            for item in outer["staged_files"]:
                if item["relative_path"] == "usr/share/frico/pico4-target-manifest.json":
                    item["sha256"] = hashlib.sha256(new_emb_bytes).hexdigest()
                    item["size_bytes"] = len(new_emb_bytes)
            from frico_target.stager import compute_overlay_tree_sha256

            outer["overlay_tree_sha256"] = compute_overlay_tree_sha256(outer["staged_files"])
            (out_dir / "manifest.json").write_text(json.dumps(outer, indent=2), encoding="utf-8")

            v_mismatch = verify_staged_target(out_dir, validate_xr=False)
            self.assertFalse(v_mismatch["verified"])
            self.assertTrue(any("embedded provenance" in e for e in v_mismatch["errors"]))

    def test_umask_077_preserves_public_overlay_dir_traversal_and_verify_detects_0700_dir(self) -> None:
        """Staging under umask 077 must keep stage_dir 0700 while overlay/ and subdirs are 0755."""
        with tempfile.TemporaryDirectory(prefix="frico-tgt-umask-") as td:
            root = Path(td)
            pkg_dir = root / "pkgs"
            p_ok, sha_ok = build_arch_pkg(
                pkg_dir / "um-1.0-1-any.pkg.tar.zst",
                pkgname="um",
                arch="any",
                entries=[
                    {"name": "usr/share/pico4/cfg.json", "kind": "file", "data": b"{}\n", "mode": 0o644},
                    {"name": "usr/bin/helper", "kind": "file", "data": b"#!/bin/sh\necho hi\n", "mode": 0o755},
                ],
            )
            out_dir = root / "staged-umask077"
            target_src = str(Path(__file__).resolve().parents[1] / "src")

            # Run staging inside an isolated child process with umask 077 (never mutating host/parent umask)
            child_code = f"""
import os
from pathlib import Path
from frico_target.catalog import PackageSelection
from frico_target.stager import stage_pico4_target

os.umask(0o077)
sel = PackageSelection(
    pkgname="um",
    filename={p_ok.name!r},
    sha256={sha_ok!r},
    repo_layer="test",
    arch="any",
    upstream_license="Unlicense",
    subsystem="xr",
    purpose="umask test",
    allow_exact=("usr/share/pico4/cfg.json", "usr/bin/helper"),
    required_paths=("usr/share/pico4/cfg.json", "usr/bin/helper"),
)
stage_pico4_target(Path({str(pkg_dir)!r}), Path({str(out_dir)!r}), selections_override=[sel], validate_xr=False)
"""
            env = dict(os.environ, PYTHONPATH=target_src, PYTHONDONTWRITEBYTECODE="1")
            proc = subprocess.run([sys.executable, "-c", child_code], env=env, capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)

            # Private outer root (0700) + manifest (0600), public traversal overlay/ & subdirs (0755)
            self.assertEqual(stat.S_IMODE(out_dir.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE((out_dir / "manifest.json").stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE((out_dir / "overlay").stat().st_mode), 0o755)
            for rel_d in ("usr", "usr/bin", "usr/share", "usr/share/pico4", "usr/share/frico"):
                self.assertEqual(
                    stat.S_IMODE((out_dir / "overlay" / rel_d).stat().st_mode),
                    0o755,
                    f"Expected 0755 on overlay/{rel_d} under umask 077",
                )
            self.assertEqual(stat.S_IMODE((out_dir / "overlay" / "usr/share/pico4/cfg.json").stat().st_mode), 0o644)
            self.assertEqual(stat.S_IMODE((out_dir / "overlay" / "usr/bin/helper").stat().st_mode), 0o755)

            v_ok = verify_staged_target(out_dir, validate_xr=False)
            self.assertTrue(v_ok["verified"], v_ok["errors"])

            # Restricting an overlay subdirectory to 0700 must be caught by verify_staged_target
            os.chmod(out_dir / "overlay" / "usr/share/pico4", 0o700)
            v_bad = verify_staged_target(out_dir, validate_xr=False)
            self.assertFalse(v_bad["verified"])
            self.assertTrue(any("0755" in e for e in v_bad["errors"]))
            os.chmod(out_dir / "overlay" / "usr/share/pico4", 0o755)

    def test_verify_embedded_provenance_never_follows_intermediate_dir_symlinks(self) -> None:
        """Replacing intermediate dirs (usr/share/frico or usr) with symlinks must never open outside files."""
        import shutil
        from unittest import mock
        from frico_target import verifier as verifier_mod

        with tempfile.TemporaryDirectory(prefix="frico-tgt-emb-symlink-") as td:
            root = Path(td)
            pkg_dir = root / "pkgs"
            p_ok, sha_ok = build_arch_pkg(
                pkg_dir / "sy-1.0-1-any.pkg.tar.zst",
                pkgname="sy",
                arch="any",
                entries=[
                    {"name": "usr/share/pico4/cfg.json", "kind": "file", "data": b"{}\n", "mode": 0o644},
                ],
            )
            sel = PackageSelection(
                pkgname="sy",
                filename=p_ok.name,
                sha256=sha_ok,
                repo_layer="test",
                arch="any",
                upstream_license="Unlicense",
                subsystem="xr",
                purpose="intermediate symlink test",
                allow_exact=("usr/share/pico4/cfg.json",),
                required_paths=("usr/share/pico4/cfg.json",),
            )
            out_dir = root / "staged"
            manifest = stage_pico4_target(
                pkg_dir,
                out_dir,
                selections_override=[sel],
                validate_xr=False,
            )

            # Create an outside directory with a distinctive malformed JSON canary
            outside_frico = root / "outside-frico"
            outside_frico.mkdir()
            (outside_frico / "pico4-target-manifest.json").write_text(
                '{"generator": "CANARY_OUTSIDE_FILE_MUST_NOT_BE_READ"}\n',
                encoding="utf-8",
            )

            # Case 1: Replace overlay/usr/share/frico with a symlink to outside_frico
            frico_dir = out_dir / "overlay/usr/share/frico"
            shutil.rmtree(frico_dir)
            os.symlink(str(outside_frico), frico_dir)

            with mock.patch.object(
                verifier_mod,
                "_verify_embedded_provenance",
                wraps=verifier_mod._verify_embedded_provenance,
            ) as spy_emb:
                res1 = verify_staged_target(out_dir, validate_xr=True)
                self.assertFalse(res1["verified"])
                self.assertEqual(spy_emb.call_count, 0, "_verify_embedded_provenance must not run when file was not reached in verified walk")
                self.assertTrue(
                    any("not encountered as a real regular file" in e for e in res1["errors"]),
                    res1["errors"],
                )
                self.assertFalse(
                    any("CANARY_OUTSIDE_FILE" in e for e in res1["errors"]),
                    res1["errors"],
                )

            # Direct call to _verify_embedded_provenance via overlay_fd must ALSO refuse the intermediate symlink
            overlay_fd = os.open(
                out_dir / "overlay",
                os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0),
            )
            try:
                direct_errs = verifier_mod._verify_embedded_provenance(
                    overlay_fd,
                    manifest,
                    {p["pkgname"]: p for p in manifest["packages"]},
                    include_standalone_session=False,
                )
            finally:
                os.close(overlay_fd)
            self.assertTrue(direct_errs)
            self.assertTrue(
                any("refused or missing intermediate directory" in e for e in direct_errs),
                direct_errs,
            )
            self.assertFalse(any("CANARY_OUTSIDE_FILE" in e for e in direct_errs))

            # Case 2: Replace overlay/usr itself with a symlink to an outside tree
            outside_usr = root / "outside-usr"
            (outside_usr / "share/frico").mkdir(parents=True)
            (outside_usr / "share/frico/pico4-target-manifest.json").write_text(
                '{"generator": "CANARY_OUTSIDE_USR_MUST_NOT_BE_READ"}\n',
                encoding="utf-8",
            )
            shutil.rmtree(out_dir / "overlay/usr")
            os.symlink(str(outside_usr), out_dir / "overlay/usr")

            with mock.patch.object(
                verifier_mod,
                "_verify_embedded_provenance",
                wraps=verifier_mod._verify_embedded_provenance,
            ) as spy_emb2:
                res2 = verify_staged_target(out_dir, validate_xr=True)
                self.assertFalse(res2["verified"])
                self.assertEqual(spy_emb2.call_count, 0)
                self.assertFalse(any("CANARY_OUTSIDE_USR" in e for e in res2["errors"]))

    def test_dsp_runtime_helper_legacy_vs_claimed_tamper_mode_omission_and_sourceless_lazy_load(self) -> None:
        """Verify independent pin enforcement and legacy compatibility without an ELF build input."""
        import py_compile
        import shutil
        from unittest import mock

        from frico_target.dsp_helper_asset import (
            DSP_RUNTIME_ELF,
            DSP_RUNTIME_HELPER_REL,
            DSP_RUNTIME_INPUT_ENV,
            DSP_RUNTIME_LEGACY,
            MAX_DSP_RUNTIME_HELPER_BYTES,
            DspHelperAssetError,
            dsp_helper_identity,
            is_static_aarch64_dsp_elf,
            load_trusted_dsp_runtime_payload,
        )
        import frico_target.stager as stager_mod
        from frico_target.stager import compute_overlay_tree_sha256, plan_target_staging
        from test_staging_and_system_handoff import _synthetic_curated_catalog

        historical_rust_sha = "0718905731338c88bdd8f3313231f9eeb74098f59a53804012691eb204c7b6b3"
        self.assertNotEqual(DSP_RUNTIME_ELF.sha256, historical_rust_sha)
        historical_id = dsp_helper_identity(historical_rust_sha)
        self.assertIsNotNone(historical_id)
        assert historical_id is not None
        self.assertEqual((historical_id.size, historical_id.elf_arch), (586088, "aarch64"))
        self.assertEqual(dsp_helper_identity(DSP_RUNTIME_LEGACY.sha256), DSP_RUNTIME_LEGACY)
        self.assertGreaterEqual(MAX_DSP_RUNTIME_HELPER_BYTES, historical_id.size)

        trusted_bytes, trusted_sha = load_trusted_dsp_runtime_payload()
        self.assertTrue(is_static_aarch64_dsp_elf(trusted_bytes))
        wrong_machine = bytearray(trusted_bytes)
        wrong_machine[18:20] = (62).to_bytes(2, "little")
        self.assertFalse(is_static_aarch64_dsp_elf(bytes(wrong_machine)))
        interpreter = bytearray(trusted_bytes)
        phoff = int.from_bytes(trusted_bytes[32:40], "little")
        interpreter[phoff : phoff + 4] = (3).to_bytes(4, "little")
        self.assertFalse(is_static_aarch64_dsp_elf(bytes(interpreter)))

        # 1. Safety policy blocks /usr/libexec/frico/pico4-dsp-runtime unless explicitly permitted
        self.assertTrue(check_path_safety(DSP_RUNTIME_HELPER_REL))
        self.assertEqual(check_path_safety(DSP_RUNTIME_HELPER_REL, allow_dsp_runtime_helper=True), [])
        self.assertTrue(scan_file_content_safety(DSP_RUNTIME_HELPER_REL, trusted_bytes))
        self.assertEqual(
            scan_file_content_safety(DSP_RUNTIME_HELPER_REL, trusted_bytes, allow_dsp_runtime_helper=True),
            [],
        )

        def _resign(stage_dir: Path) -> dict:
            emb_path = stage_dir / "overlay/usr/share/frico/pico4-target-manifest.json"
            emb_raw = emb_path.read_bytes()
            outer = json.loads((stage_dir / "manifest.json").read_text(encoding="utf-8"))
            for item in outer["staged_files"]:
                if item["relative_path"] == "usr/share/frico/pico4-target-manifest.json":
                    item["sha256"] = hashlib.sha256(emb_raw).hexdigest()
                    item["size_bytes"] = len(emb_raw)
            outer["staged_files"].sort(key=lambda r: r["relative_path"])
            outer["staged_entry_count"] = len(outer["staged_files"])
            outer["overlay_tree_sha256"] = compute_overlay_tree_sha256(outer["staged_files"])
            (stage_dir / "manifest.json").write_text(json.dumps(outer, indent=2) + "\n", encoding="utf-8")
            return outer

        with tempfile.TemporaryDirectory(prefix="frico-tgt-dsp-neg-") as td:
            root = Path(td)
            pkg_dir = root / "pkgs"
            with _synthetic_curated_catalog(pkg_dir) as (sums_path, sums_sha):
                base_def = root / "base-default"
                stage_pico4_target(
                    pkg_dir,
                    base_def,
                    sha256sums_path=sums_path,
                    profile="default",
                    work_dir=root / "work",
                    validate_xr=True,
                    expected_sha256sums_sha256=sums_sha,
                )
                base_xr = root / "base-xrcore"
                stage_pico4_target(
                    pkg_dir,
                    base_xr,
                    sha256sums_path=sums_path,
                    profile="xr-core",
                    work_dir=root / "work",
                    validate_xr=True,
                    expected_sha256sums_sha256=sums_sha,
                )

                # 2. Genuine legacy default stage (never claimed helper) needs no staging input.
                legacy_dir = root / "legacy-default"
                shutil.copytree(base_def, legacy_dir, symlinks=True)
                os.chmod(legacy_dir, 0o700)
                (legacy_dir / "overlay" / DSP_RUNTIME_HELPER_REL).unlink()
                (legacy_dir / "overlay/usr/libexec/frico").rmdir()
                emb_leg = json.loads(
                    (legacy_dir / "overlay/usr/share/frico/pico4-target-manifest.json").read_text(encoding="utf-8")
                )
                emb_leg.pop("dsp_runtime_helper", None)
                (legacy_dir / "overlay/usr/share/frico/pico4-target-manifest.json").write_text(
                    json.dumps(emb_leg, indent=2, sort_keys=True) + "\n", encoding="utf-8"
                )
                out_leg = json.loads((legacy_dir / "manifest.json").read_text(encoding="utf-8"))
                out_leg.pop("include_dsp_runtime_helper", None)
                out_leg.pop("dsp_runtime_helper", None)
                out_leg["staged_files"] = [
                    r for r in out_leg["staged_files"] if r["relative_path"] != DSP_RUNTIME_HELPER_REL
                ]
                (legacy_dir / "manifest.json").write_text(json.dumps(out_leg, indent=2) + "\n", encoding="utf-8")
                _resign(legacy_dir)
                with mock.patch.dict(os.environ, {DSP_RUNTIME_INPUT_ENV: "/unused/staging/input"}):
                    v_leg = verify_staged_target(legacy_dir, validate_xr=True)
                self.assertTrue(v_leg["verified"], v_leg["errors"])
                self.assertFalse(v_leg["include_dsp_runtime_helper"])

                # 3. Explicit include_dsp_runtime_helper=false on default is refused (not legacy)
                explicit_false = root / "default-explicit-false"
                shutil.copytree(legacy_dir, explicit_false, symlinks=True)
                os.chmod(explicit_false, 0o700)
                out_ef = json.loads((explicit_false / "manifest.json").read_text(encoding="utf-8"))
                out_ef["include_dsp_runtime_helper"] = False
                (explicit_false / "manifest.json").write_text(json.dumps(out_ef, indent=2) + "\n", encoding="utf-8")
                v_ef = verify_staged_target(explicit_false, validate_xr=True)
                self.assertFalse(v_ef["verified"])
                self.assertTrue(any("explicitly declares include_dsp_runtime_helper=false" in e for e in v_ef["errors"]))

                # 4. Partial strip: outer omits helper while embedded provenance still claims it -> refused
                partial_strip = root / "default-partial-strip"
                shutil.copytree(legacy_dir, partial_strip, symlinks=True)
                os.chmod(partial_strip, 0o700)
                emb_ps = json.loads(
                    (partial_strip / "overlay/usr/share/frico/pico4-target-manifest.json").read_text(encoding="utf-8")
                )
                emb_ps["dsp_runtime_helper"] = {
                    "manual_only": True,
                    "enabled_by_default": False,
                    "services_activated": False,
                    "helper": "/" + DSP_RUNTIME_HELPER_REL,
                    "mode": "0755",
                    "sha256": trusted_sha,
                }
                (partial_strip / "overlay/usr/share/frico/pico4-target-manifest.json").write_text(
                    json.dumps(emb_ps, indent=2, sort_keys=True) + "\n", encoding="utf-8"
                )
                _resign(partial_strip)
                v_ps = verify_staged_target(partial_strip, validate_xr=True)
                self.assertFalse(v_ps["verified"])
                self.assertTrue(any("unexpected dsp_runtime_helper" in e for e in v_ps["errors"]))

                # 5. Claimed stage with missing on-disk helper -> refused
                missing_disk = root / "claimed-missing-disk"
                shutil.copytree(base_def, missing_disk, symlinks=True)
                os.chmod(missing_disk, 0o700)
                (missing_disk / "overlay" / DSP_RUNTIME_HELPER_REL).unlink()
                v_miss = verify_staged_target(missing_disk, validate_xr=True)
                self.assertFalse(v_miss["verified"])
                self.assertTrue(any(DSP_RUNTIME_HELPER_REL in e for e in v_miss["errors"]))

                # 6. Tampered helper bytes WITH self-consistent re-signed outer + embedded manifests -> refused against trusted copy!
                tampered = root / "claimed-tampered-resigned"
                shutil.copytree(base_def, tampered, symlinks=True)
                os.chmod(tampered, 0o700)
                evil_bytes = trusted_bytes[:-1] + bytes((trusted_bytes[-1] ^ 1,))
                self.assertTrue(is_static_aarch64_dsp_elf(evil_bytes))
                evil_sha = hashlib.sha256(evil_bytes).hexdigest()
                (tampered / "overlay" / DSP_RUNTIME_HELPER_REL).write_bytes(evil_bytes)
                os.chmod(tampered / "overlay" / DSP_RUNTIME_HELPER_REL, 0o755)
                emb_t = json.loads(
                    (tampered / "overlay/usr/share/frico/pico4-target-manifest.json").read_text(encoding="utf-8")
                )
                emb_t["dsp_runtime_helper"]["sha256"] = evil_sha
                (tampered / "overlay/usr/share/frico/pico4-target-manifest.json").write_text(
                    json.dumps(emb_t, indent=2, sort_keys=True) + "\n", encoding="utf-8"
                )
                out_t = json.loads((tampered / "manifest.json").read_text(encoding="utf-8"))
                out_t["dsp_runtime_helper"]["sha256"] = evil_sha
                for item in out_t["staged_files"]:
                    if item["relative_path"] == DSP_RUNTIME_HELPER_REL:
                        item["sha256"] = evil_sha
                        item["size_bytes"] = len(evil_bytes)
                (tampered / "manifest.json").write_text(json.dumps(out_t, indent=2) + "\n", encoding="utf-8")
                _resign(tampered)
                v_tamp = verify_staged_target(tampered, validate_xr=True)
                self.assertFalse(v_tamp["verified"])
                self.assertTrue(any("independent pin" in e for e in v_tamp["errors"]), v_tamp["errors"])
                with self.assertRaisesRegex(DspHelperAssetError, "independent Rust pin"):
                    load_trusted_dsp_runtime_payload(tampered / "overlay" / DSP_RUNTIME_HELPER_REL)

                # 7. Wrong mode (0644 instead of 0755, even re-signed) and symlink replacement -> refused
                bad_mode = root / "claimed-bad-mode"
                shutil.copytree(base_def, bad_mode, symlinks=True)
                os.chmod(bad_mode, 0o700)
                os.chmod(bad_mode / "overlay" / DSP_RUNTIME_HELPER_REL, 0o644)
                out_m = json.loads((bad_mode / "manifest.json").read_text(encoding="utf-8"))
                for item in out_m["staged_files"]:
                    if item["relative_path"] == DSP_RUNTIME_HELPER_REL:
                        item["mode"] = "0644"
                (bad_mode / "manifest.json").write_text(json.dumps(out_m, indent=2) + "\n", encoding="utf-8")
                _resign(bad_mode)
                v_mode = verify_staged_target(bad_mode, validate_xr=True)
                self.assertFalse(v_mode["verified"])

                sym_dir = root / "claimed-symlink"
                shutil.copytree(base_def, sym_dir, symlinks=True)
                os.chmod(sym_dir, 0o700)
                (sym_dir / "overlay" / DSP_RUNTIME_HELPER_REL).unlink()
                (sym_dir / "overlay" / DSP_RUNTIME_HELPER_REL).symlink_to("/usr/bin/true")
                v_sym = verify_staged_target(sym_dir, validate_xr=True)
                self.assertFalse(v_sym["verified"])

                # 8. xr-core containing stray DSP helper on disk or claiming include_dsp_runtime_helper=true -> refused
                xr_stray = root / "xrcore-stray-helper"
                shutil.copytree(base_xr, xr_stray, symlinks=True)
                os.chmod(xr_stray, 0o700)
                (xr_stray / "overlay/usr/libexec/frico").mkdir(parents=True, mode=0o755)
                (xr_stray / "overlay" / DSP_RUNTIME_HELPER_REL).write_bytes(trusted_bytes)
                os.chmod(xr_stray / "overlay" / DSP_RUNTIME_HELPER_REL, 0o755)
                v_xr_stray = verify_staged_target(xr_stray, validate_xr=True)
                self.assertFalse(v_xr_stray["verified"])

                # 9. Missing/symlink trusted source fails cleanly when requested, while unrelated commands succeed
                sym_src = root / "dsp_runtime_link"
                sym_src.symlink_to(base_def / "overlay" / DSP_RUNTIME_HELPER_REL)
                with self.assertRaises(DspHelperAssetError):
                    load_trusted_dsp_runtime_payload(root / "nonexistent")
                with self.assertRaises(DspHelperAssetError):
                    load_trusted_dsp_runtime_payload(sym_src)

                with mock.patch.dict(os.environ, {DSP_RUNTIME_INPUT_ENV: ""}):
                    with self.assertRaises(StageError):
                        stage_pico4_target(
                            pkg_dir,
                            root / "fail-default-no-src",
                            sha256sums_path=sums_path,
                            profile="default",
                            work_dir=root / "work",
                            expected_sha256sums_sha256=sums_sha,
                        )
                    self.assertFalse((root / "fail-default-no-src").exists())
                    # Unrelated plan and xr-core stage succeed without helper source
                    self.assertTrue(plan_target_staging(profile="default")["include_dsp_runtime_helper"])
                    ok_xr = root / "ok-xr-no-src"
                    stage_pico4_target(
                        pkg_dir,
                        ok_xr,
                        sha256sums_path=sums_path,
                        profile="xr-core",
                        work_dir=root / "work",
                        expected_sha256sums_sha256=sums_sha,
                    )
                    self.assertTrue((ok_xr / "manifest.json").is_file())

                with mock.patch.dict(os.environ, {DSP_RUNTIME_INPUT_ENV: ""}):
                    v_nosrc = verify_staged_target(base_def, validate_xr=True)
                    self.assertTrue(v_nosrc["verified"], v_nosrc["errors"])

            # 10. True sourceless .pyc-only import: zero import-time source read; plan/prerequisites succeed; lazy load fails cleanly
            src_pkg = Path(stager_mod.__file__).resolve().parent
            pyc_root = root / "pyc-only"
            pyc_pkg = pyc_root / "frico_target"
            pyc_pkg.mkdir(parents=True, mode=0o700)
            for mod_name in (
                "__init__.py",
                "_imports.py",
                "_staged_overlay.py",
                "catalog.py",
                "dsp_helper_asset.py",
                "standalone_session.py",
                "safety.py",
                "stager.py",
                "verifier.py",
                "cli.py",
            ):
                py_compile.compile(
                    str(src_pkg / mod_name),
                    cfile=str(pyc_pkg / (Path(mod_name).stem + ".pyc")),
                    dfile=f"/sourceless/frico_target/{mod_name}",
                    doraise=True,
                )
            self.assertEqual(list(pyc_pkg.glob("*.py")), [])
            repo_sys_src = str(Path(__file__).resolve().parents[2] / "system" / "src")
            probe = (
                "import io, json, sys\n"
                "from contextlib import redirect_stdout\n"
                "sys.path.insert(0, sys.argv[2])\n"
                "sys.path.insert(0, sys.argv[1])\n"
                "import frico_target.cli as cli\n"
                "import frico_target.dsp_helper_asset as dha\n"
                "buf = io.StringIO()\n"
                "with redirect_stdout(buf):\n"
                "    assert cli.main(['plan', '--format', 'json']) == 0\n"
                "assert json.loads(buf.getvalue())['include_dsp_runtime_helper'] is True\n"
                "buf2 = io.StringIO()\n"
                "with redirect_stdout(buf2):\n"
                "    assert cli.main(['prerequisites', '--format', 'json']) == 0\n"
                "try:\n"
                "    dha.load_trusted_dsp_runtime_payload()\n"
                "    raise SystemExit(99)\n"
                "except dha.DspHelperAssetError:\n"
                "    pass\n"
            )
            env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONDONTWRITEBYTECODE": "1"}
            proc = subprocess.run(
                [sys.executable, "-I", "-c", probe, str(pyc_root), repo_sys_src],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=20,
            )
            self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr!r}")


if __name__ == "__main__":
    unittest.main()
