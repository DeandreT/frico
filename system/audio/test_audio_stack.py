# SPDX-License-Identifier: MIT
"""Isolated offline unit and regression tests for system/audio/ diagnostics."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import sys
import tarfile
import tempfile
import unittest

if sys.version_info >= (3, 14):
    try:
        from compression import zstd as _stdlib_zstd
    except ImportError:  # pragma: no cover
        _stdlib_zstd = None
else:
    _stdlib_zstd = None

AUDIO_DIR = Path(__file__).resolve().parent
REPO_ROOT = AUDIO_DIR.parents[1]
for _p in (
    str(AUDIO_DIR),
    str(REPO_ROOT / "system" / "src"),
    str(REPO_ROOT / "system"),
):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import check_audio_stack as audio_mod
from tests.fixtures import make_minimal_elf64


def _make_pkg(
    dst: Path,
    *,
    pkgname: str,
    pkgver: str,
    arch: str = "aarch64",
    licenses: list[str],
    depends: list[str],
    files: dict[str, bytes],
) -> tuple[Path, str]:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        lines = [
            f"pkgname = {pkgname}",
            f"pkgver = {pkgver}",
            f"arch = {arch}",
            *[f"license = {lic}" for lic in licenses],
            *[f"depend = {dep}" for dep in depends],
            "",
        ]
        pi_bytes = "\n".join(lines).encode("utf-8")
        ti = tarfile.TarInfo(".PKGINFO")
        ti.size = len(pi_bytes)
        ti.mode = 0o644
        tf.addfile(ti, io.BytesIO(pi_bytes))
        for rel, data in files.items():
            ft = tarfile.TarInfo(rel)
            ft.size = len(data)
            ft.mode = 0o755
            tf.addfile(ft, io.BytesIO(data))
    raw = buf.getvalue()
    if _stdlib_zstd is not None:
        comp = _stdlib_zstd.compress(raw)
    else:  # pragma: no cover
        import subprocess

        comp = subprocess.run(
            ["zstd", "-c"], input=raw, capture_output=True, check=True
        ).stdout
    dst.write_bytes(comp)
    return dst, hashlib.sha256(comp).hexdigest()


class TestAudioStackDiagnostics(unittest.TestCase):
    def test_resolved_pins_reuse_target_and_steamframe_catalogs_within_budget(
        self,
    ) -> None:
        pins = audio_mod.load_resolved_pins()
        sources = {p["pkgname"]: p["source_catalog"] for p in pins["packages"]}
        self.assertEqual(
            sources["overpressure-spa-alsa"], "target/src/frico_target/catalog.py"
        )
        self.assertEqual(sources["pico4-audio"], "target/src/frico_target/catalog.py")
        self.assertEqual(sources["pico4-xr"], "target/src/frico_target/catalog.py")
        self.assertEqual(
            sources["glibc"], "steamframe/manifests/steamframe_systemd_257_foss.json"
        )
        self.assertEqual(
            sources["systemd-libs"],
            "steamframe/manifests/steamframe_systemd_257_foss.json",
        )
        self.assertEqual(sources["pipewire-audio"], "system/audio/audio_abi_pins.json")
        total_mib = (
            pins["known_compressed_bytes"] + pins["mismatch_compressed_bytes"]
        ) / (1024 * 1024)
        self.assertLess(total_mib, pins["max_compressed_download_mib"])

    def test_static_abi_compat_accepts_exact_1_6_8_and_refuses_mismatches(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-aud-abi-") as td:
            root = Path(td)
            elf_op = make_minimal_elf64(e_machine=183, extra=b"OVERPRESSURE-SPA-ALSA")
            elf_stock = make_minimal_elf64(e_machine=183, extra=b"STOCK-SPA-ALSA")
            elf_lpw = make_minimal_elf64(e_machine=183, extra=b"LIBPIPEWIRE")

            p_op, s_op = _make_pkg(
                root / "overpressure-spa-alsa-1.6.8-1-aarch64.pkg.tar.zst",
                pkgname="overpressure-spa-alsa",
                pkgver="1.6.8-1",
                licenses=["LGPL-2.1-or-later"],
                depends=["alsa-lib", "glibc", "systemd-libs", "pipewire-audio=1:1.6.8"],
                files={"usr/lib/overpressure-spa-alsa/libspa-alsa.so": elf_op},
            )
            p_pwa_ok, s_pwa_ok = _make_pkg(
                root / "pipewire-audio-1:1.6.8-1.2-aarch64.pkg.tar.zst",
                pkgname="pipewire-audio",
                pkgver="1:1.6.8-1.2",
                licenses=["MIT"],
                depends=["libpipewire=1:1.6.8-1.2"],
                files={"usr/lib/spa-0.2/alsa/libspa-alsa.so": elf_stock},
            )
            p_lpw_ok, s_lpw_ok = _make_pkg(
                root / "libpipewire-1:1.6.8-1.2-aarch64.pkg.tar.zst",
                pkgname="libpipewire",
                pkgver="1:1.6.8-1.2",
                licenses=["MIT"],
                depends=["glibc"],
                files={"usr/lib/libpipewire-0.3.so.0.1608.0": elf_lpw},
            )

            # Matching 1:1.6.8-1.2 passes
            ok = audio_mod.check_package_abi_compat(
                p_op,
                p_pwa_ok,
                libpipewire_pkg=p_lpw_ok,
                expected_pins={
                    p_op.name: s_op,
                    p_pwa_ok.name: s_pwa_ok,
                    p_lpw_ok.name: s_lpw_ok,
                },
            )
            self.assertTrue(ok["compatible"], ok)
            self.assertEqual(ok["libpipewire_soname_version"], "1.6.8")

            # Mismatched Holo Core 1:1.4.9-1 pipewire-audio & libpipewire REFUSED
            p_pwa_149, _ = _make_pkg(
                root / "pipewire-audio-1:1.4.9-1-aarch64.pkg.tar.zst",
                pkgname="pipewire-audio",
                pkgver="1:1.4.9-1",
                licenses=["MIT"],
                depends=["libpipewire=1:1.4.9-1"],
                files={"usr/lib/spa-0.2/alsa/libspa-alsa.so": elf_stock},
            )
            p_lpw_149, _ = _make_pkg(
                root / "libpipewire-1:1.4.9-1-aarch64.pkg.tar.zst",
                pkgname="libpipewire",
                pkgver="1:1.4.9-1",
                licenses=["MIT"],
                depends=["glibc"],
                files={"usr/lib/libpipewire-0.3.so.0.1409.0": elf_lpw},
            )
            bad = audio_mod.check_package_abi_compat(
                p_op, p_pwa_149, libpipewire_pkg=p_lpw_149
            )
            self.assertFalse(bad["compatible"])
            self.assertFalse(bad["pipewire_audio_version_match"])
            self.assertFalse(bad["libpipewire_version_match"])
            self.assertEqual(bad["libpipewire_soname_version"], "1.4.9")

            # Missing epoch (1.6.8-1 instead of 1:1.6.8-1) REFUSED
            p_no_epoch, _ = _make_pkg(
                root / "pipewire-audio-1.6.8-1-aarch64.pkg.tar.zst",
                pkgname="pipewire-audio",
                pkgver="1.6.8-1",
                licenses=["MIT"],
                depends=[],
                files={"usr/lib/spa-0.2/alsa/libspa-alsa.so": elf_stock},
            )
            bad_ep = audio_mod.check_package_abi_compat(p_op, p_no_epoch)
            self.assertFalse(bad_ep["compatible"])

            # Proprietary license REFUSED
            p_prop, _ = _make_pkg(
                root / "pipewire-audio-prop.pkg.tar.zst",
                pkgname="pipewire-audio",
                pkgver="1:1.6.8-1.2",
                licenses=["custom:proprietary"],
                depends=[],
                files={"usr/lib/spa-0.2/alsa/libspa-alsa.so": elf_stock},
            )
            bad_lic = audio_mod.check_package_abi_compat(p_op, p_prop)
            self.assertFalse(bad_lic["compatible"])

    def test_pico4_config_validator_enforces_quantum_headroom_and_camera_exclusions(
        self,
    ) -> None:
        exp = audio_mod.load_resolved_pins()["abi_contract"]["expected_pico4_config"]
        good_pw = {"default.clock.min-quantum": 1024}
        good_rules = [
            {
                "matches": [
                    {"node.name": "~alsa_output.platform-sound.*"},
                    {"node.name": "~alsa_input.platform-sound.*"},
                ],
                "actions": {
                    "update-props": {
                        "api.alsa.period-size": 1024,
                        "api.alsa.headroom": 2048,
                        "api.alsa.disable-batch": True,
                    }
                },
            }
        ]
        good_profiles = {
            "main": {"monitor.v4l2": "disabled", "monitor.libcamera": "disabled"}
        }
        self.assertEqual(
            audio_mod.validate_pico4_parsed_configs(
                good_pw, good_rules, good_profiles, exp
            ),
            [],
        )

        # Missing camera exclusion or wrong headroom fails
        bad_profiles = {
            "main": {"monitor.v4l2": "required", "monitor.libcamera": "disabled"}
        }
        errs = audio_mod.validate_pico4_parsed_configs(
            {"default.clock.min-quantum": 512}, [], bad_profiles, exp
        )
        self.assertGreaterEqual(len(errs), 3)

    def test_bwrap_sandbox_command_is_network_free_and_excludes_host_devices_and_configs(
        self,
    ) -> None:
        cmd = audio_mod.build_bwrap_qemu_cmd(
            Path("/tmp/fake-arm64root"),
            [
                "/arm64root/usr/bin/spa-inspect",
                "/usr/lib/overpressure-spa-alsa/libspa-alsa.so",
            ],
            host_binds=["/usr/bin/qemu-aarch64", "/lib64/ld-linux-x86-64.so.2"],
        )
        self.assertIn("--unshare-all", cmd)
        self.assertIn("--clearenv", cmd)
        self.assertIn("--die-with-parent", cmd)
        joined = " ".join(cmd)
        self.assertNotIn("/dev/snd", joined)
        self.assertNotIn("/dev/video", joined)
        self.assertNotIn("--ro-bind /etc", joined)
        self.assertNotIn("--ro-bind /usr/lib /usr/lib", joined)
        self.assertNotIn("--bind /home", joined)

    def test_foss_license_normalizer_maps_known_arch_exceptions_only(self) -> None:
        from frico_system.contract import validate_package_license_policy

        gcc_norm = audio_mod.normalize_audio_foss_licenses(
            ["GPL-3.0-with-GCC-exception", "GFDL-1.3-or-later"]
        )
        self.assertEqual(
            validate_package_license_policy("gcc-libs", gcc_norm, policy="foss-only"),
            [],
        )
        sd_norm = audio_mod.normalize_audio_foss_licenses(
            ["LGPL-2.1-or-later", "CC0-1.0", "GPL-2.0-or-later WITH Linux-syscall-note"]
        )
        self.assertEqual(
            validate_package_license_policy(
                "systemd-libs", sd_norm, policy="foss-only"
            ),
            [],
        )
        # Unknown/proprietary tags must never be silently allowlisted
        bad_norm = audio_mod.normalize_audio_foss_licenses(["custom:proprietary"])
        self.assertTrue(
            validate_package_license_policy("bad-pkg", bad_norm, policy="foss-only")
        )

    def test_arm64_rust_probe_compiles_cleanly_to_aarch64_elf(self) -> None:
        if not all(shutil.which(tool) for tool in ("cargo", "rustc", "zig")):
            self.skipTest("Nightly Rust and Zig executables are required")
        with tempfile.TemporaryDirectory(prefix="frico-aud-cc-") as td:
            root = Path(td)
            info = audio_mod.compile_arm64_probe(root / "probe-aarch64", root / "cache")
            self.assertEqual(info["elf"]["arch"], "aarch64")
            self.assertEqual(info["elf"]["bits"], 64)
            self.assertEqual(info["elf"]["endian"], "little")

    def test_check_compat_strict_expected_pins_rejects_unlisted_and_empty_pin_map(
        self,
    ) -> None:
        from frico_system.integrity import IntegrityError

        with tempfile.TemporaryDirectory(prefix="frico-aud-pins-") as td:
            root = Path(td)
            elf_op = make_minimal_elf64(e_machine=183, extra=b"PATCHED-OP")
            elf_stock = make_minimal_elf64(e_machine=183, extra=b"STOCK-PW")

            p_a, s_a = _make_pkg(
                root / "renamed_a.pkg.tar.zst",
                pkgname="overpressure-spa-alsa",
                pkgver="1.6.8-1",
                licenses=["LGPL-2.1-or-later"],
                depends=["pipewire-audio=1:1.6.8"],
                files={"usr/lib/overpressure-spa-alsa/libspa-alsa.so": elf_op},
            )
            p_b, s_b = _make_pkg(
                root / "renamed_b.pkg.tar.zst",
                pkgname="pipewire-audio",
                pkgver="1:1.6.8-1.2",
                licenses=["MIT"],
                depends=[],
                files={"usr/lib/spa-0.2/alsa/libspa-alsa.so": elf_stock},
            )

            # Empty pin map {} MUST fail closed, never silently skip verification
            with self.assertRaises(IntegrityError):
                audio_mod.check_package_abi_compat(p_a, p_b, expected_pins={})

            # Missing one input from pin map MUST fail closed
            with self.assertRaises(IntegrityError):
                audio_mod.check_package_abi_compat(
                    p_a, p_b, expected_pins={p_a.name: s_a}
                )

            # CLI without --allow-unpinned MUST fail nonzero on unlisted renamed files
            out_buf, err_buf = io.StringIO(), io.StringIO()
            with (
                contextlib.redirect_stdout(out_buf),
                contextlib.redirect_stderr(err_buf),
            ):
                rc = audio_mod.main(
                    [
                        "check-compat",
                        "--overpressure-spa-alsa",
                        str(p_a),
                        "--pipewire-audio",
                        str(p_b),
                    ]
                )
            self.assertNotEqual(rc, 0)
            self.assertNotIn("PASS", out_buf.getvalue())
            self.assertIn("Unpinned", err_buf.getvalue())

            # Explicit --allow-unpinned preserves offline static inspection
            out_buf, err_buf = io.StringIO(), io.StringIO()
            with (
                contextlib.redirect_stdout(out_buf),
                contextlib.redirect_stderr(err_buf),
            ):
                rc_unp = audio_mod.main(
                    [
                        "check-compat",
                        "--overpressure-spa-alsa",
                        str(p_a),
                        "--pipewire-audio",
                        str(p_b),
                        "--allow-unpinned",
                    ]
                )
            self.assertEqual(rc_unp, 0)
            self.assertIn("PASS", out_buf.getvalue())

            # Exact pins matching renamed filenames succeed
            ok = audio_mod.check_package_abi_compat(
                p_a, p_b, expected_pins={p_a.name: s_a, p_b.name: s_b}
            )
            self.assertTrue(ok["compatible"])
            self.assertTrue(ok["pinned_verified"])

    def test_check_compat_unpinned_enforces_pkgname_role_arch_and_libpipewire_elf(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-aud-role-") as td:
            root = Path(td)
            elf_op = make_minimal_elf64(e_machine=183, extra=b"PATCHED-OP")
            elf_stock = make_minimal_elf64(e_machine=183, extra=b"STOCK-PW")
            elf_x86 = make_minimal_elf64(e_machine=62, extra=b"X86-LIBPW")

            p_op, _ = _make_pkg(
                root / "op.pkg.tar.zst",
                pkgname="overpressure-spa-alsa",
                pkgver="1.6.8-1",
                licenses=["LGPL-2.1-or-later"],
                depends=["pipewire-audio=1:1.6.8"],
                files={"usr/lib/overpressure-spa-alsa/libspa-alsa.so": elf_op},
            )
            p_pwa, _ = _make_pkg(
                root / "pwa.pkg.tar.zst",
                pkgname="pipewire-audio",
                pkgver="1:1.6.8-1.2",
                licenses=["MIT"],
                depends=[],
                files={"usr/lib/spa-0.2/alsa/libspa-alsa.so": elf_stock},
            )

            # Wrong pkgname for overpressure-spa-alsa role REFUSED even in unpinned mode
            p_wrong_op, _ = _make_pkg(
                root / "spoof_op.pkg.tar.zst",
                pkgname="evil-alsa",
                pkgver="1.6.8-1",
                licenses=["LGPL-2.1-or-later"],
                depends=["pipewire-audio=1:1.6.8"],
                files={"usr/lib/overpressure-spa-alsa/libspa-alsa.so": elf_op},
            )
            r_wrong_op = audio_mod.check_package_abi_compat(p_wrong_op, p_pwa)
            self.assertFalse(r_wrong_op["compatible"])
            self.assertTrue(any("Role mismatch" in e for e in r_wrong_op["errors"]))

            # Wrong pkgname for pipewire-audio role REFUSED
            p_wrong_pwa, _ = _make_pkg(
                root / "spoof_pwa.pkg.tar.zst",
                pkgname="not-pipewire-audio",
                pkgver="1:1.6.8-1.2",
                licenses=["MIT"],
                depends=[],
                files={"usr/lib/spa-0.2/alsa/libspa-alsa.so": elf_stock},
            )
            r_wrong_pwa = audio_mod.check_package_abi_compat(p_op, p_wrong_pwa)
            self.assertFalse(r_wrong_pwa["compatible"])
            self.assertTrue(any("Role mismatch" in e for e in r_wrong_pwa["errors"]))

            # libpipewire with non-ELF text payload at versioned SONAME path REFUSED
            p_lpw_text, _ = _make_pkg(
                root / "lpw_text.pkg.tar.zst",
                pkgname="libpipewire",
                pkgver="1:1.6.8-1.2",
                licenses=["MIT"],
                depends=[],
                files={"usr/lib/libpipewire-0.3.so.0.1608.0": b"NOT-AN-ELF-BINARY"},
            )
            r_text = audio_mod.check_package_abi_compat(
                p_op, p_pwa, libpipewire_pkg=p_lpw_text
            )
            self.assertFalse(r_text["compatible"])
            self.assertFalse(r_text["libpipewire_version_match"])
            self.assertTrue(
                any(
                    "not a valid little-endian aarch64 ELF64" in e
                    for e in r_text["errors"]
                )
            )

            # libpipewire with x86_64 ELF at versioned SONAME path REFUSED
            p_lpw_x86, _ = _make_pkg(
                root / "lpw_x86.pkg.tar.zst",
                pkgname="libpipewire",
                pkgver="1:1.6.8-1.2",
                licenses=["MIT"],
                depends=[],
                files={"usr/lib/libpipewire-0.3.so.0.1608.0": elf_x86},
            )
            r_x86 = audio_mod.check_package_abi_compat(
                p_op, p_pwa, libpipewire_pkg=p_lpw_x86
            )
            self.assertFalse(r_x86["compatible"])
            self.assertFalse(r_x86["libpipewire_version_match"])

            # libpipewire with wrong pkgname REFUSED
            p_lpw_role, _ = _make_pkg(
                root / "lpw_role.pkg.tar.zst",
                pkgname="other-lib",
                pkgver="1:1.6.8-1.2",
                licenses=["MIT"],
                depends=[],
                files={
                    "usr/lib/libpipewire-0.3.so.0.1608.0": make_minimal_elf64(
                        e_machine=183, extra=b"LPW"
                    )
                },
            )
            r_role = audio_mod.check_package_abi_compat(
                p_op, p_pwa, libpipewire_pkg=p_lpw_role
            )
            self.assertFalse(r_role["compatible"])
            self.assertTrue(any("Role mismatch" in e for e in r_role["errors"]))

            # Non-aarch64 arch declared in .PKGINFO REFUSED
            p_x86_arch, _ = _make_pkg(
                root / "pwa_x86arch.pkg.tar.zst",
                pkgname="pipewire-audio",
                pkgver="1:1.6.8-1.2",
                arch="x86_64",
                licenses=["MIT"],
                depends=[],
                files={"usr/lib/spa-0.2/alsa/libspa-alsa.so": elf_stock},
            )
            r_arch = audio_mod.check_package_abi_compat(p_op, p_x86_arch)
            self.assertFalse(r_arch["compatible"])

    @staticmethod
    def _build_synthetic_pristine_base_and_overlay(
        root: Path,
        *,
        pw_soname: str = "libpipewire-0.3.so.0.1608.0",
        include_wp_template: bool = True,
    ) -> tuple[Path, Path, bytes, bytes]:
        base = root / "base-root"
        ov = root / "pico4-overlay"
        elf_lpw = make_minimal_elf64(e_machine=183, extra=b"SYNTH-LIBPW-1608")
        elf_stock_alsa = make_minimal_elf64(
            e_machine=183, extra=b"SYNTH-STOCK-SPA-ALSA"
        )
        elf_sup = make_minimal_elf64(e_machine=183, extra=b"SYNTH-SPA-SUPPORT")
        elf_asound = make_minimal_elf64(e_machine=183, extra=b"SYNTH-LIBASOUND")
        elf_patched = make_minimal_elf64(
            e_machine=183, extra=b"SYNTH-OVERPRESSURE-SPA-ALSA"
        )

        base_files: dict[str, bytes] = {
            f"usr/lib/{pw_soname}": elf_lpw,
            "usr/lib/spa-0.2/alsa/libspa-alsa.so": elf_stock_alsa,
            "usr/lib/spa-0.2/support/libspa-support.so": elf_sup,
            "usr/lib/libasound.so.2.0.0": elf_asound,
            "usr/share/pipewire/pipewire.conf": b"context.spa-libs = {\n  api.alsa.* = alsa/libspa-alsa\n}\n",
            "usr/share/wireplumber/wireplumber.conf": b"context.spa-libs = {\n  api.alsa.* = alsa/libspa-alsa\n}\n",
            "usr/lib/systemd/user/pipewire.service": b"[Unit]\nDescription=PipeWire\n[Service]\nExecStart=/usr/bin/pipewire\n",
            "usr/lib/systemd/user/wireplumber.service": b"[Unit]\nDescription=WirePlumber\n[Service]\nExecStart=/usr/bin/wireplumber\n",
        }
        if include_wp_template:
            base_files["usr/lib/systemd/user/wireplumber@.service"] = (
                b"[Unit]\nDescription=WirePlumber %i\n[Service]\nExecStart=/usr/bin/wireplumber -p %i\n"
            )
        for rel, payload in base_files.items():
            dst = base / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(payload)
        os.symlink(pw_soname, base / "usr/lib/libpipewire-0.3.so.0")

        ov_files: dict[str, bytes] = {
            "usr/lib/overpressure-spa-alsa/libspa-alsa.so": elf_patched,
            "etc/pipewire/pipewire.conf.d/51-pico4-quantum.conf": b"context.properties = { default.clock.min-quantum = 1024 }\n",
            "etc/wireplumber/wireplumber.conf.d/51-pico4-sound-card.conf": b"monitor.alsa.rules = []\n",
            "etc/wireplumber/wireplumber.conf.d/50-pico4-no-cameras.conf": b"wireplumber.profiles = { main = { monitor.v4l2 = disabled } }\n",
            "usr/share/alsa/ucm2/conf.d/sm8250/PICO4.conf": b"Syntax 4\n",
            "usr/share/alsa/ucm2/conf.d/sm8250/PICO4-HiFi.conf": b"SectionVerb {}\n",
        }
        staged_entries = []
        for rel, payload in sorted(ov_files.items()):
            dst = ov / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(payload)
            staged_entries.append(
                {
                    "relative_path": rel,
                    "sha256": hashlib.sha256(payload).hexdigest(),
                    "size_bytes": len(payload),
                }
            )
        (ov / "manifest.json").write_text(
            json.dumps({"schema_version": 1, "staged_files": staged_entries}, indent=2)
            + "\n",
            encoding="utf-8",
        )
        return base, ov, elf_stock_alsa, elf_patched

    def test_optin_integration_inspect_stage_verify_and_ext4_handoff(self) -> None:
        from frico_system.assembler import (
            AssemblyConfig,
            DirectoryLayerSpec,
            assemble_ext4,
        )
        from frico_system.ext4 import discover_e2fs_tools
        from frico_system.integrity import verify_overlay_manifest

        with tempfile.TemporaryDirectory(prefix="frico-aud-optin-") as td:
            root = Path(td)
            base, ov, stock_bytes, patched_bytes = (
                self._build_synthetic_pristine_base_and_overlay(root)
            )
            stock_sha = hashlib.sha256(stock_bytes).hexdigest()
            patched_sha = hashlib.sha256(patched_bytes).hexdigest()

            # 1. Default strict pin mode refuses synthetic (non-2026.12.6) plugin digest
            strict_st = audio_mod.inspect_audio_integration_state(
                base, ov, require_pinned_plugin=True
            )
            self.assertEqual(strict_st["selection_status"], "incompatible")
            self.assertFalse(strict_st["can_use_patched_plugin"])

            # 2. Unpinned plugin mode on pristine 1.6.8 base + verified overlay -> staged-only
            st = audio_mod.inspect_audio_integration_state(
                base, ov, require_pinned_plugin=False
            )
            self.assertEqual(st["selection_status"], "staged-only")
            self.assertTrue(st["can_use_patched_plugin"])
            self.assertTrue(st["base_pristine"])

            # 3. Stage separate opt-in overlay without modifying base or ov
            optin_dir = root / "optin-overlay"
            staged = audio_mod.stage_optin_spa_alsa_overlay(
                base, ov, optin_dir, require_pinned_plugin=False
            )
            self.assertTrue(staged["staged"])
            self.assertEqual(staged["selection_status"], "selected")
            self.assertEqual(staged["mechanism"], "SPA_PLUGIN_DIR")
            self.assertTrue(staged["non_destructive"])

            # Base stock plugin untouched and no new service files created
            self.assertEqual(
                hashlib.sha256(
                    (base / audio_mod.STOCK_SPA_ALSA_REL).read_bytes()
                ).hexdigest(),
                stock_sha,
            )
            self.assertFalse((optin_dir / audio_mod.STOCK_SPA_ALSA_REL).exists())
            self.assertEqual(
                hashlib.sha256(
                    (optin_dir / audio_mod.OPTIN_SPA_ALSA_REL).read_bytes()
                ).hexdigest(),
                patched_sha,
            )

            # Passes frico_system fail-closed verified overlay manifest check
            mv = verify_overlay_manifest(
                optin_dir, expected_manifest_sha256=staged["manifest_sha256"]
            )
            self.assertEqual(len(mv["verified_files"]), 4)

            # Re-inspect with optin_overlay -> selected
            st_sel = audio_mod.inspect_audio_integration_state(
                base, ov, optin_overlay=optin_dir, require_pinned_plugin=False
            )
            self.assertEqual(st_sel["selection_status"], "selected")
            self.assertTrue(st_sel["can_use_patched_plugin"])

            # Verify CLI inspect-integration returns 0 for selected and staged-only
            inspect_args = [
                "inspect-integration",
                "--base-root",
                str(base),
                "--pico4-overlay",
                str(ov),
                "--allow-unpinned-plugin",
                "--format",
                "json",
            ]
            for expected_status, extra_args in (
                ("staged-only", []),
                ("selected", ["--optin-overlay", str(optin_dir)]),
            ):
                with self.subTest(selection_status=expected_status):
                    out_buf, err_buf = io.StringIO(), io.StringIO()
                    with (
                        contextlib.redirect_stdout(out_buf),
                        contextlib.redirect_stderr(err_buf),
                    ):
                        rc = audio_mod.main(inspect_args + extra_args)
                    self.assertEqual(rc, 0, err_buf.getvalue())
                    self.assertEqual(
                        json.loads(out_buf.getvalue())["selection_status"],
                        expected_status,
                    )

            # 4. Confirm clean frico_system assemble_ext4 handoff with verify_manifest=True
            tools = discover_e2fs_tools()
            img_path = root / "pico4-audio-optin.ext4"
            man_path = root / "pico4-audio-optin.manifest.json"
            config = AssemblyConfig(
                base_dir=DirectoryLayerSpec(base, layer_kind="base_dir"),
                overlays=[
                    DirectoryLayerSpec(ov, verify_manifest=True),
                    DirectoryLayerSpec(
                        optin_dir,
                        verify_manifest=True,
                        manifest_sha256=staged["manifest_sha256"],
                    ),
                ],
                size_mib=16,
            )
            asm = assemble_ext4(
                config,
                img_path,
                manifest_path=man_path,
                verify=True,
                check_all_bytes=True,
                work_dir=root / "asm-work",
                tools=tools,
            )
            verification = asm["verification"]
            self.assertTrue(verification["verified"])
            self.assertTrue(verification["image_sha256_verified"])
            self.assertEqual(img_path.stat().st_size, 16 * 1024 * 1024)
            entries = {e["path"]: e for e in asm["entries"]}
            self.assertEqual(
                verification["checked_file_bytes"],
                sum(e["kind"] == "file" for e in entries.values()),
            )
            self.assertEqual(
                entries[f"/{audio_mod.STOCK_SPA_ALSA_REL}"]["sha256"], stock_sha
            )
            self.assertEqual(
                entries[f"/{audio_mod.OPTIN_SPA_ALSA_REL}"]["sha256"], patched_sha
            )
            self.assertIn(
                "/etc/systemd/user/pipewire.service.d/52-pico4-overpressure-spa-alsa.conf",
                entries,
            )
            self.assertIn(
                "/etc/systemd/user/wireplumber.service.d/52-pico4-overpressure-spa-alsa.conf",
                entries,
            )

    def test_optin_integration_strictly_refuses_incompatible_incomplete_and_non_pristine_bases(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-aud-neg-") as td:
            root = Path(td)

            # A. Incompatible 1.4.9 base -> refused before creating out_dir
            b149, ov149, _, _ = self._build_synthetic_pristine_base_and_overlay(
                root / "case-149", pw_soname="libpipewire-0.3.so.0.1409.0"
            )
            out149 = root / "case-149" / "optin-out"
            st149 = audio_mod.inspect_audio_integration_state(
                b149, ov149, require_pinned_plugin=False
            )
            self.assertEqual(st149["selection_status"], "incompatible")
            self.assertFalse(st149["can_use_patched_plugin"])
            with self.assertRaises(audio_mod.AudioDiagError):
                audio_mod.stage_optin_spa_alsa_overlay(
                    b149, ov149, out149, require_pinned_plugin=False
                )
            self.assertFalse(out149.exists())

            # B. Incomplete base missing wireplumber.service -> refused, no out_dir
            binc, ovinc, _, _ = self._build_synthetic_pristine_base_and_overlay(
                root / "case-inc"
            )
            (binc / "usr/lib/systemd/user/wireplumber.service").unlink()
            outinc = root / "case-inc" / "optin-out"
            with self.assertRaises(audio_mod.AudioDiagError):
                audio_mod.stage_optin_spa_alsa_overlay(
                    binc, ovinc, outinc, require_pinned_plugin=False
                )
            self.assertFalse(outinc.exists())

            # C. Non-pristine base with stock libspa-alsa.so already overwritten -> unknown, refused
            bovw, ovovw, _, patched_bytes = (
                self._build_synthetic_pristine_base_and_overlay(root / "case-ovw")
            )
            (bovw / audio_mod.STOCK_SPA_ALSA_REL).write_bytes(patched_bytes)
            stovw = audio_mod.inspect_audio_integration_state(
                bovw, ovovw, require_pinned_plugin=False
            )
            self.assertEqual(stovw["selection_status"], "unknown")
            self.assertFalse(stovw["base_pristine"])
            outovw = root / "case-ovw" / "optin-out"
            with self.assertRaises(audio_mod.AudioDiagError):
                audio_mod.stage_optin_spa_alsa_overlay(
                    bovw, ovovw, outovw, require_pinned_plugin=False
                )
            self.assertFalse(outovw.exists())

            # D. Non-pristine base with pre-existing SPA_PLUGIN_DIR drop-in -> unknown, refused
            bpre, ovpre, _, _ = self._build_synthetic_pristine_base_and_overlay(
                root / "case-pre"
            )
            pre_drop = bpre / "etc/systemd/user/pipewire.service.d/99-custom.conf"
            pre_drop.parent.mkdir(parents=True, exist_ok=True)
            pre_drop.write_text(
                "[Service]\nEnvironment=SPA_PLUGIN_DIR=/custom/spa\n", encoding="utf-8"
            )
            stpre = audio_mod.inspect_audio_integration_state(
                bpre, ovpre, require_pinned_plugin=False
            )
            self.assertEqual(stpre["selection_status"], "unknown")
            self.assertFalse(stpre["base_pristine"])
            outpre = root / "case-pre" / "optin-out"
            with self.assertRaises(audio_mod.AudioDiagError):
                audio_mod.stage_optin_spa_alsa_overlay(
                    bpre, ovpre, outpre, require_pinned_plugin=False
                )
            self.assertFalse(outpre.exists())

            # E. Unlisted file injected into verified PICO 4 overlay -> incompatible, refused
            bunl, ovunl, _, _ = self._build_synthetic_pristine_base_and_overlay(
                root / "case-unl"
            )
            unlisted = ovunl / "usr/bin/unlisted"
            unlisted.parent.mkdir(parents=True)
            unlisted.write_text("sneaky\n", encoding="utf-8")
            stunl = audio_mod.inspect_audio_integration_state(
                bunl, ovunl, require_pinned_plugin=False
            )
            self.assertEqual(stunl["selection_status"], "incompatible")
            outunl = root / "case-unl" / "optin-out"
            with self.assertRaises(audio_mod.AudioDiagError):
                audio_mod.stage_optin_spa_alsa_overlay(
                    bunl, ovunl, outunl, require_pinned_plugin=False
                )
            self.assertFalse(outunl.exists())

            # F. Symlinked out_dir parent and pre-existing out_dir refused
            bgood, ovgood, _, _ = self._build_synthetic_pristine_base_and_overlay(
                root / "case-sym"
            )
            real_target = root / "case-sym" / "real-parent"
            real_target.mkdir()
            sym_parent = root / "case-sym" / "sym-parent"
            os.symlink(real_target, sym_parent)
            with self.assertRaises(audio_mod.AudioDiagError):
                audio_mod.stage_optin_spa_alsa_overlay(
                    bgood, ovgood, sym_parent / "out", require_pinned_plugin=False
                )
            self.assertFalse((real_target / "out").exists())

            existing_out = root / "case-sym" / "already-exists"
            existing_out.mkdir()
            with self.assertRaises(audio_mod.AudioDiagError):
                audio_mod.stage_optin_spa_alsa_overlay(
                    bgood, ovgood, existing_out, require_pinned_plugin=False
                )

            # G. Tampered optin_overlay -> unknown
            good_optin = root / "case-sym" / "good-optin"
            audio_mod.stage_optin_spa_alsa_overlay(
                bgood, ovgood, good_optin, require_pinned_plugin=False
            )
            (
                good_optin
                / "etc/systemd/user/pipewire.service.d/52-pico4-overpressure-spa-alsa.conf"
            ).write_text(
                "[Service]\nEnvironment=SPA_PLUGIN_DIR=/wrong\n", encoding="utf-8"
            )
            st_tamp = audio_mod.inspect_audio_integration_state(
                bgood, ovgood, optin_overlay=good_optin, require_pinned_plugin=False
            )
            self.assertEqual(st_tamp["selection_status"], "unknown")


if __name__ == "__main__":
    unittest.main()
