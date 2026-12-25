# SPDX-License-Identifier: MIT
"""Offline unit tests for the Steam Frame FOSS systemd PID 1 QEMU harness."""

from __future__ import annotations

import contextlib
import dataclasses
import gzip
import hashlib
import io
import json
from pathlib import Path
import stat
import struct
import tarfile
import tempfile
from typing import Any
import unittest
from unittest.mock import patch

from frico_steamframe import _systemd_guest_helper
from frico_steamframe.cli import main as cli_main
from frico_steamframe.systemd_vm import (
    FRICO_SMOKE_HELPER_RELPATH,
    REQUIRED_CRITICAL_MEMBER_PATHS,
    SystemdVmError,
    build_frico_systemd_unit_entries,
    build_systemd_initramfs,
    build_systemd_qemu_command,
    evaluate_systemd_console,
    load_systemd_manifest,
    parse_systemd_console,
    verified_systemd_guest_entries,
    verify_systemd_inputs,
)
from tests.fixtures import (
    build_elf64_bytes,
    compress_zstd_bytes,
    synthetic_static_aarch64_smoke_elf,
)


def _make_fake_arm64_kernel_image(size: int = 4096) -> bytes:
    """Create a minimal valid Linux ARM64 Image header (little-endian, 4 KiB pages)."""
    buf = bytearray(size)
    # text_offset (8), image_size (16), flags (24: bit 0=0 LE, bits 2:1=01 4K pages), magic at 0x38
    struct.pack_into("<QQQ", buf, 8, 0, size, 0x2)
    buf[0x38:0x3C] = b"ARM\x64"
    return bytes(buf)


def _make_zst_pkg(dest: Path, files: dict[str, tuple[bytes, int]]) -> tuple[int, str]:
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w:") as tf:
        for rel_path, (data, mode) in files.items():
            ti = tarfile.TarInfo(name=rel_path)
            ti.size = len(data)
            ti.mode = mode
            tf.addfile(ti, io.BytesIO(data))
    compressed = compress_zstd_bytes(tar_buf.getvalue())
    dest.write_bytes(compressed)
    return len(compressed), hashlib.sha256(compressed).hexdigest()


def _make_valid_fixture_manifest(
    root: Path,
    *,
    include_kernel_file: bool = True,
    systemd_elf_machine: int = 183,
) -> tuple[Path, Path]:
    """Create a self-contained synthetic offline manifest + inputs_dir with critical ELF members."""
    inputs_dir = root / "inputs"
    inputs_dir.mkdir(exist_ok=True)

    kernel_bytes = _make_fake_arm64_kernel_image()
    kernel_sha = hashlib.sha256(kernel_bytes).hexdigest()
    if include_kernel_file:
        (inputs_dir / "test-arm64-linux").write_bytes(kernel_bytes)

    elf_systemd = build_elf64_bytes(machine=systemd_elf_machine)
    elf_libsystemd = build_elf64_bytes(machine=183)
    elf_libc = build_elf64_bytes(machine=183)
    os_release = b"ID=steamos\nVERSION_CODENAME=holo\n"
    pkg_path = inputs_dir / "systemd-fixture-257.7-2.2-aarch64.pkg.tar.zst"
    pkg_size, pkg_sha = _make_zst_pkg(
        pkg_path,
        {
            "usr/lib/systemd/systemd": (elf_systemd, 0o755),
            "usr/lib/libsystemd.so.0.40.0": (elf_libsystemd, 0o755),
            "usr/lib/libc.so.6": (elf_libc, 0o755),
            "usr/lib/os-release": (os_release, 0o644),
        },
    )

    manifest_data = {
        "schema_version": 1,
        "name": "fixture-systemd-test",
        "description": "Synthetic offline fixture",
        "scope_boundaries": {
            "pico4_hardware_booted": False,
            "steamvr_executed": False,
            "proprietary_or_eula_artifacts": False,
        },
        "primary_sources": {},
        "kernel": {
            "id": "fixture-kernel",
            "filename": "test-arm64-linux",
            "description": "Synthetic ARM64 kernel header",
            "url": "https://example.invalid/linux",
            "license": "GPL-2.0-only",
            "size": len(kernel_bytes),
            "sha256": kernel_sha,
            "expected_uname_r_prefix": "6.12.",
            "provenance": "fixture",
        },
        "packages": [
            {
                "name": "systemd",
                "repo": "fixture",
                "version": "257.7-2.2",
                "arch": "aarch64",
                "filename": pkg_path.name,
                "url": "https://example.invalid/systemd.pkg.tar.zst",
                "license": ["LGPL-2.1-or-later"],
                "packager": "Fixture",
                "size": pkg_size,
                "sha256": pkg_sha,
                "overpressure_lock_match": True,
                "extract_files": [
                    "usr/lib/systemd/systemd",
                    "usr/lib/libsystemd.so.0.40.0",
                    "usr/lib/libc.so.6",
                    "usr/lib/os-release",
                ],
            }
        ],
        "expected_member_digests": {
            "usr/lib/systemd/systemd": {
                "sha256": hashlib.sha256(elf_systemd).hexdigest(),
                "require_aarch64_elf": True,
            },
            "usr/lib/libsystemd.so.0.40.0": {
                "sha256": hashlib.sha256(elf_libsystemd).hexdigest(),
                "require_aarch64_elf": True,
            },
            "usr/lib/libc.so.6": {
                "sha256": hashlib.sha256(elf_libc).hexdigest(),
                "require_aarch64_elf": True,
            },
            "usr/lib/os-release": {
                "sha256": hashlib.sha256(os_release).hexdigest(),
                "require_aarch64_elf": False,
            },
        },
        "expected_guest_facts": {},
    }
    manifest_path = root / "manifest.json"
    manifest_path.write_text(json.dumps(manifest_data), encoding="utf-8")
    return manifest_path, inputs_dir


class SystemdVmTests(unittest.TestCase):
    def test_default_manifest_pins_exact_foss_lock_and_boundaries(self) -> None:
        manifest = load_systemd_manifest()
        self.assertEqual(manifest.schema_version, 1)
        self.assertTrue(manifest.is_shipped_default)
        self.assertEqual(len(manifest.packages), 19)
        self.assertTrue(all(pkg.overpressure_lock_match for pkg in manifest.packages))
        by_name = {pkg.name: pkg for pkg in manifest.packages}
        self.assertEqual(by_name["systemd"].version, "257.7-2.2")
        self.assertEqual(by_name["systemd-libs"].version, "257.7-2.2")
        self.assertEqual(by_name["glibc"].version, "2.42+r33+gde1fe81f4714-1")
        for crit in REQUIRED_CRITICAL_MEMBER_PATHS:
            self.assertIn(crit, manifest.expected_member_digests)
            self.assertTrue(manifest.expected_member_digests[crit].require_aarch64_elf)
        self.assertFalse(manifest.scope_boundaries["pico4_hardware_booted"])
        self.assertFalse(manifest.scope_boundaries["steamvr_executed"])
        self.assertFalse(manifest.scope_boundaries["proprietary_or_eula_artifacts"])
        self.assertEqual(
            manifest.kernel.provenance, "fallback_generic_virt_kernel_reused_from_vm"
        )

    def test_manifest_rejects_malformed_licenses_arch_missing_keys_and_missing_digests(
        self,
    ) -> None:
        base = load_systemd_manifest().to_dict()
        for extra_key in (
            "boot_ready",
            "is_shipped_default_manifest",
            "integrity_vs_trust_note",
        ):
            base.pop(extra_key, None)

        cases: list[tuple[str, Any]] = [
            ("null_license", lambda d: d["packages"][0].__setitem__("license", [None])),
            (
                "various_license",
                lambda d: d["packages"][0].__setitem__("license", ["Various"]),
            ),
            (
                "compound_various_license",
                lambda d: d["packages"][0].__setitem__(
                    "license", ["BSD-3-Clause OR Various"]
                ),
            ),
            (
                "custom_eula_license",
                lambda d: d["packages"][0].__setitem__(
                    "license", ["custom:Valve-EULA"]
                ),
            ),
            (
                "kernel_various_license",
                lambda d: d["kernel"].__setitem__("license", "Various"),
            ),
            (
                "disallowed_steam_pkg",
                lambda d: d["packages"][0].__setitem__("name", "steam-jupiter-stable"),
            ),
            ("x86_64_arch", lambda d: d["packages"][0].__setitem__("arch", "x86_64")),
            ("missing_pkg_filename", lambda d: d["packages"][0].pop("filename")),
            ("missing_kernel_filename", lambda d: d["kernel"].pop("filename")),
            ("bool_size", lambda d: d["packages"][0].__setitem__("size", True)),
            (
                "empty_member_digests",
                lambda d: d.__setitem__("expected_member_digests", {}),
            ),
            ("missing_member_digests", lambda d: d.pop("expected_member_digests")),
            (
                "missing_critical_libc_digest",
                lambda d: d["expected_member_digests"].pop("usr/lib/libc.so.6"),
            ),
            (
                "critical_elf_check_disabled",
                lambda d: d["expected_member_digests"][
                    "usr/lib/systemd/systemd"
                ].__setitem__("require_aarch64_elf", False),
            ),
        ]

        with tempfile.TemporaryDirectory() as td:
            for label, mutator in cases:
                with self.subTest(case=label):
                    mutated = json.loads(json.dumps(base))
                    mutator(mutated)
                    p = Path(td) / f"{label}.json"
                    p.write_text(json.dumps(mutated), encoding="utf-8")
                    with self.assertRaises(SystemdVmError):
                        load_systemd_manifest(p)

    def test_verified_systemd_guest_entries_requires_no_kernel_and_emits_no_char_devices(
        self,
    ) -> None:
        smoke_elf = synthetic_static_aarch64_smoke_elf()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            manifest_path, inputs_dir = _make_valid_fixture_manifest(
                root, include_kernel_file=False
            )
            manifest = load_systemd_manifest(manifest_path)
            self.assertFalse(manifest.is_shipped_default)

            # Without a kernel file, verified_systemd_guest_entries still succeeds after package checks
            with patch.object(
                _systemd_guest_helper,
                "_build_steamframe_smoke_helper",
                return_value=smoke_elf,
            ) as build_helper:
                entries = verified_systemd_guest_entries(manifest, inputs_dir)
                build_helper.assert_called_once()
            by_path = {e.path: e for e in entries}
            self.assertEqual(len(by_path), len(entries))

            # Zero character-device nodes (devtmpfs provides /dev at runtime)
            self.assertFalse(any(stat.S_ISCHR(e.mode) for e in entries))
            self.assertNotIn("dev/console", by_path)
            self.assertNotIn("dev/null", by_path)

            # Required extracted files, settings, symlinks, mountpoint dirs, and smoke units present
            for expected in (
                "usr/lib/systemd/systemd",
                "usr/lib/libsystemd.so.0.40.0",
                "usr/lib/libc.so.6",
                "usr/lib/os-release",
                "etc/os-release",
                "etc/nsswitch.conf",
                "etc/hostname",
                "etc/machine-id",
                "etc/systemd/system/default.target",
                "etc/systemd/system/frico-steamframe-smoke.target",
                "etc/systemd/system/frico-steamframe-ok.service",
                "etc/systemd/system/frico-steamframe-deliberate-fail.service",
                "etc/systemd/system/frico-steamframe-report.service",
                FRICO_SMOKE_HELPER_RELPATH,
                "bin",
                "sbin",
                "usr/sbin",
                "lib",
                "lib64",
                "var/run",
                "dev",
                "proc",
                "sys",
                "run",
            ):
                self.assertIn(expected, by_path)
            self.assertEqual(
                by_path[FRICO_SMOKE_HELPER_RELPATH].mode, stat.S_IFREG | 0o755
            )
            self.assertEqual(by_path[FRICO_SMOKE_HELPER_RELPATH].data, smoke_elf)
            self.assertFalse(any(p.endswith(".sh") for p in by_path))

            # Smoke units explicitly state non-deployment nature
            self.assertIn(
                b"NON-DEPLOYMENT VERIFICATION ARTIFACT",
                by_path["etc/systemd/system/frico-steamframe-smoke.target"].data,
            )

            # Optional omission of smoke units and static test machine-id must never invoke Cargo
            with patch.object(
                _systemd_guest_helper,
                "_build_steamframe_smoke_helper",
                side_effect=AssertionError("clean root must not build smoke helper"),
            ) as no_build:
                stripped = verified_systemd_guest_entries(
                    manifest,
                    inputs_dir,
                    include_smoke_units=False,
                    include_test_machine_id=False,
                )
                no_build.assert_not_called()
            stripped_paths = {e.path for e in stripped}
            self.assertNotIn("etc/machine-id", stripped_paths)
            self.assertNotIn("etc/systemd/system/default.target", stripped_paths)
            self.assertNotIn(
                "etc/systemd/system/frico-steamframe-smoke.target", stripped_paths
            )
            self.assertNotIn(FRICO_SMOKE_HELPER_RELPATH, stripped_paths)
            self.assertIn("etc/os-release", stripped_paths)
            self.assertIn("usr/lib/systemd/systemd", stripped_paths)

            # Existing initramfs path STILL requires kernel validation and fails before building helper
            with (
                patch.object(
                    _systemd_guest_helper,
                    "_build_steamframe_smoke_helper",
                    side_effect=AssertionError(
                        "missing kernel must fail before helper build"
                    ),
                ),
                self.assertRaises(SystemdVmError) as ctx,
            ):
                build_systemd_initramfs(
                    manifest, inputs_dir, root / "no-kernel.cpio.gz"
                )
            self.assertIn("Missing kernel input", str(ctx.exception))

            # Tampered package hash is rejected before building smoke helper
            pkg_file = inputs_dir / "systemd-fixture-257.7-2.2-aarch64.pkg.tar.zst"
            pkg_file.write_bytes(pkg_file.read_bytes() + b"\x00")
            with (
                patch.object(
                    _systemd_guest_helper,
                    "_build_steamframe_smoke_helper",
                    side_effect=AssertionError(
                        "bad package must fail before helper build"
                    ),
                ),
                self.assertRaises(SystemdVmError) as bad_ctx,
            ):
                verified_systemd_guest_entries(manifest, inputs_dir)
            self.assertIn("mismatch", str(bad_ctx.exception))

    def test_offline_verify_and_deterministic_initramfs_build_with_zst_fixture(
        self,
    ) -> None:
        smoke_elf = synthetic_static_aarch64_smoke_elf()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            manifest_path, inputs_dir = _make_valid_fixture_manifest(
                root, include_kernel_file=True
            )
            manifest = load_systemd_manifest(manifest_path)

            with patch.object(
                _systemd_guest_helper,
                "_build_steamframe_smoke_helper",
                side_effect=AssertionError(
                    "verify_systemd_inputs must not build smoke helper"
                ),
            ):
                ver = verify_systemd_inputs(manifest, inputs_dir)
            self.assertTrue(ver.passed, ver.errors)
            self.assertEqual(len(ver.verified_inputs), 2)
            self.assertFalse(ver.is_shipped_default_manifest)

            out1 = root / "initramfs1.cpio.gz"
            out2 = root / "initramfs2.cpio.gz"
            with patch.object(
                _systemd_guest_helper,
                "_build_steamframe_smoke_helper",
                return_value=smoke_elf,
            ):
                rep1 = build_systemd_initramfs(manifest, inputs_dir, out1)
                rep2 = build_systemd_initramfs(manifest, inputs_dir, out2)
            self.assertEqual(rep1.sha256, rep2.sha256)
            self.assertFalse(rep1.to_dict()["suitable_for_device_deployment"])
            self.assertIn(
                "etc/systemd/system/frico-steamframe-ok.service", rep1.frico_unit_files
            )
            self.assertIn(
                "etc/systemd/system/frico-steamframe-deliberate-fail.service",
                rep1.frico_unit_files,
            )
            self.assertIn(FRICO_SMOKE_HELPER_RELPATH, rep1.frico_unit_files)
            self.assertFalse(any(p.endswith(".sh") for p in rep1.frico_unit_files))

            # Verify valid gzipped newc cpio containing our units, static helper, usr/sbin, var/run, and dev nodes
            raw_cpio = gzip.decompress(out1.read_bytes())
            self.assertTrue(raw_cpio.startswith(b"070701"))
            self.assertIn(b"etc/systemd/system/frico-steamframe-smoke.target", raw_cpio)
            self.assertIn(FRICO_SMOKE_HELPER_RELPATH.encode("ascii"), raw_cpio)
            self.assertNotIn(b"frico-steamframe-ok.sh", raw_cpio)
            self.assertNotIn(b"frico-steamframe-fail.sh", raw_cpio)
            self.assertNotIn(b"frico-steamframe-report.sh", raw_cpio)
            self.assertIn(b"var/run\x00", raw_cpio)
            self.assertIn(b"usr/sbin\x00", raw_cpio)
            self.assertIn(b"dev/console\x00", raw_cpio)
            self.assertIn(b"dev/null\x00", raw_cpio)

            # Refuse overwriting existing output
            with (
                patch.object(
                    _systemd_guest_helper,
                    "_build_steamframe_smoke_helper",
                    return_value=smoke_elf,
                ),
                self.assertRaises(SystemdVmError),
            ):
                build_systemd_initramfs(manifest, inputs_dir, out1)

            # File lookup follows package links and reports both pin mismatches in order.
            pkg_path = inputs_dir / "systemd-fixture-257.7-2.2-aarch64.pkg.tar.zst"
            pkg_path.rename(inputs_dir / "package-data")
            pkg_path.symlink_to("package-data")
            linked = verify_systemd_inputs(manifest, inputs_dir)
            self.assertTrue(linked.passed, linked.errors)
            self.assertEqual(linked.verified_inputs[1]["path"], str(pkg_path))
            pkg_path.write_bytes(pkg_path.read_bytes() + b"\x00")
            bad_ver = verify_systemd_inputs(manifest, inputs_dir)
            self.assertFalse(bad_ver.passed)
            self.assertEqual(len(bad_ver.errors), 2)
            self.assertTrue(
                bad_ver.errors[0].startswith(
                    f"Package size mismatch for {pkg_path.name}:"
                )
            )
            self.assertTrue(
                bad_ver.errors[1].startswith(
                    f"Package SHA-256 mismatch for {pkg_path.name}:"
                )
            )

    def test_wrong_arch_elf_member_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            manifest_path, inputs_dir = _make_valid_fixture_manifest(
                root,
                include_kernel_file=True,
                systemd_elf_machine=62,  # EM_X86_64
            )
            manifest = load_systemd_manifest(manifest_path)
            with self.assertRaises(SystemdVmError) as ctx:
                verified_systemd_guest_entries(manifest, inputs_dir)
            self.assertIn("AArch64", str(ctx.exception))

    def test_qemu_command_is_isolated_and_validates_bounds(self) -> None:
        cmd = build_systemd_qemu_command(
            qemu_bin="/usr/bin/qemu-system-aarch64",
            kernel_path=Path("/tmp/k"),
            initramfs_path=Path("/tmp/i"),
        )
        self.assertIn("-nic", cmd)
        self.assertEqual(cmd[cmd.index("-nic") + 1], "none")
        self.assertIn("-nodefaults", cmd)
        self.assertIn("-no-reboot", cmd)
        append = cmd[cmd.index("-append") + 1]
        self.assertIn("rdinit=/usr/lib/systemd/systemd", append)
        self.assertIn("systemd.unit=frico-steamframe-smoke.target", append)

        with self.assertRaises(SystemdVmError):
            build_systemd_qemu_command(
                qemu_bin="/usr/bin/qemu-system-aarch64",
                kernel_path=Path("/tmp/k"),
                initramfs_path=Path("/tmp/i"),
                cpu="invalid-cpu",
            )

    def test_console_evaluator_positive_pico_kernel_mode_and_negative_cases(
        self,
    ) -> None:
        manifest = load_systemd_manifest()
        digests = manifest.expected_member_digests
        passing_console = "\n".join(
            [
                "\x1b[0;1;39msystemd 257.7-2.2-arch running in system mode (+PAM +SECCOMP)\x1b[0m",
                "FRICO_SF_UNAME_S=Linux",
                "FRICO_SF_UNAME_M=aarch64",
                "FRICO_SF_UNAME_R=6.12.117+deb13-arm64",
                "FRICO_SF_PAGESIZE=4096",
                "FRICO_SF_LONG_BIT=64",
                "FRICO_SF_GLIBC_CONF=glibc 2.42",
                "FRICO_SF_OS_ID=steamos",
                "FRICO_SF_OS_CODENAME=holo",
                "FRICO_SF_PID1_COMM=systemd",
                "FRICO_SF_PID1_EXE=/usr/lib/systemd/systemd",
                "FRICO_SF_SYSTEMCTL_VERSION=systemd 257 (257.7-2.2-arch)",
                f"FRICO_SF_SYSTEMD_SHA256={digests['usr/lib/systemd/systemd'].sha256}",
                f"FRICO_SF_LIBSYSTEMD_SHA256={digests['usr/lib/libsystemd.so.0.40.0'].sha256}",
                f"FRICO_SF_LIBC_SHA256={digests['usr/lib/libc.so.6'].sha256}",
                "FRICO_SF_OK_SERVICE_RAN=1",
                "FRICO_SF_FAIL_SERVICE_RAN=1",
                "FRICO_SF_OK_IS_ACTIVE=active",
                "FRICO_SF_OK_ACTIVE_STATE=active",
                "FRICO_SF_OK_SUB_STATE=exited",
                "FRICO_SF_OK_RESULT=success",
                "FRICO_SF_OK_EXIT_STATUS=0",
                "FRICO_SF_FAIL_IS_FAILED=failed",
                "FRICO_SF_FAIL_ACTIVE_STATE=failed",
                "FRICO_SF_FAIL_SUB_STATE=failed",
                "FRICO_SF_FAIL_RESULT=exit-code",
                "FRICO_SF_FAIL_EXIT_STATUS=42",
                "FRICO_SF_REPORT_COMPLETE=1",
                "FRICO_SF_SHUTDOWN_REQUEST=1",
                "[    4.053202] reboot: Power down",
            ]
        )

        parsed = parse_systemd_console(passing_console)
        checks, failures = evaluate_systemd_console(
            manifest, parsed, qemu_exit_code=0, timed_out=False
        )
        self.assertEqual(failures, ())
        self.assertEqual(len(checks), 19)
        self.assertTrue(all(checks.values()))

        # Caller separately verifying PICO 4 kernel release (e.g., 7.2.0) passes check_kernel_prefix=False
        pico_console = passing_console.replace(
            "FRICO_SF_UNAME_R=6.12.117+deb13-arm64", "FRICO_SF_UNAME_R=7.2.0-pico4"
        )
        checks_pico, failures_pico = evaluate_systemd_console(
            manifest,
            parse_systemd_console(pico_console),
            qemu_exit_code=0,
            timed_out=False,
            check_kernel_prefix=False,
        )
        self.assertEqual(failures_pico, ())
        self.assertNotIn("kernel_version_prefix", checks_pico)
        self.assertEqual(len(checks_pico), 18)
        self.assertTrue(all(checks_pico.values()))

        # Empty expected_member_digests can NEVER pass guest_member_digests_match vacuously
        empty_digest_manifest = dataclasses.replace(
            manifest, expected_member_digests={}
        )
        checks_empty_dig, failures_empty_dig = evaluate_systemd_console(
            empty_digest_manifest, parsed, qemu_exit_code=0, timed_out=False
        )
        self.assertFalse(checks_empty_dig["guest_member_digests_match"])
        self.assertTrue(
            any(
                "missing required expected_member_digests pin" in x
                for x in failures_empty_dig
            )
        )

        # Negative: deliberate failure service falsely succeeded
        false_ok = passing_console.replace(
            "FRICO_SF_FAIL_IS_FAILED=failed", "FRICO_SF_FAIL_IS_FAILED=active"
        ).replace("FRICO_SF_FAIL_EXIT_STATUS=42", "FRICO_SF_FAIL_EXIT_STATUS=0")
        checks_bad_fail, failures_bad_fail = evaluate_systemd_console(
            manifest, parse_systemd_console(false_ok), qemu_exit_code=0, timed_out=False
        )
        self.assertFalse(checks_bad_fail["deliberate_fail_service_verified_failed"])
        self.assertTrue(
            any(
                "deliberate_fail_service_verified_failed" in x
                for x in failures_bad_fail
            )
        )

        # Negative: PID 1 not systemd & timeout
        not_systemd = passing_console.replace(
            "FRICO_SF_PID1_COMM=systemd", "FRICO_SF_PID1_COMM=bash"
        )
        checks_bad_pid1, _ = evaluate_systemd_console(
            manifest,
            parse_systemd_console(not_systemd),
            qemu_exit_code=124,
            timed_out=True,
        )
        self.assertFalse(checks_bad_pid1["pid1_comm_systemd"])
        self.assertFalse(checks_bad_pid1["not_timed_out"])
        self.assertFalse(checks_bad_pid1["clean_qemu_exit"])

    def test_cli_systemd_manifest_and_verify_missing_inputs(self) -> None:
        buf = io.StringIO()
        with (
            patch.object(
                _systemd_guest_helper,
                "_build_steamframe_smoke_helper",
                side_effect=AssertionError(
                    "manifest/verify CLI must not build smoke helper"
                ),
            ),
            contextlib.redirect_stdout(buf),
        ):
            rc = cli_main(["systemd-manifest", "--format", "json"])
        self.assertEqual(rc, 0)
        payload = json.loads(buf.getvalue())
        self.assertEqual(
            payload["name"], "steamframe-systemd-257.7-2.2-foss-pico4-lock"
        )
        self.assertTrue(payload["is_shipped_default_manifest"])
        self.assertIn("shipped default manifest", payload["integrity_vs_trust_note"])
        self.assertFalse(payload["boot_ready"])

        with tempfile.TemporaryDirectory() as empty_dir:
            buf2 = io.StringIO()
            with (
                patch.object(
                    _systemd_guest_helper,
                    "_build_steamframe_smoke_helper",
                    side_effect=AssertionError(
                        "verify CLI must not build smoke helper"
                    ),
                ),
                contextlib.redirect_stdout(buf2),
            ):
                rc2 = cli_main(
                    [
                        "verify-systemd-inputs",
                        "--inputs-dir",
                        empty_dir,
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(rc2, 2)
            vpayload = json.loads(buf2.getvalue())
            self.assertFalse(vpayload["passed"])
            self.assertGreaterEqual(len(vpayload["errors"]), 20)

    def test_modular_unit_entries_helper_exports_all_frico_units(self) -> None:
        smoke_elf = synthetic_static_aarch64_smoke_elf()
        with patch.object(
            _systemd_guest_helper,
            "_build_steamframe_smoke_helper",
            return_value=smoke_elf,
        ):
            entries = build_frico_systemd_unit_entries()
        by_path = {e.path: e for e in entries}
        self.assertEqual(
            set(by_path),
            {
                "etc/systemd/system/frico-steamframe-smoke.target",
                "etc/systemd/system/default.target",
                "etc/systemd/system/frico-steamframe-ok.service",
                "etc/systemd/system/frico-steamframe-deliberate-fail.service",
                "etc/systemd/system/frico-steamframe-report.service",
                FRICO_SMOKE_HELPER_RELPATH,
            },
        )
        self.assertIn(
            b"ExecStart=/usr/libexec/frico/frico-steamframe-smoke ok\n",
            by_path["etc/systemd/system/frico-steamframe-ok.service"].data,
        )
        self.assertIn(
            b"ExecStart=/usr/libexec/frico/frico-steamframe-smoke fail\n",
            by_path["etc/systemd/system/frico-steamframe-deliberate-fail.service"].data,
        )
        self.assertIn(
            b"ExecStart=/usr/libexec/frico/frico-steamframe-smoke report\n",
            by_path["etc/systemd/system/frico-steamframe-report.service"].data,
        )
        self.assertEqual(by_path[FRICO_SMOKE_HELPER_RELPATH].mode, stat.S_IFREG | 0o755)
        self.assertEqual(by_path[FRICO_SMOKE_HELPER_RELPATH].data, smoke_elf)


if __name__ == "__main__":
    unittest.main()
