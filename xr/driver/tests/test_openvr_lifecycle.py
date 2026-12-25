# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline regression tests for the pinned OpenVR driver lifecycle transport."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from frico_xr_driver import openvr_lifecycle as ol
from frico_xr_driver import reproduce_repaired_driver as repro
from frico_xr_driver._smoke_manifest import DriverSmokeError


def _aarch64_dyn_elf_of_size(size: int) -> bytes:
    header = bytearray(size)
    header[0:4] = b"\x7fELF"
    header[4] = 2  # ELFCLASS64
    header[5] = 1  # ELFDATA2LSB
    header[6] = 1  # EV_CURRENT
    header[16:18] = (3).to_bytes(2, "little")  # ET_DYN
    header[18:20] = (183).to_bytes(2, "little")  # EM_AARCH64
    return bytes(header)


def _missing_settings_ok(variant: ol.DriverVariant) -> ol.RunResult:
    expected_bytes, expected_sha, _ = ol._driver_pin(variant)
    return {
        "case": "missing-settings",
        "exit_code": 0,
        "probe": {
            "case": "missing-settings",
            "passed": True,
            "executed_driver_variant": variant,
            "executed_driver_sha256": expected_sha,
            "executed_driver_bytes": expected_bytes,
            "activation_verified": False,
            "init_result": 105,
            "devices": [],
            "dlclose_returned": True,
        },
        "stderr": "",
    }


def _registration_ok(variant: ol.DriverVariant) -> ol.RunResult:
    expected_bytes, expected_sha, _ = ol._driver_pin(variant)
    return {
        "case": "registration",
        "exit_code": 0,
        "probe": {
            "case": "registration",
            "passed": True,
            "executed_driver_variant": variant,
            "executed_driver_sha256": expected_sha,
            "executed_driver_bytes": expected_bytes,
            "activation_verified": False,
            "init_result": 0,
            "devices": [
                "Simulated HMD",
                "WinMR Left Controller (Simulated)",
                "WinMR Right Controller (Simulated)",
            ],
            "synchronous_hmd_samples": 3,
            "synchronous_hmd_moved": True,
            "cleanup_returned": True,
            "dlclose_returned": True,
        },
        "stderr": "",
    }


def _simulated_ok() -> ol.RunResult:
    return {
        "case": "simulated",
        "exit_code": 0,
        "probe": {
            "case": "simulated",
            "passed": True,
            "executed_driver_variant": "repaired",
            "executed_driver_sha256": ol.REPAIRED_SIMULATED_DRIVER_SHA256,
            "executed_driver_bytes": ol.REPAIRED_SIMULATED_DRIVER_BYTES,
            "activation_verified": True,
            "init_result": 0,
            "activated": [True, True, True],
            "deactivated": [True, True, True],
            "hmd_moved": True,
            "pose_callbacks": [12, 10, 9],
            "driver_input_003_requested": True,
            "eye_transform": True,
            "cleanup_returned": True,
            "dlclose_returned": True,
        },
        "stderr": "",
    }


class TestOpenVrLifecyclePinEnforcement(unittest.TestCase):
    def test_no_arbitrary_driver_or_caller_digest_cli_flags_exist(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-ovr-cli-") as td:
            root = Path(td)
            fake_elf = root / "custom.so"
            data = _aarch64_dyn_elf_of_size(ol.REPAIRED_SIMULATED_DRIVER_BYTES)
            fake_elf.write_bytes(data)
            fake_sha = hashlib.sha256(data).hexdigest()

            for forbidden in (
                ["--driver-so", str(fake_elf)],
                ["--driver-so", str(fake_elf), "--driver-so-sha256", fake_sha],
                [
                    "--repaired-simulated-driver",
                    str(fake_elf),
                    "--driver-so-sha256",
                    fake_sha,
                ],
            ):
                err_buf = io.StringIO()
                with (
                    contextlib.redirect_stderr(err_buf),
                    self.assertRaises(SystemExit) as ctx,
                ):
                    ol.main(
                        [
                            "--mode",
                            "full",
                            "--pkg-dir",
                            str(root),
                            "--work-dir",
                            str(root / "work"),
                            "--openvr-header",
                            str(root / "h"),
                            *forbidden,
                        ]
                    )
                self.assertEqual(ctx.exception.code, 2)

    def test_verified_sdk_rejects_fifo_symlink_and_same_size_modification(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-ovr-sdk-") as td:
            root = Path(td)
            fifo = root / "sdk.fifo"
            os.mkfifo(fifo)
            with self.assertRaises(DriverSmokeError):
                ol._verified_sdk(fifo)

            bad = root / "bad.h"
            bad.write_bytes(b"x" * ol.SDK_BYTES)
            with self.assertRaises(DriverSmokeError):
                ol._verified_sdk(bad)

            link = root / "link.h"
            link.symlink_to(bad)
            with self.assertRaises(OSError):
                ol._verified_sdk(link)

    def test_pinned_driver_rejects_same_size_modified_elf_fifo_symlink_and_stock(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-ovr-pin-") as td:
            root = Path(td)
            # Modified ELF of the EXACT same size as the pinned repaired driver.
            same_size_bad = root / "same-size-modified.so"
            same_size_bad.write_bytes(
                _aarch64_dyn_elf_of_size(ol.REPAIRED_SIMULATED_DRIVER_BYTES)
            )
            with self.assertRaisesRegex(DriverSmokeError, "SHA-256 mismatch"):
                ol._verify_pinned_driver_file(
                    same_size_bad, "repaired", label="--repaired-simulated-driver"
                )

            # Stock-sized ELF passed where repaired pin is expected must fail before guest.
            stock_sized = root / "stock-sized.so"
            stock_sized.write_bytes(_aarch64_dyn_elf_of_size(ol.STOCK_41_DRIVER_BYTES))
            with self.assertRaisesRegex(DriverSmokeError, "size mismatch"):
                ol._verify_pinned_driver_file(
                    stock_sized, "repaired", label="--repaired-simulated-driver"
                )

            fifo = root / "driver.fifo"
            os.mkfifo(fifo)
            with self.assertRaisesRegex(DriverSmokeError, "not a regular file"):
                ol._verify_pinned_driver_file(
                    fifo, "repaired", label="--repaired-simulated-driver"
                )

            link = root / "driver.link"
            link.symlink_to(same_size_bad)
            with self.assertRaises(OSError):
                ol._verify_pinned_driver_file(
                    link, "repaired", label="--repaired-simulated-driver"
                )

    def test_registration_only_mode_refuses_repaired_driver_before_guest(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-ovr-regstock-") as td:
            root = Path(td)
            repaired = root / "repaired.so"
            repaired.write_bytes(b"placeholder")
            buf = io.StringIO()
            with (
                mock.patch.object(
                    ol,
                    "stage_verified_sysroot",
                    side_effect=AssertionError("must refuse before staging/guest"),
                ),
                contextlib.redirect_stdout(buf),
            ):
                rc = ol.main(
                    [
                        "--mode",
                        "registration-only",
                        "--pkg-dir",
                        str(root),
                        "--work-dir",
                        str(root / "work"),
                        "--openvr-header",
                        str(root / "h"),
                        "--repaired-simulated-driver",
                        str(repaired),
                    ]
                )
            self.assertEqual(rc, 1)
            report = json.loads(buf.getvalue())
            self.assertFalse(report["passed"])
            self.assertIn("registration-only mode verifies stock", report["error"])

    def test_full_mode_refuses_stock_41_before_staging_or_guest(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-ovr-refuse-") as td:
            root = Path(td)
            pkgs = root / "pkgs"
            pkgs.mkdir()
            header = root / "openvr_driver.h"
            header.write_bytes(b"mock-sdk")
            work = root / "work"

            buf = io.StringIO()
            with (
                mock.patch.object(ol, "_verified_sdk", return_value=b"mock-sdk"),
                mock.patch.object(
                    ol,
                    "verify_package_inputs",
                    return_value={"passed": True, "errors": []},
                ),
                mock.patch.object(
                    ol,
                    "stage_verified_sysroot",
                    side_effect=AssertionError("must refuse before staging/guest"),
                ),
                contextlib.redirect_stdout(buf),
            ):
                rc = ol.main(
                    [
                        "--mode",
                        "full",
                        "--pkg-dir",
                        str(pkgs),
                        "--work-dir",
                        str(work),
                        "--openvr-header",
                        str(header),
                    ]
                )
            self.assertEqual(rc, 1)
            report = json.loads(buf.getvalue())
            self.assertFalse(report["passed"])
            self.assertFalse(report["stock_driver_passed_full"])
            self.assertFalse(report["stock_activation_verified"])
            self.assertFalse(report["repaired_activation_verified"])
            self.assertFalse(report["activation_verified"])
            self.assertTrue(report["refused_before_guest"])
            self.assertEqual(report["cases"], [])
            self.assertEqual(report["stock_driver_sha256"], ol.STOCK_41_DRIVER_SHA256)
            self.assertIn("get_battery_status", report["error"])

    def test_direct_run_case_helper_blocks_unauthenticated_and_stock_activation(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-ovr-direct-") as td:
            sysroot = Path(td)
            staged = sysroot / ol.DRIVER_GUEST_REL
            staged.parent.mkdir(parents=True)
            staged.write_bytes(
                _aarch64_dyn_elf_of_size(ol.REPAIRED_SIMULATED_DRIVER_BYTES)
            )
            with mock.patch.object(
                ol,
                "build_isolated_qemu_command",
                side_effect=AssertionError("must authenticate before spawning guest"),
            ):
                with self.assertRaisesRegex(DriverSmokeError, "get_battery_status"):
                    ol._run_case(sysroot, "simulated", "stock")
                with self.assertRaisesRegex(DriverSmokeError, "SHA-256 mismatch"):
                    ol._run_case(sysroot, "simulated", "repaired")

    def test_evaluate_results_honesty_pin_binding_and_partial_rejection(self) -> None:
        passed, act = ol._evaluate_results(
            ol.MODE_REGISTRATION_ONLY,
            "stock",
            [_missing_settings_ok("stock"), _registration_ok("stock")],
        )
        self.assertTrue(passed)
        self.assertFalse(act)

        # Registration-only refuses non-stock variant.
        p_bad_var, a_bad_var = ol._evaluate_results(
            ol.MODE_REGISTRATION_ONLY,
            "repaired",
            [_missing_settings_ok("repaired"), _registration_ok("repaired")],
        )
        self.assertFalse(p_bad_var)
        self.assertFalse(a_bad_var)

        # Full mode must NEVER turn green on registration-only or partial results.
        passed_partial, act_partial = ol._evaluate_results(
            ol.MODE_FULL,
            "repaired",
            [_missing_settings_ok("repaired"), _registration_ok("repaired")],
        )
        self.assertFalse(passed_partial)
        self.assertFalse(act_partial)

        # Full mode passes only when all three cases, invariants, and executed pin match.
        passed_full, act_full = ol._evaluate_results(
            ol.MODE_FULL,
            "repaired",
            [
                _missing_settings_ok("repaired"),
                _registration_ok("repaired"),
                _simulated_ok(),
            ],
        )
        self.assertTrue(passed_full)
        self.assertTrue(act_full)

        # Any missing invariant or wrong executed digest must fail full mode.
        for mutate_key, mutate_val in (
            ("activated", [True, True, False]),
            ("deactivated", [True, False, True]),
            ("hmd_moved", False),
            ("pose_callbacks", [5, 0, 5]),
            ("driver_input_003_requested", False),
            ("cleanup_returned", False),
            ("dlclose_returned", False),
            ("executed_driver_sha256", ol.STOCK_41_DRIVER_SHA256),
            ("executed_driver_variant", "stock"),
        ):
            broken = _simulated_ok()
            broken["probe"][mutate_key] = mutate_val
            p, a = ol._evaluate_results(
                ol.MODE_FULL,
                "repaired",
                [
                    _missing_settings_ok("repaired"),
                    _registration_ok("repaired"),
                    broken,
                ],
            )
            self.assertFalse(p, f"full mode accepted broken {mutate_key}")
            self.assertFalse(a, f"activation_verified accepted broken {mutate_key}")


class TestReproduceRepairedDriverGuards(unittest.TestCase):
    def test_tarball_verifier_rejects_fifo_symlink_and_digest_mismatch(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-repro-tar-") as td:
            root = Path(td)
            fifo = root / "monado.fifo"
            os.mkfifo(fifo)
            with self.assertRaisesRegex(DriverSmokeError, "not a regular file"):
                repro._verify_pinned_tarball(
                    fifo,
                    expected_bytes=16,
                    expected_sha256="0" * 64,
                    label="--monado-tarball",
                )

            bad = root / "bad.tar.gz"
            bad.write_bytes(b"a" * 16)
            with self.assertRaisesRegex(DriverSmokeError, "SHA-256 mismatch"):
                repro._verify_pinned_tarball(
                    bad,
                    expected_bytes=16,
                    expected_sha256="0" * 64,
                    label="--monado-tarball",
                )

            link = root / "bad.link"
            link.symlink_to(bad)
            with self.assertRaises(OSError):
                repro._verify_pinned_tarball(
                    link,
                    expected_bytes=16,
                    expected_sha256=hashlib.sha256(b"a" * 16).hexdigest(),
                    label="--monado-tarball",
                )

    def test_safe_extract_rejects_path_traversal_and_escaping_symlink(self) -> None:
        import tarfile

        with tempfile.TemporaryDirectory(prefix="frico-repro-ext-") as td:
            root = Path(td)
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w:gz") as tf:
                info = tarfile.TarInfo("prefix/../escape.txt")
                info.size = 3
                tf.addfile(info, io.BytesIO(b"bad"))
            with self.assertRaisesRegex(DriverSmokeError, "Unsafe tar member"):
                repro._safe_extract_tar_gz(
                    buf.getvalue(), strip_prefix="prefix/", dest=root / "out1"
                )

            buf2 = io.BytesIO()
            with tarfile.open(fileobj=buf2, mode="w:gz") as tf:
                info = tarfile.TarInfo("prefix/escape-link")
                info.type = tarfile.SYMTYPE
                info.linkname = "../../etc/passwd"
                tf.addfile(info)
            with self.assertRaisesRegex(DriverSmokeError, "symlink escapes"):
                repro._safe_extract_tar_gz(
                    buf2.getvalue(), strip_prefix="prefix/", dest=root / "out2"
                )

    def test_output_path_rejects_existing_file_symlink_and_work_overlap(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-repro-out-") as td:
            root = Path(td)
            work = root / "work"
            work.mkdir()
            existing = root / "existing.so"
            existing.write_bytes(b"x")
            with self.assertRaisesRegex(DriverSmokeError, "must not already exist"):
                repro._validate_output_path(existing, [work])

            inside_work = work / "driver.so"
            with self.assertRaisesRegex(DriverSmokeError, "must be disjoint"):
                repro._validate_output_path(inside_work, [work])

            good = root / "fresh.so"
            self.assertEqual(repro._validate_output_path(good, [work]), good.resolve())

    def test_cli_fails_cleanly_on_unverified_tarball_without_writing_output(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-repro-cli-") as td:
            root = Path(td)
            fake_monado = root / "monado.tar.gz"
            fake_monado.write_bytes(b"not-monado")
            fake_op = root / "op.tar.gz"
            fake_op.write_bytes(b"not-op")
            out_so = root / "driver.so"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = repro.main(
                    [
                        "--pkg-dir",
                        str(root),
                        "--monado-tarball",
                        str(fake_monado),
                        "--overpressure-tarball",
                        str(fake_op),
                        "--work-dir",
                        str(root / "work"),
                        "--output",
                        str(out_so),
                    ]
                )
            self.assertEqual(rc, 1)
            self.assertFalse(out_so.exists())
            payload = json.loads(buf.getvalue())
            self.assertFalse(payload["passed"])
            self.assertIn("size mismatch", payload["error"])

    def test_wrapper_path_guard_accepts_simple_path_and_refuses_spaces_before_staging(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-repro-path-") as td:
            root = Path(td)
            valid_stage = root / "work-01" / "stage_a"
            tools = {
                "zig": "/usr/bin/zig",
                "pkg-config": "/usr/bin/pkg-config",
                "llvm-ar": "/usr/bin/llvm-ar",
                "llvm-ranlib": "/usr/bin/llvm-ranlib",
            }
            self.assertEqual(
                repro._validate_wrapper_path(valid_stage, label="--work-dir"),
                str(valid_stage),
            )
            toolchain = repro._write_toolchain_files(
                valid_stage,
                monado_dir=valid_stage / "monado",
                build_dir=valid_stage / "build",
                sysroot_dir=valid_stage / "sysroot",
                zig_cache=valid_stage / "zig-cache",
                tools=tools,
            )
            self.assertTrue(toolchain.is_file())

            spaced_work = root / "work dir with spaces"
            spaced_stage = spaced_work / "stage"
            with self.assertRaisesRegex(DriverSmokeError, "simple absolute path"):
                repro._write_toolchain_files(
                    spaced_stage,
                    monado_dir=spaced_stage / "monado",
                    build_dir=spaced_stage / "build",
                    sysroot_dir=spaced_stage / "sysroot",
                    zig_cache=spaced_stage / "zig-cache",
                    tools=tools,
                )
            self.assertFalse(spaced_work.exists())

            with (
                mock.patch.object(
                    repro, "_check_host_prerequisites", return_value=tools
                ),
                mock.patch.object(repro, "_verify_pinned_tarball", return_value=b""),
                mock.patch.object(repro, "verify_package_inputs") as mock_verify_pkgs,
            ):
                with self.assertRaisesRegex(DriverSmokeError, "simple absolute path"):
                    repro.reproduce_repaired_driver(
                        pkg_dir=root / "pkgs",
                        monado_tarball=root / "monado.tar.gz",
                        overpressure_tarball=root / "overpressure.tar.gz",
                        work_dir=spaced_work,
                        output=root / "driver.so",
                    )
                mock_verify_pkgs.assert_not_called()
            self.assertFalse(spaced_work.exists())

            with self.assertRaisesRegex(DriverSmokeError, "simple absolute path"):
                repro._validate_wrapper_path(
                    "/opt/my tools/zig", label="Host tool path for zig"
                )


if __name__ == "__main__":
    unittest.main()
