# SPDX-License-Identifier: MIT
"""Offline regression tests for joint Steam Frame systemd + curated target + OpenXR/Monado ext4 mode."""

from __future__ import annotations

from contextlib import redirect_stderr
import hashlib
import io
import os
from pathlib import Path
import stat
import struct
import tempfile
import unittest
from unittest.mock import patch

from frico_vm import _joint_probe_bin
from frico_vm.cli import main as cli_main
from frico_vm.ext4_root import (
    FRAME_PREFERRED_DRIVER_PACKAGES,
    STEAMFRAME_INIT_PATH,
    STEAMFRAME_SMOKE_TARGET,
    Ext4RootError,
    _import_frico_xr_driver_smoke,
    _load_composed_driver_manifest,
    _materialize_entries,
    build_frico_joint_systemd_entries,
    merge_verified_entries,
    reconcile_driver_entries_with_target,
    render_steamframe_joint_probe_script,
    verify_steamframe_joint_inputs,
)
from frico_vm.initramfs import CpioEntry
from frico_vm.manifest import (
    DEFAULT_MANIFEST_PATH,
    ELF_CLASS_64,
    ELF_DATA_LSB,
    ELF_MACHINE_AARCH64,
    ELF_MAGIC,
    load_manifest,
    verify_inputs,
)
from frico_vm.runner import (
    MAX_MONADO_STDERR_CHARS,
    build_qemu_command,
    evaluate_steamframe_joint_console,
    parse_guest_console,
)

from tests.steamframe_joint_console_fixture import (
    JointConsoleOverrides,
    _build_valid_joint_console,
)


def _synthetic_static_aarch64_elf() -> bytes:
    image = bytearray(128)
    image[0:4] = ELF_MAGIC
    image[4] = ELF_CLASS_64
    image[5] = ELF_DATA_LSB
    image[6] = 1
    struct.pack_into(
        "<HHIQQQIHHHHHH",
        image,
        16,
        2,
        ELF_MACHINE_AARCH64,
        1,
        0x400000,
        64,
        0,
        0,
        64,
        56,
        1,
        0,
        0,
        0,
    )
    struct.pack_into(
        "<IIQQQQQQ", image, 64, 1, 5, 0, 0x400000, 0x400000, 128, 128, 4096
    )
    return bytes(image)


class SteamFrameJointTests(unittest.TestCase):
    def test_merge_and_materialize_dedupes_identical_and_blocks_conflicts_and_symlink_ancestors(
        self,
    ) -> None:
        shared_lib = CpioEntry(
            path="usr/lib/libm.so.6", mode=stat.S_IFREG | 0o755, data=b"same-bytes"
        )
        merged, deduped = merge_verified_entries(
            [
                CpioEntry(path="usr/lib", mode=stat.S_IFDIR | 0o755),
                shared_lib,
                CpioEntry(
                    path="usr/lib/libm.so.6",
                    mode=stat.S_IFREG | 0o755,
                    data=b"same-bytes",
                ),
                CpioEntry(path="bin", mode=stat.S_IFLNK | 0o777, data=b"usr/bin"),
                CpioEntry(
                    path="etc/machine-id",
                    mode=stat.S_IFREG | 0o444,
                    data=b"0" * 32 + b"\n",
                ),
            ]
        )
        self.assertEqual(deduped, ("usr/lib/libm.so.6",))

        with tempfile.TemporaryDirectory() as td:
            stage = Path(td) / "base"
            stage.mkdir(mode=0o700)
            _materialize_entries(stage, merged)
            self.assertTrue((stage / "bin").is_symlink())
            self.assertEqual(os.readlink(stage / "bin"), "usr/bin")
            self.assertEqual((stage / "usr/lib/libm.so.6").read_bytes(), b"same-bytes")
            self.assertEqual(
                stat.S_IMODE((stage / "etc/machine-id").lstat().st_mode), 0o444
            )

            # Conflicting bytes at same path MUST fail
            with self.assertRaises(Ext4RootError):
                merge_verified_entries(
                    [
                        shared_lib,
                        CpioEntry(
                            path="usr/lib/libm.so.6",
                            mode=stat.S_IFREG | 0o755,
                            data=b"different",
                        ),
                    ]
                )

            # Symlink ancestor traversal MUST fail (never write through a materialized symlink)
            with self.assertRaises(Ext4RootError):
                _materialize_entries(
                    Path(td) / "symtest",
                    [
                        CpioEntry(
                            path="bin", mode=stat.S_IFLNK | 0o777, data=b"usr/bin"
                        ),
                        CpioEntry(
                            path="bin/sneaky", mode=stat.S_IFREG | 0o755, data=b"bad"
                        ),
                    ],
                )

            # Pre-existing symlink directory inside stage_dir MUST be blocked by O_NOFOLLOW
            outside = Path(td) / "outside"
            outside.mkdir()
            pre_stage = Path(td) / "pre_stage"
            pre_stage.mkdir()
            os.symlink(str(outside), pre_stage / "etc")
            with self.assertRaises(Ext4RootError):
                _materialize_entries(
                    pre_stage,
                    [
                        CpioEntry(
                            path="etc/pwned", mode=stat.S_IFREG | 0o644, data=b"no"
                        )
                    ],
                )
            self.assertFalse((outside / "pwned").exists())

            # Symlink stage_dir itself, escaping paths, and char devices MUST fail
            sym_stage = Path(td) / "sym_stage"
            os.symlink(str(outside), sym_stage)
            with self.assertRaises(Ext4RootError):
                _materialize_entries(sym_stage, [])
            with self.assertRaises(Ext4RootError):
                merge_verified_entries(
                    [CpioEntry(path="../escape", mode=stat.S_IFREG | 0o644, data=b"x")]
                )
            with self.assertRaises(Ext4RootError):
                merge_verified_entries(
                    [
                        CpioEntry(
                            path="dev/console",
                            mode=stat.S_IFCHR | 0o600,
                            rdev_major=5,
                            rdev_minor=1,
                        )
                    ]
                )

    def test_joint_systemd_units_ordering_and_non_interference(self) -> None:
        fake_elf = _synthetic_static_aarch64_elf()
        with patch.object(
            _joint_probe_bin, "_build_joint_probe_bin", return_value=fake_elf
        ):
            entries = build_frico_joint_systemd_entries(enable_xr=True)
        by_path = {e.path: e for e in entries}
        self.assertIn("etc/systemd/system/frico-vm-joint-probe.service", by_path)
        self.assertIn(
            "etc/systemd/system/frico-steamframe-smoke.target.wants/frico-vm-joint-probe.service",
            by_path,
        )
        self.assertIn("usr/libexec/frico/frico-vm-joint-probe", by_path)
        self.assertIn("usr/libexec/frico/frico-vm-joint-probe-options-v1", by_path)
        self.assertNotIn("usr/libexec/frico/frico-vm-joint-probe.sh", by_path)
        self.assertNotIn("init", by_path)
        self.assertEqual(
            by_path["usr/libexec/frico/frico-vm-joint-probe"].mode,
            stat.S_IFREG | 0o755,
        )
        self.assertEqual(
            by_path["usr/libexec/frico/frico-vm-joint-probe-options-v1"].mode,
            stat.S_IFREG | 0o400,
        )
        self.assertEqual(
            by_path["usr/libexec/frico/frico-vm-joint-probe-options-v1"].data,
            b"FRICOJP1\x01\x0fsteam_frame_ref",
        )
        unit_text = by_path[
            "etc/systemd/system/frico-vm-joint-probe.service"
        ].data.decode("utf-8")
        self.assertIn("Before=frico-steamframe-report.service", unit_text)
        self.assertIn(
            "After=basic.target frico-steamframe-ok.service frico-steamframe-deliberate-fail.service",
            unit_text,
        )
        self.assertIn("ExecStart=/usr/libexec/frico/frico-vm-joint-probe", unit_text)
        self.assertNotIn(".sh", unit_text)

        # Generated shell fallback is retired and fails closed.
        with self.assertRaises(Ext4RootError):
            render_steamframe_joint_probe_script(enable_xr=True)

    def test_cli_and_cmdline_guards_for_verified_steamframe_mode(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            inputs = Path(td) / "inputs"
            inputs.mkdir()
            ov = Path(td) / "ov"
            ov.mkdir()

            bad_invocations = [
                [
                    "run",
                    "--inputs-dir",
                    str(inputs),
                    "--steamframe",
                ],  # initramfs rejected
                [
                    "run",
                    "--inputs-dir",
                    str(inputs),
                    "--root-mode",
                    "ext4",
                    "--steamframe",
                    "--overlay-dir",
                    str(ov),
                ],
                [
                    "run",
                    "--inputs-dir",
                    str(inputs),
                    "--root-mode",
                    "ext4",
                    "--steamframe",
                    "--verified-overlay-dir",
                    str(ov),
                ],
                [
                    "run",
                    "--inputs-dir",
                    str(inputs),
                    "--root-mode",
                    "ext4",
                    "--steamframe",
                    "--init-path",
                    "/init",
                ],
                [
                    "run",
                    "--inputs-dir",
                    str(inputs),
                    "--root-mode",
                    "ext4",
                    "--steamframe",
                    "--systemd-unit",
                    "multi-user.target",
                ],
                [
                    "run",
                    "--inputs-dir",
                    str(inputs),
                    "--root-mode",
                    "ext4",
                    "--steamframe",
                    "--allow-unpinned-kernel",
                ],
                [
                    "verify-inputs",
                    "--inputs-dir",
                    str(inputs),
                    "--steamframe",
                ],  # initramfs rejected
            ]
            for argv in bad_invocations:
                err_buf = io.StringIO()
                with redirect_stderr(err_buf):
                    rc = cli_main(argv)
                self.assertEqual(
                    rc,
                    1,
                    f"Expected CLI guard rejection for {argv}, stderr={err_buf.getvalue()!r}",
                )

            # verify_inputs(steamframe=True) refuses generic Debian kernel profile
            manifest = load_manifest(DEFAULT_MANIFEST_PATH)
            rep = verify_inputs(
                manifest,
                inputs,
                kernel_profile="default",
                enable_ext4=True,
                steamframe=True,
            )
            self.assertFalse(rep.passed)
            self.assertTrue(any("phoenix-7.2-15" in e for e in rep.errors))

            # build_qemu_command with steamframe_systemd=True omits 'quiet' and sets systemd console flags
            cmd = build_qemu_command(
                qemu_bin="/usr/bin/qemu-system-aarch64",
                kernel_path=Path(td) / "Image",
                ext4_root_path=Path(td) / "root.ext4",
                init_path=STEAMFRAME_INIT_PATH,
                systemd_unit=STEAMFRAME_SMOKE_TARGET,
                steamframe_systemd=True,
            )
            append_arg = cmd[cmd.index("-append") + 1]
            self.assertNotIn(" quiet ", f" {append_arg} ")
            self.assertIn("systemd.log_target=console", append_arg)
            self.assertIn("systemd.show_status=true", append_arg)
            self.assertIn(
                "root=/dev/nvme0n1 rootfstype=ext4 rootflags=ro,noload rootwait",
                append_arg,
            )
            self.assertIn(f"init={STEAMFRAME_INIT_PATH}", append_arg)
            self.assertIn(f"systemd.unit={STEAMFRAME_SMOKE_TARGET}", append_arg)

    def test_joint_console_evaluator_pass_and_negative_regressions(self) -> None:
        manifest = load_manifest(DEFAULT_MANIFEST_PATH)
        ext4_sha = "d" * 64

        # 1. Full valid PASS including real Monado client-ABI check
        console, target_digests, fixture_digests = _build_valid_joint_console()
        _, sf_fields, checks, failures, pos_rep, neg_rep, monado_rep, drv_rep = (
            evaluate_steamframe_joint_console(
                manifest,
                console,
                nonce="frico-testnonce",
                handshake_sent=True,
                qemu_exit_code=0,
                timed_out=False,
                kernel_profile="phoenix-7.2-15",
                kernel_pinned=True,
                expect_xr=True,
                ext4_sha256_before=ext4_sha,
                ext4_sha256_after=ext4_sha,
                expected_xr_fixture_digests=fixture_digests,
                expected_target_digests=target_digests,
            )
        )
        self.assertEqual(failures, (), f"Unexpected joint failures: {failures}")
        self.assertTrue(all(checks.values()))
        self.assertIsNone(drv_rep)
        self.assertEqual(sf_fields.get("FRICO_SF_OS_ID"), "steamos")
        self.assertIsNotNone(pos_rep)
        self.assertIsNotNone(neg_rep)
        assert monado_rep is not None
        self.assertEqual(monado_rep["scope"], "client_abi_only_no_service_or_hardware")
        self.assertEqual(monado_rep["extension_count"], 46)
        self.assertEqual(monado_rep["enumerate_extensions_result"], "XR_SUCCESS")
        self.assertEqual(
            monado_rep["create_instance_result"], "XR_ERROR_RUNTIME_FAILURE"
        )
        self.assertFalse(monado_rep["live_instance_created"])
        self.assertFalse(monado_rep["live_hmd_reported"])
        self.assertTrue(monado_rep["ipc_absence_detected"])

        # 2. Rejects generic Debian kernel release (6.12.) even with check_kernel_prefix=False in steamframe
        c_deb, td_deb, fd_deb = _build_valid_joint_console(
            uname_r="6.12.117+deb13-arm64",
            proc_ver="Linux version 6.12.117+deb13-arm64",
        )
        _, _, ch_deb, fl_deb, _, _, _, _ = evaluate_steamframe_joint_console(
            manifest,
            c_deb,
            nonce="frico-testnonce",
            handshake_sent=True,
            qemu_exit_code=0,
            timed_out=False,
            kernel_profile="phoenix-7.2-15",
            kernel_pinned=True,
            expect_xr=True,
            ext4_sha256_before=ext4_sha,
            ext4_sha256_after=ext4_sha,
            expected_xr_fixture_digests=fd_deb,
            expected_target_digests=td_deb,
        )
        self.assertFalse(ch_deb["pinned_pico4_kernel_release"])
        self.assertTrue(any("pinned_pico4_kernel_release" in f for f in fl_deb))

        # 3. Rejects curated target hash mismatch & missing host target pins
        bad_td = dict(target_digests)
        bad_td["usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so"] = "0" * 64
        _, _, ch_tgt, _, _, _, _, _ = evaluate_steamframe_joint_console(
            manifest,
            console,
            nonce="frico-testnonce",
            handshake_sent=True,
            qemu_exit_code=0,
            timed_out=False,
            kernel_profile="phoenix-7.2-15",
            kernel_pinned=True,
            expect_xr=True,
            ext4_sha256_before=ext4_sha,
            ext4_sha256_after=ext4_sha,
            expected_xr_fixture_digests=fixture_digests,
            expected_target_digests=bad_td,
        )
        self.assertFalse(ch_tgt["target_curated_digests"])

        # 4. Rejects forced negative failure, RW ext4, changed disk hash, and timeout
        c_ff, td_ff, fd_ff = _build_valid_joint_console(result="FAIL", forced_fail=True)
        _, _, ch_ff, _, _, _, _, _ = evaluate_steamframe_joint_console(
            manifest,
            c_ff,
            nonce="frico-testnonce",
            handshake_sent=True,
            qemu_exit_code=0,
            timed_out=False,
            kernel_profile="phoenix-7.2-15",
            kernel_pinned=True,
            expect_xr=True,
            ext4_sha256_before=ext4_sha,
            ext4_sha256_after="e" * 64,
            expected_xr_fixture_digests=fd_ff,
            expected_target_digests=td_ff,
        )
        self.assertFalse(ch_ff["guest_probe_result_pass"])
        self.assertFalse(ch_ff["ext4_image_unchanged"])
        self.assertTrue(ch_ff["systemd_clean_qemu_exit"])

        # 5. Rejects unexpected real Monado client-ABI results (wrong ext count, live instance, bad symlink, missing IPC stderr, mock leak)
        monado_negatives: list[tuple[JointConsoleOverrides, str]] = [
            ({"monado_ext_count": 45}, "xr_monado_client_abi"),
            (
                {"monado_create_res": "XR_ERROR_INITIALIZATION_FAILED"},
                "xr_monado_client_abi",
            ),
            ({"monado_runtime_avail": True, "monado_rc": 0}, "xr_monado_client_abi"),
            ({"monado_hmd_avail": True}, "xr_monado_client_abi"),
            (
                {"monado_stderr": "generic error without ipc details"},
                "xr_monado_client_abi",
            ),
            ({"monado_inject_mock_name": True}, "xr_monado_client_abi"),
            (
                {"active_symlink": "/etc/openxr/frico_mock_runtime.json"},
                "xr_monado_active_symlink",
            ),
            ({"libvulkan_sha": "0" * 64}, "xr_monado_libvulkan_digest"),
            (
                {"monado_ldd_extra": "  libvulkan.so.1 => not found"},
                "xr_monado_dynamic_linking",
            ),
            ({"post_active_sha": "0" * 64}, "target_monado_active_runtime_preserved"),
            ({"omitted_absent": "0"}, "target_uncropped_omitted"),
        ]
        for overrides, expected_failed_check in monado_negatives:
            c_neg, td_neg, fd_neg = _build_valid_joint_console(**overrides)
            _, _, ch_neg, fl_neg, _, _, _, _ = evaluate_steamframe_joint_console(
                manifest,
                c_neg,
                nonce="frico-testnonce",
                handshake_sent=True,
                qemu_exit_code=0,
                timed_out=False,
                kernel_profile="phoenix-7.2-15",
                kernel_pinned=True,
                expect_xr=True,
                ext4_sha256_before=ext4_sha,
                ext4_sha256_after=ext4_sha,
                expected_xr_fixture_digests=fd_neg,
                expected_target_digests=td_neg,
            )
            self.assertFalse(
                ch_neg[expected_failed_check],
                f"Expected {expected_failed_check} to fail for overrides={overrides}, failures={fl_neg}",
            )

        # 6. Bounded Monado stderr parsing (never embeds unbounded text)
        huge_stderr = "X" * (MAX_MONADO_STDERR_CHARS * 3)
        parsed = parse_guest_console(
            f"FRICO_VM_XR_MONADO_STDERR_BEGIN\n{huge_stderr}\nFRICO_VM_XR_MONADO_STDERR_END\n"
        )
        self.assertIsNotNone(parsed.xr_monado_stderr_raw)
        assert parsed.xr_monado_stderr_raw is not None
        self.assertEqual(len(parsed.xr_monado_stderr_raw), MAX_MONADO_STDERR_CHARS)

    def test_driver_probe_cli_guards_and_input_validation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            inputs = Path(td) / "inputs"
            inputs.mkdir()
            probe = Path(td) / "frico-driver-smoke"
            probe.write_bytes(b"not-an-elf")
            probe_link = Path(td) / "probe-link"
            probe_link.symlink_to(probe)

            bad_invocations = [
                [
                    "verify-inputs",
                    "--inputs-dir",
                    str(inputs),
                    "--xr-driver-probe-bin",
                    str(probe),
                ],
                [
                    "verify-inputs",
                    "--inputs-dir",
                    str(inputs),
                    "--root-mode",
                    "ext4",
                    "--xr-driver-probe-bin",
                    str(probe),
                ],
                [
                    "verify-inputs",
                    "--inputs-dir",
                    str(inputs),
                    "--root-mode",
                    "ext4",
                    "--steamframe",
                    "--xr-driver-probe-bin",
                    str(probe),
                ],
                [
                    "run",
                    "--inputs-dir",
                    str(inputs),
                    "--xr-driver-probe-bin",
                    str(probe),
                ],
                [
                    "run",
                    "--inputs-dir",
                    str(inputs),
                    "--root-mode",
                    "ext4",
                    "--xr-driver-probe-bin",
                    str(probe),
                ],
                [
                    "run",
                    "--inputs-dir",
                    str(inputs),
                    "--root-mode",
                    "ext4",
                    "--steamframe",
                    "--xr-driver-probe-bin",
                    str(probe),
                ],
            ]
            for argv in bad_invocations:
                err_buf = io.StringIO()
                with redirect_stderr(err_buf):
                    rc = cli_main(argv)
                self.assertEqual(
                    rc,
                    1,
                    f"Expected CLI guard rejection for {argv}, stderr={err_buf.getvalue()!r}",
                )
                self.assertIn("--xr-driver-probe-bin requires", err_buf.getvalue())

            # Direct verifier rejects symlink and non-ELF driver probe cleanly (no traceback)
            manifest = load_manifest(DEFAULT_MANIFEST_PATH)
            rep_sym = verify_steamframe_joint_inputs(
                manifest,
                inputs,
                enable_xr=True,
                xr_driver_probe_bin=probe_link,
            )
            self.assertFalse(rep_sym.passed)
            self.assertTrue(
                any(
                    "Refusing symlink --xr-driver-probe-bin" in e
                    for e in rep_sym.errors
                )
            )

            rep_elf = verify_steamframe_joint_inputs(
                manifest,
                inputs,
                enable_xr=True,
                xr_driver_probe_bin=probe,
            )
            self.assertFalse(rep_elf.passed)
            self.assertTrue(any("driver smoke probe" in e for e in rep_elf.errors))

    def test_driver_target_overlap_reconciliation_and_frame_pin_preference(
        self,
    ) -> None:
        drv_mod = _import_frico_xr_driver_smoke()
        _, _, full_manifest = _load_composed_driver_manifest(drv_mod)
        self.assertEqual(len(full_manifest.packages), 39)
        by_name = {p.name: p for p in full_manifest.packages}
        for pkg_name, (exp_repo, exp_ver) in FRAME_PREFERRED_DRIVER_PACKAGES.items():
            self.assertEqual(by_name[pkg_name].repo, exp_repo)
            self.assertEqual(by_name[pkg_name].version, exp_ver)

        monado_bytes = b"monado-svc-elf"
        drv_bytes = b"driver-monado-so"
        basalt_bytes = b"libbasalt-so-201"
        fmt_bytes = b"libfmt-so"

        staged_by_path: dict[str, dict[str, object]] = {
            "usr/bin/monado-service": {
                "kind": "file",
                "mode": "0755",
                "size_bytes": len(monado_bytes),
                "sha256": hashlib.sha256(monado_bytes).hexdigest(),
            },
            "usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so": {
                "kind": "file",
                "mode": "0755",
                "size_bytes": len(drv_bytes),
                "sha256": hashlib.sha256(drv_bytes).hexdigest(),
            },
            "usr/lib/libbasalt.so.2.0.1": {
                "kind": "file",
                "mode": "0755",
                "size_bytes": len(basalt_bytes),
                "sha256": hashlib.sha256(basalt_bytes).hexdigest(),
            },
            "usr/lib/libbasalt.so.2": {
                "kind": "symlink",
                "mode": "0777",
                "linkname": "libbasalt.so.2.0.1",
            },
        }
        driver_entries = [
            CpioEntry(
                path="usr/bin/monado-service",
                mode=stat.S_IFREG | 0o755,
                data=monado_bytes,
            ),
            CpioEntry(
                path="usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so",
                mode=stat.S_IFREG | 0o755,
                data=drv_bytes,
            ),
            CpioEntry(
                path="usr/lib/libbasalt.so.2.0.1",
                mode=stat.S_IFREG | 0o755,
                data=basalt_bytes,
            ),
            CpioEntry(
                path="usr/lib/libbasalt.so.2",
                mode=stat.S_IFLNK | 0o777,
                data=b"libbasalt.so.2.0.1",
            ),
            CpioEntry(
                path="usr/lib/libfmt.so.12.1.0",
                mode=stat.S_IFREG | 0o755,
                data=fmt_bytes,
            ),
        ]

        kept, overlaps = reconcile_driver_entries_with_target(
            driver_entries, staged_by_path
        )
        self.assertEqual([e.path for e in kept], ["usr/lib/libfmt.so.12.1.0"])
        self.assertEqual(
            overlaps,
            (
                "usr/bin/monado-service",
                "usr/lib/libbasalt.so.2",
                "usr/lib/libbasalt.so.2.0.1",
                "usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so",
            ),
        )

        # Byte mismatch rejected
        bad_bytes = list(driver_entries)
        bad_bytes[0] = CpioEntry(
            path="usr/bin/monado-service", mode=stat.S_IFREG | 0o755, data=b"tampered"
        )
        with self.assertRaises(Ext4RootError):
            reconcile_driver_entries_with_target(bad_bytes, staged_by_path)

        # Mode mismatch rejected
        bad_mode = list(driver_entries)
        bad_mode[2] = CpioEntry(
            path="usr/lib/libbasalt.so.2.0.1",
            mode=stat.S_IFREG | 0o644,
            data=basalt_bytes,
        )
        with self.assertRaises(Ext4RootError):
            reconcile_driver_entries_with_target(bad_mode, staged_by_path)

        # Symlink target mismatch rejected
        bad_link = list(driver_entries)
        bad_link[3] = CpioEntry(
            path="usr/lib/libbasalt.so.2",
            mode=stat.S_IFLNK | 0o777,
            data=b"libbasalt.so.9.9.9",
        )
        with self.assertRaises(Ext4RootError):
            reconcile_driver_entries_with_target(bad_link, staged_by_path)

        # Kind mismatch rejected
        bad_kind = list(driver_entries)
        bad_kind[3] = CpioEntry(
            path="usr/lib/libbasalt.so.2",
            mode=stat.S_IFREG | 0o644,
            data=b"not-a-symlink",
        )
        with self.assertRaises(Ext4RootError):
            reconcile_driver_entries_with_target(bad_kind, staged_by_path)

        # Missing required overlap rejected
        missing_req = [e for e in driver_entries if e.path != "usr/bin/monado-service"]
        with self.assertRaises(Ext4RootError):
            reconcile_driver_entries_with_target(missing_req, staged_by_path)

    def test_driver_smoke_probe_script_opt_in_only_and_no_activation(self) -> None:
        fake_elf = _synthetic_static_aarch64_elf()
        with patch.object(
            _joint_probe_bin, "_build_joint_probe_bin", return_value=fake_elf
        ):
            no_xr_by_path = {
                e.path: e
                for e in build_frico_joint_systemd_entries(
                    enable_xr=False, enable_driver_smoke=False
                )
            }
            base_by_path = {
                e.path: e
                for e in build_frico_joint_systemd_entries(
                    enable_xr=True, enable_driver_smoke=False
                )
            }
            drv_by_path = {
                e.path: e
                for e in build_frico_joint_systemd_entries(
                    enable_xr=True, enable_driver_smoke=True
                )
            }
        self.assertEqual(
            no_xr_by_path["usr/libexec/frico/frico-vm-joint-probe-options-v1"].data,
            b"FRICOJP1\x00\x00",
        )
        self.assertEqual(
            base_by_path["usr/libexec/frico/frico-vm-joint-probe-options-v1"].data,
            b"FRICOJP1\x01\x0fsteam_frame_ref",
        )
        self.assertEqual(
            drv_by_path["usr/libexec/frico/frico-vm-joint-probe-options-v1"].data,
            b"FRICOJP1\x03\x0fsteam_frame_ref",
        )
        for mapping in (no_xr_by_path, base_by_path, drv_by_path):
            self.assertNotIn("usr/libexec/frico/frico-vm-joint-probe.sh", mapping)

        with self.assertRaises(Ext4RootError):
            build_frico_joint_systemd_entries(enable_xr=False, enable_driver_smoke=True)
        with self.assertRaises(Ext4RootError):
            render_steamframe_joint_probe_script(
                enable_xr=True, enable_driver_smoke=True
            )

    def test_joint_console_evaluator_driver_smoke_pass_and_negatives(self) -> None:
        manifest = load_manifest(DEFAULT_MANIFEST_PATH)
        ext4_sha = "d" * 64

        # 1. Full valid PASS with opt-in driver smoke (48 checks: 43 baseline XR + 5 driver/VIT/monado-service)
        console, target_digests, fixture_digests = _build_valid_joint_console(
            enable_driver_smoke=True
        )
        _, _, checks, failures, pos_rep, neg_rep, monado_rep, drv_rep = (
            evaluate_steamframe_joint_console(
                manifest,
                console,
                nonce="frico-testnonce",
                handshake_sent=True,
                qemu_exit_code=0,
                timed_out=False,
                kernel_profile="phoenix-7.2-15",
                kernel_pinned=True,
                expect_xr=True,
                expect_driver_smoke=True,
                ext4_sha256_before=ext4_sha,
                ext4_sha256_after=ext4_sha,
                expected_xr_fixture_digests=fixture_digests,
                expected_target_digests=target_digests,
            )
        )
        self.assertEqual(
            failures, (), f"Unexpected driver-smoke joint failures: {failures}"
        )
        self.assertTrue(all(checks.values()))
        self.assertEqual(len(checks), 48)
        self.assertIsNotNone(pos_rep)
        self.assertIsNotNone(neg_rep)
        self.assertIsNotNone(monado_rep)
        assert drv_rep is not None
        self.assertEqual(
            drv_rep["scope"], "abi_and_dynamic_linkage_only_no_init_tracking_or_daemon"
        )
        self.assertTrue(drv_rep["driver_monado_abi"]["ok"])
        self.assertFalse(drv_rep["driver_monado_abi"]["init_called"])
        self.assertEqual(drv_rep["driver_monado_abi"]["reported_interface_count"], 11)
        self.assertEqual(drv_rep["driver_monado_abi"]["unsupported_rc"], 105)
        self.assertTrue(drv_rep["basalt_vit"]["ok"])
        self.assertFalse(drv_rep["basalt_vit"]["tracking_api_called"])
        self.assertEqual(drv_rep["basalt_vit"]["vit_version"], [2, 0, 1])
        self.assertEqual(drv_rep["basalt_vit"]["found_vit_export_count"], 9)
        self.assertFalse(drv_rep["monado_service_ld_list"]["service_launched"])
        self.assertEqual(drv_rep["monado_service_ld_list"]["not_found_count"], 0)
        self.assertEqual(drv_rep["monado_service_ld_list"]["undefined_symbol_count"], 0)

        # 2. Negative regressions on driver ABI, Basalt VIT, monado-service ld.so --list, and digests
        drv_mod = _import_frico_xr_driver_smoke()
        full_ifaces = list(
            drv_mod.load_manifest().expected_smoke_facts["expected_interface_versions"]
        )
        full_vit = list(
            drv_mod.load_service_basalt_delta().expected_linkage_facts["basalt"][
                "required_vit_exports"
            ]
        )

        driver_negatives: list[tuple[JointConsoleOverrides, str]] = [
            ({"driver_probe_sha": "0" * 64}, "xr_driver_binary_digests"),
            ({"driver_init_called": True}, "xr_driver_monado_abi_smoke"),
            (
                {"driver_ifaces_override": full_ifaces[:-1]},
                "xr_driver_monado_abi_smoke",
            ),
            ({"driver_unsupported_rc": 0}, "xr_driver_monado_abi_smoke"),
            ({"driver_malformed_json": True}, "xr_driver_monado_abi_smoke"),
            ({"driver_rc": 1}, "xr_driver_monado_abi_smoke"),
            ({"vit_version": [2, 0, 0]}, "xr_basalt_vit_smoke"),
            ({"vit_exports_override": full_vit[:-1]}, "xr_basalt_vit_smoke"),
            ({"vit_tracking_called": True}, "xr_basalt_vit_smoke"),
            ({"vit_malformed_json": True}, "xr_basalt_vit_smoke"),
            ({"vit_rc": 1}, "xr_basalt_vit_smoke"),
            (
                {"monado_svc_ld_extra": "  libfmt.so.12 => not found"},
                "xr_monado_service_ld_list",
            ),
            (
                {
                    "monado_svc_ld_stderr": "undefined symbol: missing_fn (/usr/bin/monado-service)"
                },
                "xr_monado_service_ld_list",
            ),
            (
                {"monado_svc_omit_soname": "libwayland-client.so.0"},
                "xr_monado_service_ld_list",
            ),
            ({"monado_svc_ld_rc": 127}, "xr_monado_service_ld_list"),
        ]
        for overrides, expected_failed_check in driver_negatives:
            c_neg, td_neg, fd_neg = _build_valid_joint_console(
                enable_driver_smoke=True, **overrides
            )
            _, _, ch_neg, fl_neg, _, _, _, _ = evaluate_steamframe_joint_console(
                manifest,
                c_neg,
                nonce="frico-testnonce",
                handshake_sent=True,
                qemu_exit_code=0,
                timed_out=False,
                kernel_profile="phoenix-7.2-15",
                kernel_pinned=True,
                expect_xr=True,
                expect_driver_smoke=True,
                ext4_sha256_before=ext4_sha,
                ext4_sha256_after=ext4_sha,
                expected_xr_fixture_digests=fd_neg,
                expected_target_digests=td_neg,
            )
            self.assertFalse(
                ch_neg[expected_failed_check],
                f"Expected {expected_failed_check} to fail for overrides={overrides}, failures={fl_neg}",
            )

        # 3. Bounded monado-service ld.so stderr parsing
        huge_stderr = "Y" * (MAX_MONADO_STDERR_CHARS * 3)
        parsed = parse_guest_console(
            f"FRICO_VM_XR_LDD_MONADO_SERVICE_STDERR_BEGIN\n{huge_stderr}\nFRICO_VM_XR_LDD_MONADO_SERVICE_STDERR_END\n"
        )
        self.assertIsNotNone(parsed.xr_ldd_monado_service_stderr_raw)
        assert parsed.xr_ldd_monado_service_stderr_raw is not None
        self.assertEqual(
            len(parsed.xr_ldd_monado_service_stderr_raw), MAX_MONADO_STDERR_CHARS
        )


if __name__ == "__main__":
    unittest.main()
