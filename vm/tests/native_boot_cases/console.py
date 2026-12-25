# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Native boot console regression cases."""

from __future__ import annotations

import json
import re
from typing import TypedDict
import unittest

from frico_vm.native_boot import (
    NATIVE_LD_LIST_BASE_TARGETS,
    STANDALONE_HELPER_REL,
    STANDALONE_UNIT_REL,
    NativeBootError,
    _import_frico_target_standalone_session,
    build_native_probe_args,
    evaluate_ephemeral_overlay_services,
    evaluate_native_boot_console,
    evaluate_standalone_check_output,
    parse_dbus_list_names,
)

from .fixtures import _build_valid_native_console


class ConsoleOverrides(TypedDict, total=False):
    uname_r: str
    pid1_exe: str
    root_clean: str
    root_opts: str
    root_write_rc: str
    digest_overrides: dict[str, str]
    fail_exit: str
    failed_units: list[str]
    ld_extra_line_for: dict[str, str]
    include_external_xr_probe: bool
    ext_monado_ext_count: int
    include_external_driver_probe: bool
    ext_driver_init_called: bool
    ext_vit_version: list[int]


class EvaluationOverrides(TypedDict, total=False):
    ext4_sha256_after: str
    expect_external_xr_probe: bool
    expect_external_driver_probe: bool
    incomplete_report: bool
    timed_out: bool


class NativeBootConsoleCases(unittest.TestCase):
    def test_evaluate_native_boot_console_pass_gap_classification_and_negatives(
        self,
    ) -> None:
        ext4_sha = "c" * 64
        caps_xr = {
            "has_native_systemd": True,
            "has_mount_binary": False,
            "has_empty_machine_id_mountpoint": False,
            "has_ld_so_cache": False,
            "has_xr_extended_libs": True,
        }

        # 1. Pure native PASS (zero optional external probes, 12 real native ELF ld.so checks)
        console, exp_digests, _, ld_targets = _build_valid_native_console()
        _, checks, failures, gaps, unexpected, ld_res, ext_mon, ext_drv = (
            evaluate_native_boot_console(
                console,
                nonce="frico-natnonce",
                handshake_sent=True,
                qemu_exit_code=0,
                timed_out=False,
                ext4_sha256_before=ext4_sha,
                ext4_sha256_after=ext4_sha,
                ext4_size_before=155189248,
                ext4_size_after=155189248,
                profile_capabilities=caps_xr,
                expected_guest_digests=exp_digests,
                ld_list_targets=ld_targets,
            )
        )
        self.assertEqual(failures, (), f"Unexpected native boot failures: {failures}")
        self.assertTrue(all(checks.values()))
        self.assertEqual(unexpected, ())
        self.assertEqual(len(ld_res), 12)
        self.assertTrue(
            all(v["ok"] and v["executed"] is False for v in ld_res.values())
        )
        self.assertIsNone(ext_mon)
        self.assertIsNone(ext_drv)
        self.assertTrue(
            any(
                g["gap"] == "runtime_systemd_missing_machine_id_on_ro_etc" for g in gaps
            )
        )

        # 2. Full PASS with opt-in external ephemeral Monado + Driver/Basalt probes (no mock runtime)
        c_ext, ed_ext, ep_ext, lt_ext = _build_valid_native_console(
            include_external_xr_probe=True,
            include_external_driver_probe=True,
        )
        _, ch_ext, fl_ext, _, _, _, em_rep, ed_rep = evaluate_native_boot_console(
            c_ext,
            nonce="frico-natnonce",
            handshake_sent=True,
            qemu_exit_code=0,
            timed_out=False,
            ext4_sha256_before=ext4_sha,
            ext4_sha256_after=ext4_sha,
            ext4_size_before=155189248,
            ext4_size_after=155189248,
            profile_capabilities=caps_xr,
            expected_guest_digests=ed_ext,
            ld_list_targets=lt_ext,
            external_probe_digests=ep_ext,
            expect_external_xr_probe=True,
            expect_external_driver_probe=True,
        )
        self.assertEqual(fl_ext, (), f"Unexpected external-probe failures: {fl_ext}")
        self.assertTrue(all(ch_ext.values()))
        assert em_rep is not None and ed_rep is not None
        self.assertEqual(em_rep["extension_count"], 46)
        self.assertFalse(em_rep["mock_runtime_present"])
        self.assertEqual(ed_rep["driver_monado_abi"]["reported_interface_count"], 11)
        self.assertFalse(ed_rep["driver_monado_abi"]["init_called"])
        self.assertEqual(ed_rep["basalt_vit"]["vit_version"], [2, 0, 1])

        # 3. Forced negative mode fails guest_probe_result_pass while proving clean shutdown & RO ext4
        c_ff, ed_ff, _, lt_ff = _build_valid_native_console(
            probe_mode="force-fail",
            forced_fail=True,
            result="FAIL",
            failed_units=[
                "frico-native-deliberate-fail.service loaded failed failed Deliberate Failure",
                "frico-native-probe.service loaded failed failed Forced Failure",
            ],
        )
        _, ch_ff, _, _, unexp_ff, _, _, _ = evaluate_native_boot_console(
            c_ff,
            nonce="frico-natnonce",
            handshake_sent=True,
            qemu_exit_code=0,
            timed_out=False,
            ext4_sha256_before=ext4_sha,
            ext4_sha256_after=ext4_sha,
            ext4_size_before=155189248,
            ext4_size_after=155189248,
            profile_capabilities=caps_xr,
            expected_guest_digests=ed_ff,
            ld_list_targets=lt_ff,
        )
        self.assertFalse(ch_ff["guest_probe_result_pass"])
        self.assertEqual(unexp_ff, ())
        self.assertTrue(ch_ff["clean_systemd_poweroff"])
        self.assertTrue(ch_ff["native_ext4_byte_identical_after_boot"])

        # 4. Negative controls (disk mutation, wrong kernel/PID1, dirty root, RW mount, unexpected failed unit, bad ld.so, bad external ABI)
        negatives: list[tuple[ConsoleOverrides, EvaluationOverrides, str]] = [
            (
                {},
                {"ext4_sha256_after": "0" * 64},
                "native_ext4_byte_identical_after_boot",
            ),
            ({"uname_r": "6.12.117+deb13-arm64"}, {}, "pinned_pico4_kernel_release"),
            ({"pid1_exe": "/usr/bin/busybox"}, {}, "native_systemd_pid1_from_disk"),
            ({"root_clean": "0"}, {}, "guest_clean_no_vm_artifacts_on_root"),
            ({"root_opts": "rw,relatime,rw"}, {}, "direct_ro_nvme_ext4_root"),
            ({"root_write_rc": "0"}, {}, "ro_root_write_blocked"),
            (
                {"digest_overrides": {"usr/lib/systemd/systemd": "0" * 64}},
                {},
                "native_file_digests_match_manifest",
            ),
            ({"fail_exit": "0"}, {}, "native_systemd_deliberate_fail_service"),
            ({}, {"incomplete_report": True}, "clean_systemd_poweroff"),
            ({}, {"timed_out": True}, "qemu_clean_exit"),
            (
                {
                    "failed_units": [
                        "systemd-journald.service loaded failed failed Journal Service"
                    ]
                },
                {},
                "unexpected_failed_units_absent",
            ),
            (
                {
                    "ld_extra_line_for": {
                        "/usr/bin/monado-service": "  libfmt.so.12 => not found"
                    }
                },
                {},
                "native_xr_userspace_ld_list_clean",
            ),
            (
                {"include_external_xr_probe": True, "ext_monado_ext_count": 45},
                {"expect_external_xr_probe": True},
                "external_monado_openxr_client_abi",
            ),
            (
                {"include_external_driver_probe": True, "ext_driver_init_called": True},
                {"expect_external_driver_probe": True},
                "external_driver_monado_abi",
            ),
            (
                {"include_external_driver_probe": True, "ext_vit_version": [2, 0, 0]},
                {"expect_external_driver_probe": True},
                "external_basalt_vit_smoke",
            ),
        ]
        for c_ov, ev_ov, expected_fail in negatives:
            cn, edn, epn, ltn = _build_valid_native_console(**c_ov)
            if ev_ov.get("incomplete_report"):
                cn = cn.replace(
                    "FRICO_NATIVE_REPORT_COMPLETE=1",
                    "FRICO_NATIVE_REPORT_ERROR=FAILED_UNITS:timeout\nFRICO_NATIVE_REPORT_COMPLETE=0",
                )
            _, ch_n, fl_n, _, _, _, _, _ = evaluate_native_boot_console(
                cn,
                nonce="frico-natnonce",
                handshake_sent=True,
                qemu_exit_code=0,
                timed_out=ev_ov.get("timed_out", False),
                ext4_sha256_before=ext4_sha,
                ext4_sha256_after=ev_ov.get("ext4_sha256_after", ext4_sha),
                ext4_size_before=155189248,
                ext4_size_after=155189248,
                profile_capabilities=caps_xr,
                expected_guest_digests=edn,
                ld_list_targets=ltn,
                external_probe_digests=epn,
                expect_external_xr_probe=ev_ov.get("expect_external_xr_probe", False),
                expect_external_driver_probe=ev_ov.get(
                    "expect_external_driver_probe", False
                ),
            )
            self.assertFalse(
                ch_n[expected_fail],
                f"Expected {expected_fail} to fail for c_ov={c_ov}, ev_ov={ev_ov}, failures={fl_n}",
            )

        # 5. Automatic tightening when future profile declares has_mount_binary=True & has_empty_machine_id_mountpoint=True
        caps_future = dict(
            caps_xr, has_mount_binary=True, has_empty_machine_id_mountpoint=True
        )
        _, ch_tf, _, _, unexp_tf, _, _, _ = evaluate_native_boot_console(
            console,
            nonce="frico-natnonce",
            handshake_sent=True,
            qemu_exit_code=0,
            timed_out=False,
            ext4_sha256_before=ext4_sha,
            ext4_sha256_after=ext4_sha,
            ext4_size_before=155189248,
            ext4_size_after=155189248,
            profile_capabilities=caps_future,
            expected_guest_digests=exp_digests,
            ld_list_targets=ld_targets,
        )
        self.assertFalse(ch_tf["unexpected_failed_units_absent"])
        self.assertIn("tmp.mount", unexp_tf)
        self.assertFalse(ch_tf["machine_id_ro_mountpoint_initialized"])

    def test_standalone_helper_in_guest_script_and_console_evaluator(self) -> None:
        # 1. Fixed probe arguments encode standalone only when verified and refuse capability mismatch
        base_args = build_native_probe_args(
            expected_digest_paths=("usr/lib/systemd/systemd",),
            ld_list_targets=NATIVE_LD_LIST_BASE_TARGETS,
            has_standalone_session=False,
        )
        self.assertEqual(base_args, ["strict", "--digests=0001", "--ld=003"])
        self.assertNotIn("--standalone", base_args)
        with self.assertRaises(NativeBootError):
            build_native_probe_args(
                expected_digest_paths=(
                    "usr/lib/systemd/systemd",
                    STANDALONE_HELPER_REL,
                ),
                ld_list_targets=NATIVE_LD_LIST_BASE_TARGETS,
                has_standalone_session=False,
            )

        sa_args = build_native_probe_args(
            expected_digest_paths=(
                "usr/lib/systemd/systemd",
                STANDALONE_HELPER_REL,
                STANDALONE_UNIT_REL,
            ),
            ld_list_targets=NATIVE_LD_LIST_BASE_TARGETS,
            has_standalone_session=True,
        )
        self.assertEqual(
            sa_args, ["strict", "--digests=3001", "--ld=003", "--standalone"]
        )

        # 2. Valid offline --check JSON under QEMU passes and emits ONLY compact summary fields
        valid_sc_json = json.dumps(
            {
                "schema_version": 1,
                "ready": False,
                "proves_runtime_rendering_or_tracking": False,
                "proves_physical_thermal_or_battery_safety": False,
                "exec_wrapper": "/usr/libexec/pico4/monado-service",
                "launch_env": {"PICO4_SLAM_BACKEND": "basalt"},
                "checks": [
                    {"check": "ordinary_user", "ok": False, "detail": "root"},
                    {"check": "architecture", "ok": True, "detail": "aarch64"},
                    {"check": "board_identity", "ok": False, "detail": "qemu virt"},
                ],
                "warnings": [],
            }
        )
        ok, issues, summary = evaluate_standalone_check_output("2", valid_sc_json)
        self.assertTrue(ok, f"Unexpected standalone check issues: {issues}")
        self.assertEqual(summary["ready"], False)
        self.assertEqual(summary["board_identity_ok"], False)
        self.assertEqual(summary["checks_total"], 3)
        self.assertEqual(summary["checks_passed"], 1)
        self.assertEqual(summary["checks_failed"], 2)
        self.assertEqual(
            summary["failed_check_names"], ["ordinary_user", "board_identity"]
        )
        self.assertFalse(summary["launched"])
        self.assertNotIn("launch_env", summary)
        self.assertNotIn("checks", summary)

        # 3. Missing interpreter, garbage output, rc!=2, ready=True, or board_identity!=False MUST fail
        bad_outputs = [
            ("missing_interpreter_127", "127", ""),
            (
                "missing_interpreter_env_msg",
                "127",
                "/usr/bin/env: 'python3': No such file or directory",
            ),
            (
                "garbage_with_rc2",
                "2",
                "Traceback (most recent call last):\nSyntaxError",
            ),
            ("empty_stdout_with_rc2", "2", ""),
            (
                "unexpected_rc0_ready_true",
                "0",
                valid_sc_json.replace('"ready": false', '"ready": true'),
            ),
            (
                "ready_true_even_rc2",
                "2",
                valid_sc_json.replace('"ready": false', '"ready": true'),
            ),
            (
                "board_identity_true_on_qemu",
                "2",
                valid_sc_json.replace(
                    '{"check": "board_identity", "ok": false',
                    '{"check": "board_identity", "ok": true',
                ),
            ),
            (
                "missing_board_identity_check",
                "2",
                json.dumps(
                    {
                        "schema_version": 1,
                        "ready": False,
                        "proves_runtime_rendering_or_tracking": False,
                        "proves_physical_thermal_or_battery_safety": False,
                        "exec_wrapper": "/usr/libexec/pico4/monado-service",
                        "checks": [{"check": "ordinary_user", "ok": False}],
                    }
                ),
            ),
        ]
        for label, rc_val, out_val in bad_outputs:
            b_ok, b_issues, _ = evaluate_standalone_check_output(rc_val, out_val)
            self.assertFalse(b_ok, f"Expected failure for {label!r}, got ok=True")
            self.assertTrue(b_issues, f"Expected non-empty issues for {label!r}")

        # 4. End-to-end console evaluator wires standalone_helper_check_blocked ONLY when has_standalone_session=True
        ext4_sha = "c" * 64
        base_console, exp_digests, _, ld_targets = _build_valid_native_console()
        caps_no_sa = {
            "has_native_systemd": True,
            "has_mount_binary": False,
            "has_empty_machine_id_mountpoint": False,
            "has_ld_so_cache": False,
            "has_xr_extended_libs": True,
            "has_standalone_session": False,
        }
        _, ch_no_sa, fl_no_sa, _, _, _, _, _ = evaluate_native_boot_console(
            base_console,
            nonce="frico-natnonce",
            handshake_sent=True,
            qemu_exit_code=0,
            timed_out=False,
            ext4_sha256_before=ext4_sha,
            ext4_sha256_after=ext4_sha,
            ext4_size_before=155189248,
            ext4_size_after=155189248,
            profile_capabilities=caps_no_sa,
            expected_guest_digests=exp_digests,
            ld_list_targets=ld_targets,
        )
        self.assertEqual(fl_no_sa, ())
        self.assertNotIn("standalone_helper_check_blocked", ch_no_sa)

        ss = _import_frico_target_standalone_session()
        h_sha = ss.STANDALONE_RUST.sha256
        u_sha = ss.STANDALONE_UNIT.sha256
        sa_digests = dict(exp_digests)
        sa_digests[STANDALONE_HELPER_REL] = h_sha
        sa_digests[STANDALONE_UNIT_REL] = u_sha
        sa_console = base_console.replace(
            "FRICO_NATIVE_ALL_LD_OK=1\n",
            "FRICO_NATIVE_ALL_LD_OK=1\n"
            f"FRICO_NATIVE_STANDALONE_HELPER_SHA256={h_sha}\n"
            f"FRICO_NATIVE_STANDALONE_UNIT_SHA256={u_sha}\n"
            "FRICO_NATIVE_STANDALONE_CHECK_JSON_BEGIN\n"
            f"{valid_sc_json}\n"
            "FRICO_NATIVE_STANDALONE_CHECK_JSON_END\n"
            "FRICO_NATIVE_STANDALONE_CHECK_RC=2\n",
        )
        caps_with_sa = dict(caps_no_sa, has_standalone_session=True)
        _, ch_sa, fl_sa, _, _, _, _, _ = evaluate_native_boot_console(
            sa_console,
            nonce="frico-natnonce",
            handshake_sent=True,
            qemu_exit_code=0,
            timed_out=False,
            ext4_sha256_before=ext4_sha,
            ext4_sha256_after=ext4_sha,
            ext4_size_before=155189248,
            ext4_size_after=155189248,
            profile_capabilities=caps_with_sa,
            expected_guest_digests=sa_digests,
            ld_list_targets=ld_targets,
        )
        self.assertEqual(fl_sa, (), f"Unexpected standalone console failures: {fl_sa}")
        self.assertTrue(ch_sa["standalone_helper_check_blocked"])

        # Missing interpreter on standalone-enabled image fails standalone_helper_check_blocked
        bad_interp_console = sa_console.replace(
            f"{valid_sc_json}\nFRICO_NATIVE_STANDALONE_CHECK_JSON_END\nFRICO_NATIVE_STANDALONE_CHECK_RC=2\n",
            "FRICO_NATIVE_STANDALONE_CHECK_JSON_END\nFRICO_NATIVE_STANDALONE_CHECK_RC=127\n",
        )
        _, ch_bad, _, _, _, _, _, _ = evaluate_native_boot_console(
            bad_interp_console,
            nonce="frico-natnonce",
            handshake_sent=True,
            qemu_exit_code=0,
            timed_out=False,
            ext4_sha256_before=ext4_sha,
            ext4_sha256_after=ext4_sha,
            ext4_size_before=155189248,
            ext4_size_after=155189248,
            profile_capabilities=caps_with_sa,
            expected_guest_digests=sa_digests,
            ld_list_targets=ld_targets,
        )
        self.assertFalse(ch_bad["standalone_helper_check_blocked"])

    def test_ephemeral_overlay_console_evaluator_pass_privacy_and_negatives(
        self,
    ) -> None:
        ext4_sha = "d" * 64
        ss = _import_frico_target_standalone_session()
        h_sha = ss.STANDALONE_RUST.sha256
        u_sha = ss.STANDALONE_UNIT.sha256

        unpriv_sc_json = json.dumps(
            {
                "schema_version": 1,
                "ready": False,
                "proves_runtime_rendering_or_tracking": False,
                "proves_physical_thermal_or_battery_safety": False,
                "exec_wrapper": "/usr/libexec/pico4/monado-service",
                "checks": [
                    {"check": "ordinary_user", "ok": True, "detail": "unprivileged"},
                    {"check": "architecture", "ok": True, "detail": "aarch64"},
                    {"check": "board_identity", "ok": False, "detail": "qemu virt"},
                    {"check": "runtime_dir", "ok": True, "detail": "mode 0700"},
                ],
            }
        )
        base_console, exp_digests, _, ld_targets = _build_valid_native_console(
            failed_units=("frico-native-deliberate-fail.service",),
            missing_machine_id_ro=False,
            etc_machine_id_present=1,
            etc_machine_id_len=32,
        )
        exp_digests[STANDALONE_HELPER_REL] = h_sha
        exp_digests[STANDALONE_UNIT_REL] = u_sha

        def build_overlay_console(
            *,
            dbus_names: tuple[str, ...] = (
                "org.freedesktop.DBus",
                "org.freedesktop.systemd1",
                "org.freedesktop.login1",
            ),
            omit_queries: tuple[str, ...] = (),
            extra_failed: tuple[str, ...] = (),
            overrides: dict[str, str] | None = None,
            sc_json: str = unpriv_sc_json,
            sc_rc: str = "2",
            probe_mode: str = "normal",
        ) -> str:
            c = base_console.replace(
                "FRICO_NATIVE_BOOTSTRAP_SWITCH_ROOT=1\n",
                "FRICO_NATIVE_OVERLAY_UPPER_EMPTY=1\n"
                "FRICO_NATIVE_BOOTSTRAP_OVERLAY=1\n"
                "FRICO_NATIVE_BOOTSTRAP_SWITCH_ROOT=1\n",
            )
            c = c.replace(
                "FRICO_NATIVE_SYSTEMD_INVOCATION_ID=abcd1234abcd1234abcd1234abcd1234",
                "FRICO_NATIVE_SYSTEMD_INVOCATION_ID=present",
            )
            c = c.replace(
                "FRICO_NATIVE_ETC_MACHINE_ID_PRESENT=0\nFRICO_NATIVE_ETC_MACHINE_ID_LEN=0",
                "FRICO_NATIVE_ETC_MACHINE_ID_PRESENT=1\nFRICO_NATIVE_ETC_MACHINE_ID_LEN=32",
            )
            c = c.replace(
                "FRICO_NATIVE_ROOT_FSTYPE=ext4", "FRICO_NATIVE_ROOT_FSTYPE=overlay"
            )
            c = c.replace(
                "FRICO_NATIVE_ROOT_BLOCK_DEV=nvme0n1", "FRICO_NATIVE_ROOT_BLOCK_DEV="
            )
            c = c.replace(
                "FRICO_NATIVE_ROOT_OPTS=ro,relatime,ro,norecovery",
                "FRICO_NATIVE_ROOT_OPTS=rw,relatime",
            )
            c = c.replace(
                "FRICO_NATIVE_ROOT_WRITE_RC=1\n",
                "FRICO_NATIVE_LOWER_FSTYPE=ext4\n"
                "FRICO_NATIVE_LOWER_BLOCK_DEV=nvme0n1\n"
                "FRICO_NATIVE_LOWER_OPTS=ro,relatime,ro,norecovery\n"
                "FRICO_NATIVE_LOWER_WRITE_RC=1\n"
                "FRICO_NATIVE_OVERLAY_WRITE_RC=0\n",
            )
            dbus_lines = "\n".join(f'      string "{n}"' for n in dbus_names)
            query_lines = "".join(
                f"FRICO_NATIVE_{service.upper()}_QUERY_RC=0\n"
                f"FRICO_NATIVE_{service.upper()}_REPLY_VALID=1\n"
                for service in ("systemd1", "login1")
                if f"org.freedesktop.{service}" in dbus_names
                and service not in omit_queries
            )
            framed_preflight = "\n".join(
                f"FRICO_NATIVE_STANDALONE_CHECK_JSON_LINE={line}"
                for line in sc_json.splitlines()
            )
            overlay_tail = (
                f"FRICO_NATIVE_STANDALONE_HELPER_SHA256={h_sha}\n"
                f"FRICO_NATIVE_STANDALONE_UNIT_SHA256={u_sha}\n"
                "FRICO_NATIVE_STANDALONE_UNPRIV_EUID_NONZERO=1\n"
                "FRICO_NATIVE_STANDALONE_UNPRIV_XDG_MODE=700\n"
                "FRICO_NATIVE_STANDALONE_UNPRIV_XDG_IS_SYMLINK=0\n"
                "FRICO_NATIVE_STANDALONE_CHECK_FRAMED_JSON_BEGIN\n"
                "[  OK  ] Started User Login Management.\n"
                f"{framed_preflight}\n"
                "FRICO_NATIVE_STANDALONE_CHECK_FRAMED_JSON_END\n"
                f"FRICO_NATIVE_STANDALONE_CHECK_RC={sc_rc}\n"
                "FRICO_NATIVE_SYSUSERS_DBUS_PRESENT=1\n"
                "FRICO_NATIVE_LD_SO_CACHE_SIZE=8391\n"
                "FRICO_NATIVE_RANDOM_SEED_SIZE=32\n"
                "FRICO_NATIVE_DBUS_SOCKET_PRESENT=1\n"
                "FRICO_NATIVE_DBUS_LIST_NAMES_BEGIN\n"
                "method return\n"
                f"{dbus_lines}\n"
                "unique connections: 2\n"
                "FRICO_NATIVE_DBUS_LIST_NAMES_END\n"
                "FRICO_NATIVE_DBUS_LIST_NAMES_RC=0\n"
                f"{query_lines}"
            )
            c = c.replace(
                "FRICO_NATIVE_ALL_LD_OK=1\n",
                "FRICO_NATIVE_ALL_LD_OK=1\n" + overlay_tail,
            )
            svc_states = (
                "FRICO_NATIVE_SYSUSERS_ACTIVE_STATE=active\n"
                "FRICO_NATIVE_SYSUSERS_SUB_STATE=exited\n"
                "FRICO_NATIVE_SYSUSERS_RESULT=success\n"
                "FRICO_NATIVE_SYSUSERS_EXIT_STATUS=0\n"
                "FRICO_NATIVE_LDCONFIG_ACTIVE_STATE=active\n"
                "FRICO_NATIVE_LDCONFIG_SUB_STATE=exited\n"
                "FRICO_NATIVE_LDCONFIG_RESULT=success\n"
                "FRICO_NATIVE_LDCONFIG_EXIT_STATUS=0\n"
                "FRICO_NATIVE_RANDOMSEED_ACTIVE_STATE=active\n"
                "FRICO_NATIVE_RANDOMSEED_SUB_STATE=exited\n"
                "FRICO_NATIVE_RANDOMSEED_RESULT=success\n"
                "FRICO_NATIVE_RANDOMSEED_EXIT_STATUS=0\n"
                "FRICO_NATIVE_DBUSSOCK_ACTIVE_STATE=active\n"
                "FRICO_NATIVE_DBUSSOCK_SUB_STATE=running\n"
                "FRICO_NATIVE_DBUSSOCK_RESULT=success\n"
                "FRICO_NATIVE_DBUSSOCK_EXIT_STATUS=\n"
                "FRICO_NATIVE_DBUSBROKER_ACTIVE_STATE=active\n"
                "FRICO_NATIVE_DBUSBROKER_SUB_STATE=running\n"
                "FRICO_NATIVE_DBUSBROKER_RESULT=success\n"
                "FRICO_NATIVE_DBUSBROKER_EXIT_STATUS=0\n"
                f"FRICO_NATIVE_LOGIND_ACTIVE_STATE={'active' if 'org.freedesktop.login1' in dbus_names else 'inactive'}\n"
                f"FRICO_NATIVE_LOGIND_SUB_STATE={'running' if 'org.freedesktop.login1' in dbus_names else 'dead'}\n"
                "FRICO_NATIVE_LOGIND_RESULT=success\n"
                "FRICO_NATIVE_LOGIND_EXIT_STATUS=0\n"
                "FRICO_NATIVE_UNPRIVSA_ACTIVE_STATE=active\n"
                "FRICO_NATIVE_UNPRIVSA_SUB_STATE=exited\n"
                "FRICO_NATIVE_UNPRIVSA_RESULT=success\n"
                "FRICO_NATIVE_UNPRIVSA_EXIT_STATUS=0\n"
            )
            c = c.replace(
                "FRICO_NATIVE_FAILED_UNITS_BEGIN\n",
                svc_states + "FRICO_NATIVE_FAILED_UNITS_BEGIN\n",
            )
            c = c.replace(
                "FRICO_NATIVE_FAILED_UNITS_END\n",
                "FRICO_NATIVE_FAILED_UNITS_END\nFRICO_NATIVE_FAILED_UNITS_RC=0\n",
            )
            if extra_failed:
                extra_lines = "".join(
                    f"  {u} loaded failed failed\n" for u in extra_failed
                )
                c = c.replace(
                    "FRICO_NATIVE_FAILED_UNITS_END\n",
                    extra_lines + "FRICO_NATIVE_FAILED_UNITS_END\n",
                )
            if probe_mode == "force-fail":
                c = c.replace(
                    "FRICO_VM_PROBE_MODE=normal", "FRICO_VM_PROBE_MODE=force-fail"
                )
                c = c.replace(
                    "FRICO_VM_RESULT=PASS",
                    "FRICO_VM_FORCED_FAILURE=1\nFRICO_VM_RESULT=FAIL",
                )
            for k, v in (overrides or {}).items():
                c = re.sub(rf"(?m)^{re.escape(k)}=.*$", f"{k}={v}", c)
            return c

        caps = {
            "has_native_systemd": True,
            "has_mount_binary": True,
            "has_empty_machine_id_mountpoint": True,
            "has_ld_so_cache": False,
            "has_xr_extended_libs": True,
            "has_standalone_session": True,
            "has_dbus_system_bus": True,
            "has_mutable_boot_tools": True,
            "has_systemd_dbus_policies": True,
        }
        # 1. Full valid overlay boot passes with accurate systemd1/login1 reporting & no identifier leaks
        ok_console = build_overlay_console()
        parsed_ok, checks, failures, _, unexp, _, _, _ = evaluate_native_boot_console(
            ok_console,
            nonce="frico-natnonce",
            handshake_sent=True,
            qemu_exit_code=0,
            timed_out=False,
            ext4_sha256_before=ext4_sha,
            ext4_sha256_after=ext4_sha,
            ext4_size_before=281018368,
            ext4_size_after=281018368,
            profile_capabilities=caps,
            expected_guest_digests=exp_digests,
            ld_list_targets=ld_targets,
            ephemeral_overlay=True,
        )
        self.assertEqual(failures, (), f"Unexpected overlay failures: {failures}")
        self.assertEqual(unexp, ())
        # A successful special-target boot cannot establish default startup.
        _, vendor_checks, vendor_errors, *_ = evaluate_native_boot_console(
            ok_console,
            nonce="frico-natnonce",
            handshake_sent=True,
            qemu_exit_code=0,
            timed_out=False,
            ext4_sha256_before=ext4_sha,
            ext4_sha256_after=ext4_sha,
            ext4_size_before=281018368,
            ext4_size_after=281018368,
            profile_capabilities=caps,
            expected_guest_digests=exp_digests,
            ld_list_targets=ld_targets,
            ephemeral_overlay=True,
            vendor_default=True,
        )
        self.assertTrue(vendor_errors)
        self.assertFalse(vendor_checks["vendor_bootstrap_init"])
        self.assertFalse(vendor_checks["vendor_graphical"])
        self.assertFalse(vendor_checks["vendor_udev"])
        for req_check in (
            "ephemeral_overlay_and_lower_ro_ext4",
            "lower_ro_disk_write_blocked",
            "ephemeral_overlay_ram_writable",
            "systemd_sysusers_active",
            "ldconfig_cache_generated",
            "systemd_random_seed_active",
            "system_dbus_method_verified",
            "system_dbus_systemd1_query_verified",
            "system_dbus_login1_query_verified",
            "systemd_logind_healthy",
            "unprivileged_standalone_service_ran",
            "standalone_helper_check_blocked",
            "unexpected_failed_units_absent",
            "native_ext4_byte_identical_after_boot",
        ):
            self.assertTrue(checks.get(req_check), f"Expected {req_check} True")

        _, _, svc_summary = evaluate_ephemeral_overlay_services(parsed_ok, caps)
        self.assertEqual(
            svc_summary["dbus_list_names"]["well_known_names"],
            [
                "org.freedesktop.DBus",
                "org.freedesktop.login1",
                "org.freedesktop.systemd1",
            ],
        )
        self.assertEqual(svc_summary["dbus_list_names"]["unique_connection_count"], 2)
        self.assertTrue(svc_summary["systemd1_bus_name_present"])
        self.assertTrue(svc_summary["login1_bus_name_present"])
        self.assertTrue(svc_summary["systemd_logind"]["requested_by_target"])
        self.assertTrue(svc_summary["systemd_logind"]["healthy"])
        # Privacy: no raw ephemeral connection IDs (:1.x) or 32-hex IDs in structured summary
        summary_json = json.dumps(svc_summary)
        self.assertNotIn(":1.0", summary_json)
        self.assertNotIn(":1.4", summary_json)

        # Verify parse_dbus_list_names surfaces systemd1/login1 when present on future profiles
        dbus_with_sd = parse_dbus_list_names(
            "method return sender=org.freedesktop.DBus\n"
            '   string "org.freedesktop.DBus"\n'
            '   string "org.freedesktop.systemd1"\n'
            '   string "org.freedesktop.login1"\n'
            '   string ":1.2"\n'
        )
        self.assertTrue(dbus_with_sd["method_return"])
        self.assertEqual(
            dbus_with_sd["well_known_names"],
            (
                "org.freedesktop.DBus",
                "org.freedesktop.login1",
                "org.freedesktop.systemd1",
            ),
        )
        self.assertEqual(dbus_with_sd["unique_connection_count"], 1)

        for policies, names, systemd1_status, login1_status in (
            ({}, ("org.freedesktop.DBus",), "untested", "untested"),
            (
                {"org.freedesktop.systemd1": True},
                ("org.freedesktop.DBus", "org.freedesktop.systemd1"),
                "verified",
                "untested",
            ),
            (
                {"org.freedesktop.login1": True},
                ("org.freedesktop.DBus", "org.freedesktop.login1"),
                "untested",
                "verified",
            ),
        ):
            with self.subTest(policies=policies):
                partial_console = build_overlay_console(dbus_names=names)
                partial_caps = dict(
                    caps,
                    has_systemd_dbus_policies=False,
                    systemd_dbus_policies=policies,
                )
                partial_parsed, partial_checks, partial_failures, gaps, _, _, _, _ = (
                    evaluate_native_boot_console(
                        partial_console,
                        nonce="frico-natnonce",
                        handshake_sent=True,
                        qemu_exit_code=0,
                        timed_out=False,
                        ext4_sha256_before=ext4_sha,
                        ext4_sha256_after=ext4_sha,
                        ext4_size_before=281018368,
                        ext4_size_after=281018368,
                        profile_capabilities=partial_caps,
                        expected_guest_digests=exp_digests,
                        ld_list_targets=ld_targets,
                        ephemeral_overlay=True,
                    )
                )
                self.assertEqual(partial_failures, ())
                self.assertTrue(partial_checks["system_dbus_method_verified"])
                _, _, partial_summary = evaluate_ephemeral_overlay_services(
                    partial_parsed, partial_caps
                )
                queries = partial_summary["system_dbus_service_queries"]
                self.assertEqual(queries["systemd1"]["status"], systemd1_status)
                self.assertEqual(queries["login1"]["status"], login1_status)
                gap = next(
                    g["detail"]
                    for g in gaps
                    if g["gap"] == "system_dbus_services_untested"
                )
                for service, query in queries.items():
                    self.assertEqual(
                        query["bus_name"] in gap, query["status"] == "untested"
                    )
                    self.assertEqual(
                        f"system_dbus_{service}_query_verified" in partial_checks,
                        query["status"] == "verified",
                    )

        # 2. Negative controls: every invariant and zero-masking rule must fail closed
        neg_cases = [
            (
                "lower_mounted_rw",
                build_overlay_console(
                    overrides={"FRICO_NATIVE_LOWER_OPTS": "rw,relatime"}
                ),
                "ephemeral_overlay_and_lower_ro_ext4",
            ),
            (
                "upper_not_empty",
                build_overlay_console(
                    overrides={"FRICO_NATIVE_OVERLAY_UPPER_EMPTY": "0"}
                ),
                "ephemeral_overlay_and_lower_ro_ext4",
            ),
            (
                "lower_write_succeeded",
                build_overlay_console(overrides={"FRICO_NATIVE_LOWER_WRITE_RC": "0"}),
                "lower_ro_disk_write_blocked",
            ),
            (
                "overlay_ram_not_writable",
                build_overlay_console(overrides={"FRICO_NATIVE_OVERLAY_WRITE_RC": "1"}),
                "ephemeral_overlay_ram_writable",
            ),
            (
                "sysusers_no_dbus_user",
                build_overlay_console(
                    overrides={"FRICO_NATIVE_SYSUSERS_DBUS_PRESENT": "0"}
                ),
                "systemd_sysusers_active",
            ),
            (
                "ldconfig_empty_cache",
                build_overlay_console(overrides={"FRICO_NATIVE_LD_SO_CACHE_SIZE": "0"}),
                "ldconfig_cache_generated",
            ),
            (
                "ldconfig_failed_unmasked",
                build_overlay_console(extra_failed=("ldconfig.service",)),
                "unexpected_failed_units_absent",
            ),
            (
                "random_seed_zero_bytes",
                build_overlay_console(overrides={"FRICO_NATIVE_RANDOM_SEED_SIZE": "0"}),
                "systemd_random_seed_active",
            ),
            (
                "random_seed_failed_unmasked",
                build_overlay_console(extra_failed=("systemd-random-seed.service",)),
                "unexpected_failed_units_absent",
            ),
            (
                "logind_failed_unmasked",
                build_overlay_console(extra_failed=("systemd-logind.service",)),
                "unexpected_failed_units_absent",
            ),
            (
                "failed_units_query_failed",
                build_overlay_console(overrides={"FRICO_NATIVE_FAILED_UNITS_RC": "1"}),
                "unexpected_failed_units_absent",
            ),
            (
                "logind_inactive",
                build_overlay_console(
                    overrides={"FRICO_NATIVE_LOGIND_ACTIVE_STATE": "inactive"}
                ),
                "systemd_logind_healthy",
            ),
            (
                "dbus_broker_not_running",
                build_overlay_console(
                    overrides={"FRICO_NATIVE_DBUSBROKER_SUB_STATE": "failed"}
                ),
                "system_dbus_method_verified",
            ),
            (
                "dbus_missing_well_known",
                build_overlay_console(dbus_names=(":1.0",)),
                "system_dbus_method_verified",
            ),
            (
                "systemd1_name_missing",
                build_overlay_console(
                    dbus_names=("org.freedesktop.DBus", "org.freedesktop.login1")
                ),
                "system_dbus_systemd1_query_verified",
            ),
            (
                "login1_listed_but_unqueried",
                build_overlay_console(omit_queries=("login1",)),
                "system_dbus_login1_query_verified",
            ),
            (
                "systemd1_wrong_reply",
                build_overlay_console(
                    overrides={"FRICO_NATIVE_SYSTEMD1_REPLY_VALID": "0"}
                ),
                "system_dbus_systemd1_query_verified",
            ),
            (
                "login1_query_failed",
                build_overlay_console(overrides={"FRICO_NATIVE_LOGIN1_QUERY_RC": "1"}),
                "system_dbus_login1_query_verified",
            ),
            (
                "unpriv_running_as_root",
                build_overlay_console(
                    overrides={"FRICO_NATIVE_STANDALONE_UNPRIV_EUID_NONZERO": "0"}
                ),
                "unprivileged_standalone_service_ran",
            ),
            (
                "unpriv_xdg_bad_mode",
                build_overlay_console(
                    overrides={"FRICO_NATIVE_STANDALONE_UNPRIV_XDG_MODE": "755"}
                ),
                "unprivileged_standalone_service_ran",
            ),
            (
                "unpriv_xdg_symlink",
                build_overlay_console(
                    overrides={"FRICO_NATIVE_STANDALONE_UNPRIV_XDG_IS_SYMLINK": "1"}
                ),
                "unprivileged_standalone_service_ran",
            ),
            (
                "unpriv_wrapper_refusal_exit_19",
                build_overlay_console(
                    overrides={
                        "FRICO_NATIVE_UNPRIVSA_ACTIVE_STATE": "failed",
                        "FRICO_NATIVE_UNPRIVSA_SUB_STATE": "failed",
                        "FRICO_NATIVE_UNPRIVSA_RESULT": "exit-code",
                        "FRICO_NATIVE_UNPRIVSA_EXIT_STATUS": "19",
                        "FRICO_NATIVE_STANDALONE_CHECK_RC": "124",
                    }
                ),
                "unprivileged_standalone_service_ran",
            ),
            (
                "unpriv_wrapper_timeout_rc",
                build_overlay_console(
                    overrides={"FRICO_NATIVE_STANDALONE_CHECK_RC": "124"}
                ),
                "standalone_helper_check_blocked",
            ),
            (
                "standalone_ordinary_user_false",
                build_overlay_console(
                    sc_json=unpriv_sc_json.replace(
                        '{"check": "ordinary_user", "ok": true',
                        '{"check": "ordinary_user", "ok": false',
                    )
                ),
                "standalone_helper_check_blocked",
            ),
            (
                "standalone_runtime_dir_false",
                build_overlay_console(
                    sc_json=unpriv_sc_json.replace(
                        '{"check": "runtime_dir", "ok": true',
                        '{"check": "runtime_dir", "ok": false',
                    )
                ),
                "standalone_helper_check_blocked",
            ),
        ]
        for label, neg_con, expected_fail_check in neg_cases:
            _, n_ch, n_fl, _, _, _, _, _ = evaluate_native_boot_console(
                neg_con,
                nonce="frico-natnonce",
                handshake_sent=True,
                qemu_exit_code=0,
                timed_out=False,
                ext4_sha256_before=ext4_sha,
                ext4_sha256_after=ext4_sha,
                ext4_size_before=281018368,
                ext4_size_after=281018368,
                profile_capabilities=caps,
                expected_guest_digests=exp_digests,
                ld_list_targets=ld_targets,
                ephemeral_overlay=True,
            )
            self.assertFalse(
                n_ch.get(expected_fail_check),
                f"Case {label!r} should fail {expected_fail_check}",
            )
            self.assertTrue(n_fl, f"Case {label!r} must record failure details")

        # 3. Forced negative control & disk mutation detection in overlay mode
        ff_con = build_overlay_console(
            probe_mode="force-fail",
            extra_failed=("frico-native-probe.service",),
        )
        _, ff_ch, _, _, ff_unexp, _, _, _ = evaluate_native_boot_console(
            ff_con,
            nonce="frico-natnonce",
            handshake_sent=True,
            qemu_exit_code=0,
            timed_out=False,
            ext4_sha256_before=ext4_sha,
            ext4_sha256_after=ext4_sha,
            ext4_size_before=281018368,
            ext4_size_after=281018368,
            profile_capabilities=caps,
            expected_guest_digests=exp_digests,
            ld_list_targets=ld_targets,
            ephemeral_overlay=True,
        )
        self.assertFalse(ff_ch["guest_probe_result_pass"])
        self.assertTrue(ff_ch["clean_systemd_poweroff"])
        self.assertTrue(ff_ch["native_ext4_byte_identical_after_boot"])
        self.assertEqual(ff_unexp, ())

        _, mut_ch, _, _, _, _, _, _ = evaluate_native_boot_console(
            ok_console,
            nonce="frico-natnonce",
            handshake_sent=True,
            qemu_exit_code=0,
            timed_out=False,
            ext4_sha256_before=ext4_sha,
            ext4_sha256_after="e" * 64,
            ext4_size_before=281018368,
            ext4_size_after=281018368,
            profile_capabilities=caps,
            expected_guest_digests=exp_digests,
            ld_list_targets=ld_targets,
            ephemeral_overlay=True,
        )
        self.assertFalse(mut_ch["native_ext4_byte_identical_after_boot"])
