# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Native boot dsp regression cases."""

from __future__ import annotations

import json
import os
import unittest
from unittest import mock

from frico_vm.native_boot import (
    DSP_HELPER_REL,
    NATIVE_LD_LIST_BASE_TARGETS,
    STANDALONE_HELPER_REL,
    STANDALONE_LIBEXEC_DIR,
    STANDALONE_UNIT_REL,
    NativeBootError,
    _import_frico_target_dsp_helper_asset,
    _import_frico_target_standalone_session,
    audit_native_ext4_manifest,
    build_native_probe_args,
    evaluate_native_boot_console,
)

from .fixtures import _build_valid_native_console, _make_clean_ext4_manifest


class NativeBootDspCases(unittest.TestCase):
    def test_verified_dsp_helper_independent_mixed_legacy_and_tamper_rejected(
        self,
    ) -> None:
        dsp_asset = _import_frico_target_dsp_helper_asset()
        dsp_sha = dsp_asset.DSP_RUNTIME_ELF.sha256
        dsp_size = dsp_asset.DSP_RUNTIME_ELF.size
        ss = _import_frico_target_standalone_session()
        helper_sha = ss.STANDALONE_RUST.sha256
        unit_sha = ss.STANDALONE_UNIT.sha256

        libexec_dir: dict[str, object] = {
            "path": "/" + STANDALONE_LIBEXEC_DIR,
            "kind": "dir",
            "mode": "0755",
            "uid": 0,
            "gid": 0,
        }
        valid_dsp: dict[str, object] = {
            "path": "/" + DSP_HELPER_REL,
            "kind": "file",
            "mode": "0755",
            "uid": 0,
            "gid": 0,
            "size": dsp_size,
            "sha256": dsp_sha,
        }
        valid_sa_helper: dict[str, object] = {
            "path": "/" + STANDALONE_HELPER_REL,
            "kind": "file",
            "mode": "0755",
            "uid": 0,
            "gid": 0,
            "size": ss.STANDALONE_RUST.size,
            "sha256": helper_sha,
        }
        valid_sa_unit: dict[str, object] = {
            "path": "/" + STANDALONE_UNIT_REL,
            "kind": "file",
            "mode": "0644",
            "uid": 0,
            "gid": 0,
            "size": ss.STANDALONE_UNIT.size,
            "sha256": unit_sha,
        }
        client = {
            **valid_sa_helper,
            "path": "/" + ss.IDENTITY_REL,
            "size": ss.IDENTITY_CLIENT.size,
            "sha256": ss.IDENTITY_CLIENT.sha256,
        }

        # 1. Legacy disk (no DSP helper, no standalone pair) passes without loading DSP pins.
        man_legacy = _make_clean_ext4_manifest(
            with_mount_bin=True, with_empty_machine_id=True
        )
        with mock.patch(
            "frico_vm.native_boot._import_frico_target_dsp_helper_asset",
            side_effect=AssertionError("Legacy disk must not load dsp_helper_asset"),
        ):
            l_errs, l_caps, l_digests, _, _ = audit_native_ext4_manifest(man_legacy)
        self.assertEqual(l_errs, [])
        self.assertFalse(l_caps["has_dsp_runtime_helper"])
        self.assertFalse(l_caps["has_standalone_session"])
        self.assertNotIn(DSP_HELPER_REL, l_digests)

        # 2. Standalone-only disk (no DSP helper) remains supported and stays lazy
        man_sa_only = _make_clean_ext4_manifest(
            with_mount_bin=True,
            with_empty_machine_id=True,
            extra_entries=[libexec_dir, valid_sa_helper, valid_sa_unit, client],
        )
        with mock.patch(
            "frico_vm.native_boot._import_frico_target_dsp_helper_asset",
            side_effect=AssertionError(
                "Standalone-only disk must not load dsp_helper_asset"
            ),
        ):
            so_errs, so_caps, so_digests, _, _ = audit_native_ext4_manifest(man_sa_only)
        self.assertEqual(so_errs, [])
        self.assertTrue(so_caps["has_standalone_session"])
        self.assertFalse(so_caps["has_dsp_runtime_helper"])
        self.assertNotIn(DSP_HELPER_REL, so_digests)

        # 3. Non-standalone DSP-only disk passes cleanly without standalone unit/checks
        man_dsp_only = _make_clean_ext4_manifest(
            with_mount_bin=True,
            with_empty_machine_id=True,
            extra_entries=[libexec_dir, valid_dsp],
        )
        with mock.patch.dict(
            os.environ, {dsp_asset.DSP_RUNTIME_INPUT_ENV: "/unused/staging/input"}
        ):
            d_errs, d_caps, d_digests, _, d_gaps = audit_native_ext4_manifest(
                man_dsp_only
            )
        self.assertEqual(d_errs, [], f"Expected DSP-only disk to pass, got: {d_errs}")
        self.assertTrue(d_caps["has_dsp_runtime_helper"])
        self.assertFalse(d_caps["has_standalone_session"])
        self.assertEqual(d_digests[DSP_HELPER_REL], dsp_sha)
        self.assertNotIn(STANDALONE_HELPER_REL, d_digests)
        self.assertNotIn(STANDALONE_UNIT_REL, d_digests)
        self.assertNotIn(
            "missing_python3_for_standalone_helper", {g["gap"] for g in d_gaps}
        )

        # size_bytes alias also accepted when exact
        dsp_size_bytes = {k: v for k, v in valid_dsp.items() if k != "size"}
        dsp_size_bytes["size_bytes"] = dsp_size
        dsb_errs, dsb_caps, _, _, _ = audit_native_ext4_manifest(
            _make_clean_ext4_manifest(
                with_mount_bin=True,
                with_empty_machine_id=True,
                extra_entries=[libexec_dir, dsp_size_bytes],
            )
        )
        self.assertEqual(dsb_errs, [])
        self.assertTrue(dsb_caps["has_dsp_runtime_helper"])

        # A historical Python helper is accepted by identity, without loading or executing its source.
        legacy = dsp_asset.DSP_RUNTIME_LEGACY
        claimed_legacy = {**valid_dsp, "size": legacy.size, "sha256": legacy.sha256}
        le, lc, ld, _, _ = audit_native_ext4_manifest(
            _make_clean_ext4_manifest(
                with_mount_bin=True,
                with_empty_machine_id=True,
                extra_entries=[libexec_dir, claimed_legacy],
            )
        )
        self.assertEqual(le, [])
        self.assertTrue(lc["has_dsp_runtime_helper"])
        self.assertEqual(ld[DSP_HELPER_REL], legacy.sha256)

        # 4. Mixed disk (verified DSP helper + verified standalone pair) passes cleanly
        man_mixed = _make_clean_ext4_manifest(
            with_mount_bin=True,
            with_empty_machine_id=True,
            extra_entries=[
                libexec_dir,
                valid_dsp,
                valid_sa_helper,
                valid_sa_unit,
                client,
            ],
        )
        m_errs, m_caps, m_digests, _, _ = audit_native_ext4_manifest(man_mixed)
        self.assertEqual(
            m_errs, [], f"Expected mixed DSP+standalone disk to pass, got: {m_errs}"
        )
        self.assertTrue(m_caps["has_dsp_runtime_helper"])
        self.assertTrue(m_caps["has_standalone_session"])
        self.assertEqual(m_digests[DSP_HELPER_REL], dsp_sha)
        self.assertEqual(m_digests[STANDALONE_HELPER_REL], helper_sha)
        self.assertEqual(m_digests[STANDALONE_UNIT_REL], unit_sha)

        # 5. Tampered, forged, wrong-mode, wrong-type, wrong-size, missing-dir, unknown-neighbor,
        #    unpaired-standalone, and service-activation attempts all fail closed
        bad_dsp_cases: list[tuple[str, list[dict[str, object]], bool]] = [
            ("forged_dsp_sha", [libexec_dir, {**valid_dsp, "sha256": "0" * 64}], False),
            (
                "wrong_dsp_mode_0644",
                [libexec_dir, {**valid_dsp, "mode": "0644"}],
                False,
            ),
            (
                "wrong_dsp_mode_0777",
                [libexec_dir, {**valid_dsp, "mode": "0777"}],
                False,
            ),
            (
                "wrong_dsp_mode_4755",
                [libexec_dir, {**valid_dsp, "mode": "4755"}],
                False,
            ),
            (
                "missing_dsp_mode",
                [libexec_dir, {k: v for k, v in valid_dsp.items() if k != "mode"}],
                False,
            ),
            (
                "wrong_dsp_kind_symlink",
                [
                    libexec_dir,
                    {
                        **valid_dsp,
                        "kind": "symlink",
                        "mode": "0777",
                        "target": "/usr/bin/true",
                    },
                ],
                False,
            ),
            ("wrong_dsp_kind_dir", [libexec_dir, {**valid_dsp, "kind": "dir"}], False),
            (
                "wrong_dsp_size_int",
                [libexec_dir, {**valid_dsp, "size": dsp_size - 1}],
                False,
            ),
            (
                "legacy_digest_with_elf_size",
                [libexec_dir, {**valid_dsp, "sha256": legacy.sha256}],
                False,
            ),
            ("wrong_dsp_size_bool", [libexec_dir, {**valid_dsp, "size": True}], False),
            (
                "missing_dsp_size",
                [libexec_dir, {k: v for k, v in valid_dsp.items() if k != "size"}],
                False,
            ),
            ("wrong_dsp_uid", [libexec_dir, {**valid_dsp, "uid": 1000}], False),
            ("wrong_dsp_gid", [libexec_dir, {**valid_dsp, "gid": 1000}], False),
            ("missing_libexec_dir_entry", [valid_dsp], False),
            (
                "bad_libexec_dir_mode_0775",
                [{**libexec_dir, "mode": "0775"}, valid_dsp],
                False,
            ),
            (
                "bad_libexec_dir_symlink",
                [
                    {
                        "path": "/" + STANDALONE_LIBEXEC_DIR,
                        "kind": "symlink",
                        "mode": "0777",
                        "target": "/tmp",
                    },
                    valid_dsp,
                ],
                False,
            ),
            ("bad_libexec_dir_uid", [{**libexec_dir, "uid": 1000}, valid_dsp], False),
            ("bare_libexec_dir", [libexec_dir], False),
            (
                "unknown_neighbor_alongside_dsp",
                [
                    libexec_dir,
                    valid_dsp,
                    {
                        "path": "/usr/libexec/frico/unknown-helper",
                        "kind": "file",
                        "mode": "0755",
                        "size": 10,
                        "sha256": "e" * 64,
                    },
                ],
                False,
            ),
            (
                "dotfile_neighbor_alongside_dsp",
                [
                    libexec_dir,
                    valid_dsp,
                    {
                        "path": "/usr/libexec/frico/.hidden",
                        "kind": "file",
                        "mode": "0644",
                        "size": 4,
                        "sha256": "d" * 64,
                    },
                ],
                False,
            ),
            (
                "vm_test_helper_alongside_dsp",
                [
                    libexec_dir,
                    valid_dsp,
                    {
                        "path": "/usr/libexec/frico/frico-vm-joint-probe.sh",
                        "kind": "file",
                        "mode": "0755",
                        "size": 10,
                        "sha256": "e" * 64,
                    },
                ],
                False,
            ),
            (
                "unknown_neighbor_alongside_mixed_pair",
                [
                    libexec_dir,
                    valid_dsp,
                    valid_sa_helper,
                    valid_sa_unit,
                    {
                        "path": "/usr/libexec/frico/extra",
                        "kind": "file",
                        "mode": "0755",
                        "size": 10,
                        "sha256": "e" * 64,
                    },
                ],
                False,
            ),
            (
                "dsp_plus_unpaired_standalone_helper",
                [libexec_dir, valid_dsp, valid_sa_helper],
                True,
            ),
            (
                "dsp_plus_unpaired_standalone_unit",
                [libexec_dir, valid_dsp, valid_sa_unit],
                True,
            ),
            (
                "dsp_systemd_service_forbidden",
                [
                    libexec_dir,
                    valid_dsp,
                    {
                        "path": "/usr/lib/systemd/system/pico4-dsp-runtime.service",
                        "kind": "file",
                        "mode": "0644",
                        "size": 16,
                        "sha256": "f" * 64,
                    },
                ],
                False,
            ),
            (
                "dsp_systemd_wants_forbidden",
                [
                    libexec_dir,
                    valid_dsp,
                    {
                        "path": "/etc/systemd/system/multi-user.target.wants/pico4-dsp-runtime.service",
                        "kind": "symlink",
                        "mode": "0777",
                        "target": "/usr/lib/systemd/system/pico4-dsp-runtime.service",
                    },
                ],
                False,
            ),
        ]
        for label, extra, dsp_itself_valid in bad_dsp_cases:
            bad_man = _make_clean_ext4_manifest(
                with_mount_bin=True, with_empty_machine_id=True, extra_entries=extra
            )
            b_errs, b_caps, b_digests, _, _ = audit_native_ext4_manifest(bad_man)
            self.assertTrue(b_errs, f"Expected rejection for DSP case {label!r}")
            self.assertFalse(
                b_caps.get("has_standalone_session"),
                f"Case {label!r} must not mark standalone verified",
            )
            if not dsp_itself_valid:
                self.assertFalse(
                    b_caps.get("has_dsp_runtime_helper"),
                    f"Case {label!r} must not mark DSP verified",
                )
                self.assertNotIn(
                    DSP_HELPER_REL,
                    b_digests,
                    f"Case {label!r} must not emit forged DSP digest",
                )

        # 6. Independent identity source unavailable: fail closed cleanly.
        with mock.patch.object(
            dsp_asset,
            "dsp_helper_identity",
            side_effect=dsp_asset.DspHelperAssetError("synthetic missing identity"),
        ):
            e_errs, e_caps, e_digests, _, _ = audit_native_ext4_manifest(man_dsp_only)
        self.assertTrue(
            any("synthetic missing identity" in e for e in e_errs),
            f"Unexpected errors: {e_errs}",
        )
        self.assertFalse(e_caps["has_dsp_runtime_helper"])
        self.assertNotIn(DSP_HELPER_REL, e_digests)

    def test_dsp_helper_guest_shell_gate_and_console_digest_verification(self) -> None:
        dsp_asset = _import_frico_target_dsp_helper_asset()
        dsp_sha = dsp_asset.DSP_RUNTIME_ELF.sha256
        ss = _import_frico_target_standalone_session()
        sa_helper_sha = ss.STANDALONE_RUST.sha256
        sa_unit_sha = ss.STANDALONE_UNIT.sha256

        # 1. All 4 probe argument profiles encode exact digest/capability masks and refuse mismatches
        profiles: dict[str, list[str]] = {
            "legacy": build_native_probe_args(
                expected_digest_paths=("usr/lib/systemd/systemd",),
                ld_list_targets=NATIVE_LD_LIST_BASE_TARGETS,
                has_standalone_session=False,
                has_dsp_runtime_helper=False,
            ),
            "dsp_only": build_native_probe_args(
                expected_digest_paths=("usr/lib/systemd/systemd", DSP_HELPER_REL),
                ld_list_targets=NATIVE_LD_LIST_BASE_TARGETS,
                has_standalone_session=False,
                has_dsp_runtime_helper=True,
            ),
            "sa_only": build_native_probe_args(
                expected_digest_paths=(
                    "usr/lib/systemd/systemd",
                    STANDALONE_HELPER_REL,
                    STANDALONE_UNIT_REL,
                ),
                ld_list_targets=NATIVE_LD_LIST_BASE_TARGETS,
                has_standalone_session=True,
                has_dsp_runtime_helper=False,
            ),
            "mixed": build_native_probe_args(
                expected_digest_paths=(
                    "usr/lib/systemd/systemd",
                    DSP_HELPER_REL,
                    STANDALONE_HELPER_REL,
                    STANDALONE_UNIT_REL,
                ),
                ld_list_targets=NATIVE_LD_LIST_BASE_TARGETS,
                has_standalone_session=True,
                has_dsp_runtime_helper=True,
            ),
        }
        self.assertEqual(profiles["legacy"], ["strict", "--digests=0001", "--ld=003"])
        self.assertEqual(
            profiles["dsp_only"], ["strict", "--digests=4001", "--ld=003", "--dsp"]
        )
        self.assertEqual(
            profiles["sa_only"],
            ["strict", "--digests=3001", "--ld=003", "--standalone"],
        )
        self.assertEqual(
            profiles["mixed"],
            ["strict", "--digests=7001", "--ld=003", "--standalone", "--dsp"],
        )
        with self.assertRaises(NativeBootError):
            build_native_probe_args(
                expected_digest_paths=("usr/lib/systemd/systemd", DSP_HELPER_REL),
                ld_list_targets=NATIVE_LD_LIST_BASE_TARGETS,
                has_dsp_runtime_helper=False,
            )

        # 3. End-to-end console digest evaluation for DSP-only and mixed boots
        ext4_sha = "c" * 64
        base_console, exp_digests, _, ld_targets = _build_valid_native_console()
        caps_dsp_only = {
            "has_native_systemd": True,
            "has_mount_binary": False,
            "has_empty_machine_id_mountpoint": False,
            "has_ld_so_cache": False,
            "has_xr_extended_libs": True,
            "has_standalone_session": False,
            "has_dsp_runtime_helper": True,
        }
        dsp_digests = dict(exp_digests)
        dsp_digests[DSP_HELPER_REL] = dsp_sha
        dsp_console = base_console.replace(
            "FRICO_NATIVE_ALL_LD_OK=1\n",
            f"FRICO_NATIVE_ALL_LD_OK=1\nFRICO_NATIVE_DSP_HELPER_SHA256={dsp_sha}\n",
        )
        _, ch_dsp, fl_dsp, _, _, _, _, _ = evaluate_native_boot_console(
            dsp_console,
            nonce="frico-natnonce",
            handshake_sent=True,
            qemu_exit_code=0,
            timed_out=False,
            ext4_sha256_before=ext4_sha,
            ext4_sha256_after=ext4_sha,
            ext4_size_before=155189248,
            ext4_size_after=155189248,
            profile_capabilities=caps_dsp_only,
            expected_guest_digests=dsp_digests,
            ld_list_targets=ld_targets,
        )
        self.assertEqual(fl_dsp, (), f"Unexpected DSP-only console failures: {fl_dsp}")
        self.assertTrue(ch_dsp["native_file_digests_match_manifest"])
        self.assertNotIn("standalone_helper_check_blocked", ch_dsp)

        # Tampered DSP digest in guest console MUST fail native_file_digests_match_manifest
        bad_dsp_console = dsp_console.replace(
            f"FRICO_NATIVE_DSP_HELPER_SHA256={dsp_sha}",
            f"FRICO_NATIVE_DSP_HELPER_SHA256={'0' * 64}",
        )
        _, ch_bad_dsp, fl_bad_dsp, _, _, _, _, _ = evaluate_native_boot_console(
            bad_dsp_console,
            nonce="frico-natnonce",
            handshake_sent=True,
            qemu_exit_code=0,
            timed_out=False,
            ext4_sha256_before=ext4_sha,
            ext4_sha256_after=ext4_sha,
            ext4_size_before=155189248,
            ext4_size_after=155189248,
            profile_capabilities=caps_dsp_only,
            expected_guest_digests=dsp_digests,
            ld_list_targets=ld_targets,
        )
        self.assertFalse(ch_bad_dsp["native_file_digests_match_manifest"])
        self.assertTrue(any(DSP_HELPER_REL in item for item in fl_bad_dsp))

        # Mixed DSP + standalone console verifies all 3 helper digests plus standalone --check
        valid_sc_json = json.dumps(
            {
                "schema_version": 1,
                "ready": False,
                "proves_runtime_rendering_or_tracking": False,
                "proves_physical_thermal_or_battery_safety": False,
                "exec_wrapper": "/usr/libexec/pico4/monado-service",
                "checks": [
                    {"check": "ordinary_user", "ok": False, "detail": "root"},
                    {"check": "board_identity", "ok": False, "detail": "qemu virt"},
                ],
            }
        )
        mixed_digests = dict(dsp_digests)
        mixed_digests[STANDALONE_HELPER_REL] = sa_helper_sha
        mixed_digests[STANDALONE_UNIT_REL] = sa_unit_sha
        mixed_console = base_console.replace(
            "FRICO_NATIVE_ALL_LD_OK=1\n",
            "FRICO_NATIVE_ALL_LD_OK=1\n"
            f"FRICO_NATIVE_DSP_HELPER_SHA256={dsp_sha}\n"
            f"FRICO_NATIVE_STANDALONE_HELPER_SHA256={sa_helper_sha}\n"
            f"FRICO_NATIVE_STANDALONE_UNIT_SHA256={sa_unit_sha}\n"
            "FRICO_NATIVE_STANDALONE_CHECK_JSON_BEGIN\n"
            f"{valid_sc_json}\n"
            "FRICO_NATIVE_STANDALONE_CHECK_JSON_END\n"
            "FRICO_NATIVE_STANDALONE_CHECK_RC=2\n",
        )
        caps_mixed = dict(caps_dsp_only, has_standalone_session=True)
        _, ch_mix, fl_mix, _, _, _, _, _ = evaluate_native_boot_console(
            mixed_console,
            nonce="frico-natnonce",
            handshake_sent=True,
            qemu_exit_code=0,
            timed_out=False,
            ext4_sha256_before=ext4_sha,
            ext4_sha256_after=ext4_sha,
            ext4_size_before=155189248,
            ext4_size_after=155189248,
            profile_capabilities=caps_mixed,
            expected_guest_digests=mixed_digests,
            ld_list_targets=ld_targets,
        )
        self.assertEqual(fl_mix, (), f"Unexpected mixed console failures: {fl_mix}")
        self.assertTrue(ch_mix["native_file_digests_match_manifest"])
        self.assertTrue(ch_mix["standalone_helper_check_blocked"])
