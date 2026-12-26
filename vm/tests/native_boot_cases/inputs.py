# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Native boot inputs regression cases."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from frico_vm.cli import build_parser
from frico_vm.cli import main as cli_main
from frico_vm.native_boot import (
    STANDALONE_HELPER_REL,
    STANDALONE_LIBEXEC_DIR,
    STANDALONE_UNIT_REL,
    _import_frico_target_standalone_session,
    audit_native_ext4_manifest,
)

from .fixtures import _make_clean_ext4_manifest


class NativeBootInputCases(unittest.TestCase):
    def test_audit_native_ext4_manifest_clean_xr_extended_minimal_and_contamination(
        self,
    ) -> None:
        # 1. Clean published xr-extended profile
        man_xr = _make_clean_ext4_manifest(xr_extended=True)
        errs, caps, digests, ld_targets, gaps = audit_native_ext4_manifest(man_xr)
        self.assertEqual(errs, [])
        self.assertTrue(caps["has_native_systemd"])
        self.assertTrue(caps["has_xr_extended_libs"])
        self.assertFalse(caps["has_mount_binary"])
        self.assertFalse(caps["has_empty_machine_id_mountpoint"])
        self.assertEqual(len(ld_targets), 12)
        self.assertIn("usr/lib/systemd/systemd", digests)
        gap_ids = {g["gap"] for g in gaps}
        self.assertIn("missing_empty_etc_machine_id", gap_ids)
        self.assertIn("missing_usr_bin_mount", gap_ids)

        # 2. Future improved profile with empty /etc/machine-id + /usr/bin/mount clears those gaps
        man_future = _make_clean_ext4_manifest(
            xr_extended=True, with_mount_bin=True, with_empty_machine_id=True
        )
        errs_f, caps_f, _, _, gaps_f = audit_native_ext4_manifest(man_future)
        self.assertEqual(errs_f, [])
        self.assertTrue(caps_f["has_mount_binary"])
        self.assertTrue(caps_f["has_empty_machine_id_mountpoint"])
        gap_ids_f = {g["gap"] for g in gaps_f}
        self.assertNotIn("missing_empty_etc_machine_id", gap_ids_f)
        self.assertNotIn("missing_usr_bin_mount", gap_ids_f)

        # 3. Minimal profile without xr-extended libs reports exact gap & 2 base ld targets
        man_min = _make_clean_ext4_manifest(xr_extended=False)
        errs_m, caps_m, _, ld_min, gaps_m = audit_native_ext4_manifest(man_min)
        self.assertEqual(errs_m, [])
        self.assertFalse(caps_m["has_xr_extended_libs"])
        self.assertEqual(len(ld_min), 2)
        self.assertIn("missing_xr_extended_libraries", {g["gap"] for g in gaps_m})

        # 4. Rejects VM/test contamination baked into native ext4
        contaminated_cases = [
            [
                {
                    "path": "/etc/machine-id",
                    "kind": "file",
                    "mode": "0444",
                    "sha256": hashlib.sha256(
                        b"0123456789abcdef0123456789abcdef\n"
                    ).hexdigest(),
                }
            ],
            [
                {
                    "path": "/etc/systemd/system/frico-steamframe-smoke.target",
                    "kind": "file",
                    "mode": "0644",
                    "sha256": "a" * 64,
                }
            ],
            [
                {
                    "path": "/etc/openxr/frico_mock_runtime.json",
                    "kind": "file",
                    "mode": "0644",
                    "sha256": "a" * 64,
                }
            ],
            [
                {
                    "path": "/usr/bin/busybox",
                    "kind": "file",
                    "mode": "0755",
                    "sha256": "a" * 64,
                }
            ],
            [{"path": "/init", "kind": "file", "mode": "0755", "sha256": "a" * 64}],
            [
                {
                    "path": "/usr/lib/libvulkan_lvp.so",
                    "kind": "file",
                    "mode": "0755",
                    "sha256": "a" * 64,
                }
            ],
        ]
        for extra in contaminated_cases:
            bad_man = _make_clean_ext4_manifest(xr_extended=True, extra_entries=extra)
            bad_errs, _, _, _, _ = audit_native_ext4_manifest(bad_man)
            self.assertTrue(bad_errs, f"Expected contamination rejection for {extra}")

        # 5. Rejects missing genuine systemd
        no_systemd = _make_clean_ext4_manifest(
            xr_extended=True, drop_paths={"usr/lib/systemd/systemd"}
        )
        ns_errs, _, _, _, _ = audit_native_ext4_manifest(no_systemd)
        self.assertTrue(any("usr/lib/systemd/systemd" in e for e in ns_errs))

    def test_cli_native_boot_verify_only_rejects_missing_bundle_and_symlink_probe(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            inputs = p / "inputs"
            inputs.mkdir()
            bad_bundle = p / "not-a-bundle"
            bad_bundle.mkdir(mode=0o700)
            dummy = p / "dummy"
            dummy.write_bytes(b"abc")
            sym = p / "sym-probe"
            sym.symlink_to(dummy)

            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with redirect_stdout(out_buf), redirect_stderr(err_buf):
                rc = cli_main(
                    [
                        "native-boot",
                        "--bundle-dir",
                        str(bad_bundle),
                        "--inputs-dir",
                        str(inputs),
                        "--xr-probe-bin",
                        str(sym),
                        "--verify-only",
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(rc, 2)
            payload = json.loads(out_buf.getvalue())
            self.assertFalse(payload["passed"])
            self.assertTrue(any("Refusing symlink" in e for e in payload["errors"]))

    def test_verified_standalone_session_pair_allowed_and_unauthorized_libexec_rejected(
        self,
    ) -> None:
        ss = _import_frico_target_standalone_session()
        # Exact historical #99 registration; no Python code is needed to audit it.
        helper_sha = "d7d3af50dca78013107510b6f73f3c6b33a7f6b7bc358e92c585ec992f381121"
        unit_sha = "94cc6b2065dd5c0bc87d4f061b9afd00476b8f5be6afe497b626b03653947a98"

        valid_pair: list[dict[str, object]] = [
            {"path": "/" + STANDALONE_LIBEXEC_DIR, "kind": "dir", "mode": "0755"},
            {
                "path": "/" + STANDALONE_HELPER_REL,
                "kind": "file",
                "mode": "0755",
                "size": 80659,
                "sha256": helper_sha,
            },
            {
                "path": "/" + STANDALONE_UNIT_REL,
                "kind": "file",
                "mode": "0644",
                "size": 1319,
                "sha256": unit_sha,
            },
        ]

        # 1. A historical standalone helper and its exact unit still pass read-only.
        man_ok = _make_clean_ext4_manifest(
            with_mount_bin=True,
            with_empty_machine_id=True,
            extra_entries=list(valid_pair),
        )
        errs, caps, digests, _, gaps = audit_native_ext4_manifest(man_ok)
        self.assertEqual(
            errs, [], f"Expected verified standalone pair to pass, got: {errs}"
        )
        self.assertTrue(caps["has_standalone_session"])
        self.assertFalse(caps["has_python3_runtime"])
        self.assertEqual(digests[STANDALONE_HELPER_REL], helper_sha)
        self.assertEqual(digests[STANDALONE_UNIT_REL], unit_sha)
        self.assertIn("missing_python3_for_standalone_helper", {g["gap"] for g in gaps})

        # With /usr/bin/python3 present, missing_python3 gap disappears
        man_py = _make_clean_ext4_manifest(
            with_mount_bin=True,
            with_empty_machine_id=True,
            extra_entries=list(valid_pair)
            + [
                {
                    "path": "/usr/bin/python3",
                    "kind": "file",
                    "mode": "0755",
                    "size": 128,
                    "sha256": "b" * 64,
                }
            ],
        )
        errs_py, caps_py, _, _, gaps_py = audit_native_ext4_manifest(man_py)
        self.assertEqual(errs_py, [])
        self.assertTrue(caps_py["has_standalone_session"])
        self.assertTrue(caps_py["has_python3_runtime"])
        self.assertNotIn(
            "missing_python3_for_standalone_helper", {g["gap"] for g in gaps_py}
        )

        rust_pair = [
            valid_pair[0],
            {
                **valid_pair[1],
                "sha256": ss.STANDALONE_RUST.sha256,
                "size": ss.STANDALONE_RUST.size,
            },
            {
                **valid_pair[2],
                "size": ss.STANDALONE_UNIT.size,
                "sha256": ss.STANDALONE_UNIT.sha256,
            },
            {
                **valid_pair[1],
                "path": "/" + ss.IDENTITY_REL,
                "size": ss.IDENTITY_CLIENT.size,
                "sha256": ss.IDENTITY_CLIENT.sha256,
            },
        ]
        rust_manifest = _make_clean_ext4_manifest(
            with_mount_bin=True,
            with_empty_machine_id=True,
            extra_entries=rust_pair,
        )
        errors_rust, caps_rust, digests_rust, _, gaps_rust = audit_native_ext4_manifest(
            rust_manifest
        )
        self.assertEqual(errors_rust, [])
        self.assertTrue(caps_rust["has_standalone_session"])
        self.assertEqual(digests_rust[ss.IDENTITY_REL], ss.IDENTITY_CLIENT.sha256)
        self.assertEqual(digests_rust[STANDALONE_HELPER_REL], ss.STANDALONE_RUST.sha256)
        self.assertNotIn(
            "missing_python3_for_standalone_helper", {gap["gap"] for gap in gaps_rust}
        )
        with_power = _make_clean_ext4_manifest(
            with_mount_bin=True,
            with_empty_machine_id=True,
            extra_entries=rust_pair
            + [
                {
                    "path": "/usr/bin/pico4-fan",
                    "kind": "file",
                    "mode": "0755",
                    "size": 64,
                    "sha256": "c" * 64,
                }
            ],
        )
        self.assertIn(
            "missing_python3_for_standalone_power_helpers",
            {gap["gap"] for gap in audit_native_ext4_manifest(with_power)[-1]},
        )

        previous = [
            rust_pair[0],
            {
                **rust_pair[1],
                "sha256": "854174e50e932d6ab8d77de066925d3fe04b379b483f3d47f13aab5a423256db",
                "size": 660808,
            },
            *rust_pair[2:],
        ]
        previous_manifest = _make_clean_ext4_manifest(
            with_mount_bin=True, with_empty_machine_id=True, extra_entries=previous
        )
        errors, caps, digests, _, _ = audit_native_ext4_manifest(previous_manifest)
        self.assertEqual(errors, [])
        self.assertTrue(caps["has_standalone_session"])
        self.assertEqual(digests[STANDALONE_HELPER_REL], previous[1]["sha256"])

        # 2. Unauthorized, unpaired, tampered, wrong-mode, or pre-enabled standalone entries fail closed
        bad_cases: list[tuple[str, list[dict[str, object]]]] = [
            ("previous without client", previous[:-1]),
            ("previous as legacy pair", [*previous[:2], valid_pair[2]]),
            (
                "previous with old unit and client",
                [*previous[:2], valid_pair[2], previous[3]],
            ),
            ("legacy with client", [*valid_pair, rust_pair[3]]),
            ("legacy with new unit and client", [*valid_pair[:2], *rust_pair[2:]]),
            ("missing identity client", rust_pair[:-1]),
            (
                "historical unit with current supervisor",
                [*rust_pair[:2], valid_pair[2], rust_pair[3]],
            ),
            (
                "tampered client",
                [*rust_pair[:-1], {**rust_pair[-1], "sha256": "0" * 64}],
            ),
            (
                "bare_libexec_dir",
                [{"path": "/" + STANDALONE_LIBEXEC_DIR, "kind": "dir", "mode": "0755"}],
            ),
            ("unpaired_helper", [valid_pair[0], valid_pair[1]]),
            ("unpaired_unit", [valid_pair[2]]),
            (
                "tampered_helper_sha",
                [valid_pair[0], {**valid_pair[1], "sha256": "0" * 64}, valid_pair[2]],
            ),
            (
                "tampered_unit_sha",
                [valid_pair[0], valid_pair[1], {**valid_pair[2], "sha256": "0" * 64}],
            ),
            (
                "wrong_helper_mode",
                [valid_pair[0], {**valid_pair[1], "mode": "0644"}, valid_pair[2]],
            ),
            (
                "conflicting_rust_size_records",
                [rust_pair[0], {**rust_pair[1], "size_bytes": 80659}, rust_pair[2]],
            ),
            (
                "wrong_unit_mode",
                [valid_pair[0], valid_pair[1], {**valid_pair[2], "mode": "0755"}],
            ),
            (
                "symlink_libexec_dir",
                [
                    {
                        "path": "/" + STANDALONE_LIBEXEC_DIR,
                        "kind": "symlink",
                        "mode": "0777",
                        "target": "/tmp",
                    },
                    valid_pair[1],
                    valid_pair[2],
                ],
            ),
            (
                "unknown_extra_helper_alongside_valid_pair",
                list(valid_pair)
                + [
                    {
                        "path": "/usr/libexec/frico/unknown-helper",
                        "kind": "file",
                        "mode": "0755",
                        "size": 10,
                        "sha256": "e" * 64,
                    }
                ],
            ),
            (
                "test_helper_alongside_valid_pair",
                list(valid_pair)
                + [
                    {
                        "path": "/usr/libexec/frico/frico-steamframe-ok.sh",
                        "kind": "file",
                        "mode": "0755",
                        "size": 10,
                        "sha256": "e" * 64,
                    }
                ],
            ),
            (
                "pre_enabled_user_wants_symlink",
                list(valid_pair)
                + [
                    {
                        "path": "/usr/lib/systemd/user/default.target.wants/frico-pico4-monado.service",
                        "kind": "symlink",
                        "mode": "0777",
                        "target": "../frico-pico4-monado.service",
                    }
                ],
            ),
        ]
        for label, extra in bad_cases:
            bad_man = _make_clean_ext4_manifest(
                with_mount_bin=True, with_empty_machine_id=True, extra_entries=extra
            )
            b_errs, b_caps, _, _, _ = audit_native_ext4_manifest(bad_man)
            self.assertTrue(b_errs, f"Expected rejection for standalone case {label!r}")
            self.assertFalse(
                b_caps.get("has_standalone_session"),
                f"Case {label!r} must not mark standalone verified",
            )

    def test_ephemeral_overlay_manifest_capabilities_and_cli_default(self) -> None:
        # Default CLI keeps strict RO mode (ephemeral_overlay=False); opt-in enables it
        parser = build_parser()
        args_default = parser.parse_args(
            ["native-boot", "--bundle-dir", "/b", "--inputs-dir", "/i"]
        )
        self.assertFalse(args_default.ephemeral_overlay)
        args_ov = parser.parse_args(
            [
                "native-boot",
                "--bundle-dir",
                "/b",
                "--inputs-dir",
                "/i",
                "--ephemeral-overlay",
            ]
        )
        self.assertTrue(args_ov.ephemeral_overlay)

        # Base xr-extended manifest lacks D-Bus / mutable tools -> overlay capabilities False
        base_man = _make_clean_ext4_manifest(
            with_mount_bin=False, with_empty_machine_id=False
        )
        b_errs, b_caps, _, _, _ = audit_native_ext4_manifest(base_man)
        self.assertEqual(b_errs, [])
        self.assertFalse(b_caps["has_dbus_system_bus"])
        self.assertFalse(b_caps["has_mutable_boot_tools"])
        self.assertFalse(b_caps["has_systemd_dbus_policies"])

        # pico4-runtime-like manifest with D-Bus + mutable tools (without systemd1/login1 policies)
        rt_paths = [
            "usr/bin/dbus-broker",
            "usr/bin/dbus-broker-launch",
            "usr/bin/dbus-send",
            "usr/bin/busctl",
            "usr/lib/systemd/system/dbus.socket",
            "usr/lib/systemd/system/dbus.service",
            "usr/lib/systemd/system/dbus-broker.service",
            "usr/lib/sysusers.d/dbus.conf",
            "usr/share/dbus-1/system.conf",
            "usr/bin/ldconfig",
            "usr/bin/systemd-sysusers",
            "usr/lib/systemd/systemd-random-seed",
            "usr/bin/getent",
            "usr/bin/stat",
            "usr/bin/id",
        ]
        rt_extra = [
            {
                "path": "/" + p,
                "kind": "file",
                "mode": "0755",
                "size_bytes": 64,
                "sha256": hashlib.sha256(p.encode("utf-8")).hexdigest(),
            }
            for p in rt_paths
        ]
        rt_man = _make_clean_ext4_manifest(
            with_mount_bin=True, with_empty_machine_id=True, extra_entries=rt_extra
        )
        r_errs, r_caps, _, _, r_gaps = audit_native_ext4_manifest(rt_man)
        self.assertEqual(r_errs, [])
        self.assertTrue(r_caps["has_dbus_system_bus"])
        self.assertTrue(r_caps["has_mutable_boot_tools"])
        self.assertFalse(r_caps["has_systemd_dbus_policies"])
        self.assertIn("missing_systemd_dbus_policies", {g["gap"] for g in r_gaps})

        # Adding upstream systemd1/login1 policy files clears the static policy gap
        pol_extra = rt_extra + [
            {
                "path": "/usr/share/dbus-1/system.d/org.freedesktop.systemd1.conf",
                "kind": "file",
                "mode": "0644",
                "size_bytes": 64,
                "sha256": hashlib.sha256(b"systemd1.conf").hexdigest(),
            },
            {
                "path": "/usr/share/dbus-1/system.d/org.freedesktop.login1.conf",
                "kind": "file",
                "mode": "0644",
                "size_bytes": 64,
                "sha256": hashlib.sha256(b"login1.conf").hexdigest(),
            },
        ]
        pol_man = _make_clean_ext4_manifest(
            with_mount_bin=True, with_empty_machine_id=True, extra_entries=pol_extra
        )
        p_errs, p_caps, _, _, p_gaps = audit_native_ext4_manifest(pol_man)
        self.assertEqual(p_errs, [])
        self.assertTrue(p_caps["has_systemd_dbus_policies"])
        self.assertNotIn("missing_systemd_dbus_policies", {g["gap"] for g in p_gaps})
        self.assertEqual(
            p_caps["missing_logind_paths"],
            [
                "usr/lib/systemd/systemd-logind",
                "usr/lib/systemd/system/systemd-logind.service",
            ],
        )
        partial_man = _make_clean_ext4_manifest(extra_entries=pol_extra[:-1])
        _, partial_caps, _, _, partial_gaps = audit_native_ext4_manifest(partial_man)
        self.assertEqual(
            partial_caps["systemd_dbus_policies"],
            {"org.freedesktop.systemd1": True, "org.freedesktop.login1": False},
        )
        missing_policy = next(
            g["detail"]
            for g in partial_gaps
            if g["gap"] == "missing_systemd_dbus_policies"
        )
        self.assertIn("org.freedesktop.login1.conf", missing_policy)
        self.assertNotIn("org.freedesktop.systemd1.conf", missing_policy)
