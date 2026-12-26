# SPDX-License-Identifier: MIT
"""Tests for compatibility gate assessment and CLI end-to-end behavior."""

from __future__ import annotations

import contextlib
import copy
import io
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import tomllib
from typing import Any
import unittest
from unittest.mock import patch

from tests.test_image_inspect import _build_gpt_image
from tests.test_probe_mock_adb import _MOCK_ADB_SCRIPT, _pico4_device_fixture

from frico._assessment import AssessmentError, require_assessment_engine
from frico._engine import EngineUnavailable, run_engine
from frico.cli import main
from frico.compat import assess_probe_report, parse_kernel_version


def _sample_probe_report(
    *,
    flash_locked: str = "1",
    vbmeta_state: str = "locked",
    vboot_state: str = "green",
    kernel_release: str = "4.19.81-perf+",
    mem_total_mib: int = 7727,
) -> dict[str, Any]:
    return {
        "schema_version": "frico.probe.v1",
        "mode": "read_only_adb_first_probe",
        "target_selection": "explicit_usb_serial_verified_redacted",
        "privacy_guarantees": {
            "serial_emitted": False,
            "privileged_escalation_attempted": False,
            "mutating_commands_executed": False,
        },
        "identity": {
            "status": "confirmed_pico4_candidate",
            "allowed": True,
            "matched_signals": [
                "vendor:pico_or_bytedance",
                "model:pico4",
                "codename:phoenix",
                "abi:arm64",
                "platform:qcom_xr2_sm8250_family",
            ],
            "reason": "Standard PICO 4 candidate verified.",
        },
        "properties": {
            "identity": {
                "ro.product.manufacturer": "Pico",
                "ro.product.model": "PICO 4",
                "ro.product.device": "phoenix",
                "ro.board.platform": "kona",
                "ro.product.cpu.abi": "arm64-v8a",
            },
            "boot_and_os": {
                "ro.boot.flash.locked": flash_locked,
                "ro.boot.vbmeta.device_state": vbmeta_state,
                "ro.boot.verifiedbootstate": vboot_state,
                "sys.oem_unlock_allowed": "0",
            },
        },
        "runtime_observed": {
            "kernel_release": kernel_release,
            "machine_arch": "aarch64",
            "mem_total_mib": mem_total_mib,
            "meminfo_status": "ok",
            "device_tree": {
                "compatible_status": "ok",
                "compatible": ["pico,phoenix", "qcom,sxr2130p"],
                "model_status": "ok",
                "model": "PICO 4",
            },
        },
    }


class CompatAndCliTests(unittest.TestCase):
    def test_missing_pair_does_not_search_path_or_start_probe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "frico-rs").write_text("#!/bin/sh\nexit 99\n", encoding="ascii")
            (root / "frico-rs").chmod(0o700)
            with (
                patch.dict(os.environ, {"PATH": str(root)}, clear=True),
                patch.object(sys, "prefix", str(root)),
                patch("frico.cli.run_read_only_probe") as collect,
                contextlib.redirect_stdout(io.StringIO()) as output,
            ):
                self.assertEqual(main(["probe", "--usb", "--format", "json"]), 2)
            collect.assert_not_called()
            self.assertEqual(
                json.loads(output.getvalue())["stop_code"],
                "ASSESSMENT_ENGINE_UNAVAILABLE",
            )
            self.assertNotIn(tmp, output.getvalue())

            with (
                patch.dict(os.environ, {"FRICO_RS_BIN": str(root / "frico-rs")}),
                self.assertRaisesRegex(AssessmentError, "unavailable"),
            ):
                require_assessment_engine()

    def test_install_prefix_pair_runs_without_path_or_override(self) -> None:
        engine = Path(os.environ.get("FRICO_RS_BIN", Path(sys.prefix) / "bin/frico-rs"))
        with tempfile.TemporaryDirectory() as tmp:
            prefix = Path(tmp)
            (prefix / "bin").mkdir()
            shutil.copy2(engine, prefix / "bin/frico-rs")
            with (
                patch.dict(os.environ, {"PATH": "/nonexistent"}, clear=True),
                patch.object(sys, "prefix", tmp),
            ):
                report = assess_probe_report(_sample_probe_report())
        self.assertEqual(report["schema_version"], "frico.assessment.v1")
        self.assertFalse(report["device_installation_allowed"])

    def test_shared_engine_enforces_output_and_time_limits(self) -> None:
        arguments = ("--version",)
        version = run_engine(arguments, timeout=5, output_limit=1024)
        self.assertEqual(version.returncode, 0)
        self.assertIn(b"frico-rs", version.stdout)
        self.assertEqual(
            run_engine(arguments, timeout=5, output_limit=len(version.stdout)), version
        )
        with self.assertRaisesRegex(
            EngineUnavailable, "^The offline Rust engine is unavailable"
        ):
            run_engine(arguments, timeout=5, output_limit=len(version.stdout) - 1)
        with self.assertRaises(EngineUnavailable):
            run_engine(arguments, timeout=1e-9, output_limit=1024)

    def test_shared_engine_executes_the_pinned_inode(self) -> None:
        engine = Path(os.environ.get("FRICO_RS_BIN", Path(sys.prefix) / "bin/frico-rs"))
        with tempfile.TemporaryDirectory() as tmp:
            pair = Path(tmp) / "frico-rs"
            shutil.copy2(engine, pair)
            read = os.read
            replaced = False

            def replace_name_after_magic(fd: int, size: int) -> bytes:
                nonlocal replaced
                data = read(fd, size)
                if not replaced and size == 4 and data == b"\x7fELF":
                    pair.unlink()
                    pair.write_bytes(b"not the verified inode")
                    replaced = True
                return data

            with (
                patch.dict(os.environ, {"FRICO_RS_BIN": str(pair)}),
                patch("frico._engine.os.read", side_effect=replace_name_after_magic),
            ):
                result = run_engine(("--version",), timeout=5, output_limit=1024)
            self.assertTrue(replaced)
            self.assertEqual(result.returncode, 0)
            self.assertIn(b"frico-rs", result.stdout)

    def test_legacy_report_cannot_echo_untrusted_observation_fields(self) -> None:
        probe = _sample_probe_report()
        marker = "2345_PRIVATE_OBSERVATION"
        probe["runtime_observed"]["kernel_release"] += marker
        probe["runtime_observed"]["device_tree"]["compatible"].append(marker)
        probe["runtime_observed"]["device_tree"]["model"] = marker
        probe["properties"]["identity"]["ro.board.platform"] = f"kona-{marker}"
        report = assess_probe_report(probe)
        self.assertNotIn(marker, json.dumps(report))
        gate_ids = {gate["gate_id"]: gate["evidence"] for gate in report["gates"]}
        self.assertIn("kernel_release", gate_ids["kernel_and_rust_support"])
        self.assertIn("device_tree_compatible", gate_ids["display_and_gpu"])
        self.assertNotIn("target_compatible", report)

    def test_parse_kernel_version(self) -> None:
        self.assertEqual(parse_kernel_version("4.19.81-perf+"), (4, 19, 81))
        self.assertEqual(parse_kernel_version("6.12.2-test1"), (6, 12, 2))
        self.assertEqual(parse_kernel_version("6.1"), (6, 1, 0))
        self.assertIsNone(parse_kernel_version("unknown"))
        self.assertIsNone(parse_kernel_version(None))

    def test_assess_locked_stock_pico4(self) -> None:
        assessment = assess_probe_report(_sample_probe_report())
        self.assertEqual(assessment["overall_status"], "BLOCKED_ON_PREREQUISITES")
        self.assertEqual(assessment["observed_boot_state"], "locked")
        self.assertFalse(assessment["already_unlocked"])
        self.assertFalse(assessment["native_boot_ready"])

        by_id = {g["gate_id"]: g for g in assessment["gates"]}
        self.assertEqual(by_id["target_identity"]["status"], "PASS")
        # AArch64 alone cannot prove ARMv8/ARMv9 ISA/feature compatibility -> WARN.
        self.assertEqual(by_id["cpu_architecture"]["status"], "WARN")
        self.assertEqual(by_id["bootloader_authorization"]["status"], "BLOCKED")
        self.assertEqual(by_id["kernel_and_rust_support"]["status"], "WARN")
        self.assertEqual(by_id["memory_headroom"]["status"], "WARN")
        self.assertEqual(by_id["display_and_gpu"]["status"], "UNKNOWN")
        self.assertEqual(by_id["tracking_controllers_firmware"]["status"], "UNKNOWN")
        # Do not assign a license to hypothetical future kernel modules.
        self.assertNotIn(
            "future_rust_kernel_module_license",
            by_id["os_artifact_licensing"]["evidence"],
        )

    def test_assess_unlocked_modern_kernel_separates_unknowns_from_blockers(
        self,
    ) -> None:
        assessment = assess_probe_report(
            _sample_probe_report(
                flash_locked="0",
                vbmeta_state="unlocked",
                vboot_state="orange",
                kernel_release="6.12.0-sm8250+",
            )
        )
        by_id = {g["gate_id"]: g for g in assessment["gates"]}
        # Consistent unlocked signals remain WARN (never PASS / never sufficient to boot alone).
        self.assertEqual(by_id["bootloader_authorization"]["status"], "WARN")
        # Live CONFIG_RUST config is unknown from a read-only ADB probe even for >= 6.1.
        self.assertEqual(by_id["kernel_and_rust_support"]["status"], "UNKNOWN")
        self.assertEqual(
            by_id["kernel_and_rust_support"]["evidence"]["parsed_version"], [6, 12, 0]
        )
        self.assertNotIn(
            "min_rust_kernel", by_id["kernel_and_rust_support"]["evidence"]
        )
        self.assertFalse(assessment["native_boot_ready"])
        self.assertEqual(assessment["overall_status"], "PROCEED_WITH_CAUTIONS")
        self.assertEqual(assessment["blocked_gates"], [])

    def test_incomplete_lock_state_is_unknown_without_authorizing_a_boot(self) -> None:
        for flash, state, verified in (
            ("", "", ""),
            ("1", "", ""),
            ("0", "", ""),
            ("", "unlocked", ""),
            ("", "", "orange"),
            ("0", "unlocked", ""),
        ):
            with self.subTest(flash=flash, state=state, verified=verified):
                report = assess_probe_report(
                    _sample_probe_report(
                        flash_locked=flash, vbmeta_state=state, vboot_state=verified
                    )
                )
                self.assertIn("bootloader_authorization", report["unknown_gates"])
                self.assertEqual(report["observed_boot_state"], "unknown")
                self.assertFalse(report["already_unlocked"])
                self.assertFalse(report["ram_boot_ready"])
                self.assertFalse(report["device_installation_allowed"])

    def test_unlocked_stock_candidate_is_independent_of_oem_flag_and_rechecks_identity(
        self,
    ) -> None:
        report = _sample_probe_report(
            flash_locked="0", vbmeta_state="unlocked", vboot_state="orange"
        )
        identity = report["properties"]["identity"]
        identity.update(
            {
                "ro.product.model": "A8110",
                "ro.product.device": "PICOA8110",
                "ro.product.name": "Phoenix_ovs",
            }
        )
        report["runtime_observed"]["device_tree"] = {"compatible": ["qcom,kona-mtp"]}
        boot = report["properties"]["boot_and_os"]
        boot["ro.build.display.id"] = "5.13.8"
        for flag in ("0", "1", None):
            with self.subTest(flag=flag):
                if flag is None:
                    del boot["sys.oem_unlock_allowed"]
                else:
                    boot["sys.oem_unlock_allowed"] = flag
                assessed = assess_probe_report(report)
                self.assertEqual(assessed["observed_boot_state"], "unlocked")
                self.assertTrue(assessed["already_unlocked"])
                self.assertEqual(assessed["oem_unlock_allowed"], flag)
                self.assertFalse(assessed["ram_boot_ready"])
                self.assertFalse(assessed["device_installation_allowed"])
        for sibling in ("PICO 4Pro", "PICO 4Enterprise"):
            with self.subTest(sibling=sibling):
                report["runtime_observed"]["device_tree"]["model"] = sibling
                assessed = assess_probe_report(report)
                self.assertEqual(assessed["observed_boot_state"], "unknown")
                self.assertFalse(assessed["already_unlocked"])

    def test_assess_rejects_string_false_missing_identity_and_conflicting_boot_evidence(
        self,
    ) -> None:
        # Defect (3): string "false" must NEVER be treated as boolean True.
        for bad_allowed in ("false", "true", 1, None, False):
            with self.subTest(bad_allowed=bad_allowed):
                rep = _sample_probe_report()
                rep["identity"]["allowed"] = bad_allowed
                assessed = assess_probe_report(rep)
                by_id = {g["gate_id"]: g for g in assessed["gates"]}
                self.assertEqual(by_id["target_identity"]["status"], "BLOCKED")

        # Defect (3): PASS must never be granted without observed identity evidence.
        no_id_evidence = _sample_probe_report()
        no_id_evidence["properties"]["identity"] = {}
        assessed_no_id = assess_probe_report(no_id_evidence)
        by_id_no_id = {g["gate_id"]: g for g in assessed_no_id["gates"]}
        self.assertEqual(by_id_no_id["target_identity"]["status"], "BLOCKED")
        self.assertEqual(by_id_no_id["cpu_architecture"]["status"], "BLOCKED")

        # Forged allowed=True with non-PICO observed vendor must fail re-evaluation.
        forged = _sample_probe_report()
        forged["properties"]["identity"]["ro.product.manufacturer"] = "Acme"
        assessed_forged = assess_probe_report(forged)
        by_id_forged = {g["gate_id"]: g for g in assessed_forged["gates"]}
        self.assertEqual(by_id_forged["target_identity"]["status"], "BLOCKED")

        # Conflicting or invalid properties prevent a reliable conclusion.
        boot_fail_closed_cases = [
            ("1", "unlocked", "green"),  # exact reported conflict case
            ("0", "locked", "green"),
            ("0", "unlocked", "green"),  # green contradicts unlocked
            ("0", "unlocked", "yellow"),
            ("0", "unlocked", "red"),
            ("maybe", "unlocked", "orange"),  # unrecognized value
            ("0", "UNLOCKED", "orange"),  # not the exact serialized property
        ]
        for flash_locked, vbmeta_state, vboot_state in boot_fail_closed_cases:
            with self.subTest(
                flash_locked=flash_locked,
                vbmeta_state=vbmeta_state,
                vboot_state=vboot_state,
            ):
                rep = _sample_probe_report(
                    flash_locked=flash_locked,
                    vbmeta_state=vbmeta_state,
                    vboot_state=vboot_state,
                )
                assessed = assess_probe_report(rep)
                by_id = {g["gate_id"]: g for g in assessed["gates"]}
                self.assertEqual(by_id["bootloader_authorization"]["status"], "BLOCKED")
                self.assertEqual(assessed["observed_boot_state"], "unknown")
                self.assertFalse(assessed["already_unlocked"])
                self.assertFalse(assessed["native_boot_ready"])

    def test_cli_assess_rejects_nonfinite_and_duplicate_fields_in_both_inputs(
        self,
    ) -> None:
        report = _sample_probe_report(
            flash_locked="0", vbmeta_state="unlocked", vboot_state="orange"
        )
        with tempfile.TemporaryDirectory() as directory:
            probe = Path(directory) / "probe.json"
            backup = Path(directory) / "backup.json"
            valid_probe = json.dumps(report)
            for field in (
                '"ignored":NaN',
                '"ignored":Infinity',
                '"ignored":-Infinity',
                '"ignored":1e999',
                '"ignored":0,"ignored":1',
            ):
                with self.subTest(field=field):
                    probe.write_text(
                        "{" + field + "," + valid_probe[1:], encoding="utf-8"
                    )
                    output = io.StringIO()
                    with contextlib.redirect_stdout(output):
                        self.assertEqual(
                            main(["assess", str(probe), "--format", "json"]), 2
                        )
                    self.assertEqual(
                        json.loads(output.getvalue())["stop_code"], "INVALID_PROBE_JSON"
                    )

                    probe.write_text(valid_probe, encoding="utf-8")
                    backup.write_text("{" + field + "}", encoding="utf-8")
                    output = io.StringIO()
                    with contextlib.redirect_stdout(output):
                        self.assertEqual(
                            main(
                                [
                                    "assess",
                                    str(probe),
                                    "--backup-verify-json",
                                    str(backup),
                                    "--format",
                                    "json",
                                ]
                            ),
                            2,
                        )
                    self.assertEqual(
                        json.loads(output.getvalue())["stop_code"],
                        "INVALID_BACKUP_VERIFY_JSON",
                    )

    def test_assessment_canonicalizes_unexpected_status_and_optional_boot_properties(
        self,
    ) -> None:
        report = _sample_probe_report(
            flash_locked="0", vbmeta_state="unlocked", vboot_state="orange"
        )
        sentinel = "PRIVATE_UNEXPECTED_PROPERTY_91"
        report["identity"]["status"] = sentinel
        prop_names = (
            "ro.build.ab_update",
            "ro.boot.slot_suffix",
            "ro.boot.dynamic_partitions",
        )
        report["properties"]["boot_and_os"].update(dict.fromkeys(prop_names, sentinel))
        with tempfile.TemporaryDirectory() as directory:
            probe = Path(directory) / "probe.json"
            probe.write_text(json.dumps(report), encoding="utf-8")
            for fmt in ("text", "json"):
                with self.subTest(fmt=fmt):
                    output = io.StringIO()
                    with contextlib.redirect_stdout(output):
                        self.assertEqual(
                            main(["assess", str(probe), "--format", fmt]), 0
                        )
                    self.assertNotIn(sentinel, output.getvalue())
                    if fmt == "json":
                        gates = {
                            gate["gate_id"]: gate["evidence"]
                            for gate in json.loads(output.getvalue())["gates"]
                        }
                        self.assertEqual(
                            gates["target_identity"]["reported_status"],
                            "unrecognized_status",
                        )
                        for prop in prop_names:
                            self.assertEqual(
                                gates["bootloader_authorization"][prop], "unrecognized"
                            )

    def test_assess_rejects_malformed_schema_and_types(self) -> None:
        with self.assertRaises(ValueError):
            assess_probe_report({"schema_version": "wrong"})

        base = _sample_probe_report()

        bad_identity_props = copy.deepcopy(base)
        bad_identity_props["properties"]["identity"] = ["not-a-dict"]
        with self.assertRaises(ValueError):
            assess_probe_report(bad_identity_props)

        bad_prop_value = copy.deepcopy(base)
        bad_prop_value["properties"]["boot_and_os"]["ro.boot.flash.locked"] = 0
        with self.assertRaises(ValueError):
            assess_probe_report(bad_prop_value)

        bad_bool_mem = copy.deepcopy(base)
        bad_bool_mem["runtime_observed"]["mem_total_mib"] = True
        with self.assertRaises(ValueError):
            assess_probe_report(bad_bool_mem)

        bad_dt_compat = copy.deepcopy(base)
        bad_dt_compat["runtime_observed"]["device_tree"]["compatible"] = "pico,phoenix"
        with self.assertRaises(ValueError):
            assess_probe_report(bad_dt_compat)

        bad_dt_obj = copy.deepcopy(base)
        bad_dt_obj["runtime_observed"]["device_tree"] = "bad"
        with self.assertRaises(ValueError):
            assess_probe_report(bad_dt_obj)

    def test_cli_matrix_probe_assess_and_error_paths(self) -> None:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = main(["matrix", "--format", "json"])
        self.assertEqual(rc, 0)
        matrix_json = json.loads(out.getvalue())
        self.assertEqual(matrix_json["schema_version"], "frico.matrix.v1")
        self.assertGreaterEqual(len(matrix_json["entries"]), 10)

        # End-to-end CLI probe -> assess using isolated mock adb.
        with tempfile.TemporaryDirectory(prefix="frico-cli-test-") as td:
            root = Path(td)
            adb_bin = root / "mock-adb"
            state_file = root / "state.json"
            log_file = root / "log.jsonl"
            adb_bin.write_text(
                _MOCK_ADB_SCRIPT.format(python=sys.executable), encoding="utf-8"
            )
            adb_bin.chmod(0o755)
            state_file.write_text(
                json.dumps({"devices": [_pico4_device_fixture("PA8110CLITEST")]}),
                encoding="utf-8",
            )

            old_state = os.environ.get("FRICO_MOCK_ADB_STATE")
            old_log = os.environ.get("FRICO_MOCK_ADB_LOG")
            os.environ["FRICO_MOCK_ADB_STATE"] = str(state_file)
            os.environ["FRICO_MOCK_ADB_LOG"] = str(log_file)
            try:
                probe_out = io.StringIO()
                with contextlib.redirect_stdout(probe_out):
                    rc_probe = main(
                        [
                            "probe",
                            "--serial",
                            "PA8110CLITEST",
                            "--adb-bin",
                            str(adb_bin),
                            "--format",
                            "json",
                        ]
                    )
                self.assertEqual(rc_probe, 0)
                probe_text = probe_out.getvalue()
                self.assertNotIn("PA8110CLITEST", probe_text)

                probe_path = root / "probe.json"
                probe_path.write_text(probe_text, encoding="utf-8")

                assess_out = io.StringIO()
                with contextlib.redirect_stdout(assess_out):
                    rc_assess = main(["assess", str(probe_path), "--format", "json"])
                self.assertEqual(rc_assess, 0)
                assessed = json.loads(assess_out.getvalue())
                self.assertEqual(assessed["overall_status"], "BLOCKED_ON_PREREQUISITES")

                # Unsafe TCP selector via CLI must exit 2 with safety stop JSON.
                bad_out = io.StringIO()
                with contextlib.redirect_stdout(bad_out):
                    rc_bad = main(
                        [
                            "probe",
                            "--serial",
                            "192.168.1.99:5555",
                            "--adb-bin",
                            str(adb_bin),
                            "--format",
                            "json",
                        ]
                    )
                self.assertEqual(rc_bad, 2)
                bad_json = json.loads(bad_out.getvalue())
                self.assertEqual(bad_json["status"], "SAFETY_STOP")
                self.assertEqual(bad_json["stop_code"], "INVALID_SERIAL_SELECTOR")

                # Text-format probe and offline image inspection via CLI.
                text_out = io.StringIO()
                with contextlib.redirect_stdout(text_out):
                    rc_text = main(
                        [
                            "probe",
                            "--serial",
                            "PA8110CLITEST",
                            "--adb-bin",
                            str(adb_bin),
                            "--format",
                            "text",
                        ]
                    )
                self.assertEqual(rc_text, 0)
                self.assertNotIn("PA8110CLITEST", text_out.getvalue())
                self.assertIn("BLOCKED_ON_PREREQUISITES", text_out.getvalue())

                gpt_path = root / "steamframe-fixture.img"
                gpt_path.write_bytes(_build_gpt_image())
                insp_out = io.StringIO()
                with contextlib.redirect_stdout(insp_out):
                    rc_insp = main(["inspect-image", str(gpt_path), "--format", "json"])
                self.assertEqual(rc_insp, 0)
                insp_json = json.loads(insp_out.getvalue())
                self.assertTrue(insp_json["inspection"]["has_arm64_root_guid"])

                bad_insp_out = io.StringIO()
                with contextlib.redirect_stdout(bad_insp_out):
                    rc_bad_insp = main(
                        ["inspect-image", str(root / "missing.img"), "--format", "json"]
                    )
                self.assertEqual(rc_bad_insp, 2)

                corrupt_json_path = root / "corrupt.json"
                corrupt_json_path.write_text("{not valid json", encoding="utf-8")
                bad_assess_out = io.StringIO()
                with contextlib.redirect_stdout(bad_assess_out):
                    rc_bad_assess = main(
                        ["assess", str(corrupt_json_path), "--format", "json"]
                    )
                self.assertEqual(rc_bad_assess, 2)

                # Defect (5): explicit `--usb` CLI flow works without any serial on CLI or output.
                usb_out = io.StringIO()
                with contextlib.redirect_stdout(usb_out):
                    rc_usb = main(
                        [
                            "probe",
                            "--usb",
                            "--adb-bin",
                            str(adb_bin),
                            "--format",
                            "json",
                        ]
                    )
                self.assertEqual(rc_usb, 0)
                usb_text = usb_out.getvalue()
                self.assertNotIn("PA8110CLITEST", usb_text)
                self.assertNotIn("usb:1-1", usb_text)
                usb_report = json.loads(usb_text)
                self.assertEqual(
                    usb_report["target_selection"], "explicit_usb_verified_redacted"
                )

                usb_text_out = io.StringIO()
                with contextlib.redirect_stdout(usb_text_out):
                    rc_usb_txt = main(
                        [
                            "probe",
                            "--usb",
                            "--adb-bin",
                            str(adb_bin),
                            "--format",
                            "text",
                        ]
                    )
                self.assertEqual(rc_usb_txt, 0)
                self.assertNotIn("PA8110CLITEST", usb_text_out.getvalue())
            finally:
                if old_state is None:
                    os.environ.pop("FRICO_MOCK_ADB_STATE", None)
                else:
                    os.environ["FRICO_MOCK_ADB_STATE"] = old_state
                if old_log is None:
                    os.environ.pop("FRICO_MOCK_ADB_LOG", None)
                else:
                    os.environ["FRICO_MOCK_ADB_LOG"] = old_log

    def test_cli_option_parsing_keeps_selector_details_private(self) -> None:
        # Defect (2): option parsing errors must never echo raw selectors or arbitrary flags.
        leak_cases = [
            (["probe", "--serial", "-SECRETCLI01", "--format", "json"], "SECRETCLI01"),
            (["probe", "--serial=-SECRETCLI02", "--format", "json"], "SECRETCLI02"),
            (["probe", "SECRETCLI03"], "SECRETCLI03"),
            (["probe", "--serial", "SECRETCLI04", "--unknown-flag"], "SECRETCLI04"),
            (
                ["probe", "--usb", "--serial", "SECRETCLI05", "--format", "json"],
                "SECRETCLI05",
            ),
            (["SECRETCLI06"], "SECRETCLI06"),
        ]
        for argv, secret in leak_cases:
            with self.subTest(argv=argv):
                out_buf = io.StringIO()
                err_buf = io.StringIO()
                with (
                    contextlib.redirect_stdout(out_buf),
                    contextlib.redirect_stderr(err_buf),
                ):
                    rc = main(argv)
                self.assertEqual(rc, 2)
                combined = out_buf.getvalue() + "\n" + err_buf.getvalue()
                self.assertNotIn(secret, combined)
                if "--format" in argv and "json" in argv:
                    payload = json.loads(out_buf.getvalue())
                    self.assertEqual(payload["status"], "SAFETY_STOP")

        # Missing --usb / --serial stops cleanly with MISSING_TARGET_SELECTOR.
        missing_out = io.StringIO()
        with contextlib.redirect_stdout(missing_out):
            rc_missing = main(["probe", "--format", "json"])
        self.assertEqual(rc_missing, 2)
        self.assertEqual(
            json.loads(missing_out.getvalue())["stop_code"],
            "MISSING_TARGET_SELECTOR",
        )

    def test_pyproject_build_requires_matches_pep639_license_and_gitignore_covers_reports(
        self,
    ) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        pyproject = tomllib.loads(
            (repo_root / "pyproject.toml").read_text(encoding="utf-8")
        )
        self.assertEqual(pyproject["project"]["license"], "MIT")
        requires = pyproject["build-system"]["requires"]
        self.assertTrue(
            any(req.startswith("setuptools>=77") for req in requires),
            f"PEP 639 string license requires setuptools>=77, got {requires}",
        )

        gitignore = (repo_root / ".gitignore").read_text(encoding="utf-8")
        for expected in ("probe.json", "*.sanitized.json", "*-probe*.json"):
            self.assertIn(expected, gitignore)

    def test_cli_end_to_end_mock_a8110_libusb_nonfinite_timeout_remote_env_and_nontarget(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-cli-e2e-") as td:
            root = Path(td)
            adb_bin = root / "mock-adb"
            state_file = root / "state.json"
            log_file = root / "log.jsonl"
            adb_bin.write_text(
                _MOCK_ADB_SCRIPT.format(python=sys.executable), encoding="utf-8"
            )
            adb_bin.chmod(0o755)

            stock_a8110 = _pico4_device_fixture("PA8110E2ELIBUSB")
            stock_a8110["devices_l_meta"] = (
                "1-2.3 product:Phoenix_ovs model:A8110 device:PICOA8110 transport_id:4"
            )
            stock_a8110["devpath"] = "1-2.3"
            stock_a8110["props"]["ro.product.model"] = "A8110"
            stock_a8110["props"]["ro.product.device"] = "PICOA8110"
            stock_a8110["props"]["ro.product.name"] = "Phoenix_ovs"
            stock_a8110["proc"]["/proc/device-tree/compatible"] = list(
                b"qcom,kona-mtp\x00"
            )
            stock_a8110["proc"]["/proc/device-tree/model"] = (
                "Qualcomm Technologies, Inc. Kona MTP\x00"
            )
            state_file.write_text(
                json.dumps({"devices": [stock_a8110]}), encoding="utf-8"
            )

            env_keys = (
                "FRICO_MOCK_ADB_STATE",
                "FRICO_MOCK_ADB_LOG",
                "ADB_SERVER_SOCKET",
                "ANDROID_ADB_SERVER_ADDRESS",
            )
            saved = {k: os.environ.get(k) for k in env_keys}
            os.environ["FRICO_MOCK_ADB_STATE"] = str(state_file)
            os.environ["FRICO_MOCK_ADB_LOG"] = str(log_file)
            os.environ.pop("ADB_SERVER_SOCKET", None)
            os.environ.pop("ANDROID_ADB_SERVER_ADDRESS", None)
            try:
                # 1. End-to-end mock CLI probe --usb (stock A8110 + libusb + qcom,kona-mtp) -> assess.
                probe_out = io.StringIO()
                with contextlib.redirect_stdout(probe_out):
                    rc_probe = main(
                        [
                            "probe",
                            "--usb",
                            "--adb-bin",
                            str(adb_bin),
                            "--format",
                            "json",
                        ]
                    )
                self.assertEqual(rc_probe, 0)
                probe_text = probe_out.getvalue()
                self.assertNotIn("PA8110E2ELIBUSB", probe_text)
                self.assertNotIn("1-2.3", probe_text)

                report_path = root / "pico4-probe.sanitized.json"
                report_path.write_text(probe_text, encoding="utf-8")
                assess_out = io.StringIO()
                with contextlib.redirect_stdout(assess_out):
                    rc_assess = main(["assess", str(report_path), "--format", "json"])
                self.assertEqual(rc_assess, 0)
                assessed = json.loads(assess_out.getvalue())
                by_id = {g["gate_id"]: g for g in assessed["gates"]}
                self.assertEqual(by_id["target_identity"]["status"], "PASS")
                self.assertIs(
                    by_id["target_identity"]["evidence"]["a8110_edition_disambiguated"],
                    False,
                )
                self.assertIs(
                    by_id["kernel_and_rust_support"]["evidence"][
                        "rust_required_for_existing_upstream_drivers"
                    ],
                    False,
                )

                # 2. Nonfinite --timeout via CLI stops cleanly with INVALID_TIMEOUT.
                for bad_t in ("nan", "inf", "-inf"):
                    with self.subTest(timeout=bad_t):
                        t_out = io.StringIO()
                        t_err = io.StringIO()
                        with (
                            contextlib.redirect_stdout(t_out),
                            contextlib.redirect_stderr(t_err),
                        ):
                            rc_t = main(
                                [
                                    "probe",
                                    "--usb",
                                    f"--timeout={bad_t}",
                                    "--adb-bin",
                                    str(adb_bin),
                                    "--format",
                                    "json",
                                ]
                            )
                        self.assertEqual(rc_t, 2)
                        t_json = json.loads(t_out.getvalue())
                        self.assertEqual(t_json["stop_code"], "INVALID_TIMEOUT")

                # 3. Remote ADB_SERVER_SOCKET override stops before invoking mock adb.
                if log_file.exists():
                    log_file.unlink()
                os.environ["ADB_SERVER_SOCKET"] = "tcp:10.20.30.40:5037"
                rem_out = io.StringIO()
                with contextlib.redirect_stdout(rem_out):
                    rc_rem = main(
                        [
                            "probe",
                            "--usb",
                            "--adb-bin",
                            str(adb_bin),
                            "--format",
                            "json",
                        ]
                    )
                self.assertEqual(rc_rem, 2)
                rem_text = rem_out.getvalue()
                self.assertEqual(
                    json.loads(rem_text)["stop_code"], "REMOTE_ADB_SERVER_OVERRIDE"
                )
                self.assertNotIn("10.20.30.40", rem_text)
                self.assertFalse(log_file.exists())
                os.environ.pop("ADB_SERVER_SOCKET", None)

                # 4. Non-target device via CLI omits raw unknown product strings in stop JSON.
                nontarget = {
                    "serial": "SECRETCLIOTHER01",
                    "state": "device",
                    "props": {
                        "ro.product.manufacturer": "UnknownVendorZ",
                        "ro.product.model": "SecretModelZ",
                        "ro.product.device": "SecretBoardZ",
                        "ro.product.cpu.abi": "arm64-v8a",
                    },
                }
                state_file.write_text(
                    json.dumps({"devices": [nontarget]}), encoding="utf-8"
                )
                nt_out = io.StringIO()
                with contextlib.redirect_stdout(nt_out):
                    rc_nt = main(
                        [
                            "probe",
                            "--usb",
                            "--adb-bin",
                            str(adb_bin),
                            "--format",
                            "json",
                        ]
                    )
                self.assertEqual(rc_nt, 2)
                nt_text = nt_out.getvalue()
                self.assertEqual(
                    json.loads(nt_text)["stop_code"], "IDENTITY_STOP_NON_PICO_DEVICE"
                )
                for secret in (
                    "SECRETCLIOTHER01",
                    "UnknownVendorZ",
                    "SecretModelZ",
                    "SecretBoardZ",
                ):
                    self.assertNotIn(secret, nt_text)
            finally:
                for k, v in saved.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v

        # 5. Reconciled compatibility matrix cites pinned phoenix/7.2 commit and community internals docs.
        matrix_out = io.StringIO()
        with contextlib.redirect_stdout(matrix_out):
            rc_m = main(["matrix", "--format", "json"])
        self.assertEqual(rc_m, 0)
        matrix_blob = matrix_out.getvalue()
        self.assertIn("dc26a086d9744a3fbc6f0adedd0927ea4422a67f", matrix_blob)
        self.assertIn(
            "docs.overpressure.org/phoenix/docs/internals/kernel/", matrix_blob
        )
        self.assertIn(
            "docs.overpressure.org/phoenix/docs/internals/audio/", matrix_blob
        )
        self.assertIn(
            "docs.overpressure.org/phoenix/docs/internals/network/", matrix_blob
        )
        self.assertIn(
            "docs.overpressure.org/phoenix/docs/internals/userspace/", matrix_blob
        )
        self.assertIn("A8110", matrix_blob)


if __name__ == "__main__":
    unittest.main()
