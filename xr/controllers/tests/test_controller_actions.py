# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Discoverable offline unittest suite for PICO 4 OpenXR controller actions."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import copy
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import types
import unittest
from unittest import mock

import frico_xr_controllers.verifier as verifier_mod

from frico_xr_controllers.verifier import (
    CONTROLLERS_DIR,
    DEFAULT_OPENXR_INCLUDE_DIR,
    DEFAULT_SRC_PATH,
    EXPECTED_PICO4_PROFILE,
    EXPECTED_SIMULATED_FALLBACK_PROFILE,
    ControllerActionsError,
    compile_controller_actions_client,
    controller_actions_contract,
    evaluate_controller_actions_outcome,
    main as cli_main,
    run_controller_actions_diagnostic,
)

HAS_OXR_HDRS = (DEFAULT_OPENXR_INCLUDE_DIR / "openxr.h").is_file()
HAS_HOST_CC = bool(os.environ.get("CC") or shutil.which("gcc") or shutil.which("clang"))
HAS_ZIG = bool(shutil.which("zig"))


def _bool_act(active: bool) -> dict:
    return {
        "queried": True,
        "result": "XR_SUCCESS",
        "is_active": active,
        "current_state": False,
        "changed_since_last_sync": False,
    }


def _float_act(active: bool) -> dict:
    return {
        "queried": True,
        "result": "XR_SUCCESS",
        "is_active": active,
        "value_finite": True,
        "value_in_unit_range": True,
        "changed_since_last_sync": False,
    }


def _pose_act(active: bool) -> dict:
    return {
        "state_queried": True,
        "state_result": "XR_SUCCESS",
        "is_active": active,
        "space_created": True,
        "space_create_result": "XR_SUCCESS",
        "located": True,
        "locate_result": "XR_SUCCESS",
        "orientation_valid": active,
        "position_valid": active,
        "orientation_tracked": active,
        "position_tracked": active,
        "pose_math_valid": active,
    }


def _hand_report(*, profile: str | None, fallback_active: bool) -> dict:
    return {
        "profile_queried": True,
        "profile_result": "XR_SUCCESS",
        "current_interaction_profile": profile,
        "primary_button": _bool_act(False),
        "secondary_button": _bool_act(False),
        "menu_button": _bool_act(fallback_active),
        "trigger_click": _bool_act(False),
        "trigger_value": _float_act(fallback_active),
        "grip_pose": _pose_act(fallback_active),
        "aim_pose": _pose_act(fallback_active),
    }


def _sample_report(case_name: str) -> dict:
    base = {
        "tool": "frico-xr-controller-actions",
        "mode": "pico4-only",
        "overall_ok": True,
        "error_detail": None,
        "emulation_boundaries": {
            "runtime_classification": "monado_openxr",
            "runtime_version": "25.1.0",
            "system_classification": "simulated_monado_hmd",
            "simulated_hmd_system": True,
            "allow_simulated_fallback_profile": False,
            "controller_input_classification": "accepted_bindings_no_active_controllers",
            "physical_pico4_controllers_verified": False,
            "haptics_invoked": False,
            "raw_pose_values_omitted": True,
            "identifiers_and_paths_omitted": True,
        },
        "loader_ok": True,
        "enumerate_extensions_result": "XR_SUCCESS",
        "extension_count": 46,
        "extensions_advertised": {
            "XR_MND_headless": True,
            "XR_KHR_convert_timespec_time": True,
            "XR_BD_controller_interaction": True,
        },
        "create_instance_result": "XR_SUCCESS",
        "negotiated_api_version": "1.0",
        "get_system_result": "XR_SUCCESS",
        "get_system_properties_result": "XR_SUCCESS",
        "bindings": {
            "target_profile": EXPECTED_PICO4_PROFILE,
            "pico4_profile_suggest_result": "XR_SUCCESS",
            "pico4_profile_bindings_accepted": True,
            "simulated_fallback_profile": None,
            "simulated_fallback_suggest_result": None,
        },
        "session": {
            "create_session_result": "XR_SUCCESS",
            "attach_action_sets_result": "XR_SUCCESS",
            "saw_ready": True,
            "begin_session_result": "XR_SUCCESS",
            "saw_focused": True,
            "saw_interaction_profile_changed": False,
            "final_state": "FOCUSED",
            "sync_actions_result": "XR_SUCCESS",
            "end_session_result": "XR_SUCCESS",
        },
        "hands": {
            "left": _hand_report(profile=None, fallback_active=False),
            "right": _hand_report(profile=None, fallback_active=False),
        },
        "unbound_control_action": _bool_act(False),
        "negative_profile_checks": {
            "pico4_without_bd_extension_result": None,
            "unknown_profile_result": None,
            "wrong_hand_component_result": None,
            "wrong_profile_component_result": None,
        },
        "negative_sequence_checks": {
            "sync_before_attach_result": None,
            "get_profile_before_attach_result": None,
            "get_state_before_attach_result": None,
            "attach_duplicate_result": None,
            "suggest_after_attach_result": None,
            "sync_unfocused_result": None,
            "unfocused_action_inactive": False,
            "get_bool_on_float_result": None,
            "sync_unattached_action_set_result": None,
        },
    }

    if case_name == "pico4_profile_only":
        return base
    if case_name == "pico4_with_simulated_wmr_control":
        rep = copy.deepcopy(base)
        rep["mode"] = "pico4-simulated-fallback"
        rep["emulation_boundaries"]["allow_simulated_fallback_profile"] = True
        rep["emulation_boundaries"]["controller_input_classification"] = "emulated_simulated_fallback_active"
        rep["bindings"]["simulated_fallback_profile"] = EXPECTED_SIMULATED_FALLBACK_PROFILE
        rep["bindings"]["simulated_fallback_suggest_result"] = "XR_SUCCESS"
        rep["session"]["saw_interaction_profile_changed"] = True
        rep["hands"]["left"] = _hand_report(profile=EXPECTED_SIMULATED_FALLBACK_PROFILE, fallback_active=True)
        rep["hands"]["right"] = _hand_report(profile=EXPECTED_SIMULATED_FALLBACK_PROFILE, fallback_active=True)
        return rep
    if case_name == "negative_missing_bd_extension":
        rep = copy.deepcopy(base)
        rep["mode"] = "negative-no-bd-ext"
        rep["negative_profile_checks"]["pico4_without_bd_extension_result"] = "XR_ERROR_PATH_UNSUPPORTED"
        return rep
    if case_name == "negative_wrong_profile_or_component":
        rep = copy.deepcopy(base)
        rep["mode"] = "negative-profiles"
        rep["negative_profile_checks"] = {
            "pico4_without_bd_extension_result": None,
            "unknown_profile_result": "XR_ERROR_PATH_UNSUPPORTED",
            "wrong_hand_component_result": "XR_ERROR_PATH_UNSUPPORTED",
            "wrong_profile_component_result": "XR_ERROR_PATH_UNSUPPORTED",
        }
        return rep
    if case_name == "negative_unfocused_and_invalid_sequences":
        rep = copy.deepcopy(base)
        rep["mode"] = "negative-sequences"
        rep["negative_sequence_checks"] = {
            "sync_before_attach_result": "XR_ERROR_ACTIONSET_NOT_ATTACHED",
            "get_profile_before_attach_result": "XR_ERROR_ACTIONSET_NOT_ATTACHED",
            "get_state_before_attach_result": "XR_ERROR_ACTIONSET_NOT_ATTACHED",
            "attach_duplicate_result": "XR_ERROR_ACTIONSETS_ALREADY_ATTACHED",
            "suggest_after_attach_result": "XR_ERROR_ACTIONSETS_ALREADY_ATTACHED",
            "sync_unfocused_result": "XR_SESSION_NOT_FOCUSED",
            "unfocused_action_inactive": True,
            "get_bool_on_float_result": "XR_ERROR_ACTION_TYPE_MISMATCH",
            "sync_unattached_action_set_result": "XR_ERROR_ACTIONSET_NOT_ATTACHED",
        }
        return rep
    if case_name == "negative_no_service":
        rep = copy.deepcopy(base)
        rep["overall_ok"] = False
        rep["error_detail"] = "create_instance_failed"
        rep["create_instance_result"] = "XR_ERROR_RUNTIME_FAILURE"
        rep["bindings"]["pico4_profile_bindings_accepted"] = False
        rep["session"]["create_session_result"] = None
        rep["session"]["sync_actions_result"] = None
        return rep
    raise ValueError(case_name)


class ControllerActionsOfflineTests(unittest.TestCase):
    def test_contract_and_cli_contract_command(self) -> None:
        contract = controller_actions_contract()
        self.assertEqual(contract["target_profile"], EXPECTED_PICO4_PROFILE)
        self.assertFalse(contract["simulation_limits"]["simulated_pico4_controller_available"])
        self.assertFalse(contract["simulation_limits"]["physical_pico4_controllers_verified"])
        self.assertFalse(contract["privacy_and_safety"]["haptics_invoked"])
        self.assertTrue(contract["privacy_and_safety"]["raw_pose_values_omitted"])
        self.assertFalse(contract["privacy_and_safety"]["service_logs_retained"])

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["contract"])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed["component"], "frico-xr-controller-actions")

    def test_evaluator_accepts_all_valid_cases(self) -> None:
        for name, expected_rc, sock in (
            ("pico4_profile_only", 0, True),
            ("pico4_with_simulated_wmr_control", 0, True),
            ("negative_missing_bd_extension", 0, True),
            ("negative_wrong_profile_or_component", 0, True),
            ("negative_unfocused_and_invalid_sequences", 0, True),
            ("negative_no_service", 1, False),
        ):
            ok, errs, _ = evaluate_controller_actions_outcome(
                name, expected_rc, _sample_report(name), socket_ready=sock
            )
            self.assertTrue(ok, f"{name} unexpectedly failed: {errs}")

    def test_evaluator_rejects_fabricated_physical_claims_and_privacy_leaks(self) -> None:
        rep = _sample_report("pico4_profile_only")
        rep["emulation_boundaries"]["physical_pico4_controllers_verified"] = True
        ok, errs, _ = evaluate_controller_actions_outcome("pico4_profile_only", 0, rep)
        self.assertFalse(ok)
        self.assertTrue(any("physical_pico4_controllers_verified" in e for e in errs))

        rep_hap = _sample_report("pico4_profile_only")
        rep_hap["emulation_boundaries"]["haptics_invoked"] = True
        ok, errs, _ = evaluate_controller_actions_outcome("pico4_profile_only", 0, rep_hap)
        self.assertFalse(ok)
        self.assertTrue(any("haptics_invoked" in e for e in errs))

        rep_leak = _sample_report("pico4_profile_only")
        rep_leak["emulation_boundaries"]["system_classification"] = "Monado: Simulated HMD"
        ok, errs, summ = evaluate_controller_actions_outcome("pico4_profile_only", 0, rep_leak)
        self.assertFalse(ok)
        self.assertTrue(summ["report_redacted"])
        self.assertTrue(any("forbidden raw or private token" in e for e in errs))
        # Never echo the forbidden token into errors or summary!
        self.assertNotIn("Monado: Simulated HMD", json.dumps({"errs": errs, "summ": summ}))

        secret_token = "/tmp/example/synthetic-private-input-path-for-frico"
        rep_path_leak = _sample_report("pico4_profile_only")
        rep_path_leak["hands"]["left"]["current_interaction_profile"] = secret_token
        ok, errs, summ = evaluate_controller_actions_outcome(
            "pico4_profile_only", 0, rep_path_leak, extra_forbidden=(secret_token,)
        )
        self.assertFalse(ok)
        self.assertTrue(summ["report_redacted"])
        self.assertIsNone(summ["left_active_profile"])
        self.assertNotIn(secret_token, json.dumps({"errs": errs, "summ": summ}))

        rep_unbound = _sample_report("pico4_with_simulated_wmr_control")
        rep_unbound["unbound_control_action"]["is_active"] = True
        ok, errs, _ = evaluate_controller_actions_outcome("pico4_with_simulated_wmr_control", 0, rep_unbound)
        self.assertFalse(ok)
        self.assertTrue(any("unbound_control_action" in e for e in errs))

        rep_bad_neg = _sample_report("negative_unfocused_and_invalid_sequences")
        rep_bad_neg["negative_sequence_checks"]["sync_unfocused_result"] = "XR_SUCCESS"
        ok, errs, _ = evaluate_controller_actions_outcome(
            "negative_unfocused_and_invalid_sequences", 0, rep_bad_neg
        )
        self.assertFalse(ok)
        self.assertTrue(any("sync_unfocused_result" in e for e in errs))

    def test_positive_evaluator_tight_binding_identity_and_lifecycle_checks(self) -> None:
        # Both positive cases must reject wrong target_profile, failed suggest_result,
        # bad attach_action_sets_result, wrong runtime/system identity, or unresolved profile.
        for case_name in ("pico4_profile_only", "pico4_with_simulated_wmr_control"):
            mutations = [
                ("target_profile", lambda r: r["bindings"].__setitem__("target_profile", "/interaction_profiles/khr/simple_controller")),
                ("pico4_suggest_result", lambda r: r["bindings"].__setitem__("pico4_profile_suggest_result", "XR_ERROR_PATH_UNSUPPORTED")),
                ("attach_result", lambda r: r["session"].__setitem__("attach_action_sets_result", "XR_ERROR_RUNTIME_FAILURE")),
                ("runtime_class", lambda r: r["emulation_boundaries"].__setitem__("runtime_classification", "other_runtime")),
                ("system_class", lambda r: r["emulation_boundaries"].__setitem__("system_classification", "other_or_unknown")),
                ("begin_result", lambda r: r["session"].__setitem__("begin_session_result", "XR_ERROR_SESSION_NOT_READY")),
                ("final_state", lambda r: r["session"].__setitem__("final_state", "SYNCHRONIZED")),
                ("unresolved_profile", lambda r: r["hands"]["left"].__setitem__("current_interaction_profile", "unresolved_non_null_profile")),
            ]
            for label, mutate in mutations:
                rep = _sample_report(case_name)
                mutate(rep)
                ok, errs, _ = evaluate_controller_actions_outcome(case_name, 0, rep)
                self.assertFalse(ok, f"{case_name} unexpectedly accepted mutation {label}: {errs}")

        # pico4_profile_only must reject fallback opt-in or fallback profile set
        rep_fb_flag = _sample_report("pico4_profile_only")
        rep_fb_flag["emulation_boundaries"]["allow_simulated_fallback_profile"] = True
        ok, _, _ = evaluate_controller_actions_outcome("pico4_profile_only", 0, rep_fb_flag)
        self.assertFalse(ok)

        rep_fb_prof = _sample_report("pico4_profile_only")
        rep_fb_prof["bindings"]["simulated_fallback_profile"] = EXPECTED_SIMULATED_FALLBACK_PROFILE
        ok, _, _ = evaluate_controller_actions_outcome("pico4_profile_only", 0, rep_fb_prof)
        self.assertFalse(ok)

        # WMR case must reject wrong simulated_fallback_profile
        rep_wmr_wrong = _sample_report("pico4_with_simulated_wmr_control")
        rep_wmr_wrong["bindings"]["simulated_fallback_profile"] = "/interaction_profiles/khr/simple_controller"
        ok, _, _ = evaluate_controller_actions_outcome("pico4_with_simulated_wmr_control", 0, rep_wmr_wrong)
        self.assertFalse(ok)

    def test_cli_and_diagnostic_never_echo_private_paths_or_unsafe_reports(self) -> None:
        private_absent = "/tmp/example/synthetic-private-input-path-for-frico"
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with redirect_stdout(out_buf), redirect_stderr(err_buf):
            rc = cli_main(["run", "--inputs-dir", private_absent])
        self.assertEqual(rc, 2)
        self.assertEqual(err_buf.getvalue(), "")
        parsed = json.loads(out_buf.getvalue())
        self.assertFalse(parsed["passed"])
        self.assertEqual(parsed["status"], "error")
        self.assertIn("inputs_dir", parsed["error"])
        self.assertNotIn(private_absent, out_buf.getvalue())
        self.assertNotIn("synthetic-private-input-path", out_buf.getvalue())

        with tempfile.TemporaryDirectory(prefix="frico-ctrl-cli-priv-") as td:
            tmp = Path(td)
            real_in = tmp / "real-private-inputs-999"
            real_in.mkdir()
            secret_work = tmp / "absent-private-work-888"

            # Absent --work-dir must not leak work_dir path on CLI stdout
            out_buf = io.StringIO()
            with redirect_stdout(out_buf):
                rc_w = cli_main(["run", "--inputs-dir", str(real_in), "--work-dir", str(secret_work)])
            self.assertEqual(rc_w, 2)
            self.assertNotIn(str(secret_work), out_buf.getvalue())
            self.assertNotIn("absent-private-work-888", out_buf.getvalue())

            # Inherited helper exception carrying a private path must be sanitized at CLI boundary
            fake_client = types.SimpleNamespace(_collect_host_qemu_emu_binds=lambda: ("/lib/ld.so", []))
            fake_svc = types.SimpleNamespace(
                resolve_service_closure_pins=lambda repo_root: {"icd_manifest_path": "/usr/share/vulkan/icd.d/lvp.json"},
                verify_and_stage_service_inputs=lambda *a, **k: (_ for _ in ()).throw(
                    RuntimeError(f"missing archive at {real_in}/secret.pkg.tar.zst")
                ),
            )
            fake_bin = tmp / "fake_arm64_bin"
            fake_bin.write_bytes(b"\x7fELF" + bytes([2]) + bytes(13) + (183).to_bytes(2, "little"))
            with (
                mock.patch.object(verifier_mod, "_load_service_and_client_diag", return_value=(fake_svc, fake_client)),
                mock.patch.object(verifier_mod, "compile_controller_actions_client", return_value=fake_bin),
            ):
                out_buf = io.StringIO()
                with redirect_stdout(out_buf):
                    rc_stg = cli_main(["run", "--inputs-dir", str(real_in), "--work-dir", str(tmp)])
            self.assertEqual(rc_stg, 2)
            parsed_stg = json.loads(out_buf.getvalue())
            self.assertEqual(parsed_stg["error"], "inputs verification or staging failed")
            self.assertNotIn("real-private-inputs-999", out_buf.getvalue())
            self.assertNotIn("secret.pkg.tar.zst", out_buf.getvalue())

            # Timeout in helper must produce clean path-free CLI JSON error
            def _stage_ok(in_dir, base_root, icd_root, **kw):
                (base_root / "usr").mkdir(parents=True, exist_ok=True)
                (icd_root / "usr").mkdir(parents=True, exist_ok=True)
                return {"verified_package_count": 51}

            fake_svc_to = types.SimpleNamespace(
                resolve_service_closure_pins=lambda repo_root: {"icd_manifest_path": "/usr/share/vulkan/icd.d/lvp.json"},
                verify_and_stage_service_inputs=_stage_ok,
                _build_hardlinked_usr_with_icd=lambda a, b, dst: dst.mkdir(parents=True, exist_ok=True),
                _compile_sandbox_supervisor=lambda p: p.write_bytes(b""),
                _run_service_case_in_bwrap=lambda **kw: (_ for _ in ()).throw(
                    subprocess.TimeoutExpired(cmd=["bwrap", str(real_in)], timeout=45)
                ),
            )
            with (
                mock.patch.object(verifier_mod, "_load_service_and_client_diag", return_value=(fake_svc_to, fake_client)),
                mock.patch.object(verifier_mod, "compile_controller_actions_client", return_value=fake_bin),
            ):
                out_buf = io.StringIO()
                with redirect_stdout(out_buf):
                    rc_to = cli_main(["run", "--inputs-dir", str(real_in), "--work-dir", str(tmp)])
            self.assertEqual(rc_to, 2)
            parsed_to = json.loads(out_buf.getvalue())
            self.assertIn("timed out", parsed_to["error"])
            self.assertNotIn("real-private-inputs-999", out_buf.getvalue())

            # Unsafe client report leaking private path or raw name must be rejected AND omitted from serialized CLI output
            unsafe_rep = _sample_report("pico4_profile_only")
            unsafe_rep["hands"]["left"]["current_interaction_profile"] = f"{real_in}/leaked-name"
            unsafe_rep["emulation_boundaries"]["system_classification"] = "Monado: Simulated HMD"

            def _run_case_leaky(**kw):
                mode = kw["client_argv"][2]
                if mode == "pico4-only":
                    return {
                        "client_rc": 0,
                        "client_stdout": json.dumps(unsafe_rep),
                        "socket_ready": True,
                        "service_rc": 0,
                        "supervisor_rc": 0,
                        "client_timed_out": False,
                    }
                mapping = {
                    "pico4-simulated-fallback": "pico4_with_simulated_wmr_control",
                    "negative-no-bd-ext": "negative_missing_bd_extension",
                    "negative-profiles": "negative_wrong_profile_or_component",
                    "negative-sequences": "negative_unfocused_and_invalid_sequences",
                }
                return {
                    "client_rc": 0,
                    "client_stdout": json.dumps(_sample_report(mapping[mode])),
                    "socket_ready": True,
                    "service_rc": 0,
                    "supervisor_rc": 0,
                    "client_timed_out": False,
                }

            fake_svc_leak = types.SimpleNamespace(
                resolve_service_closure_pins=lambda repo_root: {"icd_manifest_path": "/usr/share/vulkan/icd.d/lvp.json"},
                verify_and_stage_service_inputs=_stage_ok,
                _build_hardlinked_usr_with_icd=lambda a, b, dst: dst.mkdir(parents=True, exist_ok=True),
                _compile_sandbox_supervisor=lambda p: p.write_bytes(b""),
                _run_service_case_in_bwrap=_run_case_leaky,
            )
            with (
                mock.patch.object(verifier_mod, "_load_service_and_client_diag", return_value=(fake_svc_leak, fake_client)),
                mock.patch.object(verifier_mod, "compile_controller_actions_client", return_value=fake_bin),
                mock.patch.object(
                    verifier_mod,
                    "_run_no_service_client_in_bwrap",
                    return_value=(1, json.dumps(_sample_report("negative_no_service"))),
                ),
            ):
                out_buf = io.StringIO()
                with redirect_stdout(out_buf):
                    rc_leak = cli_main(["run", "--inputs-dir", str(real_in), "--work-dir", str(tmp)])
            self.assertEqual(rc_leak, 1)
            serialized = out_buf.getvalue()
            parsed_leak = json.loads(serialized)
            self.assertFalse(parsed_leak["passed"])
            p4_case = parsed_leak["cases"]["pico4_profile_only"]
            self.assertFalse(p4_case["passed"])
            self.assertTrue(p4_case["report_omitted_due_to_privacy"])
            self.assertIsNone(p4_case["report"])
            self.assertIsNone(p4_case["left_active_profile"])
            self.assertNotIn("real-private-inputs-999", serialized)
            self.assertNotIn("leaked-name", serialized)
            self.assertNotIn("Monado: Simulated HMD", serialized)

    def test_run_rejects_missing_or_symlinked_inputs_dir(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-ctrl-test-") as td:
            tmp = Path(td)
            with self.assertRaises(ControllerActionsError) as cm1:
                run_controller_actions_diagnostic(tmp / "nonexistent-priv-1")
            self.assertNotIn("nonexistent-priv-1", str(cm1.exception))
            real_dir = tmp / "real"
            real_dir.mkdir()
            link_dir = tmp / "link-priv-2"
            link_dir.symlink_to(real_dir)
            with self.assertRaises(ControllerActionsError) as cm2:
                run_controller_actions_diagnostic(link_dir)
            self.assertNotIn("link-priv-2", str(cm2.exception))

    @unittest.skipUnless(HAS_OXR_HDRS and HAS_HOST_CC, "Requires host C compiler and OpenXR headers")
    def test_c_classification_and_pose_math_unit_harness(self) -> None:
        logic_src = CONTROLLERS_DIR / "tests" / "test_controller_actions_logic.c"
        with tempfile.TemporaryDirectory(prefix="frico-ctrl-logic-") as td:
            tmp = Path(td)
            logic_bin = compile_controller_actions_client(
                tmp / "test-controller-actions-logic",
                src_path=logic_src,
                work_dir=tmp,
                arch="host",
            )
            proc = subprocess.run([str(logic_bin)], capture_output=True, text=True, timeout=15)
            self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout!r} stderr={proc.stderr!r}")
            self.assertIn("PASS: all frico_xr_controller_actions C classification", proc.stdout)

    @unittest.skipUnless(HAS_OXR_HDRS and HAS_HOST_CC, "Requires host C compiler and OpenXR headers")
    def test_host_binary_enforces_optin_and_fails_closed_without_runtime(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-ctrl-host-") as td:
            tmp = Path(td)
            host_bin = compile_controller_actions_client(
                tmp / "frico-xr-controller-actions",
                src_path=DEFAULT_SRC_PATH,
                work_dir=tmp,
                arch="host",
            )

            # 1. Refuses simulated fallback profile without explicit opt-in flag
            p_opt = subprocess.run(
                [str(host_bin), "--mode", "pico4-simulated-fallback"],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(p_opt.returncode, 2)
            self.assertIn("--allow-simulated-fallback-profile", p_opt.stderr)

            # 2. Missing loader fails closed and omits --loader path
            bad_loader = "/nonexistent/secret-dir/libopenxr_loader.so.1"
            p_ld = subprocess.run(
                [str(host_bin), "--loader", bad_loader],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(p_ld.returncode, 1)
            rep_ld = json.loads(p_ld.stdout)
            self.assertFalse(rep_ld["loader_ok"])
            self.assertFalse(rep_ld["overall_ok"])
            self.assertNotIn(bad_loader, p_ld.stdout)

            # 3. Missing XR_RUNTIME_JSON fails closed with real host libopenxr_loader.so
            iso_env = {
                "PATH": "/usr/bin:/bin",
                "HOME": str(tmp / "home"),
                "XDG_CONFIG_HOME": str(tmp / "cfg"),
                "XDG_CONFIG_DIRS": str(tmp / "cfg"),
                "XDG_DATA_HOME": str(tmp / "data"),
                "XDG_DATA_DIRS": str(tmp / "data"),
                "XR_API_LAYER_PATH": str(tmp / "layers"),
                "XR_RUNTIME_JSON": str(tmp / "missing_runtime.json"),
            }
            for k in ("HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XR_API_LAYER_PATH"):
                Path(iso_env[k]).mkdir(parents=True, exist_ok=True)
            p_rt = subprocess.run(
                [str(host_bin), "--mode", "pico4-only"],
                env=iso_env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(p_rt.returncode, 1)
            rep_rt = json.loads(p_rt.stdout)
            self.assertFalse(rep_rt["overall_ok"])
            self.assertFalse(rep_rt["bindings"]["pico4_profile_bindings_accepted"])
            self.assertNotIn(str(tmp), p_rt.stdout)

    @unittest.skipUnless(HAS_OXR_HDRS and HAS_ZIG, "Requires zig and OpenXR headers")
    def test_arm64_cross_compile_produces_elf64_aarch64(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-ctrl-arm64-") as td:
            tmp = Path(td)
            arm_bin = compile_controller_actions_client(
                tmp / "frico-xr-controller-actions-aarch64",
                src_path=DEFAULT_SRC_PATH,
                work_dir=tmp,
                arch="aarch64",
            )
            raw = arm_bin.read_bytes()
            self.assertEqual(raw[:4], b"\x7fELF")
            self.assertEqual(raw[4], 2)
            self.assertEqual(int.from_bytes(raw[18:20], "little"), 183)


if __name__ == "__main__":
    unittest.main()
