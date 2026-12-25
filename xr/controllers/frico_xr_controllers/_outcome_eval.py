# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Outcome validation and privacy invariants for PICO 4 OpenXR controller actions."""

from __future__ import annotations

import json
import re
from typing import cast

JsonObject = dict[str, object]

EXPECTED_PICO4_PROFILE = "/interaction_profiles/bytedance/pico4_controller"
EXPECTED_SIMULATED_FALLBACK_PROFILE = (
    "/interaction_profiles/microsoft/motion_controller"
)
EXPECTED_SIMPLE_PROFILE = "/interaction_profiles/khr/simple_controller"

FORBIDDEN_REPORT_TOKENS: tuple[str, ...] = (
    "Monado(XRT)",
    "Monado: Simulated HMD",
    "Monado: PICO 4",
    '"vendor_id"',
    '"system_id"',
    '"position":',
    '"orientation":',
    '"serial"',
)

_XR_RESULT_RE = re.compile(r"^XR_[A-Z0-9_]{1,60}$")
_ALLOWED_PROFILES: frozenset[str] = frozenset(
    {
        EXPECTED_PICO4_PROFILE,
        EXPECTED_SIMULATED_FALLBACK_PROFILE,
        EXPECTED_SIMPLE_PROFILE,
        "other_interaction_profile",
        "unresolved_non_null_profile",
    }
)
_ALLOWED_CLASSIFICATIONS: frozenset[str] = frozenset(
    {
        "pipeline_incomplete",
        "accepted_bindings_no_active_controllers",
        "accepted_bindings_profile_reported_no_active_inputs",
        "emulated_simulated_fallback_active",
        "emulated_simulated_pico4_profile_active",
        "pico4_profile_active_non_simulated",
        "other_or_partial_profile_active",
    }
)


def _object(value: object) -> JsonObject | None:
    # JSON object keys are strings; values remain untrusted until validated.
    return cast(JsonObject, value) if isinstance(value, dict) else None


def _safe_xr_token(value: object) -> str:
    if isinstance(value, str) and _XR_RESULT_RE.match(value):
        return value
    return "<redacted>"


def _check_privacy_invariants(
    case_name: str,
    report: JsonObject,
    errors: list[str],
    *,
    extra_forbidden: tuple[str, ...] = (),
) -> bool:
    """Validate report privacy invariants without ever echoing forbidden tokens."""
    privacy_ok = True
    raw = json.dumps(report, sort_keys=True)
    for token in (*FORBIDDEN_REPORT_TOKENS, *extra_forbidden):
        if token and token in raw:
            privacy_ok = False
            errors.append(
                f"{case_name}: forbidden raw or private token detected in report"
            )
            break

    bounds = _object(report.get("emulation_boundaries"))
    if bounds is None:
        errors.append(f"{case_name}: missing emulation_boundaries object")
        return False
    if bounds.get("physical_pico4_controllers_verified") is not False:
        privacy_ok = False
        errors.append(f"{case_name}: physical_pico4_controllers_verified must be false")
    if bounds.get("haptics_invoked") is not False:
        privacy_ok = False
        errors.append(f"{case_name}: haptics_invoked must be false")
    if bounds.get("raw_pose_values_omitted") is not True:
        privacy_ok = False
        errors.append(f"{case_name}: raw_pose_values_omitted must be true")
    if bounds.get("identifiers_and_paths_omitted") is not True:
        privacy_ok = False
        errors.append(f"{case_name}: identifiers_and_paths_omitted must be true")
    return privacy_ok


def _check_bool_action(
    case_name: str,
    label: str,
    value: object,
    *,
    expect_active: bool,
    errors: list[str],
) -> None:
    action = _object(value)
    if action is None:
        errors.append(f"{case_name}: missing {label} report")
        return
    if action.get("queried") is not True or action.get("result") != "XR_SUCCESS":
        errors.append(
            f"{case_name}: {label} query failed ({_safe_xr_token(action.get('result'))})"
        )
    if action.get("is_active") is not expect_active:
        errors.append(f"{case_name}: {label} expected is_active={expect_active}")


def _check_float_action(
    case_name: str,
    label: str,
    value: object,
    *,
    expect_active: bool,
    errors: list[str],
) -> None:
    action = _object(value)
    if action is None:
        errors.append(f"{case_name}: missing {label} report")
        return
    if action.get("queried") is not True or action.get("result") != "XR_SUCCESS":
        errors.append(
            f"{case_name}: {label} query failed ({_safe_xr_token(action.get('result'))})"
        )
    if action.get("is_active") is not expect_active:
        errors.append(f"{case_name}: {label} expected is_active={expect_active}")
    if (
        action.get("value_finite") is not True
        or action.get("value_in_unit_range") is not True
    ):
        errors.append(f"{case_name}: {label} float range/finite check failed")


def _check_pose_action(
    case_name: str,
    label: str,
    value: object,
    *,
    expect_active: bool,
    errors: list[str],
) -> None:
    action = _object(value)
    if action is None:
        errors.append(f"{case_name}: missing {label} report")
        return
    if (
        action.get("state_queried") is not True
        or action.get("state_result") != "XR_SUCCESS"
    ):
        errors.append(
            f"{case_name}: {label} state query failed ({_safe_xr_token(action.get('state_result'))})"
        )
    if action.get("is_active") is not expect_active:
        errors.append(f"{case_name}: {label} expected is_active={expect_active}")
    if action.get("space_created") is not True or action.get("located") is not True:
        errors.append(f"{case_name}: {label} action space create/locate incomplete")
    if action.get("locate_result") != "XR_SUCCESS":
        errors.append(
            f"{case_name}: {label} locate failed ({_safe_xr_token(action.get('locate_result'))})"
        )
    if expect_active:
        for flag in (
            "orientation_valid",
            "position_valid",
            "orientation_tracked",
            "position_tracked",
            "pose_math_valid",
        ):
            if action.get(flag) is not True:
                errors.append(f"{case_name}: {label} expected {flag}=True when active")
    else:
        if (
            action.get("orientation_valid") is not False
            or action.get("position_valid") is not False
        ):
            errors.append(
                f"{case_name}: {label} expected invalid pose flags when inactive"
            )


def _check_positive_common(
    case_name: str,
    client_rc: int,
    report: JsonObject,
    *,
    socket_ready: bool,
    expect_fallback: bool,
    errors: list[str],
) -> None:
    """Shared strict checks for both positive controller action pipeline cases."""
    bounds = _object(report.get("emulation_boundaries"))
    bindings = _object(report.get("bindings"))
    session = _object(report.get("session"))
    if bounds is None or bindings is None or session is None:
        errors.append(
            f"{case_name}: missing emulation_boundaries, bindings, or session section"
        )
        return

    if not socket_ready:
        errors.append(f"{case_name}: monado-service socket not ready")
    if (
        client_rc != 0
        or report.get("overall_ok") is not True
        or report.get("error_detail") is not None
    ):
        errors.append(f"{case_name}: expected rc=0 overall_ok=True error_detail=None")

    expected_mode = "pico4-simulated-fallback" if expect_fallback else "pico4-only"
    if report.get("mode") != expected_mode:
        errors.append(f"{case_name}: expected mode={expected_mode}")

    if report.get("loader_ok") is not True:
        errors.append(f"{case_name}: expected loader_ok=True")
    for key in (
        "enumerate_extensions_result",
        "create_instance_result",
        "get_system_result",
        "get_system_properties_result",
    ):
        if report.get(key) != "XR_SUCCESS":
            errors.append(
                f"{case_name}: {key} failed ({_safe_xr_token(report.get(key))})"
            )

    # Runtime & simulated HMD identity checks
    if bounds.get("runtime_classification") != "monado_openxr":
        errors.append(f"{case_name}: expected runtime_classification=monado_openxr")
    if (
        bounds.get("system_classification") != "simulated_monado_hmd"
        or bounds.get("simulated_hmd_system") is not True
    ):
        errors.append(f"{case_name}: expected simulated_monado_hmd in emulation")

    # Target profile & actual suggestion success checks
    if bindings.get("target_profile") != EXPECTED_PICO4_PROFILE:
        errors.append(f"{case_name}: bindings.target_profile mismatch")
    if bindings.get("pico4_profile_suggest_result") != "XR_SUCCESS":
        errors.append(
            f"{case_name}: pico4_profile_suggest_result failed ({_safe_xr_token(bindings.get('pico4_profile_suggest_result'))})"
        )
    if bindings.get("pico4_profile_bindings_accepted") is not True:
        errors.append(f"{case_name}: pico4_controller bindings were not accepted")

    # Fallback opt-in / profile consistency checks
    if expect_fallback:
        if bounds.get("allow_simulated_fallback_profile") is not True:
            errors.append(
                f"{case_name}: expected allow_simulated_fallback_profile=True"
            )
        if (
            bindings.get("simulated_fallback_profile")
            != EXPECTED_SIMULATED_FALLBACK_PROFILE
        ):
            errors.append(f"{case_name}: simulated_fallback_profile mismatch")
        if bindings.get("simulated_fallback_suggest_result") != "XR_SUCCESS":
            errors.append(
                f"{case_name}: simulated_fallback_suggest_result failed ({_safe_xr_token(bindings.get('simulated_fallback_suggest_result'))})"
            )
    else:
        if bounds.get("allow_simulated_fallback_profile") is not False:
            errors.append(
                f"{case_name}: expected allow_simulated_fallback_profile=False"
            )
        if bindings.get("simulated_fallback_profile") is not None:
            errors.append(f"{case_name}: expected simulated_fallback_profile=None")
        if bindings.get("simulated_fallback_suggest_result") is not None:
            errors.append(
                f"{case_name}: expected simulated_fallback_suggest_result=None"
            )

    # Session lifecycle checks (create -> attach -> ready -> begin -> focused -> sync -> end)
    for skey in (
        "create_session_result",
        "attach_action_sets_result",
        "begin_session_result",
        "sync_actions_result",
        "end_session_result",
    ):
        if session.get(skey) != "XR_SUCCESS":
            errors.append(
                f"{case_name}: session.{skey} failed ({_safe_xr_token(session.get(skey))})"
            )
    if session.get("saw_ready") is not True or session.get("saw_focused") is not True:
        errors.append(f"{case_name}: session did not transition READY -> FOCUSED")
    if session.get("final_state") != "FOCUSED":
        errors.append(f"{case_name}: expected session.final_state=FOCUSED")


def evaluate_controller_actions_outcome(
    case_name: str,
    client_rc: int,
    report: JsonObject | None,
    *,
    socket_ready: bool = True,
    extra_forbidden: tuple[str, ...] = (),
) -> tuple[bool, list[str], JsonObject]:
    """Evaluate a single controller action test case strictly (fail closed, privacy-safe)."""
    errors: list[str] = []
    if not isinstance(report, dict):
        return (
            False,
            [f"{case_name}: missing or non-JSON client report (rc={client_rc})"],
            {
                "client_rc": client_rc,
                "overall_ok": None,
                "controller_input_classification": None,
                "pico4_profile_bindings_accepted": None,
                "sync_actions_result": None,
                "left_active_profile": None,
                "right_active_profile": None,
                "report_redacted": True,
            },
        )

    privacy_ok = _check_privacy_invariants(
        case_name, report, errors, extra_forbidden=extra_forbidden
    )

    if report.get("tool") != "frico-xr-controller-actions":
        errors.append(f"{case_name}: unexpected tool identifier")

    bounds = _object(report.get("emulation_boundaries")) or {}
    bindings = _object(report.get("bindings")) or {}
    session = _object(report.get("session")) or {}
    hands = _object(report.get("hands")) or {}

    if case_name == "pico4_profile_only":
        _check_positive_common(
            case_name,
            client_rc,
            report,
            socket_ready=socket_ready,
            expect_fallback=False,
            errors=errors,
        )
        if (
            bounds.get("controller_input_classification")
            != "accepted_bindings_no_active_controllers"
        ):
            errors.append(f"{case_name}: unexpected controller_input_classification")
        for hand_name in ("left", "right"):
            h = _object(hands.get(hand_name))
            if h is None:
                errors.append(f"{case_name}: missing {hand_name} hand report")
                continue
            if (
                h.get("profile_queried") is not True
                or h.get("profile_result") != "XR_SUCCESS"
            ):
                errors.append(f"{case_name}: {hand_name} profile query failed")
            if h.get("current_interaction_profile") is not None:
                errors.append(
                    f"{case_name}: {hand_name} expected null current_interaction_profile"
                )
            for bkey in (
                "primary_button",
                "secondary_button",
                "menu_button",
                "trigger_click",
            ):
                _check_bool_action(
                    case_name,
                    f"{hand_name}.{bkey}",
                    h.get(bkey),
                    expect_active=False,
                    errors=errors,
                )
            _check_float_action(
                case_name,
                f"{hand_name}.trigger_value",
                h.get("trigger_value"),
                expect_active=False,
                errors=errors,
            )
            _check_pose_action(
                case_name,
                f"{hand_name}.grip_pose",
                h.get("grip_pose"),
                expect_active=False,
                errors=errors,
            )
            _check_pose_action(
                case_name,
                f"{hand_name}.aim_pose",
                h.get("aim_pose"),
                expect_active=False,
                errors=errors,
            )
        _check_bool_action(
            case_name,
            "unbound_control_action",
            report.get("unbound_control_action"),
            expect_active=False,
            errors=errors,
        )

    elif case_name == "pico4_with_simulated_wmr_control":
        _check_positive_common(
            case_name,
            client_rc,
            report,
            socket_ready=socket_ready,
            expect_fallback=True,
            errors=errors,
        )
        if (
            bounds.get("controller_input_classification")
            != "emulated_simulated_fallback_active"
        ):
            errors.append(f"{case_name}: unexpected controller_input_classification")
        if session.get("saw_interaction_profile_changed") is not True:
            errors.append(f"{case_name}: expected interaction profile changed event")
        for hand_name in ("left", "right"):
            h = _object(hands.get(hand_name))
            if h is None:
                errors.append(f"{case_name}: missing {hand_name} hand report")
                continue
            if (
                h.get("profile_queried") is not True
                or h.get("profile_result") != "XR_SUCCESS"
            ):
                errors.append(f"{case_name}: {hand_name} profile query failed")
            if (
                h.get("current_interaction_profile")
                != EXPECTED_SIMULATED_FALLBACK_PROFILE
            ):
                errors.append(
                    f"{case_name}: {hand_name} current_interaction_profile mismatch"
                )
            # Bound in WMR simulated fallback -> active (emulated)
            _check_bool_action(
                case_name,
                f"{hand_name}.menu_button",
                h.get("menu_button"),
                expect_active=True,
                errors=errors,
            )
            _check_float_action(
                case_name,
                f"{hand_name}.trigger_value",
                h.get("trigger_value"),
                expect_active=True,
                errors=errors,
            )
            _check_pose_action(
                case_name,
                f"{hand_name}.grip_pose",
                h.get("grip_pose"),
                expect_active=True,
                errors=errors,
            )
            _check_pose_action(
                case_name,
                f"{hand_name}.aim_pose",
                h.get("aim_pose"),
                expect_active=True,
                errors=errors,
            )
            # PICO-4-only bindings not in WMR -> inactive
            for bkey in ("primary_button", "secondary_button", "trigger_click"):
                _check_bool_action(
                    case_name,
                    f"{hand_name}.{bkey}",
                    h.get(bkey),
                    expect_active=False,
                    errors=errors,
                )
        _check_bool_action(
            case_name,
            "unbound_control_action",
            report.get("unbound_control_action"),
            expect_active=False,
            errors=errors,
        )

    elif case_name == "negative_missing_bd_extension":
        if not socket_ready:
            errors.append(f"{case_name}: monado-service socket not ready")
        if client_rc != 0 or report.get("overall_ok") is not True:
            errors.append(f"{case_name}: expected rc=0 overall_ok=True")
        neg = _object(report.get("negative_profile_checks")) or {}
        if neg.get("pico4_without_bd_extension_result") != "XR_ERROR_PATH_UNSUPPORTED":
            errors.append(
                f"{case_name}: pico4_without_bd_extension_result expected XR_ERROR_PATH_UNSUPPORTED, got {_safe_xr_token(neg.get('pico4_without_bd_extension_result'))}"
            )

    elif case_name == "negative_wrong_profile_or_component":
        if not socket_ready:
            errors.append(f"{case_name}: monado-service socket not ready")
        if client_rc != 0 or report.get("overall_ok") is not True:
            errors.append(f"{case_name}: expected rc=0 overall_ok=True")
        neg = _object(report.get("negative_profile_checks")) or {}
        for key in (
            "unknown_profile_result",
            "wrong_hand_component_result",
            "wrong_profile_component_result",
        ):
            if neg.get(key) != "XR_ERROR_PATH_UNSUPPORTED":
                errors.append(
                    f"{case_name}: {key} expected XR_ERROR_PATH_UNSUPPORTED, got {_safe_xr_token(neg.get(key))}"
                )

    elif case_name == "negative_unfocused_and_invalid_sequences":
        if not socket_ready:
            errors.append(f"{case_name}: monado-service socket not ready")
        if client_rc != 0 or report.get("overall_ok") is not True:
            errors.append(f"{case_name}: expected rc=0 overall_ok=True")
        neg = _object(report.get("negative_sequence_checks")) or {}
        expected_codes = {
            "sync_before_attach_result": "XR_ERROR_ACTIONSET_NOT_ATTACHED",
            "get_profile_before_attach_result": "XR_ERROR_ACTIONSET_NOT_ATTACHED",
            "get_state_before_attach_result": "XR_ERROR_ACTIONSET_NOT_ATTACHED",
            "attach_duplicate_result": "XR_ERROR_ACTIONSETS_ALREADY_ATTACHED",
            "suggest_after_attach_result": "XR_ERROR_ACTIONSETS_ALREADY_ATTACHED",
            "sync_unfocused_result": "XR_SESSION_NOT_FOCUSED",
            "get_bool_on_float_result": "XR_ERROR_ACTION_TYPE_MISMATCH",
            "sync_unattached_action_set_result": "XR_ERROR_ACTIONSET_NOT_ATTACHED",
        }
        for key, exp in expected_codes.items():
            if neg.get(key) != exp:
                errors.append(
                    f"{case_name}: {key} expected {exp}, got {_safe_xr_token(neg.get(key))}"
                )
        if neg.get("unfocused_action_inactive") is not True:
            errors.append(f"{case_name}: expected unfocused_action_inactive=True")
        if session.get("saw_focused") is not True:
            errors.append(
                f"{case_name}: expected session to reach FOCUSED for unattached-set check"
            )

    elif case_name == "negative_no_service":
        if client_rc != 1 or report.get("overall_ok") is not False:
            errors.append(f"{case_name}: expected rc=1 overall_ok=False")
        if report.get("loader_ok") is not True:
            errors.append(f"{case_name}: expected loader_ok=True")
        if report.get("enumerate_extensions_result") != "XR_SUCCESS":
            errors.append(
                f"{case_name}: expected enumerate_extensions_result=XR_SUCCESS"
            )
        if report.get("create_instance_result") != "XR_ERROR_RUNTIME_FAILURE":
            errors.append(
                f"{case_name}: expected create_instance_result=XR_ERROR_RUNTIME_FAILURE, got {_safe_xr_token(report.get('create_instance_result'))}"
            )
        if bindings.get("pico4_profile_bindings_accepted") is not False:
            errors.append(
                f"{case_name}: pico4 bindings must not be accepted without service"
            )
        if (
            session.get("create_session_result") is not None
            or session.get("sync_actions_result") is not None
        ):
            errors.append(f"{case_name}: session/sync must be null without service")

    else:
        errors.append("unknown controller action case")

    # Never carry untrusted or privacy-violating strings into summary fields.
    summary: JsonObject
    if not privacy_ok:
        summary = {
            "client_rc": client_rc,
            "overall_ok": False,
            "controller_input_classification": None,
            "pico4_profile_bindings_accepted": None,
            "sync_actions_result": None,
            "left_active_profile": None,
            "right_active_profile": None,
            "report_redacted": True,
        }
    else:
        raw_class = bounds.get("controller_input_classification")
        raw_sync = session.get("sync_actions_result")
        left_h = _object(hands.get("left")) or {}
        right_h = _object(hands.get("right")) or {}
        raw_left_p = left_h.get("current_interaction_profile")
        raw_right_p = right_h.get("current_interaction_profile")
        summary = {
            "client_rc": client_rc,
            "overall_ok": report.get("overall_ok")
            if isinstance(report.get("overall_ok"), bool)
            else None,
            "controller_input_classification": raw_class
            if isinstance(raw_class, str) and raw_class in _ALLOWED_CLASSIFICATIONS
            else None,
            "pico4_profile_bindings_accepted": (
                bindings.get("pico4_profile_bindings_accepted")
                if isinstance(bindings.get("pico4_profile_bindings_accepted"), bool)
                else None
            ),
            "sync_actions_result": raw_sync
            if isinstance(raw_sync, str) and _XR_RESULT_RE.match(raw_sync)
            else None,
            "left_active_profile": raw_left_p
            if isinstance(raw_left_p, str) and raw_left_p in _ALLOWED_PROFILES
            else None,
            "right_active_profile": raw_right_p
            if isinstance(raw_right_p, str) and raw_right_p in _ALLOWED_PROFILES
            else None,
            "report_redacted": False,
        }
    return not errors, errors, summary
