# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Isolated ARM64 OpenXR PICO 4 controller action pipeline verifier.

Reuses the pinned FOSS Monado + OpenXR loader + Mesa Lavapipe closure and
closed ``bwrap --unshare-all --clearenv`` + ``qemu-aarch64`` sandbox helpers
read-only from ``xr/tools/real_monado_service_diag.py`` without duplicating
package manifests or downloading anything at verification time.

Emulation & privacy boundaries:
  - Genuine ARM64 ``/usr/bin/monado-service`` (``pico4-monado-25.1.0-41``)
    supports only simulated ``simple``, ``wmr``, and ``ml2`` controllers (no
    simulated PICO 4 controller).
  - Suggesting only ``/interaction_profiles/bytedance/pico4_controller``
    verifies schema acceptance, attach, focused ``xrSyncActions``, and honest
    inactive/absent controller state (``current_interaction_profile=null``,
    ``is_active=false``).
  - An explicit opt-in ``--allow-simulated-fallback-profile`` control against
    ``SIMULATED_LEFT=wmr`` / ``SIMULATED_RIGHT=wmr`` verifies active end-to-end
    left/right button, float trigger, and grip/aim pose action queries while
    explicitly classifying input as emulated fallback (never physical PICO 4).
  - Never activates haptics, never retains private service logs, and never
    emits raw pose coordinates, serials, device/system IDs, raw runtime/system
    names, or host filesystem paths.
"""

from __future__ import annotations

import argparse
from contextlib import AbstractContextManager, ExitStack
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from types import ModuleType
from typing import BinaryIO, Protocol, TypedDict, cast

from .build import (
    CONTROLLERS_DIR,
    DEFAULT_GLIBC_TARGET,
    DEFAULT_OPENXR_INCLUDE_DIR,
    DEFAULT_SRC_PATH,
    ControllerActionsError,
    compile_controller_actions_client,
)

REPO_ROOT = CONTROLLERS_DIR.parent.parent
DEFAULT_QEMU_CPU = "cortex-a76"

JsonObject = dict[str, object]
__all__ = [
    "CONTROLLERS_DIR", "DEFAULT_GLIBC_TARGET", "DEFAULT_OPENXR_INCLUDE_DIR", "DEFAULT_QEMU_CPU", "DEFAULT_SRC_PATH",
    "EXPECTED_PICO4_PROFILE", "EXPECTED_SIMULATED_FALLBACK_PROFILE", "REPO_ROOT",
    "ControllerActionsError", "JsonObject", "compile_controller_actions_client",
    "controller_actions_contract", "evaluate_controller_actions_outcome", "main",
    "run_controller_actions_diagnostic",
]


class _PackagePin(TypedDict):
    name: str
    filename: str
    size: int
    sha256: str


class _ServicePins(TypedDict):
    icd_manifest_path: str
    packages: list[_PackagePin]


class _StageResult(TypedDict, total=False):
    verified_package_count: int


class _ServiceResult(TypedDict, total=False):
    client_stdout: str
    client_rc: int
    socket_ready: bool
    service_rc: int
    supervisor_rc: int
    client_timed_out: bool


class _ServiceDiag(Protocol):
    def resolve_service_closure_pins(self, repo_root: Path) -> _ServicePins: ...

    def verify_and_stage_service_inputs(
        self, inputs_dir: Path, base_root: Path, icd_root: Path, *, repo_root: Path
    ) -> _StageResult: ...

    def _build_hardlinked_usr_with_icd(self, base_usr: Path, icd_usr: Path, out_usr: Path) -> None: ...

    def _compile_sandbox_supervisor(self, out_path: Path) -> None: ...

    def _run_service_case_in_bwrap(
        self,
        *,
        usr_root: Path,
        etc_root: Path,
        supervisor_bin: Path,
        ldso_host: str,
        emu_binds: list[str],
        qemu_cpu: str,
        client_argv: list[str],
        extra_env: dict[str, str],
        socket_timeout_s: int,
        client_timeout_s: int,
    ) -> _ServiceResult: ...


class _ClientDiag(Protocol):
    DiagError: type[RuntimeError]

    def _collect_host_qemu_emu_binds(self) -> tuple[str, list[str]]: ...

    def _package_snapshot(
        self, path: Path, digest: tuple[str, int], directory: Path
    ) -> AbstractContextManager[tuple[BinaryIO, tuple[str, int]]]: ...

    def _extract_allowlisted_from_pkg(
        self, pkg_path: Path, allow_files: set[str], verified: BinaryIO
    ) -> tuple[list[str], dict[str, tuple[str, bytes | str]]]: ...

EXPECTED_PICO4_PROFILE = "/interaction_profiles/bytedance/pico4_controller"
EXPECTED_SIMULATED_FALLBACK_PROFILE = "/interaction_profiles/microsoft/motion_controller"
EXPECTED_SIMPLE_PROFILE = "/interaction_profiles/khr/simple_controller"

FORBIDDEN_REPORT_TOKENS: tuple[str, ...] = (
    "Monado(XRT)",
    "Monado: Simulated HMD",
    "Monado: PICO 4",
    "\"vendor_id\"",
    "\"system_id\"",
    "\"position\":",
    "\"orientation\":",
    "\"serial\"",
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


def _validate_existing_dir(path: Path, *, label: str) -> Path:
    try:
        if path.is_symlink():
            raise ControllerActionsError(f"{label} must not be a symlink")
        if not path.is_dir():
            raise ControllerActionsError(f"{label} does not exist or is not a directory")
        return path.resolve()
    except ControllerActionsError:
        raise
    except OSError:
        raise ControllerActionsError(f"{label} is not accessible") from None


def _load_module_readonly(module_name: str, file_path: Path) -> ModuleType:
    """Import a sibling repo Python module read-only without creating __pycache__."""
    try:
        if not file_path.is_file() or file_path.is_symlink():
            raise ControllerActionsError("required helper module missing or symlinked")
    except OSError:
        raise ControllerActionsError("required helper module is not accessible") from None

    prev = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        parent_str = str(file_path.parent)
        if parent_str not in sys.path:
            sys.path.insert(0, parent_str)
        spec = importlib.util.spec_from_file_location(module_name, file_path)
        if spec is None or spec.loader is None:
            raise ControllerActionsError("failed loading required helper module spec")
        mod = importlib.util.module_from_spec(spec)
        sys.modules[module_name] = mod
        spec.loader.exec_module(mod)
        return mod
    except ControllerActionsError:
        raise
    except Exception:  # noqa: BLE001 -- Imported helpers may raise path-bearing errors.
        raise ControllerActionsError("failed importing required helper module") from None
    finally:
        sys.dont_write_bytecode = prev


def _load_service_and_client_diag(repo_root: Path = REPO_ROOT) -> tuple[_ServiceDiag, _ClientDiag]:
    cli_path = repo_root / "xr/tools/real_monado_openxr_diag.py"
    svc_path = repo_root / "xr/tools/real_monado_service_diag.py"
    client_mod = _load_module_readonly("_frico_ctrl_oxr_client_diag_ro", cli_path)
    svc_mod = _load_module_readonly("_frico_ctrl_oxr_svc_diag_ro", svc_path)
    return cast(_ServiceDiag, svc_mod), cast(_ClientDiag, client_mod)


def _stage_guest_pthread(
    inputs_dir: Path,
    base_root: Path,
    pins: _ServicePins,
    client: _ClientDiag,
    *,
    scratch_dir: Path,
) -> None:
    # GNU Rust std linked against the same glibc 2.31 ABI also needs the
    # pthread SONAME. Stage it from the existing verified glibc archive.
    member = "usr/lib/libpthread.so.0"
    dest = base_root / member
    glibc = next(pin for pin in pins["packages"] if pin["name"] == "glibc")
    archive = inputs_dir / glibc["filename"]
    with ExitStack() as stack:
        try:
            verified, _ = stack.enter_context(
                client._package_snapshot(
                    archive, (glibc["sha256"], glibc["size"]), scratch_dir
                )
            )
        except client.DiagError:
            raise ControllerActionsError(
                "pinned glibc archive failed controller dependency verification"
            ) from None
        _, files = client._extract_allowlisted_from_pkg(archive, {member}, verified)
    kind, payload = files[member]
    if kind != "file" or not isinstance(payload, bytes) or len(payload) < 64 or (
        payload[:6] != b"\x7fELF\x02\x01" or payload[16:20] != b"\x03\x00\xb7\x00"
    ):
        raise ControllerActionsError("controller pthread dependency is not an ARM64 ELF shared object")
    if dest.is_symlink() or (dest.exists() and dest.read_bytes() != payload):
        raise ControllerActionsError("controller pthread dependency conflicts with guest staging")
    if not dest.exists():
        with dest.open("xb") as output:
            output.write(payload)


def controller_actions_contract() -> JsonObject:
    """Return machine-readable contract for isolated ARM64 PICO 4 controller verification."""
    return {
        "schema_version": 1,
        "component": "frico-xr-controller-actions",
        "target_profile": EXPECTED_PICO4_PROFILE,
        "simulated_fallback_control_profile": EXPECTED_SIMULATED_FALLBACK_PROFILE,
        "exercised_actions": {
            "left_hand": [
                "/user/hand/left/input/x/click",
                "/user/hand/left/input/y/click",
                "/user/hand/left/input/menu/click",
                "/user/hand/left/input/trigger/click",
                "/user/hand/left/input/trigger/value",
                "/user/hand/left/input/grip/pose",
                "/user/hand/left/input/aim/pose",
            ],
            "right_hand": [
                "/user/hand/right/input/a/click",
                "/user/hand/right/input/b/click",
                "/user/hand/right/input/menu/click",
                "/user/hand/right/input/trigger/click",
                "/user/hand/right/input/trigger/value",
                "/user/hand/right/input/grip/pose",
                "/user/hand/right/input/aim/pose",
            ],
            "unbound_control_action": "unbound_control_btn",
            "haptics_bound_or_invoked": False,
        },
        "cases": [
            "pico4_profile_only",
            "pico4_with_simulated_wmr_control",
            "negative_missing_bd_extension",
            "negative_wrong_profile_or_component",
            "negative_unfocused_and_invalid_sequences",
            "negative_no_service",
        ],
        "simulation_limits": {
            "pinned_monado_simulated_controllers": ["simple", "wmr", "ml2"],
            "simulated_pico4_controller_available": False,
            "pico4_only_expected_classification": "accepted_bindings_no_active_controllers",
            "wmr_fallback_expected_classification": "emulated_simulated_fallback_active",
            "physical_pico4_controllers_verified": False,
        },
        "privacy_and_safety": {
            "read_only_openxr_client": True,
            "haptics_invoked": False,
            "raw_pose_values_omitted": True,
            "raw_runtime_and_system_names_omitted": True,
            "serials_and_paths_omitted": True,
            "service_logs_retained": False,
        },
    }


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
            errors.append(f"{case_name}: forbidden raw or private token detected in report")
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
        errors.append(f"{case_name}: {label} query failed ({_safe_xr_token(action.get('result'))})")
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
        errors.append(f"{case_name}: {label} query failed ({_safe_xr_token(action.get('result'))})")
    if action.get("is_active") is not expect_active:
        errors.append(f"{case_name}: {label} expected is_active={expect_active}")
    if action.get("value_finite") is not True or action.get("value_in_unit_range") is not True:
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
    if action.get("state_queried") is not True or action.get("state_result") != "XR_SUCCESS":
        errors.append(
            f"{case_name}: {label} state query failed ({_safe_xr_token(action.get('state_result'))})"
        )
    if action.get("is_active") is not expect_active:
        errors.append(f"{case_name}: {label} expected is_active={expect_active}")
    if action.get("space_created") is not True or action.get("located") is not True:
        errors.append(f"{case_name}: {label} action space create/locate incomplete")
    if action.get("locate_result") != "XR_SUCCESS":
        errors.append(f"{case_name}: {label} locate failed ({_safe_xr_token(action.get('locate_result'))})")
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
        if action.get("orientation_valid") is not False or action.get("position_valid") is not False:
            errors.append(f"{case_name}: {label} expected invalid pose flags when inactive")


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
        errors.append(f"{case_name}: missing emulation_boundaries, bindings, or session section")
        return

    if not socket_ready:
        errors.append(f"{case_name}: monado-service socket not ready")
    if client_rc != 0 or report.get("overall_ok") is not True or report.get("error_detail") is not None:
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
            errors.append(f"{case_name}: {key} failed ({_safe_xr_token(report.get(key))})")

    # Runtime & simulated HMD identity checks
    if bounds.get("runtime_classification") != "monado_openxr":
        errors.append(f"{case_name}: expected runtime_classification=monado_openxr")
    if bounds.get("system_classification") != "simulated_monado_hmd" or bounds.get("simulated_hmd_system") is not True:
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
            errors.append(f"{case_name}: expected allow_simulated_fallback_profile=True")
        if bindings.get("simulated_fallback_profile") != EXPECTED_SIMULATED_FALLBACK_PROFILE:
            errors.append(f"{case_name}: simulated_fallback_profile mismatch")
        if bindings.get("simulated_fallback_suggest_result") != "XR_SUCCESS":
            errors.append(
                f"{case_name}: simulated_fallback_suggest_result failed ({_safe_xr_token(bindings.get('simulated_fallback_suggest_result'))})"
            )
    else:
        if bounds.get("allow_simulated_fallback_profile") is not False:
            errors.append(f"{case_name}: expected allow_simulated_fallback_profile=False")
        if bindings.get("simulated_fallback_profile") is not None:
            errors.append(f"{case_name}: expected simulated_fallback_profile=None")
        if bindings.get("simulated_fallback_suggest_result") is not None:
            errors.append(f"{case_name}: expected simulated_fallback_suggest_result=None")

    # Session lifecycle checks (create -> attach -> ready -> begin -> focused -> sync -> end)
    for skey in (
        "create_session_result",
        "attach_action_sets_result",
        "begin_session_result",
        "sync_actions_result",
        "end_session_result",
    ):
        if session.get(skey) != "XR_SUCCESS":
            errors.append(f"{case_name}: session.{skey} failed ({_safe_xr_token(session.get(skey))})")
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
            case_name, client_rc, report, socket_ready=socket_ready, expect_fallback=False, errors=errors
        )
        if bounds.get("controller_input_classification") != "accepted_bindings_no_active_controllers":
            errors.append(f"{case_name}: unexpected controller_input_classification")
        for hand_name in ("left", "right"):
            h = _object(hands.get(hand_name))
            if h is None:
                errors.append(f"{case_name}: missing {hand_name} hand report")
                continue
            if h.get("profile_queried") is not True or h.get("profile_result") != "XR_SUCCESS":
                errors.append(f"{case_name}: {hand_name} profile query failed")
            if h.get("current_interaction_profile") is not None:
                errors.append(f"{case_name}: {hand_name} expected null current_interaction_profile")
            for bkey in ("primary_button", "secondary_button", "menu_button", "trigger_click"):
                _check_bool_action(case_name, f"{hand_name}.{bkey}", h.get(bkey), expect_active=False, errors=errors)
            _check_float_action(case_name, f"{hand_name}.trigger_value", h.get("trigger_value"), expect_active=False, errors=errors)
            _check_pose_action(case_name, f"{hand_name}.grip_pose", h.get("grip_pose"), expect_active=False, errors=errors)
            _check_pose_action(case_name, f"{hand_name}.aim_pose", h.get("aim_pose"), expect_active=False, errors=errors)
        _check_bool_action(
            case_name, "unbound_control_action", report.get("unbound_control_action"), expect_active=False, errors=errors
        )

    elif case_name == "pico4_with_simulated_wmr_control":
        _check_positive_common(
            case_name, client_rc, report, socket_ready=socket_ready, expect_fallback=True, errors=errors
        )
        if bounds.get("controller_input_classification") != "emulated_simulated_fallback_active":
            errors.append(f"{case_name}: unexpected controller_input_classification")
        if session.get("saw_interaction_profile_changed") is not True:
            errors.append(f"{case_name}: expected interaction profile changed event")
        for hand_name in ("left", "right"):
            h = _object(hands.get(hand_name))
            if h is None:
                errors.append(f"{case_name}: missing {hand_name} hand report")
                continue
            if h.get("profile_queried") is not True or h.get("profile_result") != "XR_SUCCESS":
                errors.append(f"{case_name}: {hand_name} profile query failed")
            if h.get("current_interaction_profile") != EXPECTED_SIMULATED_FALLBACK_PROFILE:
                errors.append(f"{case_name}: {hand_name} current_interaction_profile mismatch")
            # Bound in WMR simulated fallback -> active (emulated)
            _check_bool_action(case_name, f"{hand_name}.menu_button", h.get("menu_button"), expect_active=True, errors=errors)
            _check_float_action(case_name, f"{hand_name}.trigger_value", h.get("trigger_value"), expect_active=True, errors=errors)
            _check_pose_action(case_name, f"{hand_name}.grip_pose", h.get("grip_pose"), expect_active=True, errors=errors)
            _check_pose_action(case_name, f"{hand_name}.aim_pose", h.get("aim_pose"), expect_active=True, errors=errors)
            # PICO-4-only bindings not in WMR -> inactive
            for bkey in ("primary_button", "secondary_button", "trigger_click"):
                _check_bool_action(case_name, f"{hand_name}.{bkey}", h.get(bkey), expect_active=False, errors=errors)
        _check_bool_action(
            case_name, "unbound_control_action", report.get("unbound_control_action"), expect_active=False, errors=errors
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
                errors.append(f"{case_name}: {key} expected {exp}, got {_safe_xr_token(neg.get(key))}")
        if neg.get("unfocused_action_inactive") is not True:
            errors.append(f"{case_name}: expected unfocused_action_inactive=True")
        if session.get("saw_focused") is not True:
            errors.append(f"{case_name}: expected session to reach FOCUSED for unattached-set check")

    elif case_name == "negative_no_service":
        if client_rc != 1 or report.get("overall_ok") is not False:
            errors.append(f"{case_name}: expected rc=1 overall_ok=False")
        if report.get("loader_ok") is not True:
            errors.append(f"{case_name}: expected loader_ok=True")
        if report.get("enumerate_extensions_result") != "XR_SUCCESS":
            errors.append(f"{case_name}: expected enumerate_extensions_result=XR_SUCCESS")
        if report.get("create_instance_result") != "XR_ERROR_RUNTIME_FAILURE":
            errors.append(
                f"{case_name}: expected create_instance_result=XR_ERROR_RUNTIME_FAILURE, got {_safe_xr_token(report.get('create_instance_result'))}"
            )
        if bindings.get("pico4_profile_bindings_accepted") is not False:
            errors.append(f"{case_name}: pico4 bindings must not be accepted without service")
        if session.get("create_session_result") is not None or session.get("sync_actions_result") is not None:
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
            "overall_ok": report.get("overall_ok") if isinstance(report.get("overall_ok"), bool) else None,
            "controller_input_classification": raw_class if isinstance(raw_class, str) and raw_class in _ALLOWED_CLASSIFICATIONS else None,
            "pico4_profile_bindings_accepted": (
                bindings.get("pico4_profile_bindings_accepted")
                if isinstance(bindings.get("pico4_profile_bindings_accepted"), bool)
                else None
            ),
            "sync_actions_result": raw_sync if isinstance(raw_sync, str) and _XR_RESULT_RE.match(raw_sync) else None,
            "left_active_profile": raw_left_p if isinstance(raw_left_p, str) and raw_left_p in _ALLOWED_PROFILES else None,
            "right_active_profile": raw_right_p if isinstance(raw_right_p, str) and raw_right_p in _ALLOWED_PROFILES else None,
            "report_redacted": False,
        }
    return not errors, errors, summary


def _run_no_service_client_in_bwrap(
    *,
    usr_root: Path,
    etc_root: Path,
    ldso_host: str,
    emu_binds: list[str],
    qemu_cpu: str,
    client_argv: list[str],
    extra_env: dict[str, str],
    timeout_s: int,
) -> tuple[int, str]:
    bwrap = shutil.which("bwrap")
    if not bwrap:
        raise ControllerActionsError("bwrap not found")
    cmd = [
        bwrap,
        "--unshare-all",
        "--die-with-parent",
        "--clearenv",
        "--ro-bind",
        str(usr_root),
        "/usr",
        "--ro-bind",
        str(etc_root),
        "/etc",
        "--symlink",
        "usr/lib",
        "/lib",
        "--symlink",
        "usr/bin",
        "/bin",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--tmpfs",
        "/tmp",
        "--tmpfs",
        "/run",
        "--dir",
        "/home/guest",
        "--dir",
        "/host-emu",
        "--dir",
        "/host-emu/lib",
        "--setenv",
        "PATH",
        "/usr/bin:/bin",
        "--setenv",
        "HOME",
        "/home/guest",
        "--setenv",
        "XDG_RUNTIME_DIR",
        "/run",
        "--setenv",
        "XR_RUNTIME_JSON",
        "/usr/share/openxr/1/openxr_monado.json",
    ]
    cmd.extend(emu_binds)
    for k, v in extra_env.items():
        cmd.extend(["--setenv", k, v])
    cmd.extend(
        [
            ldso_host,
            "--library-path",
            "/host-emu/lib",
            "/host-emu/qemu-aarch64",
            "-cpu",
            qemu_cpu,
            *client_argv,
        ]
    )
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=timeout_s)
    except subprocess.TimeoutExpired:
        raise ControllerActionsError("isolated no-service client execution timed out") from None
    except OSError:
        raise ControllerActionsError("failed invoking isolated no-service client") from None
    return proc.returncode, proc.stdout


def run_controller_actions_diagnostic(
    inputs_dir: Path,
    *,
    work_dir: Path | None = None,
    qemu_cpu: str = DEFAULT_QEMU_CPU,
    socket_timeout_s: int = 20,
    client_timeout_s: int = 45,
    repo_root: Path = REPO_ROOT,
) -> JsonObject:
    """Run all 6 isolated ARM64 Monado PICO 4 controller action cases."""
    verified_inputs = _validate_existing_dir(inputs_dir, label="inputs_dir")
    base_tmp: str | None = None
    verified_work_dir: Path | None = None
    if work_dir is not None:
        verified_work_dir = _validate_existing_dir(work_dir, label="work_dir")
        base_tmp = str(verified_work_dir)

    svc_mod, client_mod = _load_service_and_client_diag(repo_root)
    try:
        ldso_host, emu_binds = client_mod._collect_host_qemu_emu_binds()
        pins = svc_mod.resolve_service_closure_pins(repo_root)
        icd_path = pins["icd_manifest_path"]
    except ControllerActionsError:
        raise
    except Exception:  # noqa: BLE001 -- Do not serialize helper exception details.
        raise ControllerActionsError("emulation runtime discovery or pin resolution failed") from None

    all_errors: list[str] = []
    cases: dict[str, JsonObject] = {}

    try:
        temp_ctx = tempfile.TemporaryDirectory(prefix="frico-xr-ctrl-", dir=base_tmp)
    except OSError:
        raise ControllerActionsError("failed creating disposable scratch directory") from None

    with temp_ctx as td:
        td_path = Path(td)
        forbidden_paths = tuple(
            p
            for p in (
                str(inputs_dir),
                str(verified_inputs),
                str(work_dir) if work_dir is not None else "",
                str(verified_work_dir) if verified_work_dir is not None else "",
                str(td_path),
            )
            if p
        )

        client_bin = compile_controller_actions_client(
            td_path / "frico-xr-controller-actions-aarch64",
            work_dir=td_path,
            arch="aarch64",
        )

        base_root = td_path / "base_root"
        icd_root = td_path / "icd_root"
        icd_root.mkdir(parents=True, exist_ok=True)
        try:
            staging = svc_mod.verify_and_stage_service_inputs(
                verified_inputs, base_root, icd_root, repo_root=repo_root
            )
            _stage_guest_pthread(
                verified_inputs, base_root, pins, client_mod, scratch_dir=td_path
            )
        except ControllerActionsError:
            raise
        except Exception:  # noqa: BLE001 -- Staging may expose paths in helper errors.
            raise ControllerActionsError("inputs verification or staging failed") from None

        try:
            (base_root / "usr/bin").mkdir(parents=True, exist_ok=True)
            (base_root / "etc/openxr/1").mkdir(parents=True, exist_ok=True)
            dst_bin = base_root / "usr/bin/frico-xr-controller-actions"
            dst_bin.write_bytes(client_bin.read_bytes())
            os.chmod(dst_bin, 0o755)
            usr_with_icd = td_path / "usr_with_icd"
            svc_mod._build_hardlinked_usr_with_icd(base_root / "usr", icd_root / "usr", usr_with_icd)
            etc_root = base_root / "etc"
        except Exception:  # noqa: BLE001 -- Do not serialize overlay exception details.
            raise ControllerActionsError("sysroot overlay assembly failed") from None

        supervisor_bin = td_path / "supervisor"
        try:
            svc_mod._compile_sandbox_supervisor(supervisor_bin)
        except subprocess.TimeoutExpired:
            raise ControllerActionsError("sandbox supervisor compilation timed out") from None
        except Exception:  # noqa: BLE001 -- Compiler diagnostics may contain paths.
            raise ControllerActionsError("sandbox supervisor compilation failed") from None

        base_lavapipe_env = {
            "XRT_NO_STDIN": "1",
            "IPC_EXIT_ON_DISCONNECT": "1",
            "XRT_COMPOSITOR_NULL": "1",
            "SIMULATED_ENABLE": "1",
            "VK_DRIVER_FILES": icd_path,
            "VK_ICD_FILENAMES": icd_path,
            "LP_NUM_THREADS": "2",
        }

        def _parse_json(text: str) -> JsonObject | None:
            try:
                return _object(json.loads(text))
            except json.JSONDecodeError:
                return None

        service_cases = [
            (
                "pico4_profile_only",
                {**base_lavapipe_env, "SIMULATED_LEFT": "simple", "SIMULATED_RIGHT": "simple"},
                ["/usr/bin/frico-xr-controller-actions", "--mode", "pico4-only"],
            ),
            (
                "pico4_with_simulated_wmr_control",
                {**base_lavapipe_env, "SIMULATED_LEFT": "wmr", "SIMULATED_RIGHT": "wmr"},
                [
                    "/usr/bin/frico-xr-controller-actions",
                    "--mode",
                    "pico4-simulated-fallback",
                    "--allow-simulated-fallback-profile",
                ],
            ),
            (
                "negative_missing_bd_extension",
                {**base_lavapipe_env, "SIMULATED_LEFT": "simple", "SIMULATED_RIGHT": "simple"},
                ["/usr/bin/frico-xr-controller-actions", "--mode", "negative-no-bd-ext"],
            ),
            (
                "negative_wrong_profile_or_component",
                {**base_lavapipe_env, "SIMULATED_LEFT": "simple", "SIMULATED_RIGHT": "simple"},
                ["/usr/bin/frico-xr-controller-actions", "--mode", "negative-profiles"],
            ),
            (
                "negative_unfocused_and_invalid_sequences",
                {**base_lavapipe_env, "SIMULATED_LEFT": "simple", "SIMULATED_RIGHT": "simple"},
                ["/usr/bin/frico-xr-controller-actions", "--mode", "negative-sequences"],
            ),
        ]

        for name, env_map, argv in service_cases:
            try:
                res = svc_mod._run_service_case_in_bwrap(
                    usr_root=usr_with_icd,
                    etc_root=etc_root,
                    supervisor_bin=supervisor_bin,
                    ldso_host=ldso_host,
                    emu_binds=emu_binds,
                    qemu_cpu=qemu_cpu,
                    client_argv=argv,
                    extra_env=env_map,
                    socket_timeout_s=socket_timeout_s,
                    client_timeout_s=client_timeout_s,
                )
            except subprocess.TimeoutExpired:
                raise ControllerActionsError(f"{name}: isolated service execution timed out") from None
            except Exception:  # noqa: BLE001 -- Service output may contain identifiers.
                raise ControllerActionsError(f"{name}: isolated service execution failed") from None

            rep = _parse_json(res.get("client_stdout", ""))
            ok, errs, summ = evaluate_controller_actions_outcome(
                name,
                int(res.get("client_rc", 1)),
                rep,
                socket_ready=bool(res.get("socket_ready", False)),
                extra_forbidden=forbidden_paths,
            )
            supervisor_rc = res.get("supervisor_rc", 0)
            if supervisor_rc != 0:
                errs.append(f"{name}: sandbox supervisor exited {supervisor_rc}")
            if res.get("client_timed_out"):
                errs.append(f"{name}: client timed out")
            all_errors.extend(errs)
            redacted = bool(summ.get("report_redacted"))
            # Privacy: never retain service logs, and omit unsafe client reports completely.
            cases[name] = {
                "passed": ok and not errs,
                "errors": errs,
                "socket_ready": bool(res.get("socket_ready", False)),
                "service_rc": res.get("service_rc"),
                "supervisor_rc": res.get("supervisor_rc"),
                **summ,
                "report_omitted_due_to_privacy": redacted,
                "report": None if redacted else rep,
            }

        # Case 6: Genuine ARM64 loader + libopenxr_monado.so without monado-service running
        rc_ns, out_ns = _run_no_service_client_in_bwrap(
            usr_root=usr_with_icd,
            etc_root=etc_root,
            ldso_host=ldso_host,
            emu_binds=emu_binds,
            qemu_cpu=qemu_cpu,
            client_argv=["/usr/bin/frico-xr-controller-actions", "--mode", "pico4-only"],
            extra_env={"VK_DRIVER_FILES": icd_path, "VK_ICD_FILENAMES": icd_path},
            timeout_s=client_timeout_s,
        )
        rep_ns = _parse_json(out_ns)
        ok_ns, errs_ns, summ_ns = evaluate_controller_actions_outcome(
            "negative_no_service",
            rc_ns,
            rep_ns,
            socket_ready=False,
            extra_forbidden=forbidden_paths,
        )
        all_errors.extend(errs_ns)
        redacted_ns = bool(summ_ns.get("report_redacted"))
        cases["negative_no_service"] = {
            "passed": ok_ns,
            "errors": errs_ns,
            "socket_ready": False,
            **summ_ns,
            "report_omitted_due_to_privacy": redacted_ns,
            "report": None if redacted_ns else rep_ns,
        }

        result = {
            "schema_version": 1,
            "diagnostic": "frico-arm64-monado-pico4-controller-actions",
            "passed": not all_errors,
            "status": "pass" if not all_errors else "fail",
            "emulation_boundaries": {
                "runner": f"bwrap --unshare-all --clearenv + qemu-aarch64 -cpu {qemu_cpu}",
                "network_access": False,
                "hardware_devices_mounted": False,
                "simulated_hmd_only": True,
                "null_compositor_only": True,
                "lavapipe_emulation_only": True,
                "physical_pico4_controllers_verified": False,
                "haptics_invoked": False,
                "raw_pose_values_omitted": True,
                "service_logs_retained": False,
            },
            "staging_package_count": staging.get("verified_package_count"),
            "cases": cases,
            "errors": all_errors,
        }

        # Defense-in-depth serialization privacy barrier before returning.
        serialized = json.dumps(result, sort_keys=True)
        for token in (*FORBIDDEN_REPORT_TOKENS, *forbidden_paths):
            if token and token in serialized:
                raise ControllerActionsError("serialized output failed privacy redaction check")
        return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="frico-xr-controllers",
        description="Isolated ARM64 OpenXR PICO 4 controller action pipeline verifier.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("contract", help="Print machine-readable controller action verification contract")
    run_p = sub.add_parser("run", help="Run isolated ARM64 Monado controller action checks")
    run_p.add_argument("--inputs-dir", required=True, type=Path, help="Read-only verified FOSS inputs dir")
    run_p.add_argument("--work-dir", type=Path, default=None, help="Optional disposable scratch parent dir")
    run_p.add_argument("--qemu-cpu", default=DEFAULT_QEMU_CPU)
    run_p.add_argument("--socket-timeout", type=int, default=20)
    run_p.add_argument("--client-timeout", type=int, default=45)

    args = parser.parse_args(argv)
    if args.command == "contract":
        print(json.dumps(controller_actions_contract(), indent=2))
        return 0

    try:
        result = run_controller_actions_diagnostic(
            args.inputs_dir,
            work_dir=args.work_dir,
            qemu_cpu=args.qemu_cpu,
            socket_timeout_s=args.socket_timeout,
            client_timeout_s=args.client_timeout,
        )
    except ControllerActionsError as exc:
        print(json.dumps({"passed": False, "status": "error", "error": str(exc)}, indent=2))
        return 2
    except Exception:  # noqa: BLE001 -- The CLI fails closed without private diagnostics.
        print(
            json.dumps(
                {
                    "passed": False,
                    "status": "error",
                    "error": "unexpected controller verification error",
                },
                indent=2,
            )
        )
        return 2

    print(json.dumps(result, indent=2))
    return 0 if result["passed"] else 1
