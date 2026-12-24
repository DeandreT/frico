# SPDX-License-Identifier: MIT
"""Private transport for the offline Rust assessment engine."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Final, Literal, TypedDict, cast

from ._engine import EngineUnavailable, require_engine, run_engine

_PROTOCOL: Final = "frico.assessment.bridge.v1"
_REQUEST_LIMIT: Final = 16 * 1024 * 1024
_RESPONSE_LIMIT: Final = 64 * 1024
_TIMEOUT_SECONDS: Final = 300  # A confined recovery manifest may cover up to 32 GiB.
_ENGINE_FAILURE: Final = (
    "The offline Rust assessment engine is unavailable or incompatible."
)
_MESSAGES: Final[dict[str, str]] = {
    "INVALID_PROBE_JSON": "Assessment input could not be read as strict JSON.",
    "INVALID_BACKUP_VERIFY_JSON": "Assessment input could not be read as strict JSON.",
    "INVALID_BACKUP_VERIFY_SCHEMA": "Backup verification JSON must be a JSON object.",
    "INVALID_PROBE_SCHEMA": "Probe report root must be a JSON object.",
    "UNSUPPORTED_PROBE_SCHEMA": "Unsupported or missing probe schema_version (expected frico.probe.v1).",
    "MISSING_PROBE_SECTIONS": "Probe report is missing required identity, properties, or runtime_observed objects.",
    "INVALID_IDENTITY_PROPS": "Probe identity properties must map names to strings.",
    "INVALID_BOOT_PROPS": "Probe boot properties must map names to strings.",
    "INVALID_RUNTIME_FIELD": "Probe runtime metadata has an invalid type.",
    "INVALID_DEVICE_TREE": "Probe device-tree metadata has an invalid type.",
    "INVALID_RECOVERY_MANIFEST": "Recovery manifest has an invalid schema or entry.",
    "UNSAFE_RECOVERY_PATH": "A recovery input is missing, unsafe, or not private to the current owner.",
    "RECOVERY_REFERENCE_MISMATCH": "A recovery file failed its size or SHA-256 check.",
}


class GateReport(TypedDict):
    gate_id: str
    title: str
    status: Literal["PASS", "WARN", "BLOCKED", "UNKNOWN"]
    summary: str
    evidence: dict[str, object]
    next_action: str


class RecoveryReferences(TypedDict):
    matched_file_count: int
    matched_byte_count: int
    stock_archive_reference_matched: bool
    gpt_layout_reference_matched: bool
    missing_partition_roles: list[str]
    stock_provenance_verified: Literal[False]
    restore_capability_verified: Literal[False]


class RecoveryChecklist(RecoveryReferences):
    scope: Literal["listed_reference_bytes_only"]
    unslotted_abl_reference_matched: bool
    matched_partition_role_count: int
    checklist_complete: bool


class ScopedRecovery(RecoveryReferences):
    scope: Literal["requested_partition_roles"]
    requested_partition_roles: list[str]
    matched_partition_roles: list[str]
    scope_complete: bool


RecoveryReport = RecoveryChecklist | ScopedRecovery


class AssessmentReport(TypedDict):
    schema_version: Literal["frico.assessment.v1"]
    overall_status: Literal["BLOCKED_ON_PREREQUISITES", "PROCEED_WITH_CAUTIONS"]
    observed_boot_state: Literal["locked", "unlocked", "unknown"]
    already_unlocked: bool
    oem_unlock_allowed: Literal["0", "1"] | None
    ram_boot_ready: Literal[False]
    native_boot_ready: Literal[False]
    device_installation_allowed: Literal[False]
    recovery_evidence: RecoveryReport | None
    summary: str
    blocked_gates: list[str]
    warning_gates: list[str]
    unknown_gates: list[str]
    gates: list[GateReport]
    next_gating_actions: list[str]


class ProbeRequest(TypedDict):
    operation: Literal["probe"]
    probe: dict[str, object]
    backup_verification: dict[str, object] | None
    recovery_manifest: str | None


class SavedRequest(TypedDict):
    operation: Literal["saved"]
    probe_json: str
    backup_verify_json: str | None
    recovery_manifest: str | None


CliFormat = Literal["text", "json"]


class SavedCliRequest(SavedRequest):
    format: CliFormat


class MatrixRequest(TypedDict):
    operation: Literal["matrix"]
    format: CliFormat


class RecoveryRequest(TypedDict):
    operation: Literal["recovery"]
    recovery_manifest: str


class KernelVersionRequest(TypedDict):
    operation: Literal["kernel_version"]
    release: str


class AssessmentError(ValueError):
    """A fixed diagnostic code from the Rust engine, never raw process output."""

    def __init__(self, code: str, reason: str) -> None:
        super().__init__(reason)
        self.code = code


class RecoveryError(AssessmentError):
    """A local recovery reference could not be verified."""


def _unavailable() -> AssessmentError:
    return AssessmentError("ASSESSMENT_ENGINE_UNAVAILABLE", _ENGINE_FAILURE)


def require_assessment_engine() -> None:
    """Check the paired executable before starting probe collection."""
    try:
        require_engine()
    except EngineUnavailable:
        raise _unavailable() from None


def invoke(
    request: ProbeRequest
    | SavedRequest
    | RecoveryRequest
    | KernelVersionRequest
    | MatrixRequest,
    *,
    timeout: float = _TIMEOUT_SECONDS,
) -> object:
    try:
        payload = json.dumps(request, allow_nan=False, separators=(",", ":")).encode(
            "ascii"
        )
    except (TypeError, ValueError, RecursionError):
        raise AssessmentError(
            "INVALID_ASSESSMENT_REQUEST", "Invalid assessment bridge request."
        ) from None
    if len(payload) > _REQUEST_LIMIT:
        raise AssessmentError(
            "INVALID_ASSESSMENT_REQUEST", "Invalid assessment bridge request."
        )

    try:
        result = run_engine(
            ("device", "python-v1"),
            payload=payload,
            timeout=timeout,
            output_limit=_RESPONSE_LIMIT,
        )
    except EngineUnavailable:
        raise _unavailable() from None
    if not result.stdout:
        raise _unavailable()
    try:
        response: object = json.loads(result.stdout)
    except (ValueError, RecursionError):
        raise _unavailable() from None
    if isinstance(response, dict):
        if (
            result.returncode == 0
            and response.keys() == {"protocol", "result"}
            and response["protocol"] == _PROTOCOL
        ):
            return response["result"]
        if result.returncode == 2 and response.get("status") == "SAFETY_STOP":
            code: object = response.get("stop_code")
            if isinstance(code, str) and code in _MESSAGES:
                if code in {
                    "INVALID_RECOVERY_MANIFEST",
                    "UNSAFE_RECOVERY_PATH",
                    "RECOVERY_REFERENCE_MISMATCH",
                }:
                    raise RecoveryError(code, _MESSAGES[code])
                raise AssessmentError(code, _MESSAGES[code])
    raise _unavailable()


def assessment_response(request: ProbeRequest | SavedRequest) -> AssessmentReport:
    return _checked_assessment(invoke(request))


def _checked_assessment(response: object) -> AssessmentReport:
    if (
        not isinstance(response, dict)
        or response.keys() != AssessmentReport.__required_keys__
        or response.get("schema_version") != "frico.assessment.v1"
        or any(
            response.get(key) is not False
            for key in (
                "ram_boot_ready",
                "native_boot_ready",
                "device_installation_allowed",
            )
        )
    ):
        raise _unavailable()
    return cast(AssessmentReport, response)


def saved_cli_response(request: SavedCliRequest) -> tuple[int, object]:
    """Validate the framed CLI result before displaying it."""
    response = invoke(request)
    if not isinstance(response, dict) or response.keys() != {"exit_code", "output"}:
        raise _unavailable()
    status: object = response["exit_code"]
    output: object = response["output"]
    if type(status) is not int or status not in (0, 2):
        raise _unavailable()
    if request["format"] == "text" and isinstance(output, str) and output:
        return status, output
    if request["format"] == "json" and isinstance(output, dict):
        if status == 0:
            return status, _checked_assessment(output)
        if (
            output.keys() == {"status", "reason"}
            and output["status"] == "ERROR"
            and output["reason"] in _MESSAGES.values()
        ):
            return status, output
        if (
            output.keys() == {"status", "stop_code", "stop_reason"}
            and output["status"] == "SAFETY_STOP"
        ):
            code: object = output["stop_code"]
            if (
                isinstance(code, str)
                and code in _MESSAGES
                and output["stop_reason"] == _MESSAGES[code]
            ):
                return status, output
    raise _unavailable()


def recovery_response(path: Path) -> RecoveryReport:
    response = invoke({"operation": "recovery", "recovery_manifest": str(path)})
    if (
        not isinstance(response, dict)
        or response.get("stock_provenance_verified") is not False
        or response.get("restore_capability_verified") is not False
    ):
        raise _unavailable()
    if (
        response.get("scope") == "listed_reference_bytes_only"
        and response.keys() == RecoveryChecklist.__required_keys__
    ):
        return cast(RecoveryChecklist, response)
    if (
        response.get("scope") == "requested_partition_roles"
        and response.keys() == ScopedRecovery.__required_keys__
    ):
        return cast(ScopedRecovery, response)
    raise _unavailable()
