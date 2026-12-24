# SPDX-License-Identifier: MIT
"""Python compatibility APIs for offline Rust device reports."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from importlib.resources import files
import json
from pathlib import Path
from typing import Final, Literal, TypedDict, cast

from ._assessment import (
    AssessmentError,
    AssessmentReport,
    CliFormat,
    _unavailable,
    assessment_response,
    invoke,
)
from ._engine import EngineUnavailable, require_engine

MIN_RUST_KERNEL: Final = (6, 1)
_MATRIX_FILE: Final = "compatibility-matrix-v1.json"
_MATRIX_HEADER: Final = "Frico Compatibility Matrix: Standard PICO 4 -> Steam Frame OS"
_MATRIX_FIELDS: Final = frozenset(
    {
        "subsystem",
        "steam_frame_reference",
        "pico4_confirmed_fact",
        "unknowns_and_gaps",
        "readiness",
    }
)


class _MatrixReport(TypedDict):
    schema_version: Literal["frico.matrix.v1"]
    entries: list[dict[str, str]]


def _validated_matrix(report: object) -> _MatrixReport | None:
    if (
        isinstance(report, dict)
        and report.keys() == {"schema_version", "entries"}
        and report["schema_version"] == "frico.matrix.v1"
        and isinstance(entries := report["entries"], list)
        and entries
        and all(
            isinstance(entry, dict)
            and entry.keys() == _MATRIX_FIELDS
            and all(isinstance(value, str) for value in entry.values())
            for entry in entries
        )
    ):
        return cast(_MatrixReport, report)
    return None


def _read_matrix() -> _MatrixReport:
    resource = files("frico").joinpath("_matrix_data").joinpath(_MATRIX_FILE)
    try:
        if resource.is_file():
            text = resource.read_text(encoding="utf-8")
        else:
            package = Path(__file__).resolve().parent
            if package.parent.name != "src":
                raise FileNotFoundError
            text = (package.parents[1] / "rust" / "data" / _MATRIX_FILE).read_text(
                encoding="utf-8"
            )
        report = _validated_matrix(json.loads(text))
    except (OSError, ValueError, RecursionError):
        report = None
    if report is None:
        raise AssessmentError(
            "MATRIX_RESOURCE_UNAVAILABLE",
            "The compatibility matrix resource is unavailable or invalid.",
        )
    return report


_STATIC_MATRIX = _read_matrix()
COMPATIBILITY_MATRIX: Final[tuple[dict[str, str], ...]] = tuple(
    _STATIC_MATRIX["entries"]
)


def _static_matrix_text() -> str:
    lines = [
        _MATRIX_HEADER,
        "=============================================================",
    ]
    for entry in COMPATIBILITY_MATRIX:
        lines.extend(
            (
                f"\n[{entry['readiness']}] {entry['subsystem']}",
                f"  Steam Frame (Ref) : {entry['steam_frame_reference']}",
                f"  PICO 4 (Fact)     : {entry['pico4_confirmed_fact']}",
                f"  Unknowns / Gaps   : {entry['unknowns_and_gaps']}",
            )
        )
    return "\n".join(lines)


def matrix_output(fmt: CliFormat) -> str | _MatrixReport:
    """Use Rust when paired. Use the shared static reference only when unpaired."""
    try:
        require_engine()
    except EngineUnavailable:
        return _static_matrix_text() if fmt == "text" else _STATIC_MATRIX
    response = invoke({"operation": "matrix", "format": fmt}, timeout=5)
    if fmt == "text":
        if isinstance(response, str) and response.startswith(_MATRIX_HEADER + "\n"):
            return response
    elif (report := _validated_matrix(response)) is not None:
        return report
    raise _unavailable()


@dataclass(frozen=True)
class GateResult:
    """Legacy value object for consumers of compatibility gate reports."""

    gate_id: str
    title: str
    status: str
    summary: str
    evidence: dict[str, object]
    next_action: str

    def to_dict(self) -> dict[str, object]:
        return {
            "gate_id": self.gate_id,
            "title": self.title,
            "status": self.status,
            "summary": self.summary,
            "evidence": self.evidence,
            "next_action": self.next_action,
        }


def parse_kernel_version(release: str | None) -> tuple[int, int, int] | None:
    """Parse the Linux version prefix using the assessment engine's parser."""
    if not isinstance(release, str) or not release:
        return None
    result = invoke({"operation": "kernel_version", "release": release})
    if result is None:
        return None
    if isinstance(result, list) and len(result) == 3:
        major, minor, patch = result
        if isinstance(major, int) and isinstance(minor, int) and isinstance(patch, int):
            return major, minor, patch
    raise AssessmentError(
        "ASSESSMENT_ENGINE_UNAVAILABLE",
        "The offline Rust assessment engine returned an invalid version.",
    )


def assess_probe_report(
    report: dict[str, object],
    *,
    backup_verification: Mapping[str, object] | None = None,
    recovery_manifest: Path | None = None,
) -> AssessmentReport:
    """Evaluate a sanitized probe without touching hardware or exposing its raw values."""
    if backup_verification is not None and not isinstance(backup_verification, Mapping):
        raise AssessmentError(
            "INVALID_BACKUP_VERIFY_SCHEMA",
            "Backup verification JSON must be a JSON object.",
        )
    return assessment_response(
        {
            "operation": "probe",
            "probe": report,
            "backup_verification": dict(backup_verification)
            if backup_verification is not None
            else None,
            "recovery_manifest": str(recovery_manifest)
            if recovery_manifest is not None
            else None,
        }
    )


def assess_saved_probe(
    probe_json: str,
    *,
    backup_verify_json: str | None = None,
    recovery_manifest: Path | None = None,
) -> AssessmentReport:
    """Have Rust read and validate saved probe and optional evidence files."""
    return assessment_response(
        {
            "operation": "saved",
            "probe_json": probe_json,
            "backup_verify_json": backup_verify_json,
            "recovery_manifest": str(recovery_manifest)
            if recovery_manifest is not None
            else None,
        }
    )
