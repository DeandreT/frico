# SPDX-License-Identifier: MIT
"""Compatibility facade for the paired offline power assessment engine."""

from __future__ import annotations

import json
import math
from pathlib import Path
import time
from typing import TypedDict, cast

from power_contract import PowerPrereqError, _ensure_private_offline_path

from frico._engine import EngineUnavailable, run_engine


class PowerCheck(TypedDict):
    check: str
    ok: bool
    blocking: bool
    detail: str


class TreeReport(TypedDict):
    schema_version: int
    audit_kind: str
    assessment_mode: str
    live_daemons_checked: bool
    static_prerequisites_ok: bool
    target_root: str
    launch_allowed: bool
    status: str
    simulated_or_offline_only: bool
    real_hardware_safety_verified: bool
    checks: list[PowerCheck]
    blocking_reasons: list[str]
    warnings: list[str]


def request_power(operation: str, inputs: object, audit_kind: str) -> dict[str, object]:
    """Use the existing paired executable and keep all private inputs off argv."""
    try:
        payload = json.dumps(
            {"operation": operation, "inputs": inputs}, allow_nan=False
        ).encode()
        if len(payload) > 128 * 1024:
            raise PowerPrereqError(
                "Offline power evidence exceeds the assessment limit."
            )
        reply = run_engine(
            ("--format", "json", "device", "python-v1"),
            payload=payload,
            timeout=15,
            output_limit=256 * 1024,
        )
        envelope: object = json.loads(reply.stdout)
    except (EngineUnavailable, ValueError, RecursionError) as exc:
        raise PowerPrereqError(
            "The offline Rust power assessment engine is unavailable or incompatible."
        ) from exc
    if (
        reply.returncode == 0
        and isinstance(envelope, dict)
        and envelope.get("protocol") == "frico.assessment.bridge.v1"
        and isinstance(result := envelope.get("result"), dict)
        and result.get("schema_version") == 1
        and result.get("audit_kind") == audit_kind
        and result.get("real_hardware_safety_verified") is False
        and (
            audit_kind == "power-matrix-findings"
            or _has_assessment_fields(result, audit_kind)
        )
    ):
        return cast("dict[str, object]", result)
    raise PowerPrereqError(
        "The offline Rust power assessment engine refused the evidence."
    )


def _has_assessment_fields(result: dict[str, object], kind: str) -> bool:
    verdict = "launch_allowed" if kind == "offline-target-power-gate" else "passed"
    checks = result.get("checks")
    if type(result.get(verdict)) is not bool or not isinstance(checks, list):
        return False
    for check in checks:
        if (
            not isinstance(check, dict)
            or not isinstance(check.get("check"), str)
            or not isinstance(check.get("detail"), str)
            or type(check.get("ok")) is not bool
            or type(check.get("blocking")) is not bool
        ):
            return False
    for key in ("warnings", "blocking_reasons"):
        values = result.get(key)
        if not isinstance(values, list) or any(
            not isinstance(item, str) for item in values
        ):
            return False
    return True


def assess_offline_target_tree(
    target_root: Path,
    *,
    now: float | None = None,
    check_staged_helpers: bool = True,
    check_live_daemons: bool = True,
) -> TreeReport:
    root = _ensure_private_offline_path(target_root, label="target_root")
    if not root.is_dir():
        raise PowerPrereqError(f"target_root is not a directory: {root}")
    evaluated_at = time.time() if now is None else float(now)
    if not math.isfinite(evaluated_at):
        raise PowerPrereqError("--now must be a finite Unix timestamp")
    report = request_power(
        "assess_power_tree",
        {
            "target_root": str(root),
            "now": evaluated_at,
            "check_staged_helpers": check_staged_helpers,
            "check_live_daemons": check_live_daemons,
        },
        "offline-target-power-gate",
    )
    return cast("TreeReport", report)
