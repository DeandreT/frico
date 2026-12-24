# SPDX-License-Identifier: MIT
"""Typed, read-only access to the paired Rust intake policy."""

from __future__ import annotations

from dataclasses import dataclass
import json
from typing import Literal, TypedDict, cast

from ._engine import EngineUnavailable, run_engine
from .adb import SafetyStopError
from .sanitize import IDENTITY_PROPS

_Status = Literal[
    "confirmed_pico4_candidate",
    "pico_other_variant",
    "non_pico_device",
    "unverified_identity",
]
_STATUSES = frozenset(
    {
        "confirmed_pico4_candidate",
        "pico_other_variant",
        "non_pico_device",
        "unverified_identity",
    }
)
_SIGNALS = frozenset(
    {
        "vendor:pico_or_bytedance",
        "model:pico4",
        "model:a8110",
        "codename:phoenix",
        "abi:arm64",
        "platform:qcom_xr2_sm8250_family",
    }
)
_CANDIDATE_REASONS = frozenset({"candidate", "candidate_a8110"})

# Compatibility text only. Rust decides the status, allowance, signals and reason code.
_MESSAGES = {
    "missing_core": "Device did not return core product identity properties; refusing to guess target.",
    "other_vendor": "Attached device identifies as a non-PICO device; refusing to probe non-target hardware.",
    "manufacturer": (
        "Reported ro.product.manufacturer is not PICO or ByteDance; "
        "refusing non-target or conflicting vendor identity."
    ),
    "brand": (
        "Reported ro.product.brand is not PICO or ByteDance; "
        "refusing non-target or conflicting vendor identity."
    ),
    "model": (
        "Reported ro.product.model does not match a verified standard PICO 4 identifier "
        "('PICO 4' or 'A8110'); codename alone cannot override an unrecognized or conflicting model."
    ),
    "device": (
        "Reported ro.product.device does not match a verified standard PICO 4 identifier "
        "('PICO 4', 'A8110', 'PICOA8110', or 'phoenix')."
    ),
    "product_name": (
        "Reported ro.product.name does not match a verified standard PICO 4 identifier "
        "('PICO 4', 'A8110', or 'Phoenix')."
    ),
    "abi": "Target primary CPU ABI is not ARM64 Little Endian (expected arm64-v8a).",
    "abi_list": "Target ro.product.cpu.abilist conflicts with expected ARM64 Little Endian ABI.",
    "machine": (
        "Observed runtime machine architecture conflicts with ARM64 Little Endian (expected aarch64)."
    ),
    "conflicting_soc": (
        "Reported SoC or hardware platform conflicts with standard PICO 4 SM8250/Kona-class hardware."
    ),
    "board_platform": "Reported ro.board.platform does not match Qualcomm XR2 Gen 1 / SM8250-class hardware.",
    "hardware": "Reported ro.hardware does not match Qualcomm XR2 Gen 1 / SM8250-class hardware.",
    "boot_hardware": "Reported ro.boot.hardware does not match Qualcomm XR2 Gen 1 / SM8250-class hardware.",
    "dt_compatible": "Device-tree compatible strings do not match standard PICO 4 / SM8250-class hardware.",
    "candidate_a8110": (
        "Device matches standard PICO 4 candidate criteria (PICO/ByteDance vendor, "
        "A8110/PICO 4 family identifier, ARM64 ABI, no conflicting variant or SoC). "
        "Note: A8110/Phoenix properties alone do not disambiguate PICO 4 Enterprise or "
        "Pro editions; owner confirmation of physical headset edition is still required."
    ),
    "candidate": (
        "Device matches standard PICO 4 candidate criteria (PICO/ByteDance manufacturer/brand, "
        "standard PICO 4 or phoenix marker, ARM64 ABI, no conflicting variant, ABI, or SoC)."
    ),
    "insufficient": (
        "Target properties are insufficient to confirm a standard PICO 4 "
        "(requires PICO/ByteDance manufacturer or brand, verified PICO 4/A8110/phoenix marker, "
        "and ARM64 ABI). Stopping safely rather than assuming identity."
    ),
}
for _code, _label in (
    ("ultra", "PICO 4 Ultra"),
    ("enterprise", "PICO 4 Enterprise"),
    ("pro", "PICO 4 Pro"),
    ("other_generation", "other PICO headset generation"),
):
    _MESSAGES[_code] = (
        f"Detected sibling headset variant ({_label}), not a standard PICO 4. "
        "Stopping to avoid mismatched hardware assumptions."
    )


class _IdentityInput(TypedDict):
    properties: dict[str, str]
    dt_compatible: list[str]
    dt_model: str | None
    machine_arch: str | None


class _IdentityReport(TypedDict):
    status: _Status
    allowed: bool
    matched_signals: list[str]
    reason: str


@dataclass(frozen=True)
class IdentityVerdict:
    """Read-only intake outcome with the established Python report shape."""

    status: _Status
    allowed: bool
    matched_signals: tuple[str, ...]
    reason: str

    def to_dict(self) -> _IdentityReport:
        return {
            "status": self.status,
            "allowed": self.allowed,
            "matched_signals": list(self.matched_signals),
            "reason": self.reason,
        }


def _unavailable() -> SafetyStopError:
    return SafetyStopError(
        code="ASSESSMENT_ENGINE_UNAVAILABLE",
        reason="The offline Rust engine is unavailable or incompatible.",
        remediation="Provide the paired offline frico-rs executable and retry.",
    )


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate identity response key")
    return result


def _invoke(inputs: _IdentityInput) -> IdentityVerdict:
    try:
        payload = json.dumps(
            {"operation": "classify_intake_identity", "inputs": inputs},
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode()
        if len(payload) > 16 * 1024:
            raise _unavailable()
        reply = run_engine(
            ("--format", "json", "device", "python-v1"),
            payload=payload,
            timeout=5,
            output_limit=4096,
        )
        response: object = json.loads(reply.stdout, object_pairs_hook=_unique_fields)
    except (EngineUnavailable, ValueError, RecursionError):
        raise _unavailable() from None
    if (
        reply.returncode != 0
        or not isinstance(response, dict)
        or response.keys() != {"protocol", "result"}
        or response["protocol"] != "frico.assessment.bridge.v1"
        or not isinstance(report := response["result"], dict)
        or report.keys() != {"schema", "verdict"}
        or report["schema"] != "frico.identity-intake.v1"
        or not isinstance(verdict := report["verdict"], dict)
        or verdict.keys() != {"status", "allowed", "matched_signals", "reason"}
    ):
        raise _unavailable()
    status, allowed = verdict["status"], verdict["allowed"]
    signals, reason = verdict["matched_signals"], verdict["reason"]
    if (
        not isinstance(status, str)
        or status not in _STATUSES
        or not isinstance(allowed, bool)
        or not isinstance(reason, str)
        or reason not in _MESSAGES
        or allowed != (status == "confirmed_pico4_candidate")
        or allowed != (reason in _CANDIDATE_REASONS)
        or not isinstance(signals, list)
        or len(signals) > len(_SIGNALS)
        or any(
            not isinstance(signal, str) or signal not in _SIGNALS for signal in signals
        )
        or len(set(signals)) != len(signals)
    ):
        raise _unavailable()
    return IdentityVerdict(
        cast("_Status", status), allowed, tuple(signals), _MESSAGES[reason]
    )


def classify_target_identity(
    props: dict[str, str],
    dt_compatible: list[str] | None = None,
    dt_model: str | None = None,
    machine_arch: str | None = None,
) -> IdentityVerdict:
    """Pass only bounded, sanitized identity evidence from the existing readers."""
    return _invoke(
        {
            "properties": {key: props[key] for key in IDENTITY_PROPS if key in props},
            "dt_compatible": [] if dt_compatible is None else dt_compatible,
            "dt_model": dt_model,
            "machine_arch": machine_arch,
        }
    )


def require_identity_engine() -> None:
    """Prove the role supports this operation before invoking even a host ADB query."""
    empty = classify_target_identity({})
    if empty != IdentityVerdict(
        "unverified_identity", False, (), _MESSAGES["missing_core"]
    ):
        raise _unavailable()
