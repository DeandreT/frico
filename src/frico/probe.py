# SPDX-License-Identifier: MIT
"""Read-only PICO 4 first-device probe with strict identity verification and redaction."""

from __future__ import annotations

import json
from typing import Any, Final

from ._probe_identity import (
    IdentityVerdict,
    classify_target_identity,
    require_identity_engine,
)
from .adb import ReadOnlyAdbClient, SafetyStopError
from .sanitize import (
    BOOT_AND_OS_PROPS,
    IDENTITY_PROPS,
    ValidationError,
    parse_memtotal_mib,
    sanitize_dt_compatible,
    sanitize_text,
    validate_usb_serial,
)

SCHEMA_VERSION: Final[str] = "frico.probe.v1"


def _assert_no_serial_leak(payload: dict[str, object], raw_serial: str) -> None:
    """Defense-in-depth invariant: raw serial must never appear in emitted output."""
    if len(raw_serial) < 4:
        return
    serialized = json.dumps(payload, sort_keys=True)
    if raw_serial.lower() in serialized.lower():
        raise SafetyStopError(
            code="REDACTION_INVARIANT_VIOLATION",
            reason="Internal redaction check detected target serial in sanitized payload; output aborted.",
            remediation="Do not share output; inspect sanitizer logic before retrying.",
        )


def run_read_only_probe(
    serial: str | None = None,
    *,
    usb: bool = False,
    adb_bin: str | None = None,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Execute the least-privilege, read-only first probe against an explicit USB PICO 4.

    Requires either `usb=True` (exactly one connected, verified, authorized physical USB
    headset) or an explicit `serial` (for multi-device setups), never both or neither.
    Raises SafetyStopError on any invalid/ambiguous selector, remote ADB server override,
    non-USB transport, unauthorized/missing device, non-PICO or sibling-variant mismatch,
    or redaction failure. Non-target stops emit only minimal sanitized status metadata.
    """
    if usb and serial is not None:
        raise SafetyStopError(
            code="CONFLICTING_TARGET_SELECTORS",
            reason="Specify either --usb or --serial, not both.",
            remediation="Use `--usb` when one USB headset is connected, or `--serial` when selecting among multiple USB devices.",
        )
    if not usb and serial is None:
        raise SafetyStopError(
            code="MISSING_TARGET_SELECTOR",
            reason="Explicit target selection is required (--usb or --serial).",
            remediation="Pass `--usb` for a single connected USB headset, or `--serial` when multiple USB devices are attached.",
        )

    validated_serial = None
    if not usb:
        try:
            validated_serial = validate_usb_serial(serial)
        except ValidationError as exc:
            raise SafetyStopError(
                code="INVALID_SERIAL_SELECTOR",
                reason=str(exc),
                remediation="Connect a single headset with `--usb`, or pass a valid local USB serial via `--serial`.",
            ) from exc
    client = ReadOnlyAdbClient(adb_bin=adb_bin, timeout=timeout)
    require_identity_engine()
    if validated_serial is None:
        validated_serial = client.resolve_single_usb_target()
    else:
        # Gate 1: Explicit target verification (exact unique verified physical USB `device`).
        client.verify_explicit_target(validated_serial)

    # Gate 2: Minimal identity-only read before querying any further system info.
    identity_props: dict[str, str] = {}
    for prop in IDENTITY_PROPS:
        raw_val = client.read_allowed_prop(validated_serial, prop)
        if raw_val is not None:
            cleaned = sanitize_text(raw_val, redact_serial=validated_serial)
            if cleaned:
                identity_props[prop] = cleaned

    verdict: IdentityVerdict = classify_target_identity(identity_props)
    if not verdict.allowed:
        stop_details: dict[str, object] = {
            "identity_status": verdict.status,
            "matched_signals": list(verdict.matched_signals),
        }
        _assert_no_serial_leak(stop_details, validated_serial)
        raise SafetyStopError(
            code=f"IDENTITY_STOP_{verdict.status.upper()}",
            reason=verdict.reason,
            remediation=(
                "Verify you selected a standard PICO 4 headset (not PICO 4 Ultra, "
                "PICO 4 Enterprise, or another Android device) before proceeding."
            ),
            details=stop_details,
        )

    # Gate 3: Read remaining allowlisted boot/OS metadata and non-privileged /proc info.
    boot_props: dict[str, str] = {}
    for prop in BOOT_AND_OS_PROPS:
        raw_val = client.read_allowed_prop(validated_serial, prop)
        if raw_val is not None:
            cleaned = sanitize_text(raw_val, redact_serial=validated_serial)
            if cleaned:
                boot_props[prop] = cleaned

    kernel_release_raw = client.read_uname(validated_serial, "-r")
    machine_arch_raw = client.read_uname(validated_serial, "-m")
    kernel_release = (
        sanitize_text(kernel_release_raw, redact_serial=validated_serial)
        if kernel_release_raw
        else None
    )
    machine_arch = (
        sanitize_text(machine_arch_raw, redact_serial=validated_serial)
        if machine_arch_raw
        else None
    )

    mem_bytes, mem_status = client.read_proc_bytes(validated_serial, "/proc/meminfo")
    mem_total_mib: int | None = None
    if mem_status == "ok" and mem_bytes is not None:
        mem_total_mib = parse_memtotal_mib(mem_bytes.decode("utf-8", errors="replace"))

    dt_comp_bytes, dt_comp_status = client.read_proc_bytes(
        validated_serial, "/proc/device-tree/compatible"
    )
    dt_compatible: list[str] = []
    if dt_comp_status == "ok" and dt_comp_bytes is not None:
        dt_compatible = sanitize_dt_compatible(
            dt_comp_bytes, redact_serial=validated_serial
        )

    dt_model_bytes, dt_model_status = client.read_proc_bytes(
        validated_serial, "/proc/device-tree/model"
    )
    dt_model: str | None = None
    if dt_model_status == "ok" and dt_model_bytes is not None:
        cleaned_model = sanitize_text(
            dt_model_bytes.decode("utf-8", errors="replace"),
            redact_serial=validated_serial,
        )
        dt_model = cleaned_model or None

    # Re-evaluate identity if device-tree strings or runtime architecture conflicted.
    final_verdict = classify_target_identity(
        identity_props,
        dt_compatible=dt_compatible,
        dt_model=dt_model,
        machine_arch=machine_arch,
    )
    if not final_verdict.allowed:
        runtime_stop_details: dict[str, object] = {
            "identity_status": final_verdict.status,
            "matched_signals": list(final_verdict.matched_signals),
        }
        _assert_no_serial_leak(runtime_stop_details, validated_serial)
        raise SafetyStopError(
            code=f"IDENTITY_STOP_{final_verdict.status.upper()}",
            reason=final_verdict.reason,
            remediation="Observed runtime or device-tree metadata conflicted with standard PICO 4 criteria; stopping safely.",
            details=runtime_stop_details,
        )

    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "mode": "read_only_adb_first_probe",
        "target_selection": "explicit_usb_verified_redacted",
        "privacy_guarantees": {
            "serial_emitted": False,
            "privileged_escalation_attempted": False,
            "mutating_commands_executed": False,
        },
        "identity": final_verdict.to_dict(),
        "properties": {
            "identity": identity_props,
            "boot_and_os": boot_props,
        },
        "runtime_observed": {
            "kernel_release": kernel_release,
            "machine_arch": machine_arch,
            "mem_total_mib": mem_total_mib,
            "meminfo_status": mem_status,
            "device_tree": {
                "compatible_status": dt_comp_status,
                "compatible": dt_compatible,
                "model_status": dt_model_status,
                "model": dt_model,
            },
        },
    }

    _assert_no_serial_leak(report, validated_serial)
    return report
