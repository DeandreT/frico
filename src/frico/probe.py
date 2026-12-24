# SPDX-License-Identifier: MIT
"""Read-only PICO 4 first-device probe with strict identity verification and redaction."""

from __future__ import annotations

from dataclasses import dataclass
import json
import re
from typing import Any, Final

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

# Primary sources for stock standard PICO 4 identity aliases:
# - PICO 4 specs: https://www.picoxr.com/global/products/pico4/specs
# - FCC ID 2A5NV-A8110 (standard PICO 4) vs. 2A5NV-A9210 (PICO 4 Ultra): https://fccid.io/2A5NV
# - ByteDance GPL source baseline (`phoenix` codename, Qualcomm SXR2130P): https://github.com/bytedance/phoenix-kernel
# - Observed stock `getprop` dumps: https://github.com/alvr-org/ALVR/issues/1816
#   (`ro.product.model=A8110`, `ro.product.name=Phoenix_ovs`/`Phoenix_cn`) and
#   https://github.com/Igalia/wolvic/issues/673 (`ro.product.model=A8110`,
#   `ro.product.device=PICOA8110`, `ro.product.name=Phoenix`, also seen on PICO 4 Pro —
#   so `A8110` alone does not disambiguate Pro/Enterprise editions).
_PICO_VENDOR_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:^|[^a-z0-9])(?:pico|bytedance)(?:[^a-z0-9]|$)"
)
_STANDARD_PICO4_MODEL_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?:pico\s*4|(?:pico[\s_-]*)?a8110)$"
)
_STANDARD_PICO4_PRODUCT_TOKEN_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?:pico\s*4|(?:pico[\s_-]*)?a8110|phoenix(?:_(?:ovs|cn|eu|us|jp|kr|global))?)$"
)
_A8110_RE: Final[re.Pattern[str]] = re.compile(r"^(?:pico[\s_-]*)?a8110$")
_PHOENIX_TOKEN_RE: Final[re.Pattern[str]] = re.compile(
    r"^phoenix(?:_(?:ovs|cn|eu|us|jp|kr|global))?$"
)

_ARM64_ABIS: Final[frozenset[str]] = frozenset({"arm64-v8a", "aarch64"})
_ALLOWED_ARM_ABILIST: Final[frozenset[str]] = frozenset(
    {"arm64-v8a", "aarch64", "armeabi-v7a", "armeabi"}
)
_ARM64_MACHINE_ARCHS: Final[frozenset[str]] = frozenset({"aarch64", "arm64"})

# Conservative PICO sibling variant markers (checked in addition to strict model/device/name allowlists).
_OTHER_PICO_VARIANT_PATTERNS: Final[tuple[tuple[str, str], ...]] = (
    (
        r"(?:^|[^a-z0-9])(?:pico\s*4\s*ultra|pico4[_\-\s]*ultra|4\s*ultra|pico4u|ultra|a9210)(?:[^a-z0-9]|$)",
        "PICO 4 Ultra",
    ),
    (
        r"(?:^|[^a-z0-9])(?:pico\s*4\s*enterprise|pico4[_\-\s]*enterprise|pico\s*4e|pico4e|a8110[\-_]?e|enterprise)(?:[^a-z0-9]|$)",
        "PICO 4 Enterprise",
    ),
    (
        r"(?:^|[^a-z0-9])(?:pico\s*4\s*pro|pico4[_\-\s]*pro|pro)(?:[^a-z0-9]|$)",
        "PICO 4 Pro",
    ),
    (
        r"(?:^|[^a-z0-9])(?:neo\s*[23]?|neo[23]|pico\s*g[23]|pico\s*[12356789]|pico[12356789])(?:[^a-z0-9]|$)",
        "other PICO headset generation",
    ),
)

# Small set of common non-PICO vendor markers (positive allowlists already reject unknown vendors/models).
_COMMON_NON_PICO_VENDORS: Final[tuple[str, ...]] = (
    "google",
    "samsung",
    "meta",
    "oculus",
    "valve",
    "xiaomi",
    "oneplus",
    "sony",
    "htc",
    "apple",
    "motorola",
    "lenovo",
    "huawei",
    "emulator",
    "goldfish",
    "ranchu",
    "cuttlefish",
)

# Expected Qualcomm XR2 Gen 1 / SM8250 (Kona) family platform/hardware hints.
_COMPATIBLE_PLATFORM_HINTS: Final[tuple[str, ...]] = (
    "kona",
    "sm8250",
    "sxr2130",
    "qrb5165",
    "qcom",
)
_CONFLICTING_QCOM_AND_OTHER_SOCS: Final[tuple[str, ...]] = (
    "sm8750",
    "sm8650",
    "pineapple",
    "sm8550",
    "kalama",
    "sxr2230",
    "anorak",
    "sm8450",
    "taro",
    "sm8350",
    "lahaina",
    "sm8150",
    "tensor",
    "exynos",
    "ranchu",
    "goldfish",
    "x86",
)


def _matches_token(text: str, token: str) -> bool:
    return bool(re.search(rf"(?:^|[^a-z0-9]){re.escape(token)}(?:[^a-z0-9]|$)", text))


@dataclass(frozen=True)
class IdentityVerdict:
    """Result of strict standard PICO 4 identity verification."""

    status: str  # confirmed_pico4_candidate | pico_other_variant | non_pico_device | unverified_identity
    allowed: bool
    matched_signals: tuple[str, ...]
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "allowed": self.allowed,
            "matched_signals": list(self.matched_signals),
            "reason": self.reason,
        }


def classify_target_identity(
    props: dict[str, str],
    dt_compatible: list[str] | None = None,
    dt_model: str | None = None,
    machine_arch: str | None = None,
) -> IdentityVerdict:
    """Strictly classify target identity using conservative source-backed allowlists.

    Fails closed (allowed=False) for non-PICO devices, missing/conflicting vendor fields,
    sibling or unrecognized PICO models/devices/names (codenames cannot override conflicting
    or unknown models), conflicting SoC/hardware fields, ABI/arch mismatches, or empty inputs.
    Reasons never echo raw unknown device strings.
    """
    manufacturer = props.get("ro.product.manufacturer", "").strip().lower()
    brand = props.get("ro.product.brand", "").strip().lower()
    model = props.get("ro.product.model", "").strip().lower()
    device = props.get("ro.product.device", "").strip().lower()
    name = props.get("ro.product.name", "").strip().lower()
    platform = props.get("ro.board.platform", "").strip().lower()
    hardware = props.get("ro.hardware", "").strip().lower()
    boot_hardware = props.get("ro.boot.hardware", "").strip().lower()
    abi = props.get("ro.product.cpu.abi", "").strip().lower()
    abilist_raw = props.get("ro.product.cpu.abilist", "").strip().lower()
    dt_comp_list = [
        entry.strip().lower()
        for entry in (dt_compatible or [])
        if entry and entry.strip()
    ]
    dt_comp_text = " ".join(dt_comp_list)
    dt_model_text = (dt_model or "").strip().lower()
    arch = (machine_arch or "").strip().lower()

    identity_blob = " ".join(
        part
        for part in (manufacturer, brand, model, device, name, dt_model_text)
        if part
    )
    variant_blob = " ".join(
        part for part in (model, device, name, dt_model_text, dt_comp_text) if part
    )
    platform_blob = " ".join(
        part for part in (platform, hardware, boot_hardware, dt_comp_text) if part
    )

    if not identity_blob.strip():
        return IdentityVerdict(
            status="unverified_identity",
            allowed=False,
            matched_signals=(),
            reason="Device did not return core product identity properties; refusing to guess target.",
        )

    # 1. Reject known non-PICO vendors in any identity field without echoing raw values.
    if any(
        _matches_token(identity_blob, vendor) for vendor in _COMMON_NON_PICO_VENDORS
    ):
        return IdentityVerdict(
            status="non_pico_device",
            allowed=False,
            matched_signals=(),
            reason="Attached device identifies as a non-PICO device; refusing to probe non-target hardware.",
        )

    # 2. Verify vendor proof strictly from manufacturer/brand (model cannot prove vendor).
    if manufacturer and not _PICO_VENDOR_RE.search(manufacturer):
        return IdentityVerdict(
            status="non_pico_device",
            allowed=False,
            matched_signals=(),
            reason=(
                "Reported ro.product.manufacturer is not PICO or ByteDance; "
                "refusing non-target or conflicting vendor identity."
            ),
        )
    if brand and not _PICO_VENDOR_RE.search(brand):
        return IdentityVerdict(
            status="non_pico_device",
            allowed=False,
            matched_signals=(),
            reason=(
                "Reported ro.product.brand is not PICO or ByteDance; "
                "refusing non-target or conflicting vendor identity."
            ),
        )
    has_pico_vendor = bool(manufacturer or brand)

    # 3. Explicitly reject recognized PICO sibling variants across all product/DT fields.
    for pattern, variant_label in _OTHER_PICO_VARIANT_PATTERNS:
        if re.search(pattern, variant_blob):
            return IdentityVerdict(
                status="pico_other_variant",
                allowed=False,
                matched_signals=(),
                reason=(
                    f"Detected sibling headset variant ({variant_label}), not a standard PICO 4. "
                    "Stopping to avoid mismatched hardware assumptions."
                ),
            )

    # 4. Enforce strict allowlist on present model/device/name so codename cannot override conflicts.
    if model and not _STANDARD_PICO4_MODEL_RE.fullmatch(model):
        return IdentityVerdict(
            status="pico_other_variant" if has_pico_vendor else "non_pico_device",
            allowed=False,
            matched_signals=(),
            reason=(
                "Reported ro.product.model does not match a verified standard PICO 4 identifier "
                "('PICO 4' or 'A8110'); codename alone cannot override an unrecognized or conflicting model."
            ),
        )
    if device and not _STANDARD_PICO4_PRODUCT_TOKEN_RE.fullmatch(device):
        return IdentityVerdict(
            status="pico_other_variant" if has_pico_vendor else "non_pico_device",
            allowed=False,
            matched_signals=(),
            reason=(
                "Reported ro.product.device does not match a verified standard PICO 4 identifier "
                "('PICO 4', 'A8110', 'PICOA8110', or 'phoenix')."
            ),
        )
    if name and not _STANDARD_PICO4_PRODUCT_TOKEN_RE.fullmatch(name):
        return IdentityVerdict(
            status="pico_other_variant" if has_pico_vendor else "non_pico_device",
            allowed=False,
            matched_signals=(),
            reason=(
                "Reported ro.product.name does not match a verified standard PICO 4 identifier "
                "('PICO 4', 'A8110', or 'Phoenix')."
            ),
        )

    # 5. Reject ABI, abilist, and runtime architecture mismatches.
    if abi and abi not in _ARM64_ABIS:
        return IdentityVerdict(
            status="non_pico_device",
            allowed=False,
            matched_signals=(),
            reason="Target primary CPU ABI is not ARM64 Little Endian (expected arm64-v8a).",
        )
    if abilist_raw:
        abi_entries = [
            entry.strip() for entry in abilist_raw.split(",") if entry.strip()
        ]
        if (
            not abi_entries
            or any(entry not in _ALLOWED_ARM_ABILIST for entry in abi_entries)
            or abi_entries[0] not in _ARM64_ABIS
            or (abi and abi_entries[0] != abi)
        ):
            return IdentityVerdict(
                status="non_pico_device",
                allowed=False,
                matched_signals=(),
                reason="Target ro.product.cpu.abilist conflicts with expected ARM64 Little Endian ABI.",
            )
    if arch and arch not in _ARM64_MACHINE_ARCHS:
        return IdentityVerdict(
            status="non_pico_device",
            allowed=False,
            matched_signals=(),
            reason="Observed runtime machine architecture conflicts with ARM64 Little Endian (expected aarch64).",
        )

    # 6. Reject conflicting or incompatible SoC/hardware/DT identity fields.
    if any(conflict in platform_blob for conflict in _CONFLICTING_QCOM_AND_OTHER_SOCS):
        return IdentityVerdict(
            status="pico_other_variant" if has_pico_vendor else "non_pico_device",
            allowed=False,
            matched_signals=(),
            reason="Reported SoC or hardware platform conflicts with standard PICO 4 SM8250/Kona-class hardware.",
        )
    for field_name, field_val in (
        ("ro.board.platform", platform),
        ("ro.hardware", hardware),
        ("ro.boot.hardware", boot_hardware),
    ):
        if field_val and not any(
            hint in field_val for hint in _COMPATIBLE_PLATFORM_HINTS
        ):
            return IdentityVerdict(
                status="pico_other_variant" if has_pico_vendor else "non_pico_device",
                allowed=False,
                matched_signals=(),
                reason=(
                    f"Reported {field_name} does not match Qualcomm XR2 Gen 1 / "
                    "SM8250-class hardware."
                ),
            )
    if dt_comp_list and not any(
        token in entry
        for entry in dt_comp_list
        for token in ("kona", "sm8250", "sxr2130", "qrb5165", "phoenix", "pico")
    ):
        return IdentityVerdict(
            status="pico_other_variant" if has_pico_vendor else "non_pico_device",
            allowed=False,
            matched_signals=(),
            reason="Device-tree compatible strings do not match standard PICO 4 / SM8250-class hardware.",
        )

    # 7. Require independent vendor proof, verified standard PICO 4 / A8110 / phoenix signal, and ARM64 ABI.
    signals: list[str] = []
    if has_pico_vendor:
        signals.append("vendor:pico_or_bytedance")

    has_pico4_label = bool(
        (model and re.fullmatch(r"pico\s*4", model))
        or (device and re.fullmatch(r"pico\s*4", device))
        or (name and re.fullmatch(r"pico\s*4", name))
        or re.search(r"\bpico\s*4\b|\bpico4\b", dt_model_text)
    )
    has_a8110_marker = bool(
        (model and _A8110_RE.fullmatch(model))
        or (device and _A8110_RE.fullmatch(device))
        or (name and _A8110_RE.fullmatch(name))
    )
    has_phoenix_codename = bool(
        (device and _PHOENIX_TOKEN_RE.fullmatch(device))
        or (name and _PHOENIX_TOKEN_RE.fullmatch(name))
        or re.search(r"(?:^|[^a-z0-9])phoenix(?:[^a-z0-9]|$)", dt_comp_text)
    )
    if has_pico4_label:
        signals.append("model:pico4")
    if has_a8110_marker:
        signals.append("model:a8110")
    if has_phoenix_codename:
        signals.append("codename:phoenix")

    if abi in _ARM64_ABIS:
        signals.append("abi:arm64")

    if any(hint in platform_blob for hint in _COMPATIBLE_PLATFORM_HINTS):
        signals.append("platform:qcom_xr2_sm8250_family")

    if (
        has_pico_vendor
        and (has_pico4_label or has_a8110_marker or has_phoenix_codename)
        and "abi:arm64" in signals
    ):
        if has_a8110_marker:
            reason = (
                "Device matches standard PICO 4 candidate criteria (PICO/ByteDance vendor, "
                "A8110/PICO 4 family identifier, ARM64 ABI, no conflicting variant or SoC). "
                "Note: A8110/Phoenix properties alone do not disambiguate PICO 4 Enterprise or "
                "Pro editions; owner confirmation of physical headset edition is still required."
            )
        else:
            reason = (
                "Device matches standard PICO 4 candidate criteria (PICO/ByteDance manufacturer/brand, "
                "standard PICO 4 or phoenix marker, ARM64 ABI, no conflicting variant, ABI, or SoC)."
            )
        return IdentityVerdict(
            status="confirmed_pico4_candidate",
            allowed=True,
            matched_signals=tuple(signals),
            reason=reason,
        )

    return IdentityVerdict(
        status="unverified_identity",
        allowed=False,
        matched_signals=tuple(signals),
        reason=(
            "Target properties are insufficient to confirm a standard PICO 4 "
            "(requires PICO/ByteDance manufacturer or brand, verified PICO 4/A8110/phoenix marker, "
            "and ARM64 ABI). Stopping safely rather than assuming identity."
        ),
    )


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

    validated_serial: str
    if usb:
        client = ReadOnlyAdbClient(adb_bin=adb_bin, timeout=timeout)
        validated_serial = client.resolve_single_usb_target()
    else:
        try:
            validated_serial = validate_usb_serial(serial)
        except ValidationError as exc:
            raise SafetyStopError(
                code="INVALID_SERIAL_SELECTOR",
                reason=str(exc),
                remediation="Connect a single headset with `--usb`, or pass a valid local USB serial via `--serial`.",
            ) from exc
        client = ReadOnlyAdbClient(adb_bin=adb_bin, timeout=timeout)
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

    verdict = classify_target_identity(identity_props)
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
