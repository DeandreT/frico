# SPDX-License-Identifier: MIT
"""Compatibility matrix and port readiness gate evaluator (PICO 4 -> Steam Frame OS)."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from .probe import SCHEMA_VERSION, classify_target_identity
from .recovery import verify_recovery_manifest

_KERNEL_VER_RE: Final[re.Pattern[str]] = re.compile(r"^(\d+)\.(\d+)(?:\.(\d+))?")
_ARM64_ABIS: Final[frozenset[str]] = frozenset({"arm64-v8a", "aarch64"})
_ALLOWED_ARM_ABILIST: Final[frozenset[str]] = frozenset(
    {"arm64-v8a", "aarch64", "armeabi-v7a", "armeabi"}
)
_ARM64_MACHINE_ARCHS: Final[frozenset[str]] = frozenset({"aarch64", "arm64"})

MIN_RUST_KERNEL: Final[tuple[int, int]] = (6, 1)

# Primary-source grounded compatibility matrix (verified facts vs. community reports vs. Frico unknowns).
COMPATIBILITY_MATRIX: Final[tuple[dict[str, str], ...]] = (
    {
        "subsystem": "Target Identification",
        "steam_frame_reference": "Valve Steam Frame (Qualcomm Snapdragon 8 Gen 3, ARM64; marketed as SteamOS 3, distinct from Deckard 0.x repo/recovery versions)",
        "pico4_confirmed_fact": "Standard PICO 4 (Qualcomm Snapdragon XR2 Gen 1 per PICO 4 specs; FCC 2A5NV-A8110; stock props use A8110 / PICOA8110 / Phoenix*; bytedance/phoenix-kernel targets SXR2130P)",
        "unknowns_and_gaps": "Live unit properties are unknown until probed; A8110/Phoenix properties alone do not disambiguate PICO 4 Enterprise or Pro editions",
        "readiness": "PROBE_READY",
    },
    {
        "subsystem": "CPU Architecture",
        "steam_frame_reference": "ARM64 / AArch64 (Snapdragon 8 Gen 3; exact userspace ISA/feature baseline varies by channel and binary)",
        "pico4_confirmed_fact": "64-bit ARM (Snapdragon XR2 Gen 1, 8-core up to 2.84 GHz per PICO 4 specs)",
        "unknowns_and_gaps": "AArch64 alone does not prove ARMv8/ARMv9 ISA extensions, page size, or userspace feature compatibility",
        "readiness": "AARCH64_FEATURES_UNKNOWN",
    },
    {
        "subsystem": "Boot & Recovery",
        "steam_frame_reference": "Official Valve SteamOS installation/repair workflow for Steam Frame hardware (Deckard 0.x recovery images are separate from SteamOS 3 branding)",
        "pico4_confirmed_fact": "Public PICO developer docs cover app/SDK setup rather than consumer bootloader unlock or OS rollback",
        "unknowns_and_gaps": "Frico has not verified physical hardware, live lock state, or any vendor-supported consumer boot/rollback path; security bypasses are forbidden",
        "readiness": "HARD_BLOCKER",
    },
    {
        "subsystem": "Kernel & Rust Modules",
        "steam_frame_reference": "Valve ARM64 Linux snapshots (e.g. linux-valve 7.2 / linux-72-deckard in Deckard 0.x channels; distinct from SteamOS 3 branding)",
        "pico4_confirmed_fact": "Published GPL baseline bytedance/phoenix-kernel is Linux 4.19.81 (not proof of installed live version); community overpressure/linux phoenix/7.2 (pinned commit dc26a086d9744a3fbc6f0adedd0927ea4422a67f in kernel.json) builds sm8250-pico4-phoenix.dtb matching Frico's local board/ DTB build exactly",
        "unknowns_and_gaps": "Live installed kernel version and CONFIG_RUST state are unknown; existing upstream/community C drivers do not require Rust — Rust (CONFIG_RUST, Linux >= 6.1 ARM64 LE) applies only to newly written Frico kernel modules",
        "readiness": "DTB_MATCHED_HW_UNVERIFIED",
    },
    {
        "subsystem": "Display & GPU",
        "steam_frame_reference": "Dual 2160x2160 LCD (per eye) on Snapdragon 8 Gen 3",
        "pico4_confirmed_fact": "Dual 2.56\" 2160x2160 LCD (72/90 Hz, 105 deg FOV pancake lenses, 62-72 mm IPD); Mesa Freedreno/Turnip supports Adreno 6xx; community docs (docs.overpressure.org/phoenix/docs/internals/kernel/) report working PICO 4 display + drm/msm + Turnip on phoenix/7.2",
        "unknowns_and_gaps": "Frico has not verified physical PICO 4 display hardware, panel revisions, optical distortion, or motorized IPD on hardware",
        "readiness": "COMMUNITY_REPORTED_UNVERIFIED",
    },
    {
        "subsystem": "Tracking & Controllers",
        "steam_frame_reference": "Steam Frame wireless VR headset and controller stack",
        "pico4_confirmed_fact": "6DoF headset tracking and controllers (PICO 4 specs); community docs (docs.overpressure.org/phoenix/docs/internals/kernel/, session/) report camera/IMU tracking via Monado + owner-supplied components and SteamVR sessions on PICO 4",
        "unknowns_and_gaps": "Frico has not verified physical cameras, IMU, tracking, or SteamVR sessions on hardware and does not redistribute vendor or Valve components",
        "readiness": "COMMUNITY_REPORTED_UNVERIFIED",
    },
    {
        "subsystem": "Audio",
        "steam_frame_reference": "Dual stereo speakers per side on Steam Frame",
        "pico4_confirmed_fact": "Dual stereo speakers and dual microphones (PICO 4 specs); community docs (docs.overpressure.org/phoenix/docs/internals/audio/) report SM8250 SoundWire/ADSP audio with owner-supplied calibration and PipeWire suspend-capture work",
        "unknowns_and_gaps": "Frico has not verified physical PICO 4 audio playback/capture or vendor ADSP calibration on hardware",
        "readiness": "COMMUNITY_REPORTED_UNVERIFIED",
    },
    {
        "subsystem": "Networking",
        "steam_frame_reference": "Steam Frame wireless streaming and headset networking",
        "pico4_confirmed_fact": "Wi-Fi 6 (dual-band 2.4/5 GHz 2x2 MIMO) and Bluetooth 5.1 (PICO 4 specs); community docs (docs.overpressure.org/phoenix/docs/internals/network/) report QCA6390 Wi-Fi via ath11k using owner-supplied firmware/board data plus USB networking",
        "unknowns_and_gaps": "Frico has not verified QCA6390 Wi-Fi/BT hardware or owner-supplied firmware extraction on physical hardware",
        "readiness": "COMMUNITY_REPORTED_UNVERIFIED",
    },
    {
        "subsystem": "Runtime & Memory",
        "steam_frame_reference": "SteamOS 3 marketing / Deckard 0.x ARM64 userspace on 16 GB RAM",
        "pico4_confirmed_fact": "8 GB RAM (half of Steam Frame's 16 GB RAM); community docs (docs.overpressure.org/phoenix/docs/internals/userspace/) report SteamOS-compatible ARM64 userspace with zstd zram tuning on ~7.6 GiB usable RAM",
        "unknowns_and_gaps": "Frico has not verified standalone memory behavior or SteamVR workloads on physical PICO 4 hardware",
        "readiness": "CONSTRAINED",
    },
    {
        "subsystem": "OS Artifacts & Licensing",
        "steam_frame_reference": "Public SteamOS FOSS package hosting (gitlab.steamos.cloud) plus proprietary Valve Steam Client/SteamVR components under Valve EULA/SSA (Deckard 0.x channels kept distinct from SteamOS 3 branding)",
        "pico4_confirmed_fact": "GPL-2.0 bytedance/phoenix-kernel baseline and community overpressure/linux phoenix/7.2 tree plus proprietary PICO OS and Qualcomm firmware blobs",
        "unknowns_and_gaps": "Original Frico code is MIT-licensed; no proprietary Valve or vendor binaries may be redistributed; no license assigned to hypothetical unwritten modules",
        "readiness": "LICENSE_BOUNDARY_ENFORCED",
    },
    {
        "subsystem": "Owner Data Backup & Stock Recovery",
        "steam_frame_reference": "Official Valve SteamOS recovery and re-image path for Steam Frame hardware",
        "pico4_confirmed_fact": "Frico supports only a partial, verified private host backup of conservative fixed shared folders (DCIM, Pictures, Movies, Recordings, Documents, Download, download, Music — not full OS, app saves, settings, keys, or calibration, and PICO docs do not guarantee a fixed PICO-specific screenshots/recordings folder layout)",
        "unknowns_and_gaps": "No verified official full stock PICO OS rollback/recovery image or complete app-data backup is satisfied; verifying backed-up shared files alone never unlocks or implies device install readiness",
        "readiness": "HARD_BLOCKER",
    },
)


@dataclass(frozen=True)
class GateResult:
    """Structured outcome for a single port readiness gate."""

    gate_id: str
    title: str
    status: str  # PASS | WARN | BLOCKED | UNKNOWN
    summary: str
    evidence: dict[str, Any]
    next_action: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "gate_id": self.gate_id,
            "title": self.title,
            "status": self.status,
            "summary": self.summary,
            "evidence": self.evidence,
            "next_action": self.next_action,
        }


def parse_kernel_version(release: str | None) -> tuple[int, int, int] | None:
    """Parse Linux `uname -r` prefix into (major, minor, patch)."""
    if not release or not isinstance(release, str):
        return None
    match = _KERNEL_VER_RE.match(release.strip())
    if not match:
        return None
    major = int(match.group(1))
    minor = int(match.group(2))
    patch = int(match.group(3)) if match.group(3) is not None else 0
    return (major, minor, patch)


def _require_str_dict(container: dict[str, Any], key: str, label: str) -> dict[str, str]:
    if key not in container:
        return {}
    raw = container[key]
    if not isinstance(raw, dict):
        raise ValueError(f"Malformed probe report: '{label}' must be a JSON object.")
    result: dict[str, str] = {}
    for k, v in raw.items():
        if not isinstance(k, str) or not isinstance(v, str):
            raise ValueError(
                f"Malformed probe report: '{label}' must map string property names to string values."
            )
        result[k] = v
    return result


def _validate_optional_str(container: dict[str, Any], key: str, label: str) -> str | None:
    if key not in container or container[key] is None:
        return None
    val = container[key]
    if not isinstance(val, str):
        raise ValueError(f"Malformed probe report: '{label}' must be a string or null.")
    return val


def _validate_device_tree(runtime: dict[str, Any]) -> tuple[dict[str, Any], list[str], str | None]:
    raw_dt = runtime.get("device_tree")
    if raw_dt is None:
        return {}, [], None
    if not isinstance(raw_dt, dict):
        raise ValueError("Malformed probe report: 'runtime_observed.device_tree' must be a JSON object.")
    raw_comp = raw_dt.get("compatible")
    if raw_comp is None:
        dt_compatible: list[str] = []
    elif isinstance(raw_comp, list) and all(isinstance(item, str) for item in raw_comp):
        dt_compatible = raw_comp
    else:
        raise ValueError(
            "Malformed probe report: 'runtime_observed.device_tree.compatible' must be a list of strings."
        )
    dt_model = _validate_optional_str(raw_dt, "model", "runtime_observed.device_tree.model")
    return raw_dt, dt_compatible, dt_model


def assess_probe_report(
    report: dict[str, Any],
    *,
    backup_verification: Mapping[str, Any] | None = None,
    recovery_manifest: Path | None = None,
) -> dict[str, Any]:
    """Evaluate a sanitized `frico.probe.v1` JSON report against Steam Frame OS port gates.

    Re-evaluates identity and boot state directly from observed fields rather than blindly
    trusting precomputed flags, guards against malformed JSON structures/types, and fails
    closed on conflicting or incomplete evidence.
    """
    if not isinstance(report, dict) or report.get("schema_version") != SCHEMA_VERSION:
        raise ValueError(
            f"Unsupported or malformed probe report (expected schema_version='{SCHEMA_VERSION}')."
        )

    identity = report.get("identity")
    properties = report.get("properties")
    runtime = report.get("runtime_observed")
    if (
        not isinstance(identity, dict)
        or not isinstance(properties, dict)
        or not isinstance(runtime, dict)
    ):
        raise ValueError(
            "Probe report is missing required 'identity', 'properties', or 'runtime_observed' objects."
        )

    id_props = _require_str_dict(properties, "identity", "properties.identity")
    boot_props = _require_str_dict(properties, "boot_and_os", "properties.boot_and_os")

    krel = _validate_optional_str(runtime, "kernel_release", "runtime_observed.kernel_release")
    machine_arch = _validate_optional_str(runtime, "machine_arch", "runtime_observed.machine_arch")
    dt_info, dt_compatible, dt_model = _validate_device_tree(runtime)

    raw_mem = runtime.get("mem_total_mib")
    if raw_mem is not None and (isinstance(raw_mem, bool) or not isinstance(raw_mem, int)):
        raise ValueError("Malformed probe report: 'runtime_observed.mem_total_mib' must be an integer or null.")
    mem_mib: int | None = raw_mem

    raw_allowed = identity.get("allowed")
    raw_status = identity.get("status")
    reported_allowed = raw_allowed is True
    reported_status = "invalid_status"
    if isinstance(raw_status, str):
        reported_status = raw_status if raw_status in (
            "confirmed_pico4_candidate", "pico_other_variant", "non_pico_device", "unverified_identity"
        ) else "unrecognized_status"

    gates: list[GateResult] = []

    # 1. Target Identity Gate — always re-evaluate from observed fields.
    observed_verdict = classify_target_identity(
        id_props,
        dt_compatible=dt_compatible,
        dt_model=dt_model,
        machine_arch=machine_arch,
    )
    if (
        reported_allowed
        and reported_status == "confirmed_pico4_candidate"
        and observed_verdict.allowed
        and observed_verdict.status == "confirmed_pico4_candidate"
    ):
        uses_a8110 = "model:a8110" in observed_verdict.matched_signals
        id_summary = (
            "Observed identity fields match standard PICO 4 (A8110 family) candidate criteria; "
            "A8110/Phoenix properties alone do not disambiguate PICO 4 Enterprise or Pro editions."
            if uses_a8110
            else "Observed identity fields match standard PICO 4 candidate criteria with no detected conflicts."
        )
        gates.append(
            GateResult(
                gate_id="target_identity",
                title="Target Identity (Standard PICO 4)",
                status="PASS",
                summary=id_summary,
                evidence={
                    "identity_status": observed_verdict.status,
                    "matched_signals": list(observed_verdict.matched_signals),
                    "manufacturer": id_props.get("ro.product.manufacturer"),
                    "brand": id_props.get("ro.product.brand"),
                    "model": id_props.get("ro.product.model"),
                    "device": id_props.get("ro.product.device"),
                    "board_platform": id_props.get("ro.board.platform"),
                    "a8110_edition_disambiguated": False if uses_a8110 else None,
                },
                next_action=(
                    "Confirm physical headset is standard consumer PICO 4 (not Enterprise/Pro) "
                    "and retain sanitized observed properties as the local hardware reference."
                    if uses_a8110
                    else "Keep sanitized observed board/model properties as the local hardware reference."
                ),
            )
        )
    else:
        if not isinstance(raw_allowed, bool):
            block_summary = (
                "Reported identity.allowed is not a JSON boolean; refusing to trust non-boolean flags."
            )
        elif not reported_allowed or reported_status != "confirmed_pico4_candidate":
            block_summary = (
                f"Probe report did not authorize target identity (reported status='{reported_status}')."
            )
        else:
            block_summary = (
                f"Re-evaluation of observed identity fields failed ({observed_verdict.status}): "
                f"{observed_verdict.reason}"
            )
        gates.append(
            GateResult(
                gate_id="target_identity",
                title="Target Identity (Standard PICO 4)",
                status="BLOCKED",
                summary=block_summary,
                evidence={
                    "reported_status": reported_status,
                    "reported_allowed_is_true": reported_allowed,
                    "re_evaluated_status": observed_verdict.status,
                    "re_evaluated_allowed": observed_verdict.allowed,
                    "re_evaluated_reason": observed_verdict.reason,
                },
                next_action="Stop port activity for this report; verify a fresh sanitized probe from a standard PICO 4.",
            )
        )

    # 2. CPU Architecture Gate — AArch64 alone cannot prove ISA/feature compatibility.
    abi = id_props.get("ro.product.cpu.abi", "").strip().lower()
    abilist_raw = id_props.get("ro.product.cpu.abilist", "").strip().lower()
    arch = (machine_arch or "").strip().lower()

    abilist_ok = True
    if abilist_raw:
        abi_entries = [entry.strip() for entry in abilist_raw.split(",") if entry.strip()]
        abilist_ok = bool(
            abi_entries
            and all(entry in _ALLOWED_ARM_ABILIST for entry in abi_entries)
            and abi_entries[0] in _ARM64_ABIS
            and (not abi or abi_entries[0] == abi)
        )

    arch_ok = (not arch) or (arch in _ARM64_MACHINE_ARCHS)
    if abi in _ARM64_ABIS and abilist_ok and arch_ok:
        gates.append(
            GateResult(
                gate_id="cpu_architecture",
                title="CPU Architecture (AArch64 Base Only)",
                status="WARN",
                summary=(
                    "Observed AArch64 base architecture (arm64-v8a / aarch64), but AArch64 alone "
                    "does not prove ARMv8/ARMv9 ISA extension, page-size, or Steam Frame OS userspace compatibility."
                ),
                evidence={
                    "cpu_abi": abi or None,
                    "cpu_abilist": abilist_raw or None,
                    "uname_m": arch or None,
                    "isa_features_verified": False,
                },
                next_action=(
                    "Verify exact CPU ISA feature flags and userspace minimum architecture/page-size "
                    "requirements (see steamframe/ offline ELF and rootfs auditors)."
                ),
            )
        )
    else:
        gates.append(
            GateResult(
                gate_id="cpu_architecture",
                title="CPU Architecture (AArch64 Base Only)",
                status="BLOCKED",
                summary="Observed CPU ABI/architecture is missing, mismatched, or not ARM64 Little Endian.",
                evidence={
                    "cpu_abi": abi or None,
                    "cpu_abilist": abilist_raw or None,
                    "uname_m": arch or None,
                },
                next_action="Verify target hardware reports consistent ARM64 Little Endian ABI and uname -m.",
            )
        )

    # 3. Bootloader & Verified Boot Authorization Gate — fail closed on any conflict or partial signal.
    flash_locked = boot_props.get("ro.boot.flash.locked", "")
    vbmeta_state = boot_props.get("ro.boot.vbmeta.device_state", "")
    vboot_state = boot_props.get("ro.boot.verifiedbootstate", "")
    oem_unlock = boot_props.get("sys.oem_unlock_allowed", "")
    target_compatible = gates[0].status == "PASS" and gates[1].status != "BLOCKED"
    observed_boot_state = "unknown"

    def optional_boot_label(key: str, *allowed: str) -> str | None:
        value = boot_props.get(key, "").strip().lower()
        return (value if value in allowed else "unrecognized") if value else None

    boot_evidence = {
        "ro.boot.flash.locked": flash_locked if flash_locked in ("0", "1") else None,
        "ro.boot.vbmeta.device_state": vbmeta_state if vbmeta_state in ("locked", "unlocked") else None,
        "ro.boot.verifiedbootstate": vboot_state if vboot_state in ("green", "yellow", "orange", "red") else None,
        "sys.oem_unlock_allowed": oem_unlock if oem_unlock in ("0", "1") else None,
        "ro.build.ab_update": optional_boot_label("ro.build.ab_update", "true", "false"),
        "ro.boot.slot_suffix": optional_boot_label("ro.boot.slot_suffix", "_a", "_b", "a", "b"),
        "ro.boot.dynamic_partitions": optional_boot_label("ro.boot.dynamic_partitions", "true", "false"),
    }

    has_locked_signal = (
        flash_locked == "1"
        or vbmeta_state == "locked"
        or vboot_state in ("green", "yellow")
    )
    has_unlocked_signal = (
        flash_locked == "0"
        or vbmeta_state == "unlocked"
        or vboot_state == "orange"
    )
    has_unexpected_signal = (
        flash_locked not in ("", "0", "1")
        or vbmeta_state not in ("", "locked", "unlocked")
        or vboot_state not in ("", "green", "yellow", "orange")
    )

    if not target_compatible:
        status, classification = "BLOCKED", "unconfirmed_target"
        summary = "The report does not confirm a standard PICO 4 candidate; its boot state is not assessed."
        next_action = "Use a sanitized report with consistent standard PICO 4 and ARM64 identity evidence."
    elif has_unexpected_signal:
        status, classification = "BLOCKED", "unrecognized_state"
        summary = "Bootloader or Verified Boot properties contain an unrecognized or error state."
        next_action = "Check the sanitized boot properties for unsupported values."
    elif has_locked_signal and has_unlocked_signal:
        status, classification = "BLOCKED", "conflicting_signals"
        summary = "The report contains conflicting locked and unlocked boot properties."
        next_action = "Resolve the conflicting boot properties before drawing a conclusion."
    elif flash_locked == "0" and vbmeta_state == "unlocked" and vboot_state == "orange":
        status, classification = "WARN", "consistent_unlocked_not_sufficient"
        observed_boot_state = "unlocked"
        summary = (
            "The probe reports an already-unlocked bootloader. This observation does not verify "
            "a non-mutating way to boot Linux or authorize a device change."
        )
        next_action = (
            "Review local recovery references and independently establish a non-mutating Linux boot "
            "path before considering on-device diagnostics."
        )
    elif has_locked_signal:
        status, classification = "BLOCKED", "locked_or_verified_boot"
        if flash_locked == "1" and vbmeta_state == "locked" and vboot_state in ("green", "yellow"):
            observed_boot_state = "locked"
        summary = "The report contains locked bootloader or active Verified Boot indicators."
        next_action = "Use host-side kernel and userspace checks."
    elif has_unlocked_signal:
        status, classification = "BLOCKED", "partial_unlock_signal"
        summary = "The reported unlock indicators are incomplete."
        next_action = "Check all three boot properties in the sanitized probe report."
    else:
        status, classification = "BLOCKED", "absent_lock_state"
        summary = "The report has no bootloader lock properties."
        next_action = "Check whether the sanitized probe report contains the three boot properties."

    boot_evidence["state_classification"] = classification
    gates.append(
        GateResult(
            gate_id="bootloader_authorization",
            title="Bootloader & Verified Boot Gate",
            status=status,
            summary=summary,
            evidence=boot_evidence,
            next_action=next_action,
        )
    )

    # 4. Kernel Baseline & Rust Policy Gate
    # Note: Using existing upstream/community Linux drivers does NOT require Rust (CONFIG_RUST);
    # Rust is required only for newly written Frico kernel modules.
    parsed_kver = parse_kernel_version(krel)
    if parsed_kver is None:
        gates.append(
            GateResult(
                gate_id="kernel_and_rust_support",
                title="Kernel Baseline & New-Module Rust Readiness",
                status="UNKNOWN",
                summary=(
                    "Running kernel release was unavailable or unparseable; installed kernel version "
                    "and CONFIG_RUST state (needed only for newly written Frico kernel modules) are unknown."
                ),
                evidence={
                    "kernel_release": krel,
                    "rust_required_for_existing_upstream_drivers": False,
                    "config_rust_verified": False,
                },
                next_action=(
                    "Confirm live running kernel version; use existing upstream/community drivers "
                    "without requiring Rust, and verify CONFIG_RUST=y only when writing new Frico kernel modules."
                ),
            )
        )
    elif (parsed_kver[0], parsed_kver[1]) < MIN_RUST_KERNEL:
        gates.append(
            GateResult(
                gate_id="kernel_and_rust_support",
                title="Kernel Baseline & New-Module Rust Readiness",
                status="BLOCKED",
                summary=(
                    f"Observed running kernel {parsed_kver[0]}.{parsed_kver[1]}.{parsed_kver[2]} predates "
                    "modern mainline SM8250 DRM/board support and Linux >= 6.1 CONFIG_RUST "
                    "(required only for newly written Frico kernel modules)."
                ),
                evidence={
                    "kernel_release": krel,
                    "parsed_version": list(parsed_kver),
                    "min_rust_kernel": "6.1",
                    "rust_required_for_existing_upstream_drivers": False,
                    "config_rust_verified": False,
                },
                next_action=(
                    "Target a modern ARM64 kernel tree (e.g. audited via board/ against overpressure/linux phoenix/7.2); "
                    "existing upstream/community drivers do not require Rust, while any newly written Frico kernel module "
                    "requires verified CONFIG_RUST=y on Linux >= 6.1."
                ),
            )
        )
    else:
        gates.append(
            GateResult(
                gate_id="kernel_and_rust_support",
                title="Kernel Baseline & New-Module Rust Readiness",
                status="UNKNOWN",
                summary=(
                    f"Observed kernel {parsed_kver[0]}.{parsed_kver[1]}.{parsed_kver[2]} is >= 6.1; "
                    "existing upstream/community drivers do not require Rust, while live CONFIG_RUST "
                    "configuration (needed only for newly written Frico kernel modules) is unknown from a read-only probe."
                ),
                evidence={
                    "kernel_release": krel,
                    "parsed_version": list(parsed_kver),
                    "rust_required_for_existing_upstream_drivers": False,
                    "config_rust_verified": False,
                },
                next_action=(
                    "Audit a Kbuild-resolved .config via `board/` (`frico_board audit` / `rust-check`) "
                    "before writing any new Rust kernel module."
                ),
            )
        )

    # 5. Memory Headroom Gate (vs Steam Frame 16 GB RAM)
    if mem_mib is None or mem_mib <= 0:
        gates.append(
            GateResult(
                gate_id="memory_headroom",
                title="Memory Headroom vs. Steam Frame (16 GB)",
                status="UNKNOWN",
                summary="Could not read MemTotal from /proc/meminfo.",
                evidence={"mem_total_mib": mem_mib, "meminfo_status": runtime.get("meminfo_status")},
                next_action="Confirm live RAM capacity (standard PICO 4 specs list 8 GB RAM).",
            )
        )
    elif mem_mib < 6000:
        gates.append(
            GateResult(
                gate_id="memory_headroom",
                title="Memory Headroom vs. Steam Frame (16 GB)",
                status="BLOCKED",
                summary=f"Observed {mem_mib} MiB RAM is below expected standard PICO 4 8 GB class.",
                evidence={"mem_total_mib": mem_mib, "steam_frame_reference_mib": 16384},
                next_action="Verify hardware memory configuration before planning standalone workloads.",
            )
        )
    elif mem_mib < 12288:
        gates.append(
            GateResult(
                gate_id="memory_headroom",
                title="Memory Headroom vs. Steam Frame (16 GB)",
                status="WARN",
                summary=(
                    f"Observed {mem_mib} MiB RAM (~{mem_mib / 1024:.1f} GiB), half of Steam Frame's "
                    "16 GB RAM specification."
                ),
                evidence={"mem_total_mib": mem_mib, "steam_frame_reference_mib": 16384},
                next_action="Account for 8 GB memory limits and evaluate zstd zram/swap configuration on real hardware.",
            )
        )
    else:
        gates.append(
            GateResult(
                gate_id="memory_headroom",
                title="Memory Headroom vs. Steam Frame (16 GB)",
                status="PASS",
                summary=f"Observed {mem_mib} MiB RAM meets Steam Frame memory class.",
                evidence={"mem_total_mib": mem_mib, "steam_frame_reference_mib": 16384},
                next_action="No memory blocker identified.",
            )
        )

    # 6. Display & GPU Stack Gate
    gates.append(
        GateResult(
            gate_id="display_and_gpu",
            title="Display & GPU Stack (Adreno 6xx + Dual 2160x2160 LCD)",
            status="BLOCKED",
            summary=(
                "Community docs (overpressure/linux phoenix/7.2) report working PICO 4 display and Adreno 650 "
                "(drm/msm + Turnip), and Frico's local board/ DTB build matches the pinned phoenix/7.2 DTB, "
                "but Frico has not verified physical PICO 4 display hardware or panel revisions."
            ),
            evidence={
                "device_tree_compatible_status": dt_info.get("compatible_status"),
                "device_tree_compatible": dt_compatible,
                "device_tree_model": dt_model,
                "frico_hardware_verified": False,
            },
            next_action=(
                "Use board/ offline DTB/Kconfig auditors and verify physical panel/GPU behavior only "
                "once an authorized boot and rollback path exists."
            ),
        )
    )

    # 7. Tracking, Controllers & Vendor Firmware Gate
    gates.append(
        GateResult(
            gate_id="tracking_controllers_firmware",
            title="6DoF Tracking, Controllers & Vendor Firmware",
            status="BLOCKED",
            summary=(
                "Community docs report PICO 4 cameras, IMU, 6DoF tracking via Monado + owner-supplied "
                "components, QCA6390 Wi-Fi, audio, and SteamVR sessions, but Frico has not verified "
                "physical hardware and does not redistribute vendor or Valve components."
            ),
            evidence={
                "frico_hardware_verified": False,
                "vendor_blobs_redistributable": False,
            },
            next_action=(
                "Keep proprietary blobs out of Frico; verify OpenXR capabilities via xr/ and "
                "physical sensor/controller behavior only on owner-authorized hardware."
            ),
        )
    )

    # 8. OS Artifact & Licensing Compliance Gate
    gates.append(
        GateResult(
            gate_id="os_artifact_licensing",
            title="Steam Frame OS Artifacts & Licensing Compliance",
            status="WARN",
            summary=(
                "Official SteamOS back-up/recovery images contain proprietary Valve Steam Client "
                "components governed by Valve's SteamOS EULA and Steam Subscriber Agreement and cannot be bundled by Frico."
            ),
            evidence={
                "frico_license": "MIT",
                "proprietary_redistribution_allowed": False,
            },
            next_action=(
                "Obtain any official upstream OS artifacts lawfully on your own host and inspect "
                "local files read-only via `frico inspect-image <path>` or `steamframe/`."
            ),
        )
    )

    # 9. Pre-Install Owner Backup & Stock OS Recovery Prerequisites Gate
    # Verifying partial shared-file backups alone NEVER implies device install readiness.
    if backup_verification is not None and not isinstance(backup_verification, Mapping):
        raise ValueError("Malformed backup_verification: expected a JSON object or None.")

    shared_backup_verified = False
    if backup_verification is not None:
        raw_verified = backup_verification.get("verified")
        raw_schema = backup_verification.get("schema_version")
        raw_op = backup_verification.get("operation")
        raw_count = backup_verification.get("file_count")
        shared_backup_verified = (
            raw_verified is True
            and raw_schema == "frico.backup.v1"
            and raw_op == "verify"
            and isinstance(raw_count, int)
            and not isinstance(raw_count, bool)
            and raw_count > 0
        )

    unsatisfied_backup_prereqs: list[str] = []
    if not shared_backup_verified:
        unsatisfied_backup_prereqs.append(
            "No offline-verified private host backup of allowlisted shared media, screenshots, "
            "recordings, documents, and downloads has been recorded."
        )
    unsatisfied_backup_prereqs.extend(
        [
            "App installations, app-private saves (Android/data, /data/data), device settings, "
            "accounts, keys, and factory calibration are NOT covered by Frico shared-file backup.",
            "An independent stock restore method and full OS backup coverage are unverified.",
        ]
    )

    recovery_evidence = verify_recovery_manifest(recovery_manifest) if recovery_manifest is not None else None
    if recovery_evidence is None:
        recovery_summary = "No local recovery manifest was checked."
        recovery_next_action = "Use --recovery-manifest to check owner-selected stock archive, layout, or partition references."
    elif "scope_complete" in recovery_evidence:
        if recovery_evidence["scope_complete"]:
            recovery_summary = "All requested partition roles matched their recorded file sizes and digests."
            recovery_next_action = "Establish stock provenance and a usable restore method independently."
        else:
            recovery_summary = "Requested partition evidence is partial."
            recovery_next_action = "Supply independently recorded evidence for the missing requested roles."
    elif recovery_evidence["checklist_complete"]:
        recovery_summary = "All recovery checklist roles matched their recorded file sizes and digests."
        recovery_next_action = "Independently establish stock provenance, complete backup coverage, and a usable restore method."
    else:
        recovery_summary = "All listed recovery files matched, but the recovery checklist is partial."
        recovery_next_action = "Review the archive, layout, and missing partition roles before relying on this recovery evidence."

    shared_summary = (
        "Partial owner shared-file backup verification was recorded."
        if shared_backup_verified
        else "No verified partial shared-file backup was recorded."
    )

    gates.append(
        GateResult(
            gate_id="pre_install_backup_and_recovery",
            title="Pre-Install Owner Backup & Stock OS Recovery Prerequisites",
            status="BLOCKED",
            summary=f"{shared_summary} {recovery_summary} Device installation remains blocked.",
            evidence={
                "shared_file_backup_verified": shared_backup_verified,
                "shared_file_backup_scope": "partial_owner_shared_files_only",
                "full_os_backup_available": False,
                "app_saves_and_settings_backed_up": False,
                "stock_os_recovery_path_verified": False,
                "verifying_files_implies_install_readiness": False,
                "device_installation_allowed": False,
                "unsatisfied_prerequisites": unsatisfied_backup_prereqs,
            },
            next_action=recovery_next_action,
        )
    )

    blocked_ids = [g.gate_id for g in gates if g.status == "BLOCKED"]
    warn_ids = [g.gate_id for g in gates if g.status == "WARN"]
    unknown_ids = [g.gate_id for g in gates if g.status == "UNKNOWN"]

    overall_status = (
        "BLOCKED_ON_PREREQUISITES" if blocked_ids else "PROCEED_WITH_CAUTIONS"
    )

    return {
        "schema_version": "frico.assessment.v1",
        "overall_status": overall_status,
        "observed_boot_state": observed_boot_state,
        "already_unlocked": observed_boot_state == "unlocked",
        "oem_unlock_allowed": boot_evidence["sys.oem_unlock_allowed"],
        "ram_boot_ready": False,
        "native_boot_ready": False,
        "device_installation_allowed": False,
        "recovery_evidence": recovery_evidence,
        "summary": (
            f"{len(blocked_ids)} hard blocker(s), {len(warn_ids)} warning(s), "
            f"{len(unknown_ids)} unknown(s). Native Steam Frame OS boot is NOT ready."
            if blocked_ids
            else "No hard blockers recorded in probe snapshot; physical board bring-up still required."
        ),
        "blocked_gates": blocked_ids,
        "warning_gates": warn_ids,
        "unknown_gates": unknown_ids,
        "gates": [g.to_dict() for g in gates],
        "next_gating_actions": [g.next_action for g in gates if g.status in ("BLOCKED", "UNKNOWN")],
    }
