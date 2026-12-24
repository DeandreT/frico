# SPDX-License-Identifier: MIT
"""Compatibility reference matrix and Python API for Rust assessments."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from ._assessment import AssessmentError, AssessmentReport, assessment_response, invoke

MIN_RUST_KERNEL: Final = (6, 1)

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
        "pico4_confirmed_fact": 'Dual 2.56" 2160x2160 LCD (72/90 Hz, 105 deg FOV pancake lenses, 62-72 mm IPD); Mesa Freedreno/Turnip supports Adreno 6xx; community docs (docs.overpressure.org/phoenix/docs/internals/kernel/) report working PICO 4 display + drm/msm + Turnip on phoenix/7.2',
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
