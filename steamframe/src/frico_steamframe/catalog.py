# SPDX-License-Identifier: MIT
"""Verified Steam Frame OS channel catalog and conservative PICO 4 compatibility rules.

Every URL, release train, package naming convention, and hardware constraint in
this module is grounded in primary-source checks recorded in
``steamframe/docs/valve-os-analysis.md``. Public HTTP availability of an
upstream channel never implies redistribution permission.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True)
class UpstreamChannel:
    """A documented Valve / Collabora / upstream Steam Frame OS channel."""

    id: str
    name: str
    url: str
    access: str  # "public", "public-eula", "auth-gated", "private"
    arch: str
    license_class: str
    verified_date: str
    notes: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


UPSTREAM_CHANNELS: tuple[UpstreamChannel, ...] = (
    UpstreamChannel(
        id="steamframe-recovery-page",
        name="SteamOS Steam Frame Recovery EULA Gate Page",
        url="https://store.steampowered.com/steamos/download/?ver=steamframe",
        access="public-eula",
        arch="aarch64",
        license_class="mixed-foss-and-ssa-proprietary",
        verified_date="2026-12-23",
        notes=(
            "Official Valve download page gated by Valve's 'END USER LICENSE AGREEMENT FOR "
            "STEAMOS AND STEAM CLIENT BACK-UP IMAGE' checkbox (no Steam login required). "
            "Accepting Valve's terms on this page grants personal-use access to Valve's "
            "Steam Frame recovery image (.img.bz2). Redistribution, modification, and "
            "bundling of the proprietary Steam Client Back-Up Image are prohibited; Frico "
            "links only this official EULA page and never mirrors or links direct restricted payloads."
        ),
    ),
    UpstreamChannel(
        id="steamos-install-repair-faq",
        name="Valve SteamOS Installation and Repair FAQ",
        url="https://help.steampowered.com/en/faqs/view/65B4-2AA3-5F37-4227",
        access="public",
        arch="x86_64+aarch64",
        license_class="documentation",
        verified_date="2026-12-23",
        notes=(
            "Official Valve support guide separating Deck/Machine/PC x86_64 recovery "
            "(?ver=steamdeck) from Steam Frame ARM64 recovery (?ver=steamframe)."
        ),
    ),
    UpstreamChannel(
        id="holo-packages-root",
        name="SteamOS Holo Packages Root",
        url="https://holo-packages.steamos.cloud/",
        access="auth-gated",
        arch="mixed",
        license_class="internal",
        verified_date="2026-12-23",
        notes=(
            "Top-level index returns HTTP 401 Unauthorized (WWW-Authenticate: Basic "
            'realm="Internal area"). Do not probe or bypass; inspect only documented public subtrees.'
        ),
    ),
    UpstreamChannel(
        id="holo-core-aarch64-preview",
        name="Collabora / Valve Holo Core aarch64 Preview Packages",
        url="https://holo-packages.steamos.cloud/holo-core-aarch64-preview/",
        access="public",
        arch="aarch64",
        license_class="foss-arch-snapshot-review-per-package",
        verified_date="2026-12-23",
        notes=(
            "Published alongside Collabora's 2026-07-17 blog post (mash-20251118..mash-20251118.3, "
            "ID=holo-core, VARIANT_ID=aarch64-preview). Technology preview based on Arch state "
            "commit 97c0a0b47d15 (core + extra aarch64, systemd 258.2, linux 6.17.8, mesa 25.2.7). "
            "Distinct from Steam Frame OS proper; does not include Steam Client or SteamVR. "
            "Sources: https://gitlab.steamos.cloud/holo/holo-core-aarch64-preview. "
            "Note: preview metadata/packages must still be verified with trusted signatures before use."
        ),
    ),
    UpstreamChannel(
        id="archlinux-deckard-main",
        name="Steam Frame Arch Linux Base Mirror (archlinux-deckard)",
        url="https://holo-packages.steamos.cloud/archlinux-deckard/archlinux/main/",
        access="public",
        arch="aarch64",
        license_class="mixed-arch-packages-review-per-package",
        verified_date="2026-12-23",
        notes=(
            "Referenced in Valve's public frame-public/frame-developer-tools "
            "(pacman/deckard-pacman-src). Public HTTP index of Steam Frame Arch aarch64 mash "
            "snapshots. Public HTTP availability does not confer redistribution permission."
        ),
    ),
    UpstreamChannel(
        id="archlinux-deckard-hotfixes",
        name="Steam Frame Overlay Repositories (archlinux-deckard-hotfixes)",
        url="https://holo-packages.steamos.cloud/archlinux-deckard-hotfixes/",
        access="public",
        arch="aarch64",
        license_class="mixed-foss-and-ssa-proprietary",
        verified_date="2026-12-23",
        notes=(
            "Referenced in Valve's public frame-public/frame-developer-tools. Contains distinct "
            "Steam Frame 0.x release trains: release/0.3.x, 0.4.x, 0.5.x (systemd 257.7, "
            "linux-618-deckard & linux-72-deckard), and 0.6.x (systemd 262.1, linux-72-deckard). "
            "Mixes FOSS packages with proprietary/SSA packages (deckard-steam-rel, "
            "deckard-steamvr-rel, steam, deckard-vulkan-layers-*, deckard-hw-support, "
            "deckard-fpga, deckard-boot-firmware, softapmanager, screenyhttp). "
            "Public HTTP availability does NOT permit redistribution."
        ),
    ),
    UpstreamChannel(
        id="steamdeck-packages-archlinux-mirror",
        name="Steam Deck Package Mirror (x86_64 ONLY)",
        url="https://steamdeck-packages.steamos.cloud/archlinux-mirror/",
        access="public",
        arch="x86_64",
        license_class="mixed-foss-and-proprietary",
        verified_date="2026-12-23",
        notes=(
            "Verified x86_64 ONLY (core/extra/holo/jupiter SteamOS 3.x branches expose only "
            "os/x86_64/). Not usable for ARM64 hosts."
        ),
    ),
    UpstreamChannel(
        id="steamrt4-arm64",
        name="Steam Linux Runtime 4.0 (ARM64, AppID 4185400)",
        url="https://repo.steampowered.com/steamrt4/images/",
        access="public",
        arch="aarch64+x86_64",
        license_class="debian13-runtime-check-manifests",
        verified_date="2026-12-23",
        notes=(
            "Debian 13 'trixie'-based container runtime for native ARM64 Steam titles and Proton 11+."
        ),
    ),
    UpstreamChannel(
        id="valve-gitlab-public",
        name="Valve SteamOS Public GitLab (frame-public & holo)",
        url="https://gitlab.steamos.cloud/explore/projects",
        access="public",
        arch="aarch64+x86_64",
        license_class="foss-various-per-repo",
        verified_date="2026-12-23",
        notes=(
            "Public Valve repositories: holo/holo-core-aarch64-preview, holo/steamos-manager "
            "(MIT Rust; defines DeviceConfig schema and data/devices/steam-frame.toml), "
            "frame-public/lepton (MIT compat_tool + GPL-3.0 AOSP image), "
            "frame-public/frame-developer-tools, SteamHardware/SteamFrame (non-commercial CAD). "
            "Internal PKGBUILD repos (deckard/deckardos/holo, potato/mash/*) are private (HTTP 404)."
        ),
    ),
    UpstreamChannel(
        id="steamworks-steamframe-docs",
        name="Steamworks Official Steam Frame Developer Documentation",
        url="https://partner.steamgames.com/doc/steamhardware/steamframe",
        access="public",
        arch="aarch64",
        license_class="documentation",
        verified_date="2026-12-23",
        notes=(
            "Official Valve developer documentation for standalone compatibility (Proton, FEX, "
            "Lepton), OpenXR/foveation/reprojection extensions, and steamos@frame debugging."
        ),
    ),
)


# ---------------------------------------------------------------------------
# Board identity & reference constants
# ---------------------------------------------------------------------------

# Verified from community overpressure/linux phoenix/7.2 sm8250-pico4-phoenix.dts
# and board/data/pico4_board_catalog.json:
#   compatible = "pico,phoenix", "qcom,sm8250";
PICO4_BOARD_COMPATIBLE = "pico,phoenix"
PICO4_SOC_COMPATIBLE = "qcom,sm8250"

TARGET_PROFILE: dict[str, Any] = {
    "target_device": "PICO 4 (standard consumer model A8110, codename phoenix; documented hardware baseline)",
    "board_dt_compatible": PICO4_BOARD_COMPATIBLE,
    "soc_dt_compatible": PICO4_SOC_COMPATIBLE,
    "soc_documented": "Qualcomm Snapdragon XR2 Gen 1 (SXR2130P / mainline SM8250 family)",
    "cpu_isa_documented": "ARMv8.2-A (aarch64 LE, 4 KiB pages; lacks ARMv9.2-A LRCPC2/AFP/FlagM2/SVE2/MTE)",
    "gpu_documented": "Qualcomm Adreno 650 (Mesa Turnip Vulkan 1.3+ on mainline DRM msm)",
    "ram_documented_gib": 8,
    "eye_tracking_documented": False,
    "wifi_documented": "Wi-Fi 6 (2.4/5 GHz; no 6 GHz radio)",
    "gpl_kernel_reference": "ByteDance bytedance/phoenix-kernel (Linux 4.19.81, generic kona overlays, no production PICO 4 board DTS)",
    "community_port_reference": (
        "overpressure/linux (phoenix/7.2) and overpressure/packages (commit a78867170d00cbc4cfc6854eb6968813da10eaf3): "
        "public community port documenting compatible 'pico,phoenix', 'qcom,sm8250', 4320x2160/90 Hz dual panels "
        "on Mesa Turnip (msm DRM), systemd 257.7, and SteamVR integration via driver_monado + pico4-monado "
        "(PICO 4 driver) + pico4-basalt/pico4-slamd + overpressure-gamescope + pico4-session. "
        "Not independently verified by Frico on physical PICO 4 hardware."
    ),
    "bootloader_status": "Consumer units ship with locked Qualcomm ABL / AVB; lock state, OS version, and partition layout require separate owner-authorized per-unit verification.",
}

REFERENCE_PROFILE: dict[str, Any] = {
    "reference_device": "Valve Steam Frame (codename Deckard)",
    "board_dt_match": "dt.compatible='qcom,sm8650' + dt.present=['board-info/board_revision'] (steamos-manager/data/devices/steam-frame.toml)",
    "soc": "Qualcomm Snapdragon 8 Gen 3 (SM8650, ARMv9.2-A, Adreno 750)",
    "ram_gib": 16,
    "eye_tracking": True,
    "wifi": "Wi-Fi 7 (5/6 GHz) + dedicated 6 GHz wireless adapter",
    "os_trains": {
        "steamos_3_branding_note": "Deckard filesystem packages may carry SteamOS 3 branding in os-release/steamos-release while shipping from Steam Frame 0.x hotfix channels; keep OS branding, 0.x release channels, and Holo Core preview snapshots distinct.",
        "steam_frame_0_3": "OOBE recovery & deckard-arch-hotfixes-release-0.3 channel (systemd 257.7, gamescope 3.16.x, SteamVR)",
        "steam_frame_0_5": "Steam Frame 0.5 release/beta channel (release/0.5.x: systemd 257.7, linux-618-deckard & linux-72-deckard)",
        "steam_frame_0_6": "Steam Frame 0.6 staging channel (release/0.6.x: systemd 262.1, linux-72-deckard)",
        "holo_core_preview": "Collabora/Valve FOSS Arch aarch64 preview snapshot (ID=holo-core, VARIANT_ID=aarch64-preview, mash-20251118.3, systemd 258.2, linux 6.17.8; no Steam/SteamVR)",
    },
    "bootloader": "Qualcomm UFS boot LUNs -> deckard-uboot (U-Boot EFI) -> steamos-efi / GRUB -> RAUC A/B",
    "compositor": "SDDM -> deckard-steamvr-session -> SteamVR (vrcompositor) + nested gamescope --backend openvr",
}

REMAINING_HARD_BLOCKERS: tuple[str, ...] = (
    "Consumer PICO 4 bootloader unlock and rollback status are unconfirmed/locked on standard retail units; Frico strictly prohibits exploits or Verified Boot/Secure Boot bypasses.",
    "Unprobed target unit identity, installed PICO OS version, lock state, panel revision, and partition layout must be verified via owner-authorized read-only probing before any bring-up assumptions.",
    "Although community project Overpressure documents working PICO 4 ('pico,phoenix') Linux 7.2 board drivers, Turnip 4320x2160/90 Hz scanout, and SteamVR integration via driver_monado + pico4-monado, Frico has not independently verified or reproduced those components on this target unit, and any Frico-authored kernel module must be Rust under GPL-2.0.",
    "Device-owned vendor firmware (GPU, ADSP/CDSP/SLPI, Wi-Fi/BT, audio/camera calibration) is non-redistributable and requires lawful local unit provisioning.",
    "Proprietary Valve Steam Client and SteamVR binaries (deckard-steam-rel, deckard-steamvr-rel) are SSA/EULA-restricted, cannot be redistributed by Frico, and must be supplied personally by the owner.",
)


# ---------------------------------------------------------------------------
# Conservative license & package classification rules
# ---------------------------------------------------------------------------

DISPOSITION_REUSABLE_FOSS = "REUSABLE_FOSS"
DISPOSITION_PROPRIETARY_OWNER_ONLY = "PROPRIETARY_OWNER_ONLY"
DISPOSITION_INCOMPATIBLE_SM8650_KERNEL_BOOT = "INCOMPATIBLE_SM8650_KERNEL_BOOT"
DISPOSITION_INCOMPATIBLE_DECKARD_HARDWARE = "INCOMPATIBLE_DECKARD_HARDWARE"
DISPOSITION_NEEDS_ADAPTATION_PICO4 = "NEEDS_ADAPTATION_PICO4"
DISPOSITION_UNKNOWN_REVIEW = "UNKNOWN_REVIEW_REQUIRED"

LICENSE_STATUS_UNAMBIGUOUS_FOSS = "unambiguous_foss"
LICENSE_STATUS_AMBIGUOUS = "ambiguous_review_required"
LICENSE_STATUS_MISSING = "missing_license"
LICENSE_STATUS_PROPRIETARY = "proprietary_or_ssa"

# Strictly allowlisted unambiguous SPDX / Arch FOSS license strings (normalized lowercase).
# Ambiguous labels such as "custom", "Various", "unknown", or empty lists are NEVER allowlisted.
UNAMBIGUOUS_FOSS_LICENSES: frozenset[str] = frozenset(
    {
        "0bsd",
        "apache",
        "apache-2.0",
        "apache-2.0 or mit",
        "apache-2.0 with llvm-exception",
        "bsd",
        "bsd-2-clause",
        "bsd-3-clause",
        "bsl-1.0",
        "cc0-1.0",
        "gpl",
        "gpl2",
        "gpl3",
        "gpl-2.0",
        "gpl-2.0+",
        "gpl-2.0-only",
        "gpl-2.0-or-later",
        "gpl-2.0-only with linux-syscall-note",
        "gpl-3.0",
        "gpl-3.0+",
        "gpl-3.0-only",
        "gpl-3.0-or-later",
        "isc",
        "lgpl",
        "lgpl2.1",
        "lgplv2+",
        "lgpl-2.1",
        "lgpl-2.1+",
        "lgpl-2.1-only",
        "lgpl-2.1-or-later",
        "lgpl-3.0",
        "lgpl-3.0-only",
        "lgpl-3.0-or-later",
        "mit",
        "mpl-2.0",
        "ofl-1.1",
        "public domain",
        "unlicense",
        "zlib",
    }
)

# Tokens indicating explicitly proprietary / SSA / non-redistributable licensing
PROPRIETARY_LICENSE_TOKENS: tuple[str, ...] = (
    "proprietary",
    "steam-subscriber-agreement",
    "eula",
    "commercial",
    "all rights reserved",
    "non-commercial",
    "noncommercial",
)

SM8650_KERNEL_BOOT_EXACT: frozenset[str] = frozenset(
    {
        "deckard-linux",
        "linux-618-deckard",
        "linux-618-deckard-headers",
        "linux-618-deckard-hwdebug",
        "linux-618-deckard-hwdebug-headers",
        "linux-618-v4l2loopback-deckard",
        "linux-72-deckard",
        "linux-72-deckard-headers",
        "linux-72-deckard-hwdebug",
        "linux-72-deckard-hwdebug-headers",
        "linux-72-v4l2loopback-deckard",
        "deckard-boot-firmware",
        "deckard-boot-firmware-bootwrapper",
        "deckard-boot-images",
        "deckard-boot-luns",
        "deckard-boot-luns-bootwrapper",
        "deckard-uboot",
        "deckard-uboot-bootwrapper",
        "deckard-uboot-bootwrapper-luns",
        "deckard-uboot-luns",
        "deckard-uboot-splctl",
        "steamos-efi",
        "grub",
    }
)

SM8650_KERNEL_BOOT_PREFIXES: tuple[str, ...] = (
    "linux-618-deckard",
    "linux-72-deckard",
    "deckard-boot-",
    "deckard-uboot",
)

DECKARD_HARDWARE_EXACT: frozenset[str] = frozenset(
    {
        "deckard-audio-config",
        "deckard-buttonledcontrol",
        "deckard-charger",
        "deckard-display-tools",
        "deckard-dupdate",
        "deckard-eeprom",
        "deckard-fan-control",
        "deckard-fpga",
        "deckard-ftm",
        "deckard-hw-support",
        "deckard-iw-event-logger",
        "deckard-led-control",
        "deckard-mte-utils",
        "deckard-power-monitor",
        "deckard-typec-logger",
        "linux-firmware-deckard",
    }
)

PROPRIETARY_VALVE_PREFIXES: tuple[str, ...] = (
    "deckard-steam-rel",
    "deckard-steamvr-rel",
    "deckard-vulkan-layers-",
)

PROPRIETARY_VALVE_EXACT: frozenset[str] = frozenset(
    {
        "steam",
        "deckard-steam",
        "deckard-steamvr",
    }
)

NEEDS_ADAPTATION_EXACT: frozenset[str] = frozenset(
    {
        "steamos-manager",
        "steamos-customizations-deckard",
        "deckard-steamos-customizations",
        "deckard-steamvr-session",
        "holo-zram-swap",
        "deckard-atomupd-config",
        "steamos-atomupd-client",
        "atomupd-daemon",
        "steamos-reset",
        "steamos-reset-ui",
        "steamos-powerbuttond",
        "qualcomm-linux-graphics-driver",
        "qualcomm-linux-graphics-driver-kgsl",
        "qualcomm-android-graphics-driver",
        "deckard-qualcomm-graphics-driver-android-aarch64",
        "deckard-qualcomm-graphics-driver-android-arrch64",
    }
)

REUSABLE_FOSS_EXACT: frozenset[str] = frozenset(
    {
        "alsa-card-profiles",
        "alsa-plugins",
        "android-boringssl",
        "android-platform-tools",
        "base",
        "base-devel",
        "bash",
        "bluez",
        "bluez-libs",
        "bluez-utils",
        "bootconfig",
        "deckard-chromium-integration",
        "deckard-firewall",
        "deckard-gamescope-layer-x86_64",
        "deckard-mesa-android-aarch64",
        "deckard-mesa-android-aarch64-assert",
        "deckard-mesa-linux-aarch64",
        "deckard-mesa-linux-aarch64-assert",
        "deckard-mesa-linux-deps-x86_64",
        "deckard-mesa-linux-x86_64",
        "deckard-mesa-linux-x86_64-assert",
        "fex-wtf",
        "gamescope",
        "glibc",
        "holo-config-kernel",
        "holo-cursors",
        "holo-debuginfod-config",
        "holo-desync-config",
        "holo-fs-offload",
        "holo-glibc-locales",
        "holo-networking-tools",
        "holo-networkmanager-config",
        "holo-passwd",
        "holo-rust-packaging-tools",
        "holo-systemreport",
        "kwin",
        "lepton-compat",
        "linux-api-headers",
        "linux-tools-meta",
        "mesa",
        "mesa-utils",
        "networkmanager",
        "openxr",
        "pacman",
        "pipewire",
        "pipewire-alsa",
        "pipewire-audio",
        "pipewire-jack",
        "pipewire-pulse",
        "pipewire-session-manager",
        "plasma-desktop",
        "plasma-workspace",
        "rauc",
        "steam-devices",
        "steam-im-modules-jupiter.20240131",
        "steam_notif_daemon",
        "steamdeck-kde-presets",
        "steamos-alias",
        "steamos-devkit-service",
        "steamos-log-submitter",
        "steamos-networking-tools",
        "steamos-passwd",
        "steamos-systemreport",
        "systemd",
        "systemd-libs",
        "systemd-resolvconf",
        "systemd-sysvcompat",
        "uboot-tools",
        "vulkan-extra-layers",
        "vulkan-headers",
        "vulkan-icd-loader",
        "vulkan-tools",
        "vulkan-utility-libraries",
        "vulkan-validation-layers",
        "vulkan-validation-layers-android-aarch64",
        "vulkan-freedreno",
        "wireplumber",
        "wpa_supplicant",
        "xdg-desktop-portal-gamescope",
        "xdg-desktop-portal-holo",
        "zram-generator",
    }
)

KNOWN_FEX_X86_SHARDS: frozenset[str] = frozenset(
    {
        "deckard-mesa-linux-x86_64",
        "deckard-mesa-linux-x86_64-assert",
        "deckard-mesa-linux-deps-x86_64",
        "deckard-mesa-deps-x86_64",
        "deckard-gamescope-layer-x86_64",
    }
)

# Deckard SM8650/PCB packages that active /etc/pacman.conf IgnorePkg should guard against
# during upgrades (note: IgnorePkg is an upgrade guardrail only; it neither enforces licenses
# nor blocks explicit `pacman -S <pkg>`).
PICO4_IGNORE_PKGS: tuple[str, ...] = (
    "deckard-linux",
    "linux-618-deckard",
    "linux-618-deckard-headers",
    "linux-72-deckard",
    "linux-72-deckard-headers",
    "linux-firmware-deckard",
    "deckard-boot-firmware",
    "deckard-boot-firmware-bootwrapper",
    "deckard-boot-luns",
    "deckard-boot-luns-bootwrapper",
    "deckard-boot-images",
    "deckard-uboot",
    "deckard-uboot-bootwrapper",
    "deckard-uboot-luns",
    "deckard-uboot-splctl",
    "deckard-fpga",
    "deckard-hw-support",
    "deckard-display-tools",
    "deckard-charger",
    "deckard-eeprom",
    "deckard-led-control",
    "deckard-power-monitor",
    "deckard-typec-logger",
    "deckard-fan-control",
    "deckard-buttonledcontrol",
    "deckard-audio-config",
    "deckard-ftm",
    "deckard-mte-utils",
    "deckard-iw-event-logger",
)
