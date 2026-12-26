# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Pinned upstream FOSS kernel release metadata and native scope boundaries.

Pins the four public ``overpressure/phoenix`` ``kernel.json`` files for
``overpressure/linux`` tag ``phoenix/7.2-15`` (commit
``dc26a086d9744a3fbc6f0adedd0927ea4422a67f``). Target userspace package pins
are imported directly from ``frico_target.catalog`` without duplication.

Original Frico code and metadata are MIT-licensed. Verified third-party kernel,
DTB, and userspace artifacts retain their upstream licenses.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class KernelFilePin:
    """Exact pin for one file in ``overpressure/phoenix`` ``kernel.json``."""

    canonical_name: str
    accepted_input_names: tuple[str, ...]
    sha256: str
    expected_size: int | None
    max_bytes: int
    upstream_license: str
    role: str
    url: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "canonical_name": self.canonical_name,
            "accepted_input_names": list(self.accepted_input_names),
            "sha256": self.sha256,
            "expected_size": self.expected_size,
            "max_bytes": self.max_bytes,
            "upstream_license": self.upstream_license,
            "role": self.role,
            "url": self.url,
        }


@dataclass(frozen=True)
class KernelPinSpec:
    """Full pin set for the four-file native kernel/DTB release."""

    repository: str
    tag: str
    commit: str
    source_pin_url: str
    release_base_url: str
    expected_version_text: str
    expected_banner_substrings: tuple[str, ...]
    decompressed_image_sha256: str | None
    decompressed_image_size: int | None
    max_decompressed_image_bytes: int
    files: tuple[KernelFilePin, ...]
    ships_loadable_modules_archive: bool = False

    def by_canonical_name(self) -> dict[str, KernelFilePin]:
        return {item.canonical_name: item for item in self.files}

    def to_dict(self) -> dict[str, Any]:
        return {
            "repository": self.repository,
            "tag": self.tag,
            "commit": self.commit,
            "source_pin_url": self.source_pin_url,
            "release_base_url": self.release_base_url,
            "expected_version_text": self.expected_version_text,
            "expected_banner_substrings": list(self.expected_banner_substrings),
            "decompressed_image_sha256": self.decompressed_image_sha256,
            "decompressed_image_size": self.decompressed_image_size,
            "ships_loadable_modules_archive": self.ships_loadable_modules_archive,
            "files": [item.to_dict() for item in self.files],
        }


_PHOENIX_RELEASE_BASE = (
    "https://github.com/overpressure/linux/releases/download/phoenix/7.2-15"
)

KERNEL_RELEASE_FILES: tuple[KernelFilePin, ...] = (
    KernelFilePin(
        canonical_name="Image.gz",
        accepted_input_names=("Image.gz", "phoenix-7.2-15-Image.gz"),
        sha256="d6dd40013764f7bc4cbc510d892ce82aacc3ccad9a75fdb41df4c7925c80dc89",
        expected_size=28_859_216,
        max_bytes=67_108_864,
        upstream_license="GPL-2.0-only",
        role="Compressed ARM64 Linux 7.2.0-pico4 kernel image",
        url=f"{_PHOENIX_RELEASE_BASE}/Image.gz",
    ),
    KernelFilePin(
        canonical_name="sm8250-pico4-phoenix.dtb",
        accepted_input_names=("sm8250-pico4-phoenix.dtb",),
        sha256="d084fcacf2960c4ba52f7479c530b2f073efa57dadd421e19fea1e0d01466e69",
        expected_size=156_848,
        max_bytes=4 * 1024 * 1024,
        upstream_license="BSD-3-Clause (DTS) / GPL-2.0-only (linked dtsi)",
        role="Compiled SM8250 PICO 4 (pico,phoenix) Flattened Device Tree blob",
        url=f"{_PHOENIX_RELEASE_BASE}/sm8250-pico4-phoenix.dtb",
    ),
    KernelFilePin(
        canonical_name="config",
        accepted_input_names=("config",),
        sha256="1a11b02cfcce1f6b937b1b2958fd9e9a9c0b5c0b26cc0da6f2bb6323b0f981e3",
        expected_size=233_168,
        max_bytes=8 * 1024 * 1024,
        upstream_license="GPL-2.0-only",
        role="Kbuild-resolved ARM64 Linux 7.2.0-pico4 .config",
        url=f"{_PHOENIX_RELEASE_BASE}/config",
    ),
    KernelFilePin(
        canonical_name="version",
        accepted_input_names=("version",),
        sha256="09c671222d5f2fced0b46bdcd76e4c98c55b06ab74f1847a95ceb88a61ac1049",
        expected_size=12,
        max_bytes=4096,
        upstream_license="GPL-2.0-only",
        role="Kernel release identifier string (7.2.0-pico4)",
        url=f"{_PHOENIX_RELEASE_BASE}/version",
    ),
)

KERNEL_PIN = KernelPinSpec(
    repository="overpressure/linux",
    tag="phoenix/7.2-15",
    commit="dc26a086d9744a3fbc6f0adedd0927ea4422a67f",
    source_pin_url="https://raw.githubusercontent.com/overpressure/phoenix/main/kernel.json",
    release_base_url=_PHOENIX_RELEASE_BASE,
    expected_version_text="7.2.0-pico4",
    expected_banner_substrings=("Linux version 7.2.0-pico4", "#dc26a086d974"),
    decompressed_image_sha256="0a8024d8bec4719f307618d3ea1e2e97e5c6ff01734499c12abc1b87320175dc",
    decompressed_image_size=142_133_256,
    max_decompressed_image_bytes=200 * 1024 * 1024,
    files=KERNEL_RELEASE_FILES,
    ships_loadable_modules_archive=False,
)

# The five community PICO 4 board drivers in overpressure/linux phoenix/7.2.
COMMUNITY_PICO4_DRIVER_SYMBOLS: tuple[tuple[str, str], ...] = (
    (
        "CONFIG_DRM_PANEL_PICO4_LS026B3SA",
        "Dual-DSI 2160x2160 Sharp LS026B3SA panel driver",
    ),
    (
        "CONFIG_VIDEO_PICO4_OV7251",
        "OV7251 tracking camera sensor driver (4x monochrome)",
    ),
    ("CONFIG_VIDEO_PICO4_IMX471", "IMX471 RGB passthrough camera sensor driver"),
    ("CONFIG_BATTERY_PICO4_PM8150B", "PM8150B battery/charger power_supply driver"),
    (
        "CONFIG_SND_SOC_QDSP6_ROUTING",
        "ADSP QDSP6 routing & q6calibration-pico4 audio path",
    ),
)

# Core non-board runtime kernel symbols expected built-in when no /usr/lib/modules tree is shipped.
CORE_NATIVE_RUNTIME_KERNEL_SYMBOLS: tuple[tuple[str, str], ...] = (
    ("CONFIG_EXT4_FS", "Root filesystem ext4 driver"),
    ("CONFIG_OVERLAY_FS", "OverlayFS for containers/Steam Linux Runtime"),
    ("CONFIG_FUSE_FS", "FUSE userspace filesystem support"),
    ("CONFIG_SQUASHFS", "SquashFS read-only image support"),
    ("CONFIG_VFAT_FS", "FAT/EFI partition support"),
    ("CONFIG_QCOM_FASTRPC", "Qualcomm FastRPC transport for SLPI/ADSP/hexagonrpcd"),
    ("CONFIG_QRTR", "Qualcomm IPC Router core"),
    ("CONFIG_QRTR_SMD", "Qualcomm IPC Router SMD/GLINK transport"),
    ("CONFIG_SPI_SPIDEV", "Userspace SPI access for /dev/spidev0.0 MCU/station"),
    ("CONFIG_DMABUF_HEAPS", "DMA-BUF heap allocator for XR/video buffers"),
    ("CONFIG_DMABUF_HEAPS_SYSTEM", "DMA-BUF system heap (/dev/dma_heap/system)"),
)

# Known high-signal conflict guidance for per-file overlay vs base comparisons.
KNOWN_OVERLAY_CONFLICT_GUIDANCE: dict[str, str] = {
    "etc/iwd/main.conf": (
        "Overlay sets [DriverQuirks] DefaultInterface=ath11k_pci for QCA6390 Wi-Fi. "
        "Merge sections manually if the base rootfs sets custom [General] or [Network] options."
    ),
    "etc/openxr/1/active_runtime.json": (
        "Overlay symlinks /etc/openxr/1/active_runtime.json -> /usr/share/openxr/1/openxr_monado.json. "
        "Confirm single exclusive OpenXR runtime ownership (Monado vs SteamVR)."
    ),
    "etc/udev/rules.d/60-persistent-v4l.rules": (
        "Overlay provides an intentionally empty mask preventing systemd v4l_id from opening OV7251 tracking cameras. "
        "Review existing base rule before replacing."
    ),
    "usr/lib/systemd/zram-generator.conf.d/50-pico4.conf": (
        "Overlay configures full-RAM zstd zram for PICO 4's 8 GB RAM over holo-zram-swap defaults."
    ),
    "usr/bin/displays_turn_off_drm_master": (
        "Overlay replaces Steam Frame deckard-hw-support DRM-master release stand-in for PICO 4."
    ),
    "usr/local/bin/vrdevice_path": (
        "Overlay replaces Steam Frame deckard-hw-support video-codec lookup with SM8250 qcom-venus lookup "
        "(uses v4l-utils v4l2-ctl and grep, now staged in system/base pico4-runtime and still needed from "
        "alternative bases; optional Venus hardware decode requires CONFIG_VIDEO_QCOM_VENUS=y without IRIS, "
        "owner-provided venus.mdt and segments, and operator post-mount qcom-venus reprobe of "
        "aa00000.video-codec if early probe failed due to unavailable firmware)."
    ),
    "usr/bin/hexagonrpcd": (
        "sm8250-hexagonrpc replaces upstream Arch hexagonrpc (adds audiopd and read-only persist sensor registry handling)."
    ),
    "usr/share/steamos-manager/devices/pico-phoenix.toml": (
        "Opt-in identity-only PICO 4 steamos-manager profile conflicts with an existing base profile at the same path. "
        "Review both profiles carefully (steamos-manager scans /usr/share/steamos-manager/devices/*.toml unsorted, "
        "first match wins) and keep the separate management overlay rather than silently replacing an existing profile."
    ),
    "etc/NetworkManager/conf.d/45-frico-pico4-wifi-backend.conf": (
        "Opt-in PICO 4 Wi-Fi backend drop-in must never replace an existing base file; inspect the existing "
        "NetworkManager drop-in and keep stock files untouched."
    ),
    "usr/libexec/frico/pico4-xr-identity": (
        "Opt-in standalone identity client conflicts with an existing base file."
    ),
    "usr/libexec/frico/pico4-monado-standalone": (
        "Opt-in standalone Monado launcher conflicts with an existing file in base; review before merging."
    ),
    "usr/lib/systemd/user/frico-pico4-monado.service": (
        "Opt-in disabled-by-default standalone Monado user unit conflicts with an existing file in base; "
        "ensure the unit stays disabled by default with no [Install] section."
    ),
    "usr/lib/overpressure-spa-0.2/alsa/libspa-alsa.so": (
        "Opt-in scoped SPA_PLUGIN_DIR ALSA plugin prefix already exists in base; base is not pristine."
    ),
    "etc/systemd/user/pipewire.service.d/52-pico4-overpressure-spa-alsa.conf": (
        "Opt-in PipeWire SPA_PLUGIN_DIR drop-in already exists in base; base is not pristine."
    ),
    "etc/systemd/user/wireplumber.service.d/52-pico4-overpressure-spa-alsa.conf": (
        "Opt-in WirePlumber SPA_PLUGIN_DIR drop-in already exists in base; base is not pristine."
    ),
    "etc/systemd/user/wireplumber@.service.d/52-pico4-overpressure-spa-alsa.conf": (
        "Opt-in templated WirePlumber SPA_PLUGIN_DIR drop-in already exists in base; base is not pristine."
    ),
}

OPTIN_INTEGRATION_LIMITATIONS: dict[str, list[str]] = {
    "standalone_session": [
        "Disabled by default (no [Install] section, Restart=no, NoNewPrivileges=yes); staging never activates or starts the session.",
        "Kernel thermal throttling (110 C SoC / 145 C PMIC) and PM8150B JEITA charging do NOT control the GD32 blower fan or shut down on battery >59.0 C / <1% SoC; live non-dry-run pico4-fan.service, /usr/lib/systemd/system-sleep/pico4-fan, and pico4-battery-guard.service must be provisioned by the operator.",
        "Requires device-owned firmware (a650_*, slpi.mdt), live hexagonrpcd, read-only /mnt/vendor/persist calibration (/usr/share/qcom/pico4/calibration, /mnt/vendor/persist/pvr/, /mnt/vendor/persist/falcon/sn), DRM panel probe ('detect'), kernel cmdline msm.dpu_use_planar_cac=0, AArch64 /usr/bin/python3, and operator-configured device-node permissions.",
        "Offline checks do not prove Vulkan rendering, DSI/DSC panel scanout, live QRTR IMU streaming, Basalt 6DoF convergence, or sustained physical thermal/battery safety.",
    ],
    "wifi": [
        "Preserves all stock NetworkManager, iwd, BlueZ, and systemd.link files untouched; sets only [device] wifi.backend=iwd at priority 45 without auto-connecting or starting services.",
        "phoenix/7.2-15 builds ath11k_pci and hci_qca into the kernel (=y), so live hardware requires owner-supplied QCA6390 firmware (ath11k/QCA6390/hw2.0/{amss,m3,board}.bin, qca/{htbtfw20.tlv,htnv20.bin}), persist MACs (/mnt/vendor/persist/{wlan_mac.bin,pico_bt_mac}), and post-mount driver rebind.",
        "wireless-regdb is absent from overpressure packages.lock; optional kernel symbols (CONFIG_KEY_DH_OPERATIONS, CONFIG_PKCS8_PRIVATE_KEY_PARSER, CONFIG_CRYPTO_USER, CONFIG_BT_HIDP, CONFIG_BT_BNEP, CONFIG_CFG80211_WEXT) remain unset in phoenix/7.2-15.",
        "Offline config and kernel/DTB verification never runs live NetworkManager, iwd, or bluetoothd daemons and does not prove RF association, DHCP, or Bluetooth pairing on hardware.",
    ],
    "audio": [
        "Preserves stock /usr/lib/spa-0.2/alsa/libspa-alsa.so untouched; selects overpressure-spa-alsa 1.6.8 solely via SPA_PLUGIN_DIR=/usr/lib/overpressure-spa-0.2:/usr/lib/spa-0.2 user drop-ins on existing base units without creating/enabling services or installing pacman hooks.",
        "ABI-locked to PipeWire 1:1.6.8; incompatible or non-pristine bases are refused.",
        "Live headset audio requires SM8250 ADSP remoteproc firmware (adsp.mdt), device-owned Qualcomm/PICO ACDB/SAMI calibration blobs (/usr/share/qcom/pico4-audio, /usr/lib/pico4-audio, audio-calibration.bin), live hexagonrpcd and pico4-audiocal provisioning, WSA8810 speakers, WCD9380 microphones, and physical suspend/resume validation.",
    ],
}

UNPRIVILEGED_VS_PRIVILEGED_PREREQUISITES: dict[str, list[str]] = {
    "unprivileged_staged_by_bundle": [
        "FOSS Monado OpenXR runtime + Basalt VIO/SLAM library + SteamVR driver_monado plugin (BSL-1.0 / BSD-3-Clause / Unlicense).",
        "Adreno 650 / Mesa Turnip Vulkan swapchain usage implicit layer and offscreen Vulkan verification tool.",
        "Non-privileged OpenVR/SteamVR JSON reference profiles under /usr/share/pico4/ and gamescope user environment drop-in.",
        "ALSA UCM2 PICO4 audio profile, PipeWire/WirePlumber drop-ins, and non-destructive ABI-locked SPA-ALSA library under /usr/lib/overpressure-spa-alsa/.",
        "Userspace helper scripts/tools (pico4-fan, pico4-audiocal, hexagonrpcd, pico4-imu/lens/station) staged without setuid/setgid or auto-start hooks.",
    ],
    "privileged_operator_prerequisites_not_staged": [
        "Device-node permissions (udev rules or explicit owner group/ACL grants) for /dev/dri/card*, /dev/dma_heap/*, /dev/video*, /dev/media*, /dev/spidev0.0, /dev/ttyHS1, and backlight sysfs — Frico stages ZERO udev permission grants and ZERO polkit rules.",
        "Explicit operator service and driver management for remoteproc (slpi, adsp), hexagonrpcd, pico4-fan, audio calibration export, possible ath11k_pci / hci_qca post-mount rebinds, and (for optional Venus hardware decode with CONFIG_VIDEO_QCOM_VENUS=y and no IRIS) possible post-mount qcom-venus reprobe of aa00000.video-codec if early probe failed due to unavailable owner-provided venus.mdt and segments — Frico stages ZERO privileged systemd system units, presets, PAM, SSH, or autologin configs.",
        "DRM panel probe: writing 'detect' to /sys/class/drm/card*-DSI-*/status (or DRM master probe) before starting an XR compositor.",
        "Kernel command line parameter msm.dpu_use_planar_cac=0 so SM8250 DPU SSPPs are not exhausted by Steam Frame planar CAC.",
        "Manual read-only mount of device /mnt/vendor/persist (ro,noload,nodev,nosuid,noexec) for factory optical/IMU calibration, Wi-Fi/BT MACs, and batch SN after the operator independently identifies the correct unique internal /dev/block/by-name/persist partition — Frico stages ZERO automatic /dev/block/by-name/* aliases or mount services.",
    ],
}

NON_READY_BOUNDARIES: dict[str, Any] = {
    "verdict_status": "verified-offline-board-bundle-not-hardware-boot-ready",
    "boot_ready": False,
    "flashable_image": False,
    "pico4_hardware_booted": False,
    "emulation_boundary": (
        "This native builder performs strictly offline verification and staging; it does not boot QEMU "
        "or physical hardware. Prior vm/ QEMU -machine virt runs verify ARM64 kernel/userspace execution "
        "in emulation only and do not verify physical SM8250/PICO 4 hardware."
    ),
    "steam_licensing_boundary": (
        "Original Frico code is MIT-licensed; staged upstream packages retain their FOSS licenses "
        "(GPL-2.0-only, BSD-3-Clause, BSL-1.0, LGPL-2.1-or-later, GPL-3.0-or-later, Unlicense). "
        "Zero proprietary Valve Steam Client (deckard-steam-rel), SteamVR (deckard-steamvr-rel), "
        "PICO OS bionic libSlam (pico4-slamd), recovery images, or vendor firmware blobs are bundled "
        "or downloaded. Personal use of Valve's Steam Client/SteamVR requires owner acceptance of "
        "Valve's EULA/SSA separately."
    ),
    "hardware_boot_and_recovery_boundary": (
        "Standard consumer PICO 4 (A8110) hardware has NO verified vendor-supported consumer bootloader "
        "unlock or OS rollback/recovery path. This bundle is NOT a flashable boot/partition image; "
        "Frico never unlocks devices, flashes partitions, modifies boot/security settings, or bypasses Verified Boot."
    ),
}
