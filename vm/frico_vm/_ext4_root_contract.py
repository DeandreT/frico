# SPDX-License-Identifier: MIT
"""Shared Steam Frame rootfs identity, boot paths, and errors."""

from __future__ import annotations

# Key curated PICO 4 target/ files compared by SHA-256 between host stage_dir/manifest.json and live guest.
JOINT_TARGET_KEY_CHECKS: tuple[tuple[str, str, str], ...] = (
    (
        "usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so",
        "FRICO_VM_TARGET_DRIVER_MONADO_SHA256",
        "xr",
    ),
    (
        "usr/lib/libopenxr_monado.so",
        "FRICO_VM_TARGET_LIBOPENXR_MONADO_SHA256",
        "xr",
    ),
    (
        "etc/openxr/1/active_runtime.json",
        "FRICO_VM_TARGET_ACTIVE_RUNTIME_SHA256",
        "xr_config",
    ),
    (
        "usr/share/openxr/1/openxr_monado.json",
        "FRICO_VM_TARGET_OPENXR_MONADO_JSON_SHA256",
        "xr_config",
    ),
    (
        "etc/pipewire/pipewire.conf.d/51-pico4-quantum.conf",
        "FRICO_VM_TARGET_AUDIO_PIPEWIRE_SHA256",
        "audio",
    ),
    (
        "usr/share/alsa/ucm2/conf.d/sm8250/PICO4.conf",
        "FRICO_VM_TARGET_AUDIO_UCM_SHA256",
        "audio",
    ),
    (
        "etc/NetworkManager/conf.d/50-pico4-wifi-address.conf",
        "FRICO_VM_TARGET_NET_WIFI_SHA256",
        "network",
    ),
    (
        "usr/lib/systemd/network/10-pico4-wlan.link",
        "FRICO_VM_TARGET_NET_LINK_SHA256",
        "network",
    ),
    (
        "usr/lib/systemd/zram-generator.conf.d/50-pico4.conf",
        "FRICO_VM_TARGET_ZRAM_SHA256",
        "network",
    ),
    (
        "usr/bin/pico4-fan",
        "FRICO_VM_TARGET_POWER_FAN_SHA256",
        "power",
    ),
    (
        "usr/libexec/pico4/battery-guard",
        "FRICO_VM_TARGET_POWER_BATT_SHA256",
        "power",
    ),
    (
        "usr/share/frico/pico4-target-manifest.json",
        "FRICO_VM_TARGET_MANIFEST_SHA256",
        "provenance",
    ),
)


# Paths from uncropped pico4-base / privileged hardware units that MUST NOT appear in curated --steamframe runs.
FORBIDDEN_UNCROPPED_TARGET_PATHS: tuple[str, ...] = (
    "usr/lib/systemd/system-preset/50-pico4-base.preset",
    "etc/sysctl.d/50-pico4-memory.conf",
    "usr/lib/systemd/system/pico4-fan.service",
    "usr/lib/systemd/system/pico4-monado.service",
    "usr/lib/systemd/system/pico4-session.service",
)


STEAMFRAME_INIT_PATH = "/usr/lib/systemd/systemd"


STEAMFRAME_SMOKE_TARGET = "frico-steamframe-smoke.target"


class Ext4RootError(RuntimeError):
    """Raised when assembling or verifying the private ext4 rootfs fails."""
