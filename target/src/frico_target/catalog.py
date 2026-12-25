# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Pinned upstream PICO 4 FOSS adaptation catalog, allowlists, omissions, and prerequisites.

All package filenames, SHA-256 digests, licenses, file paths, firmware paths, and
conflicts are sourced strictly from:
  - overpressure/phoenix userspace/packages.json & userspace/stock-links.txt
  - overpressure/packages commit a78867170d00cbc4cfc6854eb6968813da10eaf3
    (release 2026.12.6, SHA256SUMS f9537f85957a8a3dda7c318dff34c28239671c569184147c8dc86588921882e8)
  - https://docs.overpressure.org/phoenix/docs/internals/{userspace,audio,network,session,cooling,distribution}/
  - Frico board/data/pico4_board_catalog.json

Original Frico code and metadata are MIT-licensed. Every staged upstream binary,
library, and configuration retains its respective upstream license.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

# Pinned upstream release metadata (verified against overpressure/phoenix userspace/packages.json)
UPSTREAM_PIN: dict[str, Any] = {
    "source_pin_url": "https://raw.githubusercontent.com/overpressure/phoenix/main/userspace/packages.json",
    "repository": "overpressure/packages",
    "repository_url": "https://github.com/overpressure/packages",
    "tag": "2026.12.6",
    "commit": "a78867170d00cbc4cfc6854eb6968813da10eaf3",
    "release_base_url": "https://github.com/overpressure/packages/releases/download/2026.12.6",
    "sha256sums_url": "https://github.com/overpressure/packages/releases/download/2026.12.6/SHA256SUMS",
    "sha256sums_sha256": "f9537f85957a8a3dda7c318dff34c28239671c569184147c8dc86588921882e8",
    "source_date_epoch": 1796973319,
    "target_hardware": {
        "device": "PICO 4 (Standard Consumer Edition, A8110, codename phoenix)",
        "soc": "Qualcomm SXR2130P / SM8250 (ARM64 Little Endian, 4 KiB page size)",
        "dt_compatible": "pico,phoenix",
    },
    "docs_references": {
        "userspace": "https://docs.overpressure.org/phoenix/docs/internals/userspace/",
        "audio": "https://docs.overpressure.org/phoenix/docs/internals/audio/",
        "network": "https://docs.overpressure.org/phoenix/docs/internals/network/",
        "session": "https://docs.overpressure.org/phoenix/docs/internals/session/",
        "cooling": "https://docs.overpressure.org/phoenix/docs/internals/cooling/",
        "distribution": "https://docs.overpressure.org/phoenix/docs/internals/distribution/",
        "third_party": "https://docs.overpressure.org/packages/THIRD-PARTY/",
    },
}


@dataclass(frozen=True)
class PackageSelection:
    """Declarative curation policy for one pinned upstream FOSS Arch package."""

    pkgname: str
    filename: str
    sha256: str
    repo_layer: str
    arch: str
    upstream_license: str
    subsystem: str
    purpose: str
    # Exact canonical usr-merged virtual paths (without leading '/') allowed to stage.
    allow_exact: tuple[str, ...] = ()
    # Tightly scoped directory prefixes (ending with '/', no leading '/') allowed to stage.
    allow_prefixes: tuple[str, ...] = ()
    # Paths that MUST be present in the verified archive (detects drift or truncated inputs).
    required_paths: tuple[str, ...] = ()
    # Corresponding copyleft source tarball in the same release (required for GPL/LGPL).
    source_tarball: str | None = None
    source_tarball_sha256: str | None = None
    # Key upstream runtime dependencies (from .PKGINFO / repo DB).
    runtime_depends: tuple[str, ...] = ()
    # Known package/file conflicts against Steam Frame / Holo Core base rootfs.
    conflicts: tuple[str, ...] = ()
    # Human-readable rationale for files explicitly omitted from this package.
    omitted_rationale: dict[str, str] = field(default_factory=dict)

    @property
    def origin_url(self) -> str:
        return f"{UPSTREAM_PIN['release_base_url']}/{self.filename}"

    @property
    def source_tarball_url(self) -> str | None:
        if not self.source_tarball:
            return None
        return f"{UPSTREAM_PIN['release_base_url']}/{self.source_tarball}"

    def is_path_allowed(self, rel_path: str) -> bool:
        """Return True iff canonical virtual path ``rel_path`` (no leading '/') is allowlisted."""
        if rel_path in self.allow_exact:
            return True
        return any(rel_path.startswith(prefix) for prefix in self.allow_prefixes)

    def to_dict(self) -> dict[str, Any]:
        rec: dict[str, Any] = {
            "pkgname": self.pkgname,
            "filename": self.filename,
            "sha256": self.sha256,
            "origin_url": self.origin_url,
            "repo_layer": self.repo_layer,
            "arch": self.arch,
            "upstream_license": self.upstream_license,
            "subsystem": self.subsystem,
            "purpose": self.purpose,
            "allow_exact": ["/" + p for p in self.allow_exact],
            "allow_prefixes": ["/" + p for p in self.allow_prefixes],
            "required_paths": ["/" + p for p in self.required_paths],
            "runtime_depends": list(self.runtime_depends),
            "conflicts": list(self.conflicts),
            "omitted_rationale": dict(self.omitted_rationale),
        }
        if self.source_tarball is not None:
            rec["copyleft_source"] = {
                "filename": self.source_tarball,
                "sha256": self.source_tarball_sha256,
                "url": self.source_tarball_url,
            }
        return rec


# Curated selection of 12 real shipping FOSS packages from overpressure/packages 2026.12.6.
# Every SHA-256 matches the pinned release SHA256SUMS (f9537f85...882e8).
CURATED_PACKAGES: tuple[PackageSelection, ...] = (
    PackageSelection(
        pkgname="pico4-monado",
        filename="pico4-monado-25.1.0-41-aarch64.pkg.tar.zst",
        sha256="5fbc4d1fab48983c33dac64876cbaf0fcc550f9d93893fec36111c3bef5395ca",
        repo_layer="overpressure-phoenix",
        arch="aarch64",
        upstream_license="BSL-1.0",
        subsystem="xr",
        purpose=(
            "Monado 25.1.0 OpenXR runtime with PICO 4 HMD/controller/IMU/camera driver, "
            "SteamVR linuxarm64 driver_monado plugin, PICO 4 controller/HMD input profiles "
            "and compositor bindings, and OpenXR diagnostic clients."
        ),
        allow_exact=(
            "etc/openxr/1/active_runtime.json",
            "usr/bin/monado-cli",
            "usr/bin/monado-ctl",
            "usr/bin/monado-service",
            "usr/bin/pico4-cam",
            "usr/bin/pico4-openxr-display",
            "usr/bin/pico4-openxr-pose",
            "usr/bin/pico4-roomview",
            "usr/lib/libmonado.so",
            "usr/lib/libmonado.so.25",
            "usr/lib/libmonado.so.25.1.0",
            "usr/lib/libopenxr_monado.so",
            "usr/share/licenses/pico4-monado/BSL-1.0.txt",
            "usr/share/openxr/1/openxr_monado.json",
            "usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so",
            "usr/share/steamvr-monado/driver.vrdrivermanifest",
        ),
        allow_prefixes=("usr/share/steamvr-monado/resources/",),
        required_paths=(
            "etc/openxr/1/active_runtime.json",
            "usr/bin/monado-service",
            "usr/lib/libopenxr_monado.so",
            "usr/share/openxr/1/openxr_monado.json",
            "usr/share/licenses/pico4-monado/BSL-1.0.txt",
            "usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so",
            "usr/share/steamvr-monado/driver.vrdrivermanifest",
            "usr/share/steamvr-monado/resources/input/pico4_controller_profile.json",
            "usr/share/steamvr-monado/resources/input/pico4_vrcompositor_bindings.json",
            "usr/share/steamvr-monado/resources/input/pico4_hmd_profile.json",
        ),
        runtime_depends=(
            "openxr",
            "vulkan-icd-loader",
            "libusb",
            "systemd-libs",
            "dbus",
            "libcap",
            "libdrm",
            "wayland",
            "opencv",
            "qt6-base",
            "libbsd",
            "cairo",
            "pango",
            "librsvg",
            "glibc",
            "gcc-libs",
        ),
        conflicts=(
            "Other OpenXR runtimes owning /etc/openxr/1/active_runtime.json",
            "Cannot run standalone monado-service concurrently with SteamVR driver_monado (exclusive hardware access)",
        ),
        omitted_rationale={
            "/usr/bin/overpressure-settings": "Project-specific Overpressure settings/updater overlay GUI omitted.",
            "/usr/bin/pico4-onboarding": "Project-specific Overpressure onboarding wizard omitted.",
            "/usr/share/pico4/onboarding.strings": "Overpressure onboarding strings omitted.",
            "/usr/share/pico4/headset.svg": "Overpressure overlay branding asset omitted.",
            "/usr/bin/pico4-steamvr-switch": "Overpressure session switcher coupled to Steam client session omitted.",
            "/usr/bin/pico4-ctrack-replay": "Offline debug recording replay tool omitted.",
            "/usr/include/monado/monado.h": "Development C header omitted from lean runtime overlay.",
        },
    ),
    PackageSelection(
        pkgname="pico4-basalt",
        filename="pico4-basalt-2.0.1-3-aarch64.pkg.tar.zst",
        sha256="0525ad2f041913a775067317bba38a02661e1cde2d9ec3e35de7452f86ccba7a",
        repo_layer="overpressure-phoenix",
        arch="aarch64",
        upstream_license="BSD-3-Clause",
        subsystem="xr",
        purpose=(
            "FOSS Basalt 2.0.1 visual-inertial odometry (VIO/SLAM) shared library (libbasalt.so) "
            "and PICO 4 VIO configuration loaded by Monado's SLAM tracker as the open-source "
            "6DoF alternative to proprietary PICO OS libSlam."
        ),
        allow_exact=(
            "usr/lib/libbasalt.so",
            "usr/lib/libbasalt.so.2",
            "usr/lib/libbasalt.so.2.0.1",
            "usr/share/licenses/pico4-basalt/LICENSE",
            "usr/share/pico4-basalt/pico4-vio.json",
        ),
        required_paths=(
            "usr/lib/libbasalt.so",
            "usr/lib/libbasalt.so.2.0.1",
            "usr/share/licenses/pico4-basalt/LICENSE",
            "usr/share/pico4-basalt/pico4-vio.json",
        ),
        runtime_depends=("opencv", "onetbb", "fmt", "lz4", "gcc-libs", "glibc"),
        conflicts=(),
        omitted_rationale={
            "/usr/lib/pkgconfig/basalt.pc": "Development pkg-config metadata omitted.",
            "/usr/share/basalt/msdmo.*": "Unrelated upstream Basalt sample dataset configs omitted.",
        },
    ),
    PackageSelection(
        pkgname="pico4-swapchain-usage",
        filename="pico4-swapchain-usage-2026.12.6-1-aarch64.pkg.tar.zst",
        sha256="bcb086d1306baa2c3616aac58f5fbf2e205f854843d7a437d3ce77d46d8b5500",
        repo_layer="overpressure-phoenix",
        arch="aarch64",
        upstream_license="Unlicense",
        subsystem="graphics",
        purpose=(
            "Adreno 650 / Mesa Turnip Vulkan implicit layer adjusting VR compositor "
            "swapchain usage flags and pacing (disabled via PICO4_SWAPCHAIN_USAGE_DISABLE=1)."
        ),
        allow_exact=(
            "usr/lib/libVkLayer_PICO4_swapchain_usage.so",
            "usr/share/vulkan/implicit_layer.d/VkLayer_PICO4_swapchain_usage.json",
        ),
        required_paths=(
            "usr/lib/libVkLayer_PICO4_swapchain_usage.so",
            "usr/share/vulkan/implicit_layer.d/VkLayer_PICO4_swapchain_usage.json",
        ),
        runtime_depends=("vulkan-icd-loader", "glibc"),
        conflicts=(
            (
                "Do not pair with Valve Steam Frame implicit OpenXR foveation layer "
                "(XrApiLayer_VALVE_fdm_injection.json); standard PICO 4 lacks eye tracking."
            ),
        ),
        omitted_rationale={},
    ),
    PackageSelection(
        pkgname="pico4-graphics-tests",
        filename="pico4-graphics-tests-2026.11.22-1-aarch64.pkg.tar.zst",
        sha256="5f1be5c6910a1ee503613413c75285a1e0a2ccaae3d1798cddbe6e3f79fc86a1",
        repo_layer="overpressure-phoenix",
        arch="aarch64",
        upstream_license="Unlicense",
        subsystem="graphics",
        purpose=(
            "Native ARM64 offscreen Vulkan rendering verification binary and SPIR-V shaders "
            "for validating Adreno 650 / Mesa Turnip graphics bring-up."
        ),
        allow_exact=(
            "usr/bin/pico4-vulkan-test",
            "usr/share/pico4/graphics/fullscreen.vert.spv",
            "usr/share/pico4/graphics/quadrants.frag.spv",
        ),
        required_paths=(
            "usr/bin/pico4-vulkan-test",
            "usr/share/pico4/graphics/fullscreen.vert.spv",
            "usr/share/pico4/graphics/quadrants.frag.spv",
        ),
        runtime_depends=("vulkan-icd-loader", "glibc"),
        conflicts=(),
        omitted_rationale={},
    ),
    PackageSelection(
        pkgname="pico4-session",
        filename="pico4-session-2026.12.7-1-any.pkg.tar.zst",
        sha256="ac7926f2a11f12047c745850ce19c85da53d4c22ea0035c5808c2af8f4983218",
        repo_layer="overpressure-phoenix",
        arch="any",
        upstream_license="Unlicense",
        subsystem="session-config",
        purpose=(
            "Strictly curated non-privileged OpenVR/SteamVR driver settings and controller "
            "remapping reference profiles under /usr/share/pico4, Turnip direct-mode Monado "
            "wrapper, gamescope Zink/libinput user drop-in, and DRM-master release stand-in."
        ),
        allow_exact=(
            "usr/bin/displays_turn_off_drm_master",
            "usr/lib/systemd/user/gamescope-session.service.d/50-pico4.conf",
            "usr/libexec/pico4/monado-service",
            "usr/share/pico4/frame-controller-remapping.json",
            "usr/share/pico4/openvrpaths.vrpath",
            "usr/share/pico4/steamvr.vrsettings",
        ),
        required_paths=(
            "usr/lib/systemd/user/gamescope-session.service.d/50-pico4.conf",
            "usr/libexec/pico4/monado-service",
            "usr/share/pico4/frame-controller-remapping.json",
            "usr/share/pico4/openvrpaths.vrpath",
            "usr/share/pico4/steamvr.vrsettings",
        ),
        runtime_depends=("bash", "pico4-monado"),
        conflicts=(
            "usr/bin/displays_turn_off_drm_master replaces Steam Frame deckard-hw-support helper.",
            "steamvr.vrsettings disables Frame-only drivers (driver_cv, driver_frame_hmd, driver_frame_controller).",
        ),
        omitted_rationale={
            "/etc/pam.d/pico4-session & /etc/pico4/session.pam-env": "Omitted: passwordless PAM authentication stack.",
            "/usr/lib/sysusers.d/pico4-steamos.conf": "Omitted: user account creation.",
            "/usr/lib/systemd/system/pico4-session.service": "Omitted: autologin graphical session without display manager.",
            "/usr/lib/systemd/system-preset/50-pico4-session.preset": "Omitted: automatic startup of privileged services.",
            "/usr/lib/systemd/system/pico4-monado.{service,socket}": "Omitted: root Monado service and world-writable SocketMode=0666.",
            "/usr/share/polkit-1/rules.d/50-pico4-timezone.rules & steamos-polkit-helpers/*": "Omitted: polkit privilege grants and helpers.",
            "/usr/bin/atomupd-manager & overpressure-settings/onboarding units": "Omitted: project-specific updaters, settings, and onboarding.",
            "/etc/systemd/system/rtkit-daemon.service.d/rtkit-limits.conf & kthread-priorities & vr-performance": "Omitted: privileged RT/scheduler/cpufreq mutation services.",
            "/usr/lib/systemd/user/{steam,steamvr}.service.d/* & session/steam* scripts": "Omitted: Steam client / proprietary SteamVR lifecycle hooks.",
        },
    ),
    PackageSelection(
        pkgname="pico4-xr",
        filename="pico4-xr-2026.11.25-2-any.pkg.tar.zst",
        sha256="ccd323f7ef4eaf80772ac1fa408d146385915846c65ab149d73b8c8393f618b6",
        repo_layer="overpressure-phoenix",
        arch="any",
        upstream_license="Unlicense",
        subsystem="xr",
        purpose=(
            "WirePlumber tracking-camera exclusion and empty 60-persistent-v4l.rules guard "
            "(preventing v4l_id/PipeWire from opening OV7251 cameras and breaking 6DoF), plus "
            "standalone SLPI IMU, GD32 IPD/lens, and nRF52832 station CLI tools."
        ),
        allow_exact=(
            "etc/udev/rules.d/60-persistent-v4l.rules",
            "etc/wireplumber/wireplumber.conf.d/50-pico4-no-cameras.conf",
            "usr/bin/pico4-imu",
            "usr/bin/pico4-lens",
            "usr/bin/pico4-station",
        ),
        required_paths=(
            "etc/udev/rules.d/60-persistent-v4l.rules",
            "etc/wireplumber/wireplumber.conf.d/50-pico4-no-cameras.conf",
            "usr/bin/pico4-imu",
            "usr/bin/pico4-lens",
            "usr/bin/pico4-station",
        ),
        runtime_depends=("python", "wireplumber"),
        conflicts=(
            (
                "/etc/udev/rules.d/60-persistent-v4l.rules intentionally masks systemd's "
                "/usr/lib/udev/rules.d/60-persistent-v4l.rules to stop v4l_id from probing tracking cameras."
            ),
        ),
        omitted_rationale={
            "/usr/lib/udev/rules.d/70-pico4-xr.rules": "Omitted: grants hardware device permissions (GROUP=video, MODE=0660, chmod g+w).",
            "/usr/lib/systemd/system-preset/50-pico4-xr.preset": "Omitted: automatic startup of privileged DSP/sensor services.",
            "/usr/lib/systemd/system/pico4-{slpi,sensorspd,imu-ready,cdsp,cdsprpcd,slamd}.service & pico4-sensors.target": "Omitted: privileged DSP/CDSP/stock-SLAM system units.",
            "/usr/libexec/pico4/sensorspd": "Omitted: depends on unshipped /usr/libexec/overpressure/lib.sh.",
            "/usr/libexec/pico4/stock-slam": "Omitted: launcher for proprietary PICO OS bionic libSlam blobs.",
            "/usr/bin/pico4-{listeners,still-gate}": "Omitted: Overpressure acceptance-runner helpers.",
        },
    ),
    PackageSelection(
        pkgname="pico4-audio",
        filename="pico4-audio-2026.12.10-1-any.pkg.tar.zst",
        sha256="6e1b36fe5f9311ad25b73ae0102c22baa340d54bc4b6ee05259c918f2c5eda93",
        repo_layer="overpressure-phoenix",
        arch="any",
        upstream_license="Unlicense",
        subsystem="audio",
        purpose=(
            "ALSA UCM2 SM8250 PICO 4 sound card routing (dual WSA8810 speakers + WCD9380 ADC1 mic), "
            "PipeWire 1024-frame min-quantum and WirePlumber ADSP batch/headroom configs, "
            "pico4-audiocal calibration exporter, and samivolume/micmute user helpers."
        ),
        allow_exact=(
            "etc/pipewire/pipewire.conf.d/51-pico4-quantum.conf",
            "etc/wireplumber/wireplumber.conf.d/51-pico4-sound-card.conf",
            "usr/bin/pico4-audiocal",
            "usr/libexec/pico4/micmute",
            "usr/libexec/pico4/samivolume",
            "usr/share/alsa/ucm2/conf.d/sm8250/PICO4-HiFi.conf",
            "usr/share/alsa/ucm2/conf.d/sm8250/PICO4.conf",
        ),
        required_paths=(
            "etc/pipewire/pipewire.conf.d/51-pico4-quantum.conf",
            "etc/wireplumber/wireplumber.conf.d/51-pico4-sound-card.conf",
            "usr/bin/pico4-audiocal",
            "usr/share/alsa/ucm2/conf.d/sm8250/PICO4.conf",
            "usr/share/alsa/ucm2/conf.d/sm8250/PICO4-HiFi.conf",
        ),
        runtime_depends=("python", "pipewire", "wireplumber", "alsa-utils"),
        conflicts=(
            "Requires mainline SM8250 ASoC sound card named 'PICO4' and owner-supplied ADSP/ACDB firmware.",
        ),
        omitted_rationale={
            "/usr/lib/systemd/system-preset/50-pico4-audio.preset": "Omitted: automatic startup of privileged audio/ADSP services.",
            "/usr/lib/systemd/system/pico4-{adsp,audiopd,lpass-macros}.service & pico4-audio.target": "Omitted: privileged ADSP remoteproc/sysfs services.",
            "/usr/libexec/pico4/{audiopd,lpass-macros}": "Omitted: depend on unshipped /usr/libexec/overpressure/lib.sh.",
            "/usr/lib/systemd/user/pico4-{micmute,samivolume}.service & user drop-ins": "Omitted: automatic user service activation hooks.",
        },
    ),
    PackageSelection(
        pkgname="overpressure-spa-alsa",
        filename="overpressure-spa-alsa-1.6.8-1-aarch64.pkg.tar.zst",
        sha256="89b9f3177439d94308f391cf03afec6658081e91078e7355abc209e6943a0dc5",
        repo_layer="overpressure-common",
        arch="aarch64",
        upstream_license="LGPL-2.1-or-later",
        subsystem="audio",
        purpose=(
            "PipeWire 1.6.8 SPA-ALSA plugin patched to compute capture wakeups from the live "
            "clock after suspend (avoids RT watchdog kill); staged non-destructively at "
            "/usr/lib/overpressure-spa-alsa/libspa-alsa.so without ALPM hooks."
        ),
        allow_exact=("usr/lib/overpressure-spa-alsa/libspa-alsa.so",),
        required_paths=("usr/lib/overpressure-spa-alsa/libspa-alsa.so",),
        source_tarball="overpressure-spa-alsa-1.6.8-1.src.tar.gz",
        source_tarball_sha256="c9c7e793da8340f4a58bad70dfc632d96559bdf80c33b3cff22c8a63fc5c3c30",
        runtime_depends=("alsa-lib", "glibc", "systemd-libs", "pipewire-audio=1:1.6.8"),
        conflicts=(
            (
                "ABI-locked to pipewire-audio=1:1.6.8 (Steam Frame 0.3.x hotfix stream); "
                "staged separately so incompatible PipeWire versions in Holo Core are not overwritten."
            ),
        ),
        omitted_rationale={
            "/usr/share/libalpm/hooks/overpressure-spa-alsa.hook": "Omitted: privileged pacman post-transaction hook that overwrites /usr/lib/spa-0.2/alsa/libspa-alsa.so.",
        },
    ),
    PackageSelection(
        pkgname="pico4-base",
        filename="pico4-base-2026.12.4-1-any.pkg.tar.zst",
        sha256="80c90b860b65e80d8141a54d0037ac3c50359941f868c25df5c2aefa0060251c",
        repo_layer="overpressure-phoenix",
        arch="any",
        upstream_license="Unlicense",
        subsystem="network",
        purpose=(
            "QCA6390 ath11k Wi-Fi interface/NetworkManager/iwd hardware quirks (zero credentials), "
            "standalone Wi-Fi/BT MAC & hci_qca rebind helpers (wlan-address uses grep, sed, and iproute2 ip), "
            "8 GB RAM zstd zram-generator config, and SM8250 Venus V4L2 node lookup (vrdevice_path, using v4l2-ctl and grep)."
        ),
        allow_exact=(
            "etc/NetworkManager/conf.d/50-pico4-wifi-address.conf",
            "etc/NetworkManager/conf.d/50-pico4-wifi-autoconnect.conf",
            "etc/iwd/main.conf",
            "usr/lib/systemd/network/10-pico4-wlan.link",
            "usr/lib/systemd/zram-generator.conf.d/50-pico4.conf",
            "usr/libexec/pico4/bt-address",
            "usr/libexec/pico4/bt-firmware",
            "usr/libexec/pico4/wlan-address",
            "usr/local/bin/vrdevice_path",
        ),
        required_paths=(
            "etc/NetworkManager/conf.d/50-pico4-wifi-address.conf",
            "etc/NetworkManager/conf.d/50-pico4-wifi-autoconnect.conf",
            "etc/iwd/main.conf",
            "usr/lib/systemd/network/10-pico4-wlan.link",
            "usr/lib/systemd/zram-generator.conf.d/50-pico4.conf",
            "usr/local/bin/vrdevice_path",
        ),
        runtime_depends=(
            "bash",
            "python",
            "networkmanager",
            "iwd",
            "v4l-utils",
            "grep",
            "sed",
            "iproute2",
        ),
        conflicts=(
            "/etc/iwd/main.conf overrides base rootfs /etc/iwd/main.conf if present (merge manually if base adds [General] keys).",
            "/usr/lib/systemd/zram-generator.conf.d/50-pico4.conf overrides holo-zram-swap's half-RAM lzo-rle default.",
            "/usr/local/bin/vrdevice_path shadows /usr/bin/vrdevice_path from Steam Frame tools.",
        ),
        omitted_rationale={
            "/usr/lib/systemd/system-preset/50-pico4-base.preset": "Omitted: automatic startup of privileged services (bluetooth, splash, zram, wlan/bt/clock).",
            "/usr/lib/systemd/system/pico4-*.service & pico4-charger.target & sm8250-persist.service.d/*": "Omitted: privileged system startup units.",
            "/usr/lib/overpressure/preinit/*": "Omitted: Overpressure PID-1 preinit boot hooks.",
            "/etc/systemd/coredump.conf.d/50-pico4-limit.conf": "Omitted: debug 1 GiB coredump retention default.",
            "/etc/sysctl.d/50-pico4-{console,memory}.conf": "Omitted: global kernel printk and vm.overcommit_memory=1 sysctl mutations.",
            "/usr/libexec/pico4/{charger,clock,controller-tables}": "Omitted: coupled to Overpressure charger/boot-RTC/persist services.",
        },
    ),
    PackageSelection(
        pkgname="pico4-power",
        filename="pico4-power-2026.12.4-1-any.pkg.tar.zst",
        sha256="abb1514d3c88219625ede1b01eaeaf0181bff7bd40ee1a12834130704c749ef6",
        repo_layer="overpressure-phoenix",
        arch="any",
        upstream_license="Unlicense",
        subsystem="power",
        purpose=(
            "Standalone PICO 4 thermal/power management tools: GD32 MCU cooling fan controller "
            "(pico4-fan, supports --dry-run/state/batch), PM8150B battery thermal/charge guard, "
            "power-key handler, and RGB status LED helper."
        ),
        allow_exact=(
            "usr/bin/pico4-fan",
            "usr/libexec/pico4/battery-guard",
            "usr/libexec/pico4/powerkey",
            "usr/libexec/pico4/status-led",
        ),
        required_paths=(
            "usr/bin/pico4-fan",
            "usr/libexec/pico4/battery-guard",
            "usr/libexec/pico4/powerkey",
            "usr/libexec/pico4/status-led",
        ),
        runtime_depends=("python", "systemd"),
        conflicts=(
            (
                "Do not enable /usr/lib/systemd/logind.conf.d/50-pico4-power-key.conf unless "
                "pico4-powerkey is explicitly started by the operator."
            ),
        ),
        omitted_rationale={
            "/usr/lib/systemd/system-preset/50-pico4-power.preset": "Omitted: automatic startup of privileged power/fan services.",
            "/usr/lib/systemd/system/pico4-{fan,battery-guard,powerkey,status-led}.service": "Omitted: privileged system daemons.",
            "/usr/lib/systemd/system-sleep/pico4-fan": "Omitted: privileged systemd-sleep hook coupled to pico4-fan.service.",
            "/usr/lib/systemd/logind.conf.d/50-pico4-power-key.conf": "Omitted: ignores hardware power key in logind when pico4-powerkey is not running.",
        },
    ),
    PackageSelection(
        pkgname="sm8250-hexagonrpc",
        filename="sm8250-hexagonrpc-0.1-1-aarch64.pkg.tar.zst",
        sha256="12153a42b6dd6364fd5d95933870419ebabd4421d4732fdb285ead778346e66f",
        repo_layer="overpressure-sm8250",
        arch="aarch64",
        upstream_license="GPL-3.0-or-later",
        subsystem="sm8250",
        purpose=(
            "SM8250 Hexagon FastRPC file-server daemon (hexagonrpcd) and shared library "
            "patched for ADSP audiopd and read-only SLPI sensor registry writes."
        ),
        allow_exact=(
            "usr/bin/hexagonrpcd",
            "usr/lib/libhexagonrpc.so",
            "usr/lib/libhexagonrpc.so.0.5",
            "usr/libexec/hexagonrpc/chrecd",
            "usr/share/licenses/sm8250-hexagonrpc/hexagonrpc.COPYING",
        ),
        required_paths=(
            "usr/bin/hexagonrpcd",
            "usr/lib/libhexagonrpc.so",
            "usr/share/licenses/sm8250-hexagonrpc/hexagonrpc.COPYING",
        ),
        source_tarball="sm8250-hexagonrpc-0.1-1.src.tar.gz",
        source_tarball_sha256="d476db464c6901a2b7f2236fadf136f131fee8ea7dfd99bc193c6d3f223fd491",
        runtime_depends=("glibc", "xz"),
        conflicts=(
            "Conflicts with upstream Arch 'hexagonrpc' and legacy 'pico4-sensors' packages (provides hexagonrpc).",
        ),
        omitted_rationale={
            "/usr/lib/systemd/system/hexagonrpcd-*.service": "Omitted: generic privileged systemd units unused by PICO 4.",
            "/usr/share/man/man1/hexagonrpcd.1.gz": "Omitted: manpage omitted from lean runtime overlay.",
        },
    ),
    PackageSelection(
        pkgname="sm8250-base",
        filename="sm8250-base-2026.11.25-1-any.pkg.tar.zst",
        sha256="f467067cac82e293e897177f89d11111b6789bf0ec009b164ad7af998694fb08",
        repo_layer="overpressure-sm8250",
        arch="any",
        upstream_license="Unlicense",
        subsystem="sm8250",
        purpose=(
            "Standalone POSIX read-only persist partition mount helper (/usr/libexec/sm8250/persist, "
            "mounts /mnt/vendor/persist with ro,noload,nodev,nosuid,noexec only when manually invoked "
            "after the operator independently identifies the unique internal /dev/block/by-name/persist partition)."
        ),
        allow_exact=("usr/libexec/sm8250/persist",),
        required_paths=("usr/libexec/sm8250/persist",),
        runtime_depends=("bash", "util-linux"),
        conflicts=(),
        omitted_rationale={
            "/usr/lib/systemd/system-preset/50-sm8250-base.preset": "Omitted: automatic startup of privileged SM8250 probe/mount services.",
            "/usr/lib/systemd/system/sm8250-{persist,wlan-probe,venus-probe}.service & steam-video-codec-setup.service.d/*": "Omitted: privileged system startup units.",
            "/usr/libexec/sm8250/{remoteproc-boot,wlan-probe,venus-probe}": "Omitted: depend on unshipped /usr/libexec/overpressure/lib.sh.",
        },
    ),
)

CURATED_BY_NAME: dict[str, PackageSelection] = {p.pkgname: p for p in CURATED_PACKAGES}

# Named staging profiles (every package in every profile comes from CURATED_PACKAGES).
PROFILES: dict[str, tuple[str, ...]] = {
    "default": tuple(p.pkgname for p in CURATED_PACKAGES),
    "xr-core": (
        "pico4-monado",
        "pico4-basalt",
        "pico4-swapchain-usage",
        "pico4-graphics-tests",
        "pico4-session",
        "pico4-xr",
    ),
}

# Entire upstream packages from overpressure/packages 2026.12.6 and Valve repos deliberately left out.
OMITTED_UPSTREAM_PACKAGES: tuple[dict[str, str], ...] = (
    {
        "pkgname": "overpressure-base",
        "origin": "overpressure-common (2026.12.4-1)",
        "reason": (
            "Contains PID-1 preinit boot hijack, sshd_config.d authentication config, "
            "overpressure-update@* remote updater & polkit rule, USB DHCP server, "
            "emergency/rescue fail-to-fastboot overrides, and global block-device udev rules."
        ),
    },
    {
        "pkgname": "pico4-slamd",
        "origin": "overpressure-phoenix (2026.12.4-1)",
        "reason": (
            "Bionic runtime chroot host solely for proprietary PICO OS libSlam/cdsprpcd blobs; "
            "Frico stages the FOSS Basalt VIO backend (pico4-basalt) with Monado instead."
        ),
    },
    {
        "pkgname": "pico4-checks",
        "origin": "overpressure-phoenix (2026.12.4-1)",
        "reason": (
            "Overpressure SSH acceptance-runner scripts, support-bundle exporter, and "
            "pico4-userspace-netdiag.service."
        ),
    },
    {
        "pkgname": "overpressure-gtk2",
        "origin": "overpressure-common (2.24.33-1)",
        "reason": "9 MiB GTK2 runtime shim needed only by proprietary Steam Client (steamui.so).",
    },
    {
        "pkgname": "overpressure-mangohud",
        "origin": "overpressure-common (0.8.4-1)",
        "reason": "Optional 4.2 MiB performance overlay tied to Steam Client / gamescope UI.",
    },
    {
        "pkgname": "overpressure-gamescope",
        "origin": "overpressure-common (3.16.28-1)",
        "reason": (
            "Full compositor binary replacement; Holo Core / Steam Frame base rootfs provides "
            "gamescope. Owners needing the non-Steam Xwayland click fix can stage it separately "
            "from the verified 2026.12.6 release (BSD-2-Clause)."
        ),
    },
    {
        "pkgname": "overpressure-libdisplay-info",
        "origin": "overpressure-common (0.1.1-1)",
        "reason": "Shared library dependency only needed alongside overpressure-gamescope.",
    },
    {
        "pkgname": "pico4-vrlink",
        "origin": "overpressure-phoenix (2026.11.22-1)",
        "reason": "LD_PRELOAD controller shim solely for proprietary Valve SteamVR vrlink binary.",
    },
    {
        "pkgname": "deckard-steam-rel / deckard-steamvr-rel",
        "origin": "Valve Steam Frame hotfixes (proprietary)",
        "reason": "Proprietary Valve Steam Client and SteamVR binaries; strictly prohibited by Frico policy.",
    },
)

# Canonical Adreno 650 (SM8250 / PICO 4) GPU firmware lookup contract verified against pinned
# overpressure/linux phoenix/7.2-15 (commit dc26a086d9744a3fbc6f0adedd0927ea4422a67f):
#   - sm8250-pico4-phoenix.dts / compiled sm8250-pico4-phoenix.dtb:
#       /soc@0/gpu@3d00000/zap-shader firmware-name = "qcom/sm8250/pico/phoenix/a650_zap.mdt"
#   - drivers/gpu/drm/msm/adreno/adreno_gpu.c (zap_shader_load_mdt):
#       When DT firmware-name is present, loads strictly that exact path via
#       request_firmware_direct() + qcom_mdt_load() (bypasses adreno_request_fw() and never
#       falls back to flat /usr/lib/firmware/a650_zap.mdt).
#   - drivers/soc/qcom/mdt_loader.c (qcom_mdt_bins_are_split / qcom_mdt_load_no_init):
#       Supports both unsplit self-contained .mdt images and split .mdt + sibling .bNN
#       segment files (.b00, .b01, .b02, ...) in the same directory as the .mdt. Presence
#       checks therefore require the .mdt entry without blindly requiring split .bNN files.
#   - drivers/gpu/drm/msm/adreno/a6xx_catalog.c (revn 650) + adreno_gpu.c (adreno_load_fw /
#     adreno_request_fw):
#       Loads ADRENO_FW_SQE ("a650_sqe.fw") then ADRENO_FW_GMU ("a650_gmu.bin"). The first
#       lookup tries qcom/<name> (FW_LOCATION_NEW) and falls back to flat <name>
#       (FW_LOCATION_LEGACY), latching adreno_gpu->fwloc for subsequent loads; SQE and GMU
#       must therefore resolve in the same directory.
ADRENO_650_FIRMWARE_CONTRACT: dict[str, str] = {
    "zap_dt_firmware_name": "qcom/sm8250/pico/phoenix/a650_zap.mdt",
    "zap_mdt_rel": "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt",
    "zap_legacy_flat_rel": "usr/lib/firmware/a650_zap.mdt",
    "sqe_filename": "a650_sqe.fw",
    "gmu_filename": "a650_gmu.bin",
    "sqe_preferred_rel": "usr/lib/firmware/qcom/a650_sqe.fw",
    "sqe_legacy_rel": "usr/lib/firmware/a650_sqe.fw",
    "gmu_preferred_rel": "usr/lib/firmware/qcom/a650_gmu.bin",
    "gmu_legacy_rel": "usr/lib/firmware/a650_gmu.bin",
    "zap_split_segments_note": (
        "qcom_mdt_load() supports both unsplit self-contained .mdt images and split .mdt + "
        "sibling .bNN segment files (e.g. a650_zap.b00..b02) in /usr/lib/firmware/qcom/sm8250/pico/phoenix/; "
        "split .bNN files are needed at runtime only when the .mdt header marks segments as split."
    ),
    "ucode_location_note": (
        "drm/msm adreno_load_fw() loads a650_sqe.fw then a650_gmu.bin via adreno_request_fw(), "
        "trying /usr/lib/firmware/qcom/ first and falling back to flat /usr/lib/firmware/ on the "
        "first lookup while latching adreno_gpu->fwloc; both files must therefore be co-located "
        "in /usr/lib/firmware/qcom/ (preferred) or both flat in /usr/lib/firmware/ (legacy fallback)."
    ),
    "presence_validation_limit": (
        "File presence checks verify only that a readable regular file (or safe in-root symlink "
        "resolving to one) exists at the kernel lookup path; they do not validate ELF/MDT "
        "structure, split-segment completeness, Qualcomm PAS signatures, or runtime GPU boot."
    ),
}


def evaluate_adreno650_firmware_paths(
    probe_file: Callable[[str], tuple[str, str | None, str | None]],
) -> dict[str, Any]:
    """Evaluate Adreno 650 zap, SQE, and GMU firmware presence per pinned kernel/DT rules.

    ``probe_file(rel_path)`` inspects ``rel_path`` (no leading slash) strictly inside the
    target root and returns ``(status, resolved_abs_path, detail)``, where ``status`` is
    ``"present"``, ``"missing"``, or an explicit error status (e.g. ``"dangling_symlink"``,
    ``"escaping_symlink"``, ``"symlink_loop"``, ``"not_regular_file"``, ``"unreadable"``).
    """
    c = ADRENO_650_FIRMWARE_CONTRACT
    zap_rel, zap_flat_rel = c["zap_mdt_rel"], c["zap_legacy_flat_rel"]
    sqe_q, sqe_f = c["sqe_preferred_rel"], c["sqe_legacy_rel"]
    gmu_q, gmu_f = c["gmu_preferred_rel"], c["gmu_legacy_rel"]

    errors: list[str] = []
    present_paths: list[str] = []
    missing_paths: list[str] = []

    def _fmt_bad(rel: str, status: str, detail: str | None) -> str:
        return f"invalid /{rel}: {status}" + (f" ({detail})" if detail else "")

    def _probe_unlatched(
        q_rel: str, f_rel: str
    ) -> tuple[bool, str | None, str, str | None, str | None, str | None, str]:
        q_st, q_res, q_det = probe_file(q_rel)
        if q_st == "present":
            present_paths.append("/" + q_rel)
            return True, "qcom", "present", q_res, q_det, "/" + q_rel, "/" + q_rel
        if q_st != "missing":
            missing_paths.append("/" + q_rel)
            errors.append(_fmt_bad(q_rel, q_st, q_det))
            return False, None, q_st, None, q_det, None, "/" + q_rel
        f_st, f_res, f_det = probe_file(f_rel)
        if f_st == "present":
            present_paths.append("/" + f_rel)
            return (
                True,
                "legacy_flat",
                "present",
                f_res,
                f_det,
                "/" + f_rel,
                "/" + f_rel,
            )
        if f_st != "missing":
            missing_paths.append("/" + f_rel)
            errors.append(_fmt_bad(f_rel, f_st, f_det))
            return False, None, f_st, None, f_det, None, "/" + f_rel
        missing_paths.append("/" + q_rel)
        errors.append(
            f"missing owner-supplied /{q_rel} (or co-located legacy fallback /{f_rel})"
        )
        return False, None, "missing", None, q_det, None, "/" + q_rel

    # 1. Zap shader: strict DT firmware-name path (no flat fallback; unsplit .mdt permitted).
    zap_status, zap_resolved, zap_detail = probe_file(zap_rel)
    zap_ok = zap_status == "present"
    stale_flat_zap_present = False
    if zap_ok:
        present_paths.append("/" + zap_rel)
    else:
        missing_paths.append("/" + zap_rel)
        if zap_status == "missing":
            stale_flat_zap_present = probe_file(zap_flat_rel)[0] == "present"
            if stale_flat_zap_present:
                errors.append(
                    f"missing owner-supplied /{zap_rel} (found stale flat /{zap_flat_rel}, "
                    "but PICO 4 DT firmware-name bypasses flat fallback)"
                )
            else:
                errors.append(
                    f"missing owner-supplied /{zap_rel} (DT zap-shader firmware-name)"
                )
        else:
            errors.append(_fmt_bad(zap_rel, zap_status, zap_detail))

    # 2. SQE (ADRENO_FW_SQE = 0): loaded first, latching adreno_gpu->fwloc.
    (
        sqe_ok,
        latched_loc,
        sqe_status,
        sqe_resolved,
        sqe_detail,
        sqe_matched,
        sqe_expected,
    ) = _probe_unlatched(sqe_q, sqe_f)

    # 3. GMU (ADRENO_FW_GMU = 1): must resolve under the fwloc latched by SQE.
    if latched_loc is None:
        gmu_ok, _, gmu_status, gmu_resolved, gmu_detail, gmu_matched, gmu_expected = (
            _probe_unlatched(gmu_q, gmu_f)
        )
        ucode_location_mode = (
            "missing"
            if (sqe_status == "missing" and gmu_status == "missing")
            else "incomplete"
        )
    else:
        gmu_q_st, gmu_q_res, gmu_q_det = probe_file(gmu_q)
        gmu_ok = False
        gmu_resolved = None
        gmu_matched = None
        if latched_loc == "legacy_flat" and gmu_q_st in (
            "escaping_symlink",
            "symlink_loop",
        ):
            gmu_status, gmu_detail, gmu_expected = gmu_q_st, gmu_q_det, "/" + gmu_q
            missing_paths.append(gmu_expected)
            ucode_location_mode = "incomplete"
            errors.append(_fmt_bad(gmu_q, gmu_q_st, gmu_q_det))
        else:
            req_rel, alt_rel, fwloc_tag = (
                (gmu_q, gmu_f, "qcom")
                if latched_loc == "qcom"
                else (gmu_f, gmu_q, "legacy")
            )
            gmu_expected = "/" + req_rel
            req_st, req_res, req_det = (
                (gmu_q_st, gmu_q_res, gmu_q_det)
                if latched_loc == "qcom"
                else probe_file(gmu_f)
            )
            if req_st == "present":
                gmu_ok, gmu_status, gmu_resolved, gmu_detail = (
                    True,
                    "present",
                    req_res,
                    req_det,
                )
                gmu_matched = gmu_expected
                present_paths.append(gmu_matched)
                ucode_location_mode = latched_loc
            elif req_st == "missing":
                missing_paths.append(gmu_expected)
                alt_st = probe_file(alt_rel)[0] if latched_loc == "qcom" else gmu_q_st
                if alt_st == "present":
                    gmu_status = "mismatched_location"
                    gmu_detail = f"found only at /{alt_rel}"
                    ucode_location_mode = "mismatched"
                    errors.append(
                        f"missing /{req_rel} ({sqe_matched} latched kernel fwloc={fwloc_tag}; "
                        f"/{alt_rel} will not be used)"
                    )
                else:
                    gmu_status, gmu_detail = "missing", req_det
                    ucode_location_mode = "incomplete"
                    errors.append(
                        f"missing owner-supplied /{req_rel} (required alongside {sqe_matched})"
                    )
            else:
                gmu_status, gmu_detail = req_st, req_det
                missing_paths.append(gmu_expected)
                ucode_location_mode = "incomplete"
                errors.append(_fmt_bad(req_rel, req_st, req_det))

    return {
        "all_present": bool(zap_ok and sqe_ok and gmu_ok),
        "ucode_location_mode": ucode_location_mode,
        "zap": {
            "expected_path": "/" + zap_rel,
            "present": zap_ok,
            "status": zap_status,
            "resolved_path": zap_resolved,
            "detail": zap_detail,
            "flat_fallback_allowed": False,
            "split_segments_required_for_presence": False,
            "stale_flat_present": stale_flat_zap_present,
        },
        "sqe": {
            "preferred_path": "/" + sqe_q,
            "legacy_fallback_path": "/" + sqe_f,
            "matched_path": sqe_matched,
            "expected_path": sqe_expected,
            "present": sqe_ok,
            "status": sqe_status,
            "resolved_path": sqe_resolved,
            "detail": sqe_detail,
        },
        "gmu": {
            "preferred_path": "/" + gmu_q,
            "legacy_fallback_path": "/" + gmu_f,
            "matched_path": gmu_matched,
            "expected_path": gmu_expected,
            "present": gmu_ok,
            "status": gmu_status,
            "resolved_path": gmu_resolved,
            "detail": gmu_detail,
        },
        "present_paths": present_paths,
        "missing_paths": missing_paths,
        "errors": errors,
        "contents_validated": False,
        "mdt_semantics_note": c["zap_split_segments_note"],
        "ucode_location_note": c["ucode_location_note"],
        "presence_validation_limit": c["presence_validation_limit"],
    }


# Actual Linux runtime firmware paths expected by mainline SM8250 / phoenix/7.2 drivers.
# Frico NEVER bundles or downloads these proprietary vendor assets; owners must supply them
# lawfully from their own hardware/vendor sources.
FIRMWARE_PREREQUISITES: tuple[dict[str, Any], ...] = (
    {
        "subsystem": "gpu-adreno650",
        "driver": "drm/msm + Mesa Turnip",
        "linux_paths": [
            "/usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt (DT firmware-name; no flat fallback; sibling a650_zap.b00..b02 required in the same directory only when split)",
            "/usr/lib/firmware/qcom/a650_sqe.fw (preferred; co-located legacy flat /usr/lib/firmware/a650_sqe.fw fallback permitted alongside a650_gmu.bin)",
            "/usr/lib/firmware/qcom/a650_gmu.bin (preferred; co-located legacy flat /usr/lib/firmware/a650_gmu.bin fallback permitted alongside a650_sqe.fw)",
        ],
        "adreno_lookup_contract": dict(ADRENO_650_FIRMWARE_CONTRACT),
        "stock_origin": (
            "Device vendor /firmware (a650_zap is device-signed; qcom_mdt_load() supports both "
            "unsplit .mdt and split .mdt + sibling .bNN segments; GMU/SQE also exist in linux-firmware). "
            "Presence checks do not validate image contents or PAS signatures."
        ),
        "required_for": "Hardware-accelerated Vulkan/OpenGL (Turnip/Zink), DRM scanout, Monado/gamescope.",
    },
    {
        "subsystem": "wifi-qca6390",
        "driver": "ath11k_pci (PCI 0x17cb:0x1101)",
        "linux_paths": [
            "/usr/lib/firmware/ath11k/QCA6390/hw2.0/amss.bin",
            "/usr/lib/firmware/ath11k/QCA6390/hw2.0/m3.bin",
            "/usr/lib/firmware/ath11k/QCA6390/hw2.0/board.bin",
        ],
        "stock_origin": "Device modem /image/qca6390/{amss20.bin -> amss.bin, m3.bin, bdwlanq.elf -> board.bin}.",
        "required_for": "2.4/5 GHz Wi-Fi 6 (wlan0); requires driver rebind after rootfs mount if ath11k is built-in.",
    },
    {
        "subsystem": "bluetooth-qca6390",
        "driver": "hci_qca (UART6)",
        "linux_paths": [
            "/usr/lib/firmware/qca/htbtfw20.tlv",
            "/usr/lib/firmware/qca/htnv20.bin",
        ],
        "stock_origin": "Device bluetooth /image/{htbtfw20.tlv, htnv20.bin}.",
        "required_for": "Bluetooth 5.1 controller initialization (rebound via /usr/libexec/pico4/bt-firmware).",
    },
    {
        "subsystem": "dsp-slpi-imu",
        "driver": "qcom_q6v5_pas + qcom_fastrpc + qrtr + hexagonrpcd (-d sdsp -s -R <sensors-root>)",
        "linux_paths": [
            "/usr/lib/firmware/slpi.mdt (required; conditional split segments slpi.b00..b20 and PD maps slpir.jsn, slpius.jsn)",
            "/usr/share/qcom/pico4/sensors/config/ (required flat directory)",
            "/usr/share/qcom/pico4/sensors/sns_reg.conf (required regular file)",
            "/usr/share/qcom/pico4/sensors/registry -> /mnt/vendor/persist/sensors/registry/registry (required in-root persist flat directory)",
            "/usr/share/qcom/pico4/sensors/sns_reg_version -> /mnt/vendor/persist/sensors/registry/sns_reg_version (required in-root persist regular file)",
        ],
        "stock_origin": (
            "Device modem /image/slpi.*, vendor /etc/sensors/{config,sns_reg.conf}, and "
            "read-only /mnt/vendor/persist/sensors/registry/{registry,sns_reg_version}."
        ),
        "required_for": (
            "Head IMU (ICM-42688), wear/proximity sensor, and controller ble_mcu packets. "
            "Manual helper /usr/libexec/frico/pico4-dsp-runtime (0755, inert; staged in complete default "
            "overlays and omitted from xr-core) checks prerequisites and prepares a fresh private "
            "<root>/run/ sensors-root (translated socinfo + confined sensor symlinks) for operator-managed hexagonrpcd."
        ),
    },
    {
        "subsystem": "dsp-adsp-audio",
        "driver": (
            "qcom_q6v5_pas + snd_soc_sm8250 + va_macro (3370000.codec) + "
            "pico4-q6-calibration (17300000.remoteproc:glink-edge:apr:service@8:calibration, "
            "built from q6calibration-pico4.c) + "
            "hexagonrpcd (-d adsp -P audiopd -R /usr/share/qcom/pico4-audio)"
        ),
        "linux_paths": [
            "/usr/lib/firmware/adsp.mdt (required; conditional split segments adsp.b00..b18 and PD maps adspr.jsn, adspua.jsn)",
            "/usr/share/qcom/pico4-audio/acdb/adsp_avs_config.acdb (required regular file)",
            "/usr/share/qcom/pico4-audio/dsp/adsp/ (required flat directory of ADSP CAPI modules; optional sami_audio_config.json)",
            "/usr/lib/pico4-audio/acdb/*.acdb (required flat directory containing QCMSNDDB GCDB + AVDB databases)",
            "/usr/lib/firmware/qcom/sm8250/pico4/audio-calibration.bin (conditional runtime P4AC v2 export by pico4-audiocal for speaker 0xB000/1 + mic 0xB037/2, typically symlinked to /run/pico4/audio-calibration.bin)",
        ],
        "stock_origin": "Device modem /image/adsp.*, vendor ADSP AVS/DSP rfsa libraries, and vendor acdbdata/wsa8810/base/MTP/*.acdb.",
        "required_for": (
            "Dual WSA8810 speakers and WCD9380 microphone under ALSA UCM2 'PICO4' and PipeWire. "
            "Operator exports audio-calibration.bin via pico4-audiocal before ADSP/calibration binding and "
            "binds LPASS VA macro (3370000.codec -> va_macro) and pico4-q6-calibration "
            "(17300000.remoteproc:glink-edge:apr:service@8:calibration, built from q6calibration-pico4.c) "
            "after audiopd is running."
        ),
    },
    {
        "subsystem": "video-codec-venus",
        "driver": "qcom-venus (CONFIG_VIDEO_QCOM_VENUS=y with CONFIG_VIDEO_QCOM_IRIS disabled; platform aa00000.video-codec)",
        "linux_paths": [
            "/usr/lib/firmware/venus.mdt (+ venus.b00..b10, venus.b19)",
        ],
        "stock_origin": "Device modem /image/venus.*.",
        "required_for": (
            "Optional hardware V4L2 video decode/encode (/usr/local/bin/vrdevice_path, using v4l-utils "
            "v4l2-ctl and grep — staged in system/base pico4-runtime, still needed from alternative bases); "
            "may require operator post-mount qcom-venus reprobe of aa00000.video-codec if early probe failed "
            "before firmware was available."
        ),
    },
    {
        "subsystem": "camera-passthrough-imx471",
        "driver": "pico4-imx471 + qcom-camss (optional for RGB passthrough)",
        "linux_paths": [
            "/usr/lib/firmware/qcom/sm8250/pico4/imx471-mode.bin",
        ],
        "stock_origin": "Owner device camera module register table.",
        "required_for": "Color passthrough RGB camera stream (not required for 4x OV7251 mono tracking cameras).",
    },
    {
        "subsystem": "lens-and-controller-data",
        "driver": "pico4-monado (driver_monado / OpenXR)",
        "linux_paths": [
            "/usr/share/qcom/pico4/* (SDK_Lens_ConfigFile.txt, SDK_Lens_Distortion_MatchConfigFile.txt)",
            "/usr/share/steamvr-monado/resources/rendermodels/* (optional SteamVR controller 3D meshes)",
        ],
        "stock_origin": "Owner device system /system/etc/pxrconfig and /system/pre_resource controller models.",
        "required_for": "Chromatic aberration / fallback lens profile and optional SteamVR controller meshes.",
    },
)

# Per-device factory calibration and MAC paths read strictly read-only from /mnt/vendor/persist.
PERSIST_PREREQUISITES: tuple[dict[str, str], ...] = (
    {
        "path": "/mnt/vendor/persist/pvr/",
        "consumer": "pico4-monado / Basalt",
        "purpose": "Per-unit camera, IMU, lens polynomial calibration, and controller gyro bias tables.",
    },
    {
        "path": "/mnt/vendor/persist/sensors/registry/{registry/,sns_reg_version}",
        "consumer": "hexagonrpcd (SLPI sensorspd) via /usr/share/qcom/pico4/sensors/{registry,sns_reg_version}",
        "purpose": (
            "Required per-unit SLPI sensor registry flat directory and version file "
            "(served read-only; writes dropped in hexagonrpcd)."
        ),
    },
    {
        "path": "/mnt/vendor/persist/picoconfig/audiotype",
        "consumer": "pico4-audiocal / samivolume (optional; defaults to 10002 when absent)",
        "purpose": "Optional per-unit stock SAMI audio profile selector (S0/S1 -> 10002, S2 -> 10003).",
    },
    {
        "path": "/mnt/vendor/persist/wlan_mac.bin",
        "consumer": "/usr/libexec/pico4/wlan-address",
        "purpose": "Factory Wi-Fi MAC address (Intf0MacAddress) for ath11k wlan0.",
    },
    {
        "path": "/mnt/vendor/persist/pico_bt_mac",
        "consumer": "/usr/libexec/pico4/bt-address",
        "purpose": "Factory Bluetooth public address for QCA6390 hci0.",
    },
    {
        "path": "/mnt/vendor/persist/falcon/sn",
        "consumer": "/usr/bin/pico4-fan (auto profile)",
        "purpose": "Production batch selection (early vs late fan curve) when PICO4_FAN_PROFILE=auto.",
    },
)

# Conditions, conflicts, and owner inputs required for a native Linux/XR session on real hardware.
NATIVE_SESSION_CONDITIONS: tuple[str, ...] = (
    (
        "Kernel & DTB: ARM64 Linux kernel with SM8250 + PICO 4 board drivers and sm8250-pico4-phoenix.dtb "
        "(board/ verified against overpressure/linux phoenix/7.2), CONFIG_VIDEO_QCOM_VENUS=y with "
        "CONFIG_VIDEO_QCOM_IRIS disabled (for optional Venus hardware decode), "
        "and kernel cmdline msm.dpu_use_planar_cac=0 so Steam Frame planar CAC does not exhaust SM8250 DPU SSPPs."
    ),
    (
        "Base ARM64 Rootfs: Complete ARM64 Holo Core / Steam Frame OS base tree providing glibc, systemd, Mesa Turnip/Zink "
        "(with Vulkan ICD freedreno_icd.aarch64.json), PipeWire/WirePlumber, NetworkManager + iwd, BlueZ, OpenXR loader, "
        "OpenCV + Qt6 (required by OpenCV highgui linked into Monado/Basalt), onetbb, fmt, lz4, Python 3, v4l-utils "
        "(v4l2-ctl), grep, sed, and iproute2 (ip) for pico4-base helpers (vrdevice_path and wlan-address; staged in "
        "system/base pico4-runtime, still needed from alternative bases), and gamescope."
    ),
    (
        "Operator-Provisioned Device Access, Persist & Services: Frico deliberately stages ZERO udev permission grants, "
        "ZERO automatic /dev/block/by-name/* aliases, ZERO polkit rules, ZERO PAM/autologin configs, and ZERO auto-enabled "
        "privileged systemd services. Before launching a native unprivileged XR session on an owner-authorized headset, the "
        "operator must independently identify the correct unique internal /dev/block/by-name/persist partition for manual "
        "read-only /mnt/vendor/persist mounting (ro,noload,nodev,nosuid,noexec), explicitly configure non-root access to "
        "/dev/dri/card*, /dev/dma_heap/*, /dev/video*, /dev/media*, /dev/spidev0.0, /dev/ttyHS1, and backlight sysfs, "
        "and manage remoteproc SLPI/ADSP, hexagonrpcd, pico4-fan, possible ath11k_pci / hci_qca post-mount rebinds, and "
        "(for optional Venus hardware decode) possible post-mount qcom-venus reprobe of aa00000.video-codec if early probe "
        "failed before owner-supplied venus.mdt and segments were available."
    ),
    (
        "DSP Bring-Up & Manual Helper: Newly staged complete default overlays (including native default bundles, "
        "with or without --include-standalone-session) stage /usr/libexec/frico/pico4-dsp-runtime (0755, MIT, inert, "
        "no systemd units; omitted from xr-core). Operators use it to check static/conditional/operating prerequisites "
        "and prepare a fresh private <root>/run/ sensors-root (socinfo + confined sensor symlinks) before manually "
        "starting SLPI hexagonrpcd, exporting P4AC v2 audio-calibration.bin via pico4-audiocal, starting ADSP audiopd, "
        "and then binding LPASS VA macro (3370000.codec -> va_macro) and pico4-q6-calibration "
        "(17300000.remoteproc:glink-edge:apr:service@8:calibration, built from q6calibration-pico4.c) "
        "(see target/docs/pico4-dsp-runtime.md)."
    ),
    (
        "DRM Panel Probe: On mainline drm/msm, the dual-DSI panel connector remains unprobed until 'detect' is written to "
        "/sys/class/drm/card*-DSI-*/status or a DRM master probes it; otherwise direct-mode XR compositors see no panel mode."
    ),
    (
        "Mutual Exclusion: Never run standalone monado-service and SteamVR driver_monado simultaneously; both require "
        "exclusive ownership of DRM display, SLPI IMU, OV7251 tracking cameras, /dev/ttyHS1, and /dev/spidev0.0."
    ),
    (
        "FOSS 6DoF vs Proprietary SteamVR: Standalone OpenXR runs fully FOSS with pico4-monado and pico4-basalt. "
        "Valve SteamVR/gamescope sessions require owner-supplied ARM64 /opt/steamvr, private user-config seeding via "
        "'frico_xr_session seed-user-config' (no live $HOME writes or auto-activated services), active "
        "~/.config/openvr/openvrpaths.vrpath, effective steamvr.vrsettings at openvrpaths config[0] "
        "(forcedDriver='monado', enableLinuxVulkanAsync=true, activateMultipleDrivers=false, Frame drivers disabled), "
        "Steam logs dir, relative ~/.steam/{steam,root} -> ../.local/share/Steam links, and multi-layout "
        "/opt/steamvr/resources/input/default_pico_controller_remapping.json ('layouts' array) merged with "
        "/usr/share/pico4/frame-controller-remapping.json ('frame_controller'). "
        "The inert Environment=-only ~/.config/systemd/user/steamvr.service.d/60-pico4-env.conf sets Basalt "
        "(PICO4_SLAM=1, PICO4_SLAM_BACKEND=basalt, PICO4_SLAM_VIO_CONFIG=/usr/share/pico4-basalt/pico4-vio.json, "
        "VIT_SYSTEM_LIBRARY_PATH=/usr/lib/libbasalt.so) and pacing (XRT_COMPOSITOR_SCALE_PERCENTAGE=100, "
        "PICO4_FRAMES_AHEAD=1, PICO4_VSYNC_LEAD_US=5000, PICO4_LAZY_DEPTH_CLEAR=1, SDL_VIDEO_ALLOW_SCREENSAVER=1). "
        "In pico4_slam.c, PICO4_SLAM defaults to true and PICO4_SLAM_VIO_CONFIG defaults to "
        "/usr/share/pico4-basalt/pico4-vio.json. PICO4_SLAM_BACKEND defaults to omitted 'stock' (pico4-slamd), so "
        "PICO4_SLAM_BACKEND=basalt and canonical VIT_SYSTEM_LIBRARY_PATH are mandatory, and path overrides must resolve "
        "canonically to verified targets. See xr/session/README.md."
    ),
    (
        "PipeWire SPA-ALSA Suspend Fix: /usr/lib/overpressure-spa-alsa/libspa-alsa.so is ABI-locked to pipewire-audio=1:1.6.8; "
        "only activate it over /usr/lib/spa-0.2/alsa/libspa-alsa.so when the base rootfs ships exact matching PipeWire 1.6.8."
    ),
    (
        "Hardware Boot & Rollback Gate: Frico does not unlock bootloaders, flash devices, or bypass Verified Boot; "
        "physical deployment remains gated on a verified owner-authorized boot and rollback mechanism."
    ),
)


def resolve_package_selection(
    *,
    profile: str = "default",
    package_names: list[str] | None = None,
    include_standalone_session: bool = False,
) -> list[PackageSelection]:
    """Resolve a profile or explicit package list against ``CURATED_PACKAGES``.

    When ``include_standalone_session=True`` is requested with a named profile such
    as ``xr-core``, ``pico4-power`` is automatically included so the standalone
    helper's cooling and battery prerequisites are present while leaving the base
    ``PROFILES['default']`` and ``PROFILES['xr-core']`` definitions unchanged.
    """
    if package_names:
        selected: list[PackageSelection] = []
        seen: set[str] = set()
        for raw in package_names:
            name = raw.strip()
            if not name:
                continue
            if name not in CURATED_BY_NAME:
                allowed = ", ".join(sorted(CURATED_BY_NAME))
                raise ValueError(
                    f"Package {name!r} is not in Frico's curated license-cleared PICO 4 catalog "
                    f"(allowed: {allowed})"
                )
            if name not in seen:
                seen.add(name)
                selected.append(CURATED_BY_NAME[name])
        if not selected:
            raise ValueError("No curated packages selected")
        return selected

    if profile not in PROFILES:
        raise ValueError(
            f"Unknown profile {profile!r}; choose from: {', '.join(sorted(PROFILES))}"
        )
    names = list(PROFILES[profile])
    if include_standalone_session and "pico4-power" not in names:
        names.append("pico4-power")
    return [CURATED_BY_NAME[name] for name in names]
