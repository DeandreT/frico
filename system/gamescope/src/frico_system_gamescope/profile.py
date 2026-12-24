# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Declarative profile, extraction rules, and clean-layer policy for ``system/gamescope/``."""

from __future__ import annotations

from pathlib import PurePosixPath

LAYER_NAME = "gamescope-xwayland"
DELTA_MANIFEST_RELPATH = "system/gamescope/manifests/pico4_gamescope_delta.json"
COMPATIBLE_BASE_PROFILE = "pico4-runtime"

# Source-controlled deterministic tree digest pins for the exact shipped pico4-runtime
# base + 53-package Gamescope layer + composed rootfs. Enforced by verify_gamescope_layer
# (shipped mode), verify_composed_base, and both verify_sandbox_execution modes BEFORE
# any host loader discovery or emulated subprocess runs.
# Maintenance: whenever shipped pico4-runtime or pico4_gamescope_delta.json archive pins
# or extracted members change, rebuild clean-base / gamescope-layer / compose-base from
# verified SHA-pinned FOSS archives and update these three constants together.
TRUSTED_SHIPPED_CLEAN_BASE_TREE_SHA256 = "8599d5a04e591ff532419e63bbeffc0a1909c4199a5145fd35a62aa38589b0e0"
TRUSTED_SHIPPED_GAMESCOPE_OVERLAY_TREE_SHA256 = "f73bdad2df46918e5d3e8242d4f3af7c2e33e6682d11620be2db771f68d52c68"
TRUSTED_SHIPPED_COMPOSED_BASE_TREE_SHA256 = "fd6b812b74b8478d8722647d3c76f465110ff5efa2c486d88f752f1b391badca"

# Paths strictly forbidden anywhere in a composed pico4-runtime + Gamescope base/ tree
# regardless of layer tag (legacy DRIL/swrast, Lavapipe, LLVM, proprietary SteamVR, VM mocks).
COMPOSED_FORBIDDEN_EXACT_PATHS: frozenset[str] = frozenset(
    {
        "usr/lib/dri",
        "opt/steamvr",
        "etc/openxr/frico_mock_runtime.json",
    }
)
COMPOSED_FORBIDDEN_PREFIXES: tuple[str, ...] = (
    "usr/lib/dri/",
    "opt/steamvr/",
    "home/",
    "root/",
    "usr/share/vulkan/icd.d/lvp_icd",
    "usr/lib/libvulkan_lvp.so",
    "usr/lib/libLLVM",
    "usr/lib/systemd/system/frico-steamframe-smoke",
    "etc/systemd/system/frico-steamframe-smoke",
)

# Base-supplied GLVND dispatch libraries verified alongside REQUIRED_OVERLAY_PATHS on composed bases.
REQUIRED_COMPOSED_BASE_GLVND_PATHS: tuple[str, ...] = (
    "usr/lib/libGL.so.1",
    "usr/lib/libGLX.so.0",
    "usr/lib/libGLdispatch.so.0",
)

# Packages strictly banned from this optional FOSS layer (Lavapipe, proprietary, firmware, PICO target/).
FORBIDDEN_PACKAGE_NAMES: frozenset[str] = frozenset(
    {
        "vulkan-swrast",
        "llvm-libs",
        "spirv-llvm-translator",
        "deckard-steam",
        "steamvr",
        "steamclient",
        "steamos-firmware",
        "linux-firmware",
        "holo-firmware",
        "pico4-monado",
        "pico4-basalt",
        "pico4-session",
        "pico4-base",
        "pico4-audio",
        "pico4-power",
        "pico4-xr",
        "pico4-swapchain-usage",
    }
)

# Forbidden destination prefixes ensuring zero privilege, service, PAM, account, legacy DRI stub, or dev/header pollution.
FORBIDDEN_EXTRACT_PREFIXES: tuple[str, ...] = (
    "etc/conf.d/",
    "etc/pam.d/",
    "etc/sensors.d/",
    "etc/systemd/",
    "usr/lib/dri/",
    "usr/lib/systemd/",
    "usr/lib/sysusers.d/",
    "usr/lib/tmpfiles.d/",
    "usr/lib/udev/",
    "usr/share/polkit-1/",
    "opt/steamvr/",
    "home/",
    "root/",
    "usr/include/",
    "usr/lib/pkgconfig/",
    "usr/share/man/",
    "usr/share/doc/",
    "usr/share/zsh/",
    "usr/lib/libdecor/plugins-1/",
)

FORBIDDEN_EXACT_PATHS: frozenset[str] = frozenset(
    {
        "usr/bin/seatd",
        "usr/bin/seatd-launch",
        "usr/bin/sdl2-config",
        "usr/bin/xkbcli",
        "usr/bin/fancontrol",
        "usr/bin/healthd",
        "usr/bin/pwmconfig",
        "usr/bin/sensord",
        "usr/bin/sensors",
        "usr/bin/sensors-conf-convert",
        "usr/bin/sensors-detect",
        "etc/healthd.conf",
        "etc/sensors3.conf",
        "etc/machine-id",
        "etc/shadow",
        "etc/gshadow",
    }
)

REQUIRED_OVERLAY_PATHS: tuple[str, ...] = (
    "usr/bin/gamescope",
    "usr/bin/Xwayland",
    "usr/bin/xkbcomp",
    "usr/lib/libSDL2-2.0.so.0",
    "usr/lib/libSDL3.so.0",
    "usr/lib/libseat.so.1",
    "usr/lib/libinput.so.10",
    "usr/lib/libeis.so.1",
    "usr/lib/libei.so.1",
    "usr/lib/libxkbcommon.so.0",
    "usr/lib/libwayland-server.so.0",
    "usr/lib/libwayland-egl.so.1",
    "usr/lib/libEGL.so.1",
    "usr/lib/libGLESv2.so.2",
    "usr/lib/libOpenGL.so.0",
    "usr/lib/libxcb-glx.so.0",
    "usr/lib/libsensors.so.5",
    "usr/lib/libgbm.so.1",
    "usr/lib/gbm/dri_gbm.so",
    "usr/lib/libEGL_mesa.so.0",
    "usr/lib/libGLX_mesa.so.0",
    "usr/lib/libgallium-26.3.0-devel.so",
    "usr/share/glvnd/egl_vendor.d/50_mesa.json",
    "usr/lib/libmvec.so.1",
    "usr/lib/libVkLayer_FROG_gamescope_wsi_aarch64.so",
    "usr/share/vulkan/implicit_layer.d/VkLayer_FROG_gamescope_wsi.aarch64.json",
    "usr/lib/xorg/protocol.txt",
    "usr/share/licenses/libglvnd/LICENSE",
    "usr/share/licenses/wayland/COPYING",
    "usr/share/licenses/libxcb/COPYING",
)

# Runtime ARM64 shared libraries verified via confined dlopen(RTLD_NOW | RTLD_LOCAL)
# in verify_sandbox_execution against the composed pico4-runtime + Gamescope rootfs.
SANDBOX_RTLD_NOW_LIBS: tuple[str, ...] = (
    "/usr/lib/libEGL.so.1",
    "/usr/lib/libGLESv2.so.2",
    "/usr/lib/libOpenGL.so.0",
    "/usr/lib/libGL.so.1",
    "/usr/lib/libGLX.so.0",
    "/usr/lib/libGLdispatch.so.0",
    "/usr/lib/libwayland-egl.so.1",
    "/usr/lib/libxcb-glx.so.0",
    "/usr/lib/libsensors.so.5",
    "/usr/lib/libgbm.so.1",
    "/usr/lib/libgallium-26.3.0-devel.so",
    "/usr/lib/gbm/dri_gbm.so",
    "/usr/lib/libEGL_mesa.so.0",
    "/usr/lib/libGLX_mesa.so.0",
)

GAMESCOPE_OPENVR_HELP_MARKERS: tuple[str, ...] = (
    "openvr => use OpenVR backend",
    "--backend",
    "--xwayland-count",
    "--vr-overlay-key",
    "--vr-overlay-explicit-name",
    "--vr-overlay-physical-width",
)


def should_extract_delta_member(pkg_name: str, rel_path: str) -> bool:
    """Return True iff ``rel_path`` belongs in the clean optional Gamescope+Xwayland overlay."""
    if not rel_path or rel_path.startswith("."):
        return False
    if rel_path in FORBIDDEN_EXACT_PATHS:
        return False
    if any(rel_path.startswith(pref) for pref in FORBIDDEN_EXTRACT_PREFIXES):
        return False
    if rel_path.endswith((".a", ".la", ".o")):
        return False

    if pkg_name == "overpressure-gamescope":
        return (
            rel_path.startswith("usr/bin/gamescope")
            or rel_path == "usr/lib/libVkLayer_FROG_gamescope_wsi_aarch64.so"
            or rel_path == "usr/share/vulkan/implicit_layer.d/VkLayer_FROG_gamescope_wsi.aarch64.json"
            or rel_path.startswith("usr/share/gamescope/")
            or rel_path.startswith("usr/share/licenses/")
        )

    if pkg_name == "xorg-xwayland":
        return rel_path in ("usr/bin/Xwayland", "usr/share/licenses/xorg-xwayland/COPYING")

    if pkg_name == "xorg-server-common":
        return rel_path in (
            "usr/lib/xorg/protocol.txt",
            "var/lib/xkb/README.compiled",
            "usr/share/licenses/xorg-server-common/COPYING",
        )

    if pkg_name == "xorg-xkbcomp":
        return rel_path in ("usr/bin/xkbcomp", "usr/share/licenses/xorg-xkbcomp/COPYING")

    if pkg_name == "xkeyboard-config":
        return rel_path.startswith("usr/share/X11/xkb/") or rel_path.startswith("usr/share/licenses/")

    if pkg_name == "libxkbcommon":
        # Omit libxkbregistry.so* (links legacy libxml2.so.2) and xkbcli helpers.
        return rel_path.startswith("usr/lib/libxkbcommon.so") or rel_path.startswith("usr/share/licenses/")

    if pkg_name == "lm_sensors":
        # Runtime libsensors.so.5* (and upstream licenses if present) only:
        # strictly omits sensord/fancontrol/pwmconfig/sensors utilities, systemd units, and /etc configs.
        return (
            rel_path in ("usr/lib/libsensors.so.5", "usr/lib/libsensors.so.5.0.0")
            or rel_path.startswith("usr/share/licenses/")
        )

    # All remaining dependency packages contribute only top-level usr/lib/*.so* and upstream licenses.
    p = PurePosixPath(rel_path)
    if len(p.parts) == 3 and p.parts[0] == "usr" and p.parts[1] == "lib" and ".so" in p.parts[2]:
        return True
    if rel_path.startswith("usr/share/licenses/"):
        return True
    return False
