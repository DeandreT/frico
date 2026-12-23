# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Declarative profile, extraction rules, and clean-layer policy for ``system/gamescope/``."""

from __future__ import annotations

from pathlib import PurePosixPath

LAYER_NAME = "gamescope-xwayland"
DELTA_MANIFEST_RELPATH = "system/gamescope/manifests/pico4_gamescope_delta.json"
COMPATIBLE_BASE_PROFILE = "pico4-runtime"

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

# Forbidden destination prefixes ensuring zero privilege, service, PAM, account, or dev/header pollution.
FORBIDDEN_EXTRACT_PREFIXES: tuple[str, ...] = (
    "etc/pam.d/",
    "etc/systemd/",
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
    "usr/lib/libdecor/plugins-1/",
)

FORBIDDEN_EXACT_PATHS: frozenset[str] = frozenset(
    {
        "usr/bin/seatd",
        "usr/bin/seatd-launch",
        "usr/bin/sdl2-config",
        "usr/bin/xkbcli",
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
    "usr/lib/libgbm.so.1",
    "usr/lib/libmvec.so.1",
    "usr/lib/libVkLayer_FROG_gamescope_wsi_aarch64.so",
    "usr/share/vulkan/implicit_layer.d/VkLayer_FROG_gamescope_wsi.aarch64.json",
    "usr/lib/xorg/protocol.txt",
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

    # All remaining dependency packages contribute only top-level usr/lib/*.so* and upstream licenses.
    p = PurePosixPath(rel_path)
    if len(p.parts) == 3 and p.parts[0] == "usr" and p.parts[1] == "lib" and ".so" in p.parts[2]:
        return True
    if rel_path.startswith("usr/share/licenses/"):
        return True
    return False
