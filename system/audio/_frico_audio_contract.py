# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Paths, limits, and SPA-ALSA selection contract for the audio checker."""

from __future__ import annotations

from pathlib import Path
import re

AUDIO_DIR = Path(__file__).resolve().parent
REPO_ROOT = AUDIO_DIR.parents[1]
PINS_JSON_PATH = AUDIO_DIR / "audio_abi_pins.json"
PROBE_MANIFEST_PATH = AUDIO_DIR / "Cargo.toml"
MAX_PKG_COMPRESSED_BYTES = 64 * 1024 * 1024
MAX_PKG_UNCOMPRESSED_BYTES = 256 * 1024 * 1024
MAX_CONFIG_READ_BYTES = 256 * 1024
MAX_OPTIN_PLUGIN_BYTES = 4 * 1024 * 1024
DEFAULT_QEMU_CPU = "cortex-a76"
_DEPEND_EQ_RE = re.compile(r"^([a-zA-Z0-9@._+-]+)=([^\s<>=]+)$")
_LIBPW_SONAME_RE = re.compile(r"^usr/lib/libpipewire-0\.3\.so\.0\.(\d+)(\d{2})\.(\d+)$")
_LIBPW_BASENAME_RE = re.compile(r"^libpipewire-0\.3\.so\.0\.(\d+)(\d{2})\.(\d+)$")

# Opt-in non-destructive PipeWire 1:1.6.8 SPA-ALSA selection constants.
OPTIN_SPA_PLUGIN_PREFIX = "usr/lib/overpressure-spa-0.2"
OPTIN_SPA_ALSA_REL = "usr/lib/overpressure-spa-0.2/alsa/libspa-alsa.so"
STOCK_SPA_ALSA_REL = "usr/lib/spa-0.2/alsa/libspa-alsa.so"
STOCK_SPA_SUPPORT_REL = "usr/lib/spa-0.2/support/libspa-support.so"
PATCHED_SPA_ALSA_STAGED_REL = "usr/lib/overpressure-spa-alsa/libspa-alsa.so"
OPTIN_SPA_PLUGIN_DIR_VALUE = "/usr/lib/overpressure-spa-0.2:/usr/lib/spa-0.2"
OPTIN_DROPIN_FILENAME = "52-pico4-overpressure-spa-alsa.conf"
OPTIN_REQUIRED_BASE_UNITS: tuple[str, ...] = (
    "usr/lib/systemd/user/pipewire.service",
    "usr/lib/systemd/user/wireplumber.service",
)
OPTIN_OPTIONAL_BASE_UNITS: tuple[str, ...] = (
    "usr/lib/systemd/user/wireplumber@.service",
)
OPTIN_UNIT_DROPIN_RELS: dict[str, str] = {
    "usr/lib/systemd/user/pipewire.service": f"etc/systemd/user/pipewire.service.d/{OPTIN_DROPIN_FILENAME}",
    "usr/lib/systemd/user/wireplumber.service": f"etc/systemd/user/wireplumber.service.d/{OPTIN_DROPIN_FILENAME}",
    "usr/lib/systemd/user/wireplumber@.service": f"etc/systemd/user/wireplumber@.service.d/{OPTIN_DROPIN_FILENAME}",
}
OPTIN_OVERLAY_SCHEMA_VERSION = 1


class AudioDiagError(RuntimeError):
    """Raised on pin, ABI, isolation, or tool errors during audio diagnostics."""
