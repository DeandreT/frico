# SPDX-License-Identifier: MIT
"""Strict property allowlisting, serial validation, and defense-in-depth sanitization."""

from __future__ import annotations

import re
from typing import Final

# Identity properties queried first so non-target devices stop immediately.
IDENTITY_PROPS: Final[tuple[str, ...]] = (
    "ro.product.manufacturer",
    "ro.product.brand",
    "ro.product.model",
    "ro.product.device",
    "ro.product.name",
    "ro.hardware",
    "ro.board.platform",
    "ro.boot.hardware",
    "ro.product.cpu.abi",
    "ro.product.cpu.abilist",
)

# Boot, OS, and verified-boot properties queried only after identity checks pass.
BOOT_AND_OS_PROPS: Final[tuple[str, ...]] = (
    "ro.build.version.release",
    "ro.build.version.sdk",
    "ro.build.type",
    "ro.build.tags",
    "ro.build.display.id",
    "ro.boot.verifiedbootstate",
    "ro.boot.flash.locked",
    "ro.boot.vbmeta.device_state",
    "ro.boot.slot_suffix",
    "ro.boot.dynamic_partitions",
    "ro.build.ab_update",
    "ro.crypto.state",
    "sys.oem_unlock_allowed",
)

ALLOWED_RO_PROPS: Final[frozenset[str]] = frozenset(IDENTITY_PROPS + BOOT_AND_OS_PROPS)

# Defense-in-depth blocklist preventing PII/secret properties even if allowlist is misedited.
_BLOCKED_PROP_TOKENS: Final[tuple[str, ...]] = (
    "serial",
    "mac",
    "wifi",
    "ssid",
    "imei",
    "meid",
    "imsi",
    "iccid",
    "phone",
    "account",
    "email",
    "token",
    "secret",
    "password",
    "hostname",
    "bluetooth",
    "bt.",
    "ril.",
    "timezone",
)

_PROP_NAME_RE: Final[re.Pattern[str]] = re.compile(r"^[a-z][a-z0-9._-]{1,63}$")
_USB_SERIAL_RE: Final[re.Pattern[str]] = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$"
)
_ANSI_ESCAPE_RE: Final[re.Pattern[str]] = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_CTRL_CHARS_RE: Final[re.Pattern[str]] = re.compile(r"[\x00-\x1f\x7f]")
_MAC_ADDR_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b"
)
_IPV4_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)
_IPV6_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Fa-f0-9:])(?:[0-9A-Fa-f]{1,4}:){1,7}:[0-9A-Fa-f:]*|(?<![A-Fa-f0-9:])::(?:[0-9A-Fa-f]{1,4}:?){1,7}"
)
_EMAIL_RE: Final[re.Pattern[str]] = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)
_USER_PATH_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:/data/user/\d+/[^\s,;]+|/home/[^\s,;]+|/Users/[^\s,;]+)"
)
_MEMTOTAL_RE: Final[re.Pattern[str]] = re.compile(r"^MemTotal:\s+(\d+)\s+kB\s*$")


class ValidationError(ValueError):
    """Raised when a selector or property violates Frico safety rules."""


def is_allowed_prop(prop_name: str) -> bool:
    """Return True iff prop_name is strictly allowlisted and non-PII."""
    if not isinstance(prop_name, str):
        return False
    if prop_name not in ALLOWED_RO_PROPS:
        return False
    if not _PROP_NAME_RE.fullmatch(prop_name):
        return False
    lowered = prop_name.lower()
    return not any(token in lowered for token in _BLOCKED_PROP_TOKENS)


def classify_non_usb_serial(serial: str) -> str | None:
    """Return non-USB transport kind ('tcp', 'emulator', 'mdns') if serial indicates one."""
    if ":" in serial:
        return "tcp"
    lowered = serial.lower()
    if lowered.startswith("emulator-"):
        return "emulator"
    if "._adb" in lowered or "._tcp" in lowered or "._udp" in lowered:
        return "mdns"
    return None


def validate_usb_serial(serial: str | None) -> str:
    """Validate an explicit local USB ADB serial selector.

    Refuses empty values, option-like strings ('-...'), shell metacharacters,
    whitespace, TCP/IP endpoints ('host:port'), emulator targets ('emulator-*'),
    and wireless mDNS targets ('*._adb*._tcp').
    """
    if serial is None or not isinstance(serial, str):
        raise ValidationError(
            "Explicit device selection is required (--usb or --serial <USB_SERIAL>). "
            "Frico never silently picks an unselected target."
        )
    cleaned = serial.strip()
    if not cleaned:
        raise ValidationError("Device serial selector cannot be empty or whitespace.")
    if cleaned != serial:
        raise ValidationError(
            "Device serial selector must not contain leading or trailing whitespace."
        )
    if cleaned.startswith("-"):
        raise ValidationError(
            "Device serial selector must not start with '-' (refused to prevent option injection)."
        )
    non_usb = classify_non_usb_serial(cleaned)
    if non_usb == "tcp":
        raise ValidationError(
            "Remote TCP/IP ADB targets ('host:port') are refused for first-device probing; "
            "connect over direct physical USB."
        )
    if non_usb == "emulator":
        raise ValidationError(
            "Emulator ADB targets ('emulator-*') are refused for first-device probing; "
            "connect a physical headset over direct USB."
        )
    if non_usb == "mdns":
        raise ValidationError(
            "Wireless mDNS ADB targets are refused for first-device probing; "
            "connect over direct physical USB."
        )
    if not _USB_SERIAL_RE.fullmatch(cleaned):
        raise ValidationError(
            "Device serial selector contains disallowed characters; expected [A-Za-z0-9._-] only."
        )
    return cleaned


def sanitize_text(
    value: str,
    *,
    redact_serial: str | None = None,
    max_len: int = 160,
) -> str:
    """Sanitize untrusted device output before logging or JSON serialization."""
    text = value.replace("\x00", " ")
    text = _ANSI_ESCAPE_RE.sub("", text)
    text = _CTRL_CHARS_RE.sub(" ", text)
    text = " ".join(text.split())

    if redact_serial and len(redact_serial) >= 4:
        text = re.sub(
            re.escape(redact_serial),
            "[REDACTED_SERIAL]",
            text,
            flags=re.IGNORECASE,
        )

    text = _MAC_ADDR_RE.sub("[REDACTED_MAC]", text)
    text = _EMAIL_RE.sub("[REDACTED_EMAIL]", text)
    text = _IPV4_RE.sub("[REDACTED_IP]", text)
    text = _IPV6_RE.sub("[REDACTED_IP]", text)
    text = _USER_PATH_RE.sub("[REDACTED_PATH]", text)

    if len(text) > max_len:
        text = text[: max_len - 3].rstrip() + "..."
    return text


def sanitize_dt_compatible(
    raw_bytes: bytes,
    *,
    redact_serial: str | None = None,
    max_entries: int = 12,
) -> list[str]:
    """Parse NUL-delimited /proc/device-tree/compatible strings safely."""
    parts = raw_bytes.split(b"\x00")
    result: list[str] = []
    for part in parts:
        if not part:
            continue
        decoded = part.decode("utf-8", errors="replace")
        cleaned = sanitize_text(decoded, redact_serial=redact_serial, max_len=96)
        if cleaned:
            result.append(cleaned)
        if len(result) >= max_entries:
            break
    return result


def parse_memtotal_mib(meminfo_text: str) -> int | None:
    """Extract only MemTotal in MiB from /proc/meminfo text."""
    for line in meminfo_text.splitlines():
        match = _MEMTOTAL_RE.match(line.strip())
        if match:
            kb = int(match.group(1))
            if kb <= 0:
                return None
            return kb // 1024
    return None
