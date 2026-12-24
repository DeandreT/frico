# SPDX-License-Identifier: MIT
"""Least-privilege, strictly read-only ADB command wrapper with hard safety stops."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import math
import os
import re
import shutil
import subprocess
from typing import Final, Literal, cast

from .sanitize import (
    ValidationError,
    classify_non_usb_serial,
    is_allowed_prop,
    validate_usb_serial,
)

MAX_OUTPUT_BYTES: Final[int] = 65536
ALLOWED_UNAME_FLAGS: Final[frozenset[str]] = frozenset({"-r", "-m"})
ALLOWED_PROC_PATHS: Final[frozenset[str]] = frozenset(
    {
        "/proc/meminfo",
        "/proc/device-tree/compatible",
        "/proc/device-tree/model",
    }
)
_USB_PREFIX_DEVPATH_RE: Final[re.Pattern[str]] = re.compile(
    r"^usb:([A-Za-z0-9._:/-]+)$"
)
_LIBUSB_PORT_PATH_RE: Final[re.Pattern[str]] = re.compile(r"^\d+-\d+(?:\.\d+)*$")
_TRANSPORT_ID_RE: Final[re.Pattern[str]] = re.compile(r"^transport_id:(\d+)$")
_LOCAL_ADB_SOCKET_RE: Final[re.Pattern[str]] = re.compile(
    r"^tcp:(?:(?:localhost|127\.0\.0\.1|\[::1\]|::1):)?(\d{1,5})$",
    re.IGNORECASE,
)
_LOOPBACK_HOSTS: Final[frozenset[str]] = frozenset(
    {"localhost", "127.0.0.1", "::1", "[::1]"}
)
_ADB_REMOTE_HOST_ENV_VARS: Final[tuple[str, ...]] = (
    "ANDROID_ADB_SERVER_ADDRESS",
    "ANDROID_ADB_SERVER_HOST",
    "ADB_HOST",
)

_KNOWN_UNSAFE_STATE_HINTS: Final[dict[str, str]] = {
    "unauthorized": "Accept the USB debugging authorization prompt inside the headset.",
    "offline": "Reconnect the USB cable and verify USB debugging is active.",
    "recovery": "Frico first-device probe refuses recovery mode; boot normal PICO OS.",
    "sideload": "Frico refuses sideload mode; exit sideload and boot normal PICO OS.",
    "bootloader": "Frico refuses bootloader/fastboot mode during read-only first probe.",
    "fastboot": "Frico refuses bootloader/fastboot mode during read-only first probe.",
    "rescue": "Frico refuses rescue mode; boot normal PICO OS.",
    "authorizing": "Complete the USB debugging authorization prompt inside the headset.",
    "connecting": "Wait for the USB connection to stabilize and confirm `adb devices -l` shows 'device'.",
    "no_permissions": "Check Linux udev rules and USB permissions for ADB access.",
}


def _extract_valid_usb_devpath(text: str) -> tuple[str | None, str | None]:
    """Classify a single devpath token as ('usb', path) or ('usb_libusb', path)."""
    cleaned = text.strip()
    if not cleaned or cleaned.lower() == "unknown":
        return None, None
    prefixed = _USB_PREFIX_DEVPATH_RE.fullmatch(cleaned)
    if prefixed:
        # The device-path pattern always captures a nonempty suffix.
        suffix = cast(str, prefixed.group(1))
        if suffix.lower() != "unknown":
            return "usb", suffix
        return None, None
    if _LIBUSB_PORT_PATH_RE.fullmatch(cleaned):
        return "usb_libusb", cleaned
    return None, None


def _build_local_adb_env(env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Validate that ADB server environment overrides stay strictly local and strip ANDROID_SERIAL."""
    child_env = dict(os.environ if env is None else env)

    raw_socket = child_env.get("ADB_SERVER_SOCKET")
    if raw_socket is not None and raw_socket != "":
        sock_match = _LOCAL_ADB_SOCKET_RE.fullmatch(raw_socket.strip())
        if not sock_match:
            raise SafetyStopError(
                code="REMOTE_ADB_SERVER_OVERRIDE",
                reason=(
                    "Refusing to launch `adb` because ADB_SERVER_SOCKET is not a local "
                    "loopback TCP endpoint."
                ),
                remediation=(
                    "Unset ADB_SERVER_SOCKET (or point it to localhost/127.0.0.1) so Frico "
                    "communicates only with the local USB host."
                ),
            )
        port_num = int(sock_match.group(1))
        if port_num < 1 or port_num > 65535:
            raise SafetyStopError(
                code="REMOTE_ADB_SERVER_OVERRIDE",
                reason="Refusing to launch `adb` because ADB_SERVER_SOCKET has an invalid TCP port.",
                remediation="Unset ADB_SERVER_SOCKET or specify a valid local TCP port (1-65535).",
            )

    for var_name in _ADB_REMOTE_HOST_ENV_VARS:
        raw_host = child_env.get(var_name)
        if (
            raw_host is not None
            and raw_host != ""
            and raw_host.strip().lower() not in _LOOPBACK_HOSTS
        ):
            raise SafetyStopError(
                code="REMOTE_ADB_SERVER_OVERRIDE",
                reason=(
                    "Refusing to launch `adb` because an ADB server address override "
                    "points away from localhost."
                ),
                remediation=(
                    "Unset ANDROID_ADB_SERVER_ADDRESS/ANDROID_ADB_SERVER_HOST/ADB_HOST "
                    "(or set to localhost/127.0.0.1) so Frico stays local."
                ),
            )

    raw_port = child_env.get("ANDROID_ADB_SERVER_PORT")
    if raw_port is not None and raw_port != "":
        cleaned_port = raw_port.strip()
        if not cleaned_port.isdigit() or not (1 <= int(cleaned_port) <= 65535):
            raise SafetyStopError(
                code="REMOTE_ADB_SERVER_OVERRIDE",
                reason="Refusing to launch `adb` because ANDROID_ADB_SERVER_PORT is invalid.",
                remediation="Unset ANDROID_ADB_SERVER_PORT or set a valid local TCP port (1-65535).",
            )

    # Never allow an ambient ANDROID_SERIAL to influence or leak into child adb calls.
    child_env.pop("ANDROID_SERIAL", None)
    return child_env


build_local_adb_env = _build_local_adb_env


class SafetyStopError(RuntimeError):
    """Raised whenever a hard safety stop prevents further device interaction."""

    def __init__(
        self,
        code: str,
        reason: str,
        remediation: str,
        details: dict[str, object] | None = None,
    ) -> None:
        super().__init__(reason)
        self.code = code
        self.reason = reason
        self.remediation = remediation
        self.details = details or {}

    def to_dict(self) -> dict[str, object]:
        return {
            "status": "SAFETY_STOP",
            "stop_code": self.code,
            "stop_reason": self.reason,
            "remediation": self.remediation,
            "details": self.details,
        }


@dataclass(frozen=True)
class AdbDeviceEntry:
    """Parsed entry from `adb devices -l` (kept internal; never emitted)."""

    serial: str
    state: str
    transport_kind: str  # usb | usb_libusb | tcp | mdns | emulator | unknown
    devpath_token: str | None = None
    transport_id: str | None = None


class ReadOnlyAdbClient:
    """Executes ONLY allowlisted, non-mutating ADB queries with bounded timeouts."""

    def __init__(self, adb_bin: str | None = None, timeout: float = 5.0) -> None:
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not math.isfinite(timeout)
            or timeout <= 0
            or timeout > 30
        ):
            raise SafetyStopError(
                code="INVALID_TIMEOUT",
                reason="Timeout must be a finite number between 0 and 30 seconds.",
                remediation="Pass a bounded finite timeout such as --timeout 5.",
            )
        _build_local_adb_env()
        resolved = self._resolve_adb_binary(adb_bin)
        self._adb_bin = resolved
        self._timeout = float(timeout)

    @property
    def adb_bin(self) -> str:
        """Resolved executable path for the local `adb` binary."""
        return self._adb_bin

    @property
    def timeout(self) -> float:
        """Bounded per-command timeout in seconds."""
        return self._timeout

    @staticmethod
    def _resolve_adb_binary(adb_bin: str | None) -> str:
        if adb_bin is None:
            found = shutil.which("adb")
            if not found:
                raise SafetyStopError(
                    code="ADB_NOT_FOUND",
                    reason="No `adb` executable was found in PATH.",
                    remediation="Install Android Platform-Tools or pass --adb-bin <path>.",
                )
            return found

        if not os.path.isfile(adb_bin) or not os.access(adb_bin, os.X_OK):
            raise SafetyStopError(
                code="ADB_NOT_EXECUTABLE",
                reason="Specified --adb-bin path does not exist or is not executable.",
                remediation="Verify the path to the `adb` binary and its executable bit.",
            )
        return adb_bin

    def _exec(self, args: list[str]) -> tuple[int, bytes, bytes]:
        child_env = _build_local_adb_env()
        argv = [self._adb_bin, *args]
        try:
            proc = subprocess.run(
                argv,
                shell=False,
                capture_output=True,
                timeout=self._timeout,
                check=False,
                env=child_env,
            )
        except subprocess.TimeoutExpired as exc:
            raise SafetyStopError(
                code="ADB_TIMEOUT",
                reason=f"Read-only ADB query timed out after {self._timeout:.1f}s.",
                remediation=(
                    "Check USB cable stability and ensure the headset screen is awake "
                    "and authorized before retrying."
                ),
            ) from exc
        except OSError as exc:
            raise SafetyStopError(
                code="ADB_EXEC_ERROR",
                reason="Failed to invoke the configured `adb` executable.",
                remediation="Verify that the `adb` binary is healthy and executable.",
            ) from exc

        stdout = proc.stdout[:MAX_OUTPUT_BYTES]
        stderr = proc.stderr[:MAX_OUTPUT_BYTES]
        return proc.returncode, stdout, stderr

    def list_devices(self) -> list[AdbDeviceEntry]:
        """Run `adb devices -l` and parse attached entries without mutating state."""
        rc, stdout, _stderr = self._exec(["devices", "-l"])
        if rc != 0:
            raise SafetyStopError(
                code="ADB_LIST_FAILED",
                reason=f"`adb devices -l` failed (exit code {rc}).",
                remediation="Verify local adb server health before running Frico.",
            )

        entries: list[AdbDeviceEntry] = []
        text = stdout.decode("utf-8", errors="replace")
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            if line.startswith("List of devices attached"):
                continue
            if line.startswith("* daemon "):
                continue
            parts = line.split()
            if len(parts) < 2:
                continue
            serial = parts[0]
            if (
                parts[1] == "no"
                and len(parts) >= 3
                and parts[2].startswith("permissions")
            ):
                state = "no_permissions"
                meta_tokens = parts[3:]
            else:
                state = parts[1]
                meta_tokens = parts[2:]

            transport_id: str | None = None
            devpath_kind: str | None = None
            devpath_val: str | None = None

            for token in meta_tokens:
                tid_match = _TRANSPORT_ID_RE.fullmatch(token)
                if tid_match:
                    transport_id = tid_match.group(1)
                    continue
                if devpath_kind is None:
                    kind, val = _extract_valid_usb_devpath(token)
                    if kind is not None and val is not None:
                        devpath_kind = kind
                        devpath_val = val

            non_usb = classify_non_usb_serial(serial)
            if non_usb is not None:
                transport = non_usb
                devpath_val = None
            elif devpath_kind is not None:
                transport = devpath_kind
            else:
                transport = "unknown"

            entries.append(
                AdbDeviceEntry(
                    serial=serial,
                    state=state,
                    transport_kind=transport,
                    devpath_token=devpath_val,
                    transport_id=transport_id,
                )
            )
        return entries

    @staticmethod
    def _validate_serial_or_stop(serial: str) -> str:
        try:
            return validate_usb_serial(serial)
        except ValidationError as exc:
            raise SafetyStopError(
                code="INVALID_SERIAL_SELECTOR",
                reason=str(exc),
                remediation="Connect a single headset with --usb, or pass a valid local USB serial via --serial.",
            ) from exc

    def _get_devpath(self, validated_serial: str) -> tuple[int, str]:
        rc, stdout, _ = self._exec(["-s", validated_serial, "get-devpath"])
        return rc, stdout.decode("utf-8", errors="replace").strip()

    def _get_host_features(self) -> frozenset[str]:
        rc, stdout, _ = self._exec(["host-features"])
        if rc != 0:
            return frozenset()
        text = stdout.decode("utf-8", errors="replace").strip()
        if not text:
            return frozenset()
        return frozenset(tok.strip().lower() for tok in text.split(",") if tok.strip())

    def _confirm_single_usb_via_dash_d(self, validated_serial: str) -> bool:
        """Read-only host-server fallback check for libusb builds lacking devpath."""
        rc, stdout, _ = self._exec(["-d", "get-serialno"])
        if rc != 0:
            return False
        observed = stdout.decode("utf-8", errors="replace").strip()
        return bool(observed) and observed == validated_serial

    @staticmethod
    def _require_authorized_device_state(entry: AdbDeviceEntry) -> None:
        if entry.state == "device":
            return
        remediation = _KNOWN_UNSAFE_STATE_HINTS.get(
            entry.state,
            "Boot normal PICO OS and confirm the headset is authorized in `device` state.",
        )
        raise SafetyStopError(
            code="UNSAFE_TARGET_STATE",
            reason="Selected target is not in authorized 'device' state.",
            remediation=remediation,
        )

    def _verify_physical_usb_transport(
        self, entry: AdbDeviceEntry, validated_serial: str
    ) -> None:
        """Require verifiable physical USB transport evidence before any device read."""
        if entry.transport_kind in ("tcp", "mdns", "emulator"):
            raise SafetyStopError(
                code="NON_USB_TRANSPORT",
                reason="Selected target uses a non-USB transport; only direct physical USB targets are allowed.",
                remediation="Connect the headset directly over USB (not TCP/IP, wireless mDNS, or an emulator).",
            )

        if entry.transport_kind == "usb" and entry.devpath_token:
            return

        # Libusb or stripped `devices -l` output: require verifiable local USB evidence.
        rc_devpath, devpath_raw = self._get_devpath(validated_serial)
        if rc_devpath == 0:
            dp_kind, dp_val = _extract_valid_usb_devpath(devpath_raw)
            if dp_kind is not None and dp_val is not None:
                if entry.devpath_token is None or dp_val == entry.devpath_token:
                    return
                raise SafetyStopError(
                    code="UNVERIFIED_USB_TRANSPORT",
                    reason="Observed USB device path from `adb get-devpath` conflicted with `adb devices -l`.",
                    remediation="Reconnect the headset over direct USB and retry.",
                )

        # Fallback for libusb hosts where both `devices -l` and `get-devpath` omit USB path:
        # confirm host advertises libusb AND `-d` (ADB's USB-only transport selector) matches.
        if (
            "libusb" in self._get_host_features()
            and self._confirm_single_usb_via_dash_d(validated_serial)
        ):
            return

        raise SafetyStopError(
            code="UNVERIFIED_USB_TRANSPORT",
            reason="Selected target lacks verifiable local physical USB transport evidence.",
            remediation=(
                "Connect the headset directly over USB (not wireless ADB, TCP/IP, or an emulator) "
                "and verify local USB transport visibility."
            ),
        )

    def _recheck_device_state(self, validated_serial: str) -> None:
        rc, stdout, _ = self._exec(["-s", validated_serial, "get-state"])
        state_text = stdout.decode("utf-8", errors="replace").strip()
        if rc != 0 or state_text != "device":
            raise SafetyStopError(
                code="TARGET_STATE_RECHECK_FAILED",
                reason="Target `adb get-state` did not confirm authorized 'device' state.",
                remediation="Ensure the USB connection remained authorized and stable.",
            )

    def verify_explicit_target(self, serial: str) -> None:
        """Require exact, unique, authorized physical USB `device` match before any read."""
        validated = self._validate_serial_or_stop(serial)

        devices = self.list_devices()
        matches = [entry for entry in devices if entry.serial == validated]

        if not matches:
            raise SafetyStopError(
                code="TARGET_NOT_FOUND",
                reason="Explicitly selected USB device was not found in `adb devices -l`.",
                remediation=(
                    "Verify the headset is connected over USB, Developer Mode is enabled, "
                    "and the selected target is visible to `adb devices -l`."
                ),
            )

        if len(matches) > 1:
            raise SafetyStopError(
                code="AMBIGUOUS_DUPLICATE_TARGET",
                reason="Selected target matched multiple entries in `adb devices -l`.",
                remediation="Disconnect duplicate or stale USB sessions and retry.",
            )

        entry = matches[0]
        if entry.transport_kind in ("tcp", "mdns", "emulator"):
            raise SafetyStopError(
                code="NON_USB_TRANSPORT",
                reason="Selected target uses a non-USB transport; only direct physical USB targets are allowed.",
                remediation="Connect the headset directly over USB (not TCP/IP, wireless mDNS, or an emulator).",
            )

        self._require_authorized_device_state(entry)
        self._verify_physical_usb_transport(entry, validated)
        self._recheck_device_state(validated)

    def resolve_single_usb_target(self) -> str:
        """Explicitly select the lone connected, verified, authorized physical USB device.

        Fails closed if zero physical USB candidates exist, if more than one USB/unverified
        candidate is attached, or if the single candidate is unauthorized or lacks USB proof.
        """
        devices = self.list_devices()
        candidates = [
            entry
            for entry in devices
            if entry.transport_kind not in ("tcp", "mdns", "emulator")
        ]

        if not candidates:
            raise SafetyStopError(
                code="NO_USB_TARGET_FOUND",
                reason="No physical USB device was found in `adb devices -l`.",
                remediation=(
                    "Connect a single standard PICO 4 directly over USB with USB debugging "
                    "enabled and authorized, then retry `frico probe --usb`."
                ),
            )

        if len(candidates) > 1:
            raise SafetyStopError(
                code="AMBIGUOUS_USB_TARGETS",
                reason=(
                    "Multiple USB or unverified devices are attached; `--usb` requires a "
                    "single unambiguous physical USB device."
                ),
                remediation=(
                    "Disconnect other USB Android devices and retry `--usb`, or select one "
                    "device explicitly via `--serial`."
                ),
            )

        entry = candidates[0]
        if sum(1 for item in devices if item.serial == entry.serial) > 1:
            raise SafetyStopError(
                code="AMBIGUOUS_DUPLICATE_TARGET",
                reason="Attached USB target matched multiple entries in `adb devices -l`.",
                remediation="Disconnect duplicate or stale sessions and retry.",
            )

        self._require_authorized_device_state(entry)
        validated = self._validate_serial_or_stop(entry.serial)
        self._verify_physical_usb_transport(entry, validated)
        self._recheck_device_state(validated)
        return validated

    def read_allowed_prop(self, serial: str, prop_name: str) -> str | None:
        """Read a single strictly allowlisted Android/PICO system property."""
        validated = self._validate_serial_or_stop(serial)
        if not is_allowed_prop(prop_name):
            raise SafetyStopError(
                code="DISALLOWED_PROPERTY",
                reason="Requested property is not in Frico's non-PII read-only allowlist.",
                remediation="Only allowlisted non-identifying hardware/boot properties may be read.",
            )
        rc, stdout, _ = self._exec(["-s", validated, "shell", "getprop", prop_name])
        if rc != 0:
            return None
        val = stdout.decode("utf-8", errors="replace").strip()
        return val if val else None

    def read_uname(self, serial: str, flag: Literal["-r", "-m"]) -> str | None:
        """Read kernel release (`-r`) or machine arch (`-m`) read-only."""
        validated = self._validate_serial_or_stop(serial)
        if flag not in ALLOWED_UNAME_FLAGS:
            raise SafetyStopError(
                code="DISALLOWED_UNAME_FLAG",
                reason="Requested uname flag is not permitted for read-only probing.",
                remediation="Only '-r' and '-m' are allowed.",
            )
        rc, stdout, _ = self._exec(["-s", validated, "shell", "uname", flag])
        if rc != 0:
            return None
        val = stdout.decode("utf-8", errors="replace").strip()
        return val if val else None

    def read_proc_bytes(
        self,
        serial: str,
        proc_path: Literal[
            "/proc/meminfo",
            "/proc/device-tree/compatible",
            "/proc/device-tree/model",
        ],
    ) -> tuple[bytes | None, str]:
        """Read one of three fixed, unprivileged `/proc` files without escalating privileges."""
        validated = self._validate_serial_or_stop(serial)
        if proc_path not in ALLOWED_PROC_PATHS:
            raise SafetyStopError(
                code="DISALLOWED_PROC_PATH",
                reason="Requested path is not in Frico's read-only /proc allowlist.",
                remediation="Only fixed non-sensitive /proc metadata paths are permitted.",
            )
        rc, stdout, stderr = self._exec(["-s", validated, "shell", "cat", proc_path])
        combined_err = (
            (stderr + b"\n" + stdout).decode("utf-8", errors="replace").lower()
        )
        if rc != 0:
            if "permission denied" in combined_err:
                return None, "permission_denied"
            if "no such file" in combined_err:
                return None, "not_found"
            return None, "unavailable"
        # Some adb shell setups merge stderr into stdout with exit 0 on older devices; catch it.
        if b"Permission denied" in stdout or b"permission denied" in stdout:
            return None, "permission_denied"
        if b"No such file or directory" in stdout:
            return None, "not_found"
        return stdout, "ok"
