# SPDX-License-Identifier: MIT
"""Parsing, classification, and formatting for the Phoenix compat-input guest probe."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import re
from typing import Any

from ._runner_console import ANSI_ESCAPE_RE, POWEROFF_PATTERN
from .manifest import KernelSpec

KERNEL_PROFILE = "phoenix-7.2-15"
_MAX_CONSOLE_BYTES = 256 * 1024
_REQUIRED_PHASES = ("disabled_initial", "enabled", "disabled_restored")
_EXPECTED_PHASE_TRIPLES: dict[str, str] = {
    "disabled_initial": "1:304:1,3:0:1234,0:0:0",
    "enabled": "1:304:0,3:0:-4321,0:0:0",
    "disabled_restored": "1:304:1,3:0:2468,0:0:0",
}
_VALID_VERDICTS = ("accepted_noop", "effective", "unsupported", "unexpected")
_FF_SIZE_MISMATCH_ERRNOS = frozenset({"EFAULT", "EINVAL"})
_KERNEL_REQUIRED_KEYS = frozenset({"sys", "release", "machine", "version"})
_DEVICE_REQUIRED_KEYS = frozenset(
    {
        "sysname",
        "event",
        "name",
        "id",
        "clock_mono_ret",
        "clock_mono_errno",
        "eviocgbit0_ret",
        "eviocgbit0_errno",
        "producer_prctl_get",
        "producer_prctl_errno",
    }
)
_SUMMARY_REQUIRED_KEYS = frozenset(
    {"verdict", "uinput_ff_uploads", "uinput_ff_erases", "uinput_ff_playbacks"}
)
_PHASE_REQUIRED_KEYS = frozenset(
    {
        "name",
        "set_ret",
        "set_errno",
        "get_ret",
        "get_errno",
        "producer_get_ret",
        "producer_get_errno",
        "expected",
        "short_read16_ret",
        "short_read16_errno",
        "bulk_read_bytes",
        "raw_bytes",
        "event_abi",
        "as24_count",
        "as24_rem",
        "as24",
        "as16_count",
        "as16_rem",
        "as16",
        "write16_ret",
        "write16_errno",
        "write24_ret",
        "write24_errno",
        "ff44_ret",
        "ff44_errno",
        "ff44_id",
        "ff48_ret",
        "ff48_errno",
        "ff48_id",
        "ff_rm_ret",
        "ff_rm_errno",
        "uinput_ff_uploads",
        "uinput_ff_fields_ok",
        "uinput_ff_upload_id",
        "uinput_ff_erases",
        "uinput_ff_erase_id",
        "uinput_ff_play_starts",
        "uinput_ff_play_stops",
        "uinput_ff_play_other",
        "mask4_ret",
        "mask4_errno",
        "mask8_ret",
        "mask8_errno",
    }
)
_NONCE_RE = re.compile(r"^[0-9a-f]{32}$")
_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")


class CompatInputError(RuntimeError):
    """Raised when inputs, build, QEMU execution, or guest evidence validation fails."""


@dataclass(frozen=True)
class PhaseMeasurement:
    name: str
    set_ret: str
    set_errno: str
    get_ret: int
    get_errno: str
    producer_get_ret: int
    producer_get_errno: str
    expected: str
    short_read16_ret: int
    short_read16_errno: str
    bulk_read_bytes: int
    raw_bytes: int
    event_abi: str
    as24_count: int
    as24_rem: int
    as24: str
    as16_count: int
    as16_rem: int
    as16: str
    write16_ret: int
    write16_errno: str
    write24_ret: int
    write24_errno: str
    ff44_ret: int
    ff44_errno: str
    ff44_id: int
    ff48_ret: int
    ff48_errno: str
    ff48_id: int
    ff_rm_ret: str
    ff_rm_errno: str
    uinput_ff_uploads: int
    uinput_ff_fields_ok: bool
    uinput_ff_upload_id: int
    uinput_ff_erases: int
    uinput_ff_erase_id: int
    uinput_ff_play_starts: int
    uinput_ff_play_stops: int
    uinput_ff_play_other: int
    mask4_ret: int
    mask4_errno: str
    mask8_ret: int
    mask8_errno: str


@dataclass(frozen=True)
class CompatInputReport:
    kernel_profile: str
    kernel_gzip_sha256: str
    kernel_image_sha256: str
    kernel_sys: str
    kernel_release: str
    kernel_machine: str
    kernel_version: str
    device_sysname: str
    device_event: str
    device_name: str
    device_id: str
    device_clock_mono_ret: int
    device_clock_mono_errno: str
    device_eviocgbit0_ret: int
    device_eviocgbit0_errno: str
    producer_prctl_get: int
    producer_prctl_errno: str
    phases: tuple[PhaseMeasurement, ...]
    verdict: str
    uinput_ff_uploads: int
    uinput_ff_erases: int
    uinput_ff_playbacks: int
    qemu_exit_code: int
    kernel_poweroff_seen: bool
    guest_shutdown_seen: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "kernel_profile": self.kernel_profile,
            "kernel_gzip_sha256": self.kernel_gzip_sha256,
            "kernel_image_sha256": self.kernel_image_sha256,
            "kernel": {
                "sys": self.kernel_sys,
                "release": self.kernel_release,
                "machine": self.kernel_machine,
                "version": self.kernel_version,
            },
            "device": {
                "sysname": self.device_sysname,
                "event": self.device_event,
                "name": self.device_name,
                "id": self.device_id,
                "clock_mono_ret": self.device_clock_mono_ret,
                "clock_mono_errno": self.device_clock_mono_errno,
                "eviocgbit0_ret": self.device_eviocgbit0_ret,
                "eviocgbit0_errno": self.device_eviocgbit0_errno,
                "producer_prctl_get": self.producer_prctl_get,
                "producer_prctl_errno": self.producer_prctl_errno,
            },
            "phases": [asdict(phase) for phase in self.phases],
            "verdict": self.verdict,
            "uinput_stats": {
                "ff_uploads": self.uinput_ff_uploads,
                "ff_erases": self.uinput_ff_erases,
                "ff_playbacks": self.uinput_ff_playbacks,
            },
            "qemu_exit_code": self.qemu_exit_code,
            "kernel_poweroff_seen": self.kernel_poweroff_seen,
            "guest_shutdown_seen": self.guest_shutdown_seen,
        }


def _parse_kv(tokens: list[str], *, context: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for token in tokens:
        if "=" not in token:
            raise CompatInputError(f"Malformed token in {context}: {token!r}")
        key, value = token.split("=", 1)
        if not key or key in parsed:
            raise CompatInputError(f"Invalid or duplicate key in {context}: {key!r}")
        parsed[key] = value
    return parsed


def _parse_int(fields: dict[str, str], key: str, *, context: str) -> int:
    raw = fields.get(key)
    if raw is None:
        raise CompatInputError(f"Missing field {key!r} in {context}")
    try:
        return int(raw, 10)
    except ValueError as exc:
        raise CompatInputError(f"Non-integer field {key}={raw!r} in {context}") from exc


def _parse_flag01(fields: dict[str, str], key: str, *, context: str) -> bool:
    raw = fields.get(key)
    if raw == "1":
        return True
    if raw == "0":
        return False
    raise CompatInputError(f"Expected 0/1 flag for {key}={raw!r} in {context}")


def _parse_event_triples(raw: str) -> tuple[tuple[int, int, int], ...] | None:
    if not raw or raw == "none":
        return None
    parsed: list[tuple[int, int, int]] = []
    for item in raw.split(","):
        parts = item.split(":")
        if len(parts) != 3:
            return None
        try:
            ev_type = int(parts[0], 10)
            code = int(parts[1], 10)
            value = int(parts[2], 10)
        except ValueError:
            return None
        if not (0 <= ev_type <= 0xFFFF and 0 <= code <= 0xFFFF):
            return None
        if not (-(1 << 31) <= value < (1 << 31)):
            return None
        parsed.append((ev_type, code, value))
    return tuple(parsed) if parsed else None


def _decoded_triples_match_count(raw: str, count: int) -> bool:
    if count < 0:
        return False
    if count == 0:
        return raw == "none"
    triples = _parse_event_triples(raw)
    return triples is not None and len(triples) == count


def _uinput_ff_phase_ok(phase: PhaseMeasurement, *, expected_id: int) -> bool:
    return (
        expected_id >= 0
        and phase.ff_rm_ret == "0"
        and phase.ff_rm_errno == "NONE"
        and phase.uinput_ff_uploads == 1
        and phase.uinput_ff_fields_ok
        and phase.uinput_ff_upload_id == expected_id
        and phase.uinput_ff_erases == 1
        and phase.uinput_ff_erase_id == expected_id
        and phase.uinput_ff_play_starts == 1
        and phase.uinput_ff_play_stops == 1
        and phase.uinput_ff_play_other == 0
    )


def _is_native24_phase(phase: PhaseMeasurement) -> bool:
    expected = _parse_event_triples(phase.expected)
    if expected is None:
        return False
    count = len(expected)
    expected_bytes = count * 24
    as16_triples = _parse_event_triples(phase.as16)
    return (
        phase.short_read16_ret == -1
        and phase.short_read16_errno == "EINVAL"
        and phase.raw_bytes == expected_bytes
        and phase.bulk_read_bytes == expected_bytes
        and phase.event_abi == "native24"
        and phase.as24_count == count
        and phase.as24_rem == 0
        and _parse_event_triples(phase.as24) == expected
        and phase.as16_count == expected_bytes // 16
        and phase.as16_rem == expected_bytes % 16
        and _decoded_triples_match_count(phase.as16, phase.as16_count)
        and not (phase.as16_rem == 0 and as16_triples == expected)
        and phase.write16_ret == -1
        and phase.write16_errno == "EINVAL"
        and phase.write24_ret == 24
        and phase.write24_errno == "NONE"
        and phase.ff44_ret == -1
        and phase.ff44_errno in _FF_SIZE_MISMATCH_ERRNOS
        and phase.ff44_id == -1
        and phase.ff48_ret == 0
        and phase.ff48_errno == "NONE"
        and phase.ff48_id >= 0
        and _uinput_ff_phase_ok(phase, expected_id=phase.ff48_id)
        and phase.mask4_ret == -1
        and phase.mask4_errno == "EINVAL"
        and phase.mask8_ret == 0
        and phase.mask8_errno == "NONE"
    )


def _is_compat16_phase(phase: PhaseMeasurement) -> bool:
    expected = _parse_event_triples(phase.expected)
    if expected is None:
        return False
    count = len(expected)
    expected_bytes = count * 16
    as24_triples = _parse_event_triples(phase.as24)
    return (
        phase.short_read16_ret == 16
        and phase.short_read16_errno == "NONE"
        and phase.raw_bytes == expected_bytes
        and phase.bulk_read_bytes == expected_bytes - 16
        and phase.event_abi == "compat16"
        and phase.as16_count == count
        and phase.as16_rem == 0
        and _parse_event_triples(phase.as16) == expected
        and phase.as24_count == expected_bytes // 24
        and phase.as24_rem == expected_bytes % 24
        and _decoded_triples_match_count(phase.as24, phase.as24_count)
        and not (phase.as24_rem == 0 and as24_triples == expected)
        and phase.write16_ret == 16
        and phase.write16_errno == "NONE"
        and phase.write24_ret == 16
        and phase.write24_errno == "NONE"
        and phase.ff44_ret == 0
        and phase.ff44_errno == "NONE"
        and phase.ff44_id >= 0
        and phase.ff48_ret == -1
        and phase.ff48_errno in _FF_SIZE_MISMATCH_ERRNOS
        and phase.ff48_id == -1
        and _uinput_ff_phase_ok(phase, expected_id=phase.ff44_id)
        and phase.mask4_ret == 0
        and phase.mask4_errno == "NONE"
        and phase.mask8_ret == 0
        and phase.mask8_errno == "NONE"
    )


def classify_phases(
    disabled_initial: PhaseMeasurement,
    enabled: PhaseMeasurement,
    disabled_restored: PhaseMeasurement,
    *,
    producer_prctl_get: int | None = None,
    producer_prctl_errno: str | None = None,
) -> str:
    """Independently classify prctl behavior vs actual evdev ABI across all three phases."""
    if (producer_prctl_get is None) != (producer_prctl_errno is None):
        return "unexpected"

    device_prod_unsupported = producer_prctl_get is None or (
        producer_prctl_get == -1 and producer_prctl_errno == "EINVAL"
    )
    all_prctl_unsupported = (
        device_prod_unsupported
        and disabled_initial.set_ret == "skip"
        and disabled_initial.set_errno == "NONE"
        and disabled_initial.get_ret == -1
        and disabled_initial.get_errno == "EINVAL"
        and disabled_initial.producer_get_ret == -1
        and disabled_initial.producer_get_errno == "EINVAL"
        and enabled.set_ret == "-1"
        and enabled.set_errno == "EINVAL"
        and enabled.get_ret == -1
        and enabled.get_errno == "EINVAL"
        and enabled.producer_get_ret == -1
        and enabled.producer_get_errno == "EINVAL"
        and disabled_restored.set_ret == "-1"
        and disabled_restored.set_errno == "EINVAL"
        and disabled_restored.get_ret == -1
        and disabled_restored.get_errno == "EINVAL"
        and disabled_restored.producer_get_ret == -1
        and disabled_restored.producer_get_errno == "EINVAL"
    )
    if (
        all_prctl_unsupported
        and _is_native24_phase(disabled_initial)
        and _is_native24_phase(enabled)
        and _is_native24_phase(disabled_restored)
    ):
        return "unsupported"

    device_prod_zero = producer_prctl_get is None or (
        producer_prctl_get == 0 and producer_prctl_errno == "NONE"
    )
    prctl_roundtrip = (
        device_prod_zero
        and disabled_initial.set_ret == "skip"
        and disabled_initial.set_errno == "NONE"
        and disabled_initial.get_ret == 0
        and disabled_initial.get_errno == "NONE"
        and disabled_initial.producer_get_ret == 0
        and disabled_initial.producer_get_errno == "NONE"
        and enabled.set_ret == "0"
        and enabled.set_errno == "NONE"
        and enabled.get_ret == 1
        and enabled.get_errno == "NONE"
        and enabled.producer_get_ret == 0
        and enabled.producer_get_errno == "NONE"
        and disabled_restored.set_ret == "0"
        and disabled_restored.set_errno == "NONE"
        and disabled_restored.get_ret == 0
        and disabled_restored.get_errno == "NONE"
        and disabled_restored.producer_get_ret == 0
        and disabled_restored.producer_get_errno == "NONE"
    )
    if (
        not prctl_roundtrip
        or not _is_native24_phase(disabled_initial)
        or not _is_native24_phase(disabled_restored)
    ):
        return "unexpected"

    if _is_native24_phase(enabled):
        return "accepted_noop"
    if _is_compat16_phase(enabled):
        return "effective"
    return "unexpected"


def _console_tail(
    console_text: str, *, max_lines: int = 12, max_chars: int = 1200
) -> str:
    cleaned = [
        ANSI_ESCAPE_RE.sub("", line).rstrip("\r")
        for line in console_text.splitlines()
        if line.strip()
    ]
    if not cleaned:
        return "<empty console>"
    tail = "\n".join(cleaned[-max_lines:])
    return tail[-max_chars:]


def parse_console_report(
    console_text: str,
    *,
    nonce: str,
    kernel_spec: KernelSpec,
    qemu_exit_code: int,
    timed_out: bool,
    truncated: bool,
) -> CompatInputReport:
    """Parse and strictly validate nonce-bound guest output against the kernel pin."""
    if _NONCE_RE.fullmatch(nonce) is None:
        raise CompatInputError(f"Invalid probe nonce: {nonce!r}")
    if timed_out:
        raise CompatInputError(
            f"QEMU guest timed out before clean poweroff; tail:\n{_console_tail(console_text)}"
        )
    if truncated:
        raise CompatInputError(
            f"QEMU guest console exceeded {_MAX_CONSOLE_BYTES} byte cap"
        )
    if qemu_exit_code != 0:
        raise CompatInputError(
            f"QEMU exited with status {qemu_exit_code}; tail:\n{_console_tail(console_text)}"
        )

    prefix = f"FRICO_COMPAT_INPUT {nonce} "
    kernel_fields: dict[str, str] | None = None
    device_fields: dict[str, str] | None = None
    summary_fields: dict[str, str] | None = None
    phases: list[PhaseMeasurement] = []
    guest_errors: list[str] = []
    guest_shutdown_seen = False
    kernel_poweroff_seen = False

    for raw_line in console_text.splitlines():
        line = ANSI_ESCAPE_RE.sub("", raw_line).rstrip("\r")
        if POWEROFF_PATTERN.search(line):
            kernel_poweroff_seen = True
        if not line.startswith(prefix):
            continue
        body = line[len(prefix) :].strip()
        if body == "shutdown":
            guest_shutdown_seen = True
            continue
        if body.startswith("error="):
            guest_errors.append(body.removeprefix("error="))
            continue
        parts = body.split()
        if not parts:
            continue
        kind, kv_tokens = parts[0], parts[1:]
        if kind == "kernel":
            if kernel_fields is not None:
                raise CompatInputError("Duplicate guest kernel identity line")
            kernel_fields = _parse_kv(kv_tokens, context="kernel")
        elif kind == "device":
            if device_fields is not None:
                raise CompatInputError("Duplicate guest device identity line")
            device_fields = _parse_kv(kv_tokens, context="device")
        elif kind == "phase":
            kv = _parse_kv(kv_tokens, context="phase")
            missing = _PHASE_REQUIRED_KEYS - kv.keys()
            if missing:
                raise CompatInputError(
                    f"Phase line missing required fields: {', '.join(sorted(missing))}"
                )
            phases.append(
                PhaseMeasurement(
                    name=kv["name"],
                    set_ret=kv["set_ret"],
                    set_errno=kv["set_errno"],
                    get_ret=_parse_int(kv, "get_ret", context="phase"),
                    get_errno=kv["get_errno"],
                    producer_get_ret=_parse_int(
                        kv, "producer_get_ret", context="phase"
                    ),
                    producer_get_errno=kv["producer_get_errno"],
                    expected=kv["expected"],
                    short_read16_ret=_parse_int(
                        kv, "short_read16_ret", context="phase"
                    ),
                    short_read16_errno=kv["short_read16_errno"],
                    bulk_read_bytes=_parse_int(kv, "bulk_read_bytes", context="phase"),
                    raw_bytes=_parse_int(kv, "raw_bytes", context="phase"),
                    event_abi=kv["event_abi"],
                    as24_count=_parse_int(kv, "as24_count", context="phase"),
                    as24_rem=_parse_int(kv, "as24_rem", context="phase"),
                    as24=kv["as24"],
                    as16_count=_parse_int(kv, "as16_count", context="phase"),
                    as16_rem=_parse_int(kv, "as16_rem", context="phase"),
                    as16=kv["as16"],
                    write16_ret=_parse_int(kv, "write16_ret", context="phase"),
                    write16_errno=kv["write16_errno"],
                    write24_ret=_parse_int(kv, "write24_ret", context="phase"),
                    write24_errno=kv["write24_errno"],
                    ff44_ret=_parse_int(kv, "ff44_ret", context="phase"),
                    ff44_errno=kv["ff44_errno"],
                    ff44_id=_parse_int(kv, "ff44_id", context="phase"),
                    ff48_ret=_parse_int(kv, "ff48_ret", context="phase"),
                    ff48_errno=kv["ff48_errno"],
                    ff48_id=_parse_int(kv, "ff48_id", context="phase"),
                    ff_rm_ret=kv["ff_rm_ret"],
                    ff_rm_errno=kv["ff_rm_errno"],
                    uinput_ff_uploads=_parse_int(
                        kv, "uinput_ff_uploads", context="phase"
                    ),
                    uinput_ff_fields_ok=_parse_flag01(
                        kv, "uinput_ff_fields_ok", context="phase"
                    ),
                    uinput_ff_upload_id=_parse_int(
                        kv, "uinput_ff_upload_id", context="phase"
                    ),
                    uinput_ff_erases=_parse_int(
                        kv, "uinput_ff_erases", context="phase"
                    ),
                    uinput_ff_erase_id=_parse_int(
                        kv, "uinput_ff_erase_id", context="phase"
                    ),
                    uinput_ff_play_starts=_parse_int(
                        kv, "uinput_ff_play_starts", context="phase"
                    ),
                    uinput_ff_play_stops=_parse_int(
                        kv, "uinput_ff_play_stops", context="phase"
                    ),
                    uinput_ff_play_other=_parse_int(
                        kv, "uinput_ff_play_other", context="phase"
                    ),
                    mask4_ret=_parse_int(kv, "mask4_ret", context="phase"),
                    mask4_errno=kv["mask4_errno"],
                    mask8_ret=_parse_int(kv, "mask8_ret", context="phase"),
                    mask8_errno=kv["mask8_errno"],
                )
            )
        elif kind == "summary":
            if summary_fields is not None:
                raise CompatInputError("Duplicate guest summary line")
            summary_fields = _parse_kv(kv_tokens, context="summary")
        else:
            raise CompatInputError(f"Unknown guest record kind: {kind!r}")

    if guest_errors:
        raise CompatInputError(
            f"Guest probe reported error(s): {', '.join(guest_errors)}"
        )
    if not (guest_shutdown_seen and kernel_poweroff_seen):
        raise CompatInputError(
            "Guest did not complete clean shutdown and kernel poweroff"
        )
    if kernel_fields is None or device_fields is None or summary_fields is None:
        raise CompatInputError(
            "Guest output missing kernel, device, or summary evidence"
        )
    for label, fields, required in (
        ("kernel", kernel_fields, _KERNEL_REQUIRED_KEYS),
        ("device", device_fields, _DEVICE_REQUIRED_KEYS),
        ("summary", summary_fields, _SUMMARY_REQUIRED_KEYS),
    ):
        missing = required - fields.keys()
        if missing:
            raise CompatInputError(
                f"{label} line missing required fields: {', '.join(sorted(missing))}"
            )

    kernel_sys = kernel_fields["sys"]
    kernel_release = kernel_fields["release"]
    kernel_machine = kernel_fields["machine"]
    kernel_version = kernel_fields["version"]
    if kernel_sys != "Linux" or kernel_machine != "aarch64":
        raise CompatInputError(
            f"Unexpected guest kernel identity: sys={kernel_sys!r} machine={kernel_machine!r}"
        )
    if kernel_spec.expected_uname_r_prefix and not kernel_release.startswith(
        kernel_spec.expected_uname_r_prefix
    ):
        raise CompatInputError(
            f"Guest kernel release {kernel_release!r} does not match expected prefix "
            f"{kernel_spec.expected_uname_r_prefix!r}"
        )

    device_sysname = device_fields["sysname"]
    device_event = device_fields["event"]
    device_name = device_fields["name"]
    device_id = device_fields["id"]
    if (
        not device_sysname.startswith("input")
        or not device_event.startswith("event")
        or device_name != "frico-compat-input-probe"
        or device_id != "0006:1234:5678:0001"
        or _SAFE_NAME_RE.fullmatch(device_sysname) is None
        or _SAFE_NAME_RE.fullmatch(device_event) is None
    ):
        raise CompatInputError(
            f"Unexpected virtual uinput device identity: {device_fields!r}"
        )

    device_clock_mono_ret = _parse_int(
        device_fields, "clock_mono_ret", context="device"
    )
    device_clock_mono_errno = device_fields["clock_mono_errno"]
    device_eviocgbit0_ret = _parse_int(
        device_fields, "eviocgbit0_ret", context="device"
    )
    device_eviocgbit0_errno = device_fields["eviocgbit0_errno"]
    if (
        device_clock_mono_ret != 0
        or device_clock_mono_errno != "NONE"
        or device_eviocgbit0_ret <= 0
        or device_eviocgbit0_errno != "NONE"
    ):
        raise CompatInputError(
            f"Virtual evdev device capability setup failed: {device_fields!r}"
        )

    producer_prctl_get = _parse_int(
        device_fields, "producer_prctl_get", context="device"
    )
    producer_prctl_errno = device_fields["producer_prctl_errno"]

    if tuple(phase.name for phase in phases) != _REQUIRED_PHASES:
        raise CompatInputError(
            f"Expected phases {_REQUIRED_PHASES}, got {tuple(p.name for p in phases)}"
        )
    for phase in phases:
        if phase.expected != _EXPECTED_PHASE_TRIPLES[phase.name]:
            raise CompatInputError(
                f"Unexpected expected-events vector for phase {phase.name!r}: {phase.expected!r}"
            )

    uinput_ff_uploads = _parse_int(
        summary_fields, "uinput_ff_uploads", context="summary"
    )
    uinput_ff_erases = _parse_int(summary_fields, "uinput_ff_erases", context="summary")
    uinput_ff_playbacks = _parse_int(
        summary_fields, "uinput_ff_playbacks", context="summary"
    )
    if (
        uinput_ff_uploads != sum(phase.uinput_ff_uploads for phase in phases)
        or uinput_ff_erases != sum(phase.uinput_ff_erases for phase in phases)
        or uinput_ff_playbacks
        != sum(
            phase.uinput_ff_play_starts
            + phase.uinput_ff_play_stops
            + phase.uinput_ff_play_other
            for phase in phases
        )
    ):
        raise CompatInputError(
            "Guest summary uinput FF totals disagree with per-phase evidence"
        )

    guest_verdict = summary_fields["verdict"]
    if guest_verdict not in _VALID_VERDICTS:
        raise CompatInputError(f"Unknown guest summary verdict: {guest_verdict!r}")
    computed_verdict = classify_phases(
        phases[0],
        phases[1],
        phases[2],
        producer_prctl_get=producer_prctl_get,
        producer_prctl_errno=producer_prctl_errno,
    )
    if guest_verdict != computed_verdict:
        raise CompatInputError(
            f"Guest verdict {guest_verdict!r} disagrees with independent classification "
            f"{computed_verdict!r}"
        )

    assert kernel_spec.decompressed_sha256 is not None
    return CompatInputReport(
        kernel_profile=KERNEL_PROFILE,
        kernel_gzip_sha256=kernel_spec.sha256,
        kernel_image_sha256=kernel_spec.decompressed_sha256,
        kernel_sys=kernel_sys,
        kernel_release=kernel_release,
        kernel_machine=kernel_machine,
        kernel_version=kernel_version,
        device_sysname=device_sysname,
        device_event=device_event,
        device_name=device_name,
        device_id=device_id,
        device_clock_mono_ret=device_clock_mono_ret,
        device_clock_mono_errno=device_clock_mono_errno,
        device_eviocgbit0_ret=device_eviocgbit0_ret,
        device_eviocgbit0_errno=device_eviocgbit0_errno,
        producer_prctl_get=producer_prctl_get,
        producer_prctl_errno=producer_prctl_errno,
        phases=tuple(phases),
        verdict=computed_verdict,
        uinput_ff_uploads=uinput_ff_uploads,
        uinput_ff_erases=uinput_ff_erases,
        uinput_ff_playbacks=uinput_ff_playbacks,
        qemu_exit_code=qemu_exit_code,
        kernel_poweroff_seen=kernel_poweroff_seen,
        guest_shutdown_seen=guest_shutdown_seen,
    )


def format_human_summary(report: CompatInputReport) -> str:
    """Format a concise sanitized summary of measured prctl and evdev ABI behavior."""
    lines = [
        f"kernel={report.kernel_profile} ({report.kernel_release}, {report.kernel_machine})",
        (
            f"device={report.device_name} sysname={report.device_sysname} "
            f"node=/dev/input/{report.device_event} id={report.device_id} "
            f"producer_prctl_get={report.producer_prctl_get}/{report.producer_prctl_errno}"
        ),
    ]
    for phase in report.phases:
        lines.append(
            f"phase={phase.name} prctl(set={phase.set_ret}/{phase.set_errno} "
            f"get={phase.get_ret}/{phase.get_errno} "
            f"prod={phase.producer_get_ret}/{phase.producer_get_errno}) "
            f"read16={phase.short_read16_ret}/{phase.short_read16_errno} "
            f"raw_bytes={phase.raw_bytes} abi={phase.event_abi} "
            f"as24={phase.as24_count}(rem={phase.as24_rem}) "
            f"as16={phase.as16_count}(rem={phase.as16_rem}) "
            f"write16={phase.write16_ret}/{phase.write16_errno} "
            f"write24={phase.write24_ret}/{phase.write24_errno} "
            f"ff44={phase.ff44_ret}/{phase.ff44_errno}(id={phase.ff44_id}) "
            f"ff48={phase.ff48_ret}/{phase.ff48_errno}(id={phase.ff48_id}) "
            f"ff_rm={phase.ff_rm_ret}/{phase.ff_rm_errno} "
            f"mask4={phase.mask4_ret}/{phase.mask4_errno} "
            f"mask8={phase.mask8_ret}/{phase.mask8_errno}"
        )
    lines.append(
        f"verdict={report.verdict} "
        f"uinput_ff(uploads={report.uinput_ff_uploads} "
        f"erases={report.uinput_ff_erases} playbacks={report.uinput_ff_playbacks})"
    )
    return "\n".join(lines)
