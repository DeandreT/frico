# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Shared contract and console-evidence parser for opt-in ARM64 user-audio proofs.

Pure audio-only definitions with zero coupling to existing VM orchestration modules
and zero duplication of ``system/audio/src/pattern.rs`` verification math.
"""

from __future__ import annotations

from typing import Final, Literal, TypedDict

POLICY: Final[str] = "foss-compose-user-audio-v1"
NEGATIVE_POLICY: Final[str] = "foss-compose-user-audio-no-wireplumber-v1"
FLAG: Final[str] = "boot-user-audio"
WORKER_ARCHIVE_PATH: Final[str] = "user-audio/worker"
CLIENT_ARCHIVE_PATH: Final[str] = "user-audio/spa-alsa-probe"
CLIENT_RUNTIME_PATH: Final[str] = "/run/frico-audio/spa-alsa-probe"
USER_UNIT_NAME: Final[str] = "frico-user-audio.service"
USER_UNIT_CGROUP: Final[str] = (
    "/user.slice/user-1000.slice/user@1000.service/app.slice/frico-user-audio.service"
)
PIPEWIRE_CGROUP: Final[str] = (
    "/user.slice/user-1000.slice/user@1000.service/session.slice/pipewire.service"
)
WIREPLUMBER_CGROUP: Final[str] = (
    "/user.slice/user-1000.slice/user@1000.service/session.slice/wireplumber.service"
)

FALLBACK_SINK_NAME: Final[str] = "auto_null"
FALLBACK_SINK_FACTORY: Final[str] = "support.null-audio-sink"
PRODUCER_NODE_NAME: Final[str] = "frico-user-audio-producer"
CONSUMER_NODE_NAME: Final[str] = "frico-user-audio-consumer"

FALLBACK_SINK_DROPIN_REL: Final[str] = (
    "etc/pipewire/pipewire.conf.d/60-frico-fallback-sink.conf"
)
FALLBACK_SINK_DROPIN_BYTES: Final[bytes] = (
    b"# Opt-in RAM-only fallback software stereo sink for Frico user-audio proof.\n"
    b"context.modules = [\n"
    b"    { name = libpipewire-module-fallback-sink }\n"
    b"]\n"
)

USER_SOCKET_WANTS_REL: Final[str] = "systemd/user/sockets.target.wants/pipewire.socket"
USER_SOCKET_TARGET: Final[str] = "/usr/lib/systemd/user/pipewire.socket"
USER_WIREPLUMBER_WANTS_REL: Final[str] = (
    "systemd/user/pipewire.service.wants/wireplumber.service"
)
USER_WIREPLUMBER_TARGET: Final[str] = "/usr/lib/systemd/user/wireplumber.service"

MIN_TARGET_FRAMES: Final[int] = 4096
EXPECTED_TARGET_FRAMES: Final[int] = MIN_TARGET_FRAMES
PICO4_MIN_QUANTUM: Final[int] = 1024
EXPECTED_RATE: Final[int] = 48_000
EXPECTED_CHANNELS: Final[int] = 2

CONSOLE_HEADER_PREFIX: Final[str] = "FRICO_USER_AUDIO "
CONSOLE_FOOTER: Final[str] = "FRICO_USER_AUDIO_END"
_MAX_EVIDENCE_LINES: Final[int] = 64
_FORBIDDEN_COMBINED_MARKERS: Final[tuple[str, ...]] = (
    "FRICO_USER_GRAPHICS",
    "FRICO_USER_XR",
    "FRICO_USER_AV",
)

_REQUIRED_KEYS: Final[frozenset[str]] = frozenset(
    {
        "mode",
        "pre_activated_socket",
        "pre_pipewire_inactive",
        "pre_wireplumber_inactive",
        "pipewire_active",
        "wireplumber_active",
        "wireplumber_withheld",
        "fallback_sink_present",
        "fallback_sink_name",
        "fallback_sink_factory",
        "default_sink",
        "playback_links",
        "monitor_links",
        "total_links",
        "hardware_devices",
        "hardware_nodes",
        "core_min_quantum",
        "format",
        "rate",
        "channels",
        "positions",
        "observed_min_quantum",
        "producer_min_quantum",
        "start_frame",
        "priming_frames",
        "verified_frames",
        "left_samples",
        "right_samples",
        "producer_frames_sent",
        "consumer_streaming_seen",
        "producer_streaming_seen",
        "left_sha256",
        "right_sha256",
        "independent_digests_verified",
        "clean_teardown",
        "failed_units",
    }
)


class UserAudioContractError(ValueError):
    """Raised when opt-in user-audio guest console evidence violates contract."""


class UserAudioEvidence(TypedDict):
    policy: str
    mode: Literal["routed", "no-wireplumber"]
    client_sha256: str
    pre_activated_socket: bool
    pre_pipewire_inactive: bool
    pre_wireplumber_inactive: bool
    pipewire_active: bool
    wireplumber_active: bool
    wireplumber_withheld: bool
    fallback_sink_present: bool
    fallback_sink_name: str
    fallback_sink_factory: str
    default_sink: str
    playback_links: int
    monitor_links: int
    total_links: int
    hardware_devices: int
    hardware_nodes: int
    core_min_quantum: int
    format: str
    rate: int
    channels: int
    positions: str
    observed_min_quantum: int
    producer_min_quantum: int
    start_frame: int
    priming_frames: int
    verified_frames: int
    left_samples: int
    right_samples: int
    producer_frames_sent: int
    consumer_streaming_seen: bool
    producer_streaming_seen: bool
    left_sha256: str
    right_sha256: str
    independent_digests_verified: bool
    clean_teardown: bool
    failed_units: int


def _is_lower_hex(value: str, length: int) -> bool:
    return len(value) == length and all(c in "0123456789abcdef" for c in value)


def _parse_bool(fields: dict[str, str], key: str) -> bool:
    raw = fields[key]
    if raw == "true":
        return True
    if raw == "false":
        return False
    raise UserAudioContractError(f"audio_invalid_bool:{key}")


def _parse_uint(fields: dict[str, str], key: str) -> int:
    raw = fields[key]
    if not raw.isascii() or not raw.isdigit():
        raise UserAudioContractError(f"audio_invalid_int:{key}")
    return int(raw)


def _extract_block(
    console_text: str,
    *,
    expected_nonce: str,
    expected_policy: str,
    expected_context: str,
    expected_client_sha256: str,
) -> dict[str, str]:
    header = (
        f"{CONSOLE_HEADER_PREFIX}{expected_nonce} "
        f"{expected_policy} {expected_context} {expected_client_sha256}"
    )
    fields: dict[str, str] | None = None
    found_block: dict[str, str] | None = None

    for raw_line in console_text.splitlines():
        line = raw_line.rstrip("\r")
        if any(marker in line for marker in _FORBIDDEN_COMBINED_MARKERS):
            raise UserAudioContractError("audio_unexpected_evidence")
        if line == header:
            if fields is not None or found_block is not None:
                raise UserAudioContractError("audio_duplicate_evidence")
            fields = {}
            continue
        if fields is None:
            if "FRICO_USER_AUDIO" in line:
                raise UserAudioContractError("audio_header_mismatch")
            continue
        if line == CONSOLE_FOOTER:
            found_block = fields
            fields = None
            continue
        if "FRICO_USER_AUDIO" in line:
            raise UserAudioContractError("audio_header_mismatch")
        if len(fields) >= _MAX_EVIDENCE_LINES:
            raise UserAudioContractError("audio_evidence_too_large")
        key, sep, value = line.partition("=")
        if not sep or not key or key in fields:
            raise UserAudioContractError("audio_malformed_evidence_line")
        fields[key] = value

    if fields is not None or found_block is None:
        raise UserAudioContractError("audio_missing_evidence")
    if set(found_block) != _REQUIRED_KEYS:
        raise UserAudioContractError("audio_evidence_keys_mismatch")
    return found_block


def parse_user_audio_console_evidence(
    console_text: str,
    *,
    expected_nonce: str,
    expected_context: str,
    expected_client_sha256: str,
    negative: bool = False,
) -> UserAudioEvidence:
    """Strictly parse and validate the bounded guest user-audio console evidence."""
    if (
        not _is_lower_hex(expected_nonce, 32)
        or not _is_lower_hex(expected_context, 64)
        or not _is_lower_hex(expected_client_sha256, 64)
    ):
        raise UserAudioContractError("audio_invalid_expected_pin")

    expected_policy = NEGATIVE_POLICY if negative else POLICY
    fields = _extract_block(
        console_text,
        expected_nonce=expected_nonce,
        expected_policy=expected_policy,
        expected_context=expected_context,
        expected_client_sha256=expected_client_sha256,
    )

    mode_raw = fields["mode"]
    expected_mode: Literal["routed", "no-wireplumber"] = (
        "no-wireplumber" if negative else "routed"
    )
    if mode_raw != expected_mode:
        raise UserAudioContractError("audio_mode_mismatch")

    evidence: UserAudioEvidence = {
        "policy": expected_policy,
        "mode": expected_mode,
        "client_sha256": expected_client_sha256,
        "pre_activated_socket": _parse_bool(fields, "pre_activated_socket"),
        "pre_pipewire_inactive": _parse_bool(fields, "pre_pipewire_inactive"),
        "pre_wireplumber_inactive": _parse_bool(fields, "pre_wireplumber_inactive"),
        "pipewire_active": _parse_bool(fields, "pipewire_active"),
        "wireplumber_active": _parse_bool(fields, "wireplumber_active"),
        "wireplumber_withheld": _parse_bool(fields, "wireplumber_withheld"),
        "fallback_sink_present": _parse_bool(fields, "fallback_sink_present"),
        "fallback_sink_name": fields["fallback_sink_name"],
        "fallback_sink_factory": fields["fallback_sink_factory"],
        "default_sink": fields["default_sink"],
        "playback_links": _parse_uint(fields, "playback_links"),
        "monitor_links": _parse_uint(fields, "monitor_links"),
        "total_links": _parse_uint(fields, "total_links"),
        "hardware_devices": _parse_uint(fields, "hardware_devices"),
        "hardware_nodes": _parse_uint(fields, "hardware_nodes"),
        "core_min_quantum": _parse_uint(fields, "core_min_quantum"),
        "format": fields["format"],
        "rate": _parse_uint(fields, "rate"),
        "channels": _parse_uint(fields, "channels"),
        "positions": fields["positions"],
        "observed_min_quantum": _parse_uint(fields, "observed_min_quantum"),
        "producer_min_quantum": _parse_uint(fields, "producer_min_quantum"),
        "start_frame": _parse_uint(fields, "start_frame"),
        "priming_frames": _parse_uint(fields, "priming_frames"),
        "verified_frames": _parse_uint(fields, "verified_frames"),
        "left_samples": _parse_uint(fields, "left_samples"),
        "right_samples": _parse_uint(fields, "right_samples"),
        "producer_frames_sent": _parse_uint(fields, "producer_frames_sent"),
        "consumer_streaming_seen": _parse_bool(fields, "consumer_streaming_seen"),
        "producer_streaming_seen": _parse_bool(fields, "producer_streaming_seen"),
        "left_sha256": fields["left_sha256"],
        "right_sha256": fields["right_sha256"],
        "independent_digests_verified": _parse_bool(
            fields, "independent_digests_verified"
        ),
        "clean_teardown": _parse_bool(fields, "clean_teardown"),
        "failed_units": _parse_uint(fields, "failed_units"),
    }

    # Common invariants across both positive and WirePlumber-withheld runs.
    if (
        not evidence["pre_activated_socket"]
        or not evidence["pre_pipewire_inactive"]
        or not evidence["pre_wireplumber_inactive"]
        or not evidence["pipewire_active"]
        or not evidence["fallback_sink_present"]
        or evidence["fallback_sink_name"] != FALLBACK_SINK_NAME
        or evidence["fallback_sink_factory"] != FALLBACK_SINK_FACTORY
        or evidence["hardware_devices"] != 0
        or evidence["hardware_nodes"] != 0
        or evidence["core_min_quantum"] < PICO4_MIN_QUANTUM
        or not evidence["clean_teardown"]
        or evidence["failed_units"] != 0
    ):
        raise UserAudioContractError("audio_common_invariant_failed")

    if negative:
        if (
            not evidence["wireplumber_withheld"]
            or evidence["wireplumber_active"]
            or evidence["default_sink"] != "none"
            or evidence["playback_links"] != 0
            or evidence["monitor_links"] != 0
            or evidence["total_links"] != 0
            or evidence["verified_frames"] != 0
            or evidence["left_samples"] != 0
            or evidence["right_samples"] != 0
            or evidence["producer_frames_sent"] != 0
            or evidence["consumer_streaming_seen"]
            or evidence["producer_streaming_seen"]
            or evidence["left_sha256"] != "none"
            or evidence["right_sha256"] != "none"
            or evidence["independent_digests_verified"]
        ):
            raise UserAudioContractError("audio_negative_invariant_failed")
        return evidence

    if (
        evidence["wireplumber_withheld"]
        or not evidence["wireplumber_active"]
        or evidence["default_sink"] != FALLBACK_SINK_NAME
        or evidence["playback_links"] != 2
        or evidence["monitor_links"] != 2
        or evidence["total_links"] != 4
        or evidence["format"] != "F32LE"
        or evidence["rate"] != EXPECTED_RATE
        or evidence["channels"] != EXPECTED_CHANNELS
        or evidence["positions"] != "FL,FR"
        or evidence["observed_min_quantum"] < PICO4_MIN_QUANTUM
        or evidence["producer_min_quantum"] < PICO4_MIN_QUANTUM
        or evidence["verified_frames"] != EXPECTED_TARGET_FRAMES
        or evidence["left_samples"] != EXPECTED_TARGET_FRAMES
        or evidence["right_samples"] != EXPECTED_TARGET_FRAMES
        or evidence["producer_frames_sent"] < EXPECTED_TARGET_FRAMES
        or not evidence["consumer_streaming_seen"]
        or not evidence["producer_streaming_seen"]
        or not _is_lower_hex(evidence["left_sha256"], 64)
        or not _is_lower_hex(evidence["right_sha256"], 64)
        or evidence["left_sha256"] == evidence["right_sha256"]
        or not evidence["independent_digests_verified"]
    ):
        raise UserAudioContractError("audio_positive_invariant_failed")

    return evidence
