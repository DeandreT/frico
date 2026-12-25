# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline unit tests for the dedicated ARM64 user-audio host contract."""

from __future__ import annotations

import unittest

from frico_vm._user_audio_contract import (
    CONSOLE_FOOTER,
    CONSOLE_HEADER_PREFIX,
    FALLBACK_SINK_DROPIN_BYTES,
    FALLBACK_SINK_DROPIN_REL,
    FALLBACK_SINK_FACTORY,
    FALLBACK_SINK_NAME,
    NEGATIVE_POLICY,
    POLICY,
    UserAudioContractError,
    parse_user_audio_console_evidence,
)

_NONCE = "1" * 32
_CONTEXT = "2" * 64
_CLIENT_SHA = "3" * 64


def _render_console(policy: str, fields: dict[str, str], *, nonce: str = _NONCE) -> str:
    body = "\n".join(f"{k}={v}" for k, v in fields.items())
    return (
        "boot log prefix\n"
        f"{CONSOLE_HEADER_PREFIX}{nonce} {policy} {_CONTEXT} {_CLIENT_SHA}\n"
        f"{body}\n"
        f"{CONSOLE_FOOTER}\n"
        "poweroff\n"
    )


def _positive_fields(**overrides: str) -> dict[str, str]:
    base = {
        "mode": "routed",
        "pre_activated_socket": "true",
        "pre_pipewire_inactive": "true",
        "pre_wireplumber_inactive": "true",
        "pipewire_active": "true",
        "wireplumber_active": "true",
        "wireplumber_withheld": "false",
        "fallback_sink_present": "true",
        "fallback_sink_name": FALLBACK_SINK_NAME,
        "fallback_sink_factory": FALLBACK_SINK_FACTORY,
        "default_sink": FALLBACK_SINK_NAME,
        "playback_links": "2",
        "monitor_links": "2",
        "total_links": "4",
        "hardware_devices": "0",
        "hardware_nodes": "0",
        "core_min_quantum": "1024",
        "format": "F32LE",
        "rate": "48000",
        "channels": "2",
        "positions": "FL,FR",
        "observed_min_quantum": "1024",
        "producer_min_quantum": "1024",
        "start_frame": "0",
        "priming_frames": "1024",
        "verified_frames": "4096",
        "left_samples": "4096",
        "right_samples": "4096",
        "producer_frames_sent": "6144",
        "consumer_streaming_seen": "true",
        "producer_streaming_seen": "true",
        "left_sha256": "a" * 64,
        "right_sha256": "b" * 64,
        "independent_digests_verified": "true",
        "clean_teardown": "true",
        "failed_units": "0",
    }
    base.update(overrides)
    return base


def _negative_fields(**overrides: str) -> dict[str, str]:
    base = {
        "mode": "no-wireplumber",
        "pre_activated_socket": "true",
        "pre_pipewire_inactive": "true",
        "pre_wireplumber_inactive": "true",
        "pipewire_active": "true",
        "wireplumber_active": "false",
        "wireplumber_withheld": "true",
        "fallback_sink_present": "true",
        "fallback_sink_name": FALLBACK_SINK_NAME,
        "fallback_sink_factory": FALLBACK_SINK_FACTORY,
        "default_sink": "none",
        "playback_links": "0",
        "monitor_links": "0",
        "total_links": "0",
        "hardware_devices": "0",
        "hardware_nodes": "0",
        "core_min_quantum": "1024",
        "format": "none",
        "rate": "0",
        "channels": "0",
        "positions": "none",
        "observed_min_quantum": "0",
        "producer_min_quantum": "0",
        "start_frame": "0",
        "priming_frames": "0",
        "verified_frames": "0",
        "left_samples": "0",
        "right_samples": "0",
        "producer_frames_sent": "0",
        "consumer_streaming_seen": "false",
        "producer_streaming_seen": "false",
        "left_sha256": "none",
        "right_sha256": "none",
        "independent_digests_verified": "false",
        "clean_teardown": "true",
        "failed_units": "0",
    }
    base.update(overrides)
    return base


class TestUserAudioContract(unittest.TestCase):
    def test_fallback_dropin_is_fixed_and_scoped(self) -> None:
        self.assertEqual(
            FALLBACK_SINK_DROPIN_REL,
            "etc/pipewire/pipewire.conf.d/60-frico-fallback-sink.conf",
        )
        self.assertIn(b"libpipewire-module-fallback-sink", FALLBACK_SINK_DROPIN_BYTES)

    def test_accepts_valid_positive_and_negative_evidence(self) -> None:
        pos = parse_user_audio_console_evidence(
            _render_console(POLICY, _positive_fields()),
            expected_nonce=_NONCE,
            expected_context=_CONTEXT,
            expected_client_sha256=_CLIENT_SHA,
            negative=False,
        )
        self.assertEqual(pos["mode"], "routed")
        self.assertEqual(pos["verified_frames"], 4096)
        self.assertEqual(pos["total_links"], 4)

        neg = parse_user_audio_console_evidence(
            _render_console(NEGATIVE_POLICY, _negative_fields()),
            expected_nonce=_NONCE,
            expected_context=_CONTEXT,
            expected_client_sha256=_CLIENT_SHA,
            negative=True,
        )
        self.assertEqual(neg["mode"], "no-wireplumber")
        self.assertTrue(neg["wireplumber_withheld"])
        self.assertEqual(neg["total_links"], 0)

    def test_rejects_tampered_positive_invariants(self) -> None:
        bad_cases = [
            {"pre_pipewire_inactive": "false"},
            {"pre_wireplumber_inactive": "false"},
            {"hardware_nodes": "1"},
            {"hardware_devices": "1"},
            {"observed_min_quantum": "512"},
            {"core_min_quantum": "256"},
            {
                "verified_frames": "4095",
                "left_samples": "4095",
                "right_samples": "4095",
            },
            {
                "verified_frames": "4097",
                "left_samples": "4097",
                "right_samples": "4097",
            },
            {
                "verified_frames": "65536",
                "left_samples": "65536",
                "right_samples": "65536",
                "producer_frames_sent": "65536",
            },
            {
                "verified_frames": "999999999",
                "left_samples": "999999999",
                "right_samples": "999999999",
                "producer_frames_sent": "999999999",
            },
            {"left_samples": "4095"},
            {"right_samples": "4097"},
            {"producer_frames_sent": "4095"},
            {"left_sha256": "a" * 64, "right_sha256": "a" * 64},
            {"independent_digests_verified": "false"},
            {"monitor_links": "1", "total_links": "3"},
            {"default_sink": "other_sink"},
            {"failed_units": "1"},
            {"clean_teardown": "false"},
        ]
        for overrides in bad_cases:
            with (
                self.subTest(overrides=overrides),
                self.assertRaises(UserAudioContractError),
            ):
                parse_user_audio_console_evidence(
                    _render_console(POLICY, _positive_fields(**overrides)),
                    expected_nonce=_NONCE,
                    expected_context=_CONTEXT,
                    expected_client_sha256=_CLIENT_SHA,
                    negative=False,
                )

    def test_rejects_leaked_routing_or_data_in_negative_mode(self) -> None:
        for overrides in (
            {"wireplumber_active": "true"},
            {"default_sink": FALLBACK_SINK_NAME},
            {"total_links": "1"},
            {"verified_frames": "1"},
            {"producer_frames_sent": "1024"},
            {"consumer_streaming_seen": "true"},
            {"fallback_sink_present": "false"},
        ):
            with (
                self.subTest(overrides=overrides),
                self.assertRaises(UserAudioContractError),
            ):
                parse_user_audio_console_evidence(
                    _render_console(NEGATIVE_POLICY, _negative_fields(**overrides)),
                    expected_nonce=_NONCE,
                    expected_context=_CONTEXT,
                    expected_client_sha256=_CLIENT_SHA,
                    negative=True,
                )

    def test_rejects_wrong_nonce_and_duplicate_blocks(self) -> None:
        with self.assertRaises(UserAudioContractError):
            parse_user_audio_console_evidence(
                _render_console(POLICY, _positive_fields(), nonce="9" * 32),
                expected_nonce=_NONCE,
                expected_context=_CONTEXT,
                expected_client_sha256=_CLIENT_SHA,
            )
        block = _render_console(POLICY, _positive_fields())
        with self.assertRaises(UserAudioContractError):
            parse_user_audio_console_evidence(
                block + block,
                expected_nonce=_NONCE,
                expected_context=_CONTEXT,
                expected_client_sha256=_CLIENT_SHA,
            )

    def test_rejects_combined_mode_and_stray_audio_markers(self) -> None:
        valid = _render_console(POLICY, _positive_fields())
        combined_lines = (
            f"FRICO_USER_GRAPHICS {_NONCE} foss-compose-user-graphics-v1 {_CONTEXT} {'c' * 64}\n",
            f"FRICO_USER_XR {_NONCE} foss-compose-user-xr-v1 {_CONTEXT} {'d' * 64}\n",
            (
                f"FRICO_USER_AV {_NONCE} foss-compose-user-xr-audio-v1 {_CONTEXT} "
                f"{'c' * 64} {'d' * 64} {_CLIENT_SHA} routed\n"
            ),
        )
        for extra in combined_lines:
            with (
                self.subTest(marker=extra.split()[0]),
                self.assertRaisesRegex(
                    UserAudioContractError, "^audio_unexpected_evidence$"
                ),
            ):
                parse_user_audio_console_evidence(
                    valid + extra,
                    expected_nonce=_NONCE,
                    expected_context=_CONTEXT,
                    expected_client_sha256=_CLIENT_SHA,
                )
        for stray in (
            f"{CONSOLE_FOOTER}\n",
            f" {CONSOLE_HEADER_PREFIX}{_NONCE} {POLICY} {_CONTEXT} {_CLIENT_SHA}\n",
        ):
            with (
                self.subTest(stray=stray.strip()[:24]),
                self.assertRaisesRegex(
                    UserAudioContractError, "^audio_header_mismatch$"
                ),
            ):
                parse_user_audio_console_evidence(
                    valid + stray,
                    expected_nonce=_NONCE,
                    expected_context=_CONTEXT,
                    expected_client_sha256=_CLIENT_SHA,
                )


if __name__ == "__main__":
    unittest.main()
