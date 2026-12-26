# SPDX-License-Identifier: MIT
import os
from pathlib import Path
import signal
import socket
import sys
import tempfile
import termios
import unittest
from unittest.mock import patch

import client


def exercise_pty(trial: bool) -> None:
    signal.alarm(12)
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "full"))
    from feed import feed

    original = termios.tcgetattr(0)
    with tempfile.TemporaryDirectory() as directory:
        stream = Path(directory) / "root"
        stream.write_bytes(b"bytes")
        feed(0, stream, "a" * 64)
    assert termios.tcgetattr(0) == original
    assert client.status(0, 4) == "degraded"
    assert termios.tcgetattr(0) == original
    with patch.object(client.secrets, "token_hex", return_value="1234567890abcdef"):
        assert client.status(0, 3) == "degraded"
    login = client.login(0, 3)
    assert login["can_graphical"] is False
    assert login["graphical_session"] is False
    assert login["gamescope_notify_ready"] is None
    assert termios.tcgetattr(0) == original
    os.write(0, b"FRICO_OS_REBOOT_NORMAL 1234567890abcdef\n")
    audio = client.audio(0, 3)
    assert audio["audiopd"] == {
        "ActiveState": "failed",
        "SubState": "failed",
        "Result": "exit-code",
    }
    assert audio["speaker_default"] is True and audio["mic_default"] is False
    services = client.services(0, 3)
    assert services["msm_render"] is True and services["bonded_panel"] is None
    with patch.object(client.secrets, "token_hex", return_value="1234567890abcdef"):
        assert client.status(0, 3) == "degraded"
    evidence = client.steamvr(0, 3)
    assert evidence["platform_rejection"] and evidence["ipc_307"]
    assert evidence["direct_enabled"] is None
    assert termios.tcgetattr(0) == original
    os.write(0, b"FRICO_OS_REBOOT_NORMAL 1234567890abcdef\n")
    with patch.object(client.secrets, "token_hex", return_value="1234567890abcdef"):
        assert client.status(0, 3) == "degraded"
    result = client.turnip(0, 3)
    assert result["direct_extensions_advertised"] is True
    assert result["native_90"] is True and result["native_72"] is False
    os.write(0, b"FRICO_OS_REBOOT_NORMAL 1234567890abcdef\n")
    with patch.object(client.secrets, "token_hex", return_value="1234567890abcdef"):
        assert client.status(0, 3) == "degraded"
    assert client.hands(0) == {"left": "unknown", "right": "away"}
    os.write(0, b"FRICO_OS_REBOOT_NORMAL 1234567890abcdef\n")
    with patch("builtins.input", side_effect=["no", "pair left"]):
        assert client.pair_missing(0, "right") == "away"
        assert client.pair_missing(0, "left") == "cancelled"
        assert client.pair_missing(0, "left") == "paired"
    os.write(0, b"FRICO_OS_REBOOT_NORMAL 0000000000000000\n")
    os.write(0, b"FRICO_PID1_REBOOT_NORMAL\n" + b"x" * 300 + b"\n")
    with patch.object(client.secrets, "token_hex", return_value="1234567890abcdef"):
        assert client.status(0, 3) == "degraded"
    os.write(0, b"FRICO_UFS_V1\n")
    assert os.read(0, 4) == b"\x00\xff\n\r"
    # Export invalidates the previous reboot challenge.
    os.write(0, b"FRICO_OS_REBOOT_NORMAL 1234567890abcdef\n")
    assert client.status(0, 3) == "degraded"
    os.write(0, b"FRICO_OS_REBOOT_NORMAL 1234567890abcdef\r\n")
    if trial:
        exercise_trial(0)
    else:
        try:
            client.reboot_bootloader(0, 0.1)
        except TimeoutError:
            pass
        else:
            raise AssertionError("default service accepted trial request")
        assert client.reboot(0, 3) == "degraded"
    assert termios.tcgetattr(0) == original


def exercise_trial(fd: int) -> None:
    def arm(token: str) -> None:
        with patch.object(client.secrets, "token_hex", return_value=token):
            assert client._query(fd, 3, False, b"STATUS_BOOTLOADER") == "degraded"

    a, b = "a" * 16, "b" * 16
    request = b"FRICO_OS_REBOOT_BOOTLOADER aaaaaaaaaaaaaaaa\n"
    arm(a)
    os.write(fd, b"FRICO_OS_REBOOT_BOOTLOADER bbbbbbbbbbbbbbbb\n" + request)
    arm(a)
    arm(b)
    os.write(fd, request)
    arm(a)
    os.write(fd, b"FRICO_OS_REBOOT_NORMAL aaaaaaaaaaaaaaaa\n")
    for version, reply in ((b"1", b"\x00\xff\n\r"), (b"2", b"FRICO_UFS_NO\n")):
        arm(a)
        os.write(fd, b"FRICO_UFS_V" + version + b"\n")
        received = bytearray()
        while len(received) < len(reply):
            part = os.read(fd, len(reply) - len(received))
            assert part
            received.extend(part)
        assert received == reply
        os.write(fd, request)
    assert client.reboot_bootloader(fd, 3) == "degraded"


class ClientTests(unittest.TestCase):
    def test_trial_requires_matching_opt_in_reply(self) -> None:
        host, guest = socket.socketpair()
        with (
            host,
            guest,
            patch.object(client.secrets, "token_hex", return_value="a" * 16),
        ):
            guest.sendall(
                b"FRICO_OS_V1 aaaaaaaaaaaaaaaa pid1=systemd state=running\n"
                b"FRICO_OS_BOOTLOADER_V1 bbbbbbbbbbbbbbbb pid1=systemd state=running\n"
                b"FRICO_OS_BOOTLOADER_V1 aaaaaaaaaaaaaaaa pid1=other state=running\n"
            )
            with self.assertRaises(TimeoutError):
                client.reboot_bootloader(host.fileno(), 0.05)
            self.assertEqual(
                guest.recv(512), b"\nFRICO_OS_STATUS_BOOTLOADER aaaaaaaaaaaaaaaa\n"
            )
            self.assertTrue(os.get_blocking(host.fileno()))

    def test_steamvr(self) -> None:
        for data in ("unavailable ???????", "boot-tail ???????"):
            with patch.object(client, "_query", return_value=data):
                result = client.steamvr(0)
                self.assertEqual(result["scope"], data.split()[0])
                self.assertIsNone(result["direct_surface"])
        for data in (
            "unavailable 1111111",
            "boot-tail 0000000",
            "boot-tail ?",
            "private",
        ):
            with (
                patch.object(client, "_query", return_value=data),
                self.assertRaisesRegex(ValueError, "^invalid SteamVR evidence$"),
            ):
                client.steamvr(0)

    def test_turnip_stages(self) -> None:
        for text, expected, mode in (
            ("a650 1101111111100", False, False),
            ("a650 11111111110??", True, None),
            ("a650 1111?????????", None, None),
            ("enumeration 1111?????????", None, None),
            ("manifest ?????????????", None, None),
            ("junk", None, None),
        ):
            with patch.object(client, "_query", return_value=text):
                report = client.turnip(0)
            self.assertIs(report["direct_extensions_advertised"], expected)
            self.assertIs(report["native_72"], mode)
        with patch.object(client, "_query", side_effect=TimeoutError):
            self.assertEqual(client.turnip(0)["turnip"], "unknown")

    def test_login_ignores_stale_reply_and_returns_only_fixed_fields(self) -> None:
        host, guest = socket.socketpair()
        with (
            host,
            guest,
            patch.object(client.secrets, "token_hex", return_value="a" * 16),
        ):
            records = b"active/running/success/? " * 4
            guest.sendall(
                b"FRICO_LOGIN_V1 bbbbbbbbbbbbbbbb " + records + b"000000\n"
                b"FRICO_LOGIN_V1 aaaaaaaaaaaaaaaa " + records + b"111111\n"
            )
            report = client.login(host.fileno(), 1)
            self.assertIs(report["graphical_active"], True)
            self.assertIs(report["gamescope_notify_ready"], True)
            self.assertIs(report["gamescope_main"], True)
            self.assertEqual(guest.recv(512), b"\nFRICO_OS_LOGIN aaaaaaaaaaaaaaaa\n")
            self.assertTrue(os.get_blocking(host.fileno()))

    def test_stale_and_malformed_records_never_request_reboot(self) -> None:
        host, guest = socket.socketpair()
        with (
            host,
            guest,
            patch.object(client.secrets, "token_hex", return_value="a" * 16),
        ):
            guest.sendall(
                b"FRICO_ROOT_VERIFIED\n"
                b"FRICO_OS_V1 bbbbbbbbbbbbbbbb pid1=systemd state=running\n"
                b"FRICO_OS_V1 aaaaaaaaaaaaaaaa pid1=systemd state=secret\n"
                b"FRICO_OS_V1 aaaaaaaaaaaaaaaa pid1=other state=running\n"
            )
            with self.assertRaises(TimeoutError):
                client.reboot(host.fileno(), 0.05)
            self.assertEqual(guest.recv(512), b"\nFRICO_OS_STATUS aaaaaaaaaaaaaaaa\n")
            self.assertTrue(os.get_blocking(host.fileno()))


if __name__ == "__main__":
    if sys.argv[1:] in (["pty"], ["trial"]):
        exercise_pty(sys.argv[1] == "trial")
    else:
        unittest.main()
