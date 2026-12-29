# SPDX-License-Identifier: MIT
import json
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import sys
import tempfile
import termios
from typing import Any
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
    if os.environ.get("FRICO_TEST_PERSISTENCE") == "true":
        assert client.persistence(0) == "unavailable"
        assert client.persistence(0) == "unavailable"
    assert client.aborts(0) == {
        "reports": 6,
        "missing": 1,
        "truncated": 1,
        "unusable": 1,
        "ambiguous": 1,
        "usable": 2,
        "abort_chain": 3,
        "perception": 1,
    }
    if os.environ.get("FRICO_TEST_DIRECT2") == "1":
        # The real responder is unarmed in this PTY fixture.
        assert client._query(0, 3, False, b"DIRECT2", strict=True) == "unavailable"
    assert termios.tcgetattr(0) == original
    with patch.object(client.secrets, "token_hex", return_value="1234567890abcdef"):
        assert client.status(0, 3) == "degraded"
    limits = client.xcpu(0)
    assert limits is not None and limits["selection"] == "single"
    assert limits["reported_us"] == 1234000
    assert limits["cpu_seconds"] == {"soft": "unlimited", "hard": "unlimited"}
    assert limits["rt_us"] == {"soft": 1100000, "hard": 200000}
    os.write(0, b"FRICO_OS_REBOOT_NORMAL 1234567890abcdef\n")
    os.write(0, b"FRICO_OS_PANEL 1234567890abcdef extra\n")
    # A legacy query, a mismatched ID and an intervening line all stay V1.
    for prefix in (
        b"",
        b"FRICO_OS_PANEL_REASON bbbbbbbbbbbbbbbb\n",
        b"FRICO_OS_PANEL_REASON aaaaaaaaaaaaaaaa\n\n",
    ):
        os.write(0, prefix + b"FRICO_OS_PANEL aaaaaaaaaaaaaaaa\n")
        reply = b""
        while b"\n" not in reply and len(reply) < 512:
            assert select.select([0], [], [], 3)[0]
            reply += os.read(0, 512)
        assert (
            reply == b"FRICO_PANEL_V1 aaaaaaaaaaaaaaaa 200 203 0 unavailable ? ? ? ?\n"
        )
    assert client.panel(0)["journal"] == "tail"
    assert client.platform(0)["first"] == {
        "monotonic_us": 88,
        "class": "empty",
        "journal_exe": "vrserver",
    }
    with patch.object(client.secrets, "token_hex", return_value="1234567890abcdef"):
        assert client.status(0, 3) == "degraded"
    assert client.panel(0)["dsi_enabled"] is False
    os.write(0, b"FRICO_OS_REBOOT_NORMAL 1234567890abcdef\n")
    login = client.login(0, 3)
    assert login["can_graphical"] is False
    assert login["graphical_session"] is False
    assert login["gamescope_notify_ready"] is None
    display = client.display(0)
    game = display["gamescope"]
    assert isinstance(game, dict)
    assert game["MainPID"] == 81 and game["NRestarts"] == 2
    assert display["gamescope_core"] == {"pid": 77, "signal": 6, "reported_us": 202}
    assert display["signatures"] == ["main_abrt", "x11_io_abort"]
    assert (display["xwayland_exit_us"], display["x11_io_abort_us"]) == (199, 200)
    assert display["station_socket"] is True and display["worn"] is False
    # Disabled requests must produce no reply ahead of the strict V1 reply.
    if os.environ.get("FRICO_TEST_DETAIL") != "true":
        os.write(0, b"FRICO_OS_TRACKING3 1234567890abcdef\n")
    if (
        os.environ.get("FRICO_TEST_DETAIL") != "true"
        or os.environ.get("FRICO_TEST_STOCK") != "1"
    ):
        os.write(0, b"FRICO_OS_STOCK2 1234567890abcdef\n")
    for kind in ("STARTUP2", "VOLUME", "PSI", "TRACKING2", "STOCK"):
        if os.environ[f"FRICO_TEST_{kind}"] == "0":
            os.write(0, f"FRICO_OS_{kind} {client.secrets.token_hex(8)}\n".encode())
    early = client.startup(0)
    assert early["steam_core"] == [{"pid": 89, "signal": 11, "reported_ms": 120}]
    assert early["journal_first"] == [
        {"source": "steamvr", "event": "vr_init_108", "ms": 88}
    ]
    assert early["xwayland"] == [{"pid": 321, "start_ms": 200}]
    if os.environ.get("FRICO_TEST_STARTUP2") == "1":
        with patch.object(client.secrets, "token_hex", return_value="1234567890abcdef"):
            assert client.status(0, 3) == "degraded"
        assert client.startup2(0) == {
            "file_probe": "unavailable",
            "system_probe": "unavailable",
            "named_shm": {"status": "ok", "count": 2, "blocks_512": 102416},
        }
        os.write(0, b"FRICO_OS_REBOOT_NORMAL 1234567890abcdef\n")
    tracking = client.tracking(0, 100)
    assert tracking["events"]["imu-request"]["latest"] == "previous"
    assert tracking["events"]["pose-thread"]["latest"] == "since_previous"
    assert tracking["tail"] == "limited"
    if os.environ.get("FRICO_TEST_TRACKING2") == "1":
        with patch.object(client.secrets, "token_hex", return_value="1234567890abcdef"):
            assert client.status(0, 3) == "degraded"
        interval = client.tracking2(0, 300)
        assert interval["ties"] and not interval["gap"]
        assert interval["camera"]["events"][0]["event"] == "exposure-mismatch"
        assert interval["lifecycle"]["events"][1]["event"] == "runaway-hold"
    if os.environ.get("FRICO_TEST_DETAIL") == "true":
        hands = client.tracking_detail(0, 300, False)["controllers"]
        assert hands["left"]["inliers"] == 6 and not hands["right"]["tracked"]
        if os.environ.get("FRICO_TEST_STOCK") == "1":
            extra = client.tracking_detail(0, 400, True)
            assert extra["slamd"]["tracked_poses"] == 0 and extra["gap"]
    if os.environ.get("FRICO_TEST_STOCK") == "1":
        with patch.object(client.secrets, "token_hex", return_value="1234567890abcdef"):
            assert client.status(0, 3) == "degraded"
        stock = client.stock_tracking(0, 400)
        assert stock["pose_age"] == "fresh" and stock["confidence"] == "positive"
        assert not stock["gap"] and not stock["incomplete"]
    assert termios.tcgetattr(0) == original
    assert termios.tcgetattr(0) == original
    os.write(0, b"FRICO_OS_REBOOT_NORMAL 1234567890abcdef\n")
    with patch.object(client.secrets, "token_hex", return_value="1234567890abcdef"):
        assert client.status(0, 3) == "degraded"
    assert client.power(0) == {
        "capacity_percent": 42,
        "status": "discharging",
        "temp_decicelsius": -15,
        "fan_duty_percent": 40,
        "fan_rpm": 5120,
        "fan_error": False,
        "fan_sleep": False,
        "fan_fresh": True,
    }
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
    os.write(0, b"FRICO_OS_VKD3D 1234567890abcdef extra\nFRICO_OS_VKD3D abc\n")
    report = client.vkd3d(0, 3)
    assert report["vkd3d"] == "a650" and report["descriptorBuffer"] is True
    required, limits = report["required"], report["descriptor_set_path"]
    assert isinstance(required, dict) and required["missing"] == ["nullDescriptor"]
    assert isinstance(limits, dict) and limits["below_minimum"] == [
        "maxPerStageDescriptorUpdateAfterBindStorageImages"
    ]
    assert termios.tcgetattr(0) == original
    os.write(0, b"FRICO_OS_REBOOT_NORMAL 1234567890abcdef\n")
    assert client.vkd3d(0, 3)["vkd3d"] == "unavailable"
    with patch.object(client.secrets, "token_hex", return_value="1234567890abcdef"):
        assert client.status(0, 3) == "degraded"
    assert client.vkd3d(0, 3)["vkd3d"] == "unknown"
    os.write(0, b"FRICO_OS_REBOOT_NORMAL 1234567890abcdef\n")
    os.write(0, b"FRICO_OS_DXVK 1234567890abcdef extra\nFRICO_OS_DXVK abc\n")
    with patch.object(client.secrets, "token_hex", return_value="1234567890abcdef"):
        assert client.status(0, 3) == "degraded"
    names = sorted(client._DXVK_REQUIRED)
    assert len(set(names)) == len(names) == 53
    if directory := os.getenv("FRICO_DXVK_REPORTS"):
        actual = json.loads((Path(directory) / "lavapipe-test.json").read_bytes())
        assert names == sorted(actual["required"]["checks"])
        assert actual["revision"] == client._DXVK_REVISION
    for name in names:
        sample = client.dxvk(0, 3, strict=True)
        assert sample["required"]["missing"] == [name]
        assert sample["storageBuffer8BitAccess"] is False
        assert sample["VK_EXT_descriptor_heap"] is True
        assert sample["push_constants"]["maxPushConstantsSize"] == (
            255 if name == "pushConstantsWithoutHeap" else 256
        )
        if name == names[0]:
            os.write(0, b"FRICO_OS_REBOOT_NORMAL 1234567890abcdef\n")
    assert termios.tcgetattr(0) == original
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
    if os.environ.get("FRICO_TEST_PSI") == "1":
        arm(a)
        assert client.psi(fd) == {
            "start_us": 100,
            "end_us": 110,
            "cpu_some": 12,
            "memory_some": 12,
            "memory_full": 3,
            "io_some": 17,
            "io_full": 3,
        }
        os.write(fd, request)
    if os.environ.get("FRICO_TEST_VOLUME") == "1":
        arm(a)
        assert client.volume_metadata(fd) == {
            "main": "same",
            "up": "expected",
            "down": "expected",
            "up_fds": 2,
            "down_fds": 1,
        }
        os.write(fd, request)
    arm(a)
    assert client.dxvk(fd, 3, strict=True)["dxvk"] == "unknown"
    os.write(fd, request)
    arm(a)
    assert client.panel(fd)["dsi_enabled"] is False
    os.write(fd, request)
    arm(a)
    assert client.power(fd)["fan_rpm"] == 5120
    os.write(fd, request)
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
    def test_tracking_detail(self) -> None:
        head = "100 200 ok/0 unavailable "
        with patch.object(client, "_query", return_value=head + "unknown"):
            result = client.tracking_detail(7, 100, False)
            self.assertTrue(result["gap"] and result["incomplete"])
            self.assertEqual(result["controllers"], {"coverage": "unknown"})
        with patch.object(client, "_query", return_value="unavailable"):
            self.assertIsNone(client.tracking_detail(7, None, True)["sample_ms"])
        for bad in (
            "101/sample/250/2/0/unknown",
            "1/reset/250/251/0/unknown",
            "3/sample/250/2/0/tracked/on/2/1",
            "stale/20",
            "unknown/0",
        ):
            with (
                patch.object(client, "_query", return_value=head + bad),
                self.assertRaises(ValueError),
            ):
                client.tracking_detail(7, 100, False)
        for bad in ("0/0", "unknown/0/129", "1/sample/1/1/2/0/0/0/0"):
            with self.assertRaises(ValueError):
                client._detail(bad, 100, True)

    def test_volume_metadata(self) -> None:
        with patch.object(client, "_query", return_value="same missing 0") as query:
            self.assertEqual(
                client.volume_metadata(7),
                {
                    "main": "same",
                    "up": "missing",
                    "down": "expected",
                    "up_fds": None,
                    "down_fds": 0,
                },
            )
            query.assert_called_once_with(7, 8, False, b"VOLUME", strict=True)
        for bad in (
            "same",
            "same 1",
            "same 1 01",
            "same -1 2",
            "same 4096 1",
            "same private 1",
            "changed 1 2",
            "unavailable extra",
        ):
            with (
                patch.object(client, "_query", return_value=bad),
                self.assertRaisesRegex(ValueError, "^invalid volume metadata$"),
            ):
                client.volume_metadata(7)
        for version, token, extra in ((1, b"b", b""), (2, b"a", b""), (1, b"a", b"x")):
            host, guest = socket.socketpair()
            with (
                host,
                guest,
                patch.object(client.secrets, "token_hex", return_value="a" * 16),
            ):
                guest.sendall(
                    f"FRICO_VOLUME_V{version} ".encode()
                    + token * 16
                    + b" same 1 1\n"
                    + extra
                )
                with self.assertRaisesRegex(ValueError, "^unexpected trial reply$"):
                    client.volume_metadata(host.fileno())
                self.assertEqual(
                    guest.recv(512), b"\nFRICO_OS_VOLUME aaaaaaaaaaaaaaaa\n"
                )

    def test_startup2_frame(self) -> None:
        prefix = b"FRICO_STARTUP2_V1 " + b"a" * 16 + b" "
        frame = prefix + b"1" * 360 + b" " + b"2" * 610 + b" 1024/999999999999"
        self.assertEqual(len(frame), 1024)
        for line in (
            frame,
            frame + b"0",
            frame.replace(b"STARTUP2", b"STARTUP"),
            frame.replace(b"a" * 16, b"b" * 16),
        ):
            host, guest = socket.socketpair()
            with (
                host,
                guest,
                patch.object(client.secrets, "token_hex", return_value="a" * 16),
            ):
                guest.sendall(line + b"\n")
                if line == frame:
                    self.assertEqual(
                        client._query(
                            host.fileno(), 4.5, False, b"STARTUP2", strict=True
                        ),
                        frame[len(prefix) :].decode(),
                    )
                else:
                    with self.assertRaises(ValueError):
                        client.startup2(host.fileno())
                self.assertEqual(
                    guest.recv(512), b"\nFRICO_OS_STARTUP2 aaaaaaaaaaaaaaaa\n"
                )

    def test_startup2_projection(self) -> None:
        base = "1111 1/0/1108 ? ? ? 0/0/8/9/10 30/0/13 ? 31000 110/321-200 1/300/100 2/400/? ? ? ? ? ? 89-11-120 ? 1-1108-88 0"
        for token in (
            "2/102416",
            "0/0",
            "1/0",
            "1024/999999999999",
            "busy",
            "late",
            "denied",
            "incomplete",
            "mismatch",
            "churn",
            "truncated",
            "overflow",
        ):
            with patch.object(
                client, "_query", return_value=base + " " + token
            ) as query:
                result = client.startup2(7)
                query.assert_called_once_with(7, 4.5, False, b"STARTUP2", strict=True)
                aggregate = result.pop("named_shm")
                self.assertEqual(result, client._startup(base))
                if "/" not in token:
                    self.assertEqual(aggregate, {"status": token})
        for tail in (
            "",
            " ",
            " 1",
            " 0/1",
            " 1025/0",
            " 1/-1",
            " 01/0",
            " 1/00",
            " 1/1000000000000",
            " other",
            " 2/4 extra",
            " late late",
        ):
            with (
                patch.object(client, "_query", return_value=base + tail),
                self.assertRaises(ValueError),
            ):
                client.startup2(7)

    def test_abort_counts(self) -> None:
        with patch.object(client, "_query", return_value="unavailable") as query:
            self.assertIsNone(client.aborts(7))
            query.assert_called_once_with(7, 8, False, b"ABORTS", strict=True)
        for bad in (
            "private",
            "1 0 0 0 0 1 1 2",
            "1 0 0 0 0 1 0 0",
            "1 1 0 0 0 0 1 0",
            "0 0 0 0 0 1 1 1",
            "17 17 0 0 0 0 0 0",
            "01 1 0 0 0 0 0 0",
            "0 0 0 0 0 0 0 0 private",
        ):
            with (
                patch.object(client, "_query", return_value=bad),
                self.assertRaisesRegex(ValueError, "^invalid abort counts$"),
            ):
                client.aborts(7)

    def test_abort_framing(self) -> None:
        for token, extra in ((b"b" * 16, b""), (b"a" * 16, b"private\n")):
            host, guest = socket.socketpair()
            with (
                host,
                guest,
                patch.object(client.secrets, "token_hex", return_value="a" * 16),
            ):
                guest.sendall(
                    b"FRICO_ABORTS_V1 " + token + b" 0 0 0 0 0 0 0 0\n" + extra
                )
                with self.assertRaisesRegex(ValueError, "^unexpected trial reply$"):
                    client.aborts(host.fileno())
                self.assertEqual(
                    guest.recv(512), b"\nFRICO_OS_ABORTS aaaaaaaaaaaaaaaa\n"
                )

    def test_xcpu_absolute_deadline(self) -> None:
        for send, ready, read in (
            (3, 4, 7),
            (8, 8, 8),
            (9, 9, 9),
            (3, 8, 8),
            (3, 7, 9),
        ):
            # Deadline origin, loop entry, send completion, readiness, acceptance.
            with (
                self.subTest(send=send, ready=ready, read=read),
                socket.socket(socket.AF_UNIX) as host,
                patch.object(client.secrets, "token_hex", return_value="a" * 16),
                patch.object(
                    client.time, "monotonic", side_effect=[0, 0, send, ready, read]
                ),
                patch.object(client, "_send") as sent,
                patch.object(
                    client.select, "select", return_value=([host.fileno()], [], [])
                ) as waited,
                patch.object(
                    client.os,
                    "read",
                    return_value=b"FRICO_XCPU_V1 aaaaaaaaaaaaaaaa 0 0\n",
                ) as received,
            ):
                if read < 8:
                    limits = client.xcpu(host.fileno())
                    assert limits is not None
                    self.assertEqual(limits["selection"], "none")
                else:
                    with self.assertRaises(TimeoutError):
                        client.xcpu(host.fileno())
                sent.assert_called_once_with(
                    host.fileno(), b"\nFRICO_OS_XCPU aaaaaaaaaaaaaaaa\n", 8
                )
                if send < 8:
                    waited.assert_called_once_with([host.fileno()], [], [], 8 - send)
                else:
                    waited.assert_not_called()
                self.assertEqual(received.call_count, int(ready < 8))

    def test_xcpu(self) -> None:
        def read(payload: str) -> client.XcpuSummary | client.XcpuSingle | None:
            with patch.object(client, "_query", return_value=payload) as query:
                result = client.xcpu(7)
                query.assert_called_once_with(7, 8, False, b"XCPU", strict=True)
                return result

        self.assertIsNone(read("unavailable"))
        self.assertEqual(
            read("8 3"),
            {
                "coverage": "capped",
                "candidates": 8,
                "verified": 3,
                "unverified": 5,
                "selection": "ambiguous",
            },
        )
        ambiguous = read("1 0")
        assert ambiguous is not None
        self.assertEqual(ambiguous["selection"], "ambiguous")
        unknown = read("1 1 unknown absent unusable")
        assert unknown is not None and unknown["selection"] == "single"
        self.assertIsNone(unknown["reported_us"])
        self.assertEqual(unknown["cpu_seconds"], "absent")
        self.assertEqual(unknown["rt_us"], "unusable")
        limits = read("1 1 0 ambiguous 0/unlimited")
        assert limits is not None and limits["selection"] == "single"
        self.assertEqual(limits["cpu_seconds"], "ambiguous")
        self.assertEqual(limits["rt_us"], {"soft": 0, "hard": "unlimited"})
        for bad in (
            "9 9",
            "2 3",
            "01 0",
            "1 1",
            "1 0 1 absent absent",
            "2 1 123 1/2 2/3",
            "1 1 0 0/01 absent",
            "1 1 -1 absent absent",
            "1 1 0 18446744073709551615/0 absent",
            "1 1 0 private absent",
            "1 1 0 1/2 3/4 extra",
            "1 1 0 absent  3/4",
        ):
            with (
                self.subTest(bad=bad),
                self.assertRaisesRegex(ValueError, "^invalid compositor limits$"),
            ):
                read(bad)

    def test_cli_drains_delayed_status(self) -> None:
        for option, extra in (
            ("--xcpu", []),
            ("--aborts", []),
            ("--sharp-panel", []),
            ("--sharp-panel", ["--login"]),
            ("--dxvk", []),
            ("--dxvk", ["--login"]),
        ):
            with self.subTest(option=option, extra=extra):
                master, slave = os.openpty()
                self.addCleanup(os.close, master)
                self.addCleanup(os.close, slave)
                original = termios.tcgetattr(slave)
                proc = subprocess.Popen(
                    [
                        sys.executable,
                        "-B",
                        client.__file__,
                        os.ttyname(slave),
                        "--timeout",
                        "6",
                        option,
                        *extra,
                    ],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                pending = b""

                def request(op: bytes, fd: int = master) -> bytes:
                    nonlocal pending
                    while pending.count(b"\n") < 2:
                        self.assertTrue(select.select([fd], [], [], 4)[0], op)
                        pending += os.read(fd, 512)
                    empty, line, pending = pending.split(b"\n", 2)
                    self.assertEqual(empty, b"")
                    self.assertRegex(line, rb"^FRICO_OS_" + op + rb" [0-9a-f]{16}$")
                    return line[-16:]

                try:
                    # Wait through the real discovery retry before replying to either ID.
                    first, second = request(b"STATUS"), request(b"STATUS")
                    self.assertNotEqual(first, second)
                    os.write(
                        master,
                        b"".join(
                            b"FRICO_OS_V1 " + token + b" pid1=systemd state=running\n"
                            for token in (first, second)
                        ),
                    )
                    if extra:
                        token = request(b"LOGIN")
                        os.write(
                            master,
                            b"FRICO_LOGIN_V1 "
                            + token
                            + b" "
                            + b"active/running/success/? " * 4
                            + b"111111\n",
                        )
                    if option == "--xcpu":
                        token = request(b"XCPU")
                        os.write(master, b"FRICO_XCPU_V1 " + token + b" 0 0\n")
                    elif option == "--aborts":
                        token = request(b"ABORTS")
                        os.write(
                            master, b"FRICO_ABORTS_V1 " + token + b" 0 0 0 0 0 0 0 0\n"
                        )
                    elif option == "--dxvk":
                        token = request(b"DXVK")
                        os.write(
                            master,
                            b"FRICO_DXVK_V1 "
                            + token
                            + b" unknown ? "
                            + b"?" * 53
                            + b" ? ? ?\n",
                        )
                    else:
                        token = request(b"PANEL_REASON")
                        pending = b"\n" + pending
                        self.assertEqual(request(b"PANEL"), token)
                        os.write(
                            master,
                            b"FRICO_PANEL_V1 " + token + b" 20 21 0 empty ? ? ? ?\n",
                        )
                    out, err = proc.communicate(timeout=5)
                    self.assertEqual(proc.returncode, 0, err)
                    self.assertEqual(len(out.splitlines()), 2 + len(extra))
                    last = json.loads(out.splitlines()[-1])
                    if option == "--xcpu":
                        self.assertEqual(last["selection"], "none")
                    elif option == "--aborts":
                        self.assertEqual(last["reports"], 0)
                    elif option == "--dxvk":
                        self.assertEqual(last["dxvk"], "unknown")
                    else:
                        self.assertIs(last["dsi_enabled"], False)
                    self.assertEqual(termios.tcgetattr(slave), original)
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.communicate()

    def test_platform(self) -> None:
        def read(payload: str) -> dict[str, Any]:
            with patch.object(client, "_query", return_value=payload) as query:
                result = client.platform(7)
                query.assert_called_once_with(7, 8, False, b"PLATFORM", strict=True)
                return result

        base = "phoenix/sm8250 pico4 unavailable empty "
        good = base + "tail 4 1 2 other/virt 1/other/unknown 3/virt/vrserver"
        self.assertEqual(read(good)["proc"]["compatible"], ["phoenix", "sm8250"])
        self.assertEqual(read(good)["first"]["journal_exe"], "unknown")
        self.assertEqual(read(good)["last"]["journal_exe"], "vrserver")
        self.assertEqual(read(base + "limited 512 0 0 ? ? ?")["matches"], 0)
        self.assertIsNone(read(base + "unavailable ? ? ? ? ? ?")["matches"])
        for bad in (
            good + " extra",
            good[:-1],
            good.replace("pico4", "private"),
            good.replace("phoenix", "empty"),
            good.replace("tail", "limited"),
            good.replace("4 1", "2 1"),
            good.replace("1/other", "4/other"),
            good.replace("3/virt", "3/kona"),
            good.replace("1 2", "1 1"),
            good.replace("other/virt", "virt/other"),
            base + "tail 0 0 0 ? ? private",
        ):
            with self.assertRaisesRegex(ValueError, "^invalid platform evidence$"):
                read(bad)

    def test_platform_framing(self) -> None:
        for token, extra in ((b"b" * 16, b""), (b"a" * 16, b"unexpected\n")):
            host, guest = socket.socketpair()
            with (
                host,
                guest,
                patch.object(client.secrets, "token_hex", return_value="a" * 16),
            ):
                guest.sendall(
                    b"FRICO_PLATFORM_V1 "
                    + token
                    + b" virt virt virt virt tail 0 0 0 ? ? ?\n"
                    + extra
                )
                with self.assertRaises(ValueError):
                    client.platform(host.fileno())
                self.assertEqual(
                    guest.recv(512), b"\nFRICO_OS_PLATFORM aaaaaaaaaaaaaaaa\n"
                )

    def test_panel_strict_framing(self) -> None:
        host, guest = socket.socketpair()
        with (
            host,
            guest,
            patch.object(client.secrets, "token_hex", return_value="a" * 16),
        ):
            guest.sendall(b"FRICO_PANEL_V1 bbbbbbbbbbbbbbbb 10 11 0 empty ? ? ? ?\n")
            with self.assertRaises(ValueError):
                client.panel(host.fileno())
            self.assertEqual(
                guest.recv(512),
                b"\nFRICO_OS_PANEL_REASON aaaaaaaaaaaaaaaa\nFRICO_OS_PANEL aaaaaaaaaaaaaaaa\n",
            )
            self.assertTrue(os.get_blocking(host.fileno()))

    def test_panel_interval(self) -> None:
        def read(line: str) -> client.PanelSample:
            with patch.object(client, "_query", return_value=line):
                return client.panel(7)

        a = read("80 100 0 empty ? ? ? ?")
        b = read("200 205 0 tail 100/160/read 140/170/error 150/180/read ?")
        self.assertIsNone(client.intervening_prepare(a, b))
        self.assertEqual(
            client.intervening_prepare(a, b, same_boot_clock_error_us=1), (1,)
        )
        self.assertIsNone(client.intervening_prepare(a, b, same_boot_clock_error_us=40))
        self.assertIsNone(client.intervening_prepare(b, a, same_boot_clock_error_us=0))
        for line in (
            "200 205 0 tail 90/140/read ? 150/180/read ?",
            "200 205 0 tail ? 200/200/read ? ?",
            "200 205 ? tail 140/150/read ? ? ?",
            "200 205 0 unavailable ? ? ? ?",
        ):
            self.assertIsNone(
                client.intervening_prepare(a, read(line), same_boot_clock_error_us=0)
            )

    def test_panel(self) -> None:
        data = "200 201 0 tail 110/140/read 112/141/error ? 150/160/short"
        with patch.object(client, "_query", return_value=data) as query:
            sample = client.panel(7)
            query.assert_called_once_with(7, 4.5, False, b"PANEL", strict=True)
            self.assertEqual(
                sample["latest"]["prepare1"],
                {
                    "source_us": 112,
                    "received_us": 141,
                    "result": "error",
                },
            )
            self.assertIsNone(sample["latest"]["wake0"])
        with patch.object(
            client, "_query", return_value="200 201 1 unavailable ? ? ? ?"
        ):
            self.assertTrue(client.panel(7)["dsi_enabled"])
        for reason in (
            "boot",
            "spawn",
            "io",
            "exit124",
            "query",
            "size",
            "export",
            "duplicate",
            "identity",
            "message",
            "stamp",
            "boottime",
            "order",
            "clock",
        ):
            bounds = "? ?" if reason == "clock" else "200 201"
            with patch.object(
                client,
                "_query",
                return_value=f"{bounds} 1 unavailable ? ? ? ? {reason}",
            ):
                sample = client.panel(7)
                self.assertEqual(sample["journal"], "unavailable")
                self.assertEqual(sample.get("journal_reason"), reason)
                self.assertTrue(sample["dsi_enabled"])
        for bad in (
            "?",
            data + " message",
            "200 201 1 unavailable ? ? ? ? private",
            "200 201 1 unavailable ? ? ? ? clock",
            "? ? 1 unavailable ? ? ? ? query",
            data + " x",
            data.replace("tail", "empty"),
            data.replace("read", "short"),
            data.replace("110", "145"),
            data.replace("160", "202"),
            data.replace("201", "199"),
            data.replace("201", "?"),
            data.replace("201", str(2**64)),
            data.replace("error", "secret"),
        ):
            with (
                self.subTest(bad=bad),
                patch.object(client, "_query", return_value=bad),
                self.assertRaises(ValueError),
            ):
                client.panel(7)

    def test_tracking_clock_and_closed_vocabulary(self) -> None:
        with patch.object(
            client,
            "_query",
            return_value="101 ok limited fusion-start/8/100 adapter-off/101/101",
        ) as query:
            self.assertEqual(
                client.tracking(7)["events"]["fusion-start"]["latest"], "baseline"
            )
            query.assert_called_once_with(7, 4.5, False, b"TRACKING", strict=True)
            events = client.tracking(7, 100)["events"]
            self.assertEqual(
                events["fusion-start"],
                {
                    "source": "steamvr",
                    "first_ms": 8,
                    "last_ms": 100,
                    "latest": "previous",
                },
            )
            self.assertEqual(events["adapter-off"]["source"], "vrserver")
            self.assertEqual(events["adapter-off"]["latest"], "since_previous")
            query.return_value = "unavailable"
            self.assertIsNone(client.tracking(7)["sample_ms"])
            for bad in [
                "99 ok ok",
                "101 unknown ok",
                "101 unavailable unavailable",
                "101 ok ok pose/1/1",
                "101 ok ok imu-back/1/102",
                "101 ok ok imu-back/10/1",
                "101 ok ok imu-back/1/1 imu-back/2/2",
                "101 ok ok imu-back/01/2",
                "10000000000000 ok ok",
                "unavailable extra",
            ]:
                query.return_value = bad
                with self.assertRaises(ValueError):
                    client.tracking(7, 100)

    def test_stock_tracking(self) -> None:
        prefix = "100 completed running running running "
        good = (
            prefix
            + "initialized same advancing stationary advancing stale positive recent"
        )
        with patch.object(client, "_query", return_value=good) as query:
            result = client.stock_tracking(7, 99)
            query.assert_called_once_with(7, 4.5, False, b"STOCK", strict=True)
            self.assertEqual(result["pose_age"], "stale")
            self.assertEqual(result["confidence"], "positive")
            query.return_value = (
                prefix
                + "initialized same advancing stationary unknown unknown unknown recent"
            )
            self.assertEqual(client.stock_tracking(7, 99)["poses"], "unknown")
            query.return_value = prefix + "absent" + " unknown" * 7
            self.assertTrue(client.stock_tracking(7)["gap"])
            query.return_value = "unavailable"
            self.assertTrue(client.stock_tracking(7)["incomplete"])
            for bad in [
                good + " extra",
                good.replace("100", "99"),
                good.replace("same", "changed"),
                good.replace("stale", "absent"),
                good.replace("stale positive", "unknown unknown"),
                good.replace("advancing stale", "unknown stale"),
                good.replace("positive", "unknown"),
                good.replace("initialized", "invalid"),
                good.replace("stationary", "private"),
                good.replace("completed", "running"),
                good.removesuffix(" recent"),
            ]:
                query.return_value = bad
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    client.stock_tracking(7, 99)

    def test_tracking2_absolute_deadline(self) -> None:
        self._tracking_deadline(False)

    def test_stock_absolute_deadline(self) -> None:
        self._tracking_deadline(True)

    def _tracking_deadline(self, stock: bool) -> None:
        query = client.stock_tracking if stock else client.tracking2
        reply = (
            b"FRICO_STOCK_V1 aaaaaaaaaaaaaaaa 101 completed running running running initialized same advancing advancing advancing fresh positive recent\n"
            if stock
            else b"FRICO_TRACKING2_V1 aaaaaaaaaaaaaaaa 0 101 ok/0 ok/0\n"
        )
        for send, ready, accepted in (
            (1, 2, 4.49),
            (4.5, 4.5, 4.5),
            (1, 4.5, 4.5),
            (1, 2, 4.5),
            (1, 2, 4.51),
        ):
            with (
                self.subTest(send=send, ready=ready, accepted=accepted),
                patch.object(client, "_raw"),
                patch.object(client.secrets, "token_hex", return_value="a" * 16),
                patch.object(
                    client.time, "monotonic", side_effect=[0, 0, send, ready, accepted]
                ),
                patch.object(client, "_send") as sent,
                patch.object(
                    client.select, "select", return_value=([7], [], [])
                ) as waited,
                patch.object(
                    client.os,
                    "read",
                    return_value=reply,
                ) as received,
            ):
                if accepted < 4.5:
                    self.assertEqual(query(7)["sample_ms"], 101)
                else:
                    with self.assertRaises(TimeoutError):
                        query(7)
                sent.assert_called_once()
                if send < 4.5:
                    waited.assert_called_once_with([7], [], [], 4.5 - send)
                else:
                    waited.assert_not_called()
                self.assertEqual(received.call_count, int(ready < 4.5))

    def test_tracking_interval_bounds_and_partial_evidence(self) -> None:
        with patch.object(
            client, "_query", return_value="0 101 ok/0 unavailable"
        ) as query:
            result = client.tracking2(7)
            query.assert_called_once_with(7, 4.5, False, b"TRACKING2", strict=True)
            self.assertTrue(
                result["baseline"] and result["incomplete"] and result["gap"]
            )
            query.return_value = (
                "100 150 limited/3 ts/100 sw/110 ao/120 gap/25" + " co/125" * 24
            )
            result = client.tracking2(7, 100)
            self.assertTrue(result["start_marker"] and result["gap"] and result["ties"])
            self.assertEqual(result["camera"]["omitted"], 1)
            query.return_value = "100 150 ok/0 ok/2 fbl/101 meu/133"
            result = client.tracking2(7, 100)
            first, later = result["camera"]["events"]
            self.assertTrue(
                first["at_default_exposure_limit"] and first["at_analog_gain_limit"]
            )
            self.assertEqual(first["submission_age"], "at-least-period")
            self.assertFalse(later["at_analog_gain_limit"])
            self.assertEqual(later["submission_age"], "unknown")
            query.return_value = "0 150 ok/0 ok/0"
            self.assertTrue(client.tracking2(7, 100)["gap"])
            query.return_value = "unavailable"
            self.assertIsNone(client.tracking2(7, 100)["sample_ms"])
            for bad in [
                "100 100 ok/0 ok/0",
                "0 99 ok/0 ok/0",
                "100 110 ok/1 sw/110 ok/0",
                "100 110 ok/1 sw/99 ok/0",
                "100 110 ok/2 sw/108 so/101 ok/0",
                "100 110 ok/1 ex/101 ok/0",
                "100 110 ok/0 ok/1 ph/101",
                "100 110 ok/0 ok/1 unknown/101",
                "100 110 ok/0 ok/0 extra",
                "100 110 gap/129",
                "100 110 ok/0",
                "100 110 ok/01 sw/100 ok/0",
            ]:
                query.return_value = bad
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    client.tracking2(7, 100)

    def test_rotated_startup_and_missing_system(self) -> None:
        data = "10?? 1/0/14 28/0/1307 ? ? 0/0/8/9/10 ? 5/0/2 unavailable"
        with patch.object(client, "_query", return_value=data) as query:
            result = client.startup(7)
            query.assert_called_once_with(7, 4.5, False, b"STARTUP", strict=True)
        self.assertEqual(
            result["vrstartup_previous"],
            {
                "age_s": 28,
                "middle_skipped": False,
                "events_skipped": False,
                "events": ["vr_init_307"],
            },
        )
        self.assertEqual(result["system_probe"], "unavailable")
        self.assertEqual(result["primary_write"], False)
        self.assertIsNone(result["render_write"])
        for bad in (
            "",
            data + " extra",
            data.replace("1307", "2000"),
            data.replace("1/0/14", "1/2/14"),
            data.replace("10??", "101"),
            "unavailable unavailable extra",
        ):
            with self.assertRaises(ValueError):
                client._startup(bad)

    def test_display_reply_is_closed_and_single_shot(self) -> None:
        reply = (
            "unknown/unknown/unknown/? " * 4
            + "????????? ? ? ? ? ? ? "
            + "?/?/?/?/? " * 3
            + "unavailable "
            + "?" * 38
            + " ? ? ? ? ? ? ?/?/? ?/?/?"
        )
        with patch.object(client, "_query", return_value=reply) as query:
            report = client.display(9)
            query.assert_called_once_with(9, 30, False, b"DISPLAY", strict=True)
            self.assertEqual(report["journal"], "unavailable")
            self.assertIsNone(report["worn"])
            self.assertIsNone(report["gamescope_core"])
        fatal = (
            reply.split("unavailable")[0]
            + "boot-tail "
            + "?" * 30
            + "1"
            + "?" * 7
            + " ? ? ? 30 100 -4 ?/?/? ?/?/?"
        )
        with patch.object(client, "_query", return_value=fatal):
            report = client.display(9)
            self.assertEqual(report["last_fatal"], "end_command_buffer")
            self.assertEqual(report["vk_result"], -4)
        for bad in (
            fatal.replace("-4", "invalid"),
            reply + " extra",
            reply.replace("????????? ", "11111111 "),
            reply.replace("unavailable ", "unavailable 1"),
            reply.replace("?" * 22, "1" + "?" * 21),
            reply.replace("?/?/?/?/?", "12/0/4/1/0"),
            reply[:-5] + "123/99/1",
            reply.replace("unknown", "secret"),
        ):
            with (
                patch.object(client, "_query", return_value=bad),
                self.assertRaises(ValueError),
            ):
                client.display(9)

    def test_power_missing_stale_and_invalid(self) -> None:
        with patch.object(client, "_query", return_value="? ? ? ? ? ???") as query:
            self.assertEqual(list(client.power(0).values()), [None] * 8)
            query.return_value = "0 charging 601 ? ? 000"
            self.assertIs(client.power(0)["fan_fresh"], False)
            for invalid in (
                "101 full 0 ? ? ???",
                "1 private 1 ? ? ???",
                "? ? ? 1 ? 001",
                "? ? ? 5 65536 001",
                "? ? ? ? ? 001 extra",
            ):
                query.return_value = invalid
                with self.assertRaisesRegex(ValueError, "invalid power reply"):
                    client.power(0)

    def test_dxvk(self) -> None:
        revision = client._DXVK_REVISION
        flags = "1" * 53
        good = f"a650 {revision} {flags} 256 0 0"
        with patch.object(client, "_query", return_value=good) as query:
            sample = client.dxvk(7, strict=True)
            query.assert_called_once_with(7, 11, False, b"DXVK", strict=True)
            self.assertEqual(sample["required"]["status"], "observed")
            self.assertFalse(sample["storageBuffer8BitAccess"])
        with patch.object(
            client, "_query", return_value=f"unavailable {revision} 1{'?' * 52} ? ? ?"
        ):
            required = client.dxvk(7, strict=True)["required"]
            self.assertEqual(required["missing"], [])
            self.assertTrue(required["checks"]["loaderVulkan1.3"])
            self.assertEqual(len(required["unavailable"]), 52)
        with patch.object(
            client,
            "_query",
            return_value=f"a650 {revision} {'1' * 43}{'?' * 10} 256 ? 0",
        ):
            result = client.dxvk(7, strict=True)
            self.assertIsNone(result["VK_EXT_descriptor_heap"])
            self.assertEqual(result["required"]["status"], "unavailable")
        for bad in (
            good + " extra",
            good.replace(revision, "a" * 40),
            good.replace("a650", "other"),
            good.replace(flags, flags[1:]),
            good.replace(flags, "0" + flags[1:]),
            good.replace(flags, flags[:45] + "0" + flags[46:]),
            good.replace("256", "255"),
            good.replace("256", "4294967296"),
            good.replace("256", "0256"),
            good[:-1] + "?",
            good[:-3] + "? 0",
            f"unavailable {revision} {flags} ? ? ?",
            f"unknown ? {flags} ? ? ?",
        ):
            with patch.object(client, "_query", return_value=bad):
                self.assertEqual(client.dxvk(7)["dxvk"], "unknown")
                with self.assertRaises(ValueError):
                    client.dxvk(7, strict=True)
        host, guest = socket.socketpair()
        with (
            host,
            guest,
            patch.object(client.secrets, "token_hex", return_value="a" * 16),
        ):
            guest.sendall(b"FRICO_DXVK_V1 bbbbbbbbbbbbbbbb " + good.encode() + b"\n")
            self.assertEqual(client.dxvk(host.fileno(), 0.05)["dxvk"], "unknown")
            self.assertEqual(guest.recv(512), b"\nFRICO_OS_DXVK aaaaaaaaaaaaaaaa\n")
            with self.assertRaises(TimeoutError):
                client.dxvk(host.fileno(), 0.05, strict=True)

    def test_vkd3d(self) -> None:
        for text in (
            "a650 1111111111111 11 1",
            "a650 1111111111111 111 1 extra",
            "a650 111111111111? 111 1",
            "a650 1111111111111 1?1 1",
            "unavailable 1111111111111 111 1",
            "unknown ????????????? ??? ?",
        ):
            with patch.object(client, "_query", return_value=text):
                report = client.vkd3d(0)
                self.assertEqual(report["vkd3d"], "unknown")
                self.assertIsNone(report["descriptorBuffer"])
        with patch.object(
            client, "_query", return_value="unavailable 1???????????? ??? ?"
        ):
            report = client.vkd3d(0)
            self.assertEqual(report["vkd3d"], "unavailable")
            required = report["required"]
            assert isinstance(required, dict)
            self.assertEqual(required["missing"], [])
            self.assertEqual(len(required["unavailable"]), 12)
        host, guest = socket.socketpair()
        with (
            host,
            guest,
            patch.object(client.secrets, "token_hex", return_value="a" * 16),
        ):
            guest.sendall(b"FRICO_VKD3D_V1 bbbbbbbbbbbbbbbb a650 1111111111111 111 1\n")
            self.assertEqual(client.vkd3d(host.fileno(), 0.05)["vkd3d"], "unknown")
            self.assertEqual(guest.recv(512), b"\nFRICO_OS_VKD3D aaaaaaaaaaaaaaaa\n")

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
