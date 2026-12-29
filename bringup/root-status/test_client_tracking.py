# SPDX-License-Identifier: MIT
from collections.abc import Generator
from contextlib import contextmanager
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import tty
import unittest
from unittest.mock import patch

import client
import status_observations


@contextmanager
def wire_reply(kind: str, payload: str) -> Generator[int, None, None]:
    master, slave = os.openpty()
    try:
        tty.setraw(slave)
        token = "0123456789abcdef"
        reply = f"FRICO_{kind}_V1 {token} {payload}\n".encode("ascii")
        if os.write(master, reply) != len(reply):
            raise OSError("short fixture reply")
        with patch.object(client.secrets, "token_hex", return_value=token):
            yield slave
    finally:
        os.close(slave)
        os.close(master)


class TrackingTests(unittest.TestCase):
    def test_detailed_hold_values(self) -> None:
        payload = "100 200 ok/3 ph:250:1/120 ph:0:65535/120 ph/122 ok/0 unknown"
        with patch.object(client, "_query", return_value=payload) as query:
            result = client.tracking_detail(7, 100, False)
            query.assert_called_once_with(7, 4.5, False, b"TRACKING3", strict=True)
        self.assertTrue(result["ties"] and result["gap"])
        self.assertEqual(
            result["lifecycle"]["events"],
            [
                {
                    "event": "runaway-hold",
                    "ms": 120,
                    "speed_cm_s": 250,
                    "velocity_disagreement_cm_s": 1,
                },
                {
                    "event": "runaway-hold",
                    "ms": 120,
                    "speed_cm_s": 0,
                    "velocity_disagreement_cm_s": 65535,
                },
                {"event": "runaway-hold", "ms": 122},
            ],
        )
        for code in (
            "ph:1",
            "ph:0:1:2",
            "ph:00:2",
            "ph:1:-2",
            "ph:1.0:2",
            "ph:65536:0",
            "ph:0:65536",
            "rr:2:3",
        ):
            with self.subTest(code=code), self.assertRaises(ValueError):
                status_observations.tracking_detail(
                    f"0 10 ok/1 {code}/3 ok/0 unknown", None, False
                )
        with self.assertRaises(ValueError):
            status_observations.interval("0 10 ok/1 ph:1:2/3 ok/0", None, 24)
        with self.assertRaises(ValueError):
            status_observations.tracking_detail(
                "0 10 ok/0 ok/1 ph:1:2/3 unknown", None, False
            )

    def test_detailed_hold_frame_bound(self) -> None:
        payload = (
            "9999999969998 9999999999999 limited/127"
            + " ph:65535:65535/9999999999998" * 16
            + " limited/127"
            + " mbs/9999999999998" * 16
            + " 30000/baseline"
            + "/18446744073709551500" * 3
            + "/untracked/off/2147483647/2147483647" * 2
        )
        self.assertLessEqual(
            len(f"FRICO_TRACKING3_V1 0123456789abcdef {payload}\n"), 1024
        )
        with wire_reply("TRACKING3", payload) as fd:
            result = client.tracking_detail(fd, 9999999969998, False)
        self.assertEqual(result["lifecycle"]["omitted"], 111)
        self.assertTrue(result["gap"])

    def test_hold_wire_grammar(self) -> None:
        payload = "0 200 ok/2 ph:250:19/120 ph/121 ok/0"
        with wire_reply("TRACKING3", payload + " unknown") as fd:
            events = client.tracking_detail(fd, None, False)["lifecycle"]["events"]
        self.assertEqual(events[0]["speed_cm_s"], 250)
        self.assertEqual(events[0]["velocity_disagreement_cm_s"], 19)
        self.assertEqual(events[1], {"event": "runaway-hold", "ms": 121})
        for bad in ("ph:250", "ph:250:65536", "ph:-1:19", "ph:1:2:3"):
            with (
                self.subTest(bad=bad),
                wire_reply("TRACKING3", f"0 200 ok/1 {bad}/120 ok/0 unknown") as fd,
                self.assertRaises(ValueError),
            ):
                client.tracking_detail(fd, None, False)
        for kind in ("TRACKING", "TRACKING2", "STOCK", "STOCK2"):
            with (
                self.subTest(kind=kind),
                wire_reply(kind, payload) as fd,
                self.assertRaisesRegex(ValueError, "unexpected trial reply"),
            ):
                client._query(fd, 4.5, False, kind.encode(), strict=True)
        with wire_reply("TRACKING2", "0 200 ok/1 ph/120 ok/0") as fd:
            legacy = client.tracking2(fd)["lifecycle"]["events"]
        self.assertEqual(legacy, [{"event": "runaway-hold", "ms": 120}])

    def test_staged_client(self) -> None:
        with tempfile.TemporaryDirectory() as work:
            script = Path(work) / "client.py"
            script.write_bytes(Path(client.__file__).read_bytes())
            standalone = runpy.run_path(str(script))
            for name in (
                "status",
                "login",
                "reboot",
                "services",
                "hands",
                "steamvr",
                "turnip",
                "vkd3d",
                "audio",
                "power",
            ):
                self.assertTrue(callable(standalone[name]))
            with self.assertRaises(ImportError):
                standalone["tracking2"](-1)
            result = subprocess.run(
                [sys.executable, "-IB", script, "unused", "--display"],
                check=False,
                cwd=work,
                capture_output=True,
                timeout=5,
                text=True,
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn("status_observations.py", result.stderr)
            script.with_name("status_observations.py").write_bytes(
                Path(status_observations.__file__).read_bytes()
            )
            paired = runpy.run_path(str(script))
            with patch.dict(
                paired["tracking2"].__globals__, _query=lambda *a, **kw: "0 1 ok/0 ok/0"
            ):
                self.assertEqual(paired["tracking2"](-1)["sample_ms"], 1)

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
                status_observations._detail(bad, 100, True)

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
