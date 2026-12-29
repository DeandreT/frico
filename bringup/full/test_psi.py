# SPDX-License-Identifier: MIT
"""Generated system-pressure replies only."""

from contextlib import redirect_stderr
import io
import socket
import unittest
from unittest.mock import patch

import transfer

client = transfer.client


class PressureTests(unittest.TestCase):
    def test_interface_request_is_single_shot(self) -> None:
        payload = "1 2 3 4 0 5 0 / 3 4 -5 0 ? 1 2 3 4 5 6 7"
        with patch.object(client, "_query", return_value=payload) as query:
            psi, net = client.psi2(7)
            query.assert_called_once_with(7, 0.5, False, b"PSI2", strict=True)
            assert psi and net
            self.assertNotIn("carrier", net)
            self.assertEqual(net["tx_dropped"], 7)
        for bad in (
            payload.split(" / ")[0],
            payload + " 0",
            payload[:-2],
            payload.replace("?", "2"),
            payload.replace("-5", "-0"),
            payload.replace("3 4 -5", "1 4 -5"),
            payload.replace("3 4 -5", "5 4 -5"),
            payload + "private",
            payload.replace("7", str(2**64)),
        ):
            with (
                self.subTest(bad=bad),
                patch.object(client, "_query", return_value=bad),
                self.assertRaises(ValueError),
            ):
                client.psi2(7)
        with patch.object(client, "_query", side_effect=TimeoutError) as query:
            with self.assertRaises(TimeoutError):
                client.psi2(7)
            query.assert_called_once()

    def test_interface_intervals(self) -> None:
        old = client.observations.interface_sample("100 110 0 0 1 9 8 7 6 5 4 3")
        assert old
        now = dict(old, start_us=5_000_100, end_us=5_000_120, rx_bytes=1008)
        window = transfer._interface_window
        self.assertIsNone(window(1, old, None)["delta"])
        adjacent = window(2, now, (1, old))
        self.assertEqual(adjacent["elapsed_min_us"], 4_999_990)
        self.assertEqual(adjacent["elapsed_max_us"], 5_000_020)
        self.assertEqual(adjacent["clock_step_us"], 0)
        self.assertEqual(
            adjacent["delta"],
            dict.fromkeys(client.observations.INTERFACE_TOTALS, 0) | {"rx_bytes": 1000},
        )
        for shift in (-3_000_000, 26_633_182_000_000):
            stepped = window(2, dict(now, shift_us=shift), (1, old))
            self.assertEqual(stepped["clock_step_us"], shift)
            self.assertEqual(stepped["delta"], adjacent["delta"])
        for index, row, reason in (
            (3, now, "gap"),
            (2, dict(now, end_us=10_000_101), "gap"),
            (2, dict(now, start_us=110), "clock"),
            (2, dict(now, tx_errors=1), "reset"),
            (2, dict(now, replaced=1), "reset"),
            (2, dict(now, carrier_changes=11), "carrier-change"),
            (2, dict(now, carrier=0), "carrier-change"),
        ):
            result = window(index, row, (1, old))
            self.assertEqual(result["interval"], reason)
            self.assertIsNone(result["delta"])
        del old["carrier"]
        self.assertEqual(window(2, now, (1, old))["interval"], "unknown")

    def test_status_reads_ready_reply_before_retry_after_slow_send(self) -> None:
        with (
            patch.object(client, "_raw"),
            patch.object(client.secrets, "token_hex", return_value="a" * 16),
            patch.object(client.time, "monotonic", return_value=0.0) as clock,
            patch.object(client, "_send") as sent,
            patch.object(client.select, "select", return_value=([7], [], [])),
            patch.object(
                client.os,
                "read",
                return_value=b"FRICO_OS_V1 aaaaaaaaaaaaaaaa pid1=systemd state=running\n",
            ),
        ):

            def slow_send(*_: object) -> None:
                sent.assert_called_once()
                clock.return_value = 1.1

            sent.side_effect = slow_send
            self.assertEqual(client._query(7, 3, False, strict=True), "running")
            sent.assert_called_once()

    def test_absolute_deadline(self) -> None:
        for send, ready, received, accept in (
            (0.4, 0.45, 0.49, True),
            (0.51, None, None, False),
            (0.4, 0.5, None, False),
            (0.4, 0.49, 0.51, False),
        ):
            clock = [0.0, 0.0, send, ready or send, received or send]
            with (
                self.subTest(send=send, ready=ready, received=received),
                patch.object(client, "_raw"),
                patch.object(client.secrets, "token_hex", return_value="a" * 16),
                patch.object(client.time, "monotonic", side_effect=clock),
                patch.object(client, "_send") as sent,
                patch.object(
                    client.select, "select", return_value=([7], [], [])
                ) as waited,
                patch.object(
                    client.os,
                    "read",
                    return_value=b"FRICO_PSI_V1 aaaaaaaaaaaaaaaa 1 2 3 4 0 5 0\n",
                ) as reads,
            ):
                if accept:
                    self.assertIsNotNone(client.psi(7))
                else:
                    with self.assertRaises(TimeoutError):
                        client.psi(7)
                sent.assert_called_once()
                self.assertEqual(sent.call_args.args[-1], 0.5)
                self.assertEqual(waited.call_count, int(ready is not None))
                if ready is not None:
                    self.assertAlmostEqual(waited.call_args.args[-1], 0.1)
                self.assertEqual(reads.call_count, int(received is not None))

    def test_preflight(self) -> None:
        args = ["1-3", "root.gz", "root.sha256", "--display", "--psi"]
        with (
            patch.object(transfer.root_acm, "open_root") as opened,
            redirect_stderr(io.StringIO()),
        ):
            with self.assertRaises(SystemExit):
                transfer.main(args)
            with patch.object(client, "psi", None), self.assertRaises(SystemExit):
                transfer.main([*args, "--startup"])
            with self.assertRaises(SystemExit):
                transfer.main([*args[:-1], "--startup", "--interface-progress"])
            with patch.object(client, "psi2", None), self.assertRaises(SystemExit):
                transfer.main([*args, "--startup", "--interface-progress"])
            opened.assert_not_called()

    def test_strict_transport(self) -> None:
        for header in (
            b"FRICO_PSI_V2 aaaaaaaaaaaaaaaa",
            b"FRICO_PSI_V1 bbbbbbbbbbbbbbbb",
            b"FRICO_STARTUP_V1 aaaaaaaaaaaaaaaa",
        ):
            host, peer = socket.socketpair()
            with (
                host,
                peer,
                patch.object(client.secrets, "token_hex", return_value="a" * 16),
            ):
                peer.sendall(header + b" unavailable\n")
                with self.assertRaises(ValueError):
                    client.psi(host.fileno())
                self.assertEqual(peer.recv(512), b"\nFRICO_OS_PSI aaaaaaaaaaaaaaaa\n")

    def test_schema(self) -> None:
        with patch.object(client, "_query", return_value="unavailable") as query:
            self.assertIsNone(client.psi(7))
            query.assert_called_once_with(7, 0.5, False, b"PSI", strict=True)
        for bad in (
            "",
            "unavailable 0",
            "0 1 2 3 4 5",
            "1 0 0 0 0 0 0",
            "0 1 2 3 4 5 1",
            "0 1 2 3 0 5 6",
            "0 1 -1 3 0 4 1",
            "0 1 00 0 0 0 0",
            "0 1 2 3 1 4 1 1",
            "0 1 18446744073709551616 0 0 0 0",
        ):
            with (
                patch.object(client, "_query", return_value=bad),
                self.assertRaises(ValueError),
            ):
                client.psi(7)
        maximum = " ".join([str(2**64 - 1)] * 7)
        self.assertEqual(len("FRICO_PSI_V1 " + "a" * 16 + " " + maximum), 176)
        with patch.object(client, "_query", return_value=maximum):
            self.assertIsNotNone(client.psi(7))

    def test_brackets_and_discontinuities(self) -> None:
        with patch.object(client, "_query", return_value="100 110 9 8 7 6 5"):
            old = client.psi(7)
        assert old is not None
        now = dict(old, start_us=5000100, end_us=5000150, cpu_some=20)
        previous = (5, old)
        self.assertIsNone(transfer._psi_window(5, old, None)["delta_us"])
        result = transfer._psi_window(6, now, previous)
        self.assertEqual(result["elapsed_min_us"], 4999990)
        self.assertEqual(result["elapsed_max_us"], 5000050)
        self.assertEqual(
            result["delta_us"], dict.fromkeys(client.PSI_TOTALS, 0) | {"cpu_some": 11}
        )
        for index, sample, reason in (
            (7, now, "gap"),
            (6, dict(now, start_us=10_000_200, end_us=10_000_205), "gap"),
            (6, dict(now, start_us=110), "clock"),
            (6, dict(now, io_full=0), "reset"),
        ):
            result = transfer._psi_window(index, sample, previous)
            self.assertEqual(result["interval"], reason)
            self.assertIsNone(result["delta_us"])
