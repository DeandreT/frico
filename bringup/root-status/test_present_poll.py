# SPDX-License-Identifier: MIT
"""PRESENT2 request and closed claim grammar."""

import socket
import unittest
from unittest.mock import patch

import client

decode = client.observations.present_poll
EMPTY = "?/?/?/?/?/?"
FIRST = "observed/time/wait-zero/" + EMPTY
MIXED = "observed/unknown/wait-returned-counter-read-switch-policy-equal-poll-rt-other/10/50/?/10/50/90"
REPLY = b"FRICO_PRESENT2_V1 aaaaaaaaaaaaaaaa missing unstable\n"


class PollTests(unittest.TestCase):
    def test_claims(self) -> None:
        claims = decode(FIRST + " " + MIXED)
        self.assertEqual(claims["order"], "claim-only")
        self.assertEqual(claims["first"]["first_wait"], "entered")
        self.assertEqual(claims["first"]["budget"], "time")
        other = claims["replacement"]
        self.assertEqual(other["first_wait"], "ok")
        self.assertEqual(other["first_counter"], "returned")
        self.assertEqual(other["equal"], {"other_ms": 10, "rt_ms": 50})
        self.assertEqual(other["poll"], {"other_ms": None, "rt_ms": 10})
        self.assertEqual(other["mixed"], {"other_ms": 50, "rt_ms": 90})
        for state in (
            "lost",
            "overlap",
            "unknown",
            "unknown/time",
            "unknown/unknown",
            "unstable",
            "invalid",
            "missing",
        ):
            item = decode(state + " missing")["first"]
            self.assertIsNone(item["first_wait"])
            self.assertIsNone(item["poll"])
            self.assertEqual(item["flags"], [])
        for result in ("timeout", "error"):
            slot = decode(
                f"observed/waits/wait-returned-{result}-interrupted-cpu10/{EMPTY} missing"
            )
            self.assertEqual(slot["first"]["first_wait"], result)

    def test_bad_claims(self) -> None:
        for flags in (
            "",
            "private",
            "wait-wait",
            "returned-wait",
            "wait-error",
            "wait-counter",
            "wait-returned-zero-timeout",
            "wait-returned-error-timeout",
            "wait-returned-cpu50",
            "read",
            "counter-broken",
            "counter-read-equal",
            "counter-read-policy-equal-other",
            "poll-other",
            "switch",
            "rt",
            "wait-returned-poll",
        ):
            with self.subTest(flags=flags), self.assertRaises(ValueError):
                decode(f"missing observed/time/{flags}/{EMPTY}")
        for text in (
            MIXED + " missing extra",
            "missing",
            "missing  missing",
            "lost/time missing",
            "unknown/waits missing",
            "observed/unknown/none/base/unknown missing",
            FIRST.replace("time", "waits") + " missing",
            FIRST[:-1] + "10 missing",
            MIXED.replace("/90", "/91") + " missing",
            MIXED.replace("-rt", "") + " missing",
            MIXED.replace("-poll", "") + " missing",
            MIXED + "/? missing",
        ):
            with self.subTest(text=text), self.assertRaises(ValueError):
                decode(text)

    def test_strict_wire(self) -> None:
        for reply in (
            REPLY,
            REPLY.replace(b"a" * 16, b"b" * 16),
            REPLY.replace(b"PRESENT2", b"PRESENT"),
            REPLY + b"x",
            REPLY.replace(b"missing", b"x" * 1024),
            REPLY.replace(b"unstable", b"private"),
        ):
            a, b = socket.socketpair()
            with a, b, patch.object(client.secrets, "token_hex", return_value="a" * 16):
                b.sendall(reply)
                if reply == REPLY:
                    self.assertEqual(
                        client.present_poll(a.fileno())["replacement"]["state"],
                        "unstable",
                    )
                else:
                    with self.assertRaises(ValueError):
                        client.present_poll(a.fileno())
                self.assertEqual(b.recv(512), b"\nFRICO_OS_PRESENT2 aaaaaaaaaaaaaaaa\n")

    def test_absolute_deadline(self) -> None:
        a, b = socket.socketpair()
        with (
            a,
            b,
            patch.object(client.secrets, "token_hex", return_value="a" * 16),
            patch.object(client.time, "monotonic", side_effect=[0, 0, 0, 0, 0, 1]),
        ):
            b.sendall(REPLY)
            with self.assertRaises(TimeoutError):
                client.present_poll(a.fileno())
        with (
            patch.object(client, "HAS_OBSERVATIONS", False),
            patch.object(client, "_query") as query,
        ):
            with self.assertRaises(ImportError):
                client.present_poll(-1)
            query.assert_not_called()
