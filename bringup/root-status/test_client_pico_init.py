# SPDX-License-Identifier: MIT
"""Generated dashboard evidence and strict request framing."""

import socket
import unittest
from unittest.mock import patch

import client

OPEN = "complete ready valid/8/1 ok empty/1/0 ok selected/3 ? opened"


class PicoInitTests(unittest.TestCase):
    def test_attempt(self) -> None:
        decode = client.observations.pico_init
        row = decode(OPEN)
        self.assertEqual(row["scope"], "boot-tail")
        self.assertEqual(
            row["instance_list"], {"state": "valid", "bytes": 8, "tokens": 1}
        )
        self.assertEqual(
            row["device_list"], {"state": "empty", "bytes": 1, "tokens": 0}
        )
        self.assertEqual(row["end"], "opened")
        row = decode("partial ready bad-token/8/0 ok ? ? ? ? ?")
        self.assertEqual(
            row["instance_list"], {"state": "bad-token", "bytes": 8, "tokens": None}
        )
        self.assertIsNone(row["end"])
        for line in (
            "complete ? ? ? ? ? ? ? init-failed",
            "complete unavailable ? ? ? ? ? ? open-failed",
            "complete ready ? ? ? ? ? loader-failed open-failed",
            "complete ready empty/1/0 ok ? ? ? graphics-absent open-failed",
            "complete ready absent/0/0 ? ? ? ? ? open-failed",
            "partial ready ? ? ? ? ? unavailable opened",
            "partial ready valid/8/1 ok empty/1/0 ok ? ? opened",
            "complete ready empty/1/0 ok empty/1/0 failed unknown/1 ? open-failed",
            "partial ready empty/1/0 ok empty/1/0 unsupported ? ? ?",
        ):
            self.assertEqual(
                decode(line)["end"], None if line.endswith(" ?") else line.split()[-1]
            )
        for state in ("missing", "unavailable", "ambiguous", "malformed"):
            self.assertEqual(decode(state)["coverage"], state)
            self.assertIsNone(decode(state)["end"])

    def test_malformed(self) -> None:
        for text in (
            OPEN + " private",
            "unknown",
            "complete ? ? ? ? ? ? ? opened",
            OPEN.replace("valid/8/1", "valid/08/1"),
            OPEN.replace("valid/8/1", "valid/6/1"),
            OPEN.replace("valid/8/1", "bad-length/8/0"),
            OPEN.replace("empty/1/0", "absent/0/0"),
            OPEN.replace("selected/3", "other/1"),
            OPEN.replace("selected/3", "unknown/0"),
            OPEN.replace("selected/3", "unknown/4294967296"),
            OPEN.replace("opened", "?"),
            OPEN.replace("ready", "unavailable"),
            OPEN.replace("complete", "partial"),
            OPEN.replace("ok", "unsupported"),
            OPEN.replace("opened", "init-failed"),
        ):
            with self.subTest(text=text), self.assertRaises(ValueError):
                client.observations.pico_init(text)

    def test_single_request(self) -> None:
        with patch.object(client, "_query", return_value=OPEN) as query:
            self.assertEqual(client.pico_init(5)["output"], "selected")
            query.assert_called_once_with(5, 8, False, b"PICOINIT", strict=True)
        with (
            patch.object(client, "HAS_OBSERVATIONS", False),
            patch.object(client, "_query") as query,
        ):
            with self.assertRaises(ImportError):
                client.pico_init(5)
            query.assert_not_called()

    def test_wire(self) -> None:
        reply = b"FRICO_PICOINIT_V1 aaaaaaaaaaaaaaaa missing\n"
        for data in (
            reply,
            reply.replace(b"a" * 16, b"b" * 16),
            reply + b"x",
            reply.replace(b"missing", b"private"),
        ):
            host, peer = socket.socketpair()
            with (
                host,
                peer,
                patch.object(client.secrets, "token_hex", return_value="a" * 16),
            ):
                peer.sendall(data)
                if data == reply:
                    self.assertEqual(
                        client.pico_init(host.fileno())["coverage"], "missing"
                    )
                else:
                    with self.assertRaises(ValueError):
                        client.pico_init(host.fileno())
                self.assertEqual(
                    peer.recv(512), b"\nFRICO_OS_PICOINIT aaaaaaaaaaaaaaaa\n"
                )

    def test_absolute_deadline(self) -> None:
        host, peer = socket.socketpair()
        with (
            host,
            peer,
            patch.object(client.secrets, "token_hex", return_value="a" * 16),
            patch.object(client.time, "monotonic", side_effect=[0, 0, 0, 0, 0, 8]),
        ):
            peer.sendall(b"FRICO_PICOINIT_V1 aaaaaaaaaaaaaaaa missing\n")
            with self.assertRaises(TimeoutError):
                client.pico_init(host.fileno())
