# SPDX-License-Identifier: MIT
"""Generated private bytes only. The ARM fixture exercises real root ownership."""

import hashlib
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import mock_open, patch

HERE = Path(__file__).resolve().parent
sys.path[:0] = [
    str(HERE),
    str(HERE.parent / "tests/crash-association"),
    str(HERE.parents[1] / "full"),
]
import observe
from query_late import client, query
import receipt as r
from state_spec import StateSpec

KEY = b"k" * 32
FIRST = b"a" * 16
SECOND = b"b" * 16
RESULT = bytes([1, 37, 2, 255])


class Receipt(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / r.NAME
        r.store(self.path, KEY, FIRST, RESULT)

    def take(self, key: bytes = KEY, boot: bytes = SECOND) -> bytes:
        with (
            patch.object(r, "mount", return_value="1"),
            patch.object(r, "read", return_value=self.path.read_bytes()),
        ):
            return r.consume(self.path, key, boot)

    def test_single_use(self) -> None:
        with self.assertRaises(FileExistsError):
            r.store(self.path, KEY, SECOND, RESULT)
        self.assertEqual(self.take(), RESULT)
        self.assertFalse(self.path.exists())

    def test_guarded_state_only(self) -> None:
        mounts = (
            b"1 0 0:1 / / rw - overlay overlay rw,upperdir=/ram/upper\n"
            b"2 0 0:2 / /run rw - tmpfs tmpfs rw\n"
        )
        spec = StateSpec("1" * 32, "2" * 64, 64 << 20)
        raw = spec.encode()
        pin = hashlib.sha256(raw).hexdigest()
        for data, expected, table in (
            (raw, pin, mounts),
            (raw, "0" * 64, mounts),
            (raw, pin, mounts.replace(b"/ram/upper", b"/wrong")),
            (StateSpec(spec.identity, spec.measurement).encode(), None, mounts),
            (raw[:-2] + b"x\n", None, mounts),
        ):
            with (
                patch.object(r, "mount", side_effect=["1", "2", "1"]),
                patch.object(r, "read", return_value=data),
                patch("builtins.open", mock_open(read_data=table)),
            ):
                if (data, expected, table) == (raw, pin, mounts):
                    self.assertEqual(len(r.state("a" * 32, pin)), 32)
                else:
                    with self.assertRaises(ValueError):
                        r.state("a" * 32, expected or hashlib.sha256(data).hexdigest())

    def test_unexpected_preserved(self) -> None:
        data = self.path.read_bytes()
        for key, boot in ((KEY, FIRST), (b"x" * 32, SECOND)):
            with self.assertRaises(ValueError):
                self.take(key, boot)
            self.assertEqual(self.path.read_bytes(), data)
        invalid = data[:-36] + bytes([0, 1, 2, 255])
        for bad in (
            b"",
            data[:-1],
            data + b"x",
            data[::-1],
            invalid + hashlib.sha256(invalid).digest(),
        ):
            self.path.write_bytes(bad)
            with self.assertRaises(ValueError):
                self.take()
            self.assertEqual(self.path.read_bytes(), bad)

    def test_expiry(self) -> None:
        with (
            patch.object(r.time, "time", return_value=1),
            self.assertRaises(ValueError),
        ):
            self.take()
        self.assertTrue(self.path.exists())
        with (
            patch.object(r.time, "time", return_value=r.time.time() + r.TTL + 1),
            self.assertRaises(ValueError),
        ):
            self.take()
        self.assertFalse(self.path.exists())

    def test_unexpected_entry(self) -> None:
        other = self.path.with_name("other")
        self.path.rename(other)
        for link in (os.symlink, os.link):
            link(other, self.path)
            with self.assertRaises((ValueError, OSError)):
                r.read(self.path, 0o600, "1", 256)
            with self.assertRaises(FileExistsError):
                r.store(self.path, KEY, SECOND, RESULT)
            self.path.unlink()
            self.assertTrue(other.is_file())

    def test_labels(self) -> None:
        for bad in (
            "success unknown",
            "main-0 unknown",
            "main-256 unknown",
            "child-37 unknown",
            "main-37",
            "unknown unknown extra",
        ):
            with (
                patch.object(client, "_query", return_value=bad),
                self.assertRaises(ValueError),
            ):
                query(-1)
        for good in ("unknown unknown", "unknown stop-255", "main-37 post-21", "armed"):
            with patch.object(client, "_query", return_value=good):
                self.assertEqual(query(-1), good)

    def test_invalid_arm_never_reads_journal(self) -> None:
        for sender, stamp in ((2, 101), (1, 99), (1, 103)):
            with (
                patch.object(
                    observe, "SOCKET", str(self.path.with_name(f"socket{stamp}"))
                ),
                patch.object(observe, "RESULT", self.path.with_name("armed")),
                patch.object(
                    observe,
                    "message",
                    side_effect=[
                        (1, b"prepare"),
                        (sender, stamp.to_bytes(8, "little")),
                    ],
                ),
                patch.object(observe, "query", return_value=b"20") as run,
                patch.object(observe.os, "pidfd_open", return_value=21),
                patch.object(observe, "anchor", return_value=("a" * 32, 22)),
                patch.object(observe, "now", side_effect=[100, 102]),
                self.assertRaises(ValueError),
            ):
                observe.capture("b" * 32)
            self.assertEqual(run.call_count, 1)
            self.assertFalse(self.path.with_name("armed").exists())
