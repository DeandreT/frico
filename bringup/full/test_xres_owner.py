# SPDX-License-Identifier: MIT
"""Generated pipe and namespace controls; no X server or actors."""

import unittest
from unittest.mock import patch

import xres_owner as control


class Responses(unittest.TestCase):
    def read_number(self, *chunks: bytes) -> int:
        with (
            patch.object(control.os, "read", side_effect=chunks),
            patch.object(control.select, "select", return_value=([7], [], [])),
        ):
            return control.display_number(7)

    def test_split(self) -> None:
        self.assertEqual(self.read_number(b"1", b"2", b"\n", b""), 12)
        self.assertEqual(self.read_number(b"0\n", b""), 0)

    def test_invalid(self) -> None:
        for chunks in [
            (b"",),
            (b"4", b""),
            (b"4\n", b"5\n"),
            (b"4\n5\n",),
            (b"1" * 129,),
            (b"-1\n",),
            (b" 1\n",),
            (b"1\r\n",),
            (b"\n",),
            (b"65536\n", b""),
        ]:
            with self.subTest(chunks=chunks), self.assertRaises(RuntimeError):
                self.read_number(*chunks)

    def test_one_deadline(self) -> None:
        with (
            patch.object(control.time, "monotonic", side_effect=[0, 1, 9, 10]),
            self.assertRaisesRegex(RuntimeError, "timeout"),
        ):
            self.read_number(b"1", b"2", b"\n", b"")

    def test_no_partial_isolation(self) -> None:
        with (
            patch.object(control, "exercise") as run,
            patch.object(control, "isolation", return_value=(1, 2, 3)),
        ):
            for parent in [(1, 8, 9), (7, 2, 9), (7, 8, 3)]:
                with self.assertRaises(RuntimeError):
                    control.isolated(parent)
            run.assert_not_called()
