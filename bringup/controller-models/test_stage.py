# SPDX-License-Identifier: MIT
"""Synthetic block-transfer checks; no controller calibration data."""

import io
import unittest

from stage import reconstruct


class TransferTests(unittest.TestCase):
    def test_scattered_new_and_sparse_blocks(self) -> None:
        plan = b"4\n3\n0\n0\nerase 2,3,4\nnew 4,2,3,0,1\nzero 2,1,2\n"
        a, b, zero = b"a" * 4096, b"b" * 4096, bytes(4096)
        image = io.BytesIO()
        reconstruct(plan, io.BytesIO(a + b), image, 4 * 4096)
        self.assertEqual(image.getvalue().ljust(4 * 4096, b"\0"), b + zero + a + zero)

    def test_invalid_transfer(self) -> None:
        for command in (b"move 2,0,1", b"new 2,0,2", b"new 3,0,1", b"new 2,-1,0"):
            with self.subTest(command=command), self.assertRaises(ValueError):
                reconstruct(
                    b"4\n1\n0\n0\n" + command,
                    io.BytesIO(bytes(4096)),
                    io.BytesIO(),
                    4096,
                )

    def test_stream_must_match_plan(self) -> None:
        for length in (4095, 4097):
            with self.subTest(length=length), self.assertRaises(ValueError):
                reconstruct(
                    b"4\n1\n0\n0\nnew 2,0,1",
                    io.BytesIO(bytes(length)),
                    io.BytesIO(),
                    4096,
                )
