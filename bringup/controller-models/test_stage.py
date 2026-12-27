# SPDX-License-Identifier: MIT
"""Synthetic block-transfer checks; no controller calibration data."""

from contextlib import redirect_stderr
import hashlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from stage import SYSTEMS, build_parser, reconstruct, verify_system


class BuildTests(unittest.TestCase):
    def test_selector_and_legacy_default(self) -> None:
        args = ["--ota", "stock.zip", "--phoenix", "src", "--output", "/private/out"]
        parse_args = build_parser().parse_args
        self.assertEqual(parse_args(args).expected_component_set, "b10113")
        for build in ("b10102", "b10113"):
            selected = parse_args([*args, "--expected-component-set", build])
            self.assertEqual(selected.expected_component_set, build)
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
            parse_args([*args, "--expected-component-set", "unknown"])
        self.assertEqual(error.exception.code, 2)

    def test_selected_size_and_digest_are_both_required(self) -> None:
        pins = {
            "b10102": (3, hashlib.sha256(b"one").hexdigest()),
            "b10113": (3, hashlib.sha256(b"two").hexdigest()),
        }
        with tempfile.TemporaryDirectory() as tmp, patch.dict(SYSTEMS, pins):
            image = Path(tmp) / "system.img"
            image.write_bytes(b"one")
            verify_system(image, "b10102")
            with self.assertRaisesRegex(ValueError, "b10113"):
                verify_system(image, "b10113")
            image.write_bytes(b"two")
            verify_system(image, "b10113")
            with self.assertRaisesRegex(ValueError, "b10102"):
                verify_system(image, "b10102")
            SYSTEMS["b10113"] = (4, pins["b10113"][1])
            with self.assertRaisesRegex(ValueError, "b10113"):
                verify_system(image, "b10113")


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
