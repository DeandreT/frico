# SPDX-License-Identifier: MIT
"""Focused archive verification tests using the trusted Rust pairing."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
try:
    from _guest_graphics import inputs
finally:
    sys.path.pop(0)


@dataclass(frozen=True)
class Pin:
    filename: str
    expected_size: int
    sha256: str
    url: str = "https://example.invalid/test-only"


class OfflineInputsTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def archive(self, name: str, data: bytes) -> Pin:
        path = self.root / name
        path.write_bytes(data)
        return Pin(name, len(data), hashlib.sha256(data).hexdigest())

    def test_two_pins_and_total_cap(self) -> None:
        first = self.archive("first.pkg.tar.zst", b"first synthetic archive")
        second = self.archive("second.pkg.tar.zst", b"second synthetic archive")
        total = first.expected_size + second.expected_size
        self.assertEqual(
            inputs.verify_offline_inputs(self.root, [first, second]), total
        )
        with (
            patch.object(inputs, "MAX_COMPRESSED_BYTES", total - 1),
            self.assertRaisesRegex(RuntimeError, "Verified input total"),
        ):
            inputs.verify_offline_inputs(self.root, [first, second])

    def test_wrong_digest_wins_over_a_later_missing_pin(self) -> None:
        actual = self.archive("wrong.pkg.tar.zst", b"synthetic archive")
        wrong = Pin(actual.filename, actual.expected_size, "0" * 64)
        with self.assertRaises(RuntimeError) as refusal:
            inputs.verify_offline_inputs(
                self.root, [wrong, Pin("later.pkg.tar.zst", 1, "0" * 64)]
            )
        self.assertEqual(
            str(refusal.exception),
            f"SHA-256 mismatch for {actual.filename}: got {actual.sha256}, expected {wrong.sha256}",
        )

    def test_missing_pin_after_valid_archive(self) -> None:
        first = self.archive("first.pkg.tar.zst", b"synthetic archive")
        missing = Pin("missing.pkg.tar.zst", 1, "0" * 64)
        with self.assertRaisesRegex(
            RuntimeError,
            f"Missing required pinned archive.*{re.escape(missing.filename)}",
        ):
            inputs.verify_offline_inputs(self.root, [first, missing])

    def test_short_and_long_archives_refuse_before_the_engine(self) -> None:
        actual = self.archive("size.pkg.tar.zst", b"synthetic archive")
        with patch.dict(os.environ, {"FRICO_RS_BIN": str(self.root / "frico-rs")}):
            for size in (actual.expected_size - 1, actual.expected_size + 1):
                with (
                    self.subTest(size=size),
                    self.assertRaisesRegex(
                        RuntimeError,
                        f"Size mismatch for {re.escape(actual.filename)}: got {actual.expected_size}, expected {size}",
                    ),
                ):
                    inputs.verify_offline_inputs(
                        self.root, [Pin(actual.filename, size, actual.sha256)]
                    )

    def test_symlink_and_fifo_refuse_before_the_engine(self) -> None:
        actual = self.archive("original.pkg.tar.zst", b"synthetic archive")
        leaf = self.root / "link.pkg.tar.zst"
        leaf.symlink_to(actual.filename)
        fifo = self.root / "fifo.pkg.tar.zst"
        os.mkfifo(fifo)
        directory = self.root / "dir-link"
        directory.symlink_to(".", target_is_directory=True)
        with patch.dict(os.environ, {"FRICO_RS_BIN": str(self.root / "frico-rs")}):
            with self.assertRaisesRegex(RuntimeError, "Refusing symlinked input file:"):
                inputs.verify_offline_inputs(
                    self.root, [Pin(leaf.name, actual.expected_size, actual.sha256)]
                )
            with self.assertRaisesRegex(
                RuntimeError, "Input path is not a regular file:"
            ):
                inputs.verify_offline_inputs(
                    self.root, [Pin(fifo.name, actual.expected_size, actual.sha256)]
                )
            with self.assertRaisesRegex(
                RuntimeError, "Refusing symlink in --inputs-dir:"
            ):
                inputs.verify_offline_inputs(directory, [actual])

    def test_valid_input_fails_closed_without_the_trusted_engine(self) -> None:
        pin = self.archive("valid.pkg.tar.zst", b"synthetic archive")
        with (
            patch.dict(os.environ, {"FRICO_RS_BIN": str(self.root / "frico-rs")}),
            self.assertRaisesRegex(
                RuntimeError, "The offline Rust artifact engine is unavailable"
            ),
        ):
            inputs.verify_offline_inputs(self.root, [pin])
