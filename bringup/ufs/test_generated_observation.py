# SPDX-License-Identifier: MIT
"""Control the observation slot independently of guest startup."""

from pathlib import Path
import tempfile
import unittest

from generated_observation import HEADER, MIB, REFERENCE, Trial, decode

SIZE = (2 * MIB).to_bytes(8, "little")
HEADER_BYTES = HEADER.pack(
    b"OBS1", b"T" * 16, b"B" * 32, b"S" * 32, b"G" * 32, *range(6)
)
RAW = HEADER_BYTES + REFERENCE.pack(2 * MIB, b"R" * 32) * 4 + SIZE


class GeneratedObservation(unittest.TestCase):
    def test_fixed_encoding(self) -> None:
        self.assertEqual(len(RAW), 290)
        for raw in (
            RAW[:-1],
            RAW + b"x",
            b"x" + RAW[1:],
            RAW[:121] + b"\0" + RAW[122:],
            RAW[:-8] + bytes(8),
        ):
            with self.assertRaises(ValueError):
                decode(raw, bytes(32))

    def test_required_before_completion(self) -> None:
        digest = b"U" * 32
        prefix = [b"geometry", b"userdata", b"first", b"second", digest]
        for tail in ([b"complete"], [RAW], [RAW, RAW, b"complete"], [RAW, b"complete"]):
            with tempfile.TemporaryDirectory() as tmp:
                trial = Trial(Path(tmp))
                read = trial.reader(iter(prefix + tail).__next__)
                self.assertEqual([read() for _ in prefix], prefix)
                if tail == [RAW, b"complete"]:
                    self.assertEqual(read(), b"complete")
                    assert trial.observed
                    self.assertEqual(
                        trial.observed.measured.userdata.sha256, digest.hex()
                    )
                else:
                    with self.assertRaises((ValueError, StopIteration)):
                        read()
                    self.assertIsNone(trial.observed)
