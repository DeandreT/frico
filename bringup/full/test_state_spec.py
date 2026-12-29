# SPDX-License-Identifier: MIT
from pathlib import Path
import unittest

from state_spec import GUARD_SHA256, parse


class SpecTests(unittest.TestCase):
    def test_shared_vectors(self) -> None:
        for line in (
            Path(__file__).with_name("state_spec.vectors").read_text().splitlines()
        ):
            expected, data = line.split(" ", 1)
            raw = (
                data.format(id="a" * 32, root="b" * 64, guard=GUARD_SHA256)
                .encode()
                .decode("unicode_escape")
                .encode()
            )
            with self.subTest(line=line):
                if expected == "bad":
                    with self.assertRaises(ValueError):
                        parse(raw)
                else:
                    state = parse(raw)
                    self.assertEqual(state.prefix or 0, int(expected))
                    if state.prefix:
                        self.assertEqual(state.encode(), raw)
