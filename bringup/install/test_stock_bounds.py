# SPDX-License-Identifier: MIT
"""Generated, detached observations only. No recovery decision or write path.

Run with PYTHONPATH=bringup/install:bringup/full python3 -B -m unittest test_stock_bounds.
The nearest original-only bytes outside the changed runs bound the cuts.
An original-only byte between runs contradicts a single fresh interval.
A possible start of zero admits a staging prefix; a positive minimum
requires an original prefix. Neither observation establishes write order,
authorization or a receipt. Pins check snapshot identity, never cut offsets;
an internally consistent replay of all three files and pins is indistinguishable.
"""

from contextlib import ExitStack
from dataclasses import dataclass
from hashlib import sha256
import os
from pathlib import Path
import stat
import tempfile
import unittest

from installer import BLOCK
from state_spec import GUARD

SECTOR = 512
CHUNK = 4 * len(GUARD)  # scaled; retain a real guard and multiple sectors
P = 3 * CHUNK
TOTAL = P + 2 * SECTOR
Span = tuple[int, int]


@dataclass(frozen=True)
class Evidence:
    # Half-open runs differing from original. Equal bytes never join runs.
    changed: tuple[Span, ...]
    # Inclusive possible offsets for original[:start] + fresh[start:end]
    # + original[end:]. Without changes, both cuts must share one equal
    # window (possibly an empty interval at any offset).
    cuts: tuple[Span, Span] | None
    equal: tuple[Span, ...]


def extend(runs: list[Span], i: int) -> None:
    if runs and runs[-1][1] == i:
        runs[-1] = runs[-1][0], i + 1
    else:
        runs.append((i, i + 1))


def compare(root: Path, pins: tuple[bytes, ...]) -> Evidence:
    """Fixed tiny fixture bounds both the scan and worst-case run storage."""
    paths = [root / name for name in ("original", "observed", "fresh")]
    changed: list[Span] = []
    equal: list[Span] = []
    left, right = 0, P
    invalid = False
    with ExitStack() as stack:
        files = [
            stack.enter_context(
                os.fdopen(
                    os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
                )
            )
            for path in paths
        ]
        before = [os.fstat(f.fileno()) for f in files]
        if any(
            not stat.S_ISREG(s.st_mode) or s.st_size != size
            for s, size in zip(before, (TOTAL, TOTAL, P), strict=True)
        ):
            raise ValueError("fixture extent")
        hashes = [sha256() for _ in files]
        for base in range(0, TOTAL, SECTOR):
            blocks = []
            for f, digest, info in zip(files, hashes, before, strict=True):
                if base < info.st_size:
                    data = f.read(SECTOR)
                    if len(data) != SECTOR:
                        raise ValueError("short observation")
                    digest.update(data)
                    blocks.append(data)
            original, observed = blocks[:2]
            if base >= P:
                invalid |= observed != original
                continue
            for j, (old, seen, new) in enumerate(zip(*blocks, strict=True)):
                i = base + j
                if old == new:
                    extend(equal, i)
                    invalid |= seen != old
                elif seen == old:
                    if not changed:
                        left = i + 1
                    elif right == P:
                        right = i
                elif seen == new:
                    invalid |= right != P  # original-only hole
                    extend(changed, i)
                else:
                    invalid = True
        if tuple(h.digest() for h in hashes) != pins:
            raise ValueError("stale fixture")
        for path, s in zip(paths, before, strict=True):
            after = path.lstat()
            if not os.path.samestat(s, after) or s.st_ctime_ns != after.st_ctime_ns:
                raise ValueError("changed fixture")
    if invalid:
        raise ValueError("incompatible bytes")
    cuts = ((left, changed[0][0]), (changed[-1][1], right)) if changed else None
    return Evidence(tuple(changed), cuts, tuple(equal))


class StockBounds(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.old = b"O" * P + b"T" * (TOTAL - P)
        self.new = b"N" * (P - len(GUARD)) + GUARD

    def prepare(self, seen: bytes) -> tuple[bytes, ...]:
        inputs = {"original": self.old, "observed": seen, "fresh": self.new}
        for name, data in inputs.items():
            (self.root / name).write_bytes(data)
        return tuple(sha256(data).digest() for data in inputs.values())

    def observe(self, start: int, end: int) -> Evidence:
        seen = self.old[:start] + self.new[start:end] + self.old[end:]
        return compare(self.root, self.prepare(seen))

    def test_late_stage_and_return(self) -> None:
        for end in (P - CHUNK, P - CHUNK + 37, P - len(GUARD), P - SECTOR, P - 1, P):
            for start in (0, SECTOR + 3, end - 1):
                with self.subTest(start=start, end=end):
                    self.assertEqual(
                        self.observe(start, end),
                        Evidence(((start, end),), ((start, start), (end, end)), ()),
                    )
        self.assertEqual(self.observe(0, 0), Evidence((), None, ()))

    def test_equal_windows(self) -> None:
        data = bytearray(self.new)
        windows = ((0, 5), (510, 515), (999, 1100))
        for a, b in windows:
            data[a:b] = self.old[a:b]
        self.new = bytes(data)
        result = Evidence(((5, 510), (515, 999)), ((0, 5), (999, 1100)), windows)
        self.assertEqual(self.observe(0, 999), result)
        self.assertEqual(self.observe(5, 1100), result)
        self.assertEqual(self.observe(511, 514), Evidence((), None, windows))
        self.old = self.new + self.old[P:]
        self.assertEqual(self.observe(0, P), Evidence((), None, ((0, P),)))
        with self.assertRaisesRegex(ValueError, "incompatible"):
            compare(self.root, self.prepare(b"?" + self.old[1:]))

    def test_incompatible(self) -> None:
        for offset, value in (
            (SECTOR, b"O" * SECTOR),
            (P - 2, b"O"),
            (P - 1, b"?"),
            (CHUNK, b"?" * SECTOR),
            (P, b"N"),
            (TOTAL - 1, b"?"),
        ):
            seen = bytearray(self.new + self.old[P:])
            seen[offset : offset + len(value)] = value
            with (
                self.subTest(offset=offset),
                self.assertRaisesRegex(ValueError, "incompatible"),
            ):
                compare(self.root, self.prepare(bytes(seen)))

    def test_stale(self) -> None:
        for name in ("original", "observed", "fresh"):
            pins = self.prepare(self.old)
            path = self.root / name
            data = path.read_bytes()
            path.write_bytes(b"N" + data[1:] if name != "fresh" else b"O" + data[1:])
            with self.assertRaisesRegex(ValueError, "stale"):
                compare(self.root, pins)
            path.write_bytes(data[:-1])
            with self.assertRaisesRegex(ValueError, "extent"):
                compare(self.root, pins)

    def test_physical_offsets_arithmetic_only(self) -> None:
        prefix = 106 << 30
        self.assertEqual(prefix - BLOCK, 113_812_439_040)
        self.assertEqual(prefix - len(GUARD), 113_816_629_248)
        self.assertEqual(113_885_650_944 - prefix, 69_017_600)
