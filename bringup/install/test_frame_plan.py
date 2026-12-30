# SPDX-License-Identifier: MIT
"""Generated verifier-output vectors only. No installation or receipt issuance."""

from dataclasses import replace
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from backup_receive import REFERENCE
import frame_plan as host
import frame_wire as fw
from installer import BLOCK, HEADER, sha
from preserve import CAPACITY
from restore import installation
from state_spec import StateSpec
from storage import verity_digest

GEOMETRY = (
    f"sda 1 8 {CAPACITY // 512} userdata\nsdb 1 8 8 recovery\n"
    "sdc 1 8 8 dtbo\nsdd 1 8 8 vbmeta\nsde 1 8 16 boot\nsdf 1 8 8 other\n"
).encode()
LINKS = tuple(
    zip(("sda", "sdb", "sdc", "sdd", "sde", "sdf"), (4, 0, 3, 5, 1, 2), strict=True)
)
PREFIX = b"P" * 4096
FULL = PREFIX + b"S" * 4096
REFS = b"".join(
    REFERENCE.pack(len(data), sha(data))
    for data in (FULL, b"R" * 4096, b"T" * 4096, b"V" * 4096)
)
SOURCE = sha(b"generated selection")


class Planning(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.root = self.directory / "previous"
        self.root.write_bytes(b"O" * 4096)
        self.state = StateSpec(
            bytes(range(16)).hex(), verity_digest(self.root), 106 << 30
        )
        self.path = self.directory / "selection"
        self.path.write_bytes(b"F" * 4096)
        self.expected = fw.Expected(
            4096, sha(b"F" * 4096), bytes.fromhex(verity_digest(self.path))
        )

    def predecessor(self, suffix: bool) -> host.Predecessor:
        # Model the two plan digests with arbitrary bytes, never a boot image.
        raw = installation(
            FULL if suffix else PREFIX, GEOMETRY, bytes(range(16)), self.state.encode()
        )
        return host.Predecessor(
            sha(GEOMETRY).hex(),
            sha(b"generated capture").hex(),
            sha(self.state.encode()).hex(),
            sha(raw).hex(),
            sha(self.root.read_bytes()).hex(),
            LINKS,
            suffix,
        )

    def test_missing_pair(self) -> None:
        with self.assertRaises(FileNotFoundError):
            host.prepare(
                self.path,
                host.Candidate(SOURCE, self.expected),
                images=self.directory / "images",
                media=self.directory,
                frame=self.root,
                pins=self.predecessor(False),
            )

    def test_candidate(self) -> None:
        self.assertEqual(
            host._candidate(self.path, self.expected), [self.expected.sha256]
        )
        for value in (
            replace(self.expected, size=8192),
            replace(self.expected, size=fw.LARGE + 4096),
            replace(self.expected, sha256=sha(b"wrong")),
            replace(self.expected, measurement=sha(b"wrong")),
            replace(self.expected, measurement=b""),
            replace(self.expected, sha256=bytes(32)),
        ):
            with self.assertRaises(ValueError):
                host._candidate(self.path, value)
        for data in (b"F" * 4095, b"F" * 4097, b"X" * 4096):
            self.path.write_bytes(data)
            with self.assertRaises(ValueError):
                host._candidate(self.path, self.expected)
        self.path.unlink()
        self.path.symlink_to(self.root)
        with self.assertRaises(ValueError):
            host._candidate(self.path, self.expected)

    def test_mixed_pages_and_short_hole(self) -> None:
        data = bytes(4096) + b"M" * (BLOCK - 4096) + bytes(4096)
        self.path.write_bytes(data)
        expected = fw.Expected(
            len(data), sha(data), bytes.fromhex(verity_digest(self.path))
        )
        self.assertEqual(
            host._candidate(self.path, expected), [sha(data[:BLOCK]), bytes(32)]
        )

    def test_context(self) -> None:
        pins = self.predecessor(False)
        paired = (GEOMETRY, REFS, self.state)
        for wrong in (
            replace(pins, geometry=sha(b"wrong").hex()),
            replace(pins, spec=sha(b"wrong").hex()),
            replace(pins, final=""),
            replace(pins, links=LINKS[::-1]),
            replace(pins, links=LINKS[:-1]),
            replace(pins, links=LINKS[:-1] + (("sdf", 4),)),
            replace(pins, links=LINKS[:-1] + (("sdf", 6),)),
            replace(pins, root=self.state.measurement),
        ):
            with self.assertRaises(ValueError):
                host._binding(wrong, *paired)
        for wrong_refs in (
            REFS[:-1],
            REFS + b"x",
            bytes(8) + REFS[8:],
            REFS[:8] + bytes(32) + REFS[40:],
        ):
            with self.assertRaises(ValueError):
                host._binding(pins, GEOMETRY, wrong_refs, self.state)
        with self.assertRaises(ValueError):
            host._plan(
                self.path, host.Candidate(b"", self.expected), self.root, pins, paired
            )
        with self.assertRaisesRegex(ValueError, "wrong installed root"):
            host._plan(
                self.path,
                host.Candidate(SOURCE, self.expected),
                self.root,
                replace(pins, root=self.expected.sha256.hex()),
                paired,
            )

    def check_rust(self, raw: bytes, mode: str, success: bool = True) -> None:
        result = subprocess.run(
            [os.environ["FRAME_WIRE_EXAMPLE"], "plan-" + mode],
            input=raw,
            capture_output=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(result.returncode, 0 if success else 1, result.stderr)

    def generated_plan(self, size: int, suffix: bool) -> bytes:
        with self.path.open("w+b") as f:
            old = fw._fill(f, size, False)
        end = HEADER.size + 32 * ((size + BLOCK - 1) // BLOCK)
        candidate = host.Candidate(
            SOURCE, fw.Expected(size, old[end : end + 32], old[end + 32 : end + 64])
        )
        raw = host._plan(
            self.path,
            candidate,
            self.root,
            self.predecessor(suffix),
            (GEOMETRY, REFS, self.state),
        )
        self.assertEqual(raw[65 : end + 64], old[65 : end + 64])
        return raw

    @unittest.skipUnless(os.environ.get("FRAME_WIRE_EXAMPLE"), "native parser required")
    def test_parser(self) -> None:
        prefix = self.generated_plan(fw.SMALL, False)
        suffix = self.generated_plan(fw.SMALL, True)
        self.check_rust(prefix, "prefix")
        self.check_rust(suffix, "suffix")
        self.check_rust(prefix, "suffix", False)
        start = 65 + 4 * 32 + 64
        self.assertNotEqual(
            prefix[start + 64 : start + 96], suffix[start + 64 : start + 96]
        )
        self.assertEqual(prefix[start + 96 : start + 128], sha(FULL))
        self.assertEqual(suffix[start + 96 : start + 128], sha(FULL))
        for bad in (
            prefix[:-1],
            prefix + b"x",
            suffix[: start + 64]
            + prefix[start + 64 : start + 96]
            + suffix[start + 96 :],
        ):
            self.check_rust(
                bad, "suffix" if len(bad) == len(suffix) else "prefix", False
            )
        for pos in [
            9,
            17,
            49,
            65,
            start - 64,
            start - 32,
            *range(start, start + 224, 32),
            start + 224,
            start + 232,
            start + 238,
            start + 239,
        ]:
            changed = bytearray(prefix)
            changed[pos] ^= 1
            self.check_rust(bytes(changed), "prefix", False)

    @unittest.skipUnless(os.environ.get("FRAME_WIRE_EXAMPLE"), "native parser required")
    def test_full_extent(self) -> None:
        raw = self.generated_plan(fw.LARGE, True)
        self.check_rust(raw, "large")
        self.check_rust(
            raw[:9] + (2 << 30).to_bytes(8, "little") + raw[17:], "large", False
        )
