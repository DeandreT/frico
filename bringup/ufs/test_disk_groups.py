# SPDX-License-Identifier: MIT
"""Generated historical geometry has no LUN map. Never infer one from names."""

from collections import Counter
from hashlib import sha256
from pathlib import Path
import tempfile
import unittest

import backup_receive as host
import continuity
import preserve
import test_continuity as fixture
import verify_backup

GROUPS = Path(__file__).parent / "tests/groups"
ORIGINAL = (GROUPS / "original.txt").read_bytes()
CURRENT = (GROUPS / "current.txt").read_bytes()
PLAN = bytes(range(16)) + b"".join(
    host.REFERENCE.pack(len(data), sha256(data).digest())
    for data in fixture.REFS.values()
)


def groups(raw: bytes) -> Counter[tuple[bytes, ...]]:
    host.validate(raw, PLAN)
    by_disk: dict[bytes, list[bytes]] = {}
    for line in raw.splitlines(keepends=True):
        disk, row = line.split(b" ", 1)
        if row.endswith(b" userdata\n") and int(row.split()[1]) % 8:
            raise ValueError("unaligned userdata")
        by_disk.setdefault(disk, []).append(row)
    return Counter(tuple(rows) for rows in by_disk.values())


def observation(geometry: bytes) -> bytes:
    return (
        host.HEADER.pack(
            b"CAP1", PLAN[:16], sha256(geometry).digest(), 2, 5, 0, 4, 1, 3
        )
        + PLAN[16:]
        + preserve.CAPACITY.to_bytes(8, "little")
    )


class DiskGroups(unittest.TestCase):
    def test_only_whole_groups(self) -> None:
        self.assertNotEqual(ORIGINAL, CURRENT)
        original = groups(ORIGINAL)
        self.assertEqual(original, groups(CURRENT))
        self.assertEqual(original[(b"1 2048 8 other\n",)], 2)
        # Moving one partition to a different group preserves the flat row bag.
        regrouped = CURRENT.replace(b"sde 2 2064 8 recovery\n", b"").replace(
            b"sdb 1", b"sda 2 2064 8 recovery\nsdb 1"
        )
        self.assertEqual(
            Counter(line.split(b" ", 1)[1] for line in CURRENT.splitlines()),
            Counter(line.split(b" ", 1)[1] for line in regrouped.splitlines()),
        )
        for changed in (
            regrouped,
            CURRENT.replace(b"sdb 1", b"sdb 2"),
            CURRENT.replace(b"sdb 1 2048", b"sdb 1 2056"),
            CURRENT.replace(b"sdb 1 2048 8", b"sdb 1 2048 16"),
            CURRENT.replace(b"sdb 1 2048 8 other", b"sdb 1 2048 8 cache"),
        ):
            self.assertNotEqual(original, groups(changed))

        # Same set of signatures and six groups, but different multiplicities.
        extra = CURRENT.replace(
            b"sda 1 2048 8 dtbo\n", b"sda 1 2048 8 cache\n"
        ).replace(b"sde 1", b"sdd 2 2064 8 dtbo\nsde 1")
        # Two other-only groups and one cache-only group become one and two.
        extra = extra.replace(
            b"sdf 1 2048 8 vbmeta", b"sde 3 2072 8 vbmeta\nsdf 1 2048 8 other"
        )
        a, b = (
            groups(extra),
            groups(extra.replace(b"sdf 1 2048 8 other", b"sdf 1 2048 8 cache")),
        )
        self.assertEqual(set(a), set(b))
        self.assertNotEqual(a, b)

    def test_invalid_on_either_side(self) -> None:
        for raw in (ORIGINAL, CURRENT):
            rows = raw.splitlines(keepends=True)
            for bad in (
                raw.replace(b"222432912", b"222432904"),
                raw.replace(b"2048 222432912", b"2049 222432912"),
                raw.replace(b"2048", b"02048"),
                raw.replace(b"other", b"not_a_role"),
                raw.replace(b"2064", b"2056"),
                raw.replace(b"2 2064", b"1 2064"),
                raw.replace(b"vbmeta", b"dtbo"),
                raw.replace(b"16 boot", b"8 boot"),
                raw[:-1],
                raw + rows[-1],
                b"".join(rows[:-1]),
                b"".join(reversed(rows)),
            ):
                with self.assertRaises(ValueError):
                    groups(bad)

    def test_live_cap1_and_all_four_references(self) -> None:
        current = observation(CURRENT)
        host._check(current, CURRENT, PLAN)
        # Change only the geometry digest, keeping the tag and link bytes fixed.
        with self.assertRaises(ValueError):
            host._check(observation(ORIGINAL), CURRENT, PLAN)
        with tempfile.TemporaryDirectory() as tmp:
            for (role, data), (length, pin) in zip(
                fixture.REFS.items(), host.REFERENCE.iter_unpack(PLAN[16:]), strict=True
            ):
                path = Path(tmp) / role
                path.write_bytes(data)
                self.assertEqual(continuity._measure(path, length).sha256, pin.hex())
                path.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
                changed = continuity._measure(path, length)
                wrong = current.replace(pin, bytes.fromhex(changed.sha256))
                with self.assertRaises(ValueError):
                    host._check(wrong, CURRENT, PLAN)

    def test_strict_verifier_still_requires_identical_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            images, saved = Path(tmp) / "images", Path(tmp) / "preserved"
            for folder, raw in ((images, ORIGINAL), (saved, CURRENT)):
                folder.mkdir(mode=0o700)
                (folder / "geometry.txt").write_bytes(raw)
            # Exact geometry fails before the verifier attempts any image read.
            with self.assertRaisesRegex(ValueError, "capture metadata mismatch"):
                verify_backup.verify(
                    images,
                    saved,
                    installed_sha256="0" * 64,
                    manifest_sha256="0" * 64,
                    geometry_sha256=sha256(ORIGINAL).hexdigest(),
                )
