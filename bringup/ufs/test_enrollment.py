# SPDX-License-Identifier: MIT
"""Fictional same-kernel observations only. No reader or enrollment authority."""

from dataclasses import dataclass, replace
from hashlib import sha256
import hmac
from pathlib import Path
import re
import tempfile
import unittest

import continuity
import preserve
import test_continuity as fixture

# Two independent scans under one assumed checked controller. Capacities are
# whole-disk 512-byte sector counts, in each scan's own disk order.
FIRST = b"a" * 16
NEXT = b"b" * 16
RENAMED = (
    b"sda 1 2048 8 dtbo\n"
    b"sdb 1 2048 8 other\n"
    b"sdc 1 2048 2056 userdata\n"
    b"sdd 1 2048 8 other\n"
    b"sde 1 2048 16 boot\n"
    b"sde 2 2064 8 recovery\n"
    b"sdf 1 2048 8 vbmeta\n"
)


@dataclass(frozen=True)
class Scan:
    session: bytes
    geometry: bytes
    # (controller-relative LUN, capacity) for sda through sdf
    disks: tuple[tuple[int, int], ...]
    board: bytes
    storage: bytes

    def groups(self) -> dict[int, tuple[int, tuple[bytes, ...]]]:
        _, disks = continuity._layout(self.geometry)
        if disks != ("sda", "sdb", "sdc", "sdd", "sde", "sdf"):
            raise ValueError("incomplete inventory")
        result = {}
        for disk, (lun, capacity) in zip(disks, self.disks, strict=True):
            rows = tuple(
                row.split(b" ", 1)[1]
                for row in self.geometry.splitlines(keepends=True)
                if row.startswith(disk.encode() + b" ")
            )
            if (
                lun not in range(6)
                or lun in result
                or any(
                    int(row.split()[1]) + int(row.split()[2]) > capacity for row in rows
                )
            ):
                raise ValueError("invalid placement")
            result[lun] = capacity, rows
        return result


def comparison(role: bytes, value: bytes | OSError | None) -> bytes:
    # Conservative fixture policy: a single canonical line. UFS spaces can
    # represent lost characters. Never include the input in errors or results.
    if value is None or isinstance(value, OSError):
        raise ValueError("unavailable presentation")
    if role == b"board":
        if not re.fullmatch(rb"[1-9][0-9]{0,9}\n", value) or int(value) >= 2**32 - 1:
            raise ValueError("invalid board presentation")
    elif (
        not re.fullmatch(rb"[!-~]{1,126}\n", value)
        or value[:-1].lower() in (b"unknown", b"none", b"(null)", b"n/a")
        or len(set(value[:-1])) == 1
    ):
        raise ValueError("invalid storage presentation")
    # #837's fictional comparison, retaining the enrollment context for
    # subsequent comparisons. Fresh exchange tags are checked separately.
    return hmac.digest(bytes(32), role + FIRST + value, "sha256")


def observe(
    session: bytes,
    geometry: bytes,
    disks: tuple[tuple[int, int], ...],
    board: bytes | OSError | None,
    storage: bytes | OSError | None,
) -> Scan:
    return Scan(
        session,
        geometry,
        disks,
        comparison(b"board", board),
        comparison(b"ufs", storage),
    )


def check(enrolled: Scan, later: Scan, expected_session: bytes) -> None:
    if (
        len(expected_session) != 16
        or later.session != expected_session
        or later.session == enrolled.session
    ):
        raise ValueError("session")
    if not hmac.compare_digest(enrolled.board, later.board):
        raise ValueError("board")
    if not hmac.compare_digest(enrolled.storage, later.storage):
        raise ValueError("storage")
    if enrolled.groups() != later.groups():
        raise ValueError("placement")


class Enrollment(unittest.TestCase):
    def setUp(self) -> None:
        self.enrolled = observe(
            FIRST,
            fixture.GEOMETRY,
            ((0, 8192), (1, 4096), (2, 4096), (3, 4096), (4, 3072), (5, 3072)),
            b"123456\n",
            b"Fiction-A\n",
        )
        self.later = observe(
            NEXT,
            RENAMED,
            ((2, 4096), (5, 3072), (0, 8192), (4, 3072), (1, 4096), (3, 4096)),
            b"123456\n",
            b"Fiction-A\n",
        )

    def test_renaming_and_freshness(self) -> None:
        check(self.enrolled, self.later, NEXT)
        self.assertEqual(self.enrolled.geometry, fixture.GEOMETRY)
        self.assertEqual(self.later.geometry, RENAMED)
        self.assertNotEqual(self.enrolled.geometry, self.later.geometry)
        for scan, expected in (
            (self.enrolled, NEXT),
            (self.enrolled, FIRST),
            (self.later, b"c" * 16),
        ):
            with self.assertRaisesRegex(ValueError, "session"):
                check(self.enrolled, scan, expected)

    def test_wrong_lun_under_either_naming(self) -> None:
        for scan in (replace(self.enrolled, session=NEXT), self.later):
            # Swap dtbo and vbmeta at equal capacities; exact geometry is unchanged.
            swapped = tuple(({2: 3, 3: 2}.get(n, n), size) for n, size in scan.disks)
            with self.assertRaisesRegex(ValueError, "placement"):
                check(self.enrolled, replace(scan, disks=swapped), NEXT)
        disks = self.later.disks
        for changed in (
            disks[:-1],
            disks[:-1] + (disks[0],),
            disks[:-1] + ((3, 8192),),
        ):
            with self.assertRaises(ValueError):
                check(self.enrolled, replace(self.later, disks=changed), NEXT)
        with self.assertRaisesRegex(ValueError, "placement"):
            check(
                self.enrolled,
                replace(
                    self.later,
                    geometry=RENAMED.replace(b"2048 8 other", b"2056 8 other", 1),
                ),
                NEXT,
            )

    def test_identical_exchange_is_unobservable(self) -> None:
        # Only two equal-capacity, identical other-only groups trade places.
        swapped = tuple(({4: 5, 5: 4}.get(n, n), size) for n, size in self.later.disks)
        check(self.enrolled, replace(self.later, disks=swapped), NEXT)

    def test_failed_comparisons_keep_verified_capture(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stream = iter(
                (
                    RENAMED,
                    b"userdata",
                    fixture.PREFIX,
                    fixture.TAIL,
                    sha256(fixture.DATA).digest(),
                    b"complete",
                )
            )
            pin = preserve.preserve(root, RENAMED, stream.__next__)
            for role in ("board", "storage"):
                for bad in (
                    None,
                    OSError(),
                    b"",
                    b"000000\n",
                    b" \n",
                    b"1\n2\n",
                    b"unknown\n",
                    b"A B\n",
                ):
                    with self.assertRaises(ValueError):
                        observe(
                            NEXT,
                            RENAMED,
                            self.later.disks,
                            bad if role == "board" else b"123456\n",
                            bad if role == "storage" else b"Fiction-A\n",
                        )
                changed = observe(
                    NEXT,
                    RENAMED,
                    self.later.disks,
                    b"123457\n" if role == "board" else b"123456\n",
                    b"Fiction-B\n" if role == "storage" else b"Fiction-A\n",
                )
                with self.assertRaisesRegex(ValueError, role):
                    check(self.enrolled, changed, NEXT)
            saved = root / "preserved"
            self.assertEqual(set(root.iterdir()), {saved})
            self.assertEqual((saved / "userdata.img").read_bytes(), fixture.DATA)
            self.assertEqual((saved / "geometry.txt").read_bytes(), RENAMED)
            self.assertEqual(
                sha256((saved / "manifest.json").read_bytes()).hexdigest(), pin
            )
