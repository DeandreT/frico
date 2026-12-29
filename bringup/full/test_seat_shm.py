# SPDX-License-Identifier: MIT
"""Generated Linux tmpfs directory and fabricated service metadata only."""

from dataclasses import replace
import os
from pathlib import Path, PurePosixPath
import tempfile
import unittest
from unittest.mock import Mock, patch

import seat_shm as obs

HOME = PurePosixPath("/fixture/home")
ROOT = HOME / ".local/share/Steam/steamrtarm64"
GROUP = "/fixture/steam.service"
MAIN = obs.Process(10, 30, 1000, ROOT / "steam", GROUP, 1)
HELPER = obs.Process(11, 40, 1000, ROOT / "steamwebhelper", GROUP, 10, 10)
UNIT = obs.Unit("generation-a", GROUP, 10, (MAIN, HELPER))
PAIR = 51_208 * 1024


class Controls(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, self.fd)
        self.dev = os.fstat(self.fd).st_dev
        self.uid = os.getuid()
        self.prefix = f"u{self.uid}-Shm_"
        self.unit = replace(
            UNIT, members=tuple(replace(p, uid=self.uid) for p in UNIT.members)
        )

    def capture(self) -> obs.Sample:
        return obs.sample(self.fd, self.dev, self.uid, HOME, lambda: self.unit)

    def create(self, name: str, *, sparse: bool = False) -> Path:
        path = self.root / name
        with path.open("xb") as f:
            if sparse:
                f.truncate(obs.SIZE)
            else:
                os.posix_fallocate(f.fileno(), 0, obs.SIZE)
        return path

    def test_equal_capacity_different_files(self) -> None:
        # Deterministic capacity trace: unrelated users can change real
        # mount-wide availability during the test. Inode data are real.
        total = 512 << 20

        def at(free: int) -> obs.Sample:
            with patch.object(obs, "_capacity", return_value=obs.Capacity(total, free)):
                return self.capture()

        start = at(total)
        self.create("other")
        self.create(self.prefix + "zz")
        other = at(total - PAIR)
        self.assertEqual(obs.change(start, other), obs.Change(-PAIR, 0, 0, 0))
        first = self.create(self.prefix + "A1")
        os.link(first, self.root / (self.prefix + "ff"))
        self.create(self.prefix + "b2")
        pair = at(total - PAIR * 2)
        self.assertEqual(pair.files, obs.Files(2, 2 * obs.SIZE, PAIR, 2))
        self.assertEqual(obs.change(other, pair), obs.Change(-PAIR, 2, 2, PAIR))
        self.assertEqual((pair.client, pair.helper), ("present", "present"))
        self.unit = replace(self.unit, main=0, members=())
        retired = at(total - PAIR * 2)
        self.assertEqual((retired.client, retired.helper), ("absent", "absent"))
        self.assertEqual(retired.files, pair.files)

    def test_fragment_capacity(self) -> None:
        fs = Mock(f_blocks=90, f_bavail=20, f_bfree=27, f_frsize=1024, f_bsize=4096)
        with patch.object(os, "fstatvfs", return_value=fs):
            self.assertEqual(
                self.capture().capacity, obs.Capacity(90 * 1024, 20 * 1024)
            )

    def test_existing_file_gains_blocks(self) -> None:
        path = self.create(self.prefix + "a", sparse=True)
        inode = path.stat().st_ino
        before = self.capture()
        with path.open("r+b") as f:
            os.posix_fallocate(f.fileno(), 0, obs.SIZE)
        after = self.capture()
        self.assertEqual(path.stat().st_ino, inode)
        delta = obs.change(before, after)
        self.assertEqual((delta.count, delta.full, delta.allocated), (0, 1, PAIR // 2))

    def test_member_order_and_multiplicity(self) -> None:
        def bracket(first: obs.Unit, last: obs.Unit) -> tuple[str, str]:
            result = obs.sample(
                self.fd, self.dev, self.uid, HOME, Mock(side_effect=[first, last])
            )
            return result.client, result.helper

        a, b = self.unit.members
        reverse = replace(self.unit, members=(b, a))
        self.assertEqual(bracket(self.unit, reverse), ("present", "present"))
        duplicate = replace(self.unit, members=(b, a, b))
        self.assertEqual(bracket(self.unit, duplicate), ("churn", "churn"))
        self.assertEqual(
            bracket(duplicate, replace(duplicate, members=(a, b, b))),
            ("ambiguous", "ambiguous"),
        )
        for changed in (
            replace(b, uid=b.uid + 1),
            replace(b, birth=b.birth + 1),
            replace(b, pid=b.pid + 1),
        ):
            self.assertEqual(
                bracket(self.unit, replace(self.unit, members=(changed, a))),
                ("churn", "churn"),
            )

    def test_sparse_and_exclusions(self) -> None:
        self.create(self.prefix + "a", sparse=True)
        (self.root / (self.prefix + "b")).touch()
        (self.root / (self.prefix + "c")).symlink_to(self.root / (self.prefix + "a"))
        (self.root / (self.prefix + "d")).mkdir()
        self.create(f"u{self.uid + 1}-Shm_f", sparse=True)
        self.assertEqual(self.capture().files, obs.Files(1, obs.SIZE, 0, 0))

    def test_partial_and_racy(self) -> None:
        empty = self.capture()
        self.assertEqual(empty.files, obs.Files(0, 0, 0, 0))
        for error, reason in [
            (PermissionError(), "denied"),
            (FileNotFoundError(), "churn"),
            (OSError(), "incomplete"),
        ]:
            with patch.object(obs, "_scan", side_effect=[{}, error]):
                partial = self.capture()
                self.assertEqual(partial.gaps, (reason,))
                self.assertIsNone(obs.change(empty, partial).count)
        with patch.object(obs, "_scan", side_effect=[{}, {"a": (1, obs.SIZE, 0, 1)}]):
            self.assertEqual(self.capture().gaps, ("churn",))
        with patch.object(
            obs, "_capacity", side_effect=[obs.Capacity(100, 80), obs.Capacity(100, 79)]
        ):
            moved = self.capture()
            self.assertEqual(moved.gaps, ("capacity-changed",))
            self.assertIsNone(moved.capacity)
        wrong = obs.sample(self.fd, self.dev + 1, self.uid, HOME, lambda: self.unit)
        self.assertEqual(wrong.gaps, ("mount-mismatch",))
        (self.root / f"u{self.uid + 1}-Shm_aa").touch()
        foreign = obs.sample(self.fd, self.dev, self.uid + 1, HOME, lambda: self.unit)
        self.assertEqual(foreign.gaps, ("mismatch",))
        with patch.object(obs, "LIMIT", 0):
            self.assertEqual(self.capture().gaps, ("truncated",))

    def test_role_evidence(self) -> None:
        def check(*members: obs.Process) -> tuple[str, str]:
            return obs.roles(replace(UNIT, members=members), 1000, HOME)

        self.assertEqual(check(MAIN), ("present", "absent"))
        self.assertEqual(
            check(replace(MAIN, exe=HOME / "steam")), ("mismatch", "unknown")
        )
        self.assertEqual(check(MAIN, replace(HELPER, parent=8)), ("present", "absent"))
        for bad in (
            replace(HELPER, exe=HOME / "steamwebhelper"),
            replace(HELPER, steam_pid=None),
            replace(HELPER, birth=29),
            replace(HELPER, live=False),
        ):
            self.assertEqual(check(MAIN, bad), ("present", "mismatch"))
        for bad in (replace(HELPER, uid=1), replace(HELPER, cgroup="/other")):
            self.assertEqual(check(MAIN, bad), ("mismatch", "unknown"))
        self.assertEqual(
            check(MAIN, HELPER, replace(HELPER, pid=12)), ("present", "ambiguous")
        )
        self.assertEqual(
            obs.roles(replace(UNIT, complete=False), 1000, HOME),
            ("incomplete", "incomplete"),
        )
        for last, expected in [
            (replace(self.unit, invocation="new"), "churn"),
            (PermissionError(), "denied"),
            (OSError(), "incomplete"),
        ]:
            result = obs.sample(
                self.fd, self.dev, self.uid, HOME, Mock(side_effect=[self.unit, last])
            )
            self.assertEqual((result.client, result.helper), (expected, expected))
