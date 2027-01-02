# SPDX-License-Identifier: MIT
"""Inert session exits and synthetic Mesa cache entries. No guest boots."""

from contextlib import redirect_stdout
from io import StringIO
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from frame_cache_guest import CACHE, digest, inventory, transfer

HERE = Path(__file__).parent
KEY = Path("01", "a" * 62)
NEXT = Path("01", "b" * 62)


class GuestTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.proc = self.root / "proc"
        self.proc.mkdir()
        (self.proc / "1").mkdir()
        (self.proc / "1/status").write_text("Uid:\t0\t0\t0\t0\n")
        self.image = self.root / "frame-transfer"
        self.image.mkdir()
        self.live = self.root / "frame-cache" / CACHE
        self.chown = patch("frame_cache_guest.os.chown")
        self.chown.start()
        self.addCleanup(self.chown.stop)
        self.step("restore")
        (self.live / KEY).parent.mkdir(parents=True)
        (self.live / KEY).write_bytes(b"first")

    def step(self, action: str, arm: str = "cold", expected: str = "-") -> None:
        with redirect_stdout(StringIO()):
            transfer(self.root, self.proc, action, arm, expected)

    def advance(self, arm: str = "once", source: str = "cold") -> str:
        self.live.parent.rename(self.root / ("spent-" + source))
        seed = self.root / "frame-seed"
        if seed.exists():
            seed.rename(self.root / "spent-seed")
        expected = digest(inventory(self.image / source))
        self.step("restore", arm, expected)
        return expected

    def test_cumulative(self) -> None:
        (self.live / "index").write_bytes(b"mutable")
        (self.live / NEXT).with_suffix(".tmp").write_bytes(b"incomplete")
        self.step("finish")
        first = self.advance()
        self.assertEqual(list(inventory(self.live)), [KEY])
        self.assertFalse((self.live / "index").exists())
        (self.live / NEXT).write_bytes(b"second")
        self.step("finish", "once", first)
        second = self.advance("twice", "once")
        self.assertNotEqual(first, second)
        for key in (KEY, NEXT):
            self.assertTrue(
                (self.live / key).samefile(self.root / "frame-seed" / CACHE / key)
            )
            self.assertFalse((self.live / key).samefile(self.image / "once" / key))
        self.step("finish", "twice", second)
        self.assertFalse((self.image / "twice").exists())

    def test_changed_or_stale_seed(self) -> None:
        self.step("finish")
        first = self.advance()
        with self.assertRaisesRegex(ValueError, "cumulative"):
            self.step("finish", "once", first)
        (self.live / KEY).write_bytes(b"mutation")
        with self.assertRaisesRegex(ValueError, "Changed seed"):
            self.step("finish", "once", first)
        self.assertFalse((self.image / "once").exists())

    def test_corrupt_restore(self) -> None:
        self.step("finish")
        self.live.parent.rename(self.root / "spent")
        with self.assertRaisesRegex(ValueError, "predecessor"):
            self.step("restore", "warm", "a" * 64)

    def test_no_publication(self) -> None:
        child = self.proc / "99"
        child.mkdir()
        (child / "status").write_text("Uid:\t1000\t1000\t1000\t1000\n")
        with self.assertRaisesRegex(RuntimeError, "not drained"):
            self.step("finish")
        self.assertFalse((self.image / "pending").exists())
        (child / "status").write_text("Uid:\t0\t0\t0\t0\n")
        (self.live / NEXT).symlink_to(self.live / KEY)
        with self.assertRaises(ValueError):
            self.step("finish")
        (self.live / NEXT).unlink()
        os.link(self.live / KEY, self.root / "foreign")
        with self.assertRaisesRegex(ValueError, "hard link"):
            self.step("finish")
        (self.root / "foreign").unlink()
        with (
            patch(
                "frame_cache_guest.shutil.copyfile", side_effect=OSError("disk full")
            ),
            self.assertRaises(OSError),
        ):
            self.step("finish")
        self.assertFalse((self.image / "cold").exists())

    def test_launch_shell(self) -> None:
        # Run the PID 1 branch with inert chroot and umount boundaries.
        init = (HERE / "frame_kms_init.sh").read_text()
        branch = init[init.rindex("if [ -f /cache-arm ]; then") :].replace(
            "/cache-arm", "cache-arm"
        )
        script = (
            """
set -e
trap 'echo "FRAME finish $?"' EXIT
arm=cold
expected=-
chroot() {
    case "$2" in
        /run/start-session) return "$session_rc" ;;
        /usr/bin/python3) echo "helper $5"; return "$cleanup_rc" ;;
        *) return 98 ;;
    esac
}
umount() { echo unmount; return "$unmount_rc"; }
. "$1"
session_rc=$2 cleanup_rc=$3 unmount_rc=$4
"""
            + branch
        )
        shell = ["/bin/sh"]
        if "FRAME_TEST_BUSYBOX" in os.environ:
            shell = ["qemu-aarch64", os.environ["FRAME_TEST_BUSYBOX"], "sh"]
        for session, cleanup, unmount, expected in (
            (0, 0, 0, 0),
            (1, 0, 0, 1),
            (1, 7, 8, 1),
            (0, 7, 0, 7),
            (0, 0, 8, 8),
            (142, 0, 0, 142),
        ):
            (self.root / "cache-arm").touch()
            result = subprocess.run(
                [
                    *shell,
                    "-c",
                    script,
                    "init",
                    HERE / "frame_cache_session.sh",
                    str(session),
                    str(cleanup),
                    str(unmount),
                ],
                cwd=self.root,
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, expected, result.stderr)
            self.assertIn(f"FRAME-CACHE session cold {session}", result.stdout)
            self.assertIn("unmount", result.stdout)
            self.assertEqual("helper finish" in result.stdout, session != 142)
            self.assertEqual(
                "FRAME-CACHE end cold" in result.stdout,
                not (cleanup or unmount or session == 142),
            )
            self.assertTrue(result.stdout.endswith(f"FRAME finish {expected}\n"))
        (self.root / "cache-arm").unlink()
        normal = subprocess.run(
            [
                *shell,
                "-c",
                script,
                "init",
                HERE / "frame_cache_session.sh",
                "9",
                "0",
                "0",
            ],
            cwd=self.root,
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual((normal.returncode, normal.stdout), (9, "FRAME finish 9\n"))
