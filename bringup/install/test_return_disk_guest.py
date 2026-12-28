# SPDX-License-Identifier: MIT
"""Detached controls only. Never start QEMU or open a supplied disk."""

from contextlib import ExitStack, chdir
import fcntl
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import return_disk_guest as g


class Generated(unittest.TestCase):
    def test_private_luns(self) -> None:
        with (
            tempfile.TemporaryDirectory() as root,
            chdir(root),
            patch.object(g.reader, "TOTAL", g.TOTAL),
            patch.object(g.disk, "TOTAL", g.TOTAL),
            patch.object(g.preserve, "CAPACITY", g.TOTAL),
        ):
            g.disk.create()
            g.disk.stable()
            original = g.part(0)
            self.assertEqual(len(original), 136_126_464)
            self.assertEqual(len(original[g.SIZE :]), 69_017_600)
            self.assertEqual(len(g.observation(original)), 256)
            for phase in ("cold", "measure", "battery", "data", "final"):
                with ExitStack() as stack:
                    command, fds = g.command_for(
                        Path("."), Path("test.gz"), phase, stack
                    )
                    drives = [v for v in command if v.startswith("if=none,")]
                    self.assertEqual(len(drives), 6)
                    for i, (fd, arg) in enumerate(zip(fds, drives, strict=True)):
                        self.assertIn(f"file=/proc/self/fd/{fd},format=raw", arg)
                        self.assertTrue(
                            os.path.samestat(os.fstat(fd), g.DRIVES[i].lstat())
                        )
                        writable = i == g.WRITABLE.get(phase)
                        self.assertEqual(arg.endswith("readonly=on"), not writable)
                        self.assertEqual(
                            fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE,
                            os.O_RDWR if writable else os.O_RDONLY,
                        )
            for index, offset in [(0, 0), (4, -1), (1, g.MIB), (5, g.MIB)]:
                path = g.DRIVES[index]
                path.chmod(0o600)
                with path.open("r+b") as out:
                    at = offset % path.stat().st_size
                    previous = os.pread(out.fileno(), 1, at)
                    os.pwrite(out.fileno(), bytes([previous[0] ^ 1]), at)
                    with self.assertRaises(RuntimeError):
                        g.disk.stable()
                    os.pwrite(out.fileno(), previous, at)
                path.chmod(0o400)
                g.disk.stable()
            path = g.DRIVES[0]
            path.rename("held")
            path.symlink_to("held")
            with self.assertRaises(RuntimeError):
                g.disk.stable()
