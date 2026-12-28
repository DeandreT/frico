# SPDX-License-Identifier: MIT
"""Small detached checks only. No full-size media, boot or protocol replay."""

from contextlib import chdir
from pathlib import Path
import tempfile
import unittest

import full_return_guest as g
from installer import BLOCK, sha
from lun_guest import MIB


class FullReturn(unittest.TestCase):
    def test_streamed_fields(self) -> None:
        prefix = 4 * BLOCK
        total = prefix + 1_908_736
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sparse"
            with path.open("xb") as out:
                g.original(out, MIB, prefix, total)
            expected = (
                bytes(8)
                + b"A" * 4088
                + bytes(prefix - 8192)
                + b"P" * 4096
                + b"T" * 1_908_736
            )
            self.assertEqual(g.span(path, MIB, total), sha(expected))
            with path.open("r+b") as out:
                out.seek(MIB + 1024)
                header = bytes(range(256)) * 4
                out.write(header)
            layout = (
                header[56:58]
                + header[104:120]
                + header[24:28]
                + header[4:8]
                + header[336:340]
            )
            data = expected[:1024] + header + expected[2048:]
            fields = g.fields(path, MIB, prefix, total)
            self.assertEqual(
                fields,
                b"".join(
                    map(
                        sha,
                        (
                            data,
                            layout,
                            header,
                            data[:prefix],
                            data[: g.CUT],
                            data[g.CUT : prefix - 4096],
                            data[prefix - 4096 : prefix],
                            data[prefix:],
                        ),
                    )
                ),
            )
            with path.open("r+b") as out:
                out.seek(MIB + total - 1)
                out.write(b"?")
            changed = g.fields(path, MIB, prefix, total)
            self.assertEqual(changed[32:-32], fields[32:-32])
            self.assertNotEqual(changed[:32], fields[:32])
            self.assertNotEqual(changed[-32:], fields[-32:])
            with self.assertRaises(RuntimeError):
                g.fields(path, MIB, prefix, total + 1)

    def test_boot_padding(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, chdir(tmp):
            g.IMAGES.mkdir()
            with g.STOCK.open("xb") as f:
                f.truncate(g.BOOT)
            Path("boot.img").write_bytes(b"B" * 4096)
            with g.DRIVES[4].open("xb") as f:
                f.truncate(g.BOOT + 2 * MIB)
            g.boot_equal(False)
            with g.DRIVES[4].open("r+b") as f:
                f.seek(MIB)
                f.write(b"B" * 4096)
            g.boot_equal(True)
            with g.DRIVES[4].open("r+b") as f:
                f.seek(MIB + g.BOOT - 1)
                f.write(b"?")
            with self.assertRaises(RuntimeError):
                g.boot_equal(True)
