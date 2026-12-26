# SPDX-License-Identifier: MIT
"""Independent scanline reference and offline layer controls."""

from __future__ import annotations

import gzip
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from frico_vm import guest_wine_d3d9 as d


class D3D9Tests(unittest.TestCase):
    def test_launcher_refuses_existing_unmanaged_prefix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            prefix = home / ".frico-wine-d3d9"
            prefix.mkdir()
            other = home / ".frico-wine"
            other.mkdir()
            result = subprocess.run(
                ["/bin/sh", str(d.SOURCE / "frico-wine-d3d9"), "unused.exe"],
                check=False,
                env={"HOME": tmp, "WINEPREFIX": str(other), "DISPLAY": ":1"},
                capture_output=True,
                timeout=5,
            )
            self.assertEqual(result.returncode, 1)
            self.assertIn(b"dedicated DXVK prefix", result.stderr)
            self.assertEqual(list(prefix.iterdir()), [])
            self.assertEqual(list(other.iterdir()), [])

    def test_visibility_interpolation_depth_and_freshness(self) -> None:
        colors = bytes([31, 89, 102, 161, 240, 172])
        frame = bytearray(b"\x0c\x12\x20\xff" * (320 * 240))
        for y in range(54, 228):
            span = round(144 * (228 - y) / 174)
            i = (320 * y + 160 - span) * 4
            frame[i : i + 8 * span] = (colors[3:] + b"\xff") * (2 * span)
        for y in range(25, 216):
            t = (y - 24) / 192
            width = 128 * t
            a = (255 * (1 - t), 31 * (1 - t) + 255 * t, 89 * t)
            b = (255 * (1 - t) + 102 * t, 31 * (1 - t), 255 * t)
            for x in range(round(160 - width), round(160 + width)):
                u = (x - 160 + width) / (2 * width)
                i = (320 * y + x) * 4
                frame[i : i + 3] = bytes(
                    round((1 - u) * l + u * r) for l, r in zip(a, b)
                )
        d.check_pixels(bytes(frame), colors)
        with self.assertRaisesRegex(d.g.SmokeError, "triangle_pixels"):
            d.check_pixels(bytes(frame), colors[::-1])
        i = (320 * 116 + 164) * 4
        frame[i : i + 3] = colors[3:]
        with self.assertRaisesRegex(d.g.SmokeError, "triangle_pixels"):
            d.check_pixels(bytes(frame), colors)
        with self.assertRaisesRegex(d.g.SmokeError, "triangle_pixels"):
            d.check_pixels(bytes(len(frame)), colors)

    def test_no_unpack_after_bad_pin(self) -> None:
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.object(
                d.g, "verified_copy", side_effect=d.g.SmokeError("input_digest")
            ),
            patch.object(d.tarfile, "open") as unpack,
            self.assertRaisesRegex(d.g.SmokeError, "input_digest"),
        ):
            d.export_layer(Path(tmp), Path(tmp))
        unpack.assert_not_called()

    def test_supplement_is_exclusive_and_separate(self) -> None:
        def fixture(inputs: Path, src: Path, archive: d.g.Initrd) -> None:
            archive.file(d.DLL, b"inert")

        with tempfile.TemporaryDirectory() as tmp, patch.object(d, "stage", fixture):
            root = Path(tmp)
            out = d.export_layer(root, root)
            path = root / out["layer"]
            self.assertEqual(path.stat().st_mode & 0o777, 0o400)
            data = gzip.decompress(path.read_bytes())
            self.assertIn(d.DLL.encode(), data)
            self.assertNotIn(b"desktop.exe", data)
            with self.assertRaises(FileExistsError):
                d.export_layer(root, root)
            self.assertEqual(d.g.sha256(path.read_bytes()), out["sha256"])
