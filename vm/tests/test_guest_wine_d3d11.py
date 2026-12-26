# SPDX-License-Identifier: MIT
"""D3D11-specific checks without a graphics device or Windows binaries."""

from __future__ import annotations

import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from frico_vm import guest_wine_d3d11 as d


class D3D11Tests(unittest.TestCase):
    def test_pair_is_required_and_each_digest_is_checked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with tarfile.open(root / d.dxvk.RELEASE, "w:gz") as archive:
                for name in d.DLLS:
                    member = tarfile.TarInfo("dxvk-3.2.1/x64/" + name)
                    member.size = len(name)
                    archive.addfile(member, io.BytesIO(name.encode()))
            (root / d.dxvk.NOTICE).write_bytes(b"fixture")
            pins = {name: d.g.sha256(name.encode()) for name in d.DLLS}
            with patch.object(d.dxvk, "verify_release"), patch.dict(d.DLLS, pins):
                for name in pins:
                    with (
                        patch.dict(d.DLLS, {name: "0" * 64}),
                        self.assertRaisesRegex(d.g.SmokeError, "dxvk_digest"),
                    ):
                        d.stage(root, root, d.g.Initrd(io.BytesIO()))
                layer = d.g.Initrd(io.BytesIO())
                d.stage(root, root, layer)
                self.assertEqual(
                    {n for n in layer.entries if n.endswith(".dll")},
                    {"usr/lib/frico/dxvk/dxgi.dll", "usr/lib/frico/dxvk/d3d11.dll"},
                )
                self.assertIn("usr/bin/frico-wine-d3d11", layer.entries)
                self.assertNotIn("desktop.exe", layer.entries)
                self.assertNotIn("usr/bin/frico-wine", layer.entries)

    def test_blank_and_incomplete_frames_fail(self) -> None:
        for size, reason in [
            (320 * 240 * 4, "shader_pixels"),
            (320 * 240 * 4 - 4, "frame_dimensions"),
        ]:
            with self.assertRaisesRegex(d.g.SmokeError, reason):
                d.check_pixels(bytes(size), b"\x65\xaa\xff")
