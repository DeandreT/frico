# SPDX-License-Identifier: MIT
"""Offline checks for the Windows desktop layer, without packages or a VM."""

from __future__ import annotations

import json
from pathlib import Path
import unittest
from unittest.mock import patch

from frico_vm import guest_wine_desktop as desktop
from frico_vm.guest_gamescope import SmokeError


class DesktopTests(unittest.TestCase):
    def test_openvr_is_additive_and_guest_only(self) -> None:
        pins = json.loads((desktop.vk.VM / "manifests/wine_openvr.json").read_bytes())
        existing = {d for p in desktop.packages() for d in p["files"].values()}
        libs = set()
        for pin in pins:
            for src, dst in pin["files"].items():
                self.assertNotIn(dst, existing)
                existing.add(dst)
                if src.startswith("usr/share/licenses/"):
                    self.assertEqual(src, dst)
                else:
                    self.assertTrue(dst.startswith("rootfs/usr/lib/"))
                    libs.add(Path(dst).name)
        self.assertEqual(
            libs,
            {
                "libGL.so.1",
                "libGLX.so.0",
                "libGLdispatch.so.0",
                "libEGL.so.1",
                "libuuid.so.1",
            },
        )

    def test_x86_closure_and_license_locations(self) -> None:
        found: set[str] = set()
        packages = desktop.packages()
        self.assertEqual(len({p["filename"] for p in packages}), len(packages))
        for p in packages:
            self.assertRegex(p["signer"], "^[A-F0-9]{40}$")
            self.assertRegex(p["sha256"], "^[a-f0-9]{64}$")
            self.assertRegex(p["sig_sha256"], "^[a-f0-9]{64}$")
            self.assertTrue(
                any(n.startswith("usr/share/licenses/") for n in p["files"])
            )
            for source, dest in p["files"].items():
                self.assertNotIn(dest, found)
                found.add(dest)
                if source.startswith("usr/lib/"):
                    self.assertTrue(dest.startswith("rootfs/usr/lib/"))
                else:
                    self.assertEqual(source, dest)
        self.assertIn(desktop.FONT, found)
        for name in (
            "libXext.so.6",
            "libX11.so.6",
            "libxcb.so.1",
            "libXau.so.6",
            "libXdmcp.so.6",
            "libfreetype.so.6",
            "libfontconfig.so.1",
            "libexpat.so.1",
            "libpng16.so.16",
            "libz.so.1",
            "libbz2.so.1.0",
            "libbrotlidec.so.1",
            "libbrotlicommon.so.1",
        ):
            self.assertIn("rootfs/usr/lib/" + name, found)

    def test_foreign_signer_stops_before_decompression(self) -> None:
        with (
            patch.object(desktop.vk, "copy"),
            patch.object(desktop.f, "tool", return_value=b"[GNUPG:] VALIDSIG wrong\n"),
            patch.object(desktop.g, "decompress_zstd") as decompress,
            self.assertRaisesRegex(SmokeError, "desktop_signer"),
        ):
            import io

            desktop.desktop_files(1, Path("/unused"), desktop.g.Initrd(io.BytesIO()))
        decompress.assert_not_called()

    def test_independent_text_and_tile_regions(self) -> None:
        challenge = b"\x81\x24\x00\xff\x07"
        black = b"\0\0\0\xff"
        frame = bytearray(black * (320 * 40))
        for row in challenge:
            scan = b"".join(
                (b"\xff\0\0\xff" if bit == "1" else b"\0\0\xff\xff") * 40
                for bit in reversed(f"{row:08b}")
            )
            frame.extend(scan * 40)
        with self.assertRaisesRegex(SmokeError, "desktop_text"):
            desktop.check_pixels(bytes(frame), challenge)
        for y in range(10, 30):
            for x in range(20, 180, 6):
                pos = (320 * y + x) * 4
                frame[pos : pos + 4] = b"\xff" * 4
        desktop.check_pixels(bytes(frame), challenge)
        with self.assertRaisesRegex(SmokeError, "desktop_tile"):
            desktop.check_pixels(bytes(frame), challenge[::-1])
        with self.assertRaisesRegex(SmokeError, "frame_dimensions"):
            desktop.check_pixels(bytes(frame[:-4]), challenge)

    def test_console_alone_cannot_substitute_for_an_image(self) -> None:
        with self.assertRaisesRegex(SmokeError, "desktop_protocol"):
            desktop.evaluate(0, b"FRICO_GUEST_SUCCESS=yes\n", bytes(5))
