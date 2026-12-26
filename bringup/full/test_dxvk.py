# SPDX-License-Identifier: MIT
"""Synthetic supplement and X11 capture cases. No client or guest files."""

import base64
import gzip
import hashlib
from pathlib import Path
import shlex
import struct
import tempfile
import unittest
from unittest.mock import patch

from check_dxvk import captured, rgba
from frico_vm.initramfs import CpioEntry, encode_cpio_newc
from pack import pack
from storage import seed_desktop


def layer(root: Path, name: str) -> tuple[Path, str]:
    raw = encode_cpio_newc(
        [
            CpioEntry("usr", 0o40755),
            CpioEntry("usr/share", 0o40755),
            CpioEntry("usr/share/licenses", 0o40755),
            CpioEntry(f"usr/share/licenses/{name}", 0o100644, name.encode()),
        ]
    )
    path = root / name
    path.write_bytes(gzip.compress(raw))
    return path, hashlib.sha256(raw).hexdigest()


class Supplements(unittest.TestCase):
    def test_independent_choices(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            desktop, base = layer(root, "desktop")
            nine, pin9 = layer(root, "nine")
            eleven, pin11 = layer(root, "eleven")
            with (
                patch("storage.DESKTOP_SHA256", base),
                patch("storage.D3D9_SHA256", pin9),
                patch("storage.D3D11_SHA256", pin11),
            ):
                for i, options in enumerate(
                    ((None, None), (nine, None), (None, eleven), (nine, eleven))
                ):
                    content = root / str(i)
                    content.mkdir()
                    seed_desktop(content, desktop, *options)
                    usr = content / "upper/usr"
                    tools = usr / "local/share/steam/compatibilitytools.d"
                    self.assertTrue(
                        (tools / "frico-wine-fex/frico-wine-tool").is_file()
                    )
                    for api, option in zip(("d3d9", "d3d11"), options, strict=True):
                        tool = tools / f"frico-{api}"
                        self.assertEqual(tool.exists(), option is not None)
                        if option is None:
                            continue
                        self.assertTrue(
                            (usr / "share/frico-wine-licenses" / option.name).is_file()
                        )
                        self.assertEqual(
                            (tool / "frico-dxvk-tool").stat().st_mode, 0o100755
                        )
                        manifest = shlex.split((tool / "toolmanifest.vdf").read_text())
                        self.assertIn(f"/frico-dxvk-tool {api} %verb% --", manifest)
                        self.assertIn(
                            f'"frico-{api}"',
                            (tool / "compatibilitytool.vdf").read_text(),
                        )
                with self.assertRaisesRegex(ValueError, "unexpected DXVK"):
                    (root / "bad").mkdir()
                    seed_desktop(root / "bad", desktop, eleven)

    def test_reject_without_desktop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            with self.assertRaisesRegex(ValueError, "require --wine-desktop"):
                pack(p, p, "", p, None, p, "btrfs", p, False, [], wine_d3d9=p)


class Capture(unittest.TestCase):
    def test_channels_and_layout(self) -> None:
        header = struct.pack(
            ">25I",
            100,
            7,
            2,
            24,
            320,
            240,
            0,
            0,
            32,
            0,
            32,
            32,
            1280,
            4,
            0xFF0000,
            0xFF00,
            0xFF,
            8,
            256,
            1,
            320,
            240,
            0,
            0,
            0,
        )
        frame = header + bytes(12) + b"\x01\x02\x03\x00" * (320 * 240)
        log = (
            b"FRICO_XWD_BEGIN\r\n"
            + base64.b64encode(gzip.compress(frame))
            + b"\r\nFRICO_XWD_END\r\n"
        )
        self.assertEqual(captured(log), b"\x03\x02\x01\xff" * (320 * 240))
        with self.assertRaises(ValueError):
            captured(log + log)
        with self.assertRaises(ValueError):
            rgba(frame[:-1])
        with self.assertRaises(ValueError):
            rgba(frame[:31] + b"\x01" + frame[32:])
