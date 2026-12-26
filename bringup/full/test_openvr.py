# SPDX-License-Identifier: MIT
"""Exercise fresh OpenVR state and supplement readback without Valve files."""

import gzip
import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from frico_vm.initramfs import CpioEntry, encode_cpio_newc
from pack import pack
from provision import check_openvr
from storage import seed_desktop
from test_dxvk import layer


class OpenVR(unittest.TestCase):
    def test_requires_fresh_desktop(self) -> None:
        p = Path("unused")
        with self.assertRaisesRegex(ValueError, "require --wine-desktop"):
            pack(p, p, "", p, None, p, "btrfs", p, False, [], wine_openvr=p)
        with self.assertRaisesRegex(ValueError, "fresh"):
            pack(
                p,
                p,
                "",
                p,
                None,
                p,
                "btrfs",
                p,
                False,
                [],
                state_spec=p,
                wine_desktop=p,
                wine_openvr=p,
            )

    def test_packed_files_and_notices(self) -> None:
        raw = encode_cpio_newc(
            [
                CpioEntry("rootfs/usr/lib/libGL.so.1", 0o100644, b"guest"),
                CpioEntry("usr/share/licenses/libglvnd/LICENSE", 0o100644, b"license"),
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            content = root / "content"
            content.mkdir()
            desktop, base = layer(root, "desktop")
            nine, d9 = layer(root, "nine")
            eleven, d11 = layer(root, "eleven")
            supplement = root / "openvr.gz"
            supplement.write_bytes(gzip.compress(raw))
            digest = hashlib.sha256(raw).hexdigest()
            with (
                patch("storage.DESKTOP_SHA256", base),
                patch("storage.D3D9_SHA256", d9),
                patch("storage.D3D11_SHA256", d11),
                patch("storage.OPENVR_SHA256", digest),
                patch("provision.OPENVR_SHA256", digest),
            ):
                seed_desktop(content, desktop, nine, eleven, supplement)
                upper = content / "upper"
                self.assertFalse((upper / "usr/lib/libGL.so.1").exists())
                tools = upper / "usr/local/share/steam/compatibilitytools.d"
                self.assertEqual(
                    {d.name for d in tools.iterdir()},
                    {"frico-d3d9", "frico-d3d11", "frico-wine-fex"},
                )
                disk = root / "state.ext4"
                subprocess.run(
                    ["mkfs.ext4", "-q", "-d", content, disk, "16M"], check=True
                )
                check_openvr(disk, supplement)
                subprocess.run(
                    [
                        "debugfs",
                        "-w",
                        "-R",
                        "rm /upper/rootfs/usr/lib/libGL.so.1",
                        disk,
                    ],
                    check=True,
                )
                with self.assertRaisesRegex(ValueError, "missing or changed"):
                    check_openvr(disk, supplement)
                with self.assertRaisesRegex(ValueError, "unexpected OpenVR"):
                    check_openvr(disk, desktop)
