# SPDX-License-Identifier: MIT
"""Check opt-in tool registration in the actual Frame overlay packer."""

from pathlib import Path
import shlex
import stat
import unittest

from pack import entries


class SteamPlayOverlay(unittest.TestCase):
    def test_local_tool(self) -> None:
        overlay = Path(__file__).resolve().parents[1] / "steam-play" / "overlay"
        name = "frico-wine-fex"
        tool = f"private/usr/local/share/steam/compatibilitytools.d/{name}"
        linux = "private/usr/local/bin/frico-fex"
        files = {
            item.path: item
            for item in entries(None, [overlay])
            if stat.S_ISREG(item.mode) or stat.S_ISLNK(item.mode)
        }
        self.assertEqual(
            set(files),
            {
                linux,
                f"{tool}/compatibilitytool.vdf",
                f"{tool}/toolmanifest.vdf",
                f"{tool}/frico-wine-tool",
            },
        )
        # These two fixed VDFs only use quoted tokens and standalone braces.
        registration = shlex.split(files[f"{tool}/compatibilitytool.vdf"].data.decode())
        self.assertEqual(
            registration,
            [
                "compatibilitytools",
                "{",
                "compat_tools",
                "{",
                name,
                "{",
                "install_path",
                ".",
                "display_name",
                "Frico Wine (FEX, experimental)",
                "from_oslist",
                "windows",
                "to_oslist",
                "linux",
                "}",
                "}",
                "}",
            ],
        )
        manifest = shlex.split(files[f"{tool}/toolmanifest.vdf"].data.decode())
        self.assertEqual(
            manifest,
            [
                "manifest",
                "{",
                "version",
                "2",
                "commandline",
                "/frico-wine-tool %verb% --",
                "}",
            ],
        )
        self.assertEqual(files[tool + manifest[5].split()[0]].mode, 0o100755)
        self.assertEqual(files[linux].mode, 0o100755)
