# SPDX-License-Identifier: MIT
"""Synthetic private staging controls; no firmware required."""

import json
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

from assemble_tracker import BASE, Stage, assemble, destination
from stock_tracker import Capture


class Assembly(unittest.TestCase):
    def test_layout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "stage"
            paths = {
                ("modem", "cdspr.jsn"): Path("usr/lib/firmware/cdspr.jsn"),
                ("system", "/system/bin/bootstrap/linker64"): BASE
                / "system/bin/bootstrap/linker64",
                ("system", "/system/lib64/libSlam.so"): BASE
                / "system/lib64/libSlam.so",
                ("vendor", "/bin/cdsprpcd"): BASE / "vendor/bin/cdsprpcd",
                ("dsp", "/cdsp/fastrpc_shell_3"): BASE
                / "vendor/dsp/cdsp/fastrpc_shell_3",
            }
            with patch("stock_tracker.check") as check:

                def fake(
                    *args: Path, capture: Capture, readback: Capture
                ) -> dict[str, int]:
                    for key in paths:
                        self.assertEqual(b"".join(capture(*key, [b"a", b"bc"])), b"abc")
                        self.assertEqual(b"".join(readback(*key, [b"abc"])), b"abc")
                    return {"generated": len(paths)}

                check.side_effect = fake
                self.assertEqual(assemble(output, output, output, output), len(paths))
            manifest = output / "manifest.json"
            self.assertEqual(stat.S_IMODE(manifest.stat().st_mode), 0o600)
            records = json.loads(manifest.read_text())["files"]
            self.assertEqual(
                [row["path"] for row in records], sorted(map(str, paths.values()))
            )
            for row in records:
                path = output / "root" / row["path"]
                mode = 0o755 if path.name in ("linker64", "cdsprpcd") else 0o644
                self.assertEqual(path.lstat().st_mode, stat.S_IFREG | mode)
                self.assertEqual(row["mode"], mode)
                self.assertEqual(path.read_bytes(), b"abc")
            with self.assertRaises(FileExistsError):
                assemble(output, output, output, output)
            self.assertTrue(manifest.is_file())

    def test_reject_overlap_and_escape(self) -> None:
        for part, name in (
            ("system", "/system/lib64/libandroid.so"),
            ("system", "/system/../pico4/file"),
            ("vendor", "/dsp/cdsp/file"),
            ("modem", "cdsp.a/../../other"),
        ):
            with self.assertRaises(ValueError):
                destination(part, name)

    def test_readback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stage = Stage(Path(tmp) / "root")
            key = ("modem", "cdsp.mdt")
            list(stage.write(*key, [b"abc"]))
            for data in (b"ab", b"abd", b"abcd"):
                with self.assertRaises(ValueError):
                    list(stage.compare(*key, [data]))
            path = stage.root / destination(*key)
            path.chmod(0o755)
            with self.assertRaises(ValueError):
                list(stage.compare(*key, [b"abc"]))
            path.unlink()
            path.symlink_to("missing")
            with self.assertRaises(ValueError):
                list(stage.compare(*key, [b"abc"]))

    def test_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "stage"
            with (
                patch("stock_tracker.check", side_effect=ValueError("refused")),
                self.assertRaisesRegex(ValueError, "refused"),
            ):
                assemble(output, output, output, output)
            self.assertEqual(list(Path(tmp).iterdir()), [])


if __name__ == "__main__":
    unittest.main()
