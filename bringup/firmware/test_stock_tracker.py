# SPDX-License-Identifier: MIT
"""Generated inventories only; no stock input or public checkout needed."""

import hashlib
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock
import zipfile

import stock_tracker as tracker


class StockTracker(unittest.TestCase):
    def test_readback(self) -> None:
        original = {"entry": tracker.File(7, 1, "a")}
        self.assertEqual(tracker.compare(original, original.copy()), 1)
        for changed in (
            tracker.File(6, 1, "a"),
            tracker.File(7, 2, "a"),
            tracker.File(7, 1, "b"),
        ):
            with self.assertRaises(ValueError):
                tracker.compare(original, {"entry": changed})

    def test_four_images(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ota = root / "generated.zip"
            pins: dict[str, tracker.Pin] = {}
            with zipfile.ZipFile(ota, "w") as archive:
                for name in ("modem", "dsp", "vendor", "system"):
                    data = name.encode().ljust(4096, b"!")
                    if name in tracker.RAW:
                        archive.writestr(tracker.RAW[name], data)
                    else:
                        archive.writestr(
                            name + ".transfer.list",
                            b"4\n2\n0\n0\nzero 2,0,1\nnew 2,1,2\n",
                        )
                        archive.writestr(
                            name + ".new.dat.br",
                            subprocess.check_output(
                                ["/usr/bin/brotli", "-c"], input=data
                            ),
                        )
                        data = bytes(4096) + data
                    pins[name] = {
                        "size": len(data),
                        "sha256": hashlib.sha256(data).hexdigest(),
                    }
            images = tracker.images(ota, root, pins)
            self.assertEqual(images.keys(), pins.keys())
            for name, path in images.items():
                size = pins[name]["size"]
                with self.assertRaises(ValueError):
                    tracker.verify_image(path, size, "0" * 64)
                with self.assertRaises(ValueError):
                    tracker.verify_image(path, size + 1, pins[name]["sha256"])
            with self.assertRaises(ValueError):
                tracker.pinned(ota, "0" * 64)

    def test_modem_requires_map(self) -> None:
        fs = Mock()
        mdt = SimpleNamespace(name="CDSP.MDT", cluster=3, size=3)
        domain = SimpleNamespace(name="cdspr.jsn", cluster=4, size=3)
        fs.chunks.return_value = [b"a", b"bc"]
        fs.glob.side_effect = [[mdt], [], [mdt], [domain]]
        with self.assertRaisesRegex(ValueError, "cdspr.jsn"):
            tracker.modem_files(fs, ["cdsp.*", "cdspr.jsn"])
        files = tracker.modem_files(fs, ["cdsp.*", "cdspr.jsn"])
        self.assertEqual(
            files["cdspr.jsn"], tracker.File(4, 3, hashlib.sha256(b"abc").hexdigest())
        )

    def test_dsp_shell_type_and_length(self) -> None:
        fs = Mock()
        directory = SimpleNamespace(is_file=False, is_dir=True)
        shell = SimpleNamespace(number=17, size=1, is_file=True, is_dir=False)
        tree = [("/cdsp", directory)]
        fs.walk.return_value = tree
        fs.chunks.return_value = [b"x"]
        with self.assertRaisesRegex(ValueError, "fastrpc_shell_3"):
            tracker.inventory(fs, "dsp", [])
        tree.append(("/cdsp/fastrpc_shell_3", shell))
        self.assertEqual(len(tracker.inventory(fs, "dsp", [])), 1)
        shell.size = 2
        with self.assertRaisesRegex(ValueError, "short"):
            tracker.inventory(fs, "dsp", [])
        shell.is_file = False
        with self.assertRaisesRegex(ValueError, "file type"):
            tracker.inventory(fs, "dsp", [])

    def test_system_trees(self) -> None:
        fs = Mock()
        directory = SimpleNamespace(is_file=False, is_dir=True)
        regular = SimpleNamespace(number=11, size=1, is_file=True, is_dir=False)
        config, depth = tracker.TREES["system"]
        network = depth + "/FLNet_lite_v2"
        fs.lookup.return_value = directory
        fs.chunks.return_value = [b"x"]
        trees = {
            config: [(config, directory)],
            depth: [(depth, directory), (network, directory)],
        }
        fs.walk.side_effect = trees.__getitem__
        with self.assertRaisesRegex(ValueError, "network"):
            tracker.inventory(fs, "system", [])
        trees[depth].append((network + "/model", regular))
        with self.assertRaisesRegex(ValueError, "lscLH"):
            tracker.inventory(fs, "system", [])
        trees[config].append((config + "/config_lscLH.txt", regular))
        self.assertEqual(len(tracker.inventory(fs, "system", [])), 2)


if __name__ == "__main__":
    unittest.main()
