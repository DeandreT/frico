# SPDX-License-Identifier: MIT
"""Generated tracking layout and dependency controls, with no target execution."""

import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import stock_join as join


class JoinFixture(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.work = Path(scratch.name).resolve()
        self.root = self.work / "stage/root"
        self.base = self.work / "base"
        names = [
            join.FW + "cdsp.mdt",
            *(join.FW + f"cdsp.b{i:02}" for i in range(10)),
            join.FW + "cdspr.jsn",
            join.LINKER,
            join.LISTENER,
            "vendor/dsp/cdsp/fastrpc_shell_3",
            "vendor/lib/rfsa/adsp/libslamDSP_skel.so",
            "system/etc/pvr/config/config_lscLH.txt",
            "vendor/lib64/libcdsp_default_listener.so",
            "vendor/lib64/libcdsprpc.so",
            *(
                "system/lib64/" + lib
                for lib in (
                    "libSlam.so",
                    "libExposureImageProcess.so",
                    "libion.so",
                    "libcdsprpc.so",
                    "libphotoid.so",
                )
            ),
        ]
        for prefix, count in reversed(list(join.GROUPS.items())):
            if prefix == join.FW:
                continue
            used = sum(n.startswith(prefix) for n in names)
            if prefix == "vendor/":
                used -= 1
            names.extend(prefix + str(i) for i in range(count - used))
        rows = []
        for i, key in enumerate(names):
            name = key if key.startswith(join.FW) else join.ROOT + key
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            data = key.encode()
            path.write_bytes(data)
            mode = 0o755 if key in (join.LINKER, join.LISTENER) else 0o644
            path.chmod(mode)
            if i < 9:
                baseline = self.base / name
                baseline.parent.mkdir(parents=True, exist_ok=True)
                baseline.write_bytes(data)
                baseline.chmod(0o600)
            rows.append(
                {
                    "path": name,
                    "size": len(data),
                    "mode": mode,
                    "sha256": hashlib.sha256(data).hexdigest(),
                }
            )
        for directory in [self.root, *self.root.rglob("*")]:
            if directory.is_dir():
                directory.chmod(0o755)
        manifest = json.dumps(
            {"schema": "frico.stock_tracker.v1", "build": "b10102", "files": rows}
        ).encode()
        (self.root.parent / "manifest.json").write_bytes(manifest)
        (self.root.parent / "manifest.json").chmod(0o600)
        self.pin = hashlib.sha256(manifest).hexdigest()


class Join(JoinFixture):
    def test_baseline(self) -> None:
        files = join.inventory(self.root, self.pin)
        names = ["cdsp.mdt", *(f"cdsp.b{i:02}" for i in range(8))]
        self.assertEqual(join.overlaps(self.base, files, names), 9)
        with self.assertRaisesRegex(ValueError, "selection"):
            join.overlaps(self.base, files, [*names[:-1], "../other"])
        conflict = self.base / join.FW / "cdsp.mdt"
        conflict.write_bytes(b"other")
        with self.assertRaisesRegex(ValueError, "conflict"):
            join.overlaps(self.base, files, names)
        self.assertEqual(conflict.read_bytes(), b"other")

    def test_pin_content_and_modes(self) -> None:
        with self.assertRaisesRegex(ValueError, "pin"):
            join.inventory(self.root, "0" * 64)
        path = self.root / join.ROOT / join.LINKER
        path.chmod(0o644)
        with self.assertRaisesRegex(ValueError, "mode"):
            join.inventory(self.root, self.pin)
        path.chmod(0o755)
        path.write_bytes(bytes(path.stat().st_size))
        with self.assertRaisesRegex(ValueError, "content"):
            join.inventory(self.root, self.pin)

    def test_extra_or_redirected(self) -> None:
        path = self.root / join.ROOT / join.ANDROID
        path.touch()
        with self.assertRaisesRegex(ValueError, "unexpected"):
            join.inventory(self.root, self.pin)
        path.unlink()
        linker = self.root / join.ROOT / join.LINKER
        linker.unlink()
        linker.symlink_to(self.root.parent / "manifest.json")
        with self.assertRaisesRegex(ValueError, "type"):
            join.inventory(self.root, self.pin)

    def test_separate_search_paths(self) -> None:
        files = join.inventory(self.root, self.pin)
        host = {
            join.ROOT + p: p.encode()
            for p in (*join.PRELOAD, "pico4/pico4-slamd", "pico4/libandroid.so")
        }
        with patch.object(
            join,
            "needed",
            side_effect=lambda data: (
                ["libandroid.so"] if data.endswith(b"libSlam.so") else []
            ),
        ) as scan:
            counts = join.dependencies(self.root, files, host)
            scan.assert_any_call(b"pico4/libandroid.so")
            self.assertEqual(counts["tracker_unresolved"], 0)
            del files["system/lib64/libcdsprpc.so"]
            counts = join.dependencies(self.root, files, host)
            self.assertEqual(counts["tracker_unresolved"], 1)
            self.assertEqual(counts["listener_unresolved"], 0)
        self.assertFalse((self.root / join.ROOT / join.ANDROID).exists())

    def test_wrong_elf(self) -> None:
        with self.assertRaisesRegex(ValueError, "ARM64"):
            join.needed(b"generated")
