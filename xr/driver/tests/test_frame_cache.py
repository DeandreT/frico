# SPDX-License-Identifier: MIT
"""Generated cache evidence and mock transports only."""

from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from frame_cache_pair import compare, objects
from test_frame_draw import samples


def rows(arm: str, count: int, call: int = 6) -> list[bytes]:
    lines = samples(2, 4, 5, 6, 12, 15, 16, 17, 18, 7, 8, 14, 15, 16, 17, 18)
    i = lines.index(b"TRACE-END 36")
    lines[3] = lines[3].replace(b"SLOTS 36", b"SLOTS 37")
    lines[i : i + 1] = [
        f"TRACE-SLOT 37 58 16124 42 1 {call} 1 83 {count}".encode(),
        b"TRACE-END 37",
    ]
    lines.insert(0, f"FRAME-CACHE begin {arm}".encode())
    lines.insert(lines.index(b"FRAME finish 0"), f"FRAME-CACHE end {arm}".encode())
    return lines


class CacheTests(unittest.TestCase):
    def test_native(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "control"
            subprocess.run(
                [
                    "cc",
                    "-std=gnu11",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    Path(__file__).with_name("frame_cache_control.c"),
                    "-o",
                    exe,
                ],
                check=True,
            )
            subprocess.run([exe], check=True)

    def test_counts(self) -> None:
        self.assertEqual(
            objects(rows("warm", 1 + (1 << 40)), "warm"), [1, 0, 0, 0, 1, 0]
        )
        for lines in (
            rows("cold", 1),
            rows("cold", 1 << 30),
            rows("cold", -1),
            rows("cold", 1 << 60),
            rows("cold", 0),
            rows("cold", 1 << 20, 7),
            rows("warm", 1),
            rows("cold", 1 << 20)[1:],
        ):
            with self.assertRaises(ValueError):
                objects(lines, "cold")

    def test_pair(self) -> None:
        arms = []

        def fake(
            inputs: Path,
            work: Path,
            server: bool,
            log: Path,
            mode: str,
            *,
            cache_arm: str,
        ) -> None:
            self.assertFalse(server)
            self.assertEqual(mode, "pico-trace")
            self.assertTrue((work.parent / "cache.ext4").is_file())
            arms.append(cache_arm)
            log.write_bytes(
                b"\n".join(rows(cache_arm, 1 << 20 if cache_arm == "cold" else 1))
            )
            (work / "transport-complete").touch()
            if cache_arm == "cold":
                raise ValueError("watchdog")

        with (
            tempfile.TemporaryDirectory() as tmp,
            patch("frame_cache_pair.boot", fake),
            redirect_stdout(StringIO()),
        ):
            root = Path(tmp)
            (root / "extra").mkdir()
            for name in ("libvulkan_lvp.so", "libLLVM.so.21.1"):
                (root / "extra" / name).touch()
            with self.assertRaisesRegex(RuntimeError, "Strict failure: cold"):
                compare(root, root / "out")
            self.assertEqual(arms, ["cold", "warm"])
            self.assertEqual(sorted(p.name for p in (root / "out").iterdir()), arms)
            with self.assertRaises(FileExistsError):
                compare(root, root / "out")
