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
from test_frame_first import prefix
from test_frame_scene import trace

DRAW = (2, 4, 5, 6, 12, 15, 16, 17, 18, 7, 8, 14, 15, 16, 17, 18, 9, 10, 11)
FS = (8, 1, 2)
VS = (15, 2, 1)


def rows(
    arm: str,
    samples: list[tuple[int, int, int]],
    phases: tuple[int, ...] = DRAW,
    call: int = 6,
) -> list[bytes]:
    base = trace((51, 6, 8 * 16 + 3))
    slots = [(56, 123, len(phases))]
    ring = []
    ordinal = 8 - phases.count(2)
    for seq, phase in enumerate(phases, 1):
        ordinal += int(phase == 2)
        ns = 123 + 1000 * seq
        value = (seq << 49) | (ordinal << 34) | (phase << 29) | seq
        if seq <= 32:
            ring.append(len(slots))
            slots.append((57, ns, value))
        else:
            pos = ring[(seq - 1) % 32]
            slots[pos] = (57, slots[pos][1], value)
        for start in range(0, len(samples), 3):
            if samples[start][0] == seq:
                word = sum(
                    ((n << 6) | (stage << 4) | result) << (20 * j)
                    for j, (n, stage, result) in enumerate(samples[start : start + 3])
                )
                slots.append((58, ns + 1, word))
    extra = [
        f"TRACE-SLOT {i} {kind} {ns} 42 1 {call if kind == 58 else 6} 1 83 {value}".encode()
        for i, (kind, ns, value) in enumerate(slots, 20)
    ]
    lines = prefix(8, tuple(base[12:23] + extra))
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
            subprocess.run([exe], cwd=tmp, check=True)

    def test_counts(self) -> None:
        valid = rows("warm", [FS, VS])
        self.assertEqual(
            objects(valid, "warm"), {"fragment: carried": 1, "vertex: other": 1}
        )
        for bad in (
            [FS],
            [VS],
            [FS, FS, FS],
            [(8, 2, 2), VS],
            [FS, (15, 1, 2)],
            [FS, (15, 3, 1)],
            [(8, 0, 2), VS],
            [FS, (15, 2, 6)],
            [FS, (14, 2, 1)],
            [FS, VS, (20, 1, 2)],
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                objects(rows("warm", bad), "warm")
        for lines in (
            valid[1:],
            rows("warm", [FS, VS], call=7),
            rows("warm", [FS, VS], DRAW[:4] + (13,) + DRAW[5:]),
        ):
            with self.assertRaises(ValueError):
                objects(lines, "warm")
        with self.assertRaises(ValueError):
            objects(rows("cold", [FS, VS]), "cold")
        for value in (3, -1, 0, 1 << 60):
            malformed = [
                b" ".join([*s.split()[:-1], str(value).encode()])
                if s.startswith(b"TRACE-SLOT ") and s.split()[2] == b"58"
                else s
                for s in valid
            ]
            with self.assertRaises(ValueError):
                objects(malformed, "warm")

    def test_interruption(self) -> None:
        self.assertEqual(
            objects(rows("warm", [FS], DRAW[:14]), "warm"), {"fragment: carried": 1}
        )
        self.assertEqual(
            objects(rows("warm", [FS], DRAW[:15]), "warm"),
            {"fragment: carried": 1, "vertex: unsampled": 1},
        )
        self.assertEqual(
            objects(rows("warm", [FS, VS], DRAW[:15]), "warm")["vertex: other"], 1
        )
        for n in (14, 16):
            with self.assertRaises(ValueError):
                objects(rows("warm", [FS, VS] if n == 14 else [FS], DRAW[:n]), "warm")
        for result, label in ((0, "no object"), (4, "unknown origin"), (5, "multiple")):
            self.assertEqual(
                objects(rows("warm", [(8, 1, result), VS]), "warm"),
                {f"fragment: {label}": 1, "vertex: other": 1},
            )

    def test_wrapped(self) -> None:
        samples = [FS, VS, (27, 1, 3), (34, 2, 2)]
        # Both earliest completions have left the ring; their stage tags
        # survive. The newest vertex is interrupted before sampling.
        self.assertEqual(
            objects(rows("warm", samples + [(46, 1, 3)], DRAW * 2 + DRAW[:15]), "warm"),
            {
                "fragment: carried": 1,
                "vertex: other": 1,
                "fragment: compiled": 2,
                "vertex: carried": 1,
                "vertex: unsampled": 1,
            },
        )
        for end in (13, 14, 15, 16, 17, 18, 19):
            phases = DRAW + DRAW[:end]
            retained = [s for s in samples if s[0] <= len(phases)]
            counts = objects(rows("warm", retained, phases), "warm")
            self.assertEqual(counts["fragment: carried"], 1)
            self.assertEqual(counts["vertex: carried"], int(end >= 15))
        with self.assertRaises(ValueError):
            objects(rows("warm", samples[:-1], DRAW * 2), "warm")
        with self.assertRaises(ValueError):
            objects(rows("warm", [FS, VS, (27, 2, 3), (34, 2, 2)], DRAW * 2), "warm")

    def test_variant_without_llvm(self) -> None:
        phases = DRAW[:6] + DRAW[8:]
        self.assertEqual(
            objects(rows("warm", [(13, 2, 3)], phases), "warm"), {"vertex: compiled": 1}
        )
        with self.assertRaises(ValueError):
            objects(rows("warm", [(7, 1, 2), (13, 2, 3)], phases), "warm")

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
                b"\n".join(
                    rows(
                        cache_arm,
                        [(8, 1, 3), (15, 2, 3)] if cache_arm == "cold" else [FS, VS],
                    )
                )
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
