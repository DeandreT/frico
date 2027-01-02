# SPDX-License-Identifier: MIT
"""Generated cache evidence and mock transports only."""

from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from frame_cache_pair import compare, handoff, objects
from frame_kms_guest import CacheTrialFailure, boot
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
    lines.remove(b"FRAME finish 0")
    expected = {"cold": "-", "warm": "a" * 64, "once": "a" * 64, "twice": "b" * 64}[arm]
    lines.insert(0, f"FRAME-CACHE begin {arm} {expected}".encode())
    for name in (b"vrserver", b"vrcompositor"):
        for marker in (b"BOOT-REAP ", b"FRAME-CHILD ", b"FRAME-REAP "):
            line = next(s for s in lines if s.startswith(marker + name + b" "))
            lines.remove(line)
            lines.append(line)
    lines.extend(
        [f"FRAME-CACHE session {arm} 0".encode(), f"FRAME-CACHE drained {arm}".encode()]
    )
    if arm in ("cold", "once"):
        saved = "a" * 64 if arm == "cold" else "b" * 64
        lines.append(f"FRAME-CACHE published {arm} {saved}".encode())
    lines.extend(
        [
            f"FRAME-CACHE cleanup {arm} 0 0".encode(),
            f"FRAME-CACHE end {arm}".encode(),
            b"FRAME finish 0",
        ]
    )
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

    def test_handoff(self) -> None:
        lines = rows("once", [FS, VS])
        self.assertEqual(handoff(lines, "once", "a" * 64), (0, "b" * 64))
        for i, s in enumerate(lines):
            if s.startswith(
                (
                    b"FRAME-CACHE",
                    b"FRAME finish",
                    b"BOOT-REAP",
                    b"FRAME-CHILD",
                    b"FRAME-REAP",
                    b"FRAME-LIVE",
                )
            ):
                with self.subTest(line=s), self.assertRaises(ValueError):
                    handoff(lines[:i] + lines[i + 1 :], "once", "a" * 64)
        for old, new in (
            (b"session once 0", b"session once 1"),
            (b"cleanup once 0 0", b"cleanup once 0 1"),
            (b"pid=42", b"pid=43"),
            (b"b" * 64, b"a" * 64),
        ):
            with self.assertRaises(ValueError):
                handoff([s.replace(old, new) for s in lines], "once", "a" * 64)
        with self.assertRaises(ValueError):
            handoff(lines, "once", "c" * 64)

    def test_failed_session_transport(self) -> None:
        # As in #1622: selection raised before its end marker, but its
        # finally block printed the trace. The reaper waited for the server.
        lines = rows("once", [FS, VS])
        lines.remove(b"FRAME-SELECTION-END")
        changes = {
            b"FRAME-SHUTDOWN 0": b"FRAME-SHUTDOWN 255",
            b"FRAME-CACHE session once 0": b"FRAME-CACHE session once 1",
            b"FRAME finish 0": b"FRAME finish 1",
            b"FRAME-REAP vrserver code=1 status=0": b"FRAME-REAP vrserver code=2 status=6",
            b"BOOT-REAP vrserver 15900000000": b"BOOT-REAP vrserver 21000000001",
        }
        lines = [changes.get(s, s) for s in lines]
        for status in (0, 124):
            with (
                tempfile.TemporaryDirectory() as tmp,
                patch("frame_kms_guest.initramfs"),
                patch("frame_kms_guest.subprocess.Popen") as process,
                redirect_stdout(StringIO()) as output,
            ):
                root = Path(tmp)
                (root / "rootfs-A").touch()
                run = root / "board/run"
                run.mkdir(parents=True)
                for mode in ("first", "prestop", "late"):
                    (run / f"frame-{mode}").touch()
                guest = process.return_value.__enter__.return_value
                guest.stdout = [line + b"\n" for line in lines]
                guest.wait.return_value = status
                with self.assertRaises(CacheTrialFailure if not status else ValueError):
                    boot(
                        root, root, False, root / "log", "pico-trace", cache_arm="once"
                    )
                self.assertEqual((root / "transport-complete").exists(), not status)
                self.assertIn("FRAME-SHUTDOWN 255", output.getvalue())
                self.assertIn("FRAME finish 1", output.getvalue())
                if not status:
                    self.assertEqual(handoff(lines, "once", "a" * 64), (1, "b" * 64))
        lines.remove(b"FRAME-SHUTDOWN 255")
        with self.assertRaises(ValueError):
            handoff(lines, "once", "a" * 64)

    def test_pair(self) -> None:
        arms = []
        defect = ""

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
            data = b"\n".join(
                rows(
                    cache_arm,
                    [(8, 1, 3), (15, 2, 3)] if cache_arm == "cold" else [FS, VS],
                )
            )
            self.assertIn(
                b"FRAME-CACHE begin "
                + cache_arm.encode()
                + b" "
                + (work / "expected").read_bytes(),
                data,
            )
            if cache_arm == "once":
                data = data.replace(b"session once 0", b"session once 1").replace(
                    b"FRAME finish 0", b"FRAME finish 1"
                )
            log.write_bytes(data)
            if defect != "transport":
                (work / "transport-complete").touch()
            if defect == "cleanup":
                log.write_bytes(data.replace(b"cleanup cold 0 0", b"cleanup cold 1 0"))
            if defect == "trace":
                log.write_bytes(data.replace(b"TRACE-END ", b"missing "))
            if cache_arm == "cold":
                raise CacheTrialFailure("watchdog")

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
            arms.clear()
            with self.assertRaisesRegex(RuntimeError, "Strict failure: cold, once"):
                compare(root, root / "three", cumulative=True)
            self.assertEqual(arms, ["cold", "once", "twice"])
            for defect in ("transport", "cleanup", "trace"):
                arms.clear()
                with self.assertRaises((RuntimeError, ValueError)):
                    compare(root, root / defect, cumulative=True)
                self.assertEqual(arms, ["cold"])
