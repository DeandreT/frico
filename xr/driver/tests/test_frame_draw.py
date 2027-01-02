# SPDX-License-Identifier: MIT
"""Generated postmortem observations only."""

from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import subprocess
import tempfile
import unittest

from frame_draw import describe
from frame_kms_guest import codegen_mode
from frame_selection import cold_codegen
from frame_trace import codegen_verified, decode, report_late
from test_frame_cache import DRAW, rows
from test_frame_first import prefix
from test_frame_scene import trace


def fixture(rows: list[tuple[int, int]], *, same: bool = True) -> list[bytes]:
    base = trace((51, 6, 8 * 16 + 3), same=same)
    extra = [
        f"TRACE-SLOT {i} {56 if i == 20 else 57} {ns} 42 1 6 1 83 {value}".encode()
        for i, (ns, value) in enumerate(rows, 20)
    ]
    return prefix(8, tuple(base[12:23] + extra))


def samples(*phases: int, same: bool = True) -> list[bytes]:
    return fixture(
        [
            (123, len(phases)),
            *[
                (123 + i * 1000, (i << 49) | (8 << 34) | (p << 29) | i)
                for i, p in enumerate(phases, 1)
            ],
        ],
        same=same,
    )


def timing(lines: list[bytes]) -> str:
    return describe(decode(lines, first=True), lines)


class DrawTests(unittest.TestCase):
    def test_engine_after_wrap(self) -> None:
        # Reuse physical slot order; replace the object journal with the
        # one engine observation that would precede LLVM_DONE.
        lines = rows("cold", [(7, 1, 3)], DRAW * 3)
        pos = next(
            i
            for i, s in enumerate(lines)
            if s.startswith(b"TRACE-SLOT ") and s.split()[2] == b"58"
        )
        lines[pos] = b" ".join([*lines[pos].split()[:2], b"59 7210 42 1 6 1 83 192"])
        with redirect_stdout(StringIO()):
            self.assertTrue(codegen_verified(lines, "nopt"))

    def test_cold_launch(self) -> None:
        for mode in ("default", "nopt"):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                marker = root / "frame-codegen"
                self.assertIsNone(codegen_mode(root, False))
                marker.write_text(mode + "\n")
                self.assertEqual(codegen_mode(root, True), mode)
                with self.assertRaises(ValueError):
                    codegen_mode(root, False)
                env = {"LP_NUM_THREADS": "2"}
                cold_codegen(env, marker, root)
                self.assertEqual(
                    env.get("GALLIVM_PERF"), None if mode == "default" else mode
                )
                self.assertEqual(env["LP_NUM_THREADS"], "2")
                self.assertFalse(list(Path(env["MESA_SHADER_CACHE_DIR"]).iterdir()))
                with self.assertRaises(FileExistsError):
                    cold_codegen({}, marker, root)
                with self.assertRaises(ValueError):
                    cold_codegen({"GALLIVM_PERF": "nopt"}, marker, root)
                marker.write_text("other\n")
                with self.assertRaises(ValueError):
                    codegen_mode(root, True)

    def test_engine_argument(self) -> None:
        for stage in (12, 13, 14):
            base = samples(3, 4, 5, 6, stage, 15, 16)
            with redirect_stdout(StringIO()):
                self.assertFalse(codegen_verified(base, "default"))
                for level, mode in ((0, "nopt"), (2, "default")):
                    lines = base.copy()
                    end = lines.index(b"TRACE-END 27")
                    lines[3] = lines[3].replace(b"SLOTS 27", b"SLOTS 28")
                    lines[end : end + 1] = [
                        f"TRACE-SLOT 28 59 7200 42 1 6 1 83 {stage * 16 + level}".encode(),
                        b"TRACE-END 28",
                    ]
                    self.assertTrue(codegen_verified(lines, mode))
                    self.assertFalse(
                        codegen_verified(lines, "default" if not level else "nopt")
                    )
                    with self.assertRaises(ValueError):
                        report_late(lines, first=True)
                    lines[end] = lines[end].replace(b" 83 ", b" 84 ")
                    self.assertFalse(codegen_verified(lines, mode))

    def test_wrapped_native_words(self) -> None:
        here = Path(__file__).parent
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "draw"
            subprocess.run(
                [
                    "cc",
                    "-std=gnu11",
                    "-O2",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    here / "frame_draw_control.c",
                    "-o",
                    exe,
                ],
                check=True,
            )
            rows = [
                (int(a), int(b))
                for a, b in (
                    line.split() for line in subprocess.check_output([exe]).splitlines()
                )
            ]
        result = timing(fixture(rows))
        self.assertIn("5:draw@29", result)
        self.assertIn("8:draw-return@56", result)
        self.assertNotIn("4:submit", result)
        rows[1], rows[2] = rows[2], rows[1]
        self.assertEqual(timing(fixture(rows)), "unknown")

    def test_shader_and_open_submit(self) -> None:
        for shader in (12, 13, 14):
            rows = samples(3, 4, 5, 6, shader, 15, 16, 17, 18, 7, 8)
            text = timing(rows)
            self.assertIn("8:indexed@1", text)
            self.assertIn("8:LLVM@7", text)
            self.assertIn("8:geometry@11", text)
            self.assertNotIn("submit-done", text)
            self.assertIn("unpaired durations unknown", text)
        self.assertIn("8:submit-done@4", timing(samples(2, 4, 5, 10, 11)))

    def test_ambiguity(self) -> None:
        for phases in [
            (4,),
            (2, 5),
            (2, 4, 5, 8, 10),
            (2, 4, 5, 10, 11, 11),
            (2, 4, 5, 6, 12, 16),
            (3, 4, 5, 8, 14, 15, 16, 18),
            (2, 19),
            (1,),
        ]:
            with self.subTest(phases=phases):
                self.assertEqual(timing(samples(*phases)), "unknown")
        lines = samples(2, 4, 5)
        events = decode(lines, first=True)
        self.assertEqual(
            describe(
                events,
                [l for l in lines if not l.startswith(b"BOOT-REAP vrcompositor ")],
            ),
            "unknown",
        )
        last = events[-1]
        for change in (
            {"x": 2},
            {"y": 84},
            {"call": 7},
            {"result": -1},
            {"result": events[-2].result},
            {"result": last.result - 3},
            {"result": last.result + 10000000},
            {"result": last.result - (1 << 34)},
        ):
            self.assertEqual(
                describe([*events[:-1], last._replace(**change)], lines), "unknown"
            )
        self.assertEqual(describe(events[:-1], lines), "unknown")

    def test_gate_unchanged(self) -> None:
        for same in (True, False):
            out = StringIO()
            with redirect_stdout(out), self.assertRaises(ValueError):
                report_late(samples(2, 4, 5, same=same), first=True)
            self.assertIn(
                "8:submit@3" if same else "Draw timing: unknown", out.getvalue()
            )

    def test_invalid_anchors_suppress_timing(self) -> None:
        for kind, field, value in ((11, 6, 7), (41, 6, 7), (12, 8, 2), (13, 6, 9)):
            with self.subTest(kind=kind):
                lines = samples(2, 4, 5)
                for i, line in enumerate(lines):
                    fields = line.split()
                    if fields[:1] == [b"TRACE-SLOT"] and int(fields[2]) == kind:
                        fields[field] = str(value).encode()
                        lines[i] = b" ".join(fields)
                        break
                out = StringIO()
                with redirect_stdout(out), self.assertRaises(ValueError):
                    report_late(lines, first=True)
                self.assertIn("Draw timing: unknown", out.getvalue())
                self.assertNotIn("8:submit@", out.getvalue())

    def test_completed_draw_cursor(self) -> None:
        lines = samples(2, 4, 5, 10, 11)
        events = decode(lines, first=True)
        cursor = next(e for e in events if e.kind == 51)
        for ordinal, stage in (
            (8, 4),
            (8, 2),
            (8, 15),
            (8, 3),
            (8, 9),
            (8, 11),
            (8, 13),
            (9, 4),
        ):
            with self.subTest(ordinal=ordinal, stage=stage):
                events[cursor.slot - 1] = cursor._replace(result=ordinal * 16 + stage)
                result = describe(events, lines)
                if ordinal == 8 and stage in (4, 2, 15):
                    self.assertEqual(result, "unknown")
                else:
                    self.assertIn("8:draw-return@5", result)
