# SPDX-License-Identifier: MIT
"""Generated events, regions, command status and time only; no display or guest."""

from contextlib import redirect_stdout
import ctypes as c
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import ANY, Mock, patch

import seat_settled as arm
import seat_welcome as vis
import welcome_observer as root


class SettledFixture(unittest.TestCase):
    def setUp(self) -> None:
        self.output = self.enterContext(redirect_stdout(io.StringIO()))
        self.frame = bytes(range(218)) * 384, bytes(range(132)) * 55
        self.seq = vis.Sequence(b"".join(self.frame))
        self.x = object.__new__(arm.Settled)
        self.x.connections = {":0": 7}
        self.x.roots = {7: 541}
        self.x.watched = None
        self.x.errors = []
        self.x.first = {7: 1}
        self.events: list[vis.Event] = []
        self.origin = 0
        self.x.watch = Mock()
        self.x.sync = Mock()
        self.x.serial = Mock(return_value=2)
        self.x.pending = Mock(side_effect=lambda conn: len(self.events))
        self.x.read = Mock(
            side_effect=lambda conn, ptr: c.memmove(
                ptr, c.byref(self.events.pop(0)), c.sizeof(vis.Event)
            )
        )
        self.x.attributes = Mock(side_effect=self.attributes)
        self.x.translate = Mock(side_effect=self.translate)
        self.candidates = self.enterContext(
            patch.object(self.x, "candidates", return_value=[(":0", 42)])
        )
        self.enterContext(patch.object(self.x, "steam_class", return_value=True))
        self.draw = self.enterContext(
            patch.object(self.x, "drawables", return_value=[self.frame] * 2)
        )
        self.request = self.enterContext(
            patch.object(arm, "composition", return_value=self.frame)
        )
        self.now = self.enterContext(patch.object(arm, "clock", return_value=0))

    def attributes(self, conn: int, win: int, ptr: c.c_void_p) -> int:
        a = vis.Attributes(width=1280, height=800, map_state=2, root=541)
        c.memmove(ptr, c.byref(a), c.sizeof(a))
        return 1

    def translate(
        self,
        conn: int,
        win: int,
        root_id: int,
        x: int,
        y: int,
        dst: c.c_void_p,
        *rest: object,
    ) -> int:
        c.cast(dst, c.POINTER(vis.I))[0] = self.origin
        return 1

    def sample(self, now: int) -> float:
        self.now.return_value = now
        return self.x.capture(self.seq)

    def event(self, kind: int, x: int = 0) -> None:
        self.events.append(
            vis.Event(
                kind=kind,
                display=7,
                recipient=42,
                window=42,
                x=x,
                width=1280,
                height=800,
            )
        )

    def test_one_pixel_and_independent_verdict(self) -> None:
        for t in (0, 30, 60):
            self.assertEqual(self.sample(t), t)
        self.event(22, 1)
        self.event(22, 0)
        self.assertEqual(self.sample(90), 0)
        self.assertEqual(self.seq.generation, 2)
        self.assertEqual(self.request.call_count, 3)
        trial = arm.Passive()
        for t in (95, 125, 155):
            duration = self.sample(t)
            self.assertEqual(duration, t - 95)
            self.assertFalse(trial.visual_verdict(duration, 2, 300))
        with (
            patch.object(root, "screens"),
            patch.object(root, "clock", return_value=185),
            self.assertRaisesRegex(RuntimeError, "original-discontinuity"),
        ):
            trial.visual_verdict(self.sample(185), 2, 300)
        self.assertIn("settled-pass 2 90", self.output.getvalue())
        self.assertNotIn("visual-pass", self.output.getvalue())

    def test_gap_and_original(self) -> None:
        self.assertEqual(self.sample(1), 0)
        self.assertEqual(self.sample(32), 0)
        for t in (62, 92, 122):
            self.assertEqual(self.sample(t), t - 32)
        self.assertTrue(arm.Passive().visual_verdict(90, self.seq.generation, 300))

    def test_four_checks_before_request(self) -> None:
        for i in range(2):
            for j in range(2):
                frames = [self.frame] * 2
                values = list(self.frame)
                values[j] = bytes(v + 6 for v in values[j])
                frames[i] = values[0], values[1]
                self.draw.return_value = frames
                self.assertEqual(self.sample(0), 0)
        self.request.assert_not_called()
        self.draw.return_value = [self.frame] * 2
        self.request.side_effect = RuntimeError("composition-timeout")
        with self.assertRaisesRegex(RuntimeError, "composition-timeout"):
            self.sample(3)
        self.request.assert_called_once()

    def test_stale_across_reset(self) -> None:
        old = self.frame[0], bytes(x + 1 for x in self.frame[1])
        self.draw.return_value = [old] * 2
        self.request.return_value = old
        self.sample(0)
        self.event(22)
        self.sample(2)
        self.draw.return_value = [self.frame] * 2
        self.request.return_value = self.frame
        self.sample(4)
        self.request.return_value = old
        self.assertEqual(self.sample(20), 0)
        self.assertIn("earlier-composition True", self.output.getvalue())

    def interrupted(self, phase: str, region: int) -> None:
        # A differs from B in just one region and still meets the template.
        old = list(self.frame)
        old[region] = bytes(v + 1 for v in old[region])
        a = tuple(old)
        self.assertEqual(vis.score(a[region], self.frame[region]), ("match", 1.0))
        self.assertEqual(
            vis.score(self.frame[region], self.frame[region]), ("match", 0.0)
        )
        self.draw.return_value = [a, a]
        self.request.return_value = a
        barrier = self.x.barrier

        def interrupt(stage: str) -> bool:
            if stage == phase:
                self.event(22, 1)
                self.event(22)
            return barrier(stage)

        with patch.object(self.x, "barrier", side_effect=interrupt):
            self.assertEqual(self.sample(0), 0)
        self.assertEqual(self.seq.generation, 2)
        self.assertIsNone(self.seq.start)
        self.assertIsNone(self.seq.last)
        self.assertEqual(self.draw.call_count, 1 if phase == "composition" else 2)

        self.draw.return_value = [self.frame, self.frame]
        stale = [self.sample(t) for t in (5, 35, 65, 95)]
        self.assertEqual(stale, [0, 0, 0, 0])
        self.assertIsNone(self.seq.start)
        self.assertIn("earlier-composition True", self.output.getvalue())
        self.request.return_value = self.frame
        fresh = [self.sample(t) for t in (100, 130, 160, 190)]
        self.assertEqual(fresh, [0, 30, 60, 90])
        with (
            patch.object(root, "screens"),
            patch.object(root, "clock", return_value=190),
            self.assertRaisesRegex(RuntimeError, "original-discontinuity"),
        ):
            arm.Passive().visual_verdict(fresh[-1], self.seq.generation, 300)
        self.assertIn("settled-pass 2 90", self.output.getvalue())

    def test_interrupted_composition(self) -> None:
        self.interrupted("composition", 0)

    def test_interrupted_post_read(self) -> None:
        self.interrupted("post-read", 1)

    def test_clean_history_precedes_request_without_credit(self) -> None:
        def inspect() -> tuple[bytes, bytes]:
            self.assertEqual(self.seq.previous, [{region} for region in self.frame])
            self.assertIsNone(self.seq.start)
            self.assertIsNone(self.seq.last)
            return self.frame

        self.request.side_effect = inspect
        self.assertEqual(self.sample(9), 0)
        self.assertEqual(self.seq.start, 9)

    def test_unrounded_threshold(self) -> None:
        left, right = self.frame
        edge = bytes(v + 6 for v in left)
        inside = bytes([edge[0] - 1]) + edge[1:]
        self.assertEqual(vis.score(edge, left), ("different", 6.0))
        self.assertEqual(vis.score(inside, left), ("match", 6.0))
        self.draw.return_value = [(edge, right)] * 2
        self.sample(1)
        self.request.assert_not_called()
        self.draw.return_value = [(inside, right)] * 2
        self.request.return_value = (inside, right)
        self.sample(2)
        self.request.assert_called_once()
        self.assertEqual(self.seq.start, 2)

    def test_unpaired_or_unreadable_cannot_qualify(self) -> None:
        for value in (None, b"", bytes(v + 1 for v in self.frame[1])):
            self.draw.return_value = [self.frame, (self.frame[0], value)]
            self.assertEqual(self.sample(0), 0)
            self.assertIsNone(self.seq.start)
            self.assertFalse(self.seq.previous[1])
        self.request.assert_not_called()

    def test_tainted_pre_read_is_not_history(self) -> None:
        def error(conn: int, win: int) -> list[tuple[bytes, bytes]]:
            self.x.errors.append((conn, 2, win, 3, 73, 0))
            return [self.frame, self.frame]

        self.draw.side_effect = error
        with self.assertRaisesRegex(RuntimeError, "unattributed-x"):
            self.sample(0)
        self.assertEqual(self.seq.previous, [set(), set()])
        self.assertIsNone(self.seq.start)
        self.request.assert_not_called()

    def test_drift_and_post_read(self) -> None:
        self.origin = 1
        with self.assertRaisesRegex(RuntimeError, "geometry-drift"):
            self.sample(0)
        self.request.assert_not_called()
        self.origin = 0
        self.draw.side_effect = [[self.frame] * 2, [self.frame, (self.frame[0], b"")]]
        with self.assertRaisesRegex(RuntimeError, "post-region-drift"):
            self.sample(1)
        self.assertEqual(self.draw.call_count, 2)

    def test_identity_survives_reset(self) -> None:
        self.sample(0)
        self.event(22)
        self.sample(1)
        for found, reason in [
            ([], "window-lost"),
            ([(":0", 42), (":0", 43)], "ambiguous"),
            ([(":0", 43)], "replacement"),
        ]:
            self.candidates.return_value = found
            with self.assertRaisesRegex(RuntimeError, reason):
                self.sample(2)
        self.candidates.return_value = [(":0", 42)]
        self.event(17)
        with self.assertRaisesRegex(RuntimeError, "unattributed-x"):
            self.sample(3)

    def test_post_replacement(self) -> None:
        self.candidates.side_effect = [[(":0", 42)], [(":0", 43)]]
        with self.assertRaisesRegex(RuntimeError, "post-identity"):
            self.sample(0)
        self.assertEqual(self.draw.call_count, 1)

    def mismatch(self, delta: int = 6) -> tuple[bytes, bytes]:
        if self.x.comparison is None:
            self.x.comparison = arm.Comparison(760)
        changed = self.frame[0], bytes(v + delta for v in self.frame[1])
        self.draw.return_value = [changed] * 2
        self.request.return_value = changed
        return changed

    def test_distinct_prior_and_budget(self) -> None:
        a = self.mismatch()
        self.sample(0)
        self.sample(30)
        self.mismatch(7)
        self.request.return_value = a
        self.sample(31)
        self.mismatch(8)
        self.sample(65)
        self.assertEqual(self.request.call_count, 2)
        self.assertEqual(
            [
                s
                for s in self.output.getvalue().splitlines()
                if s.startswith("MISMATCH")
            ],
            ["MISMATCH current", "MISMATCH prior"],
        )
        self.assertIsNone(self.seq.start)

    def test_private_capture_comparison(self) -> None:
        self.sample(0)
        self.sample(30)
        self.request.return_value = self.frame[0], self.frame[1][::-1]
        self.assertEqual(self.sample(60), 0)
        self.event(22)
        self.sample(65)
        self.sample(70)
        rows = [
            line.split("capture-region ")[1]
            for line in self.output.getvalue().splitlines()
            if "capture-region " in line
        ]
        self.assertEqual(len(rows), 8)
        self.assertEqual(
            rows[3], "1 continue spread 131 paired-equal True previous-equal True"
        )
        self.assertEqual(
            rows[5], "1 continue spread 131 paired-equal False previous-equal False"
        )
        self.assertEqual(
            rows[7],
            "2 continue spread 131 paired-equal False previous-equal unobserved",
        )
        self.assertEqual(self.request.call_count, 4)

    def test_ambiguous_graphical_selection(self) -> None:
        self.x.connections = {":0": 7, ":1": 8}
        self.x.watched = ":1", 42
        self.x.inventory = {42: [(":0", "unclassified"), (":1", "steam-class")]}
        with patch.object(self.x, "cardinal", side_effect=[42, 1234, None]):
            self.x.selection()
        self.assertIn("selection ambiguous", self.output.getvalue())
        self.assertNotIn("1234", self.output.getvalue())
        self.assertNotIn("watched", self.output.getvalue())

    def test_role_on_other_server_without_titles(self) -> None:
        self.x.connections = {":0": 7, ":1": 8}
        self.x.watched = ":0", 43
        with (
            patch.object(
                vis.sp,
                "check_output",
                side_effect=[
                    b"",
                    b'  0x2a "private title": ("steam" "Steam")  42x20+0+0  +0+0\n',
                ],
            ),
            patch.object(self.x, "cardinal", side_effect=[42, 0, None]),
        ):
            self.assertEqual(vis.Surfaces.candidates(self.x), [])
            self.x.selection()
        self.assertIn(
            "selection :1 other steam-class gfx empty", self.output.getvalue()
        )
        self.assertNotIn("private", self.output.getvalue())

    def test_missing_or_competing_publishers(self) -> None:
        self.x.connections = {":0": 7, ":1": 8}
        self.x.inventory = {}
        for values, expected in [
            ([None, None], "unknown"),
            ([0, None, None], "empty"),
            ([42, 1, 42, 1], "ambiguous"),
            ([-1, None, None], "ambiguous"),
        ]:
            with (
                patch.object(self.x, "cardinal", side_effect=values),
                redirect_stdout(io.StringIO()) as output,
            ):
                self.x.selection()
            self.assertIn("selection " + expected, output.getvalue())

    def test_cardinal_shape_and_release(self) -> None:
        self.x.atom = Mock(return_value=15)
        self.x.release = Mock()
        value = vis.U(42)
        for kind, width, count, tail, expected in (
            (6, 32, 1, 0, 42),
            (6, 32, 0, 0, 0),
            (0, 0, 0, 0, None),
            (6, 8, 1, 0, -1),
            (6, 32, 1, 4, -1),
            (33, 32, 1, 0, -1),
        ):

            def read(
                *args: object, fields: tuple[int, ...] = (kind, width, count, tail)
            ) -> int:
                for dest, number, ty in zip(
                    args[-5:],
                    (*fields, c.addressof(value)),
                    (vis.U, vis.I, vis.U, vis.U, vis.P),
                    strict=True,
                ):
                    assert isinstance(dest, type(c.byref(value)))
                    c.cast(dest, c.POINTER(ty))[0] = number
                return 0

            self.x.get_property = read
            self.assertEqual(self.x.cardinal(7, b"GENERATED"), expected)
        self.assertEqual(self.x.release.call_count, 6)

    def test_generation_isolation_and_no_replay(self) -> None:
        a = self.mismatch()
        self.sample(0)
        self.event(22)
        self.sample(5)
        self.mismatch(8)
        self.request.return_value = a
        self.sample(36)
        self.assertEqual(self.seq.generation, 2)
        self.assertEqual(self.request.call_count, 2)
        self.assertIn("MISMATCH different", self.output.getvalue())
        self.assertNotIn("MISMATCH prior", self.output.getvalue())

    def test_reobserved_pair_is_prior_without_duplicate_request(self) -> None:
        a = self.mismatch()
        self.sample(0)
        self.event(22)
        self.sample(5)
        self.sample(35)
        self.mismatch(8)
        self.request.return_value = a
        self.sample(36)
        self.assertEqual(self.request.call_count, 2)
        self.assertIn("MISMATCH prior", self.output.getvalue())

    def test_no_proxy_and_no_starvation(self) -> None:
        self.sample(0)
        self.sample(30)
        self.mismatch()
        self.request.side_effect = RuntimeError("private")
        self.assertEqual(self.sample(35), 0)
        self.assertIsNone(self.seq.start)
        self.assertIn("MISMATCH incomplete", self.output.getvalue())
        self.assertNotIn("private", self.output.getvalue())
        self.request.side_effect = None
        self.mismatch(9)
        self.sample(64)
        self.assertEqual(self.request.call_count, 3)
        self.draw.return_value = [self.frame] * 2
        self.request.return_value = self.frame
        self.assertEqual([self.sample(t) for t in (65, 95, 125, 155)], [0, 30, 60, 90])

    def test_paired_nonuniform_and_reserve(self) -> None:
        a = self.mismatch()
        left, right = a
        for bad in [
            (left, None),
            (bytes(len(left)), right),
            (left, bytes(len(right))),
            (right, left),
        ]:
            self.draw.return_value = [bad] * 2
            self.sample(1)
        self.draw.return_value = [a, (left, bytes(v + 1 for v in right))]
        self.sample(2)
        self.draw.return_value = [a, a]
        self.sample(641)
        self.request.assert_not_called()
        self.assertNotIn("MISMATCH", self.output.getvalue())

    def test_probe_change_and_strict_stale_history(self) -> None:
        a = self.mismatch()
        old = self.frame[0], bytes(v + 1 for v in self.frame[1])
        self.draw.side_effect = [[a, a], [old, old]]
        self.sample(0)
        self.assertIn("MISMATCH changed", self.output.getvalue())
        self.draw.side_effect = None
        self.draw.return_value = [self.frame] * 2
        self.request.return_value = old
        self.sample(10)
        self.assertIsNone(self.seq.start)
        self.assertIn("earlier-composition True", self.output.getvalue())

    def test_probe_timing_and_post_read(self) -> None:
        a = self.mismatch()

        def late() -> tuple[bytes, bytes]:
            self.now.return_value = 30.00001
            return a

        self.request.side_effect = late
        self.sample(0)
        self.mismatch(7)
        self.request.side_effect = None
        self.draw.side_effect = [self.draw.return_value, [a, (a[0], None)]]
        self.sample(62)
        self.assertEqual(self.output.getvalue().count("MISMATCH incomplete"), 2)

    def test_unsupported_post_read_is_incomplete_before_changed(self) -> None:
        a = self.mismatch()
        self.draw.side_effect = [[a, a], [self.frame, (b"", a[1])]]
        self.assertEqual(self.sample(0), 0)
        self.assertIn("MISMATCH incomplete", self.output.getvalue())
        self.assertNotIn("MISMATCH changed", self.output.getvalue())
        self.assertIsNone(self.seq.start)

    def test_probe_interrupted_then_replaced(self) -> None:
        a = self.mismatch()

        def configure() -> tuple[bytes, bytes]:
            self.event(22)
            return a

        self.request.side_effect = configure
        self.sample(0)
        self.assertEqual(self.seq.generation, 2)
        self.request.side_effect = None
        self.mismatch(7)
        self.candidates.side_effect = [[(":0", 42)], [(":0", 43)]]
        with self.assertRaisesRegex(RuntimeError, "post-identity"):
            self.sample(35)
        self.assertNotIn("MISMATCH", self.output.getvalue())

    def test_fixed_roles_only_once(self) -> None:
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(root, "STEAM", folder))
        (folder / "logs").mkdir()
        (folder / "logs/webhelper_js.txt").write_bytes(
            b"asset /oobe/1/network\nBViewingPreLoginRoute /oobe/1\n"
            b"[2026-01-01] BViewingPreLoginRoute /oobe/1/language\r\n"
            b"BViewingPreLoginRoute /oobe/1/network?private\n"
            b"copy BViewingPreLoginRoute /oobe/1/network\n"
            b"BViewingPreLoginRoute /oobe/1/timezone"
        )
        roles: set[str] = set()
        for _ in range(2):
            root.markers(roles)
        self.assertEqual(roles, {"welcome", "language"})
        self.assertEqual(self.output.getvalue(), "")

    def test_root_accepts_only_checked_zero_same_generation(self) -> None:
        trial = arm.Passive()
        trial.roles = set()
        trial.pair = trial.helper = Mock()
        self.enterContext(patch.object(root, "home", return_value=True))
        self.enterContext(patch.object(root.Path, "read_text", return_value="1.0"))
        self.enterContext(patch.object(root.Path, "is_socket", return_value=True))
        self.enterContext(patch.object(root, "clock", return_value=100))
        self.enterContext(patch.object(root, "screens"))
        self.enterContext(
            patch.object(root, "seat", return_value=(0, 0, 0, (7,), [(8,), (9,)]))
        )
        self.enterContext(
            patch.object(
                root,
                "unit",
                return_value={
                    "SubState": "running",
                    "TimeoutStartUSec": "540s",
                    "Result": "success",
                    "NRestarts": "0",
                },
            )
        )
        self.enterContext(
            patch.object(root, "command", return_value="GAMESCOPE_WAYLAND_DISPLAY=test")
        )
        live = self.enterContext(patch.object(trial, "live", return_value=True))
        spawn = self.enterContext(patch.object(root.sp, "Popen"))
        self.enterContext(patch.object(root.time, "sleep", side_effect=TimeoutError))
        for rows in (
            "MISMATCH current\nINTERVAL 90 1\n",
            "MISMATCH current\nINTERVAL 0 2\n",
            "MISMATCH prior\nMISMATCH prior\nINTERVAL 0 1\n",
        ):
            spawn.return_value.stdout = io.StringIO(rows)
            with self.assertRaisesRegex(RuntimeError, "diagnostic"):
                trial.observe()
        rows = "MISMATCH current\nINTERVAL 0 1\n"
        spawn.return_value.stdout = io.StringIO(rows)
        live.side_effect = [True, True, True, False]
        with self.assertRaisesRegex(RuntimeError, "post-capture"):
            trial.observe()
        self.assertNotIn("mismatch-result", self.output.getvalue())
        live.side_effect = None
        spawn.return_value.stdout = io.StringIO(rows)
        with self.assertRaises(TimeoutError):
            trial.observe()
        self.assertIn("SEAT_MISMATCH_UNTIL=860", spawn.call_args.args[0])
        self.assertIn("mismatch-result 1 current", self.output.getvalue())


class Transfer(unittest.TestCase):
    def setUp(self) -> None:
        self.enterContext(patch.object(vis, "pending", False))
        self.output = self.enterContext(redirect_stdout(io.StringIO()))
        self.helper = Mock()
        self.enterContext(patch.dict(sys.modules, seat_capture=self.helper))
        self.record = {
            "request": 1.0,
            "first": None,
            "completion": 3.0,
            "exit": 3.1,
            "cleanup": 3.2,
            "returncode": 0,
            "forced": False,
            "bytes": 9,
            "outcome": "ok",
        }
        self.error: Exception | None = None
        self.helper.capture.side_effect = self.capture

    def capture(self, runtime: Path, timeout: float, *, report: object) -> bytes:
        self.assertEqual(runtime, Path("/run/user/1000"))
        self.assertEqual(timeout, 22)
        assert callable(report)
        report(self.record)
        if self.error:
            raise self.error
        return b"generated"

    def test_shared_budget_and_decode(self) -> None:
        with patch.object(vis, "png") as decode:
            self.assertIs(arm.composition(), decode.return_value)
            self.helper.capture.assert_called_once_with(
                Path("/run/user/1000"), timeout=22, report=ANY
            )
            decode.assert_called_once_with(b"generated")
        self.assertIn(
            "request 1.0 first None completion 3.0 exit 3.1 cleanup 3.2",
            self.output.getvalue(),
        )
        self.assertNotIn("terminal", self.output.getvalue())

    def test_no_fallback(self) -> None:
        self.record.update(
            first=2.1, completion=None, forced=True, returncode=-9, outcome="timeout"
        )
        self.error = TimeoutError("private")
        with self.assertRaises(TimeoutError):
            vis.request()
        with self.assertRaisesRegex(RuntimeError, "composition-unresolved"):
            arm.composition()
        self.helper.capture.assert_called_once()
        self.assertIn("first 2.1 completion None", self.output.getvalue())
        self.assertIn("returncode -9 forced True", self.output.getvalue())
        self.assertNotIn("private", self.output.getvalue())

    def test_event_does_not_override_failure(self) -> None:
        self.record.update(outcome="failed")
        self.error = RuntimeError("initial-failure")
        with self.assertRaisesRegex(RuntimeError, "initial-failure"):
            arm.composition()
        self.assertIn("typed-transfer failed", self.output.getvalue())

    def test_missing_event(self) -> None:
        self.record.update(completion=None)
        with self.assertRaisesRegex(RuntimeError, "composition-receipt"):
            vis.request()

    def test_bad_decode(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "png-header"):
            arm.composition()
        self.helper.capture.assert_called_once()
