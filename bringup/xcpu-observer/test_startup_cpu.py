# SPDX-License-Identifier: MIT
"""Only generated manager replies, synthetic trees and a private child."""

from contextlib import ExitStack
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import startup_cpu as cpu

FIRST = cpu.Unit("1" * 32, "start-pre")
NEXT = cpu.Unit("2" * 32, "active")


class Startup(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.leaf = self.root / "leaf"
        self.leaf.mkdir()
        self.proc = self.root / "56789"
        self.proc.mkdir()
        (self.proc / "exe").symlink_to(cpu.EXE)
        (self.proc / "cgroup").write_text(f"0::{cpu.GROUP}\n")
        (self.leaf / "cgroup.procs").write_text("56789\n")
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.object(cpu, "PROC", self.root))
        stack.enter_context(patch.object(cpu, "LEAF", self.leaf))

    def test_manager(self) -> None:
        reply = (
            f"ActiveState=activating\nSubState=start-pre\nControlGroup={cpu.GROUP}\n"
            f"InvocationID={FIRST.invocation}\n"
        )
        with patch.object(subprocess, "check_output") as show:
            show.return_value = reply.encode()
            self.assertEqual(cpu.manager(), FIRST)
            for key, bad in [
                (cpu.GROUP, cpu.GROUP + "/child"),
                (FIRST.invocation, "0" * 32),
                ("activating", "failed"),
                (FIRST.invocation, "unknown"),
            ]:
                show.return_value = reply.replace(key, bad).encode()
                self.assertRaises(ValueError, cpu.manager)
            show.side_effect = subprocess.TimeoutExpired("generated", 1)
            self.assertRaises(subprocess.TimeoutExpired, cpu.manager)

    def test_exact_leaf_and_executable(self) -> None:
        self.assertEqual(cpu.compositor(self.leaf), self.proc)
        with ExitStack() as stack:
            proc, leaf = cpu.pin(self.proc, stack), cpu.pin(self.leaf, stack)
            cpu.check(proc, leaf)
            (self.proc / "cgroup").write_text(f"0::{cpu.GROUP}/child\n")
            self.assertRaises(ValueError, cpu.check, proc, leaf)
            (self.proc / "cgroup").write_text(f"0::{cpu.GROUP}\n")
            self.leaf.rename(self.root / "old")
            self.leaf.mkdir()
            self.assertRaises(ValueError, cpu.check, proc, leaf)
        (self.leaf / "cgroup.procs").write_text("56789\n")
        (self.proc / "exe").unlink()
        (self.proc / "exe").symlink_to("/other/vrcompositor")
        self.assertIsNone(cpu.compositor(self.leaf))
        (self.proc / "exe").unlink()
        (self.proc / "exe").symlink_to(cpu.EXE)
        (self.root / "2").symlink_to(self.proc)
        (self.leaf / "cgroup.procs").write_text("56789\n2\n")
        self.assertRaises(ValueError, cpu.compositor, self.leaf)

    def test_render_client(self) -> None:
        (self.proc / "fd").mkdir()
        (self.proc / "fdinfo").mkdir()
        (self.proc / "fd/3").symlink_to("/dev/dri/renderD128")
        info = self.proc / "fdinfo/3"
        info.write_text(
            "drm-driver:\tmsm\ndrm-client-id:\t45\ndrm-engine-gpu:\t4000 ns\n"
        )
        before = cpu.gpu(self.proc)
        self.assertEqual(cpu.progress(before, before), "unchanged")
        self.assertEqual(cpu.progress(before, {45: 5000}), "advanced")
        for after in ({}, {46: 5000}, {45: 1}):
            self.assertEqual(cpu.progress(before, after), "unavailable")
        info.write_text(
            "drm-driver:\tother\ndrm-client-id:\t45\ndrm-engine-gpu:\t5000 ns\n"
        )
        self.assertEqual(cpu.gpu(self.proc), {})

    def test_real_child_and_exit(self) -> None:
        # Block on stdin between reads, then consume a known minimum thread CPU.
        code = """
import sys,time
print('ready',flush=True)
sys.stdin.readline()
end=time.thread_time()+0.035
while time.thread_time()<end: pass
print('done',flush=True)
sys.stdin.readline()
"""
        with (
            subprocess.Popen(
                [sys.executable, "-IBc", code],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
            ) as child,
            ExitStack() as stack,
        ):
            assert child.stdin and child.stdout
            try:
                self.assertEqual(child.stdout.readline(), b"ready\n")
                task = cpu.pin(Path(f"/proc/{child.pid}/task/{child.pid}"), stack)
                a = cpu.read_thread(task)
                child.stdin.write(b"go\n")
                child.stdin.flush()
                self.assertEqual(child.stdout.readline(), b"done\n")
                b = cpu.read_thread(task)
                self.assertGreater(b.ticks, a.ticks)
                self.assertGreaterEqual(b.switches, a.switches)
                child.stdin.close()
                self.assertEqual(child.wait(timeout=5), 0)
                self.assertRaises(OSError, cpu.read_thread, task)
            finally:
                if child.poll() is None:
                    child.kill()

    def test_same_number_replacement_and_no_cross_thread_sum(self) -> None:
        task = self.proc / "task"
        task.mkdir()

        def write(name: str, ticks: int, switches: int) -> None:
            path = task / name
            path.mkdir(exist_ok=True)
            (path / "stat").write_text(f"1 (a ) b) S {'0 ' * 10}{ticks} 2\n")
            (path / "status").write_text(f"voluntary_ctxt_switches:\t{switches}\n")

        write("3", 40, 10)
        write("4", 1, 2)

        def advance(_: float) -> None:
            if (self.proc / "dead").exists():
                return
            dead = self.proc / "dead"
            (task / "3").rename(dead)
            (dead / "stat").unlink()
            write("3", 500, 500)
            write("4", 5, 5)

        with (
            patch.object(
                cpu, "check", side_effect=[None, None, None, None, ValueError]
            ),
            patch.object(time, "sleep", side_effect=advance),
            patch.object(time, "monotonic", return_value=1),
        ):
            values, gaps = cpu.window(self.proc, self.leaf, 5)
        self.assertEqual([(v.ticks, v.switches) for v in values], [(4, 3)])
        self.assertGreater(gaps, 0)

    def test_brackets_and_replacement(self) -> None:
        sample = cpu.Interval(11, 11.05, 4, 2, "advanced")
        with (
            patch.object(
                cpu, "manager", side_effect=[FIRST, FIRST, FIRST, NEXT, NEXT, NEXT]
            ),
            patch.object(cpu, "window", side_effect=[([sample], 0), ([], 1)] * 2),
            patch.object(cpu, "check"),
            patch.object(time, "sleep"),
            patch.object(time, "monotonic", return_value=10),
            patch.object(Path, "samefile", side_effect=[True, True, False, True, True]),
        ):
            summary = cpu.Summary()
            output = "\n".join(cpu.observe(summary))
        with patch.object(cpu, "HZ", 100):
            self.assertEqual(
                summary.encode(),
                b"CPU1 2 4 0\n1 start-pre 50 40 2 advanced\n2 active 50 40 2 advanced\n",
            )
        self.assertIn("invocation 1, lifetime 1, start-pre", output)
        self.assertIn("invocation 2, lifetime 2, active", output)
        self.assertEqual(output.count("voluntary 2, MSM advanced"), 2)
        for secret in ("56789", cpu.EXE, FIRST.invocation, NEXT.invocation, cpu.GROUP):
            self.assertNotIn(secret, output)
        for closing in (NEXT, OSError()):
            rows: list[str] = []
            summary = cpu.Summary(lives=1)
            with (
                patch.object(cpu, "manager", side_effect=[closing]),
                patch.object(cpu, "window", return_value=([sample], 0)),
            ):
                self.assertEqual(
                    cpu.sample_lifetime(
                        self.proc,
                        self.leaf,
                        FIRST,
                        10,
                        time.monotonic() + 1,
                        "attempt",
                        rows,
                        summary,
                    ),
                    1,
                )
            self.assertIn("discarded", rows[0])
            self.assertNotIn("CPU", rows[0])
            self.assertEqual(summary.discarded, 1)
            self.assertFalse(summary.peaks)

    def test_session_publication(self) -> None:
        result = self.root / "summary"
        result.write_bytes(b"old")

        def sample(summary: cpu.Summary) -> list[str]:
            self.assertFalse(result.exists())
            summary.gaps = 3
            return ["not published"]

        with patch.object(cpu, "observe", side_effect=sample):
            cpu.publish(self.root)
        self.assertEqual(result.read_bytes(), b"CPU1 0 3 0\n-\n-\n")
        self.assertEqual(result.stat().st_mode & 0o777, 0o600)

    def test_no_service_is_unavailable(self) -> None:
        with (
            patch.object(cpu, "LEAF", self.root / "absent"),
            patch.object(time, "monotonic", side_effect=[0, 1, 46]),
            patch.object(time, "sleep"),
            patch.object(cpu, "manager") as manager,
        ):
            rows = cpu.observe()
        manager.assert_not_called()
        self.assertIn("unavailable", rows[0])
        self.assertIn("0/2", rows[-1])

    def test_retained_invocation_and_transition(self) -> None:
        active = cpu.Unit(FIRST.invocation, "active")
        with (
            patch.object(
                cpu, "manager", side_effect=[FIRST, active, active, active, active]
            ),
            patch.object(
                cpu,
                "window",
                side_effect=[
                    ([cpu.Interval(1, 1.06, 5, 0, "unavailable")], 0),
                    ([], 1),
                    ([], 1),
                ],
            ),
            patch.object(cpu, "check"),
            patch.object(time, "sleep"),
            patch.object(time, "monotonic", return_value=0),
            patch.object(Path, "samefile", side_effect=[True, True, False, True]),
        ):
            rows = cpu.observe()
        self.assertIn("invocation 1, lifetime 1, transition", rows[0])
        self.assertIn("invocation 1, lifetime 2, active: unavailable", rows[2])


if __name__ == "__main__":
    unittest.main()
