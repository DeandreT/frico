# SPDX-License-Identifier: MIT
import contextlib
import hashlib
import io
import math
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

score = runpy.run_path(str(Path(__file__).with_name("hand_score.py")))
guest = runpy.run_path(str(Path(__file__).with_name("hand_guest.py")))


def pose(degrees: float = 0, speed: float = 0) -> list[float]:
    c, s = math.cos(math.radians(degrees)), math.sin(math.radians(degrees))
    return [c, 0, s, 0, 0, 1, 0, 0, -s, 0, c, 0, 0, 0, 0, 0, math.radians(speed), 0]


class HandTest(unittest.TestCase):
    def test_background_dispatch(self) -> None:
        # Marker after sleep 149 is visible to the last poll; after 150 it
        # reaches the ordinary log observer only. Never backdate the hit.
        for early, arrival, polls, skip in (
            (False, 0, 0, False),
            (True, 0, 0, True),
            (True, 149, 149, True),
            (True, 150, 150, False),
            (True, None, 150, False),
            (False, None, 150, False),
        ):
            with self.subTest(early=early, arrival=arrival):
                self.check_dispatch(early, arrival, polls, skip)

    def check_dispatch(
        self, early: bool, arrival: int | None, polls: int, skip: bool
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "server.log"
            marker = b"Initializing Pulse Audio\n"
            log.write_bytes(marker if arrival == 0 else b"Starting\n")
            events = guest["ServerEvents"](log)
            sleeps: list[float] = []

            def sleep(seconds: float) -> None:
                sleeps.append(seconds)
                if len(sleeps) == arrival:
                    with log.open("ab") as output:
                        output.write(marker)

            text = io.StringIO()
            with (
                contextlib.redirect_stdout(text),
                patch("time.sleep", sleep),
                patch("subprocess.Popen") as launch,
            ):
                client = guest["launch_client"](events, early)
            self.assertIs(client, launch.return_value)
            launch.assert_called_once_with(["/run/raw_hands"])
            self.assertEqual(sleeps, [0.1] * polls + ([] if skip else [1]))
            self.assertEqual("pulse-init" in events.seen, arrival is not None)
            if early:
                self.assertIn(f"skipped-delay {skip}", text.getvalue())

    def test_partial_and_missing_are_distinct(self) -> None:
        fields = " ".join(["0"] * 18)
        line = "100 200 1 2" + "".join(
            f" | {i} 2 {i} 1 1 200 {fields}" for i in range(3)
        )
        short = line.rsplit(" | ", 1)[0]
        failures: list[str] = []
        with contextlib.redirect_stdout(io.StringIO()):
            accepted = score["complete_queries"](
                [line + "\n", short + "\n", line[:-2] + "\n", short], 0, failures
            )
        self.assertEqual(len(accepted), 1)
        self.assertCountEqual(
            failures, ["missing slot", "malformed record", "unterminated record"]
        )

    def test_quit_labels(self) -> None:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            labels = guest["markers"](
                "runtime",
                "Shutting down server after 20 seconds waiting for a foreground app\nSending Quit event to secret\nKilling process secret\n",
            )
        self.assertEqual(
            set(labels),
            {"idle-shutdown", "foreground-wait", "sent-quit", "force-termination"},
        )
        self.assertNotIn("secret", out.getvalue())

    def test_pulse_labels(self) -> None:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            labels = guest["markers"](
                "stdio",
                "Assertion '!e->dead' failed at private/pulse/mainloop.c:42, function mainloop_defer_enable(). Aborting.\n"
                "Assertion 'other' failed at private/pulse/mainloop.c:2, function mainloop_defer_enable().\n"
                "Assertion '!e->dead' failed at private/other.c:2\n",
            )
            runtime = guest["markers"](
                "runtime",
                "AUDIO: Initializing Pulse Audio\nAUDIO: Pulse context ready\nUninitializing Pulse Audio\nFinished cleaning up audio defaults",
            )
        self.assertEqual(
            labels, {"pulse-defer-dead": 1, "pulse-mainloop-assert": 1, "assertion": 1}
        )
        self.assertEqual(
            list(runtime), ["pulse-init", "pulse-ready", "pulse-uninit", "audio-clean"]
        )
        self.assertNotIn("private", out.getvalue())

    def test_attribution(self) -> None:
        confirm = guest["confirmed"]
        self.assertTrue(confirm(50, 50, True))
        self.assertFalse(confirm(50, 51, True))
        self.assertFalse(confirm(50, None, False))
        self.assertFalse(confirm(50, 50, False))
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            guest["markers"](
                "stdio",
                "FIXTURE SSC close\nsensitive: double free detected in tcache 2\nSIGABRT",
            )
        self.assertIn("['ssc-close', 'double-free', 'signal']", output.getvalue())
        self.assertNotIn("sensitive", output.getvalue())

    def trial(
        self, swap: bool = False, leak: bool = False, reverse: bool = False
    ) -> None:
        group = []
        for t in range(6500, 7801, 20):
            left = pose((t - 6500) * (-1 if reverse else 1) / 32, 31.25)
            right = left if leak else pose()
            group.append(
                (
                    t,
                    1,
                    (2, 1) if swap else (1, 2),
                    {
                        0: ((1, 0, 1, 1, 200), pose()),
                        1: ((2, 1, 1, 1, 200), left),
                        2: ((2, 2, 1, 1, 200), right),
                    },
                )
            )
        with contextlib.redirect_stdout(io.StringIO()):
            score["phase_check"](
                3, group, (1, 2), {1: dict.fromkeys(range(6000, 8000, 4), 31.25)}
            )

    def test_isolated(self) -> None:
        self.trial()

    def test_swapped(self) -> None:
        with self.assertRaisesRegex(ValueError, "role"):
            self.trial(swap=True)

    def test_leak(self) -> None:
        with self.assertRaisesRegex(ValueError, "cross-talk"):
            self.trial(leak=True)

    def test_direction(self) -> None:
        with self.assertRaisesRegex(ValueError, "signed motion"):
            self.trial(reverse=True)

    def transport(self, epoch: int = 0) -> tuple[list[str], list[str]]:
        radio = []
        data = []
        for ms in range(0, 18000, 4):
            now = epoch + ms
            if ms % 20 == 0:
                radio.extend(
                    f"{now * 19200} {r} {int(2000 <= ms < 16000)}" for r in (1, 2)
                )
            line = f"{(now + 2) * 19200} {(now + 2) * 1000000} {(now + 2) * 19200}"
            if 4000 <= ms < 14000:
                body = b""
                for role in [1, 2] if ms < 12000 else [2]:
                    z = (
                        [0, 0, 0, -256, 0, 256, 0]
                        if role == 1
                        else [0, 0, 0, 0, 256, -256, 0]
                    )[ms // 2000]
                    body += struct.pack(
                        "<BBB H 7h H",
                        21,
                        0,
                        128 + role,
                        1000,
                        0,
                        0,
                        z,
                        0,
                        0,
                        -1024,
                        0,
                        (ms - 4000) // 4,
                    )
                raw = struct.pack("<B3xQB", 90, (now + 1) * 1000, len(body)) + body
                line += f" {(now + 1) * 19200}:{raw.hex()}"
            data.append(line)
        return radio, data

    def test_bracket_preserves_diagnostics(self) -> None:
        radio, data = self.transport()
        # A single 3 ms bracket, without changing the measurement timestamps.
        fields = data[1600].split()
        fields[2] = str(int(fields[0]) + 57600)
        data[1600] = " ".join(fields)

        def diagnostic() -> None:
            failures: list[str] = []
            rates = score["check_input"](0, 0, radio, data, failures)
            group = [
                (
                    t,
                    1,
                    (1, 2),
                    {
                        0: ((1, 0, 1, 1, 200), pose()),
                        1: ((2, 1, 1, 1, 200), pose((t - 6500) / 32, 31.25)),
                        2: ((2, 2, 1, 1, 200), pose()),
                    },
                )
                for t in range(6500, 7801, 20)
            ]
            score["phase_check"](3, group, (1, 2), rates)
            score["require"](not failures, str(failures))

        output = io.StringIO()
        with contextlib.redirect_stdout(output), self.assertRaises(SystemExit):
            guest["finish"](True, diagnostic)
        text = output.getvalue()
        self.assertIn("violations 1 first ms 6402", text)
        self.assertIn("40.625 40.625", text)
        self.assertIn("UNQUALIFIED scoring False lifecycle True", text)

    def test_transport(self) -> None:
        radio, data = self.transport()
        with contextlib.redirect_stdout(io.StringIO()):
            check = score["check_input"]
            check(0, 0, radio, data)
            with self.assertRaisesRegex(ValueError, "absent"):
                check(0, 0, radio, data[:1000])
            delayed = data[1000].split()
            data[1000] = " ".join(
                [str(4030 * 19200), "4030000000", str(4030 * 19200), delayed[-1]]
            )
            with self.assertRaisesRegex(ValueError, "stale"):
                check(0, 0, radio, data)


class RecoveryTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.run_dir = self.home / "run"
        self.run_dir.mkdir()
        self.src = Path(__file__).resolve().parent
        self.recovery = runpy.run_path(str(self.src / "hand_recovery.py"))
        self.hands = self.home / "hands.txt"
        self.hands.write_text("750000000 14400000 750000000\n")
        with self.hands.open("a") as stream:
            for ms in range(0, 18000, 20):
                phase = ms // 2000
                ns = (1000 + ms) * 1000000
                line = f"{ns} {ns + 1000000} 1 2"
                for role in range(3):
                    on = int(not role or 1 <= phase <= 7)
                    fresh = int(not role or 2 <= phase < 5 + role)
                    rate = {
                        (3, 1): 31.25,
                        (4, 2): -31.25,
                        (5, 1): -31.25,
                        (5, 2): 31.25,
                    }.get((phase, role), 0)
                    line += f" | {role} {2 if role else 1} {role} {on} {fresh} {201 - fresh} "
                    line += " ".join(map(str, pose(rate * (ms % 2000) / 1000, rate)))
                print(line, file=stream)
        (self.run_dir / "start.tick").write_text("19200000\n")
        for name, lines in zip(
            ("radio", "transport"), HandTest().transport(1000), strict=True
        ):
            data = "\n".join(lines) + "\n"
            (self.run_dir / name).write_text(data)
            (self.run_dir / (name + ".closed")).write_text(
                f"19200000 364800000 {len(data)}\n"
            )
        guest["client_receipt"](0, True, self.home)

    def recover(self, expected: int) -> str:
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(
                self.recovery["recover"](self.run_dir, self.home), expected
            )
        self.assertNotIn("final PASS", output.getvalue())
        return output.getvalue()

    def test_success(self) -> None:
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            guest["finish"](True, lambda: score["score"](self.run_dir, self.home))
        self.assertIn("final PASS", output.getvalue())
        self.assertIn("provisional scoring complete", self.recover(0))

    def check_manifest(self, mode: str) -> None:
        session = (self.src / "pico_server.sh").read_text()
        block = session[
            session.index("if [[ -f /run/hand_recovery.py") : session.index(
                "export DISPLAY="
            )
        ]
        block = (
            block.replace("/run/", "./run/")
            .replace("/usr/", "./usr/")
            .replace("/opt/", "./opt/")
        )
        files = [
            "run/" + name
            for name in (
                "session",
                "sensors.so",
                "native_pose.py",
                "hand_guest.py",
                "hand_score.py",
                "pose_support.py",
                "raw_hands",
                "raw_clock",
                "hand_recovery.py",
            )
        ] + [
            "usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so",
            "opt/steamvr/bin/linuxarm64/vrserver",
            "opt/steamvr/bin/linuxarm64/libopenvr_api.so",
            "opt/steamvr/bin/linuxarm64/vrclient.so",
        ]
        if mode.startswith("aim-"):
            (self.run_dir / "hand-early-background").touch()
            files += [
                "run/aim_score.py",
                "run/first_use.json",
                "run/first_hmd.json",
                "run/first_controller.json",
            ]
        entries = []
        for name in files:
            path = self.home / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("#!/bin/sh\nexit 0\n")
            if name == "run/raw_clock":
                path.chmod(0o700)
            if (mode == "subset" and name == "run/hand_recovery.py") or (
                mode == "aim-subset" and name == "run/first_controller.json"
            ):
                # sha256sum ignores this comment despite the aligned filename.
                entries.append("#" + "0" * 63 + f"  ./{name}\n")
            else:
                entries.append(
                    f"{hashlib.sha256(path.read_bytes()).hexdigest()}  ./{name}\n"
                )
        if mode == "bad":
            (self.run_dir / "hand_recovery.py").write_text("modified")
        if mode != "absent":
            (self.run_dir / "driver.sha256").write_text("".join(entries))
        result = subprocess.run(
            ["bash", "-eu", "-c", "XDG_RUNTIME_DIR=run/user/1000\n" + block],
            cwd=self.home,
            capture_output=True,
            check=False,
        )
        self.assertEqual(
            result.returncode == 0, mode in ("verified", "aim-verified"), result.stderr
        )

    def test_action_manifest(self) -> None:
        runtime = self.run_dir / "user/1000"
        runtime.mkdir(parents=True)
        self.check_manifest("aim-subset")
        self.assertFalse((runtime / "hand-manifest-verified").exists())
        self.check_manifest("aim-verified")
        self.assertTrue((runtime / "hand-manifest-verified").is_dir())

    def test_stalled_and_abnormal_server(self) -> None:
        # Run the PID 1 wait/exit path with a short-lived stand-in for the
        # session. A real timeout terminates the stalled synthetic child.
        init = (self.src / "pico_server_init.sh").read_text()
        tail = init.split("\nstatus=0\n", 1)[1]
        setup = init[
            init.index("verified=run/") : init.index("chroot . /usr/bin/dbus-uuidgen")
        ]
        runtime = self.run_dir / "user/1000"
        runtime.mkdir(parents=True)
        (self.home / "diagnose.py").write_text(
            "from pathlib import Path\nimport runpy, sys\n"
            "recover = runpy.run_path(sys.argv[1])['recover']\n"
            "raise SystemExit(recover(Path('run'), Path('.')))\n"
        )
        for mode, command, status, diagnostic in (
            ("absent", "exit 1", 1, None),
            ("bad", "exit 1", 1, None),
            ("subset", "exit 1", 1, None),
            ("verified", "timeout 0.1 sleep 10", 124, 0),
            ("verified", "exit 139", 139, 0),
            ("verified", "exit 1", 1, 124),
            ("verified", "exit 0", 0, None),
        ):
            self.check_manifest(mode)
            shell = """
set -e
python=$1
reader=$2
chroot() { "$python" -IB diagnose.py "$reader"; }
"""
            shell += setup.splitlines()[0] + "\n"
            if diagnostic == 124:
                shell += "chroot() { return 124; }\n"
            shell += f"({command}) &\npid=$!\nstatus=0\n" + tail
            result = subprocess.run(
                [
                    "sh",
                    "-c",
                    shell,
                    "fixture",
                    sys.executable,
                    str(self.src / "hand_recovery.py"),
                ],
                cwd=self.home,
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            self.assertEqual(result.returncode, status)
            self.assertIn(f"session-status {status} ", result.stdout)
            if diagnostic is None:
                self.assertNotIn("provisional-status", result.stdout)
            else:
                self.assertIn(f"provisional-status {diagnostic}\n", result.stdout)
            if diagnostic == 0:
                self.assertIn("provisional scoring complete", result.stdout)
                self.assertNotIn("final PASS", result.stdout)
            if mode == "verified":
                stale = subprocess.run(["sh", "-ec", setup], cwd=self.home, check=False)
                self.assertNotEqual(stale.returncode, 0)
                (runtime / "hand-manifest-verified").rmdir()
            else:
                self.assertIn("unverified manifest", result.stdout)
        self.assertIn("lifecycle unqualified", self.recover(0))
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit):
            guest["finish"](False, lambda: score["score"](self.run_dir, self.home))

    def test_missing_or_abnormal_client(self) -> None:
        (self.home / "client.closed").unlink()
        for status, identified in (
            (None, True),
            (6, True),
            (7, True),
            (-11, True),
            (0, False),
        ):
            guest["client_receipt"](status, identified, self.home)
            self.assertIn("client missing", self.recover(2))

    def test_truncation(self) -> None:
        for path in (
            self.hands,
            self.run_dir / "radio",
            self.run_dir / "transport",
            self.run_dir / "start.tick",
        ):
            data = path.read_bytes()
            for damaged in (
                data[:-1],
                data[: data.rfind(b"\n", 0, -1) + 1],
                data[:-1] + b" ",
            ):
                path.write_bytes(damaged)
                self.assertIn("truncated", self.recover(2))
            path.write_bytes(data)
        marker = self.run_dir / "transport.closed"
        marker.write_text(marker.read_text().replace("364800000", "364799999"))
        self.assertIn("transport truncated or invalid", self.recover(2))
        marker.unlink()
        self.assertIn("transport missing", self.recover(2))

    def test_original_timing_failure(self) -> None:
        transport = self.run_dir / "transport"
        data = transport.read_text().replace("1002000000", "1005000000", 1)
        transport.write_text(data)
        self.assertIn("clock skew", self.recover(1))

    def test_public_aim(self) -> None:
        check = runpy.run_path(str(self.src / "aim_score.py"))["score"]
        path = self.home / "aim.txt"
        rows = action_rows()
        path.write_text("\n".join(rows) + "\n")
        with contextlib.redirect_stdout(io.StringIO()):
            check(42, self.home, self.run_dir)
        first = next(i for i, line in enumerate(rows) if line.startswith("request "))
        for name, prefix, column, value in (
            ("failed update", "updated ", 3, "1"),
            ("caller", "setup ", 1, "99"),
            ("wrong restriction", "request ", 3, "102"),
            ("stale origin", "lookup ", 1, "999"),
            ("wrong path", "origin ", 4, "102"),
            ("wrong index", "origin ", 5, "2"),
            ("expired", "pose ", 8, "201"),
            ("inactive", "pose ", 4, "0"),
            ("invalid", "pose ", 7, "0"),
            ("not finite", "pose ", 9, "nan"),
            ("stale dual", "raw ", 4, str(5001 * 19200)),
            ("invalid post-check", "raw ", 34, "0"),
            ("missing gate", "update 5 -5 ", 2, "-4"),
        ):
            changed = rows.copy()
            i = next(
                i
                for i, line in enumerate(rows)
                if line.startswith(prefix)
                and (name != "invalid post-check" or i > first)
            )
            fields = changed[i].split()
            fields[column] = value
            changed[i] = " ".join(fields)
            with (
                self.subTest(name=name),
                contextlib.redirect_stdout(io.StringIO()),
                self.assertRaises(ValueError),
            ):
                path.write_text("\n".join(changed) + "\n")
                check(42, self.home, self.run_dir)
        blocked = rows.copy()
        fields = blocked[first + 1].split()
        fields[2] = str(int(fields[1]) + 3914225000)
        blocked[first + 1] = " ".join(fields)
        for name, bad in (
            ("first pose never returned", rows[: first + 1]),
            ("blocked first pose", blocked),
            ("frozen moving actions", action_rows(frozen=True)),
            ("interrupted", rows[:-1]),
        ):
            with (
                self.subTest(name=name),
                contextlib.redirect_stdout(io.StringIO()),
                self.assertRaises(ValueError),
            ):
                path.write_text("\n".join(bad) + "\n")
                check(42, self.home, self.run_dir)
        path.write_text("\n".join(rows) + "\n")
        lines = self.hands.read_text().splitlines(keepends=True)
        self.hands.write_text("".join(lines[:300] + lines[310:]))
        with (
            contextlib.redirect_stdout(io.StringIO()),
            self.assertRaisesRegex(ValueError, "timeline gap"),
        ):
            check(42, self.home, self.run_dir)

    def test_aim_limits(self) -> None:
        check = runpy.run_path(str(self.src / "aim_score.py"))["score"]
        rows = action_rows()
        gate = next(i for i, r in enumerate(rows) if r.startswith("update 5 -5 "))
        self.assertEqual(rows[gate], "update 5 -5 11020000000")
        pair = next(i for i, r in enumerate(rows) if r.startswith("update 2 15 "))
        origin = next(i for i, r in enumerate(rows) if r.startswith("update 3 0 ")) - 1
        begin = int(rows[pair + 1].split()[1])
        trace = runpy.run_path(str(self.src / "aim_score.py"))["Trace"](
            "", 0, 0, {}, (1, 2)
        )
        for limit in (5800000000, 10800000000, 12000000000):
            trace.limit = limit
            trace.time(limit - 1)
            with (
                self.assertRaisesRegex(ValueError, "phase cutoff"),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                trace.time(limit)
        for index, column, stamp, failure in (
            (gate, 3, 11019999999, "update cadence"),
            (origin, 2, begin + 50000000, ""),
            (origin, 2, begin + 50000001, "stale update"),
        ):
            with self.subTest(stamp=stamp), contextlib.redirect_stdout(io.StringIO()):
                changed = rows.copy()
                fields = changed[index].split()
                fields[column] = str(stamp)
                changed[index] = " ".join(fields)
                (self.home / "aim.txt").write_text("\n".join(changed) + "\n")
                with (
                    self.assertRaisesRegex(ValueError, failure)
                    if failure
                    else contextlib.nullcontext()
                ):
                    check(42, self.home, self.run_dir)

    def test_late_left_diagnostics(self) -> None:
        check = runpy.run_path(str(self.src / "aim_score.py"))["score"]
        rows = action_rows()
        i = next(i for i, r in enumerate(rows) if r.startswith("pose "))
        fields = rows[i].split()
        fields[2] = str(int(fields[1]) + 60000000)
        # Use the next generated post-check, with its own fresh dual packet.
        post = next(
            r
            for r in rows
            if r.startswith("raw ") and int(r.split()[1]) > int(fields[2])
        )
        (self.home / "aim.txt").write_text(
            "\n".join([*rows[:i], " ".join(fields), post, "stopped\n"])
        )
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            with self.assertRaisesRegex(ValueError, "late pose or bracket"):
                check(42, self.home, self.run_dir)
            score["score"](self.run_dir, self.home)
        for marker in (
            "('request', 1)",
            "('pose', 1)",
            "('lookup', 0)",
            "60.0",
            "continuous raw",
        ):
            self.assertIn(marker, output.getvalue())

    def test_bad_markers_keep_both_scores(self) -> None:
        aim = runpy.run_path(str(self.src / "aim_score.py"))["score"]
        (self.home / "aim.txt").write_text("\n".join(action_rows()) + "\n")

        def load(path: str) -> dict[str, object]:
            if path == "/run/aim_score.py":
                return {"score": lambda pid: aim(pid, self.home, self.run_dir)}
            if path == "/run/hand_score.py":
                return {"score": lambda: score["score"](self.run_dir, self.home)}
            namespace: dict[str, object] = original(path)
            return namespace

        original = runpy.run_path
        closed = guest["score_closed"]
        for missing, unexpected, extra in (
            (["Graceful exit"], [], ""),
            ([], ["IMU stream lost"], ""),
            ([], [], "Forced termination"),
        ):
            output = io.StringIO()
            with (
                self.subTest(missing=missing, unexpected=unexpected, extra=extra),
                patch.dict(closed.__globals__, adopted_compositor=lambda: False),
                patch.object(runpy, "run_path", load),
                contextlib.redirect_stdout(output),
                self.assertRaises(SystemExit),
            ):
                closed(
                    False,
                    missing,
                    unexpected,
                    "Shutting down server after 20 seconds\n" + extra,
                    42,
                    True,
                    self.home / "vrserver.txt",
                )
            self.assertIn("AIM action score True", output.getvalue())
            self.assertIn("UNQUALIFIED scoring True lifecycle False", output.getvalue())

    def test_public_lifetime(self) -> None:
        idle = "Shutting down server after 20 seconds"
        with contextlib.redirect_stdout(io.StringIO()):
            lifecycle = guest["action_lifetime"]
            self.assertTrue(lifecycle(idle, 42, False))
            self.assertFalse(lifecycle(idle, 42, True))
            for event in (
                "VRMsg_StartVRCompositor from 42:",
                "VRMsg_StartVRCompositor from 13:",
                "Sending Quit event",
                "Compositor exited unexpectedly",
                "Args: -shutdown",
                "Force-killing client",
                "Forced termination",
            ):
                self.assertFalse(lifecycle(idle + "\n" + event, 42, False))
            for clean, actions in ((False, True), (True, False)):
                with self.assertRaises(SystemExit):
                    guest["finish"](
                        clean, lambda: score["score"](self.run_dir, self.home), actions
                    )


def action_rows(frozen: bool = False) -> list[str]:
    """Generated closed records only; no replacement API or client."""
    rows = ["setup 42 0 31 32 101 102"]
    for phase in range(2, 6):
        rates = {2: (0, 0), 3: (31.25, 0), 4: (0, -31.25), 5: (-31.25, 31.25)}[phase]
        base = 1000 + phase * 2000
        for pair in range(-5 if phase == 5 else 0, 16):
            ms = base + (320 if phase == 5 else 504) + pair * 60
            ns = ms * 1000000
            rows.extend(
                (f"update {phase} {pair} {ns}", f"updated {ns + 1} {ns + 200000} 0")
            )
            for step in range(1 if pair < 0 else 4):
                hand = step // 2
                t = ms + 1 + hand * 5 + (step % 2) * 2
                stamp = t * 1000000
                event = (t - 2) // 4 * 4 + 1
                row = f"raw {stamp} {stamp + 100000} {t * 19200 + 3840} {event * 19200} {stamp + 200000}"
                for role, rate in enumerate((0, *rates)):
                    row += f" {role} {2 if role else 1} {role} 1 1 200 "
                    row += " ".join(map(str, pose(rate * (t - base) / 1000, rate)))
                rows.append(row)
                if pair < 0:
                    continue
                if step % 2 == 0:
                    rate = rates[hand]
                    p = pose(0 if frozen else rate * (t + 1 - base) / 1000, rate)
                    rows.append(f"request {hand} 32 {101 + hand} {stamp + 900000}")
                    rows.append(
                        f"pose {stamp + 1000000} {stamp + 1100000} 0 1 {201 + hand} 1 1 200 "
                        + " ".join(map(str, p))
                    )
                else:
                    rows.append(f"lookup {201 + hand} {stamp + 900000}")
                    rows.append(
                        f"origin {stamp + 1000000} {stamp + 1100000} 0 {101 + hand} {1 + hand}"
                    )
    return [*rows, "complete"]
