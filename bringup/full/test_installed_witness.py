# SPDX-License-Identifier: MIT
from contextlib import redirect_stdout
from dataclasses import replace
from io import BytesIO, StringIO
import json
import os
from pathlib import Path
import runpy
import socket
import struct
import unittest
from unittest.mock import patch
from uuid import UUID

import installed_release as release
import installed_witness as witness

MATCH = witness.Sample("match", "match")
RESET: dict[str, object] = {
    "event": "SHUTDOWN",
    "data": {"guest": True, "reason": "guest-reset"},
}
MARKERS = ["home", "bind", "left", "left", "detach", "reboot"]
IDENTITY = UUID(int=1)
HEADER = f"""Filesystem UUID:    {IDENTITY}
Filesystem features: has_journal verity
Filesystem state: clean
Journal start: 0
"""


class InstalledWitness(unittest.TestCase):
    def test_console_milestones(self) -> None:
        ticks = iter(range(10))
        console = witness.Console(lambda: float(next(ticks)))
        stream = BytesIO(
            b"phoenix-root: exec systemd\r\n"
            b"phoenix-root: exec systemd\n"
            b"systemd[1]: Failed to start steamos-create-homedir.service - PRIVATE\n"
            b"[FAILED] Failed to mount home.mount.\n"
            b"phoenix-root: stopped: PRIVATE\n"
            b"PRIVATE phoenix-root: exec systemd\n"
        )
        console.read(stream, lambda _: None, release.FAILURES, self.fail)
        self.assertEqual(
            console.first,
            {
                "exec-attempt": 0,
                "steamos-create-homedir.service-failed": 2,
                "home.mount-failed": 3,
                "init-stopped": 4,
                "uncertain": 6,
            },
        )
        self.assertEqual((console.last_line, console.end, console.ended), (5, "eof", 7))
        with redirect_stdout(StringIO()) as output:
            console.report()
        self.assertNotIn("PRIVATE", output.getvalue())

    def test_console_boundaries(self) -> None:
        class Broken(BytesIO):
            def readline(self, size: int | None = -1, /) -> bytes:
                raise OSError("PRIVATE")

        for stream, end in (
            (BytesIO(), "eof"),
            (Broken(), "read-error"),
            (BytesIO(b"phoenix-root: exec systemd"), "partial"),
        ):
            console = witness.Console(lambda: 1.0)
            console.read(stream, lambda _: None, release.FAILURES, self.fail)
            self.assertEqual(
                (console.end, console.ended, console.last_line), (end, 1, None)
            )
            self.assertFalse(console.first)

        def consume(line: bytes) -> None:
            if line == b"bad\n":
                raise ValueError("PRIVATE")
            if not release.reference_fragment(line):
                seen.append(release.marker(line, IDENTITY))

        seen: list[str | None] = []
        console = witness.Console(lambda: 2.0)
        console.read(
            BytesIO(
                b"x" * 4097 + b"FRICO_STATE_BINDS\nbad\n"
                b"mixed FRICO_STATE_WRITTEN\nFRICO_STATE_LOOP\r\nFRICO_STATE_BINDS"
            ),
            consume,
            release.FAILURES,
            self.fail,
        )
        self.assertEqual(seen, ["loop"])
        self.assertEqual(console.first, {"oversize": 2, "handler-error": 2})
        self.assertEqual(console.end, "partial")

    def test_discarded_failures(self) -> None:
        oom = b"Out of memory: Killed process"
        for data, expected, end in (
            (b"Kernel panic", ["panic"], "partial"),
            (b"x" * 9000 + oom + b" FRICO_STATE_LOOP\n", ["oom"], "eof"),
            (b"x" * 4094 + oom + b"Kernel panic", ["oom", "panic"], "partial"),
            (b"FRICO_STATE_LOOP Kernel panic " + oom + b"\n", ["panic", "oom"], "eof"),
            (b"Kernel pan\nic\n", [], "eof"),
        ):
            marks = MARKERS.copy()
            rows: list[bytes] = []
            console = witness.Console(lambda: 1.0)
            console.read(BytesIO(data), rows.append, release.FAILURES, marks.append)
            self.assertEqual(console.end, end)
            self.assertCountEqual(witness.handback_errors(marks, [RESET], 0), expected)
            self.assertFalse(
                [
                    row
                    for row in rows
                    if not release.reference_fragment(row)
                    and release.marker(row, IDENTITY)
                ]
            )
            if len(data) > 4096 or end == "partial":
                self.assertFalse(rows)

    def test_loop_warning_order(self) -> None:
        warning = b"Not all loop devices detached"
        early = warning + b"\nAll loop devices detached.\nRestarting system\n"
        for late in (
            b"",
            warning + b"\n",
            warning,
            b"x" * 9000 + warning + b" All loop devices detached.\n",
            b"x" * 4091 + warning + b"\n",
            b"x" * 8187 + warning,
        ):
            marks = ["home", "bind"]

            def consume(line: bytes, marks: list[str] = marks) -> None:
                tag = release.marker(line, IDENTITY)
                if tag and tag not in release.FAILURES.values():
                    marks.append(tag)

            console = witness.Console(lambda: 1.0)
            console.read(BytesIO(early + late), consume, release.FAILURES, marks.append)
            self.assertEqual(
                marks[2:], ["left", "detach", "reboot"] + (["left"] if late else [])
            )
            self.assertEqual(
                witness.handback_errors(marks, [RESET], 0),
                ["loop-order"] if late else [],
            )

    def test_original_journal_is_independent(self) -> None:
        sb = bytearray(1024)
        struct.pack_into("<I", sb, 224, 8)
        block = bytearray(64)
        struct.pack_into(">IIII", block, 0, 0xC03B3998, 4, 0, 4096)
        block[48:64] = IDENTITY.bytes
        check = witness.source_journal_errors
        self.assertEqual(check(bytes(sb), bytes(block), IDENTITY), [])
        for offset in (0, 4, 12, 48):
            wrong = block.copy()
            wrong[offset] ^= 1
            self.assertEqual(
                check(bytes(sb), bytes(wrong), IDENTITY), ["source-journal-identity"]
            )
        struct.pack_into(">Ii", block, 28, 12211, -5)
        with redirect_stdout(StringIO()) as output:
            self.assertEqual(
                check(bytes(sb), bytes(block), IDENTITY),
                ["source-journal-start", "source-journal-error"],
            )
            witness.journal_errors(
                HEADER.replace("start: 0", "start: 12211")
                + "Journal errno: -5\nprivate\n",
                IDENTITY,
                0,
            )
        self.assertEqual(
            output.getvalue().splitlines(),
            [
                "original journal start 12211 errno -5",
                "detached Journal start 12211",
                "detached Journal errno -5",
            ],
        )
        self.assertEqual(witness.journal_errors(HEADER, IDENTITY, 0), [])

    def test_guest_references(self) -> None:
        guest = runpy.run_path(
            str(Path(__file__).parent / "release-fixture/usr/lib/frico/state_refs.py")
        )
        device = os.makedev(259, 1)
        a = "70 5 259:1 /home /home rw - ext4 /dev/nvme0n1p1 rw\n"
        b = "71 6 259:1 /home /run/frico-home rw - ext4 /dev/nvme0n1p1 rw\n"
        self.assertTrue(guest["binds"](a + b, device))
        for other in (
            a,
            a + a,
            a + b.replace("259:1", "259:2"),
            a + b.replace("71 ", "70 "),
        ):
            self.assertFalse(guest["binds"](other, device))
        for dev, offset, flags, expected in (
            (device, 0, 1, True),
            (device + 1, 0, 1, False),
            (device, 4096, 1, False),
            (device, 0, 0, False),
        ):
            status = struct.pack("=5Q4I", dev, 42, 0, offset, 0, 0, 0, 0, flags)
            self.assertEqual(guest["backing"](status, device), expected)

    def test_reference_sequence(self) -> None:
        marks = [
            "tree",
            "measure",
            "binds",
            "loop",
            "written",
            "binds",
            "loop",
            "home",
            "bind",
            "left",
            "state-unmount-start",
            "detach",
            "reboot",
        ]
        self.assertEqual(release.reference_errors(marks), [])
        self.assertIn(
            "reference-sequence", release.reference_errors(marks + ["service-failed"])
        )
        late_binds = marks.copy()
        late_binds[7], late_binds[10] = late_binds[10], late_binds[7]
        self.assertIn("target-unmount-order", release.reference_errors(late_binds))
        for i in (*range(7), 10, 12):
            self.assertTrue(release.reference_errors(marks[:i] + marks[i + 1 :]))
        self.assertEqual(
            release.marker(b"Not all loop devices detached.", IDENTITY), "left"
        )
        self.assertEqual(
            release.marker(b"All loop devices detached.", IDENTITY), "detach"
        )
        self.assertIsNone(release.marker(b"private", IDENTITY))
        argv = release.command(5)
        self.assertEqual(argv.count("-S"), 1)
        self.assertEqual(argv[argv.index("-nic") + 1], "none")
        self.assertEqual(argv.count("-drive"), 1)
        self.assertIn(
            "systemd.unit=installed-release.service", argv[argv.index("-append") + 1]
        )

    def test_qmp_interleaved_and_terminal_events(self) -> None:
        for last_thread, expected in ((9, True), (11, False)):
            left, right = socket.socketpair()
            with (
                left,
                right,
                left.makefile("rwb") as stream,
                patch("os.sched_getaffinity", return_value={4, 5}),
            ):
                messages = [
                    {"QMP": {}},
                    {"id": "qmp_capabilities", "return": {}},
                    {
                        "id": "query-status",
                        "return": {"running": False, "status": "prelaunch"},
                    },
                    {"event": "RESUME"},
                    {"id": "cont", "return": {}},
                    {"id": "query-status", "return": {"running": True}},
                    {
                        "id": "query-cpus-fast",
                        "return": [
                            {"cpu-index": i, "thread-id": 9 if i < 3 else last_thread}
                            for i in range(4)
                        ],
                    },
                    {
                        "id": "query-memory-size-summary",
                        "return": {"base-memory": 7680 << 20},
                    },
                    RESET,
                ]
                right.sendall(
                    b"".join(json.dumps(m).encode() + b"\r\n" for m in messages)
                )
                right.shutdown(socket.SHUT_WR)
                events: list[dict[str, object]] = []
                self.assertEqual(
                    release.monitor(stream, {4, 5}, events, lambda: True), expected
                )
                self.assertEqual(events, [{"event": "RESUME"}, RESET])
        invalid_events: tuple[list[dict[str, object]], ...] = (
            [],
            [RESET, RESET],
            [{"event": "SHUTDOWN", "data": {"guest": False, "reason": "host-signal"}}],
        )
        for wrong in invalid_events:
            self.assertIn("shutdown-reason", witness.handback_errors(MARKERS, wrong, 0))

    def test_prelaunch_failure_never_resumes(self) -> None:
        for status in ("running", "paused", "prelaunch"):
            left, right = socket.socketpair()
            with left, right, left.makefile("rwb") as stream:
                for msg in (
                    {"QMP": {}},
                    {"id": "qmp_capabilities", "return": {}},
                    {
                        "id": "query-status",
                        "return": {"running": status == "running", "status": status},
                    },
                ):
                    right.sendall(json.dumps(msg).encode() + b"\n")
                right.shutdown(socket.SHUT_WR)
                calls = []

                def reject(calls: list[bool] = calls) -> bool:
                    calls.append(True)
                    return False

                self.assertFalse(release.monitor(stream, {1}, [], reject))
                self.assertEqual(calls, [True] if status == "prelaunch" else [])
                left.shutdown(socket.SHUT_WR)
                with right.makefile("rb") as sent:
                    self.assertEqual(
                        [json.loads(m)["execute"] for m in sent],
                        ["qmp_capabilities", "query-status"],
                    )

    def test_strict_identity_and_counts(self) -> None:
        argv = ["emulator", "private"]
        for data, label, count, prefix in (
            (b"emulator\0private\0", "match", 2, False),
            (b"emulator\0", "argc", 1, True),
            (b"other\0", "argc", 1, False),
            (b"emulator\0private\0\0", "argc", 3, False),
            (b"emulator\0changed\0", "argument-1", 2, False),
            (b"emulator\0pri", "unterminated", None, True),
            (b"", "empty", 0, False),
        ):
            with (
                patch("pathlib.Path.read_bytes", return_value=data),
                patch("os.sched_getaffinity", return_value={1}),
            ):
                result = witness.sample(1, argv, {1})
            self.assertEqual(
                result, witness.Sample(label, "match", 2, count, len(data), prefix)
            )
            self.assertNotIn("private", repr(result))
            good = witness.Observation(MATCH, 10, 20, "match", "match")
            point = replace(good, sample=result)
            self.assertEqual(
                bool(witness.boundary_errors(point, good)), label != "match"
            )
            self.assertEqual(
                bool(witness.boundary_errors(good, point)), label != "match"
            )
        for bad in (
            None,
            replace(good, pid=11),
            replace(good, start_ticks=21),
            replace(good, child="wrong-parent"),
            replace(good, image="mismatch"),
            replace(good, sample=replace(MATCH, affinity="mismatch")),
        ):
            self.assertTrue(witness.boundary_errors(bad, good))
            self.assertTrue(witness.boundary_errors(good, bad))
        with (
            patch(
                "pathlib.Path.read_bytes", side_effect=PermissionError(13, "private")
            ),
            patch("os.sched_getaffinity", return_value={2}),
        ):
            error = witness.observe(os.getpid(), argv, {1}, os.stat(__file__))
        self.assertEqual(
            (
                error.sample.argv,
                error.sample.argc,
                error.sample.affinity,
                error.child,
                error.image,
            ),
            ("read-errno-13", None, "mismatch", "read-errno-13", "mismatch"),
        )
        self.assertNotIn("private", repr(error))

    def test_spawn_and_ready(self) -> None:
        argv = ["emulator", "-append", "one two"]
        for data, label in (
            (b"", "empty"),
            (b"emulator\0-append\0one two", "unterminated"),
            (b"emulator\0-append\0one\0two\0", "argc"),
            (b"emulator\0-append\0private\0", "argument-2"),
            (b"emulator\0-append\0one two\0", "match"),
        ):
            self.assertEqual(witness.arguments(data, argv), label)
        self.assertEqual(witness.launch_errors(MATCH, MATCH), [])
        early = witness.Sample("empty", "match")
        self.assertEqual(witness.launch_errors(early, MATCH), [])
        self.assertEqual(witness.launch_errors(early, None), ["ready-missing"])
        self.assertEqual(witness.launch_errors(early, early), ["ready-argv-empty"])
        changed = witness.Sample("argument-2", "match")
        self.assertEqual(
            witness.launch_errors(changed, MATCH), ["spawn-argv-argument-2"]
        )
        self.assertEqual(witness.launch_errors(MATCH, None), ["ready-missing"])
        with (
            patch(
                "pathlib.Path.read_bytes", side_effect=PermissionError(13, "private")
            ),
            patch("os.sched_getaffinity", return_value={4}),
        ):
            spawn = witness.sample(1, argv, {4, 5})
        self.assertEqual(
            witness.launch_errors(spawn, MATCH),
            ["spawn-argv-read-errno-13", "spawn-affinity-mismatch"],
        )
        with (
            patch(
                "pathlib.Path.read_bytes", return_value=b"emulator\0-append\0one two\0"
            ),
            patch("os.sched_getaffinity", side_effect=ProcessLookupError(3, "private")),
        ):
            ready = witness.sample(1, argv, {4, 5})
        self.assertEqual(
            witness.launch_errors(MATCH, ready), ["ready-affinity-read-errno-3"]
        )

    def test_console_and_process_are_independent(self) -> None:
        line = f"[  9.0] EXT4-fs (nvme0n1p1): unmounting filesystem {IDENTITY}.\r\n".encode()
        self.assertTrue(witness.unmount_started(line, "nvme0n1p1", IDENTITY))
        self.assertFalse(witness.unmount_started(line, "nvme1n1", IDENTITY))
        self.assertFalse(witness.unmount_started(line, "nvme0n1p1", UUID(int=2)))
        for other in (b"Unmounted /home.", b"All loop devices detached."):
            self.assertFalse(witness.unmount_started(other, "nvme0n1p1", IDENTITY))
        self.assertEqual(witness.handback_errors(MARKERS, [RESET], 0), [])
        self.assertEqual(
            witness.handback_errors(MARKERS, None, 0), ["reset-unobserved"]
        )
        self.assertEqual(
            witness.handback_errors(MARKERS + ["left"], [{"event": "STOP"}], -15),
            ["loop-order", "shutdown-reason", "unexpected-event", "exit-status"],
        )
        self.assertEqual(
            witness.handback_errors(MARKERS[1:], [RESET], 0), ["home-count"]
        )

    def test_detached_checks_survive_successful_handback(self) -> None:
        source = bytearray(1024)
        source[0x38:0x3C] = b"\x53\xef\x01\x00"
        source[0x68:0x78] = IDENTITY.bytes
        clean = bytes(source)
        source[0x60] = 4
        dirty_source = bytes(source)
        self.assertEqual(witness.primary_errors(clean, clean, IDENTITY), [])
        self.assertEqual(
            witness.primary_errors(dirty_source, clean, IDENTITY),
            ["copy-superblock", "source-needs-recovery"],
        )
        self.assertEqual(
            witness.primary_errors(dirty_source, dirty_source, IDENTITY),
            ["source-needs-recovery"],
        )
        self.assertEqual(witness.journal_errors(HEADER, IDENTITY, 0), [])
        dirty = HEADER.replace("verity", "verity needs_recovery").replace(
            "start: 0", "start: 12211"
        )
        self.assertEqual(
            witness.journal_errors(dirty, IDENTITY, 0),
            ["journal-start", "needs-recovery"],
        )
        for old, new, label in (
            ("has_journal", "", "journal-features"),
            ("clean", "not clean", "filesystem-state"),
            ("verity", "needs_recovery", "needs-recovery"),
            ("start: 0", "start: 7", "journal-start"),
            ("Journal start: 0", "", "journal-start"),
            (str(IDENTITY), str(UUID(int=2)), "uuid"),
        ):
            self.assertEqual(
                witness.journal_errors(HEADER.replace(old, new), IDENTITY, 0), [label]
            )
        self.assertEqual(witness.journal_errors(HEADER, IDENTITY, 4), ["fsck-status-4"])
        self.assertEqual(
            witness.journal_errors(HEADER, IDENTITY, None), ["fsck-unobserved"]
        )
