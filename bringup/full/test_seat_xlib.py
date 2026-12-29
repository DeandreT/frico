# SPDX-License-Identifier: MIT
from ctypes.util import find_library
import os
from pathlib import Path
import struct
import unittest
from unittest.mock import Mock, patch
import zlib

import seat_xlib
from seat_xlib import (
    HEIGHT,
    PATCH,
    WIDTH,
    decode,
    expected,
    launch_history,
    lineage,
    pixels,
    record,
)

TOKEN = "124568abcdef" + "0" * 20


class SeatXlib(unittest.TestCase):
    def test_failed_capture_cannot_be_replaced(self) -> None:
        for failure in (
            TimeoutError("pending"),
            RuntimeError("missing completion"),
            b"partial",
        ):
            helper = Mock()
            helper.capture.side_effect = [failure, AssertionError("replacement")]
            with (
                self.subTest(failure=failure),
                patch.dict("sys.modules", seat_capture=helper),
                patch.dict(os.environ, XDG_RUNTIME_DIR="/generated"),
                patch.object(seat_xlib.signal, "alarm"),
                patch.object(seat_xlib, "drawable"),
            ):
                with self.assertRaises(
                    ValueError if isinstance(failure, bytes) else type(failure)
                ) as caught:
                    seat_xlib.compare(77, TOKEN, 0)
                if isinstance(failure, Exception):
                    self.assertIs(caught.exception, failure)
                helper.capture.assert_called_once_with(Path("/generated"), 38)

    def test_early_return_keeps_history_without_live_identity(self) -> None:
        trace = """sched_process_exec: filename=/wrapper pid=19 old_pid=19
other-32 [001] ... sys_exit_execve: -13
wrapper-19 [001] ... sys_exit_execve: 0xfffffffffffffffe
wrapper-19 [001] ... sys_enter_exit_group: error_code: 0xffffffff
sched_process_exit: comm=wrapper pid=19 prio=120"""
        programs = ["/wrapper", "/reaper", "/runtime"]
        self.assertEqual(
            launch_history(trace, 19, programs),
            ({}, 1, ["stage=1 exec errno=2", "stage=1 exit_group=255"]),
        )
        with self.assertRaises(ValueError):
            lineage(trace, 19, 19, programs)

    def test_exec_chain(self) -> None:
        trace = """sched_process_exec: filename=/wrapper pid=19 old_pid=19
sched_process_exec: filename=/reaper pid=19 old_pid=19
sched_process_fork: comm=reaper pid=19 child_comm=reaper child_pid=24
sched_process_exec: filename=/runtime pid=24 old_pid=24"""
        programs = ["/wrapper", "/reaper", "/runtime"]
        lineage(trace, 19, 24, programs)
        for bad in (
            trace.replace("/reaper", "/other"),
            trace.replace("child_pid=24", "child_pid=25"),
        ):
            with self.assertRaises(ValueError):
                lineage(bad, 19, 24, programs)

    def test_challenge_and_same_window(self) -> None:
        first = f"{TOKEN} 0 77 124568 abcdef"
        second = f"{TOKEN} 1 77 124568 543210"
        window = record(first, TOKEN, 0, None)
        self.assertEqual(record(second, TOKEN, 1, window), 77)
        for bad in (first, second.replace("77", "78"), second.replace(TOKEN, "0" * 32)):
            with self.assertRaises(ValueError):
                record(bad, TOKEN, 1, window)

    def test_stale_and_changed_control(self) -> None:
        frame = bytearray(WIDTH * HEIGHT * 3)
        for x, color in ((296, b"\x12\x45\x68"), (936, b"\xab\xcd\xef")):
            for y in range(376, 424):
                i = 3 * (y * WIDTH + x)
                frame[i : i + PATCH * 3] = color * PATCH
        self.assertTrue(pixels(bytes(frame), expected(TOKEN, 0)))
        self.assertFalse(pixels(bytes(frame), expected(TOKEN, 1)))
        with (
            patch.object(seat_xlib.signal, "alarm"),
            patch.object(seat_xlib, "drawable") as drawable,
            patch.object(
                seat_xlib, "capture", side_effect=[bytes(len(frame)), bytes(frame)]
            ) as capture,
        ):
            seat_xlib.compare(77, TOKEN, 0)
            self.assertEqual(capture.call_count, 2)
            self.assertEqual(drawable.call_count, 3)
        frame[3 * (423 * WIDTH + 343)] ^= 1
        self.assertFalse(pixels(bytes(frame), expected(TOKEN, 0)))

    def test_no_partial_delivery(self) -> None:
        for data in (b"", b"\x89PNG\r\n\x1a\n"):
            with self.assertRaises(ValueError):
                decode(data)

    @unittest.skipUnless(find_library("png16"), "guest PNG library unavailable")
    def test_in_memory_png(self) -> None:
        def chunk(tag: bytes, data: bytes) -> bytes:
            return (
                struct.pack(">I", len(data))
                + tag
                + data
                + struct.pack(">I", zlib.crc32(tag + data))
            )

        row = b"\xaa\x12\xff" * WIDTH
        png = (
            b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", struct.pack(">IIBBBBB", WIDTH, HEIGHT, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress((b"\0" + row) * HEIGHT))
            + chunk(b"IEND", b"")
        )
        self.assertEqual(decode(png), row * HEIGHT)
        with self.assertRaises(ValueError):
            decode(png[:-1])
