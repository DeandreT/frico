# SPDX-License-Identifier: MIT
"""Decode the real client's wire messages on a private, generated Wayland peer."""

from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import select
import shlex
import socket
import stat
import struct
import subprocess
import sys
import tempfile
from threading import Event
import unittest
from unittest.mock import patch
import zlib

import seat_capture as capture


def word(value: int) -> bytes:
    return struct.pack("=I", value)


def string(value: str | Path) -> bytes:
    raw = os.fsencode(value) + b"\0"
    return word(len(raw)) + raw + bytes(-len(raw) % 4)


def message(obj: int, op: int, payload: bytes) -> bytes:
    return word(obj) + word(((8 + len(payload)) << 16) | op) + payload


def chunk(name: bytes, data: bytes) -> bytes:
    return (
        struct.pack(">I", len(data))
        + name
        + data
        + struct.pack(">I", zlib.crc32(name + data))
    )


PNG = (
    b"\x89PNG\r\n\x1a\n"
    + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0))
    + chunk(b"IDAT", zlib.compress(b"\0\xff\0\0\xff"))
    + chunk(b"IEND", b"")
)

# Separate writer with the default SIGPIPE disposition. The peer releases it
# only after the requester's connection closes, just as a detached write can
# outlive a Wayland resource. Bound even a blocking open or write.
LATE = """
import os, signal, sys
signal.signal(signal.SIGPIPE, signal.SIG_DFL)
signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGPIPE})
signal.alarm(5)
path, case = sys.argv[1:]
if case == "active":
    out = open(path, "wb", buffering=0)
    out.write(b"partial")
print("ready", flush=True)
assert sys.stdin.readline() == "finish\\n"
assert not os.path.exists(os.path.dirname(path))
if case == "active":
    assert out.write(bytes(262144)) == 262144
    out.close()
else:
    try:
        open(path, "wb")
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("late open succeeded")
"""


class Wire(unittest.TestCase):
    def setUp(self) -> None:
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.runtime = root / "frames"
        self.runtime.mkdir()
        self.server = self.enterContext(socket.socket(socket.AF_UNIX))
        self.server.settimeout(5)
        self.server.bind(str(root / "wayland"))
        self.server.listen()
        self.pool = self.enterContext(ThreadPoolExecutor(max_workers=1))
        self.enterContext(
            patch.dict(
                os.environ,
                XDG_RUNTIME_DIR=str(root),
                GAMESCOPE_WAYLAND_DISPLAY="wayland",
            )
        )
        os.environ.pop("WAYLAND_SOCKET", None)
        self.paths: list[Path] = []
        self.synced = Event()
        self.writer: subprocess.Popen[str] | None = None

    def serve(self, case: str) -> None:
        private = case == "legacy"
        name = "gamescope_private" if private else "gamescope_control"
        version = 1 if private else 2 if case == "old" else 6
        bound = 1 if private else 3
        registry = control = None
        requests = 0
        with self.server.accept()[0] as conn, conn.makefile("rb") as stream:
            conn.settimeout(50 if case == "backstop" else 5)
            while header := stream.read(8):
                obj, op, size = struct.unpack("=IHH", header)
                self.assertTrue(8 <= size <= 4096)
                payload = stream.read(size - 8)
                self.assertEqual(len(payload), size - 8)
                if (obj, op) == (1, 1):  # wl_display.get_registry
                    (registry,) = struct.unpack("=I", payload)
                    if case != "missing":
                        offer = word(9) + string(name) + word(version)
                        conn.sendall(message(registry, 0, offer))
                elif (obj, op) == (1, 0):  # wl_display.sync
                    (callback,) = struct.unpack("=I", payload)
                    if case == "stall" or (requests and case == "unsynced"):
                        continue
                    conn.sendall(message(callback, 0, word(1)) + message(1, 1, payload))
                    if requests and case in ("after", "callback", "stop-race"):
                        assert control is not None
                        self.assertTrue(self.synced.wait(3))
                        try:
                            conn.sendall(message(control, 2, string(self.paths[-1])))
                        except (BrokenPipeError, ConnectionResetError):
                            if case != "stop-race":
                                raise
                        if case == "stop-race":
                            break
                elif (obj, op) == (registry, 0):
                    self.assertEqual(payload[:-4], word(9) + string(name) + word(bound))
                    (control,) = struct.unpack("=I", payload[-4:])
                    if not private:
                        conn.sendall(message(control, 0, bytes(12)))
                else:
                    self.assertEqual((obj, op), (control, 1 if private else 2))
                    assert control is not None
                    requests += 1
                    if private:
                        self.assertEqual(
                            payload, string("screenshot") + string("/generated.png")
                        )
                        conn.sendall(message(control, 1, b""))
                        continue
                    (length,) = struct.unpack("=I", payload[:4])
                    path = Path(os.fsdecode(payload[4 : 3 + length]))
                    self.assertEqual(payload, string(path) + word(3) + word(0))
                    self.assertEqual(path.parent.parent.parent, self.runtime)
                    self.assertEqual(path.name, "frame.png")
                    self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)
                    self.assertTrue(path.is_symlink())
                    self.assertRegex(str(path.readlink()), r"^/proc/[1-9]\d*/fd/0$")
                    info = path.stat()
                    self.assertEqual(info.st_mode, stat.S_IFREG | 0o600)
                    self.assertEqual((info.st_nlink, info.st_size), (0, 0))
                    self.assertNotIn(path, self.paths)
                    self.paths.append(path)
                    if case in (
                        "unsynced",
                        "no-write",
                        "callback",
                        "backstop",
                        "stop-race",
                    ):
                        continue
                    if case == "disconnect":
                        break
                    if case in ("late", "active"):
                        self.writer = subprocess.Popen(
                            [sys.executable, "-c", LATE, path, case],
                            stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE,
                            text=True,
                        )
                        assert self.writer.stdout is not None
                        self.assertTrue(
                            select.select([self.writer.stdout], [], [], 3)[0]
                        )
                        self.assertEqual(self.writer.stdout.readline(), "ready\n")
                        continue
                    with path.open("wb") as writer:
                        if case != "empty":
                            writer.write(PNG[:-1] if case == "partial" else PNG)
                    if case not in ("silent", "after"):
                        conn.sendall(message(control, 2, string("/other.png")))
                        if case != "wrong":
                            conn.sendall(message(control, 2, string(path)))
        self.assertEqual(requests, int(case not in ("missing", "old", "stall")))

    @unittest.skipUnless(os.getenv("SEAT_CAPTURE_CLIENT"), "supply built client")
    def test_abandoned_writer(self) -> None:
        client = shlex.split(os.environ["SEAT_CAPTURE_CLIENT"])
        for case, count in (("late", 0), ("active", 7)):
            with self.subTest(case=case), patch.object(capture, "CLIENT", client):
                self.writer: subprocess.Popen[str] | None = None
                worker = self.pool.submit(self.serve, case)
                reports = []
                try:
                    with self.assertRaises(TimeoutError) as expired:
                        capture.capture(self.runtime, 1, report=reports.append)
                    self.assertEqual(expired.exception.args, ("composition", count))
                    (info,) = reports
                    self.assertEqual(info["outcome"], "timeout")
                    self.assertTrue(info["forced"])
                    self.assertLess(info["returncode"], 0)
                    self.assertIsNone(info["completion"])
                    self.assertEqual(info["bytes"], count)
                    self.assertEqual(info["first"] is None, case == "late")
                    self.assertLessEqual(info["exit"], info["cleanup"])
                    worker.result(timeout=6)
                    self.assertEqual(list(self.runtime.iterdir()), [])
                    assert self.writer is not None
                    self.assertIsNone(self.writer.poll())
                    self.writer.communicate("finish\n", timeout=3)
                    self.assertEqual(self.writer.returncode, 0)
                    self.assertEqual(list(self.runtime.iterdir()), [])
                finally:
                    if self.writer and self.writer.poll() is None:
                        self.writer.kill()
                        self.writer.communicate(timeout=3)

    @unittest.skipUnless(os.getenv("SEAT_CAPTURE_CLIENT"), "supply built client")
    def test_typed(self) -> None:
        client = shlex.split(os.environ["SEAT_CAPTURE_CLIENT"])
        with patch.object(capture, "CLIENT", client):
            cases = (
                "ok",
                "ok",
                "missing",
                "old",
                "partial",
                "empty",
                "disconnect",
                "wrong",
                "silent",
                "stall",
            )
            for case in cases:
                with self.subTest(case=case):
                    worker = self.pool.submit(self.serve, case)
                    try:
                        if case == "ok":
                            reports = []
                            data = capture.capture(
                                self.runtime, 3, report=reports.append
                            )
                            self.assertEqual(data, PNG)
                            (info,) = reports
                            self.assertEqual(info["outcome"], "ok")
                            self.assertEqual(info["returncode"], 0)
                            self.assertFalse(info["forced"])
                            self.assertEqual(info["bytes"], len(PNG))
                            times = [
                                info[k]
                                for k in ("request", "completion", "exit", "cleanup")
                            ]
                            self.assertEqual(times, sorted(times))
                        elif case in ("wrong", "silent", "stall"):
                            with self.assertRaises(TimeoutError):
                                capture.capture(self.runtime, 1)
                        else:
                            with self.assertRaises(RuntimeError):
                                capture.capture(self.runtime, 3)
                    finally:
                        worker.result(timeout=6)
                        self.assertEqual(list(self.runtime.iterdir()), [])
            reports = []
            with (
                patch.dict(os.environ, GAMESCOPE_WAYLAND_DISPLAY=""),
                self.assertRaises(RuntimeError),
            ):
                capture.capture(self.runtime, 3, report=reports.append)
            (info,) = reports
            self.assertEqual(info["outcome"], "failed")
            self.assertNotEqual(info["returncode"], 0)
            self.assertIsNone(info["completion"])
            self.assertIsNone(info["first"])
            self.assertEqual(list(self.runtime.iterdir()), [])

    @unittest.skipUnless(os.getenv("SEAT_LEGACY_CTL"), "optional pinned CLI comparison")
    def test_legacy(self) -> None:
        worker = self.pool.submit(self.serve, "legacy")
        legacy = shlex.split(os.environ["SEAT_LEGACY_CTL"])
        subprocess.run(
            [*legacy, "screenshot", "/generated.png", "3"], check=True, timeout=5
        )
        worker.result(timeout=6)

    def test_framing(self) -> None:
        for data in (b"", PNG[:-1], PNG + PNG, PNG[:20] + b"x" + PNG[21:]):
            with self.assertRaises(RuntimeError):
                capture.validate(data)

    def test_limit(self) -> None:
        writer = [sys.executable, "-c", f"import os; os.write(0, {PNG!r})"]
        with (
            patch.object(capture, "CLIENT", writer),
            patch.object(capture, "LIMIT", len(PNG) - 1),
            self.assertRaisesRegex(RuntimeError, "oversized"),
        ):
            capture.capture(self.runtime, 3)
        self.assertEqual(list(self.runtime.iterdir()), [])
