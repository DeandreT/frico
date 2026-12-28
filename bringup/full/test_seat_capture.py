# SPDX-License-Identifier: MIT
"""Decode the real client's wire messages on a private, generated Wayland peer."""

from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import shlex
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zlib

import seat_capture as capture


def word(value):
    return struct.pack("=I", value)


def string(value):
    raw = os.fsencode(value) + b"\0"
    return word(len(raw)) + raw + bytes(-len(raw) % 4)


def message(obj, op, payload):
    return word(obj) + word(((8 + len(payload)) << 16) | op) + payload


def chunk(name, data):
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


class Wire(unittest.TestCase):
    def setUp(self):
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
                os.environ, XDG_RUNTIME_DIR=str(root), GAMESCOPE_WAYLAND_DISPLAY="wayland"
            )
        )
        os.environ.pop("WAYLAND_SOCKET", None)
        self.paths = []

    def serve(self, case):
        private = case == "legacy"
        name = "gamescope_private" if private else "gamescope_control"
        version = 1 if private else 2 if case == "old" else 6
        bound = 1 if private else 3
        registry = control = None
        requests = 0
        with self.server.accept()[0] as conn, conn.makefile("rb") as stream:
            conn.settimeout(5)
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
                    if case == "stall":
                        continue
                    conn.sendall(message(callback, 0, word(1)) + message(1, 1, payload))
                elif (obj, op) == (registry, 0):
                    self.assertEqual(payload[:-4], word(9) + string(name) + word(bound))
                    (control,) = struct.unpack("=I", payload[-4:])
                    if not private:
                        conn.sendall(message(control, 0, bytes(12)))
                else:
                    self.assertEqual((obj, op), (control, 1 if private else 2))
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
                    self.assertEqual(path.parent.parent, self.runtime)
                    self.assertEqual(path.name, "frame.png")
                    self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)
                    self.assertEqual(path.lstat().st_mode, stat.S_IFIFO | 0o600)
                    self.assertNotIn(path, self.paths)
                    self.paths.append(path)
                    if case == "disconnect":
                        break
                    with path.open("wb") as writer:
                        if case != "empty":
                            writer.write(PNG[:-1] if case == "partial" else PNG)
                    if case != "silent":
                        conn.sendall(message(control, 2, string("/other.png")))
                        if case != "wrong":
                            conn.sendall(message(control, 2, string(path)))
        self.assertEqual(requests, int(case not in ("missing", "old", "stall")))

    @unittest.skipUnless(os.getenv("SEAT_CAPTURE_CLIENT"), "supply built client")
    def test_typed(self):
        client = shlex.split(os.environ["SEAT_CAPTURE_CLIENT"])
        with patch.object(capture, "CLIENT", client):
            cases = (
                "ok", "ok", "missing", "old", "partial", "empty",
                "disconnect", "wrong", "silent", "stall",
            )
            for case in cases:
                with self.subTest(case=case):
                    worker = self.pool.submit(self.serve, case)
                    try:
                        if case == "ok":
                            self.assertEqual(capture.capture(self.runtime, 3), PNG)
                        elif case in ("wrong", "silent", "stall"):
                            with self.assertRaises(TimeoutError):
                                capture.capture(self.runtime, 1)
                        else:
                            with self.assertRaises(RuntimeError):
                                capture.capture(self.runtime, 3)
                    finally:
                        worker.result(timeout=6)
                        self.assertEqual(list(self.runtime.iterdir()), [])
            with (
                patch.dict(os.environ, GAMESCOPE_WAYLAND_DISPLAY=""),
                self.assertRaises(RuntimeError),
            ):
                capture.capture(self.runtime, 3)
            self.assertEqual(list(self.runtime.iterdir()), [])

    @unittest.skipUnless(os.getenv("SEAT_LEGACY_CTL"), "optional pinned CLI comparison")
    def test_legacy(self):
        worker = self.pool.submit(self.serve, "legacy")
        legacy = shlex.split(os.environ["SEAT_LEGACY_CTL"])
        subprocess.run(
            [*legacy, "screenshot", "/generated.png", "3"], check=True, timeout=5
        )
        worker.result(timeout=6)

    def test_framing(self):
        for data in (b"", PNG[:-1], PNG + PNG, PNG[:20] + b"x" + PNG[21:]):
            with self.assertRaises(RuntimeError):
                capture.validate(data)

    def test_limit(self):
        writer = [sys.executable, "-c", f"import sys; open(sys.argv[1], 'wb').write({PNG!r})"]
        with (
            patch.object(capture, "CLIENT", writer),
            patch.object(capture, "LIMIT", len(PNG) - 1),
            self.assertRaisesRegex(RuntimeError, "oversized"),
        ):
            capture.capture(self.runtime, 3)
        self.assertEqual(list(self.runtime.iterdir()), [])
