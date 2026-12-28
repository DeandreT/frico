# SPDX-License-Identifier: MIT
"""Local generated streams only. No device or request path."""

from collections.abc import Generator
from concurrent.futures import ThreadPoolExecutor
from contextlib import AbstractContextManager, contextmanager, nullcontext
import errno
import hashlib
import os
from pathlib import Path
import socket
import tempfile
import tty
import unittest
from unittest.mock import Mock, patch

from cryptography.exceptions import InvalidTag  # ty: ignore[import-not-found]
import preserve as host
import receive as wire

DATA = b"x" * wire.WINDOW + b"z" * 4096
GEOMETRY = b"sda 1 2048 136 userdata\n"


class PreservationHost(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        wire.prepare(self.root)
        self.dest = self.root / "preserved"
        self.reader, self.peer = socket.socketpair()
        self.addCleanup(self.reader.close)
        self.addCleanup(self.peer.close)
        self.peer.settimeout(3)
        self.space = Mock(f_bavail=host.CAPACITY + host.MARGIN, f_frsize=1)
        self.enterContext(patch.object(os, "statvfs", return_value=self.space))

    def reply(self) -> bytes:
        key = wire.load_recipient(self.root).public_key()
        secret = wire.AESGCM.generate_key(bit_length=256)
        cipher = wire.AESGCM(secret)
        sha = wire.hashes.SHA256()
        data = bytearray(wire.MAGIC)
        data.extend(
            key.encrypt(secret, wire.padding.OAEP(wire.padding.MGF1(sha), sha, None))
        )
        for i, part in enumerate(
            (GEOMETRY, b"userdata", DATA, hashlib.sha256(DATA).digest(), b"complete")
        ):
            frame = cipher.encrypt(i.to_bytes(12, "big"), part, None)
            data.extend(len(frame).to_bytes(4, "big") + frame)
        return bytes(data)

    @contextmanager
    def stream(self) -> Generator[int, None, None]:
        with self.reader:
            yield self.reader.fileno()

    def capture(self, total: float = 5, idle: float = 2) -> str:
        with patch.object(host, "CAPACITY", len(DATA)):
            return host.receive_preservation(
                self.root, GEOMETRY, self.stream, total=total, idle=idle
            )

    def test_before_stream(self) -> None:
        open_stream = Mock()
        geometry = b"sda 1 2048 222432912 userdata\n"

        def start() -> None:
            host.receive_preservation(self.root, geometry, open_stream, total=5, idle=2)

        self.space.f_bavail -= 1
        with self.assertRaises(OSError) as error:
            start()
        self.assertEqual(error.exception.errno, errno.ENOSPC)
        self.space.f_bavail += 1
        self.root.chmod(0o755)
        with self.assertRaises(ValueError):
            start()
        self.root.chmod(0o700)
        self.dest.write_bytes(b"prior")
        with self.assertRaises(FileExistsError):
            start()
        self.assertEqual(self.dest.read_bytes(), b"prior")
        open_stream.assert_not_called()

    def test_release_before_local_work(self) -> None:
        reply = self.reply()

        def sender() -> None:
            self.peer.sendall(reply[: wire.WINDOW])
            self.assertEqual(self.peer.recv(1), b"\x06")
            self.peer.sendall(reply[wire.WINDOW :])
            self.assertEqual(self.peer.recv(1), b"")

        sync = os.fsync
        now = 0

        def local(fd: int) -> None:
            nonlocal now
            now += 10  # Past both transport deadlines before readback.
            self.assertEqual(self.reader.fileno(), -1)
            self.assertFalse(
                self.dest.exists() and not (self.dest / "manifest.json").exists()
            )
            sync(fd)

        with (
            ThreadPoolExecutor(1) as pool,
            patch.object(os, "fsync", local),
            patch.object(wire.time, "monotonic", lambda: now),
        ):
            sent = pool.submit(sender)
            pin = self.capture()
            sent.result()
        self.assertEqual((self.dest / "userdata.img").read_bytes(), DATA)
        self.assertEqual(
            hashlib.sha256((self.dest / "manifest.json").read_bytes()).hexdigest(), pin
        )

    def test_partial_idle(self) -> None:
        self.peer.sendall(self.reply()[:1000])
        with self.assertRaises(TimeoutError):
            self.capture(idle=0.05)
        self.assertFalse(self.dest.exists())

    def test_ack_backpressure(self) -> None:
        self.reader.setblocking(False)
        with self.assertRaises(BlockingIOError):
            self.reader.sendall(bytes(1 << 20))
        self.peer.sendall(self.reply()[: wire.WINDOW])
        with self.assertRaisesRegex(TimeoutError, "acknowledgment"):
            self.capture(idle=0.2)
        self.assertFalse(self.dest.exists())

    def test_short_ack(self) -> None:
        self.peer.sendall(self.reply()[: wire.WINDOW])
        with (
            patch.object(os, "write", return_value=0),
            self.assertRaisesRegex(OSError, "short UFS acknowledgment"),
        ):
            self.capture()
        self.assertFalse(self.dest.exists())

    def test_pty_disconnect(self) -> None:
        master, slave = os.openpty()
        self.addCleanup(os.close, slave)
        tty.setraw(slave)
        os.close(master)
        with (
            patch.object(host, "CAPACITY", len(DATA)),
            self.assertRaises((EOFError, OSError)) as failure,
        ):
            host.receive_preservation(
                self.root, GEOMETRY, lambda: nullcontext(slave), total=3, idle=1
            )
        self.assertNotIsInstance(failure.exception, TimeoutError)
        self.assertFalse(self.dest.exists())

    def test_bad_completion(self) -> None:
        reply = self.reply()
        self.peer.sendall(reply[:-1] + bytes([reply[-1] ^ 1]))
        with self.assertRaises(InvalidTag):
            self.capture()
        self.assertFalse(self.dest.exists())

    def test_storage_race(self) -> None:
        self.peer.sendall(self.reply())
        with (
            patch.object(os, "fsync", side_effect=OSError(errno.ENOSPC, "full")),
            self.assertRaises(OSError),
        ):
            self.capture()
        self.assertFalse(self.dest.exists())
        self.assertEqual(self.reader.fileno(), -1)

    def test_write_failure(self) -> None:
        self.peer.sendall(self.reply())
        original = Path.open

        def opened(
            path: Path, mode: str, buffering: int = -1
        ) -> AbstractContextManager[object]:
            if path.name == "userdata.img" and mode == "xb":
                return nullcontext(
                    Mock(write=Mock(side_effect=OSError(errno.EDQUOT, "quota")))
                )
            return original(path, mode, buffering)

        with (
            patch.object(Path, "open", opened),
            self.assertRaisesRegex(OSError, "quota"),
        ):
            self.capture()
        self.assertFalse(self.dest.exists())
        self.assertEqual(self.reader.fileno(), -1)

    def test_collision_after_admission(self) -> None:
        self.peer.sendall(self.reply())
        publish = host._publish

        def race(stage: Path, dest: Path) -> None:
            dest.mkdir()
            (dest / "original").write_bytes(b"saved")
            publish(stage, dest)

        with patch.object(host, "_publish", race), self.assertRaises(FileExistsError):
            self.capture()
        self.assertEqual((self.dest / "original").read_bytes(), b"saved")

    def test_uncertain_parent_sync(self) -> None:
        self.peer.sendall(self.reply())
        sync = host._sync

        def fail_parent(directory: Path) -> None:
            if directory == self.root:
                raise OSError(errno.EIO, "parent sync")
            sync(directory)

        with (
            patch.object(host, "_sync", fail_parent),
            self.assertRaisesRegex(OSError, "parent sync"),
        ):
            self.capture()
        self.assertEqual((self.dest / "userdata.img").read_bytes(), DATA)

    def test_partial_progress(self) -> None:
        self.fragmented(100)
        self.assertTrue(self.dest.exists())

    def test_fixed_total(self) -> None:
        with self.assertRaises(TimeoutError):
            self.fragmented(5)
        self.assertFalse(self.dest.exists())

    def fragmented(self, total: int) -> None:
        self.peer.sendall(self.reply())
        read = os.read
        now = 0

        def fragment(fd: int, count: int) -> bytes:
            nonlocal now
            now += 1
            return read(fd, min(2048, count))

        with (
            patch.object(os, "read", fragment),
            patch.object(wire.time, "monotonic", lambda: now),
        ):
            self.capture(total=total, idle=2)

    def test_failed_reads_do_not_renew(self) -> None:
        self.peer.sendall(wire.MAGIC)
        with (
            patch.object(os, "read", side_effect=BlockingIOError),
            self.assertRaises(TimeoutError),
        ):
            self.capture(idle=0.03)
        self.assertFalse(self.dest.exists())
