# SPDX-License-Identifier: MIT
"""Opt in with FRAME_WIRE_EXAMPLE pointing to the local guest-fixture example."""

from collections.abc import Generator
from contextlib import contextmanager
import os
import socket
import subprocess
import unittest

import frame_wire as fw
import installer


@contextmanager
def session(
    mode: str,
) -> Generator[tuple[socket.socket, subprocess.Popen[bytes]], None, None]:
    host, guest = socket.socketpair()
    with (
        host,
        guest,
        subprocess.Popen(
            [os.environ["FRAME_WIRE_EXAMPLE"], mode],
            stdin=guest.fileno(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ) as child,
    ):
        guest.close()
        host.setblocking(False)
        try:
            yield host, child
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()


class Bounds(unittest.TestCase):
    def test_invalid_extents_and_table(self) -> None:
        for size in (0, 4095, 4097, fw.LARGE + 4096, 1 << 64):
            with self.assertRaises(ValueError):
                fw.plan(fw.Expected(size, bytes(32), b"x" * 32), [bytes(32)])
        for size in (2 << 30, fw.LARGE - fw.BLOCK, fw.LARGE + fw.BLOCK):
            with self.assertRaises(ValueError):
                fw.plan(fw.Expected(size, bytes(32), b"x" * 32), [bytes(32)] * 2560)
        for chunks in ([], [b"x"], [bytes(32)] * 2):
            with self.assertRaises(ValueError):
                fw.plan(fw.Expected(4096, bytes(32), b"x" * 32), chunks)
        with self.assertRaises(ValueError):
            fw.plan(fw.Expected(4096, bytes(32), bytes(32)), [bytes(32)])


@unittest.skipUnless(os.environ.get("FRAME_WIRE_EXAMPLE"), "generated example required")
class Wire(unittest.TestCase):
    def rejected(self, child: subprocess.Popen[bytes], why: bytes) -> None:
        stdout, stderr = child.communicate(timeout=20)
        self.assertNotEqual(child.returncode, 0)
        self.assertEqual(stdout, b"")
        self.assertIn(why, stderr)

    def test_matching_sessions(self) -> None:
        for mode, size, count in [("small", fw.SMALL, 4), ("large", fw.LARGE, 2560)]:
            with (
                self.subTest(mode=mode),
                fw.generated(size) as (source, raw),
                session(mode) as (peer, child),
            ):
                self.assertEqual(
                    len(raw),
                    installer.HEADER.size + 32 * count + 64 + len(fw.context()[2]),
                )
                self.assertEqual(raw[65 + 32 : 65 + 64], bytes(32))
                self.assertEqual(
                    sum(
                        raw[i : i + 32] != bytes(32)
                        for i in range(65, 65 + count * 32, 32)
                    ),
                    4 if size == fw.LARGE else 3,
                )
                fw.exchange(peer, source, raw)
                out, err = child.communicate(timeout=10)
                self.assertEqual(
                    (child.returncode, out, err),
                    (0, b"generated readback and ACK\n", b""),
                )

    def test_wrong_context_or_authentication(self) -> None:
        with fw.generated(fw.SMALL) as (_, raw):
            for offset in [8, 65, -1, None]:
                bad = bytearray(raw)
                key = fw.TEST_KEY
                if offset is not None:
                    bad[offset] ^= 1
                else:
                    key = bytes(32)
                with self.subTest(offset=offset), session("small") as (peer, child):
                    with self.assertRaises(ValueError):
                        installer.authenticate(
                            peer.fileno(),
                            key,
                            bytes(bad),
                            lambda: self.fail("authorized"),
                        )
                    peer.close()
                    self.rejected(child, b"Error")

    def test_no_receipt_on_corruption_or_short_input(self) -> None:
        with fw.generated(fw.SMALL) as (source, raw):
            for mode in ("damage", "short", "corrupt"):
                with (
                    self.subTest(mode=mode),
                    session("damage" if mode == "damage" else "small") as (peer, child),
                ):
                    fd = peer.fileno()
                    installer.authenticate(fd, fw.TEST_KEY, raw, lambda: None)
                    if mode == "damage":
                        installer.send_chunks(fd, source, raw, fw.SMALL)
                        reason = b"generated sink readback"
                    elif mode == "short":
                        installer.send(fd, b"A" * (fw.BLOCK - 1))
                        peer.shutdown(socket.SHUT_WR)
                        reason = b"UnexpectedEof"
                    else:
                        installer.send(fd, b"A" * (fw.BLOCK - 1) + b"!")
                        reason = b"Frame chunk digest"
                    with self.assertRaises(EOFError):
                        installer.read(fd, 1, 10)
                    self.rejected(child, reason)

    def test_host_rechecks_changed_data_before_send(self) -> None:
        with fw.generated(fw.SMALL) as (source, raw), session("small") as (peer, child):
            source.seek(2 * fw.BLOCK)
            source.write(b"!")
            with self.assertRaisesRegex(ValueError, "payload changed"):
                fw.exchange(peer, source, raw)
            peer.close()
            self.rejected(child, b"UnexpectedEof")

    def test_receipt_requires_ack(self) -> None:
        with fw.generated(fw.SMALL) as (source, raw):
            for ack in (b"", b"!"):
                with session("small") as (peer, child):
                    fd = peer.fileno()
                    _, receipt = installer.authenticate(
                        fd, fw.TEST_KEY, raw, lambda: None
                    )
                    installer.send_chunks(fd, source, raw, fw.SMALL)
                    self.assertEqual(installer.read(fd, 32, 10), receipt)
                    installer.send(fd, ack)
                    peer.shutdown(socket.SHUT_WR)
                    self.rejected(
                        child, b"receipt acknowledgment" if ack else b"UnexpectedEof"
                    )

    def test_rejected_receipt_gets_no_ack(self) -> None:
        with fw.generated(fw.SMALL) as (source, raw), session("small") as (peer, child):
            fd = peer.fileno()
            _, receipt = installer.authenticate(fd, fw.TEST_KEY, raw, lambda: None)
            installer.send_chunks(fd, source, raw, fw.SMALL)
            wrong = bytes([receipt[0] ^ 1]) + receipt[1:]
            with self.assertRaisesRegex(ValueError, "invalid readback receipt"):
                installer.finish(fd, wrong)
            peer.shutdown(socket.SHUT_WR)
            self.rejected(child, b"UnexpectedEof")

    def test_idle_after_authentication(self) -> None:
        with fw.generated(fw.SMALL) as (_, raw), session("idle") as (peer, child):
            installer.authenticate(peer.fileno(), fw.TEST_KEY, raw, lambda: None)
            self.rejected(child, b"WouldBlock")
