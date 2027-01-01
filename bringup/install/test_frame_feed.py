# SPDX-License-Identifier: MIT
"""Generated package, private PTY and synthetic authenticated receiver only."""

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
from dataclasses import replace
import hmac
import io
import os
from pathlib import Path
import select
import sys
import termios
from typing import Any
import unittest
from unittest.mock import Mock, patch

import frame_feed
import frame_sender
import installer
import preserve
import test_frame_assembly


class Feed(unittest.TestCase):
    def setUp(self) -> None:
        f = self.f = test_frame_assembly.Assembly()
        self.addCleanup(f.doCleanups)
        f.setUp()
        self.approved = f.assemble()
        self.pack = f.out / "records/claimed"
        self.packed = self.pack.stat()
        self.marker = (
            f.out.parent / f"frame-delivery-{self.approved.archive_sha256}.claimed"
        )
        self.master, self.slave = os.openpty()
        self.addCleanup(os.close, self.master)
        self.addCleanup(os.close, self.slave)
        self.tty = Path(os.ttyname(self.slave))
        self.old = termios.tcgetattr(self.slave)

    def feed(
        self, endpoint: Callable[[], Path] = frame_feed.prompt
    ) -> frame_sender.AckWritten:
        f = self.f
        return frame_feed.feed(
            f.path,
            f.candidate,
            reviewed=f.reviewed,
            images=f.images,
            media=f.media,
            frame=f.frame,
            pins=f.pins,
            package=f.out,
            approved=self.approved,
            init=f.init,
            board=f.board,
            endpoint=endpoint,
        )

    def test_preflight(self) -> None:
        endpoint = Mock()
        f = self.f
        with (
            patch.object(
                self, "approved", replace(self.approved, boot_sha256="00" * 32)
            ),
            self.assertRaises(ValueError),
        ):
            self.feed(endpoint)
        with (
            patch.object(f, "reviewed", f.reviewed[:-1]),
            self.assertRaises(ValueError),
        ):
            self.feed(endpoint)
        with (
            patch.object(f, "pins", replace(f.pins, root="01" * 32)),
            self.assertRaises(ValueError),
        ):
            self.feed(endpoint)
        f.path.write_bytes(b"x" * 4096)
        with self.assertRaises(ValueError):
            self.feed(endpoint)
        endpoint.assert_not_called()
        self.assertFalse(self.marker.exists())

    def test_endpoint(self) -> None:
        alias = self.f.out.parent / "link"
        alias.symlink_to(self.tty)
        for line in (
            "",
            "-\n",
            " \n",
            "a\0b\n",
            str(self.tty),
            f"{alias}\n",
            f"{self.f.path}\n",
        ):
            with (
                patch.object(sys, "stdin", io.StringIO(line)),
                redirect_stdout(io.StringIO()),
                self.assertRaises(ValueError),
            ):
                self.feed()
        with self.assertRaises(FileNotFoundError):
            self.feed(lambda: self.f.out.parent / "missing")
        self.assertFalse(self.marker.exists())
        self.assertFalse(select.select([self.master], [], [], 0)[0])

    def test_wait_drift(self) -> None:
        def endpoint() -> Path:
            (self.f.out / "boot.img").touch()
            return self.tty

        with (
            patch.object(frame_feed, "_terminal") as opened,
            self.assertRaisesRegex(ValueError, "changed"),
        ):
            self.feed(endpoint)
        opened.assert_not_called()
        self.assertFalse(self.marker.exists())

    def exchange(self, case: str) -> None:
        f = self.f
        digest = installer.sha(f.reviewed)
        key = (f.out / "records/frame.key").read_bytes()
        original_send = installer.send
        original_sync = preserve._sync
        original_restore = termios.tcsetattr
        original_read = installer.read
        synced = False
        seen: list[int] = []

        def send(fd: int, data: bytes) -> None:
            self.assertFalse(os.get_blocking(fd))
            seen.append(fd)
            if len(data) == 32:
                self.assertTrue(synced and self.marker.is_file())
            if data == b"." and case in ("ack", "ack-cleanup"):
                raise BrokenPipeError("lost ACK")
            original_send(fd, data)

        def sync(directory: Path) -> None:
            nonlocal synced
            self.assertEqual(directory, f.out.parent)
            self.assertTrue(self.marker.is_file())
            if case == "sync":
                raise OSError("directory sync failed")
            original_sync(directory)
            synced = True
            if case == "late":
                (f.out / "records/frame.trust").touch()

        def restore(fd: int, when: int, attrs: list[Any]) -> None:
            original_restore(fd, when, attrs)
            if case.endswith("cleanup") and attrs == self.old:
                raise termios.error(5, "disconnected")

        def read(fd: int, size: int, timeout: int = 90) -> bytes:
            return original_read(fd, size, min(timeout, 5))

        output = io.StringIO()
        f.elf.reset_mock()
        f.pair.reset_mock()
        line = Mock()

        def ready(_: int) -> str:
            self.assertIn("Ready for Frame", output.getvalue())
            f.elf.assert_called_once()
            f.pair.assert_called_once()
            return f"{self.tty}\r\n"

        line.readline.side_effect = ready
        with (
            patch.object(sys, "stdin", line),
            redirect_stdout(output),
            patch.object(installer, "send", send),
            patch.object(installer, "read", read),
            patch.object(preserve, "_sync", sync),
            patch.object(termios, "tcsetattr", restore),
            ThreadPoolExecutor(max_workers=1) as pool,
        ):
            result = pool.submit(self.feed)
            request = read(self.master, 33)
            self.assertEqual(request[:1], b"!")
            self.assertFalse(self.marker.exists())
            nonce = bytes(range(32))

            def tag(label: bytes) -> bytes:
                return hmac.digest(key, label + digest + request[1:] + nonce, "sha256")

            if case == "drift":
                (f.out / "boot.img").touch()
            elif case == "duplicate":
                self.marker.write_bytes(b"other attempt")
            hello = bytes(32) if case == "hello" else tag(b"hello")
            os.write(self.master, b"FRICO_INSTALL_V1\n" + digest + nonce + hello)
            refused = case in ("hello", "drift", "duplicate", "sync", "late")
            if not refused:
                self.assertTrue(
                    hmac.compare_digest(read(self.master, 32), tag(b"write"))
                )
                self.assertEqual(read(self.master, 4096), f.path.read_bytes())
                os.write(
                    self.master, bytes(32) if case == "receipt" else tag(b"verified")
                )
            written = case in ("ok", "cleanup")
            if written:
                self.assertEqual(read(self.master, 1), b".")
            if case == "ok":
                self.assertEqual(result.result(6), frame_sender.AckWritten(digest))
            else:
                failure = {
                    "hello": ValueError,
                    "drift": ValueError,
                    "duplicate": FileExistsError,
                    "late": frame_feed.DeliveryUnconfirmed,
                    "sync": frame_feed.DeliveryUnconfirmed,
                    "receipt": frame_feed.DeliveryUnconfirmed,
                    "ack": frame_sender.AckUnconfirmed,
                    "ack-cleanup": frame_sender.AckUnconfirmed,
                    "cleanup": frame_feed.CleanupFailed,
                }[case]
                with self.assertRaises(failure) as caught:
                    result.result(6)
                if case == "ack-cleanup":
                    self.assertIn("cleanup also failed", caught.exception.__notes__[0])
                if isinstance(caught.exception, frame_feed.CleanupFailed):
                    self.assertEqual(
                        caught.exception.outcome, frame_sender.AckWritten(digest)
                    )
            self.assertFalse(select.select([self.master], [], [], 0)[0])
        self.assertEqual(termios.tcgetattr(self.slave), self.old)
        with self.assertRaises(OSError):
            os.fstat(seen[0])
        self.assertEqual(self.pack.stat(), self.packed)
        if case in ("hello", "drift"):
            self.assertFalse(self.marker.exists())
        else:
            self.assertEqual(
                self.marker.read_bytes(),
                b"other attempt" if case == "duplicate" else b"",
            )
            endpoint = Mock()
            with self.assertRaises(FileExistsError):
                self.feed(endpoint)
            endpoint.assert_not_called()

    def test_success(self) -> None:
        self.exchange("ok")

    def test_unauthenticated(self) -> None:
        self.exchange("hello")

    def test_drift_before_claim(self) -> None:
        self.exchange("drift")

    def test_drift_during_claim(self) -> None:
        self.exchange("late")

    def test_claim_race(self) -> None:
        self.exchange("duplicate")

    def test_claim_sync_failure(self) -> None:
        self.exchange("sync")

    def test_invalid_receipt(self) -> None:
        self.exchange("receipt")

    def test_lost_ack(self) -> None:
        self.exchange("ack")

    def test_cleanup_after_ack(self) -> None:
        self.exchange("cleanup")

    def test_cleanup_after_failure(self) -> None:
        self.exchange("ack-cleanup")
