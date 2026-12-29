# SPDX-License-Identifier: MIT
"""Local controls with temporary files, fake ioctls and a stub peripheral."""

import asyncio
from contextlib import redirect_stdout
import io
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import AsyncMock, Mock, call, patch

import neutral_observer as observer
import neutral_peer as peer


class Counters(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "controller.txt"
        self.node = Path("/dev/input/event3")
        self.row = b"TestPad added /dev/input/event3\n"
        self.counter = observer.Counter(self.path)
        self.uid = patch.object(observer, "LOG_UID", os.getuid())
        self.uid.start()
        self.addCleanup(self.uid.stop)

    def test_offsets_and_exact_path(self) -> None:
        self.path.write_bytes(self.row + b"TestPad")
        with self.path.open("ab", buffering=0) as stream:
            self.counter.sample(os.getpid())
            stream.write(b" connected /dev/input/event3\n")
            stream.write(b"TestPad added /dev/input/event35\n")
            stream.write(self.row[:-1])
            self.counter.sample(os.getpid(), self.node)
            self.assertEqual(self.counter.count, 0)
            stream.write(b"\n")
            self.counter.sample(os.getpid(), self.node)
            self.counter.sample(os.getpid(), self.node)
            self.assertEqual(self.counter.count, 1)
            self.assertEqual(self.counter.candidates, 1)
        self.assertFalse(self.counter.unknown)

    def test_absence_creation_and_rotation(self) -> None:
        self.counter.sample(os.getpid())
        self.path.write_bytes(self.row)
        self.counter.sample(os.getpid(), self.node)
        self.assertEqual(self.counter.count, 0)  # no client descriptor
        self.path.rename(self.path.with_suffix(".old"))
        self.path.write_bytes(self.row * 2)
        self.counter.sample(os.getpid(), self.node)
        self.assertTrue(self.counter.unknown)

    def test_truncation_rewrite_and_symlink(self) -> None:
        for replacement in (b"", b"x" * len(self.row), None):
            self.path.unlink(missing_ok=True)
            self.path.write_bytes(self.row)
            counter = observer.Counter(self.path)
            counter.sample(os.getpid())
            if replacement is None:
                self.path.unlink()
                self.path.symlink_to("absent")
            else:
                self.path.write_bytes(replacement)
            counter.sample(os.getpid(), self.node)
            self.assertTrue(counter.unknown)

    def test_descriptor_identity(self) -> None:
        self.path.touch()
        with self.path.open() as src:
            self.assertTrue(observer.held(os.getpid(), os.fstat(src.fileno())))
            self.path.rename(self.path.with_suffix(".old"))
            self.path.touch()
            self.assertFalse(observer.held(os.getpid(), self.path.stat()))


class Neutral(unittest.TestCase):
    def test_no_axis_button_or_queue(self) -> None:
        zero = struct.pack("6i", 0, -127, 127, 0, 0, 0)
        moved = struct.pack("6i", 1, -127, 127, 0, 0, 0)
        with patch.object(peer.select, "poll") as poll:
            poll.return_value.poll.return_value = []
            with patch.object(peer.fcntl, "ioctl", side_effect=[zero, zero, bytes(96)]):
                peer.centered(5)
            for results in ([moved], [zero, moved], [zero, zero, b"\1"]):
                with (
                    patch.object(peer.fcntl, "ioctl", side_effect=results),
                    self.assertRaises(RuntimeError),
                ):
                    peer.centered(5)
            poll.return_value.poll.return_value = [(5, 1)]
            with (
                patch.object(peer.fcntl, "ioctl", side_effect=[zero, zero, bytes(96)]),
                self.assertRaisesRegex(RuntimeError, "input"),
            ):
                peer.centered(5)

    def test_one_connection_and_close(self) -> None:
        async def paired(phase: str, *, neutral: AsyncMock) -> None:
            self.assertEqual(phase, "first")
            await neutral(Path("/dev/input/event3"), "synthetic")

        for reply in (b"x", b""):
            output = io.StringIO()
            with (
                patch.object(peer.os, "getuid", return_value=1000),
                patch.object(peer.os, "geteuid", return_value=1000),
                patch.object(peer, "adapters", return_value={"hci0", "hci1"}),
                patch.object(peer, "import_module", return_value=Mock(gamepad=paired)),
                patch.object(peer, "device"),
                patch.object(peer, "centered") as centered,
                patch.object(peer, "removed", new_callable=AsyncMock) as removed,
                patch.object(peer.os, "open", return_value=5),
                patch.object(peer.select, "select", return_value=([0], [], [])),
                patch.object(peer.os, "read", return_value=reply),
                redirect_stdout(output),
            ):
                if reply:
                    asyncio.run(peer.connected())
                    self.assertEqual(centered.call_args_list, [call(5), call(5)])
                    self.assertIn("DISCONNECTED", output.getvalue())
                else:
                    with self.assertRaisesRegex(RuntimeError, "observer ended"):
                        asyncio.run(peer.connected())
                    self.assertNotIn("DISCONNECTED", output.getvalue())
                removed.assert_awaited_once_with(Path("/dev/input/event3"), 5)

    def test_fail_before_attach(self) -> None:
        with (
            patch.object(observer, "isolated"),
            patch.object(observer, "adapters", return_value={"hci0"}),
            patch.object(observer, "transport") as transport,
            self.assertRaisesRegex(RuntimeError, "initial-inventory"),
        ):
            observer.Hotplug().observe()
        transport.assert_not_called()

    def test_visual_failure_blocks_transport(self) -> None:
        with (
            patch.object(observer, "isolated"),
            patch.object(observer, "adapters", return_value=set()),
            patch.object(observer, "joysticks", return_value=set()),
            patch.object(
                observer.seat.Trial,
                "observe",
                side_effect=RuntimeError("visual-deadline"),
            ),
            patch.object(observer, "transport") as transport,
            self.assertRaisesRegex(RuntimeError, "visual-deadline"),
        ):
            observer.Hotplug().observe()
        transport.assert_not_called()

    def test_cleanup_requires_both_status_and_removal(self) -> None:
        for rc, msg in ((0, "pass"), (1, "HUP ENODEV REMOVED")):
            child = subprocess.Popen(
                [
                    sys.executable,
                    "-c",
                    f"import sys; sys.stdin.read(); print({msg!r}); sys.exit({rc})",
                ],
                stdout=subprocess.PIPE,
                stdin=subprocess.PIPE,
            )
            with self.assertRaisesRegex(RuntimeError, "peer-cleanup"):
                observer.release(child)
