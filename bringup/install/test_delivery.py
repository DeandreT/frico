# SPDX-License-Identifier: MIT
"""Generated transfers with a disconnect during terminal cleanup."""

from contextlib import redirect_stdout
import io
from pathlib import Path
import tempfile
import termios
import unittest
from unittest.mock import MagicMock, patch

import installer


class Delivery(unittest.TestCase):
    def test_terminal_outcome(self) -> None:
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        image = directory / "payload"
        image.write_bytes(b"x" * 4096)
        (directory / "install.key").write_bytes(bytes(32))
        for boot in (False, True):
            raw = installer.plan(image, boot, b"geometry", bytes(16))
            (directory / "install.plan").write_bytes(raw)
            role = "boot" if boot else "userdata"
            for cleanup in ("restore", "close", "both", "normal"):
                for case in ("complete", "invalid", "missing", "ack"):
                    with self.subTest(role=role, cleanup=cleanup, case=case):
                        self.check_transfer(directory, image, boot, raw, cleanup, case)

    def check_transfer(
        self,
        directory: Path,
        image: Path,
        boot: bool,
        raw: bytes,
        cleanup: str,
        case: str,
    ) -> None:
        acm = MagicMock()
        port = acm.open.return_value
        port.__enter__.return_value = port
        port.__exit__.side_effect = lambda *_: port.close()
        port.close.return_value = None
        if cleanup in ("close", "both"):
            port.close.side_effect = OSError("close disconnected")
        receipt = b"r" * 32
        output = io.StringIO()
        role = "boot" if boot else "userdata"
        result = f"{role} {installer.sha(raw).hex()}"
        with (
            redirect_stdout(output),
            patch("installer.termios.tcgetattr", return_value=[]),
            patch("installer.termios.tcsetattr") as restore,
            patch("installer.tty.setraw"),
            patch("installer.os.set_blocking"),
            patch("installer.authenticate", return_value=(bytes(32), receipt)),
            patch("installer.read", return_value=receipt) as read,
            patch("installer.send") as send,
        ):
            if cleanup in ("restore", "both"):
                restore.side_effect = termios.error(5, "restore disconnected")
            if case == "invalid":
                read.return_value = bytes(32)
            elif case == "missing":
                read.side_effect = EOFError("installer disconnected")
            elif case == "ack":
                send.side_effect = [None, BrokenPipeError("ack disconnected")]

            if case == "complete" and cleanup == "normal":
                installer.transfer(acm, directory, image, boot)
                self.assertEqual(output.getvalue(), f"Verified on target: {result}\n")
            else:
                error, message = {
                    "complete": (
                        OSError,
                        f"cleanup failed after verified readback and ACK: {result}",
                    ),
                    "invalid": (ValueError, "invalid readback receipt"),
                    "missing": (EOFError, "installer disconnected"),
                    "ack": (BrokenPipeError, "ack disconnected"),
                }[case]
                with self.assertRaisesRegex(error, message) as caught:
                    installer.transfer(acm, directory, image, boot)
                if case != "complete" and cleanup != "normal":
                    self.assertIn("cleanup also failed", caught.exception.__notes__[0])
                self.assertEqual(output.getvalue(), "")
            self.assertEqual(
                [call.args[1] for call in send.call_args_list],
                [image.read_bytes()] + ([b"."] if case in ("ack", "complete") else []),
            )
            restore.assert_called_once()
            port.close.assert_called_once()
