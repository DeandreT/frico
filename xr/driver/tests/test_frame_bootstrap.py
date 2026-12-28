# SPDX-License-Identifier: MIT
"""Synthetic SteamVR log classification without a guest or application."""

from contextlib import redirect_stdout
from datetime import datetime
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from frame_bootstrap import Clocks, report

BASE = int(datetime(2026, 12, 27, 14, 0).timestamp()) * 10**9
CLIENT = "vrclient_vrstartup"
START = "vrstartup 2.16.6 startup with PID=81234, /private"
STOP = START.replace("81234", "81235")
PIPE = "VR_CompositorPipe_99887"


def line(second: int, body: str) -> str:
    return f"Sun Dec 27 2026 14:00:{second:02d}.000000 [Info] - {body}\n"


def sample() -> Clocks:
    return {
        name: (n * 10**9, BASE + n * 10**9, n * 10**9 + 500)
        for n, name in zip(
            range(5, 26, 5),
            ("launch", "returned", "shutdown", "stopped", "snapshot"),
            strict=True,
        )
    }


def render(files: dict[str, str], clocks: Clocks | None = None) -> str:
    with TemporaryDirectory() as tmp, redirect_stdout(StringIO()) as output:
        for name, text in files.items():
            (Path(tmp) / f"{name}.txt").write_text(text)
        report(Path(tmp), sample() if clocks is None else clocks)
    return output.getvalue()


class BootstrapTests(unittest.TestCase):
    def test_two_invocations_and_redaction(self) -> None:
        out = render(
            {
                CLIENT: line(6, START)
                + line(
                    7, f"CIPCPipe::ConnectPipe({PIPE}) attempting connect to /private"
                )
                + line(
                    8, f"Timeout while waiting for message of type 501 on pipe {PIPE}"
                )
                + line(9, "Invalid response to connect message. Connect failed")
                + line(16, STOP)
                + line(17, "Received success response from vrcompositor connect"),
                "vrstartup": line(6, START)
                + line(
                    9,
                    "VR_Init error, exiting: Shared IPC Compositor Invalid Connect Response (307)",
                )
                + line(16, STOP),
                "vrserver": line(
                    7, START.replace("vrstartup", "vrserver").replace("81234", "81236")
                )
                + line(18, "Process 81235: vrstartup has initiated a quit all"),
            }
        )
        for marker in (
            "start connect-attempt",
            "start response-timeout",
            "start invalid-response",
            "stop connected",
            "start ipc-307",
            "origin=stop",
        ):
            self.assertIn(marker, out)
        for private in ("private", "81234", "81235", "99887", "PID=", "VR_Init"):
            self.assertNotIn(private, out)

    def test_exact_classes(self) -> None:
        out = render(
            {
                CLIENT: line(6, START)
                + line(7, "Error reading from socket")
                + line(
                    8,
                    f"GetNextMessage failed while waiting for message of type 501 on pipe {PIPE}",
                )
                + line(
                    9,
                    "Timeout while waiting for message of type 501 on pipe VR_ServerPipe_42",
                ),
                "vrcompositor": line(7, START.replace("vrstartup", "vrcompositor"))
                + line(8, "Direct mode: enabled")
                + line(9, "Startup Complete (1.345 seconds)")
                + line(11, "Failed to initialize compositor")
                + line(12, "private Startup Complete"),
            }
        )
        for key in (
            "socket-read-error",
            "response-read-failed",
            "direct-enabled",
            "startup-complete",
            "init-failed",
        ):
            self.assertEqual(out.count(key), 1)
        self.assertNotIn("response-timeout", out)
        self.assertNotIn("private", out)

    def test_missing_mixed_rotated_or_partial(self) -> None:
        first = line(6, START)
        for files in (
            {},
            {CLIENT: line(7, "Error reading from socket")},
            {CLIENT: first[:-1]},
            {CLIENT: first + line(8, STOP)},
            {CLIENT: first + line(16, START)},
            {CLIENT: first, "vrstartup": line(6, STOP)},
            {CLIENT: first, CLIENT + ".previous": first},
        ):
            out = render(files)
            self.assertIn("BOOT-UNKNOWN", out)
            self.assertNotIn("BOOT-EVENT", out)

    def test_clock_uncertainty_and_order(self) -> None:
        clocks = sample()
        for text in (
            line(5, START),
            line(12, START),
            line(6, START) + line(10, "Error reading from socket"),
            line(7, START) + line(6, "Error reading from socket"),
        ):
            self.assertNotIn("BOOT-EVENT", render({CLIENT: text}))
        a, w, b = clocks["returned"]
        clocks["returned"] = (a, w + 10**9, b)
        self.assertNotIn("BOOT-EVENT", render({CLIENT: line(6, START)}, clocks))
        self.assertIn(
            "start header",
            render(
                {CLIENT: line(6, START)},
                {k: v for k, v in sample().items() if k not in ("shutdown", "stopped")},
            ),
        )
