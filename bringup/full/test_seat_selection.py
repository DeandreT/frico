# SPDX-License-Identifier: MIT
"""Exercise the observer protocol without opening a display or device."""

import asyncio
from contextlib import redirect_stdout
from functools import partial
import io
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import AsyncMock, Mock, call, patch

import seat_selection as control


class Selection(unittest.IsolatedAsyncioTestCase):
    async def exercise(
        self, lines: bytes, failures: list[object], *, replaced: bool = False
    ) -> AsyncMock:
        child = Mock()
        child.stdout = asyncio.StreamReader()
        child.stdout.feed_data(lines)
        child.stdout.feed_eof()
        child.stdin.drain = AsyncMock()
        child.returncode = None
        child.wait = AsyncMock(return_value=0)
        send = AsyncMock()
        with (
            patch.object(control, "identity", return_value=(1, "unit", 2, "session")),
            patch.object(control, "device"),
            patch.object(
                control,
                "application",
                side_effect=[None, RuntimeError("application replaced")]
                if replaced
                else None,
            ),
            patch.object(control.seat, "composition", side_effect=failures),
            patch.object(asyncio, "create_subprocess_exec", return_value=child),
            patch.object(asyncio, "sleep"),
        ):
            try:
                await control.measure(Path("fixture"), "peer", 4, send)
            except RuntimeError:
                child.wait.assert_awaited_once()
                self.assertEqual(send.await_count, 0)
                raise
        return send

    async def test_exact_sequence(self) -> None:
        lines = b"".join(
            b"STAGE named-pixmap\n" + phase + b"\nSTAGE empty-queue\nVERIFIED\n"
            for phase in (b"BASE", b"HELD", b"NEUTRAL")
        )
        send = await self.exercise(lines, ["base", "held", "neutral"])
        self.assertEqual(send.await_args_list, [call((0, 127, 0)), call((0, 0, 0))])

    async def test_missing_evidence(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "application replaced"):
            await self.exercise(b"STAGE named-pixmap\nBASE\n", ["base"], replaced=True)
        with self.assertRaisesRegex(RuntimeError, "missing VERIFIED"):
            await self.exercise(b"STAGE named-pixmap\nBASE\n", ["base"])
        with self.assertRaisesRegex(RuntimeError, "bad frame"):
            await self.exercise(
                b"STAGE named-pixmap\nBASE\n", [RuntimeError("bad frame")]
            )
        with self.assertRaisesRegex(RuntimeError, "unexpected VERIFIED"):
            await self.exercise(
                b"STAGE named-pixmap\nBASE\nSTAGE natural-focus\nVERIFIED\n", ["base"]
            )

    async def test_actual_child_failures_and_cleanup(self) -> None:
        for command, detail, status in (
            ("sys.exit(6)", "EOF", "child exit=6"),
            ("os.kill(os.getpid(), 15)", "EOF", "child signal=15"),
            ("sys.stdin.read()", "timeout", "child exit=0"),
        ):
            with tempfile.TemporaryDirectory() as folder:
                app = Path(folder) / "app"
                app.write_text(
                    f"#!{sys.executable}\nimport sys, os\n"
                    "print('STAGE axis-x', flush=True)\n" + command + "\n"
                )
                app.chmod(0o700)
                node = Path(folder) / "fixture"
                node.touch()
                sent, disconnect = AsyncMock(), AsyncMock()
                output = io.StringIO()
                marker = control.marker
                with (
                    patch.object(control, "CONTROL", str(app)),
                    patch.object(control, "identity", return_value=(1, "unit", 2, "s")),
                    patch.object(control, "device"),
                    patch.object(control, "marker", partial(marker, seconds=1)),
                    patch.object(control, "removed", new_callable=AsyncMock) as removed,
                    redirect_stdout(output),
                    self.assertRaisesRegex(RuntimeError, detail + ".*stage=axis-x"),
                ):
                    await control.observe(node, "peer", sent, disconnect)
                self.assertIn(status, output.getvalue())
                disconnect.assert_awaited_once()
                removed.assert_awaited_once()
                assert removed.await_args
                os.close(removed.await_args.args[1])
                sent.assert_not_awaited()

    async def test_identity_precedes_launch(self) -> None:
        sent = AsyncMock()
        with (
            patch.object(control, "identity", side_effect=RuntimeError("seat changed")),
            patch.object(asyncio, "create_subprocess_exec") as launch,
            self.assertRaisesRegex(RuntimeError, "seat changed"),
        ):
            await control.measure(Path("fixture"), "peer", 4, sent)
        launch.assert_not_awaited()
        sent.assert_not_awaited()
