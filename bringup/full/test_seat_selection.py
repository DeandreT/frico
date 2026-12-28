# SPDX-License-Identifier: MIT
"""Exercise the observer protocol without opening a display or device."""

import asyncio
from pathlib import Path
import unittest
from unittest.mock import AsyncMock, Mock, call, patch

import seat_selection as control


class Selection(unittest.IsolatedAsyncioTestCase):
    async def exercise(self, lines: bytes, failures: list[object]) -> AsyncMock:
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
            patch.object(control.seat, "composition", side_effect=failures),
            patch.object(asyncio, "create_subprocess_exec", return_value=child),
            patch.object(asyncio, "sleep"),
        ):
            try:
                await control.measure(Path("fixture"), "peer", 4, send)
            except RuntimeError:
                child.kill.assert_called_once()
                self.assertEqual(send.await_count, 0)
                raise
        return send

    async def test_exact_sequence(self) -> None:
        lines = b"BASE\nVERIFIED\nHELD\nVERIFIED\nNEUTRAL\nVERIFIED\n"
        send = await self.exercise(lines, ["base", "held", "neutral"])
        self.assertEqual(send.await_args_list, [call((0, 127, 0)), call((0, 0, 0))])

    async def test_missing_evidence(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "missing VERIFIED"):
            await self.exercise(b"BASE\n", ["base"])
        with self.assertRaisesRegex(RuntimeError, "bad frame"):
            await self.exercise(b"BASE\n", [RuntimeError("bad frame")])
