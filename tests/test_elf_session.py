# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Synthetic checks for the paired ELF role, range confinement, and cleanup."""

from __future__ import annotations

import os
from pathlib import Path
import struct
import subprocess
import tempfile
from time import monotonic
import unittest
from unittest.mock import patch

from frico import _elf_session as wire


def _header() -> bytes:
    data = bytearray(64)
    data[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHI", data, 16, 3, 183, 1)
    struct.pack_into("<H", data, 52, 64)
    return bytes(data)


class TestElfSession(unittest.TestCase):
    def test_one_real_process_reuses_current_file_and_preserves_file_position(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "fixture"
            path.write_bytes(_header())
            with (
                path.open("rb") as file,
                wire.elf_batch(wire.ElfRole.STEAM_FRAME) as batch,
            ):
                file.seek(7)
                first = wire.inspect_steamframe(file)
                child = batch.process
                assert child is not None
                self.assertEqual(file.tell(), 7)
                self.assertEqual(first["elf_type"], 3)
                self.assertFalse(first["has_pt_load"])
                path.rename(path.with_suffix(".old"))
                path.write_bytes(b"replacement")
                self.assertEqual(wire.inspect_steamframe(file), first)
                self.assertIs(batch.process, child)
                with path.open("rb") as replacement:
                    answer = wire.inspect_steamframe(replacement)
                    self.assertEqual(answer["error"], "truncated ELF64 header")
                self.assertIs(batch.process, child)
            self.assertEqual(child.returncode, 0)

    def test_bad_ranges_frames_and_incomplete_result_never_read_a_file(self) -> None:
        for frame in (
            b"X",
            b"R" + struct.pack("<QI", 2**64 - 1, 2),
            b"R" + struct.pack("<QI", 0, 0),
            b"R" + struct.pack("<QI", 0, wire._MAX_READ + 1),
            b"R" + struct.pack("<QI", 63, 2),
            b"R\x00",
            b"J" + struct.pack("<I", wire._MAX_REPORT + 1),
            b"J" + struct.pack("<I", 4) + b"{",
        ):
            with self.subTest(frame=frame):
                reader, writer = os.pipe()
                try:
                    os.write(writer, frame)
                    os.close(writer)
                    with patch.object(wire.os, "pread") as read:
                        with self.assertRaises(wire.ElfSessionError):
                            wire._exchange(
                                reader,
                                -1,
                                64,
                                lambda at, n: read(99, n, at),
                                monotonic() + 1,
                            )
                        read.assert_not_called()
                finally:
                    os.close(reader)

    def test_timeout_kills_and_reaps_the_actual_paired_child(self) -> None:
        options = wire.XrOptions(False, True, (), False)
        children: list[subprocess.Popen[bytes]] = []
        close = wire._Batch.close

        def record(batch: wire._Batch, *, abort: bool = False) -> None:
            if batch.process is not None:
                children.append(batch.process)
            close(batch, abort=abort)

        with (
            patch.object(wire._Batch, "close", autospec=True, side_effect=record),
            patch.object(wire, "_TIMEOUT", 0),
            self.assertRaises(wire.ElfSessionError),
        ):
            wire.inspect_xr(_header(), options)
        self.assertEqual(len(children), 1)
        self.assertEqual(children[0].returncode, -9)
        with self.assertRaises(ChildProcessError):
            os.waitpid(children[0].pid, os.WNOHANG)

    def test_failed_pairing_cannot_be_replaced_mid_audit(self) -> None:
        with (
            patch.dict(os.environ, {"FRICO_RS_BIN": "/nonexistent/frico-rs"}),
            self.assertRaises(wire.ElfSessionError),
            wire.elf_batch(wire.ElfRole.XR) as batch,
        ):
            options = wire.XrOptions(False, True, (), False)
            with self.assertRaises(wire.ElfSessionError):
                wire.inspect_xr(_header(), options)
            self.assertTrue(batch.failed)
            self.assertIsNone(batch.process)
