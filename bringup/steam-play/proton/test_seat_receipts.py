# SPDX-License-Identifier: MIT
"""Generated exchange files and synthetic frames only. No Wine, X11 or guest."""

from contextlib import redirect_stderr, redirect_stdout
import io
import os
from pathlib import Path
import sys
import tempfile
import unittest

from seat_identity import observation_status
from seat_swap import begin_exchange, check_present, launch, record


def receipt(run: bytes, fence: int) -> bytes:
    return f"PRESENT fence={fence} wrong=0 adapter=llvmpipe run=".encode() + run + b"\n"


class Receipts(unittest.TestCase):
    def test_fresh_exchange(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            drive = Path(tmp)
            for name in ("first", "second.present", "seen", "checked", "first.xid"):
                stale = drive / name
                stale.symlink_to("missing")
                with self.assertRaises(RuntimeError):
                    begin_exchange(drive)
                stale.unlink()
            run = begin_exchange(drive)
            self.assertEqual(record(drive / "seat.run"), run)
            with self.assertRaises(FileExistsError):
                begin_exchange(drive)

    def test_exact_bytes(self) -> None:
        with (
            tempfile.TemporaryDirectory() as tmp,
            redirect_stderr(io.StringIO()) as log,
        ):
            drive = Path(tmp)
            run = begin_exchange(drive)
            first, second = drive / "first.present", drive / "second.present"
            with self.assertRaises(FileNotFoundError):
                check_present(drive, 0, run, None, "runtime")
            first.write_bytes(receipt(run, 1))
            adapter = check_present(drive, 0, run, None, "runtime")
            good = receipt(run, 2)
            second.write_bytes(good)
            self.assertEqual(check_present(drive, 1, run, adapter, "seat"), b"llvmpipe")
            self.assertNotIn(run.decode(), log.getvalue())
            for bad in (
                b"",
                good[:-1],
                good + good,
                good + b"\0",
                b"x" * 129,
                receipt(run, 1),
                receipt(b"a" * 31, 2),
                receipt(run.upper() + b"0", 2),
                receipt(b"0" * 32 if run != b"0" * 32 else b"1" * 32, 2),
                good.replace(b"wrong=0", b"wrong=1"),
                good.replace(b"llvmpipe", b"unresolved"),
                good.replace(b"llvmpipe", b"other"),
                good.replace(b"llvmpipe", b"lavapipe"),
            ):
                second.write_bytes(bad)
                with self.assertRaises(ValueError):
                    check_present(drive, 1, run, adapter, "seat")
            second.unlink()
            second.symlink_to(first)
            with self.assertRaises(OSError):
                record(second)
            second.unlink()
            os.link(first, second)
            with self.assertRaises(ValueError):
                record(first)
            second.unlink()
            os.mkfifo(second)
            with self.assertRaises(ValueError):
                record(second)

    def test_failed_evidence_survives_clean_entry(self) -> None:
        # Run the real independent observer with exact generated pixels. Even
        # a clean entry, inner marker and both cleanup acks cannot mask failure.
        observer = """
import sys
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, sys.argv[1])
import seat_swap as s
from seat_pixels import expected
s.HOME = s.DRIVE = Path.cwd()
def sample(mode, timeout):
    phase = int((s.DRIVE / 'seen').exists())
    return b'42 1\\n' + expected(phase)
def full(end):
    return expected(int((s.DRIVE / 'seen').exists()))
with patch.object(s, 'sample', sample), patch.object(s.Composition, 'capture', side_effect=full), patch.object(s.time, 'sleep'):
    s.seat()
"""
        for bad in (False, True):
            with self.subTest(bad=bad), tempfile.TemporaryDirectory() as tmp:
                home = Path(tmp)
                (home / "SteamLinuxRuntime_4-arm64").mkdir()
                run = begin_exchange(home)
                for i, phase in enumerate(("first", "second")):
                    data = receipt(run, i + 1)
                    if bad and not i:
                        data = data.replace(b"wrong=0", b"wrong=1")
                    (home / (phase + ".present")).write_bytes(data)
                    (home / (phase + ".xid")).write_bytes(b"42")
                    (home / phase).touch()
                with (
                    redirect_stderr(io.StringIO()) as log,
                    redirect_stdout(io.StringIO()),
                ):
                    rc = launch(
                        ["true"],
                        ["touch", "../.app-start", "../.inner-ok"],
                        [
                            "timeout",
                            "10",
                            sys.executable,
                            "-IB",
                            "-c",
                            observer,
                            str(Path(__file__).resolve().parent),
                        ],
                        home,
                    )
                    self.assertIn("ENTRY-RETURN 0", log.getvalue())
                    self.assertIn(f"SEAT-RETURN {int(bad)}", log.getvalue())
                    self.assertEqual(observation_status(rc, 0), int(bad))
                for ack in ("seen", "checked"):
                    self.assertTrue((home / ack).is_file())
