# SPDX-License-Identifier: MIT
"""Generated exchange files and synthetic frames only. No Wine, X11 or guest."""

from collections.abc import Callable
from contextlib import redirect_stderr, redirect_stdout
import importlib.util
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from typing import cast
import unittest
from unittest.mock import patch

from seat_identity import observation_status
from seat_pixels import expected
import seat_swap
from seat_swap import begin_exchange, check_present, launch, record


def _load_evidence() -> tuple[Callable[[str], str], Callable[[Path, str], None]]:
    installed = Path(__file__).resolve().parent / "installed"
    spec = importlib.util.spec_from_file_location(
        "_proton_installed_evidence", installed / "evidence.py"
    )
    if spec is None or spec.loader is None:
        raise ImportError("missing installed/evidence.py")
    module = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(installed))
    try:
        spec.loader.exec_module(module)
    finally:
        if sys.path and sys.path[0] == str(installed):
            sys.path.pop(0)
    namespace = vars(module)
    return (
        cast("Callable[[str], str]", namespace["reported"]),
        cast("Callable[[Path, str], None]", namespace["receipts"]),
    )


def _run_delayed_exchange(code_dir: Path, tmp: Path) -> tuple[int, str, Path]:
    """Run real separate runtime, seat, and controlled PE processes with a delay
    strictly between publishing `seen` and writing `ack seen` to the shared pipe.
    """
    home = tmp / "home"
    runtime_dir = home / "SteamLinuxRuntime_4-arm64"
    drive = home / "compat/pfx/drive_c"
    tool = tmp / "tool"
    runtime_dir.mkdir(parents=True)
    drive.mkdir(parents=True)
    tool.mkdir(parents=True)

    pe_script = tmp / "pe.py"
    pe_script.write_text(
        """
import os, time
from pathlib import Path

drive = Path(os.environ["TEST_DRIVE"])
pid_file = Path(os.environ["TEST_PE_PID"])
tmp_pid = pid_file.with_suffix(".tmp")
tmp_pid.write_text(f"{os.getpid()}\\n")
os.replace(tmp_pid, pid_file)

with (drive / "seat.run").open("rb") as f:
    raw = f.read(33)
if len(raw) != 32:
    raise SystemExit(24)
run = raw.decode("ascii")

for phase, (ready, ack) in enumerate((("first", "seen"), ("second", "checked"))):
    payload = f"PRESENT fence={phase + 1} wrong=0 adapter=llvmpipe run={run}\\n".encode()
    fd = os.open(drive / f"{ready}.present", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        if os.write(fd, payload) != len(payload):
            raise SystemExit(26)
        os.fsync(fd)
    finally:
        os.close(fd)
    fd = os.open(drive / ready, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(fd)
    for _ in range(3000):
        if (drive / ack).exists():
            break
        time.sleep(0.02)
    else:
        raise SystemExit(22)
"""
    )

    proton = tool / "proton"
    proton.write_text(
        f"#!{sys.executable}\n"
        "import os, subprocess, sys\n"
        "raise SystemExit(subprocess.call([sys.executable, '-Bu', os.environ['TEST_PE']]))\n"
    )
    proton.chmod(0o755)

    rt_script = tmp / "rt_runner.py"
    rt_script.write_text(
        """
import os, sys, time
from pathlib import Path

sys.path.insert(0, os.environ["TEST_CODE"])
import seat_swap

home = Path(os.environ["TEST_HOME"])
drive = Path(os.environ["TEST_DRIVE"])
tool = Path(os.environ["TEST_TOOL"])
pid_file = Path(os.environ["TEST_PE_PID"])
rt_phase2_logged = Path(os.environ["TEST_RT_PHASE2_LOGGED"])

seat_swap.HOME = home
seat_swap.DRIVE = drive
orig_check_present = seat_swap.check_present
orig_sleep = seat_swap.time.sleep

def fake_verify(_tool, _target):
    deadline = time.monotonic() + 10.0
    while not pid_file.exists() and time.monotonic() < deadline:
        orig_sleep(0.01)
    return int(pid_file.read_text().strip())

def fake_sample(mode, _timeout):
    if mode == "id":
        return b"42"
    raise RuntimeError(mode)

def tracked_check_present(d, phase, run, previous, source):
    res = orig_check_present(d, phase, run, previous, source)
    if phase == 1:
        rt_phase2_logged.touch()
    return res

def fast_sleep(seconds):
    orig_sleep(0.02 if seconds >= 0.1 else seconds)

seat_swap.verify = fake_verify
seat_swap.sample = fake_sample
seat_swap.check_present = tracked_check_present
seat_swap.time.sleep = fast_sleep

seat_swap.runtime(tool, "swap12.exe")
(home / ".inner-ok").touch(exist_ok=False)
"""
    )

    seat_script = tmp / "seat_runner.py"
    seat_script.write_text(
        """
import os, sys, time
from pathlib import Path

sys.path.insert(0, os.environ["TEST_CODE"])
import seat_pixels
import seat_swap

home = Path(os.environ["TEST_HOME"])
drive = Path(os.environ["TEST_DRIVE"])
rt_phase2_logged = Path(os.environ["TEST_RT_PHASE2_LOGGED"])

seat_swap.HOME = home
seat_swap.DRIVE = drive
expected_frames = (seat_pixels.expected(0), seat_pixels.expected(1))
orig_event = seat_pixels.event
orig_sleep = seat_swap.time.sleep

def fake_sample(_mode, _timeout):
    phase = int((drive / "second").exists())
    return b"42 1\\n" + expected_frames[phase]

def fake_capture(self, _end):
    if self.pending:
        raise RuntimeError("unresolved composition")
    return expected_frames[int((drive / "second").exists())]

def fast_sleep(seconds):
    # Preserve >10 ms between PRESENT fence=1 and publication attempt start
    # without incurring 8 s wall-clock sleep in unit tests.
    orig_sleep(0.02 if seconds == 4 else min(seconds, 0.02))

def delayed_event(*args, **kwargs):
    if args == ("ack", "seen"):
        # Runs strictly after (DRIVE / "seen").touch() succeeded.
        if not (drive / "seen").is_file():
            raise AssertionError("seen must already exist before delayed log")
        deadline = time.monotonic() + 10.0
        while not rt_phase2_logged.exists() and time.monotonic() < deadline:
            orig_sleep(0.01)
        if not rt_phase2_logged.exists():
            raise TimeoutError("separate reader did not log phase 2 during delay")
        orig_sleep(0.05)
    orig_event(*args, **kwargs)

seat_swap.sample = fake_sample
seat_swap.Composition.capture = fake_capture
seat_swap.time.sleep = fast_sleep
seat_swap.event = delayed_event
seat_swap.seat()
"""
    )

    launcher = tmp / "launch_runner.py"
    launcher.write_text(
        """
import os, sys
from pathlib import Path

sys.path.insert(0, os.environ["TEST_CODE"])
import seat_swap

home = Path(os.environ["TEST_HOME"])
seat_swap.HOME = home
seat_swap.DRIVE = Path(os.environ["TEST_DRIVE"])
rc = seat_swap.launch(
    ["true"],
    [sys.executable, "-Bu", os.environ["TEST_RT_RUNNER"]],
    [sys.executable, "-Bu", os.environ["TEST_SEAT_RUNNER"]],
    home,
)
seat_swap.event("APP-RETURN", rc)
raise SystemExit(rc)
"""
    )

    env = os.environ.copy()
    env.update(
        {
            "TEST_CODE": str(code_dir),
            "TEST_HOME": str(home),
            "TEST_DRIVE": str(drive),
            "TEST_TOOL": str(tool),
            "TEST_PE": str(pe_script),
            "TEST_PE_PID": str(tmp / "pe.pid"),
            "TEST_RT_PHASE2_LOGGED": str(tmp / "rt_phase2.logged"),
            "TEST_RT_RUNNER": str(rt_script),
            "TEST_SEAT_RUNNER": str(seat_script),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
    )
    proc = subprocess.run(
        [sys.executable, "-Bu", str(launcher)],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=25,
        check=False,
    )
    return proc.returncode, proc.stdout.decode(), drive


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

    def test_delayed_ack_logging_preserves_reported_order(self) -> None:
        reported, receipts = _load_evidence()
        with tempfile.TemporaryDirectory() as tmp:
            rc, transcript, drive = _run_delayed_exchange(
                Path(__file__).resolve().parent, Path(tmp)
            )
            self.assertEqual(rc, 0, transcript)
            for marker in (
                "SEAT-PIXELS-PASS",
                "SWAP12-CHILD-EXITED",
                "WRAPPER-EXIT 0",
                "INNER-COMPLETED True",
                "APP-RETURN 0",
            ):
                self.assertIn(marker, transcript)

            lines = transcript.splitlines()
            rt2_idx = next(
                i
                for i, line in enumerate(lines)
                if " runtime PRESENT fence=2 wrong=0 adapter=llvmpipe" in line
            )
            ack_seen_idx = next(
                i for i, line in enumerate(lines) if line.endswith(" ack seen")
            )
            # Delay placed runtime PRESENT fence=2 earlier in the raw byte stream,
            # while the saved publication-attempt timestamp keeps strict order valid.
            self.assertLess(rt2_idx, ack_seen_idx)
            self.assertRegex(lines[ack_seen_idx], r"^\d+\.\d{1,3} ack seen$")
            ack_checked = next(line for line in lines if line.endswith(" ack checked"))
            self.assertRegex(ack_checked, r"^\d+\.\d{1,3} ack checked$")
            rt2_ts = float(lines[rt2_idx].split()[0])
            ack_seen_ts = float(lines[ack_seen_idx].split()[0])
            self.assertLessEqual(ack_seen_ts, rt2_ts)

            self.assertEqual(reported(transcript), "llvmpipe")
            with redirect_stderr(io.StringIO()):
                receipts(drive, "llvmpipe")

    def test_failed_touch_and_unavailable_logging(self) -> None:
        reported, _ = _load_evidence()
        # 1. Failed touch must omit ack logging so strict parsing fails closed.
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            drive = home / "drive_c"
            drive.mkdir()
            run = begin_exchange(drive)
            (drive / "first.present").write_bytes(receipt(run, 1))
            (drive / "first.xid").write_bytes(b"42")
            (drive / "first").touch()
            log = io.StringIO()
            drive.chmod(0o500)
            try:
                with (
                    redirect_stderr(log),
                    patch.object(seat_swap, "HOME", home),
                    patch.object(seat_swap, "DRIVE", drive),
                    patch.object(
                        seat_swap,
                        "sample",
                        side_effect=lambda _m, _t: b"42 1\n" + expected(0),
                    ),
                    patch.object(
                        seat_swap.Composition,
                        "capture",
                        side_effect=lambda _end: expected(0),
                    ),
                    patch.object(seat_swap.time, "sleep"),
                    self.assertRaises(PermissionError),
                ):
                    seat_swap.seat()
            finally:
                drive.chmod(0o700)
            self.assertFalse((drive / "seen").exists())
            self.assertNotIn(" ack seen", log.getvalue())
            with self.assertRaisesRegex(ValueError, "missing acknowledgment"):
                reported(log.getvalue())

        class BrokenStderr(io.StringIO):
            def __init__(self, target: str) -> None:
                super().__init__()
                self.target = target

            def write(self, s: str) -> int:
                if self.target in s:
                    raise BrokenPipeError("stderr unavailable")
                return super().write(s)

        # 2. Unavailable logging still releases reached seat phases unconditionally.
        for fail_on in ("seat phase first", "ack seen"):
            with self.subTest(fail_on=fail_on), tempfile.TemporaryDirectory() as tmp:
                home = Path(tmp)
                drive = home / "drive_c"
                drive.mkdir()
                run = begin_exchange(drive)
                (drive / "first.present").write_bytes(receipt(run, 1))
                (drive / "first.xid").write_bytes(b"42")
                (drive / "first").touch()

                broken = BrokenStderr(fail_on)
                with (
                    redirect_stderr(broken),
                    patch.object(seat_swap, "HOME", home),
                    patch.object(seat_swap, "DRIVE", drive),
                    patch.object(
                        seat_swap,
                        "sample",
                        side_effect=lambda _m, _t: b"42 1\n" + expected(0),
                    ),
                    patch.object(
                        seat_swap.Composition,
                        "capture",
                        side_effect=lambda _end: expected(0),
                    ),
                    patch.object(seat_swap.time, "sleep"),
                    self.assertRaises(BrokenPipeError),
                ):
                    seat_swap.seat()
                self.assertTrue((drive / "seen").is_file())
                self.assertNotIn("SEAT-PIXELS-PASS", broken.getvalue())

        # 3. Unavailable logging in runtime() also releases a reached phase.
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            drive = home / "drive_c"
            tool = home / "tool"
            runtime_dir = home / "runtime"
            drive.mkdir()
            tool.mkdir()
            runtime_dir.mkdir()
            proton = tool / "proton"
            proton.write_text("#!/bin/sh\nexit 0\n")
            proton.chmod(0o755)

            orig_begin = seat_swap.begin_exchange

            def begin_with_first(d: Path) -> bytes:
                run = orig_begin(d)
                (d / "first").touch()
                return run

            class BrokenReady(io.StringIO):
                def write(self, s: str) -> int:
                    if " ready first" in s:
                        raise BrokenPipeError("stderr unavailable")
                    return super().write(s)

            old_cwd = os.getcwd()
            os.chdir(runtime_dir)
            try:
                with (
                    redirect_stderr(BrokenReady()),
                    patch.object(seat_swap, "HOME", home),
                    patch.object(seat_swap, "DRIVE", drive),
                    patch.object(seat_swap, "begin_exchange", begin_with_first),
                    self.assertRaises(BrokenPipeError),
                ):
                    seat_swap.runtime(tool, "swap12.exe")
            finally:
                os.chdir(old_cwd)
            self.assertTrue((drive / "seen").is_file())

    def test_strict_reported_ordering_and_receipt_failures(self) -> None:
        reported, receipts = _load_evidence()
        good = (
            "10.0 runtime PRESENT fence=1 wrong=0 adapter=llvmpipe\n"
            "10.1 seat PRESENT fence=1 wrong=0 adapter=llvmpipe\n"
            "14.0 ack seen\n"
            "14.0 runtime PRESENT fence=2 wrong=0 adapter=llvmpipe\n"
            "14.1 seat PRESENT fence=2 wrong=0 adapter=llvmpipe\n"
            "18.0 ack checked"
        )
        self.assertEqual(reported(good), "llvmpipe")

        for label, bad, expected_error in (
            (
                "missing seen",
                good.replace("14.0 ack seen\n", ""),
                "missing acknowledgment",
            ),
            (
                "missing checked",
                good.replace("\n18.0 ack checked", ""),
                "missing acknowledgment",
            ),
            ("duplicate seen", good + "\n14.0 ack seen", "missing acknowledgment"),
            (
                "delayed ack after phase 2 reader",
                good.replace("14.0 ack seen", "14.001 ack seen"),
                "reader order",
            ),
            (
                "phase 1 reader at ack seen",
                good.replace("10.1 seat PRESENT", "14.0 seat PRESENT"),
                "reader order",
            ),
            (
                "phase 2 reader at ack checked",
                good.replace("14.1 seat PRESENT", "18.0 seat PRESENT"),
                "reader order",
            ),
            (
                "adapter changed",
                good.replace(
                    "14.1 seat PRESENT fence=2 wrong=0 adapter=llvmpipe",
                    "14.1 seat PRESENT fence=2 wrong=0 adapter=lavapipe",
                ),
                "adapter changed",
            ),
        ):
            with (
                self.subTest(case=label),
                self.assertRaisesRegex(ValueError, expected_error),
            ):
                reported(bad)

        with tempfile.TemporaryDirectory() as tmp:
            drive = Path(tmp)
            run = begin_exchange(drive)
            first = drive / "first.present"
            second = drive / "second.present"
            seen = drive / "seen"
            checked = drive / "checked"
            first.write_bytes(receipt(run, 1))
            second.write_bytes(receipt(run, 2))
            seen.touch()
            checked.touch()
            with redirect_stderr(io.StringIO()):
                receipts(drive, "llvmpipe")

                seen.write_bytes(b"x")
                with self.assertRaisesRegex(ValueError, "acknowledgment"):
                    receipts(drive, "llvmpipe")
                seen.write_bytes(b"")

                checked.unlink()
                with self.assertRaises(FileNotFoundError):
                    receipts(drive, "llvmpipe")
                checked.touch()

                second.write_bytes(receipt(run, 2).replace(b"wrong=0", b"wrong=1"))
                with self.assertRaises(ValueError):
                    receipts(drive, "llvmpipe")

                second.write_bytes(receipt(run, 2).replace(b"llvmpipe", b"lavapipe"))
                with self.assertRaises(ValueError):
                    receipts(drive, "llvmpipe")

                second.unlink()
                os.link(first, second)
                with self.assertRaises(ValueError):
                    receipts(drive, "llvmpipe")
                second.unlink()

                second.symlink_to(first)
                with self.assertRaises(OSError):
                    receipts(drive, "llvmpipe")
                second.unlink()

                second.write_bytes(receipt(run, 2))
                with self.assertRaises(ValueError):
                    receipts(drive, "lavapipe")

    def test_installed_sources_export_and_delayed_ack(self) -> None:
        reported, receipts = _load_evidence()
        proton_dir = Path(__file__).resolve().parent
        sources = proton_dir / "installed/sources.py"
        historical = "9be05e89db5953fbd941f7eb9257db3cf292fceb"

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            exported = root / "deps"
            subprocess.run(
                [sys.executable, "-B", str(sources), str(exported)],
                check=True,
                timeout=30,
            )

            # Exported logging scripts match the fixed canonical files byte-for-byte.
            for name in ("seat_swap.py", "seat_pixels.py", "d3d12.py"):
                self.assertEqual(
                    (exported / name).read_bytes(),
                    (proton_dir / name).read_bytes(),
                    name,
                )

            # Historical 9be05e89 pins remain intact for unrelated files.
            for rel, dest_name in (
                ("bringup/steam-play/proton/seat_identity.py", "seat_identity.py"),
                ("bringup/steam-play/proton/seat_swap.sh", "seat_swap.sh"),
                ("bringup/steam-play/proton/swap12.c", "swap12.c"),
                ("bringup/root-status/client.py", "client.py"),
            ):
                expected_bytes = subprocess.check_output(
                    ["git", "show", f"{historical}:{rel}"],
                    cwd=proton_dir,
                    timeout=15,
                )
                self.assertEqual(
                    (exported / dest_name).read_bytes(), expected_bytes, dest_name
                )

            # Run the delayed-ack scenario directly against the real exported scripts.
            rc, transcript, drive = _run_delayed_exchange(exported, root / "run")
            self.assertEqual(rc, 0, transcript)
            lines = transcript.splitlines()
            rt2_idx = next(
                i
                for i, line in enumerate(lines)
                if " runtime PRESENT fence=2 wrong=0 adapter=llvmpipe" in line
            )
            ack_seen_idx = next(
                i for i, line in enumerate(lines) if line.endswith(" ack seen")
            )
            self.assertLess(rt2_idx, ack_seen_idx)
            self.assertEqual(reported(transcript), "llvmpipe")
            with redirect_stderr(io.StringIO()):
                receipts(drive, "llvmpipe")

            # Verify one-write behavior on the real exported seat_pixels and d3d12.
            probe = """
import io, sys
sys.path.insert(0, sys.argv[1])
import d3d12
import seat_pixels

chunks = []
class SpyRaw(io.RawIOBase):
    def writable(self):
        return True
    def write(self, b):
        chunks.append(bytes(b))
        return len(b)

sys.stderr = io.TextIOWrapper(SpyRaw(), encoding="utf-8", write_through=True)
sys.stdout = io.TextIOWrapper(SpyRaw(), encoding="utf-8", write_through=True)
seat_pixels.event("ack", "seen", timestamp=42.5)
d3d12._emit("PACKAGED-VKD3D-PROTON")
assert chunks == [b"42.5 ack seen\\n", b"PACKAGED-VKD3D-PROTON\\n"], chunks
"""
            subprocess.run(
                [sys.executable, "-Bu", "-c", probe, str(exported)],
                check=True,
                timeout=15,
            )
