# SPDX-License-Identifier: MIT
"""Generated backup plan, fake sysfs, PTY, and an inert launch callback."""

from contextlib import ExitStack
from dataclasses import replace
import fcntl
from hashlib import sha256
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
from unittest.mock import Mock, patch

import backup_supervisor as supervisor
import preserve
import receive
import test_backup


def _receiver() -> None:
    """Run the real receive CLI with only fixture hardware and size substituted."""
    import backup
    import backup_receive
    import pack
    import root_acm

    root, node, case = sys.argv[1:4]
    send = backup_receive.send

    def fail_dot(fd: int, data: bytes, end: float) -> None:
        if data == b".":
            raise BrokenPipeError
        send(fd, data, end)

    with ExitStack() as stack:
        stack.enter_context(patch.object(root_acm, "_SYS", Path(root)))
        stack.enter_context(patch.object(root_acm, "_node", return_value=Path(node)))
        stack.enter_context(patch.object(preserve, "CAPACITY", len(test_backup.DATA)))
        stack.enter_context(patch.object(pack, "verify_static_aarch64_elf"))
        if case == "dot":
            stack.enter_context(patch.object(backup_receive, "send", fail_dot))
        if case == "observation":
            stack.enter_context(patch.object(backup, "publish", side_effect=OSError))
        if case == "timeout":
            stack.enter_context(patch.object(backup_receive, "IDLE", 1))
        sys.exit(backup.main(sys.argv[4:]))


class Supervision(test_backup.test_root_acm.RootAcmFixture):
    def setUp(self) -> None:
        super().setUp()
        fixture = test_backup.BackupCLI("test_transition_and_paced_capture")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        args = fixture.packaged()
        self.link.unlink()
        (self.device / "devnum").write_text("27\n")
        separate = os.environ.get("FRICO_TEST_OUTPUT_PARENT")
        parent = Path(self.enterContext(tempfile.TemporaryDirectory(dir=separate)))
        mount = next(path for path in parent.parents if path.is_mount())
        if separate:
            self.assertNotEqual(parent.stat().st_dev, fixture.root.stat().st_dev)
        evidence = self.root / "evidence"
        evidence.mkdir(mode=0o700)
        self.plan = supervisor.Plan(
            fixture.capture,
            fixture.images,
            fixture.root / "init",
            sha256(fixture.binary).hexdigest(),
            args[args.index("--installed-sha256") + 1],
            sha256(test_backup.GEOMETRY).hexdigest(),
            args[args.index("--boot-sha256") + 1],
            args[args.index("--port") + 1],
            mount,
            parent.stat().st_dev,
            parent / "new",
            evidence,
        )
        self.data = test_backup.protected(
            fixture.capture,
            test_backup.observation((fixture.capture / "backup.plan").read_bytes()),
            b"complete",
        )
        self.calls = 0
        self.case = ""
        self.child: subprocess.Popen[bytes] | None = None

    def launch(self, process: subprocess.Popen[bytes]) -> supervisor.Launch:
        self.calls += 1
        self.child = process
        self.assertTrue((self.plan.root / "attempted").is_file())
        self.assertIsNone(process.poll())
        if self.case == "interrupt":
            raise KeyboardInterrupt
        if self.case == "refuse":
            return "refused"
        if self.case == "before":
            raise supervisor.NotDispatched
        self.link.symlink_to(self.device)
        self.assertEqual(self.read(17), b"FRICO_CAPTURE_V1\n")
        if self.case == "disconnect":
            self.master_file.close()
            return "accepted"
        if self.case == "timeout":
            return "accepted"
        for start in range(0, len(self.data), receive.WINDOW):
            if start:
                self.assertEqual(self.read(1), b"\x06")
            chunk = self.data[start : start + receive.WINDOW]
            while chunk:
                chunk = chunk[os.write(self.master, chunk) :]
        if self.case != "dot":
            self.assertEqual(self.read(1), b".")
        if self.case == "tamper":
            (self.plan.images / "boot.img").write_bytes(b"B" * 8192)
        if self.case == "collision":
            with (self.plan.evidence / "manifest.sha256").open("xb") as f:
                f.write(b"partial")
        if self.case == "lost":
            raise OSError("lost launch receipt")
        return "uncertain" if self.case == "uncertain" else "accepted"

    def attempt(self, case: str) -> supervisor.Outcome:
        self.case = case
        args = self.plan.command()
        self.assertEqual(args[4], "receive")
        self.assertEqual(
            args[-3:], ["--output", str(self.plan.output), "--publish-observation"]
        )
        command = [
            sys.executable,
            "-Bu",
            "-c",
            "from test_backup_supervisor import _receiver; _receiver()",
            str(self.root),
            str(self.node),
            case,
            *args[4:],
        ]
        with patch.object(supervisor.Plan, "command", return_value=command):
            return supervisor.supervise(
                self.plan,
                unchanged=Mock(side_effect=[True, case != "replace"]),
                launch=self.launch,
                ready_by=time.monotonic() + 30,
            )

    def test_split(self) -> None:
        result = self.attempt("ok")
        self.assertEqual(result, supervisor.Outcome("accepted", 0, True, True, True))
        self.assertEqual(self.calls, 1)
        saved = self.plan.output / "preserved"
        self.assertEqual((saved / "userdata.img").read_bytes(), test_backup.DATA)
        pin = self.plan.evidence / "manifest.sha256"
        self.assertEqual(
            pin.read_text().strip(),
            sha256((saved / "manifest.json").read_bytes()).hexdigest(),
        )
        self.assertEqual(pin.stat().st_mode & 0o777, 0o400)
        self.assertNotEqual(self.plan.evidence, self.plan.output)
        self.assertTrue((self.plan.output / "observation/capture.bin").is_file())

    def test_refusal(self) -> None:
        outcome = self.attempt("refuse")
        self.assertEqual(outcome.launch, "refused")
        self.assertFalse(outcome.five_verified)
        self.assert_spent()

    def assert_spent(self) -> None:
        self.assertTrue((self.plan.root / "attempted").is_file())
        if self.child:
            self.assertIsNotNone(self.child.poll())
        with self.assertRaises(FileExistsError):
            replace(self.plan, output=self.plan.output.with_name("other")).check()

    def test_interrupted(self) -> None:
        with self.assertRaises(KeyboardInterrupt):
            self.attempt("interrupt")
        self.assert_spent()

    def test_replaced(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "changed handoff"):
            self.attempt("replace")
        self.assertEqual(self.calls, 0)
        self.assert_spent()

    def test_uncertain(self) -> None:
        self.assertEqual(
            self.attempt("uncertain"),
            supervisor.Outcome("uncertain", 0, True, True, True),
        )

    def test_lost_launch_receipt(self) -> None:
        self.assertEqual(
            self.attempt("lost"), supervisor.Outcome("uncertain", 0, True, True, True)
        )
        self.assertEqual(self.calls, 1)

    def test_before_dispatch(self) -> None:
        with self.assertRaises(supervisor.NotDispatched):
            self.attempt("before")
        self.assert_spent()

    def event_failure(self, phase: bytes, case: str) -> supervisor.Outcome:
        sync = os.fsync

        def fail(fd: int) -> None:
            path = self.plan.evidence / "events"
            if (
                path.exists()
                and os.path.samestat(os.fstat(fd), path.stat())
                and phase in path.read_bytes().splitlines()[-1]
            ):
                raise OSError("event sync failed")
            sync(fd)

        with patch.object(os, "fsync", fail):
            result = self.attempt(case)
        self.assertEqual(self.calls, 1)
        self.assertTrue((self.plan.evidence / "manifest.sha256").exists())
        return result

    def test_launch_log_failure(self) -> None:
        self.assertEqual(
            self.event_failure(b"launch ", "ok"),
            supervisor.Outcome("accepted", 0, True, True, True, True),
        )

    def test_receiver_log_failure(self) -> None:
        self.assertEqual(
            self.event_failure(b"receiver ", "observation"),
            supervisor.Outcome("accepted", 2, True, False, True, True),
        )

    def test_pin_collision(self) -> None:
        self.assertEqual(
            self.attempt("collision"),
            supervisor.Outcome("accepted", 0, True, True, True, pin_error=True),
        )
        self.assertEqual(
            (self.plan.evidence / "manifest.sha256").read_bytes(), b"partial"
        )
        self.assert_spent()

    def test_pin_file_sync(self) -> None:
        sync = os.fsync

        def fail(fd: int) -> None:
            pin = self.plan.evidence / "manifest.sha256"
            if pin.exists() and os.path.samestat(pin.stat(), os.fstat(fd)):
                raise OSError("pin file sync")
            sync(fd)

        with patch.object(os, "fsync", fail):
            self.assertEqual(
                self.attempt("ok"),
                supervisor.Outcome("accepted", 0, True, True, True, pin_error=True),
            )
        self.assert_spent()

    def test_pin_directory_sync(self) -> None:
        with patch.object(preserve, "_sync", side_effect=OSError("pin directory sync")):
            self.assertEqual(
                self.attempt("observation"),
                supervisor.Outcome("accepted", 2, True, False, True, pin_error=True),
            )
        self.assertIn(
            "pin retention unconfirmed", (self.plan.evidence / "events").read_text()
        )
        self.assert_spent()

    def test_supervisor_signals(self) -> None:
        # This real receiver double signals only its parent and stays alive.
        # After dispatch it blocks publication immediately after emitting the pin.
        lock = self.root / "operator.lock"
        lock.touch()
        for sig in (signal.SIGTERM, signal.SIGHUP):
            for after in (False, True):
                with self.subTest(sig=sig, after=after):
                    self.signal_case(sig, after, lock)

    def signal_case(self, sig: int, after: bool, lock: Path) -> None:
        label = f"{sig}-{after}"
        p = replace(
            self.plan,
            output=self.plan.output.with_name(label),
            evidence=self.root / label,
        )
        p.evidence.mkdir(mode=0o700)
        # Each signal consumes a distinct generated kit.
        kit = self.root / ("kit" + label)
        kit.mkdir(mode=0o700)
        p = replace(p, root=kit)
        marker = kit / "attempted"
        script = """import os,signal,sys
from pathlib import Path
Path(sys.argv[1]).touch(exist_ok=False)
if int(sys.argv[2]):
    signal.pthread_sigmask(signal.SIG_BLOCK,{signal.SIGUSR1})
    print("Waiting for dedicated backup transition",flush=True)
    signal.sigwait({signal.SIGUSR1})
    print("Verified local backup; retain manifest SHA-256 privately: "+"a"*64,flush=True)
else:
    os.kill(os.getppid(),int(sys.argv[3]))
signal.pause()
"""
        command = [
            sys.executable,
            "-Bu",
            "-c",
            script,
            str(marker),
            str(int(after)),
            str(sig),
        ]
        launched = []

        def dispatch(proc: subprocess.Popen[bytes]) -> supervisor.Launch:
            launched.append(proc.pid)
            proc.send_signal(signal.SIGUSR1)
            return "accepted"

        sync = preserve._sync
        synced: list[Path] = []

        def interrupt(path: Path) -> None:
            os.kill(os.getpid(), sig)
            sync(path)
            synced.append(path)

        stop = supervisor._stop
        reaped = []

        def check_reap(proc: subprocess.Popen[bytes]) -> None:
            stop(proc)
            with self.assertRaises(ChildProcessError):
                os.waitpid(proc.pid, os.WNOHANG)
            with (
                lock.open("rb") as other,
                self.assertRaises(BlockingIOError),
            ):
                fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
            reaped.append(proc.pid)

        with (
            lock.open("rb") as held,
            patch.object(supervisor.Plan, "command", return_value=command),
            patch.object(preserve, "_sync", interrupt),
            patch.object(supervisor, "_stop", check_reap),
            self.assertRaises(KeyboardInterrupt),
        ):
            fcntl.flock(held, fcntl.LOCK_EX)
            supervisor.supervise(
                p,
                unchanged=lambda: True,
                launch=dispatch,
                ready_by=time.monotonic() + 10,
            )
        self.assertEqual(len(reaped), 1)
        self.assertEqual(len(launched), int(after))
        self.assertEqual(synced, [p.evidence] if after else [])
        self.assertTrue(marker.exists())
        if after:
            self.assertEqual(
                (p.evidence / "manifest.sha256").read_bytes(),
                b"a" * 64 + b"\n",
            )
            self.assertNotIn("five verified", (p.evidence / "events").read_text())
        with lock.open("rb") as released:
            fcntl.flock(released, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_exit_two_receipt(self) -> None:
        self.assertEqual(
            self.attempt("dot"), supervisor.Outcome("accepted", 2, False, True, True)
        )

    def test_exit_two_observation(self) -> None:
        self.assertEqual(
            self.attempt("observation"),
            supervisor.Outcome("accepted", 2, True, False, True),
        )

    def test_independent_failure(self) -> None:
        self.assertEqual(
            self.attempt("tamper"), supervisor.Outcome("accepted", 0, True, True, False)
        )
        self.assertTrue((self.plan.evidence / "manifest.sha256").exists())

    def test_disconnect(self) -> None:
        self.assertEqual(
            self.attempt("disconnect"),
            supervisor.Outcome("accepted", 1, None, False, False),
        )
        self.assert_spent()

    def test_timeout(self) -> None:
        self.assertEqual(
            self.attempt("timeout"),
            supervisor.Outcome("accepted", 1, None, False, False),
        )
        self.assert_spent()

    def test_wrong_or_late(self) -> None:
        for i, script in enumerate(
            (
                "print('Waiting for dedicated measurement transition')",
                "import time; time.sleep(2); print('Waiting for dedicated backup transition')",
            )
        ):
            plan = replace(
                self.plan,
                output=self.plan.output.with_name(str(i)),
                evidence=self.root / f"events{i}",
            )
            plan.evidence.mkdir(mode=0o700)
            with (
                patch.object(
                    supervisor.Plan,
                    "command",
                    return_value=[sys.executable, "-uc", script],
                ),
                self.assertRaises((TimeoutError, RuntimeError)),
            ):
                supervisor.supervise(
                    plan,
                    unchanged=lambda: True,
                    launch=self.launch,
                    ready_by=time.monotonic() + 0.5,
                )
        self.assertEqual(self.calls, 0)

    def test_preflight(self) -> None:
        p = self.plan
        for other in (
            replace(p, device=p.device + 1),
            replace(p, images=p.root),
            replace(p, output=p.images / "out"),
            replace(p, output=p.output.parent),
        ):
            with self.assertRaises((ValueError, FileExistsError)):
                other.check()
        with patch.object(preserve, "MARGIN", 1 << 62), self.assertRaises(OSError):
            p.check()
        p.output.parent.chmod(0o755)
        with self.assertRaises(ValueError):
            p.check()
        p.output.parent.chmod(0o700)
        self.plan = replace(p, geometry_sha256="0" * 64)
        with self.assertRaises(RuntimeError):
            self.attempt("bad-reference")
        self.assertFalse((p.root / "attempted").exists())
        self.assertEqual(self.calls, 0)
