#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Small host controls. Optional inputs: private stock root and board registry."""

import argparse
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from configparser import ConfigParser
import errno
import hashlib
import os
from pathlib import Path
import select
import shlex
import shutil
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
from threading import Event
import unittest
from unittest.mock import DEFAULT, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import repair
import stage

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--profile", choices=stage.PROFILES, default=stage.DEFAULT)
parser.add_argument("base", type=Path, nargs="?")
parser.add_argument("pico", type=Path, nargs="?")
args = parser.parse_args()
PROFILE: str = args.profile
BASE: Path | None = args.base
PICO: Path | None = args.pico
if PROFILE != stage.DEFAULT and BASE is None:
    parser.error("supply the unpacked Frame root to check the selected profile")


def executable(path: Path, body: str = "exit 0") -> Path:
    path.write_text("#!/bin/sh\n" + body + "\n")
    path.chmod(0o755)
    return path


class GraphicalLogin:
    """Model only the job boundaries observed in tests/ordering.py, no manager."""

    def __init__(self, install: repair.Installation) -> None:
        self.install = install
        self.login = ConfigParser(interpolation=None)
        self.early = ConfigParser(interpolation=None)
        for config, role in ((self.login, "login"), (self.early, "pending")):
            config.read(Path(stage.__file__).with_name(f"frico-steam-{role}.service"))
        self.parent = install.home / self.login["Service"]["RuntimeDirectory"]
        self.grant = install.home / self.early["Service"]["RuntimeDirectory"]
        self.attempts = 0
        self.queued = False

    def expand(self, value: str) -> str:
        return value.replace("%t", str(self.install.home)).replace(
            "%h", str(self.install.home)
        )

    def queue(self) -> None:
        # Gamescope is PartOf VR; its bound target wants early preparation.
        # Neither restart path restarts the graphical target or Steam.
        if not self.parent.exists():
            self.parent.mkdir()
            command = self.login["Service"]["ExecStart"]
            subprocess.run(
                [self.expand(arg) for arg in shlex.split(command)], check=True
            )
        self.queued = True

    def dispatch(self, *, before_exec: bool = False) -> None:
        if not self.queued:
            raise AssertionError("no early job")
        self.queued = False
        condition = self.early["Unit"]["ConditionPathIsDirectory"]
        if not Path(self.expand(condition)).is_dir():
            return
        self.attempts += 1
        try:
            if before_exec:
                raise OSError(errno.ENOEXEC, "generated startup failure")
            self.install.prepare()
        finally:
            # Default RuntimeDirectoryPreserve=no, including failed startup.
            self.grant.rmdir()

    def logout(self) -> None:
        shutil.rmtree(self.parent)


class Controls(unittest.TestCase):
    def setUp(self) -> None:
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = home = Path(tmp.name)
        self.install = repair.Installation(home, home)
        # Limit process discovery to our fixture. PID registrations still read
        # the real test child's start time across exec.
        glob = Path.glob

        def isolated(path: Path, pattern: str) -> Iterator[Path]:
            return glob(home / "proc" if path == Path("/proc") else path, pattern)

        discovery = patch.object(Path, "glob", isolated)
        discovery.start()
        self.addCleanup(discovery.stop)
        src = home / "archive"
        binaries = src / "steamrtarm64"
        binaries.mkdir(parents=True)
        executable(binaries / "steam")
        executable(binaries / "steamwebhelper")
        (binaries / "alias").symlink_to("../RUNSTEAM.sh")
        executable(src / "RUNSTEAM.sh")
        archive = home / "client.tar.zst"
        subprocess.run(["tar", "--zstd", "-cf", archive, "-C", src, "."], check=True)
        dirs = home / "dirs"
        dirs.write_text("./\n./steamrtarm64/\n")
        overrides = patch.multiple(
            repair,
            ARCHIVE=archive,
            DIRS=dirs,
            RUN=src / "RUNSTEAM.sh",
            VR=str(executable(home / "steamvr", 'test "$1" = setpathdefault')),
        )
        overrides.start()
        self.addCleanup(overrides.stop)

    def test_early_contract(self) -> None:
        session = GraphicalLogin(self.install)
        login, early = session.login, session.early
        for edge in ("Requisite", "After", "PartOf"):
            self.assertEqual(login["Unit"][edge], "graphical-session.target")
        self.assertEqual(login["Service"]["RemainAfterExit"], "yes")
        self.assertEqual(early["Unit"]["Wants"], "frico-steam-login.service")
        self.assertEqual(
            early["Unit"]["After"].split(),
            ["gamescope-session.service", "frico-steam-login.service"],
        )
        self.assertEqual(
            early["Unit"]["Before"].split(), ["steamvr.service", "steam.service"]
        )
        self.assertNotIn("PartOf", early["Unit"])
        service = early["Service"]
        self.assertEqual(service["Type"], "oneshot")
        self.assertEqual(service["TimeoutStartSec"], "90s")
        self.assertEqual(service["TimeoutStopSec"], "20s")
        self.assertNotIn("ExecStartPre", service)
        self.assertNotIn("RuntimeDirectoryPreserve", service)
        self.assertEqual(service["ExecStart"], stage.HELPER + " prepare")
        self.assertEqual(session.grant, session.parent / "armed")
        packaged = (
            "ExecStartPre=steam-health-check --track-started\n"
            "ExecStartPre=/usr/bin/cp -u RUNSTEAM.sh .\nExecStart=selector\n"
        )
        self.assertEqual(
            stage.adapt(stage.UNIT, packaged).splitlines(),
            [
                "ExecStartPre=steam-health-check --track-started",
                f"ExecStartPre={stage.HELPER} prepare",
                f"ExecStart={stage.HELPER} launch selector",
            ],
        )

    def test_failed_start_and_partial_extraction(self) -> None:
        i = self.install
        session = GraphicalLogin(i)
        i.request()
        # Negative control: an exec failure before the old rm leaves the
        # path condition true, admitting the same pending request again.
        old = self.home / "old-armed"
        old.touch()
        with self.assertRaises(FileNotFoundError):
            subprocess.run([self.home / "missing-rm", old], check=True)
        self.assertTrue(old.exists() and i.pending.exists())
        session.queue()
        with self.assertRaises(OSError) as failure:
            session.dispatch(before_exec=True)
        self.assertEqual(failure.exception.errno, errno.ENOEXEC)
        session.queue()
        session.dispatch()
        self.assertEqual(session.attempts, 1)
        self.assertTrue(i.pending.exists())
        self.assertFalse(i.root.exists())
        session.logout()

        # GNU tar writes a prefix of the generated member before unexpected EOF.
        broken = self.home / "partial.tar"
        info = tarfile.TarInfo("steamrtarm64/steam")
        info.size = 8192
        broken.write_bytes(info.tobuf() + b"x" * 1024)
        session.queue()
        with (
            patch.object(repair, "ARCHIVE", broken),
            self.assertRaises(subprocess.CalledProcessError),
        ):
            session.dispatch()
        partial = i.root / info.name
        evidence = partial.read_bytes()
        self.assertTrue(evidence.startswith(b"x"))
        self.assertLess(len(evidence), info.size)
        for event in ("automatic VR restart", "manual VR restart"):
            with self.subTest(event=event):
                session.queue()
                session.dispatch()
                self.assertEqual(session.attempts, 2)
                self.assertTrue(i.pending.exists())
                self.assertFalse(i.sentinel.exists())
                self.assertEqual(partial.read_bytes(), evidence)
                with self.assertRaisesRegex(ValueError, "repair required"):
                    i.launch(["/never"], False)
        session.queue()  # VR stop with a restart queued, login still active.
        session.dispatch()
        self.assertEqual(session.attempts, 2)
        self.assertEqual(partial.read_bytes(), evidence)
        self.assertTrue(i.pending.exists() and not i.sentinel.exists())
        # Mandatory preparation is independent of the optional login grant.
        i.prepare()
        self.assertFalse(i.needed())
        self.assertNotEqual(partial.read_bytes(), evidence)
        session.logout()

    def test_healthy_skip_queued_stop_and_new_login(self) -> None:
        i = self.install
        i.prepare()
        session = GraphicalLogin(i)
        session.queue()
        session.dispatch()
        i.request()
        session.queue()
        session.dispatch()
        self.assertEqual(session.attempts, 0)
        self.assertTrue(i.pending.exists())
        session.logout()
        session.queue()
        session.dispatch()
        self.assertEqual(session.attempts, 1)
        self.assertFalse(i.needed())
        i.request()
        session.queue()
        session.dispatch()
        self.assertTrue(i.pending.exists())
        session.queue()  # Gamescope restart held before early dispatch.
        session.logout()
        session.dispatch()  # Even if the queued job survives the stop.
        self.assertEqual(session.attempts, 1)
        self.assertTrue(i.pending.exists() and i.sentinel.exists())
        session.queue()
        session.dispatch()
        self.assertEqual(session.attempts, 2)
        self.assertFalse(i.needed())
        session.logout()

    def test_replay(self) -> None:
        i = self.install
        registry = self.home / ".steam/registry.vdf"
        registry.parent.mkdir()
        registry.write_text("private")
        link = registry.parent / "steam"
        link.symlink_to(i.root)
        i.prepare()
        canary = i.root / "userdata"
        canary.write_text("keep")
        client = i.root / "steamrtarm64/steam"
        client.write_text("updated")
        i.prepare()
        self.assertEqual(client.read_text(), "updated")
        i.request()
        i.request()
        with (
            patch.object(repair, "ARCHIVE", self.home / "missing"),
            self.assertRaises(subprocess.CalledProcessError),
        ):
            i.prepare()
        self.assertTrue(i.pending.exists())
        self.assertFalse(i.sentinel.exists())
        for desktop in (True, False):
            with self.assertRaises(ValueError):
                i.launch(["/never"], desktop)
        client.unlink()
        client.symlink_to(canary)
        i.prepare()
        self.assertFalse(i.needed())
        self.assertFalse(client.is_symlink())
        self.assertTrue((client.parent / "alias").is_file())
        self.assertEqual(canary.read_text(), "keep")
        self.assertEqual(registry.read_text(), "private")
        self.assertEqual(link.readlink(), i.root)

    def test_redirect_and_reset_failure(self) -> None:
        i = self.install
        i.root.mkdir()
        redirect = i.root / "steamrtarm64"
        redirect.symlink_to(self.home)
        with self.assertRaises(ValueError):
            i.prepare()
        redirect.unlink()
        with (
            patch.object(repair, "VR", "/usr/bin/false"),
            self.assertRaises(subprocess.CalledProcessError),
        ):
            i.prepare()
        self.assertFalse(i.sentinel.exists())
        self.assertTrue(i.pending.exists())

    def test_active_and_sideload(self) -> None:
        i = self.install
        proc = self.home / "proc/1"
        proc.mkdir(parents=True)
        (proc / "comm").write_text("steam\n")
        with self.assertRaisesRegex(ValueError, "still running"):
            i.prepare()
        (proc / "comm").write_text("other\n")
        i.prepare()
        read, write = os.pipe()
        pid = os.fork()
        if pid == 0:
            try:
                os.dup2(write, 1)
                i.launch(["/bin/sh", "-c", "echo ready; exec sleep 10"], True)
            finally:
                os._exit(2)
        os.close(write)
        try:
            self.assertTrue(select.select([read], [], [], 3)[0])
            self.assertEqual(os.read(read, 6), b"ready\n")
            i.request()
            with self.assertRaisesRegex(ValueError, "still running"):
                i.prepare()
            self.assertTrue(i.sentinel.exists())
        finally:
            os.close(read)
            os.kill(pid, 9)
            os.waitpid(pid, 0)
        i.devkit.mkdir()
        (i.devkit / "devkit-steam").touch()
        with patch.object(
            repair,
            "SELECT",
            str(executable(self.home / "select", f"echo {i.devkit}/steam")),
        ):
            i.prepare()
        self.assertTrue(i.pending.exists())
        (i.devkit / "devkit-steam").unlink()
        i.prepare()
        self.assertFalse(i.needed())

    def test_staging_refusal(self) -> None:
        with self.assertRaises(ValueError):
            stage.stage(self.home / "absent", self.home / "output")

    def test_release_selection(self) -> None:
        self.assertEqual(stage.DEFAULT, "0.3.0")
        original = stage.PROFILES["0.3.0"]
        newer = stage.PROFILES["0.5.11"]
        self.assertEqual(original.keys(), newer.keys())
        changed = {name for name in original if original[name] != newer[name]}
        self.assertEqual(
            changed,
            {
                stage.DECK + "steam-health-check",
                stage.DECK + "RUNSTEAM.sh",
                "usr/lib/systemd/user/steamvr.service",
                stage.ARCHIVE,
            },
        )
        output = self.home / "output"
        with self.assertRaisesRegex(ValueError, "unsupported"):
            stage.stage(self.home, output, profile="0.5.11", early_pending=True)
        # Reject the other release and each mixed set before reading the tar.
        root = self.home / "stock"
        for name in newer:
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"fixture")
        pin = hashlib.sha256(b"fixture").hexdigest()
        pins = dict.fromkeys(newer, pin)
        with (
            patch.dict(stage.PROFILES, {"0.5.11": pins}),
            patch("stage.subprocess.check_output") as tar,
        ):
            with self.assertRaisesRegex(ValueError, "unrecognized input"):
                stage.stage(root, output)
            for name in changed:
                with (
                    self.subTest(name=name),
                    patch.dict(pins, {name: original[name]}),
                    self.assertRaisesRegex(ValueError, "unrecognized input: " + name),
                ):
                    stage.stage(root, output, profile="0.5.11")
            tar.assert_not_called()
        self.assertFalse(output.exists())

    @unittest.skipUnless(BASE and PICO, "needs private stock root and board registry")
    def test_first_init(self) -> None:
        assert BASE and PICO
        name = stage.DECK + "steamvr_first_init.sh"
        source = (BASE / name).read_bytes()
        self.assertEqual(hashlib.sha256(source).hexdigest(), stage.PINS[name])
        template = PICO.read_bytes()
        self.assertEqual(
            hashlib.sha256(template).hexdigest(),
            "93975c1d0aadb1c988c8b85c15ec7b3df3e4319f232058ab12b1fe0409aab945",
        )
        home = self.home
        (home / "template").write_bytes(template)
        script = stage.adapt(name, source.decode())
        self.assertIn("cp --update=none /usr/share/pico4/openvrpaths.vrpath ", script)
        for original, local in (
            ("/sys/firmware/devicetree/base/chosen/u-boot,steamreset", "reset"),
            ("/tmp/steamreset_done", "done"),
            ("/usr/share/deckard/steam-health-check", "request"),
            ("/usr/share/pico4/openvrpaths.vrpath", "template"),
        ):
            self.assertIn(original, script)
            script = script.replace(original, f'"$HOME/{local}"')

        def run() -> int:
            return subprocess.run(
                ["/bin/bash"],
                input=script,
                text=True,
                cwd=home,
                env={"HOME": str(home), "PATH": "/usr/bin"},
                check=False,
            ).returncode

        registry = home / ".config/openvr/openvrpaths.vrpath"
        self.assertEqual(run(), 0)
        self.assertEqual(registry.read_bytes(), template)
        registry.write_text("existing")
        self.assertEqual(run(), 0)
        self.assertEqual(registry.read_text(), "existing")
        (home / "reset").touch()
        executable(home / "request", "exit 1")
        self.assertNotEqual(run(), 0)
        self.assertFalse((home / "done").exists())
        self.assertEqual(registry.read_text(), "existing")
        executable(home / "request", 'test "$1" = --repair-now')
        self.assertEqual(run(), 0)
        self.assertTrue((home / "done").exists())
        self.assertEqual(registry.read_bytes(), template)
        self.assertEqual(
            (home / ".config/openxr/1/active_runtime.json").readlink(),
            Path("/opt/steamvr/steamxr_linuxarm64.json"),
        )

    def test_serial_replay_and_full_disk(self) -> None:
        i = self.install
        with (
            patch.object(repair, "replay", side_effect=OSError(errno.ENOSPC, "full")),
            self.assertRaises(OSError),
        ):
            i.prepare()
        self.assertTrue(i.pending.exists())
        self.assertFalse(i.sentinel.exists())
        with (
            patch.object(repair, "replay", wraps=repair.replay) as replay,
            ThreadPoolExecutor(max_workers=2) as pool,
        ):
            jobs = [pool.submit(i.prepare) for _ in range(2)]
            for job in jobs:
                job.result(timeout=5)
            replay.assert_called_once()

    def test_request_boundaries(self) -> None:
        i = self.install
        i.prepare()
        i.request()
        entered, release = Event(), Event()
        run = subprocess.run

        def blocked(argv: list[str], **kwargs: object) -> object:
            if argv[0] == "/usr/bin/tar":
                entered.set()
                if not release.wait(5):
                    raise TimeoutError
            return DEFAULT

        with (
            patch.object(repair, "replay", wraps=repair.replay) as replay,
            ThreadPoolExecutor(max_workers=2) as pool,
        ):
            # Hold the actual replay at tar, after sentinel invalidation.
            with patch.object(repair.subprocess, "run", wraps=run, side_effect=blocked):
                job = pool.submit(i.prepare)
                try:
                    self.assertTrue(entered.wait(5))
                    self.assertFalse(i.sentinel.exists())
                    pool.submit(i.request).result(timeout=5)
                    self.assertTrue(i.pending.exists())
                finally:
                    release.set()
                job.result(timeout=5)
            self.assertFalse(i.needed())
            i.prepare()
            replay.assert_called_once()
            i.request()
            for desktop in (False, True):
                with self.assertRaisesRegex(ValueError, "repair required"):
                    i.launch(["/never"], desktop)
            i.prepare()
            self.assertEqual(replay.call_count, 2)
            self.assertFalse(i.needed())

    @unittest.skipUnless(BASE, "needs private stock root")
    def test_staging(self) -> None:
        assert BASE
        output = self.home / "overlay"
        stage.stage(BASE, output, profile=PROFILE)
        units = Path(stage.UNIT).parent
        name = "frico-steam-pending.service"
        self.assertFalse((output / units / name).exists())
        login = "frico-steam-login.service"
        self.assertFalse((output / units / login).exists())
        if PROFILE == stage.DEFAULT:
            self.check_ordered(BASE, output)
        with self.assertRaises(ValueError):
            stage.stage(BASE, output, profile=PROFILE)
        for script in (
            stage.DECK + "steam-health-check",
            stage.DECK + "steamvr-health-check",
            stage.DECK + "steamvr_first_init.sh",
            stage.DESKTOP,
        ):
            subprocess.run(["bash", "-n", output / script], check=True)
        unit = (output / stage.UNIT).read_text()
        self.assertEqual(unit.count(stage.HELPER), 2)
        self.assertIn("TimeoutStopSec=20", unit)
        self.assertIn(stage.HELPER + " desktop ", (output / stage.DESKTOP).read_text())
        self.assertEqual(
            len((output / (stage.HELPER[1:] + ".dirs")).read_text().splitlines()),
            {"0.3.0": 820, "0.5.11": 819}[PROFILE],
        )
        self.check_triggers(output / stage.DECK)

    def check_ordered(self, base: Path, output: Path) -> None:
        ordered = self.home / "ordered"
        units = Path(stage.UNIT).parent
        name = "frico-steam-pending.service"
        login = "frico-steam-login.service"
        stage.stage(base, ordered, early_pending=True)
        self.assertEqual(
            (ordered / units / login).read_bytes(),
            Path(stage.__file__).with_name(login).read_bytes(),
        )
        link = ordered / units / "gamescope-session.target.wants" / name
        self.assertEqual(link.readlink(), Path("..") / name)
        self.assertEqual(
            link.read_bytes(), Path(stage.__file__).with_name(name).read_bytes()
        )
        for item in output.glob("**/*"):
            if item.is_file():
                other = ordered / item.relative_to(output)
                self.assertEqual(item.read_bytes(), other.read_bytes())
                self.assertEqual(item.stat().st_mode, other.stat().st_mode)

    def check_triggers(self, deck: Path) -> None:
        # Run private shell policy with disposable paths and inert actions.
        home = self.home
        env = {
            "HOME": str(home),
            "XDG_RUNTIME_DIR": str(home),
            "PATH": f"{home}:/usr/bin",
            "SERVICE_RESULT": "exit-code",
        }
        executable(home / "steamvr", "exit 1")
        executable(home / "steamos-bootconf", 'touch "$HOME/fallback"')
        request = executable(home / "request", "exit 1")
        steam = deck / "steam-health-check"
        vr = deck / "steamvr-health-check"
        steam.write_text(steam.read_text().replace(stage.HELPER, str(request)))
        vr.write_text(
            vr.read_text().replace("/usr/share/deckard/steam-health-check", str(steam))
        )
        tracker = home / "steam-short-session-tracker"
        tracker.write_text("frog" * 4)

        def stop(script: Path) -> int:
            return subprocess.run(
                [script, "--track-stopped"], env=env, check=False
            ).returncode

        self.assertNotEqual(stop(steam), 0)
        self.assertEqual(tracker.read_text(), "frog" * 5)
        (home / "steamvr-short-session-tracker").write_text("frog:glasses:" * 2)
        self.assertNotEqual(stop(vr), 0)
        self.assertNotEqual(stop(vr), 0)
        self.assertFalse((home / "fallback").exists())
        executable(request, 'touch "$HOME/requested"')
        self.assertEqual(stop(vr), 0)
        self.assertTrue((home / "fallback").exists())
        self.assertTrue((home / "requested").exists())
        self.assertEqual(tracker.read_text(), "")
        (home / "requested").unlink()
        self.install.devkit.mkdir()
        (self.install.devkit / "devkit-steam").touch()
        subprocess.run([steam, "--repair-now"], env=env, check=True)
        self.assertFalse((home / "requested").exists())


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0]])
