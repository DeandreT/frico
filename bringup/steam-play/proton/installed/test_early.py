# SPDX-License-Identifier: MIT
"""Exercise the generated Rust records and pinned host consumer without media."""

from contextlib import redirect_stdout
import io
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch
from uuid import UUID

import early
import host


def fixture(src: Path) -> str:
    # Compile the actual measurement branches in a separate, unprivileged binary.
    # No PID 1, device access, ioctls, mounts or reboot in the control.
    text = (src / "storage.rs").read_text()
    main = (src / "main.rs").read_text()
    require = main[
        main.index("pub(crate) fn require") : main.index("pub(crate) fn mount")
    ]
    digest = main[main.index("pub(crate) fn hex") : main.index("fn copy_root")]
    measure = text[text.index("fn measure(") : text.index("pub fn open(")]
    loop = text[text.index("    measure(&image,") : text.index("pub fn directory")]
    (stopped,) = (
        line for line in main.splitlines() if "phoenix-root: stopped:" in line
    )
    program = (
        """
use std::{io, fs::File};
fn fault(name: &str) -> bool { std::env::args().nth(1).unwrap() == name }
"""
        + require
        + digest
        + measure
        + """
fn run() -> io::Result<String> {
    let image = File::open("Cargo.toml")?;
    let expected = if fault("digest") { "bad" } else { &"00".repeat(32) };
"""
        + loop
        + """
fn main() {
    if let Err(e) = run() {
"""
        + stopped
        + """
    }
}
"""
    )
    start = program.index("    let fd = file.as_raw_fd();")
    end = program.index("    let _ = std::io::Write::write_all", start)
    assert 'b"FRICO_EARLY probe\\n"' in program[end:].splitlines()[0]
    program = (
        program[:start]
        + """
    let mut first = true;
    let mut read = |digest: &mut Digest| {
        if first {
            first = false;
            return Err(io::Error::from_raw_os_error(if fault("probe") { 5 } else { libc::ENODATA }));
        }
        if fault("remeasure") { return Err(io::Error::from_raw_os_error(5)); }
        digest.algorithm = 1;
        Ok(())
    };
"""
        + program[end:]
    )
    for old, new in (
        ("unsafe { libc::ioctl(fd, 0x40806685, arg.as_ptr()) } < 0", 'fault("enable")'),
        (
            'File::open("/dev/loop-control")',
            'File::open(if fault("control") { "" } else { "Cargo.toml" })',
        ),
        (
            "unsafe { libc::ioctl(ctl.as_raw_fd(), 0x4c82, 0) }",
            'if fault("allocate") { -1 } else { 0 }',
        ),
        (
            "File::open(&path)",
            'File::open(if fault("device") { "" } else { "Cargo.toml" })',
        ),
        (
            "unsafe { libc::ioctl(device.as_raw_fd(), 0x4c00, image.as_raw_fd()) } < 0",
            'fault("attach")',
        ),
    ):
        if program.count(old) != 1:
            raise ValueError("fixture anchor")
        program = program.replace(old, new)
    if "libc::ioctl" in program or "unsafe" in program:
        raise ValueError("live operation in control")
    return "#![allow(unused_variables)]\n" + program.replace(
        "io::Error::last_os_error()", "io::Error::from_raw_os_error(5)"
    )


class Early(unittest.TestCase):
    identity = UUID(int=1)

    @classmethod
    def setUpClass(cls) -> None:
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.root = Path(temp.name) / "init"
        early.generate(cls.root)
        cargo = [
            "cargo",
            "+nightly",
            "--config",
            "profile.dev.debug=0",
            "--config",
            "profile.dev.incremental=false",
            "--config",
            "profile.test.debug=0",
            "--config",
            "profile.test.incremental=false",
        ]
        common = ["--locked", "--offline", "--target-dir", cls.root / "target"]
        subprocess.run(
            [*cargo, "check", "--target", "aarch64-unknown-linux-musl", *common],
            cwd=cls.root,
            check=True,
        )
        subprocess.run(
            [*cargo, "nextest", "run", *common, "storage::tests::reject_invalid_spec"],
            cwd=cls.root,
            check=True,
        )
        src = cls.root / "src"
        (src / "bin").mkdir()
        (src / "bin/control.rs").write_text(fixture(src))
        subprocess.run(
            [*cargo, "build", "--bin", "control", *common], cwd=cls.root, check=True
        )

    def rows(self, fault: str) -> list[bytes]:
        return subprocess.run(
            [self.root / "target/debug/control", fault],
            cwd=self.root,
            check=True,
            stderr=subprocess.PIPE,
        ).stderr.splitlines()

    def collect(self, rows: list[bytes]) -> tuple[bool, early.Trace, str]:
        trace = early.Trace()
        with redirect_stdout(io.StringIO()) as output:
            for n, row in enumerate(rows):
                raw = row + b"\r\n"
                trace.read(raw, host.release.marker(raw, self.identity), n + 0.25)
            ok = trace.report()
        return ok, trace, output.getvalue()

    def test_failures(self) -> None:
        for name, _ in early.SITES:
            with self.subTest(name=name):
                rows = self.rows(name)
                ok, trace, text = self.collect(rows + [b"[ 91.120] reboot: Power down"])
                self.assertFalse(ok)
                self.assertEqual(trace.steps[0], "probe")
                if name == "probe":
                    self.assertEqual(trace.steps, ["probe"])
                self.assertIn("early " + name + " stop", text)
                self.assertEqual(trace.events["poweroff"], 1)
                self.assertEqual(
                    trace.stop,
                    {"digest": "digest-mismatch", "control": 2, "device": 2}.get(
                        name, 5
                    ),
                )

    def test_interrupted_or_lost(self) -> None:
        rows = self.rows("ok")
        for i in range(len(rows)):
            self.assertFalse(self.collect(rows[:i])[0])
            self.assertFalse(self.collect(rows[:i] + rows[i + 1 :])[0])
        for extra in (
            b"FRICO_EARLY device",
            b"FRICO_EARLY private",
            b"phoenix-root: stopped: private",
        ):
            ok, _, output = self.collect(rows + [extra])
            self.assertFalse(ok)
            self.assertNotIn("private", output)

    def test_success_and_unmount(self) -> None:
        good = f"EXT4-fs (nvme0n1p1): unmounting filesystem {self.identity}.".encode()
        rows = self.rows("ok") + [
            good.replace(b"nvme0", b"nvme1"),
            good.replace(b"01.", b"02."),
            b"[ 100.5] " + good,
            b"All loop devices detached.",
            b"reboot: Restarting system",
        ]
        ok, trace, text = self.collect(rows)
        self.assertTrue(ok)
        self.assertEqual(
            trace.steps,
            [
                "probe",
                "tree",
                "enable",
                "remeasure",
                "digest",
                "control",
                "allocate",
                "device",
                "attach",
                "measure",
            ],
        )
        self.assertEqual(
            trace.events, {"state-unmount-start": 1, "detach": 1, "reboot": 1}
        )
        self.assertNotIn(str(self.identity), text)

    def test_first_stop_survives(self) -> None:
        first = b"phoenix-root: stopped: Input/output error (os error 5)"
        for later in (
            first,
            b"phoenix-root: stopped: No such file (os error 2)",
            b"phoenix-root: stopped:",
            b"OBS partial phoenix-root: stopped: private",
        ):
            ok, trace, output = self.collect([b"FRICO_EARLY probe", first, later])
            self.assertFalse(ok)
            self.assertTrue(trace.invalid)
            self.assertEqual(trace.stop, 5)
            self.assertEqual(output.count("early-stop "), 1)
            self.assertNotIn("private", output)

    def test_console(self) -> None:
        # Run the actual reader thread and outcome parser, with no QEMU or PTY.
        def run(rows: list[bytes]) -> tuple[list[str], list[str], str]:
            with (
                patch.object(host.shutil, "which", return_value=os.devnull),
                patch.object(host.sp, "Popen") as launch,
                patch.object(host.release, "monitor", return_value=True),
                patch.object(host.witness, "observe", return_value=None),
                redirect_stdout(io.StringIO()) as report,
            ):
                vm = launch.return_value.__enter__.return_value
                vm.stdout = [row + b"\r\n" for row in rows]
                vm.wait.return_value = 0
                errors, adapters = host.boot(self.identity)
            return errors, adapters, report.getvalue()

        good = self.rows("ok") + [
            b"OBS 1.000 application-status 0 observer-status 0",
            b"1.0 APP_EXIT 0 OBSERVER_EXIT 0 OBSERVE_RC 0",
            b"SWAP_RESULT 0",
            b"SWAP_ADAPTER llvmpipe",
        ]
        errors, adapters, output = run(good)
        self.assertNotIn("early-evidence", errors)
        self.assertNotIn("observer", errors)
        self.assertIn("prelaunch-missing", errors)
        self.assertIn("reboot-count", errors)
        self.assertEqual(adapters, ["llvmpipe"])
        self.assertIn("APP_EXIT 0 OBSERVER_EXIT 0 OBSERVE_RC 0", output)
        errors, _, output = run(
            good
            + [
                b"OBS 1.234 partial phoenix-root: stopped: PRIVATE_CANARY (os error 5)",
                b"OBS 1.235 PRIVATE_CANARY",
                b"OBS 1.236 application-status 0 PRIVATE_CANARY",
            ]
        )
        self.assertIn("early-evidence", errors)
        self.assertIn("observer", errors)
        self.assertNotIn("PRIVATE_CANARY", output)
        self.assertNotIn("early-stop 5", output)


class Transport(unittest.TestCase):
    def test_transport_failure_chain(self) -> None:
        observed = threading.Event()
        observed.set()
        with (
            patch.object(host.client, "status", side_effect=TimeoutError("private")),
            patch.object(host.client, "reboot", side_effect=OSError(5, "private")),
            redirect_stdout(io.StringIO()) as output,
            self.assertRaises(TimeoutError),
        ):
            host.serial(Mock(), os.devnull, observed, threading.Event(), 0, [])
        self.assertIn("transport status timeout", output.getvalue())
        self.assertIn("transport reboot io 5", output.getvalue())
        self.assertNotIn("private", output.getvalue())
