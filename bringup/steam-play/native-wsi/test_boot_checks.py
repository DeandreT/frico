# SPDX-License-Identifier: MIT
from contextlib import redirect_stdout
import importlib.util
import io
import os
from pathlib import Path
import shutil
import subprocess as sp
import sys
import tempfile
import unittest
from unittest.mock import patch

import boot_checks as checks

FIXTURE = Path(__file__).parent / "boot-fixture"
spec = importlib.util.spec_from_file_location(
    "control", FIXTURE / "usr/libexec/displayless-control.py"
)
assert spec and spec.loader
control = importlib.util.module_from_spec(spec)
spec.loader.exec_module(control)


class Boot(unittest.TestCase):
    def test_transactions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shutil.copytree(FIXTURE, root, dirs_exist_ok=True)
            units = root / "etc/systemd/system"
            for name in ("python3", "touch", "timeout", "true"):
                executable = root / "usr/bin" / name
                executable.parent.mkdir(parents=True, exist_ok=True)
                executable.touch(mode=0o755)
            service = "[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/usr/bin/true\n"
            (units / "steamos-create-homedir.service").write_text(service)
            (units / "home.mount").write_text(
                "[Mount]\nWhat=/run/frico-home\nWhere=/home\nType=none\nOptions=bind\n"
            )
            (units / "user-runtime-dir@.service").write_text(
                "[Unit]\nAfter=systemd-logind.service dbus.service\n" + service
            )
            (units / "dbus.socket").write_text(
                "[Socket]\nListenStream=/run/dbus/system_bus_socket\n"
            )
            (units / "dbus-broker.service").write_text(
                "[Unit]\nRequires=dbus.socket\nAfter=dbus.socket\n" + service
            )
            (units / "dbus.service").symlink_to("dbus-broker.service")
            (units / "systemd-logind.service").write_text(
                "[Unit]\nWants=dbus.socket\nAfter=dbus.socket\n" + service
            )
            checks.verify(root)
            drop = units / "user-runtime-dir@1000.service.d/90-displayless.conf"
            drop.unlink()
            with self.assertRaisesRegex(ValueError, "missing runtime activation"):
                checks.verify(root)
            shutil.copy(FIXTURE / drop.relative_to(root), drop)
            (units / "user@1000.service").write_text(service)
            with (units / checks.JOB).open("a") as out:
                out.write("\n[Unit]\nWants=user@1000.service\n")
            with self.assertRaisesRegex(ValueError, "session activation"):
                checks.verify(root)

    def test_properties(self) -> None:
        with (
            patch.object(control, "state", return_value="active"),
            redirect_stdout(io.StringIO()),
        ):
            with patch.object(
                sp, "check_output", side_effect=["v t 1024\n", "v t 128\n"]
            ) as query:
                self.assertTrue(control.properties())
                for call, name in zip(
                    query.call_args_list,
                    ("RuntimeDirectorySize", "RuntimeDirectoryInodesMax"),
                    strict=True,
                ):
                    self.assertEqual(
                        call.args[0],
                        (
                            "busctl",
                            "--system",
                            "--auto-start=no",
                            "--timeout=2",
                            "call",
                            "org.freedesktop.login1",
                            "/org/freedesktop/login1",
                            "org.freedesktop.DBus.Properties",
                            "Get",
                            "ss",
                            "org.freedesktop.login1.Manager",
                            name,
                        ),
                    )
                    self.assertEqual(call.kwargs["timeout"], 3)
            for invalid in (
                "t 1",
                "v u 1",
                "v t 0",
                "v t -1",
                "v t 1 extra",
                "v t 18446744073709551616",
            ):
                with patch.object(control, "query", side_effect=["v t 1024", invalid]):
                    self.assertFalse(control.properties())
            for failure in (
                sp.CalledProcessError(1, "busctl"),
                sp.TimeoutExpired("busctl", 3),
            ):
                with (
                    patch.object(sp, "check_output", side_effect=failure),
                    self.assertRaises(type(failure)),
                ):
                    control.properties()
        with (
            patch.object(control, "state", return_value="inactive"),
            redirect_stdout(io.StringIO()),
        ):
            self.assertFalse(control.properties())

    def test_runtime(self) -> None:
        for status, result, mode, expected in (
            ("exited", "success", 0o40700, True),
            ("running", "success", 0o40700, False),
            ("exited", "exit-code", 0o40700, False),
            ("exited", "success", 0o40755, False),
        ):
            directory = os.stat_result((mode, 0, 0, 1, 1000, 1000, 0, 0, 0, 0))
            with (
                patch.object(control, "state", return_value="active"),
                patch.object(control, "query", side_effect=[status, result]),
                patch.object(Path, "lstat", return_value=directory),
                patch.object(Path, "exists", return_value=False),
                patch.object(Path, "glob", return_value=[]),
            ):
                self.assertEqual(control.ready(), expected)

    def test_control(self) -> None:
        real = sp.Popen
        for outcome in ("dependency", "reserve", "success"):
            with self.subTest(outcome=outcome):
                script = (
                    "import sys; sys.exit(1)" if outcome == "dependency" else "pass"
                )
                if outcome == "reserve":
                    script = "import signal; signal.pause()"
                reader, writer = os.pipe()
                try:
                    if outcome == "reserve":
                        os.write(writer, b"REBOOT1068\n")
                    child = real([sys.executable, "-B", "-c", script])
                    with (
                        patch.object(sp, "Popen", return_value=child),
                        patch.object(
                            control,
                            "state",
                            return_value="active" if outcome == "success" else "failed",
                        ),
                        redirect_stdout(io.StringIO()) as output,
                    ):
                        self.assertEqual(
                            control.supervise(reader), outcome == "success"
                        )
                    self.assertIn("CONTROL_READY", output.getvalue())
                    if outcome == "reserve":
                        self.assertIn("CONTROL_RESERVE", output.getvalue())
                    if outcome == "dependency":
                        self.assertIn("CONTROL_JOB failed", output.getvalue())
                        self.assertIn(
                            "user-runtime-dir@1000.service failed", output.getvalue()
                        )
                finally:
                    os.close(reader)
                    os.close(writer)

    def test_storage(self) -> None:
        self.assertEqual(
            checks.storage_events(
                "[ 107.520] nvme nvme0: timeout, reset controller", 12.5
            ),
            [("nvme-timeout", 12.5, 107.52), ("nvme-reset", 12.5, 107.52)],
        )
        self.assertIn(
            ("journal-error", 15, None), checks.storage_events("JBD2: I/O error", 15)
        )
        self.assertEqual(
            checks.storage_events("persistent Frame root measured", 99), []
        )
