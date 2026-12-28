# SPDX-License-Identifier: MIT
"""Exercise the packed client command without touching a real user manager."""

from collections.abc import Callable
import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from pack import entries


class ClientUpdate(unittest.TestCase):
    def setUp(self) -> None:
        overlay = Path(__file__).parent / "client-update"
        path = "private/usr/local/bin/frico-steam-update"
        files = {e.path: e for e in entries(None, [overlay]) if e.mode & 0o100000}
        self.assertEqual(list(files), [path])
        self.assertEqual(files[path].mode, 0o100755)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.runtime = Path(tmp.name)
        script = self.runtime / "fixture.py"
        script.write_bytes(files[path].data)
        spec = importlib.util.spec_from_file_location("fixture", script)
        assert spec and spec.loader
        self.command = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.command)
        self.drop = self.runtime / "systemd/user/steam.service.d/zzzz-frico-update.conf"
        self.args = "-skipinitialbootstrap -other"
        self.calls: list[tuple[str, ...]] = []

    def manager(self, *args: str) -> str:
        self.calls.append(args)
        if args[0] == "show":
            if args[3] == "SubState":
                return "running"
            if self.drop.exists():
                return self.drop.read_text().split("Environment=")[1].strip()
            return f'OTHER=1 "STEAM_EXTRA_ARGS={self.args}"'
        if args[0] == "try-restart":
            self.assertEqual(args[1:], ("steam.service",))
            self.assertEqual(self.command.extra_args(), self.expected)
        return ""

    def request(self, manager: Callable[..., str] | None = None) -> None:
        self.expected = [a for a in self.args.split() if a != "-skipinitialbootstrap"]
        with patch.object(self.command, "ctl", manager or self.manager):
            self.command.request(self.runtime)

    def test_restart_preserves_options_and_restores_policy(self) -> None:
        self.request()
        self.assertEqual(
            [call[0] for call in self.calls if call[0] != "show"],
            ["daemon-reload", "try-restart", "daemon-reload"],
        )
        self.assertFalse(self.drop.exists())
        self.args = "-skipinitialbootstrap"
        self.request()
        self.assertFalse(self.drop.exists())

    def test_recovery_client_and_owner_options(self) -> None:
        self.args = "-owner -skipinitialbootstrap -cef-use-vulkan -other=1"
        self.request()
        self.assertEqual(self.expected, ["-owner", "-cef-use-vulkan", "-other=1"])
        self.assertFalse(self.drop.exists())
        self.assertEqual(self.calls[-1], ("daemon-reload",))
        with patch.object(self.command, "ctl", self.manager):
            self.assertEqual(self.command.extra_args(), self.args.split())

    def test_temporary_home_cannot_restart_steam(self) -> None:
        with (
            patch("sys.argv", ["frico-steam-update"]),
            patch("os.getuid", return_value=1000),
            patch("os.getenv", return_value="/run/user/1000"),
            patch.object(Path, "home", return_value=Path("/home/steamos")),
            patch.object(Path, "is_mount", return_value=False),
            patch.object(self.command, "ctl", self.manager),
            self.assertRaisesRegex(SystemExit, "persistent"),
        ):
            self.command.main()
        self.assertFalse(self.calls)

    def test_restart_failure_cleans_up(self) -> None:
        def fail(*args: str) -> str:
            if args[0] == "try-restart":
                raise subprocess.CalledProcessError(1, args)
            return self.manager(*args)

        with self.assertRaises(subprocess.CalledProcessError):
            self.request(fail)
        self.assertFalse(self.drop.exists())
        self.assertEqual(self.calls[-1], ("daemon-reload",))

    def test_inactive_session_and_existing_override(self) -> None:
        with self.assertRaisesRegex(SystemExit, "running"):
            self.request(lambda *args: "dead")
        self.drop.parent.mkdir(parents=True)
        self.drop.write_text("existing")
        with self.assertRaisesRegex(SystemExit, "already present"):
            self.request()
        self.assertEqual(self.drop.read_text(), "existing")
        self.assertFalse(self.calls)

    def test_standalone_options_and_disabled_updates(self) -> None:
        self.args = "-other"
        self.request()
        self.assertNotIn(("daemon-reload",), self.calls)
        self.assertIn(("try-restart", "steam.service"), self.calls)
        for value in ("-nobootstrapperupdate", "-inhibitbootstrap", "-flag=%t"):
            with self.subTest(value=value), self.assertRaises(SystemExit):
                self.args = value
                self.request()
