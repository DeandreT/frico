# SPDX-License-Identifier: MIT
"""Exercise the packed client command without touching a real user manager."""
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from pack import entries


class ClientUpdate(unittest.TestCase):
    def setUp(self):
        overlay = Path(__file__).parent / "client-update"
        path = "private/usr/local/bin/frico-steam-update"
        files = {e.path: e for e in entries(None, [overlay]) if e.mode & 0o100000}
        self.assertEqual(list(files), [path])
        self.assertEqual(files[path].mode, 0o100755)
        self.command = {"__name__": "fixture"}
        exec(compile(files[path].data, path, "exec"), self.command)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.runtime = Path(tmp.name)
        self.drop = self.runtime / "systemd/user/steam.service.d/zzzz-frico-update.conf"
        self.args = "-skipinitialbootstrap -other"
        self.calls = []

    def manager(self, *args):
        self.calls.append(args)
        if args[0] == "show":
            if args[3] == "SubState":
                return "running"
            if self.drop.exists():
                return self.drop.read_text().split("Environment=")[1].strip()
            return f'OTHER=1 "STEAM_EXTRA_ARGS={self.args}"'
        if args[0] == "try-restart":
            self.assertEqual(args[1:], ("steam.service",))
            self.assertEqual(self.command["extra_args"](), self.expected)
        return ""

    def request(self, manager=None):
        self.expected = [a for a in self.args.split() if a != "-skipinitialbootstrap"]
        with patch.dict(self.command, ctl=manager or self.manager):
            self.command["request"](self.runtime)

    def test_restart_preserves_options_and_restores_policy(self):
        self.request()
        self.assertEqual(
            [call[0] for call in self.calls if call[0] != "show"],
            ["daemon-reload", "try-restart", "daemon-reload"],
        )
        self.assertFalse(self.drop.exists())
        self.args = "-skipinitialbootstrap"
        self.request()
        self.assertFalse(self.drop.exists())

    def test_temporary_home_cannot_restart_steam(self):
        with (
            patch("sys.argv", ["frico-steam-update"]),
            patch("os.getuid", return_value=1000),
            patch("os.getenv", return_value="/run/user/1000"),
            patch.object(Path, "home", return_value=Path("/home/steamos")),
            patch.object(Path, "is_mount", return_value=False),
            patch.dict(self.command, ctl=self.manager),
            self.assertRaisesRegex(SystemExit, "persistent"),
        ):
            self.command["main"]()
        self.assertFalse(self.calls)

    def test_restart_failure_cleans_up(self):
        def fail(*args):
            if args[0] == "try-restart":
                raise subprocess.CalledProcessError(1, args)
            return self.manager(*args)

        with self.assertRaises(subprocess.CalledProcessError):
            self.request(fail)
        self.assertFalse(self.drop.exists())
        self.assertEqual(self.calls[-1], ("daemon-reload",))

    def test_inactive_session_and_existing_override(self):
        with self.assertRaisesRegex(SystemExit, "running"):
            self.request(lambda *args: "dead")
        self.drop.parent.mkdir(parents=True)
        self.drop.write_text("existing")
        with self.assertRaisesRegex(SystemExit, "already present"):
            self.request()
        self.assertEqual(self.drop.read_text(), "existing")
        self.assertFalse(self.calls)

    def test_standalone_options_and_disabled_updates(self):
        self.args = "-other"
        self.request()
        self.assertNotIn(("daemon-reload",), self.calls)
        self.assertIn(("try-restart", "steam.service"), self.calls)
        for value in ("-nobootstrapperupdate", "-inhibitbootstrap", "-flag=%t"):
            with self.subTest(value=value), self.assertRaises(SystemExit):
                self.args = value
                self.request()
