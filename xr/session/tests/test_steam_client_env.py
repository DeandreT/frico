# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Exercise the private Steam seed without a running manager or client."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import unittest

from frico_xr_session.handoff import (
    RECOMMENDED_STEAMVR_USER_ENV,
    STEAMVR_USER_ENV_DROPIN_REL,
    parse_systemd_env_dropin,
)
from frico_xr_session.inspector import SessionAuditError, main, seed_user_config

from tests._session_fixtures import _populate_complete_two_layer_fixture

CLIENT = "home/steamos/.config/systemd/user/steam.service.d/60-pico4-env.conf"
EXPECTED = {
    "STEAM_LAUNCH_WRAPPER_AFFINITY_LIST": "0xf0",
    "STEAM_DESKTOP_APP_AFFINITY_LIST": "0xf0",
    "STEAM_ENABLE_VOLUME_HANDLER": "1",
    "MESA_LOADER_DRIVER_OVERRIDE": "zink",
    "STEAM_EXTRA_ARGS": "-cef-use-vulkan",
}


class SteamClientEnvironment(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory(prefix="frico-client-env-")
        self.addCleanup(scratch.cleanup)
        self.tmp = Path(scratch.name)
        self.base = self.tmp / "base"
        self.stage = self.tmp / "stage"
        self.seed = self.tmp / "seed"
        _populate_complete_two_layer_fixture(
            self.base, self.stage, include_owner_steamvr=False
        )

    def test_explicit_client_seed_only(self) -> None:
        original = self.tmp / "original"
        default = seed_user_config(self.stage, original, base_root=self.base)
        self.assertNotIn("steam_env_dropin", default["files"])
        self.assertFalse((original / CLIENT).parent.exists())
        args = [
            "--base-root",
            str(self.base),
            "--target-stage",
            str(self.stage),
            "--steam-client-env",
        ]
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(
                main(
                    [
                        "seed-user-config",
                        *args,
                        "--output-dir",
                        str(self.seed),
                        "--format",
                        "json",
                    ]
                ),
                0,
            )
        report = json.loads(out.getvalue())
        self.assertNotIn(str(self.tmp), out.getvalue())
        self.assertEqual(report["files"]["steam_env_dropin"], CLIENT)
        self.assertFalse(
            report["scope_boundaries"]["steam_client_effective_env_verified"]
        )
        self.assertFalse(report["scope_boundaries"]["steam_client_env_merged"])
        self.assertFalse(report["scope_boundaries"]["auto_activation_staged"])
        client = self.seed / CLIENT
        self.assertEqual(stat.S_IMODE(self.seed.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(client.lstat().st_mode), 0o644)
        self.assertFalse(client.is_symlink())
        text = client.read_text("ascii")
        parsed = parse_systemd_env_dropin(text, require_inert_env_only=True)
        self.assertTrue(parsed["inert_env_only"])
        self.assertEqual(parsed["env"], EXPECTED)
        self.assertEqual(len(text.splitlines()), 1 + len(EXPECTED))
        vr = Path("home/steamos") / STEAMVR_USER_ENV_DROPIN_REL
        self.assertEqual((original / vr).read_bytes(), (self.seed / vr).read_bytes())
        self.assertEqual(
            {
                p.relative_to(self.seed)
                for p in client.parent.parent.rglob("*")
                if p.is_file()
            },
            {Path(CLIENT), vr},
        )
        client.write_text("existing options")
        with self.assertRaisesRegex(SessionAuditError, "already exists"):
            seed_user_config(
                self.stage, self.seed, base_root=self.base, steam_client_env=True
            )
        self.assertEqual(client.read_text(), "existing options")
        with redirect_stderr(io.StringIO()) as errors:
            self.assertEqual(main(["inspect", *args]), 2)
        self.assertIn("--seed-user-config-dir", errors.getvalue())
        combined = self.tmp / "combined"
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(
                main(["inspect", *args, "--seed-user-config-dir", str(combined)]), 0
            )
        self.assertIn("STEAM_EXTRA_ARGS", output.getvalue())
        self.assertEqual((combined / CLIENT).read_text(), text)

    @unittest.skipUnless(
        shutil.which("systemd-analyze"), "needs offline systemd verifier"
    )
    def test_offline_systemd_service_selection_and_child(self) -> None:
        seed_user_config(
            self.stage, self.seed, base_root=self.base, steam_client_env=True
        )
        units = (self.seed / CLIENT).parent.parent
        vendor = self.tmp / "vendor"
        vendor.mkdir()

        # Only private fixture units are visible. verify loads their drop-ins
        # offline; no manager, D-Bus, generators or service starts are needed.
        def observe(name: str) -> dict[str, str]:
            unit = vendor / name
            unit.write_text(
                "[Unit]\nDefaultDependencies=no\n[Service]\nType=oneshot\n"
                "ExecStart=/usr/bin/env\n"
                + (
                    "Environment=STEAM_EXTRA_ARGS=old STEAM_LAUNCH_WRAPPER_AFFINITY_LIST=0xf8\n"
                    if name == "steam.service"
                    else ""
                )
            )
            result = subprocess.run(
                [
                    "systemd-analyze",
                    "--user",
                    "--man=no",
                    "--generators=no",
                    "verify",
                    str(unit),
                ],
                env={
                    "HOME": str(self.tmp),
                    "XDG_RUNTIME_DIR": str(self.tmp),
                    "TMPDIR": str(self.tmp),
                    "SYSTEMD_UNIT_PATH": f"{units}:{vendor}",
                    "SYSTEMD_LOG_LEVEL": "debug",
                    "SYSTEMD_COLORS": "0",
                    "PATH": "/usr/bin",
                },
                capture_output=True,
                text=True,
                check=True,
                timeout=15,
            )
            assignments = {
                line.strip().removeprefix("Environment: ")
                for line in (result.stdout + result.stderr).splitlines()
                if line.strip().startswith("Environment: ")
            }
            env = dict(item.split("=", 1) for item in assignments)
            self.assertLessEqual(
                set(env), set(EXPECTED) | set(RECOMMENDED_STEAMVR_USER_ENV)
            )
            child = subprocess.run(
                ["/usr/bin/env"],
                env=env,
                capture_output=True,
                text=True,
                check=True,
                timeout=5,
            )
            return dict(line.split("=", 1) for line in child.stdout.splitlines())

        self.assertEqual(observe("steam.service"), EXPECTED)
        self.assertEqual(observe("steamvr.service"), RECOMMENDED_STEAMVR_USER_ENV)
        self.assertEqual(observe("gamescope-session.service"), {})
        later = vendor / "steam.service.d/90-owner.conf"
        later.parent.mkdir()
        later.write_text("[Service]\nEnvironment=STEAM_EXTRA_ARGS=custom\n")
        self.assertEqual(
            observe("steam.service"), {**EXPECTED, "STEAM_EXTRA_ARGS": "custom"}
        )
