# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Exercise the private Steam seed without a running manager or client."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from frico_xr_session import _login_0511, _volume, handoff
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
RECOVERY = "home/steamos/.config/systemd/user/steam.service.d/disable_bootstrapper.conf"
SKIP = "-skipinitialbootstrap"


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

    def verify_unit(
        self, seed: Path, vendor: Path, name: str, *, etc: Path | None = None
    ) -> list[str]:
        """Load only fixture units. EnvironmentFile contents are not expanded."""
        home = seed / "home/steamos"
        units = home / ".config/systemd/user"
        data = home / ".local/share/systemd/user"
        paths = [units, data, vendor] if etc is None else [units, etc, data, vendor]
        result = subprocess.run(
            [
                "systemd-analyze",
                "--user",
                "--man=no",
                "--generators=no",
                "verify",
                name,
            ],
            env={
                "HOME": str(self.tmp),
                "XDG_RUNTIME_DIR": str(self.tmp),
                "TMPDIR": str(self.tmp),
                "SYSTEMD_UNIT_PATH": ":".join(map(str, paths)),
                "SYSTEMD_LOG_LEVEL": "debug",
                "SYSTEMD_COLORS": "0",
                "PATH": "/usr/bin",
            },
            capture_output=True,
            text=True,
            check=True,
            timeout=15,
        )
        return [line.strip() for line in (result.stdout + result.stderr).splitlines()]

    @unittest.skipUnless(
        shutil.which("systemd-analyze"), "needs offline systemd verifier"
    )
    def test_copied_home_on_volume_only_0511(self) -> None:
        # Model the regular files copied by state_generation::contents. The old
        # vendor units, image drop-ins and /run updater do not travel with home.
        self.recovery_fixture()
        vendor = self.tmp / "candidate/usr/lib/systemd/user"
        vendor.mkdir(parents=True)
        launcher = self.tmp / "candidate" / _login_0511.LAUNCHER
        launcher.parent.mkdir(parents=True)
        launcher.write_text("#!/bin/sh\nexit 1\n")
        launcher.chmod(0o755)
        unit = "[Unit]\nDefaultDependencies=no\n[Service]\n"
        (vendor / "gamescope-session.service").write_text(
            unit + f'ExecStart="{launcher}"\n'
        )
        (vendor / "steam.service").write_text(
            unit + "ExecStart=/usr/bin/true\nEnvironment=STEAM_EXTRA_ARGS=\n"
            "Environment=STEAM_LAUNCH_WRAPPER_AFFINITY_LIST=0xf8\n"
            "Environment=STEAM_DESKTOP_APP_AFFINITY_LIST=0xf8\n"
        )
        etc = self.tmp / "candidate/etc/systemd/user"
        volume = etc / "steam.service.d" / _volume.NAME
        volume.parent.mkdir(parents=True)
        volume.write_bytes(_volume.CONTENT)

        for case in ("ordinary", "generic", "recovery", "owner"):
            with self.subTest(case=case):
                source = self.tmp / case
                home = source / "home/steamos"
                if case in ("generic", "recovery"):
                    seed_user_config(
                        self.stage,
                        source,
                        base_root=self.base,
                        steam_client_env=case == "generic",
                        frame_recovery_steam_client_env=case == "recovery",
                    )
                else:
                    (home / ".local/share/Steam/config").mkdir(parents=True)
                if case == "owner":
                    drop = (
                        home / ".local/share/systemd/user/gamescope-session.service.d"
                    )
                    drop.mkdir(parents=True)
                    (drop / "90-owner.conf").write_text(
                        "[Service]\nExecStart=\nExecStart=/usr/bin/true\n"
                    )
                copied = self.tmp / f"generation-{case}"
                shutil.copytree(source / "home", copied / "home", symlinks=True)
                gamescope = self.verify_unit(
                    copied, vendor, "gamescope-session.service", etc=etc
                )
                commands = [s for s in gamescope if s.startswith("Command Line: ")]
                expected = "/usr/bin/true" if case == "owner" else str(launcher)
                self.assertEqual(commands, [f"Command Line: {expected}"])
                steam = self.verify_unit(copied, vendor, "steam.service", etc=etc)
                env = dict(
                    s.removeprefix("Environment: ").split("=", 1)
                    for s in steam
                    if s.startswith("Environment: ")
                )
                args = {
                    "generic": "-cef-use-vulkan",
                    "recovery": f"{SKIP} -cef-use-vulkan",
                }
                self.assertEqual(env["STEAM_EXTRA_ARGS"], args.get(case, ""))
                self.assertEqual(env[_volume.KEY], "1")
                for key in ("STEAM_LAUNCH_WRAPPER", "STEAM_DESKTOP_APP"):
                    mask = "0xf0" if case in ("generic", "recovery") else "0xf8"
                    self.assertEqual(env[f"{key}_AFFINITY_LIST"], mask)

    def recovery_fixture(self) -> Path:
        vendor = self.base / "usr/lib/systemd/user"
        vendor.mkdir(parents=True, exist_ok=True)
        drop = vendor / "steam.service.d/disable_bootstrapper.conf"
        drop.parent.mkdir(exist_ok=True)
        drop.write_text(f'[Service]\nEnvironment=STEAM_EXTRA_ARGS="{SKIP}"\n')
        (vendor / "steam.service").write_text(
            "[Unit]\nDefaultDependencies=no\n[Service]\nType=oneshot\n"
            "ExecStart=/usr/bin/true\nEnvironment=UNRELATED=keep\n"
            "Environment=STEAM_LAUNCH_WRAPPER_AFFINITY_LIST=0xf8\n"
            "Environment=STEAM_DESKTOP_APP_AFFINITY_LIST=0xf8\n"
            "Environment=STEAM_EXTRA_ARGS=\nEnvironmentFile=/usr/share/deckard/mesavars.sh\n"
        )
        pins = {}
        for name in handoff._RECOVERY_INPUTS:
            p = self.base / name
            if not p.exists():
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("# inert fixture\n")
            pins[name] = hashlib.sha256(p.read_bytes()).hexdigest()
        mock = patch.object(handoff, "_RECOVERY_INPUTS", pins)
        mock.start()
        self.addCleanup(mock.stop)
        return vendor

    def test_recovery_requires_reviewed_inputs(self) -> None:
        def seed() -> None:
            seed_user_config(
                self.stage,
                self.seed,
                base_root=self.base,
                frame_recovery_steam_client_env=True,
            )

        with self.assertRaises(SessionAuditError):
            seed()
        with self.assertRaises(SessionAuditError):
            seed_user_config(
                self.stage, self.seed, frame_recovery_steam_client_env=True
            )
        with self.assertRaises(SessionAuditError):
            seed_user_config(
                self.stage,
                self.seed,
                base_root=self.base,
                steam_client_env=True,
                frame_recovery_steam_client_env=True,
            )
        vendor = self.recovery_fixture()
        drop = vendor / "steam.service.d/disable_bootstrapper.conf"
        original = drop.read_bytes()
        for extra in (
            b"Environment=OTHER=1\n",
            b'Environment="STEAM_EXTRA_ARGS=-other"\n',
        ):
            drop.write_bytes(original + extra)
            with self.assertRaises(SessionAuditError):
                seed()
        drop.write_bytes(original)
        for name in ("disable_bootstrapper.conf", "60-pico4-env.conf"):
            shadow = self.base / "etc/systemd/user/steam.service.d" / name
            shadow.parent.mkdir(parents=True, exist_ok=True)
            shadow.write_text("[Service]\nEnvironment=OWNER=keep\n")
            with self.assertRaises(SessionAuditError):
                seed()
            shadow.unlink()
        self.assertFalse(self.seed.exists())

    def test_recovery_seed_accepts_only_the_stock_user_unit_alias(self) -> None:
        self.recovery_fixture()
        units = self.base / "etc/systemd/user"
        units.mkdir(parents=True, exist_ok=True)
        relative = Path("etc/xdg/systemd/user")
        alias = self.base / relative
        alias.parent.mkdir(parents=True, exist_ok=True)
        stock = "../../systemd/user"

        def seed() -> None:
            seed_user_config(
                self.stage,
                self.seed,
                base_root=self.base,
                frame_recovery_steam_client_env=True,
            )

        def refused() -> None:
            with self.assertRaisesRegex(SessionAuditError, "Conflicting"):
                seed()
            self.assertFalse(self.seed.exists())

        for target in ("/etc/systemd/user", "../../missing"):
            alias.symlink_to(target)
            refused()
            alias.unlink()
        alias.symlink_to(stock)
        shadow = self.stage / relative
        shadow.parent.mkdir(parents=True, exist_ok=True)
        shadow.symlink_to(stock)
        refused()
        shadow.unlink()
        shadow.mkdir()
        refused()
        shadow.rmdir()
        conflict = units / "steam.service.d/disable_bootstrapper.conf"
        conflict.parent.mkdir()
        conflict.write_text("[Service]\nEnvironment=OWNER=keep\n")
        refused()
        conflict.unlink()
        seed()
        self.assertEqual(
            (self.seed / CLIENT).read_bytes(),
            handoff.render_inert_steam_env_dropin(separate_args=True),
        )
        self.assertIn(f"{SKIP} -cef-use-vulkan", (self.seed / RECOVERY).read_text())

    @unittest.skipUnless(
        shutil.which("systemd-analyze"), "needs offline systemd verifier"
    )
    def test_recovery_order_and_owner_override(self) -> None:
        vendor = self.recovery_fixture()
        args = [
            "--base-root",
            str(self.base),
            "--target-stage",
            str(self.stage),
            "--frame-recovery-steam-client-env",
        ]
        with redirect_stdout(io.StringIO()) as output:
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
        report = json.loads(output.getvalue())
        self.assertEqual(report["files"]["steam_recovery_args_dropin"], RECOVERY)
        self.assertFalse(
            report["scope_boundaries"]["steam_client_effective_env_verified"]
        )
        args_file = self.seed / RECOVERY
        parsed = parse_systemd_env_dropin(
            args_file.read_text(), require_inert_env_only=True
        )
        self.assertTrue(parsed["inert_env_only"])
        self.assertEqual(parsed["env"], {"STEAM_EXTRA_ARGS": f"{SKIP} -cef-use-vulkan"})
        generic = self.tmp / "generic"
        seed_user_config(
            self.stage, generic, steam_client_env=True, base_root=self.base
        )
        self.assertFalse((generic / RECOVERY).exists())

        def observe(seed: Path) -> dict[str, str]:
            lines = self.verify_unit(seed, vendor, "steam.service")
            self.assertIn("EnvironmentFile: /usr/share/deckard/mesavars.sh", lines)
            return dict(
                line.removeprefix("Environment: ").split("=", 1)
                for line in lines
                if line.startswith("Environment: ")
            )

        self.assertEqual(
            observe(self.tmp / "empty"),
            {
                "STEAM_LAUNCH_WRAPPER_AFFINITY_LIST": "0xf8",
                "STEAM_DESKTOP_APP_AFFINITY_LIST": "0xf8",
                "STEAM_EXTRA_ARGS": SKIP,
                "UNRELATED": "keep",
            },
        )
        expected = {**EXPECTED, "UNRELATED": "keep", "STEAM_EXTRA_ARGS": SKIP}
        self.assertEqual(observe(generic), expected)
        expected["STEAM_EXTRA_ARGS"] = f"{SKIP} -cef-use-vulkan"
        self.assertEqual(observe(self.seed), expected)
        owner = vendor / "steam.service.d/owner.conf"
        owner.write_text(
            '[Service]\nEnvironment="STEAM_EXTRA_ARGS=-owner -other"\nEnvironment=STEAM_ENABLE_VOLUME_HANDLER=0\n'
        )
        self.assertEqual(
            observe(self.seed),
            {
                **expected,
                "STEAM_EXTRA_ARGS": "-owner -other",
                "STEAM_ENABLE_VOLUME_HANDLER": "0",
            },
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
            env = dict(
                line.removeprefix("Environment: ").split("=", 1)
                for line in self.verify_unit(self.seed, vendor, name)
                if line.startswith("Environment: ")
            )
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
