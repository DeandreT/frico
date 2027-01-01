# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Exercise the packaged session's first-login commands with a private home."""

import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from frico_xr_session import _login_0511, _volume, handoff
from frico_xr_session.frame_overlay import ENV, LOGIN, LOGS, REMAP_DEST_PATH, build
from frico_xr_session.handoff import render_inert_steamvr_env_dropin
from frico_xr_session.inspector import SessionAuditError

from tests._session_fixtures import _populate_complete_two_layer_fixture


class FrameOverlayTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        parent = Path(tmp.name)
        self.base, self.pico, self.out = (
            parent / "base",
            parent / "board",
            parent / "out",
        )
        _populate_complete_two_layer_fixture(self.base, self.pico)
        self.source = self.base / REMAP_DEST_PATH
        self.doc = json.loads(self.source.read_bytes())
        self.doc["to_controller_type"] = "pico_controller"
        self.source.write_text(json.dumps(self.doc))

    def recovery_inputs(self) -> dict[str, str]:
        pins = {}
        vendor = {
            "steam.service": (
                "[Service]\nExecStart=/usr/bin/true\n"
                "Environment=STEAM_LAUNCH_WRAPPER_AFFINITY_LIST=0xf8\n"
                "Environment=STEAM_DESKTOP_APP_AFFINITY_LIST=0xf8\n"
                "Environment=STEAM_CEF_USE_AUTOMATIC_PROXY=0\n"
                "Environment=STEAM_EXTRA_ARGS=\n"
                "EnvironmentFile=/usr/share/deckard/mesavars.sh\n"
            ),
            "disable_bootstrapper.conf": (
                '[Service]\nEnvironment=STEAM_EXTRA_ARGS="-skipinitialbootstrap"\n'
            ),
        }
        for name in handoff._RECOVERY_INPUTS:
            path = self.base / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(vendor.get(path.name, "# fixture\n"))
            pins[name] = hashlib.sha256(path.read_bytes()).hexdigest()
        return pins

    def test_volume_only(self) -> None:
        def selected() -> None:
            build(self.base, self.pico, self.out, steam_volume_only=True)

        with self.assertRaises(SessionAuditError):
            selected()
        with self.assertRaisesRegex(SessionAuditError, "only one"):
            build(
                self.base,
                self.pico,
                self.out,
                steam_volume_only=True,
                frame_recovery_steam_client_env=True,
            )
        pins = self.recovery_inputs()
        drop = Path("etc/systemd/user/steam.service.d")
        fragment = drop / "60-pico4-volume.conf"
        owner = self.pico / drop / "90-owner.conf"
        owner.parent.mkdir(parents=True, exist_ok=True)
        owner.write_text("[Service]\nEnvironment=OWNER=keep\n")
        # The later vendor fragment restores the original effective arguments.
        (owner.parent / "10-owner.conf").write_text(
            "[Service]\nExecStartPre=/legacy\nEnvironment=STEAM_EXTRA_ARGS=-other\n"
        )
        (owner.parent.parent / "other.service").symlink_to("unrelated.service")
        # A lower-priority fragment of the same name has no effect.
        hidden = self.base / "usr/lib/systemd/user/steam.service.d/90-owner.conf"
        hidden.write_text("[Service]\nEnvironment=STEAM_ENABLE_VOLUME_HANDLER=0\n")
        with patch.object(handoff, "_RECOVERY_INPUTS", pins):
            for name in pins:
                file = self.base / name
                original = file.read_bytes()
                file.write_bytes(original + b"# changed\n")
                with self.assertRaisesRegex(SessionAuditError, "Unrecognized"):
                    selected()
                file.write_bytes(original)
            stock = self.out.parent / "stock"
            build(self.base, self.pico, stock)
            selected()
        original = {
            p.relative_to(stock): p.read_bytes()
            for p in stock.rglob("*")
            if p.is_file()
        }
        files = {
            p.relative_to(self.out): p.read_bytes()
            for p in self.out.rglob("*")
            if p.is_file()
        }
        self.assertEqual(
            files,
            {
                **original,
                fragment: b"[Service]\nEnvironment=STEAM_ENABLE_VOLUME_HANDLER=1\n",
            },
        )
        self.assertEqual((self.out / fragment).stat().st_mode & 0o777, 0o644)
        self.assertEqual(owner.read_text(), "[Service]\nEnvironment=OWNER=keep\n")

    def test_volume_conflicts_before_output(self) -> None:
        pins = self.recovery_inputs()
        drop = Path("etc/systemd/user/steam.service.d")
        key = "STEAM_ENABLE_VOLUME_HANDLER"
        early = drop / "10-owner.conf"
        late = drop / "zz.conf"
        for root, path, directive in (
            (self.base, drop / "60-pico4-volume.conf", "Environment=OTHER=1"),
            (self.pico, drop / "disable_bootstrapper.conf", "Environment=OTHER=1"),
            (self.base, drop / "10-owner.conf", f'Environment="{key}=0"'),
            (self.pico, drop / "95-owner.conf", f"Environment={key}=1"),
            (self.pico, drop / "95-owner.conf", "Environment="),
            (self.base, early, "Environment="),
            (self.pico, early, "UnsetEnvironment=STEAM_EXTRA_ARGS"),
            (self.pico, late, "Environment=STEAM_EXTRA_ARGS=-cef-use-vulkan"),
            (self.base, early, "Environment=MESA_LOADER_DRIVER_OVERRIDE=zink"),
            (self.pico, early, "UnsetEnvironment=MESA_GL_VERSION_OVERRIDE"),
            (self.pico, early, "Environment=STEAM_CEF_USE_AUTOMATIC_PROXY=1"),
            (self.base, early, "Environment=STEAM_DESKTOP_APP_AFFINITY_LIST=0xf0"),
            (self.pico, early, "Environment=STEAM_LAUNCH_WRAPPER_AFFINITY_LIST=0xf0"),
            (self.base, drop / "95-owner.conf", "EnvironmentFile=/etc/custom"),
            (self.pico, drop / "95-owner.conf", f"UnsetEnvironment={key}=1"),
            (
                self.base,
                Path("run/systemd/user/service.d/all.conf"),
                f"UnsetEnvironment={key}",
            ),
            (self.pico, drop / "90-launch.conf", "ExecStart=/other"),
        ):
            with (
                self.subTest(path=path, directive=directive),
                patch.object(handoff, "_RECOVERY_INPUTS", pins),
            ):
                conflict = root / path
                conflict.parent.mkdir(parents=True, exist_ok=True)
                conflict.write_text(f"[Service]\n{directive}\n")
                with self.assertRaises(SessionAuditError):
                    build(self.base, self.pico, self.out, steam_volume_only=True)
                self.assertFalse(self.out.exists())
                conflict.unlink()

        # XDG data roots precede the vendor library directories.
        for prefix, assignment in (
            ("usr/local/lib", "OWNER=keep"),
            ("usr/share", f"{key}=0"),
        ):
            path = self.base / prefix / "systemd/user/steam.service.d/90-owner.conf"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f"[Service]\nEnvironment={assignment}\n")
        with (
            patch.object(handoff, "_RECOVERY_INPUTS", pins),
            self.assertRaisesRegex(SessionAuditError, "Conflicting"),
        ):
            build(self.base, self.pico, self.out, steam_volume_only=True)

    def test_volume_0511(self) -> None:
        pins = self.recovery_inputs()
        bootstrap = self.base / _volume.BOOTSTRAP
        bootstrap.unlink()
        del pins[_volume.BOOTSTRAP]
        unit = self.base / _volume.UNIT
        unit.write_text(
            unit.read_text()
            + "ExecStartPre=/usr/bin/cp -u /usr/share/deckard/RUNSTEAM.sh %h/.local/share/Steam/\n"
        )
        pins[_volume.UNIT] = hashlib.sha256(unit.read_bytes()).hexdigest()
        launcher = "usr/share/deckard/RUNSTEAM.sh"
        (self.base / launcher).write_bytes(b"new launcher")
        pins[launcher] = hashlib.sha256(b"new launcher").hexdigest()
        archive = self.base / "usr/lib/steam/steam.tar.zst"
        archive.parent.mkdir(exist_ok=True)
        archive.write_bytes(b"new archive")
        expected = (
            archive.stat().st_size,
            hashlib.sha256(archive.read_bytes()).hexdigest(),
        )
        owner = self.pico / "etc/systemd/user/steam.service.d/90-owner.conf"
        owner.parent.mkdir(parents=True, exist_ok=True)
        stock = self.out.parent / "stock"
        build(self.base, self.pico, stock)
        start = b"#!/bin/bash\n# socket setup\n"
        finish = b'export GAMESCOPE_STATS="$stats"\nexec gamescope\n'
        script = start + b"# Get free space of our home\n# synthetic cleanup\n" + finish
        session_pins = {}
        for name in _login_0511.PINS:
            source = self.base / name
            source.parent.mkdir(parents=True, exist_ok=True)
            if name == _login_0511.LAUNCHER:
                source.write_bytes(script)
            elif name == _login_0511.VR:
                source.write_bytes(
                    b"[Service]\nEnvironment=STEAMVR_SUPPORTS_FAST_DECODE=1\n"
                )
            elif not source.exists():
                source.write_text("# fixture\n")
            session_pins[name] = hashlib.sha256(source.read_bytes()).hexdigest()

        def selected() -> None:
            build(
                self.base,
                self.pico,
                self.out,
                steam_volume_only=True,
                steam_volume_profile="0.5.11",
            )

        with self.assertRaises(SessionAuditError):
            build(self.base, self.pico, self.out, steam_volume_only=True)
        with self.assertRaises(SessionAuditError):
            build(self.base, self.pico, self.out, frame_recovery_steam_client_env=True)
        with self.assertRaises(SessionAuditError):
            build(self.base, self.pico, self.out, steam_volume_profile="0.5.11")
        with (
            patch.object(_volume, "_INPUTS_0511", pins),
            patch.object(_volume, "_ARCHIVE_0511", expected),
            patch.object(_login_0511, "PINS", session_pins),
            patch.object(
                _login_0511, "PROTECTED", hashlib.sha256(start + finish).hexdigest()
            ),
        ):
            with self.assertRaisesRegex(SessionAuditError, "requires"):
                build(self.base, self.pico, self.out)
            with (
                patch.object(_login_0511, "PROTECTED", "0" * 64),
                self.assertRaises(SessionAuditError),
            ):
                selected()
            for path, data in (
                (self.base / _login_0511.LAUNCHER, b"old launcher"),
                (self.base / _login_0511.VR, b"old SteamVR"),
                (self.pico / _login_0511.LAUNCHER, script),
                (self.pico / launcher, b"new launcher"),
                (self.pico / _volume.UNIT, unit.read_bytes()),
                (self.base / "usr/lib/steamos/gamescope-cleanup", b"changed"),
                (self.pico / "etc/systemd/user/gamescope-session.service", b"override"),
                (
                    self.base / "etc/systemd/user/steamvr.service.d/80-disable.conf",
                    b"[Service]\nEnvironment=STEAMVR_SUPPORTS_FAST_DECODE=0\n",
                ),
                (
                    self.pico
                    / "usr/lib/systemd/user/gamescope-.service.d/80-start.conf",
                    b"[Service]\nExecStart=/other\n",
                ),
                (self.pico / _login_0511.BOARD, b"[Service]\nExecStart=/other\n"),
                (bootstrap, b"[Service]\nEnvironment=OTHER=1\n"),
                (self.base / launcher, b"# fixture\n"),
                (archive, b"old archive"),
                (archive, b""),
                (self.pico / "usr/lib/steam/steam.tar.zst", b"new archive"),
            ):
                path.parent.mkdir(parents=True, exist_ok=True)
                saved = path.read_bytes() if path.exists() else None
                path.write_bytes(data)
                with self.subTest(path=path), self.assertRaises(SessionAuditError):
                    selected()
                self.assertFalse(self.out.exists())
                if saved is None:
                    path.unlink()
                else:
                    path.write_bytes(saved)
            for directive in (
                "Environment=STEAM_EXTRA_ARGS=-skipinitialbootstrap",
                "Environment=STEAM_LAUNCH_WRAPPER_AFFINITY_LIST=0xf0",
                "Environment=STEAM_DESKTOP_APP_AFFINITY_LIST=0xf0",
                "Environment=STEAM_CEF_USE_AUTOMATIC_PROXY=1",
                "Environment=STEAM_ENABLE_VOLUME_HANDLER=1",
                "Environment=STEAM_ENABLE_VOLUME_HANDLER=0",
                "UnsetEnvironment=STEAM_ENABLE_VOLUME_HANDLER",
                "ExecStart=/other",
                "ExecStartPre=",
                "ExecStartPre = \nExecStartPre=/usr/bin/cp /other %h/.local/share/Steam/RUNSTEAM.sh",
            ):
                owner.write_text(f"[Service]\n{directive}\n")
                with (
                    self.subTest(directive=directive),
                    self.assertRaises(SessionAuditError),
                ):
                    selected()
                self.assertFalse(self.out.exists())
            shared = self.base / "usr/lib/systemd/user/service.d/90-owner.conf"
            shared.parent.mkdir(parents=True, exist_ok=True)
            shared.write_text("[Service]\nExecStartPre=/other\n")
            owner.unlink()
            with self.assertRaisesRegex(SessionAuditError, "launch override"):
                selected()
            self.assertFalse(self.out.exists())
            # Steam can shadow this fragment, but Gamescope and VR still see it.
            unrelated = "[Unit]\nExecStartPre=/ignored\n[Service]\n# ExecStartPre=\nEnvironment=OWNER=keep\n"
            owner.write_text(unrelated)
            with self.assertRaisesRegex(SessionAuditError, "login fragment"):
                selected()
            shared.unlink()
            selected()

        def contents(folder: Path) -> dict[Path, bytes]:
            return {
                p.relative_to(folder): p.read_bytes()
                for p in folder.rglob("*")
                if p.is_file()
            }

        fragment = Path("etc/systemd/user/steam.service.d/60-pico4-volume.conf")
        self.assertEqual(
            contents(self.out),
            {
                **contents(stock),
                fragment: b"[Service]\nEnvironment=STEAM_ENABLE_VOLUME_HANDLER=1\n",
                Path(_login_0511.LAUNCHER): start + finish,
            },
        )
        self.assertEqual(
            (self.out / _login_0511.LAUNCHER).stat().st_mode & 0o777, 0o755
        )
        self.assertEqual((self.base / _login_0511.LAUNCHER).read_bytes(), script)
        self.assertEqual(owner.read_text(), unrelated)

    def test_volume_alias_and_bom(self) -> None:
        units = self.pico / "etc/systemd/user"
        alias = units / "client.service"
        fragment = units / "client.service.d/90-owner.conf"
        fragment.parent.mkdir(parents=True, exist_ok=True)
        conflict = "[Service]\nEnvironment=STEAM_ENABLE_VOLUME_HANDLER=0\n"
        fragment.write_text(conflict)
        with patch.object(handoff, "_RECOVERY_INPUTS", self.recovery_inputs()):
            for target in ("/usr/lib/systemd/user/steam.service", "steam.service"):
                alias.symlink_to(target)
                with self.assertRaisesRegex(SessionAuditError, "alias"):
                    build(self.base, self.pico, self.out, steam_volume_only=True)
                self.assertFalse(self.out.exists())
                alias.unlink()
            owner = units / "steam.service.d/90-owner.conf"
            owner.parent.mkdir(exist_ok=True)
            owner.write_text("\ufeff" + conflict)
            with self.assertRaisesRegex(SessionAuditError, "byte order mark"):
                build(self.base, self.pico, self.out, steam_volume_only=True)
            self.assertFalse(self.out.exists())

    def test_recovery_client_is_additive_and_requires_reviewed_inputs(self) -> None:
        def selected() -> None:
            build(self.base, self.pico, self.out, frame_recovery_steam_client_env=True)

        with self.assertRaises(SessionAuditError):
            selected()
        self.assertFalse(self.out.exists())
        pins = self.recovery_inputs()
        stock = self.out.parent / "stock"
        build(self.base, self.pico, stock)
        drop = Path("etc/systemd/user/steam.service.d")
        env = drop / "60-pico4-env.conf"
        args = drop / "disable_bootstrapper.conf"
        alias = self.base / "etc/xdg/systemd/user"
        alias.parent.mkdir(parents=True, exist_ok=True)
        (self.base / "etc/systemd/user").mkdir(parents=True, exist_ok=True)
        alias.symlink_to("../../systemd/user")
        with patch.object(handoff, "_RECOVERY_INPUTS", pins):
            for layer, name in ((self.base, env), (self.pico, args)):
                conflict = layer / name
                conflict.parent.mkdir(parents=True, exist_ok=True)
                conflict.write_bytes(b"# owner\n")
                with self.assertRaisesRegex(SessionAuditError, "Conflicting"):
                    selected()
                self.assertFalse(self.out.exists())
                self.assertEqual(conflict.read_bytes(), b"# owner\n")
                conflict.unlink()
            alias.unlink()
            alias.symlink_to("../../missing")
            with self.assertRaisesRegex(SessionAuditError, "Conflicting"):
                selected()
            alias.unlink()
            alias.symlink_to("../../systemd/user")
            shadow = self.pico / "etc/xdg/systemd/user"
            shadow.mkdir(parents=True)
            with self.assertRaisesRegex(SessionAuditError, "Conflicting"):
                selected()
            self.assertFalse(self.out.exists())
            shadow.rmdir()
            selected()

        def files(root: Path) -> dict[Path, bytes]:
            return {
                p.relative_to(root): p.read_bytes()
                for p in root.rglob("*")
                if p.is_file()
            }

        original = files(stock)
        self.assertEqual(
            set(original), {Path(p) for p in (LOGIN, LOGS, ENV, REMAP_DEST_PATH)}
        )
        self.assertEqual(
            files(self.out),
            {
                **original,
                env: handoff.render_inert_steam_env_dropin(separate_args=True),
                args: b'[Service]\nEnvironment="STEAM_EXTRA_ARGS=-skipinitialbootstrap -cef-use-vulkan"\n',
            },
        )
        for name in (env, args):
            self.assertEqual((self.out / name).stat().st_mode & 0o777, 0o644)

    def test_fresh_login_and_existing_settings(self) -> None:
        original = self.doc["layouts"][:-1]
        self.source.write_text(json.dumps({**self.doc, "layouts": original}))
        build(self.base, self.pico, self.out)
        self.assertEqual(
            (
                self.out
                / "usr/lib/systemd/user/steamvr-logs.service.d/60-pico4-seed.conf"
            ).read_bytes(),
            b"[Unit]\nAfter=gamescope-session.service\n",
        )
        self.assertEqual(json.loads(self.source.read_bytes())["layouts"], original)
        self.assertEqual(
            json.loads((self.out / REMAP_DEST_PATH).read_bytes()), self.doc
        )
        self.assertEqual(
            (self.out / ENV).read_bytes(), render_inert_steamvr_env_dropin()
        )
        home = self.out.parent / "fresh home"
        settings = home / ".local/share/Steam/config/steamvr.vrsettings"
        registry = home / ".config/openvr/openvrpaths.vrpath"
        templates = self.pico / "usr/share/pico4"
        for fresh in (True, False):
            for line in (self.out / LOGIN).read_text().splitlines()[1:]:
                args = line.removeprefix("ExecStartPre=").split()
                subprocess.run(
                    [
                        arg.replace("%h", str(home)).replace(
                            "/usr/share/pico4", str(templates)
                        )
                        for arg in args
                    ],
                    check=True,
                )
            if fresh:
                self.assertEqual(
                    settings.read_bytes(), (templates / settings.name).read_bytes()
                )
                self.assertEqual(
                    registry.read_bytes(), (templates / registry.name).read_bytes()
                )
                settings.write_bytes(b"user settings")
                registry.write_bytes(b"user registry")
            else:
                self.assertEqual(settings.read_bytes(), b"user settings")
                self.assertEqual(registry.read_bytes(), b"user registry")

    def test_existing_log_order_refused(self) -> None:
        hook = self.pico / LOGS
        hook.parent.mkdir(parents=True)
        hook.write_text("[Unit]\nBefore=gamescope-session.service\n")
        with self.assertRaisesRegex(SessionAuditError, "Conflicting session hook"):
            build(self.base, self.pico, self.out)
        self.assertFalse(self.out.exists())

    def test_matching_layout_is_not_duplicated(self) -> None:
        build(self.base, self.pico, self.out)
        self.assertEqual(
            json.loads((self.out / REMAP_DEST_PATH).read_bytes()), self.doc
        )
        with self.assertRaises(SessionAuditError):
            build(self.base, self.pico, self.out)

    def test_conflicting_layout_refused_before_output(self) -> None:
        self.doc["layouts"][-1]["priority"] = -1
        self.source.write_text(json.dumps(self.doc))
        with self.assertRaisesRegex(SessionAuditError, "Conflicting Frame"):
            build(self.base, self.pico, self.out)
        self.assertFalse(self.out.exists())
