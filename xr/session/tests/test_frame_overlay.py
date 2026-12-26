# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Exercise the packaged session's first-login commands with a private home."""

import json
from pathlib import Path
import subprocess
import tempfile
import unittest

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
