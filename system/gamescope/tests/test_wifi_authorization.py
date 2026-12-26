# SPDX-License-Identifier: MIT
"""Offline checks of the separate Wi-Fi authorization composition."""

from __future__ import annotations

from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock

from frico_system_gamescope import user_services as services
from frico_system_gamescope.cli import main


class AuthorizationTests(unittest.TestCase):
    def test_requires_exact_user_tree_before_collection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            base = work / "base"
            base.mkdir()
            base.chmod(0o755)
            inputs = work / "inputs"
            inputs.mkdir()
            with (
                mock.patch.object(services, "_collect") as collect,
                self.assertRaisesRegex(services.GamescopeVerifyError, "user-service"),
            ):
                services.compose_wifi_authorization(base, inputs, work / "out")
            collect.assert_not_called()
            self.assertFalse((work / "out").exists())

    def test_refuses_missing_and_wrong_size_inputs(self) -> None:
        if not os.environ.get("FRICO_RS_BIN"):
            self.skipTest("requires the paired host engine")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            package = root / "networkmanager-1.52.1-1.1-aarch64.pkg.tar.zst"
            for case in ("missing", "short", "wrong digest", "symlink"):
                if case == "short":
                    package.write_bytes(b"short")
                elif case == "wrong digest":
                    package.write_bytes(bytes(3770598))
                elif case == "symlink":
                    package.rename(root / "other")
                    package.symlink_to("other")
                with (
                    self.subTest(case=case),
                    self.assertRaises(services.GamescopeBuildError),
                ):
                    services._collect(root, wifi=True)


@unittest.skipUnless(
    os.environ.get("FRICO_WIFI_AUTH_ARCHIVES"), "requires stock archives"
)
class StockAuthorizationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.inputs = Path(os.environ["FRICO_WIFI_AUTH_ARCHIVES"])
        cls.frame = services._collect(cls.inputs, wifi=True)
        cls.entries, _, _ = services._decode(cls.frame, wifi=True)

    def test_separate_frame_and_no_overrides(self) -> None:
        with self.assertRaises(services.GamescopeVerifyError):
            services._decode(self.frame)
        for frame in (
            self.frame[:-1],
            self.frame + b"x",
            b"x" + self.frame[1:],
            self.frame[:-1] + bytes([self.frame[-1] ^ 1]),
        ):
            with self.assertRaises(services.GamescopeVerifyError):
                services._decode(frame, wifi=True)
        for conflict in (next(iter(self.entries)), "usr/lib"):
            with self.assertRaises(services.GamescopeVerifyError):
                services._plan(
                    [{"path": conflict, "kind": "file"}], self.entries, wifi=True
                )

    def test_private_merge_and_readback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            base = work / "source"
            base.mkdir()
            base.chmod(0o755)
            (base / "retained").write_bytes(b"original")
            before = services._hash_tree_as_composed_base(base)
            out = work / "out"
            output = io.StringIO()
            with (
                mock.patch.object(services, "_USER_TREE_SHA256", before),
                mock.patch.object(
                    services, "_collect", return_value=self.frame
                ) as collect,
                redirect_stdout(output),
            ):
                inputs = work / "inputs"
                inputs.mkdir()
                rc = main(
                    [
                        "compose-wifi-authorization",
                        "--base-dir",
                        str(base),
                        "--inputs-dir",
                        str(inputs),
                        "--output",
                        str(out),
                        "--format",
                        "json",
                    ]
                )
                collect.assert_called_once_with(inputs, wifi=True)
            self.assertEqual(rc, 0)
            result = json.loads(output.getvalue())
            self.assertEqual(result["shared_paths"], [])
            self.assertEqual(result["added_files_and_links"], 15)
            self.assertIs(result["account_created"], False)
            self.assertIs(result["service_activation"], False)
            self.assertEqual(services._hash_tree_as_composed_base(base), before)
            merged = out / "base"
            self.assertEqual(
                services._hash_tree_as_composed_base(merged), result["tree_sha256"]
            )
            self.assertEqual((merged / "retained").read_bytes(), b"original")
            for path, entry in self.entries.items():
                target = merged / path
                self.assertEqual(stat.S_IMODE(target.lstat().st_mode), entry.mode)
                self.assertFalse(entry.mode & 0o6000)
                if entry.kind == "symlink":
                    self.assertEqual(os.readlink(target), entry.linkname)
                else:
                    self.assertEqual(target.read_bytes(), entry.data)
            for excluded in (
                "usr/bin/pkexec",
                "usr/lib/polkit-1/polkit-agent-helper-1",
                "etc/passwd",
                "etc/group",
                "etc/polkit-1/rules.d",
                "etc/systemd",
            ):
                self.assertFalse(os.path.lexists(merged / excluded))
