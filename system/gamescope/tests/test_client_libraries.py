# SPDX-License-Identifier: MIT
"""Client library selection tests and an opt-in, real ARM64 loader fixture."""

from __future__ import annotations

from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from frico_system_gamescope import client_libraries as client
from frico_system_gamescope.cli import main


class ClientLibraryTests(unittest.TestCase):
    def test_exact_selection(self) -> None:
        pins = client._pins()
        files = [name for pin in pins for name in pin.extract_files]
        self.assertEqual(len(files), len(set(files)))
        self.assertEqual(
            [pin.name for pin in pins if pin.role == "reused_from_base"], ["libxcb"]
        )
        for pin in pins:
            self.assertEqual(pin.arch, "aarch64")
            self.assertTrue(pin.licenses)
            for name in pin.extract_files:
                self.assertRegex(
                    name,
                    r"^usr/(lib/lib[^/]+\.so\.[0-9.]+|share/licenses/[^/]+/COPYING)$",
                )
        for soname in client._SYMBOLS:
            self.assertIn(f"usr/lib/{soname}", files)

    def test_conflicting_base_refused_before_loading(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            base = work / "base"
            lib = base / "usr/lib"
            lib.mkdir(parents=True)
            (work / "inputs").mkdir()
            link = lib / "libibus-1.0.so.5"
            link.symlink_to("absent")
            with (
                mock.patch.object(client._sandbox, "_closed_runner") as runner,
                self.assertRaises(client.GamescopeVerifyError),
            ):
                client.compose_client_libraries(
                    base, [work / "inputs"], work / "out", probe_loader=True
                )
            runner.assert_not_called()
            self.assertEqual(os.readlink(link), "absent")
            self.assertFalse((work / "out").exists())

    def test_bad_archive_rejected_before_extract(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            inputs = Path(tmp)
            (inputs / client._pins()[0].filename).write_bytes(b"wrong package")
            with (
                mock.patch.object(
                    client._archives, "_extract_selected_entries"
                ) as unpack,
                self.assertRaises(client.GamescopeBuildError),
            ):
                client._extract((inputs,))
            unpack.assert_not_called()

    @unittest.skipUnless(
        os.environ.get("FRICO_CLIENT_LIBRARY_FIXTURE"),
        "requires an explicit FOSS Gamescope composition and pinned archives",
    )
    def test_real_arm64_load_and_negative_controls(self) -> None:
        fixture = Path(os.environ["FRICO_CLIENT_LIBRARY_FIXTURE"])
        source = fixture / "composed/base"
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "result"
            output = io.StringIO()
            with redirect_stdout(output):
                status = main(
                    [
                        "compose-client-libraries",
                        "--base-dir",
                        str(source),
                        "--inputs-dir",
                        str(fixture / "basepkgs"),
                        "--inputs-dir",
                        str(fixture / "clientpkgs"),
                        "--output",
                        str(out),
                        "--probe-loader",
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(status, 0)
            result = json.loads(output.getvalue())
            self.assertTrue(result["loader_verified"])
            self.assertFalse(result["client_executed"])
            self.assertEqual(
                client._hash_tree_as_composed_base(source),
                client.TRUSTED_SHIPPED_COMPOSED_BASE_TREE_SHA256,
            )
            # Remove only known symlinks in this test's freshly verified private output.
            # No test-supplied or owner code is introduced into the guest.
            root = out / "base"
            for victim, consumer in (
                ("libxcb-render.so.0", "libgtk-x11-2.0.so.0"),
                ("libibus-1.0.so.5", "libibus-1.0.so.5"),
            ):
                link = root / "usr/lib" / victim
                target = os.readlink(link)
                link.unlink()
                try:
                    with self.assertRaisesRegex(client.GamescopeVerifyError, consumer):
                        client._probe_verified(root)
                finally:
                    link.symlink_to(target)
            with (
                mock.patch.dict(
                    client._SYMBOLS, {"libibus-1.0.so.5": ("ibus_missing_test_symbol",)}
                ),
                self.assertRaisesRegex(
                    client.GamescopeVerifyError, "ibus_missing_test_symbol"
                ),
            ):
                client._probe_verified(root)
            self.assertEqual(client._hash_tree_as_composed_base(root), client._TREE_SHA)
