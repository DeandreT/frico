# SPDX-License-Identifier: MIT
"""Offline controls for the x86-64 OpenXR IPC runtime recipe."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from frico_xr_driver import reproduce_openxr_client as client
from frico_xr_driver._smoke_manifest import DriverSmokeError


class OpenxrClientTests(unittest.TestCase):
    def test_missing_or_wrong_annotated_tag_refused_before_cmake(self) -> None:
        commit = client.recipe.MONADO_COMMIT
        with patch.object(
            client, "_run", return_value=f"{commit}\n{commit}\n{commit}\n".encode()
        ) as run:
            with self.assertRaisesRegex(DriverSmokeError, "annotated tag"):
                client._verify_git([])
            self.assertEqual(run.call_count, 1)

    def test_same_name_different_tag_object_is_refused(self) -> None:
        commit = client.recipe.MONADO_COMMIT
        refs = f"{commit}\n{client.TAG_OBJECT}\n{commit}\n".encode()
        with (
            patch.object(client, "_run", side_effect=[refs, b"tag v25.1.0\n"]),
            self.assertRaisesRegex(DriverSmokeError, "tag object"),
        ):
            client._verify_git([])

    def test_foreign_library_never_published(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            foreign = root / "foreign.so"
            foreign.write_bytes(bytes(client.SIZE))
            output = root / client.CLIENT
            with (
                patch.object(client, "_build", return_value=foreign),
                self.assertRaisesRegex(DriverSmokeError, "SHA-256"),
            ):
                client.reproduce(
                    checkout=root / "checkout",
                    monado_tarball=root / "monado.tar.gz",
                    overpressure_tarball=root / "overpressure.tar.gz",
                    work_dir=root / "work",
                    output=output,
                )
            self.assertFalse(output.exists())
            self.assertEqual(list((root / "work").iterdir()), [])

    def test_inputs_verified_before_using_git_or_build_tools(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "monado.tar.gz"
            archive.write_bytes(b"wrong upstream archive")
            with patch.object(client, "_run") as run:
                with self.assertRaisesRegex(DriverSmokeError, "size mismatch"):
                    client._build(root, root / "clone", archive, root / "patches")
                run.assert_not_called()
