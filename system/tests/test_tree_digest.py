# SPDX-License-Identifier: MIT
"""Legacy golden identities and real paired-engine transport regressions."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import tempfile
from typing import Literal
import unittest
from unittest import mock

from frico_system import native_boundary
from frico_system.integrity import (
    IntegrityError,
    TreeDigestEntry,
    canonical_tree_sha256,
    normalize_sha256,
)


class TreeDigestTests(unittest.TestCase):
    def test_fixed_legacy_golden_identities(self) -> None:
        # Intentionally unordered. The legacy hasher sorts UTF-8 names without
        # normalization and writes the link's literal text, including LF.
        rows = [
            TreeDigestEntry(
                "é/link", "symlink", 0o777, linkname="../z/./file -> exact\nnext"
            ),
            TreeDigestEntry("tmp", "dir", 0o1777),
            TreeDigestEntry("z/file", "file", 0o640, 8193, "0123456789abcdef" * 4),
            TreeDigestEntry("proc", "dir", 0o555),
        ]
        legacy = (
            (
                "minimal",
                "fb409cc1a2e27a2c6493e47c95463754d12ae9df2a97b56dbfd7874581bb4ce5",
            ),
            (
                "xr-extended",
                "ccbfe764cea3b9999b03994df12f954a56751fbdb05bbf71904b2598903ec1ec",
            ),
            (
                "pico4-runtime",
                "61dcb5b28713d9c6be03ffe3c2639e09229fcedff45cf8e5bccb3d42bf96cbf2",
            ),
        )
        for profile, digest in legacy:
            with self.subTest(profile=profile):
                self.assertEqual(
                    canonical_tree_sha256("clean-base", rows, profile=profile), digest
                )
        self.assertEqual(
            canonical_tree_sha256("gamescope-overlay", rows),
            "0c71218be8b9aeb5588eab3cd4197b8d331f4aef5fb3346843a97217e4eb0e10",
        )
        self.assertEqual(
            canonical_tree_sha256("composed-base", rows),
            "9ec91e589a1642bd15ff8229e8db47f9e69cf76c2ffeacce2b2f69135f292144",
        )

    def test_large_logical_record_uses_one_paired_request(self) -> None:
        # Place a multibyte character across the first 64 KiB boundary.
        path = "a" * (64 * 1024 - 12) + "é/end"
        rows = [TreeDigestEntry(path, "dir", 0o750), TreeDigestEntry("z", "dir", 0o755)]
        legacy = hashlib.sha256(
            f"frico-composed-base-v1\npico4-runtime+gamescope-xwayland\n"
            f"D 0750 {path}\nD 0755 z\n".encode()
        ).hexdigest()
        with mock.patch.object(
            native_boundary, "_run_request", wraps=native_boundary._run_request
        ) as run:
            self.assertEqual(canonical_tree_sha256("composed-base", rows), legacy)
        run.assert_called_once()
        self.assertGreater(len(run.call_args.args[0]), 64 * 1024)

    def test_missing_and_legacy_engine_refuse(self) -> None:
        rows = [TreeDigestEntry("proc", "dir", 0o555)]
        expected = "engine is unavailable or incompatible"
        with (
            tempfile.TemporaryDirectory(prefix="frico-tree-") as directory,
            mock.patch.dict(
                os.environ, {"FRICO_RS_BIN": str(Path(directory) / "frico-rs")}
            ),
            self.assertRaisesRegex(IntegrityError, expected),
        ):
            canonical_tree_sha256("gamescope-overlay", rows)

        original = native_boundary._run_request

        def legacy_request(
            payload: bytes,
            *,
            output_limit: int | None = None,
            command: Literal["python-v1", "tree-digest-python-v1"] = "python-v1",
        ) -> tuple[int, bytes]:
            self.assertEqual(command, "tree-digest-python-v1")
            return original(payload, output_limit=output_limit)

        with (
            mock.patch.object(
                native_boundary, "_run_request", side_effect=legacy_request
            ),
            self.assertRaisesRegex(IntegrityError, expected),
        ):
            canonical_tree_sha256("gamescope-overlay", rows)
        self.assertEqual(normalize_sha256("a" * 64), "a" * 64)
