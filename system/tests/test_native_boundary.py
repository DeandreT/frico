# SPDX-License-Identifier: MIT
"""Exercise the overlay bridge through the paired production executable."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from frico_system import native_boundary
from frico_system.integrity import IntegrityError, verify_overlay_manifest
from frico_system.vfs import VirtualRootFS

_PROTOCOL = "frico.artifact.bridge.v1"
_UNAVAILABLE = "offline Rust artifact engine is unavailable or incompatible"
_SOURCE_ROOT = Path(__file__).resolve().parents[1] / "src"
_FILE = "templates/example.conf"


class TestOverlayBoundary(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory(prefix="frico-artifact-")
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.overlay = self.root / "overlay"
        self.manifest = self.overlay / "manifest.json"
        self.listed = self.overlay / _FILE
        self.listed.parent.mkdir(parents=True)
        self.listed.write_bytes(b"fixture\n")
        self.pin = self.write_manifest()

    def write_manifest(self, **fields: object) -> str:
        item = {
            "relative_path": _FILE,
            "sha256": hashlib.sha256(b"fixture\n").hexdigest(),
            "size_bytes": 8,
            **fields,
        }
        raw = json.dumps(
            {"staged_files": [item], "skeleton_kind": {"kind": "fixture"}}
        ).encode()
        self.manifest.write_bytes(raw)
        return hashlib.sha256(raw).hexdigest()

    def test_report_and_vfs_preserve_evidence_and_reject_tampering(self) -> None:
        report = verify_overlay_manifest(
            self.overlay, expected_manifest_sha256=f" {self.pin.upper()} "
        )
        self.assertEqual(
            report,
            {
                "manifest_sha256": self.pin,
                "verified_files": [_FILE],
                "implied_dirs": ["templates"],
                "allowed_files": {"manifest.json", _FILE},
                "skeleton_kind": {"kind": "fixture"},
            },
        )
        vfs = VirtualRootFS(self.root / "blobs")
        summary = vfs.add_local_directory(
            self.overlay,
            target_prefix="usr/share/frico",
            manifest_sha256=self.pin,
        )
        self.assertTrue(summary["overlay_manifest_verified"])
        self.assertIn("usr/share/frico/manifest.json", vfs.entries)
        self.listed.write_text("tampered", encoding="utf-8")
        with self.assertRaisesRegex(
            IntegrityError, "SHA-256 mismatch for overlay file"
        ):
            VirtualRootFS(self.root / "blobs-bad").add_local_directory(
                self.overlay, manifest_sha256=self.pin
            )

    def test_types_confinement_and_size_refusals(self) -> None:
        with self.assertRaisesRegex(
            IntegrityError, "SHA-256 mismatch for overlay manifest.json"
        ):
            verify_overlay_manifest(self.overlay, expected_manifest_sha256="0" * 64)
        self.write_manifest(relative_path="../outside")
        with self.assertRaisesRegex(IntegrityError, "Unsafe relative_path"):
            verify_overlay_manifest(self.overlay)
        self.write_manifest(relative_path="templates/a\\b")
        with self.assertRaisesRegex(IntegrityError, "Unsafe character"):
            verify_overlay_manifest(self.overlay)
        self.write_manifest(size_bytes=True)
        with self.assertRaisesRegex(IntegrityError, "Invalid size_bytes True"):
            verify_overlay_manifest(self.overlay)
        self.write_manifest(size_bytes=1)
        with self.assertRaisesRegex(IntegrityError, "Size mismatch"):
            verify_overlay_manifest(self.overlay)
        self.write_manifest()
        self.listed.unlink()
        os.mkfifo(self.listed)
        with self.assertRaisesRegex(IntegrityError, "Refusing non-regular file"):
            verify_overlay_manifest(self.overlay)
        self.listed.unlink()
        self.listed.symlink_to(self.manifest)
        with self.assertRaisesRegex(IntegrityError, "Cannot safely open"):
            verify_overlay_manifest(self.overlay)
        self.listed.unlink()
        self.listed.parent.rmdir()
        self.listed.parent.symlink_to(self.root, target_is_directory=True)
        with self.assertRaisesRegex(IntegrityError, "traverses symlink directory"):
            verify_overlay_manifest(self.overlay)
        self.listed.parent.unlink()
        self.manifest.unlink()
        with self.assertRaisesRegex(IntegrityError, "Overlay manifest not found"):
            verify_overlay_manifest(self.overlay)
        with self.manifest.open("wb") as out:
            out.truncate(4 * 1024 * 1024 + 1)
        with self.assertRaisesRegex(IntegrityError, "exceeds size limit"):
            verify_overlay_manifest(self.overlay)

    def test_filesystem_path_bytes_round_trip(self) -> None:
        odd_root = self.root / os.fsdecode(b"overlay-\xff")
        self.overlay.rename(odd_root)
        self.assertEqual(verify_overlay_manifest(odd_root)["manifest_sha256"], self.pin)
        odd_name = os.fsdecode(b"unlisted-\xff")
        (odd_root / odd_name).touch()
        with self.assertRaises(IntegrityError) as failure:
            verify_overlay_manifest(odd_root)
        self.assertEqual(
            str(failure.exception),
            f"Verified overlay contains unlisted file: {odd_name!r}",
        )

    def test_invalid_request_and_bounded_output(self) -> None:
        for payload in (b"{", b" " * (64 * 1024 + 1), b'{"operation":"unknown"}'):
            with self.subTest(length=len(payload)):
                returncode, stdout = native_boundary._run_request(payload)
                self.assertEqual(returncode, 2)
                self.assertEqual(
                    json.loads(stdout),
                    {"protocol": _PROTOCOL, "error": {"code": "INVALID_REQUEST"}},
                )
        with (
            patch.object(native_boundary, "_RESPONSE_LIMIT", 32),
            self.assertRaisesRegex(IntegrityError, _UNAVAILABLE),
        ):
            verify_overlay_manifest(self.overlay)
        with self.assertRaisesRegex(IntegrityError, _UNAVAILABLE):
            verify_overlay_manifest(Path("x" * (64 * 1024)))

    def test_raw_request_refuses_symlink_root_even_with_directory_suffix(self) -> None:
        link = self.root / "link"
        link.symlink_to(self.overlay, target_is_directory=True)
        for suffix in ("", "/", "/."):
            with self.subTest(suffix=suffix):
                payload = {
                    "operation": "verify_overlay_manifest",
                    "overlay_dir_hex": os.fsencode(f"{link}{suffix}").hex(),
                    "expected_manifest_sha256": self.pin,
                }
                returncode, stdout = native_boundary._run_request(
                    json.dumps(payload).encode()
                )
                self.assertEqual(returncode, 2)
                self.assertNotIn(os.fsencode(link), stdout)
                self.assertEqual(
                    json.loads(stdout),
                    {"protocol": _PROTOCOL, "error": {"code": "OVERLAY_DIR_SYMLINK"}},
                )

    def test_missing_unpaired_and_untrusted_engine(self) -> None:
        trusted = Path(
            os.environ.get("FRICO_RS_BIN", Path(sys.prefix) / "bin/frico-rs")
        )
        substitute = self.root / "frico-rs"
        for configured in ("frico-rs", str(substitute)):
            with (
                patch.dict(os.environ, FRICO_RS_BIN=configured),
                self.assertRaisesRegex(IntegrityError, _UNAVAILABLE),
            ):
                verify_overlay_manifest(self.overlay)
        with patch.dict(os.environ, FRICO_RS_BIN=str(substitute)):
            substitute.symlink_to(trusted)
            with self.assertRaisesRegex(IntegrityError, _UNAVAILABLE):
                verify_overlay_manifest(self.overlay)
            substitute.unlink()
            shutil.copyfile(trusted, substitute)
            substitute.chmod(0o777)
            with self.assertRaisesRegex(IntegrityError, _UNAVAILABLE):
                verify_overlay_manifest(self.overlay)

    def test_unknown_response_fails_closed(self) -> None:
        cases = [
            (0, b""),
            (0, b"not JSON"),
            (0, b'{"protocol":"frico.artifact.bridge.v2","result":{}}'),
            (0, b'{"protocol":"frico.artifact.bridge.v1","result":{}}'),
            (
                0,
                b'{"protocol":"frico.artifact.bridge.v1","protocol":"frico.artifact.bridge.v1","result":{}}',
            ),
            (
                2,
                b'{"protocol":"frico.artifact.bridge.v1","error":{"code":"NEW_REFUSAL"}}',
            ),
            (
                0,
                b'{"protocol":"frico.artifact.bridge.v1","error":{"code":"MANIFEST_EMPTY"}}',
            ),
            (
                2,
                b'{"protocol":"frico.artifact.bridge.v1","error":{"code":"FILE_NOT_REGULAR","file":"manifest"}}',
            ),
            (
                2,
                b'{"protocol":"frico.artifact.bridge.v1","error":{"code":"UNLISTED_FILE","path":" z"}}',
            ),
        ]
        for status, stdout in cases:
            with (
                self.subTest(status=status, stdout=stdout),
                self.assertRaises(native_boundary.ArtifactEngineUnavailable),
            ):
                native_boundary._decode_response(status, stdout, self.overlay)

    def test_standalone_cli_plan_uses_sibling_engine_and_keeps_relative_input(
        self,
    ) -> None:
        shadow = self.root / "frico"
        shadow.mkdir()
        (shadow / "__init__.py").write_text(
            "raise AssertionError('cwd import')\n", encoding="utf-8"
        )
        argv = (
            sys.executable,
            "-m",
            "frico_system",
            "plan",
            "--verified-overlay-dir",
            "overlay:usr/share/frico",
            "--format",
            "json",
        )
        env = {**os.environ, "PYTHONPATH": str(_SOURCE_ROOT)}
        good = subprocess.run(
            argv, cwd=self.root, env=env, capture_output=True, timeout=10, check=False
        )
        self.assertEqual(good.returncode, 0, good.stderr)
        overlay = json.loads(good.stdout)["overlays"][0]
        self.assertTrue(overlay["manifest_verified"])
        self.assertEqual(overlay["manifest_sha256"], self.pin)
        self.assertEqual(overlay["verified_file_count"], 1)
        (self.overlay / "unexpected").touch()
        bad = subprocess.run(
            argv, cwd=self.root, env=env, capture_output=True, timeout=10, check=False
        )
        self.assertEqual(bad.returncode, 2, bad.stderr)
        overlay = json.loads(bad.stdout)["overlays"][0]
        self.assertFalse(overlay["manifest_verified"])
        self.assertIn("Verified overlay contains unlisted file", overlay["error"])
