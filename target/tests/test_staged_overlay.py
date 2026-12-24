# SPDX-License-Identifier: MIT
"""Paired target-tree verification against synthetic staged files."""

from __future__ import annotations

from collections.abc import Sequence
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from frico_target import verifier
from frico_target._staged_overlay import (
    OverlayReport,
    StagedTreeRefusal,
    verify_target_tree,
)
from frico_target.stager import IN_OVERLAY_MANIFEST_REL, compute_overlay_tree_sha256


class TestStagedOverlay(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory(prefix="frico-target-tree-")
        self.addCleanup(scratch.cleanup)
        self.stage = Path(scratch.name) / "stage"
        self.stage.mkdir(mode=0o700)
        self.overlay = self.stage / "overlay"
        package = {
            "pkgname": "synthetic",
            "pkgver": "1.0",
            "filename": "synthetic.pkg.tar",
            "arch": "aarch64",
            "sha256": "a" * 64,
            "licenses": ["MIT"],
            "staged_entry_count": 2,
        }
        self.manifest: dict[str, object] = {
            "schema_version": 1,
            "generator": "frico_target",
            "frico_license": "MIT",
            "boot_ready": False,
            "flashable_image": False,
            "profile": "custom",
            "upstream_pin": {
                "repository": "fixture",
                "tag": "fixture",
                "commit": "fixture",
                "sha256sums_sha256": "b" * 64,
            },
            "packages": [package],
        }
        embedded = self.write_file(
            IN_OVERLAY_MANIFEST_REL, json.dumps(self.manifest).encode(), "frico_target"
        )
        self.payload_path = "usr/share/example/π"
        self.payload = self.overlay / self.payload_path
        self.payload_data = b"synthetic file\n"
        regular = self.write_file(self.payload_path, self.payload_data, "synthetic")
        target = "/" + self.payload_path
        self.link = self.overlay / "usr/share/example/link"
        self.link.symlink_to(target)
        self.link_record = {
            "relative_path": "usr/share/example/link",
            "kind": "symlink",
            "mode": "0777",
            "size_bytes": len(target.encode()),
            "linkname": target,
            "source_package": "synthetic",
            "license": "MIT",
        }
        self.records = sorted(
            [regular, embedded, self.link_record],
            key=lambda record: record["relative_path"],
        )
        self.write_manifest()

    def write_file(
        self, rel: str, content: bytes, package: str
    ) -> dict[str, str | int]:
        path = self.overlay / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        for parent in path.parents:
            if parent == self.stage:
                break
            parent.chmod(0o755)
        path.write_bytes(content)
        path.chmod(0o644)
        return {
            "relative_path": rel,
            "kind": "file",
            "mode": "0644",
            "size_bytes": len(content),
            "sha256": hashlib.sha256(content).hexdigest(),
            "source_package": package,
            "license": "MIT",
        }

    def write_manifest(self) -> None:
        self.manifest["staged_files"] = self.records
        self.manifest["staged_entry_count"] = len(self.records)
        self.tree_sha = compute_overlay_tree_sha256(self.records)
        self.manifest["overlay_tree_sha256"] = self.tree_sha
        (self.stage / "manifest.json").write_text(
            json.dumps(self.manifest), encoding="utf-8"
        )

    def test_exact_link_and_digest_use_one_pinned_request(self) -> None:
        from frico_system import native_boundary

        with (
            patch.object(
                native_boundary, "_run_request", wraps=native_boundary._run_request
            ) as requests,
            patch.object(subprocess, "Popen", wraps=subprocess.Popen) as launches,
        ):
            result = verifier.verify_staged_target(
                self.stage, expected_tree_sha256=self.tree_sha
            )
        self.assertTrue(result["verified"], result["errors"])
        self.assertEqual(
            result["overlay_tree_sha256"], self.manifest["overlay_tree_sha256"]
        )
        self.assertEqual((result["checked_files"], result["checked_symlinks"]), (2, 1))
        self.assertEqual(result["verification_scope"], "pinned_manifest_and_policy")
        self.assertFalse(result["proves_release_authenticity"])
        requests.assert_called_once()
        launches.assert_called_once()
        self.assertEqual(len(launches.call_args.kwargs["pass_fds"]), 1)
        request = json.loads(requests.call_args.args[0])
        self.assertEqual(
            request,
            {
                "operation": "verify_staged_tree",
                "policy": "target_overlay",
                "root_hex": os.fsencode(self.stage).hex(),
                "manifest_sha256": result["manifest_sha256"],
                "file_limit": None,
            },
        )
        with self.assertRaisesRegex(StagedTreeRefusal, "exact manifest"):
            verify_target_tree(self.stage, "0" * 64, [], [], None)

    def test_refuses_tampering_and_declared_link_length(self) -> None:
        self.payload.write_bytes(b"wrong digest and length")
        result = verifier.verify_staged_target(self.stage)
        self.assertFalse(result["verified"])
        self.assertTrue(any("SHA-256 mismatch" in error for error in result["errors"]))
        self.assertTrue(any("Size mismatch" in error for error in result["errors"]))
        self.payload.write_bytes(self.payload_data)
        self.link_record["size_bytes"] = 1
        self.write_manifest()
        self.assertFalse(verifier.verify_staged_target(self.stage)["verified"])

    def test_virtual_absolute_link_is_not_followed_by_xr_host_checks(self) -> None:
        self.link.unlink()
        rel = "usr/share/steamvr-monado/driver.vrdrivermanifest"
        link = self.overlay / rel
        link.parent.mkdir(mode=0o755)
        link.parent.chmod(0o755)
        link.symlink_to("/virtual/driver")
        self.link_record.update(
            relative_path=rel,
            linkname="/virtual/driver",
            size_bytes=len("/virtual/driver"),
        )
        self.records.sort(key=lambda record: record["relative_path"])
        self.write_manifest()
        self.assertTrue(
            verifier.verify_staged_target(self.stage, validate_xr=False)["verified"]
        )
        with patch.object(verifier, "validate_staged_xr_contract") as xr:
            result = verifier.verify_staged_target(self.stage)
        xr.assert_not_called()
        self.assertFalse(result["verified"])
        self.assertFalse(result["xr_contract_validation"]["checked"])

    def test_policy_read_refuses_replaced_inode_with_identical_bytes(self) -> None:
        verify = verifier.verify_target_tree

        def replace_after_verification(
            stage: Path,
            manifest_sha: str,
            paths: Sequence[str],
            files: Sequence[int],
            file_limit: tuple[int, int] | None,
        ) -> OverlayReport:
            report = verify(stage, manifest_sha, paths, files, file_limit)
            replacement = self.payload.with_name("replacement")
            replacement.write_bytes(self.payload_data)
            replacement.chmod(0o644)
            replacement.replace(self.payload)
            return report

        with patch.object(
            verifier, "verify_target_tree", side_effect=replace_after_verification
        ):
            result = verifier.verify_staged_target(self.stage)
        self.assertFalse(result["verified"])
        self.assertTrue(
            any(
                "changed after staged-tree verification" in error
                for error in result["errors"]
            ),
            result["errors"],
        )

    def test_direct_cli_refuses_unavailable_engine(self) -> None:
        result = subprocess.run(
            [
                sys.executable,
                "-B",
                "-m",
                "frico_target",
                "verify",
                str(self.stage),
                "--format",
                "json",
            ],
            env={**os.environ, "FRICO_RS_BIN": str(self.stage / "absent-frico-rs")},
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertIn(
            "offline Rust artifact engine is unavailable",
            json.loads(result.stderr)["error"],
        )
