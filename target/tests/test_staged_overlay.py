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
    FileStamp,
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

    def cli_verify(
        self, *options: str, **environment: str
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                sys.executable,
                "-B",
                "-m",
                "frico_target",
                "verify",
                str(self.stage),
                "--format",
                "json",
                *options,
            ],
            env={**os.environ, **environment},
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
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
                "expected_tree_sha256": self.tree_sha,
                "file_limit": None,
            },
        )
        with self.assertRaisesRegex(StagedTreeRefusal, "exact manifest"):
            verify_target_tree(self.stage, "0" * 64, [], [], None)

    def test_cli_manifest_and_tree_pin_reports(self) -> None:
        manifest_pin = hashlib.sha256(
            (self.stage / "manifest.json").read_bytes()
        ).hexdigest()
        unpinned = self.cli_verify()
        self.assertEqual((unpinned.returncode, unpinned.stderr), (0, ""))
        baseline = json.loads(unpinned.stdout)
        self.assertEqual(baseline["manifest_sha256"], manifest_pin)
        self.assertEqual(
            baseline["verification_scope"], "self_supplied_manifest_and_policy"
        )

        tree_pin = self.tree_sha
        wrong_manifest, wrong_tree = "0" * 64, "1" * 64
        manifest_error = (
            f"manifest.json SHA-256 mismatch against expected pin: expected {wrong_manifest}, "
            f"got {manifest_pin}"
        )
        tree_error = f"overlay_tree_sha256 mismatch against expected pin: expected {wrong_tree}, got {tree_pin!r}"
        for manifest, tree, errors in (
            (f"\x1c{manifest_pin.upper()}\u00a0", None, []),
            (None, f" {tree_pin.upper()} ", []),
            (manifest_pin, tree_pin, []),
            (wrong_manifest, tree_pin, [manifest_error]),
            (manifest_pin, wrong_tree, [tree_error]),
            (wrong_manifest, wrong_tree, [manifest_error, tree_error]),
            (
                "not-a-manifest-pin",
                "not-a-tree-pin",
                [
                    "Invalid expected_manifest_sha256: 'not-a-manifest-pin'",
                    "Invalid expected_tree_sha256: 'not-a-tree-pin'",
                ],
            ),
        ):
            with self.subTest(manifest=manifest, tree=tree):
                options = []
                if manifest is not None:
                    options.extend(("--expected-manifest-sha256", manifest))
                if tree is not None:
                    options.extend(("--expected-tree-sha256", tree))
                result = self.cli_verify(*options)
                self.assertEqual(
                    (result.returncode, result.stderr), (2 if errors else 0, "")
                )
                expected = baseline | {"verified": not errors, "errors": errors}
                if not errors:
                    expected.update(
                        verification_scope="pinned_manifest_and_policy",
                        authenticity_note=verifier._AUTHENTICITY_NOTE_PINNED,
                    )
                self.assertEqual(json.loads(result.stdout), expected)

    def test_replaced_manifest_uses_original_bytes_for_external_pin(self) -> None:
        path = self.stage / "manifest.json"
        original = path.read_bytes()
        changed = original + b"\n"
        observed = hashlib.sha256(original).hexdigest()
        replacement_pin = hashlib.sha256(changed).hexdigest()
        read = verifier.read_confined_regular

        def replace_after_read(
            root_fd: int,
            rel: str,
            limit: int,
            stamp: FileStamp | None = None,
        ) -> bytes:
            raw = read(root_fd, rel, limit, stamp)
            if rel == "manifest.json":
                replacement = path.with_name("replacement")
                replacement.write_bytes(changed)
                replacement.replace(path)
            return raw

        from frico_system import native_boundary

        for expected in (observed, replacement_pin):
            with self.subTest(expected=expected):
                path.write_bytes(original)
                with (
                    patch.object(
                        verifier,
                        "read_confined_regular",
                        side_effect=replace_after_read,
                    ) as reads,
                    patch.object(
                        native_boundary,
                        "_run_request",
                        wraps=native_boundary._run_request,
                    ) as requests,
                ):
                    result = verifier.verify_staged_target(
                        self.stage,
                        expected_manifest_sha256=expected,
                        validate_xr=False,
                    )
                self.assertFalse(result["verified"])
                self.assertEqual(result["manifest_sha256"], observed)
                self.assertIn(
                    "Staged tree could not use the exact manifest.json bytes",
                    result["errors"],
                )
                self.assertEqual(
                    result["verification_scope"],
                    "pinned_manifest_and_policy"
                    if expected == observed
                    else "self_supplied_manifest_and_policy",
                )
                if expected == replacement_pin:
                    self.assertIn(
                        f"manifest.json SHA-256 mismatch against expected pin: expected {expected}, got {observed}",
                        result["errors"],
                    )
                self.assertEqual(
                    [call.args[1] for call in reads.call_args_list].count(
                        "manifest.json"
                    ),
                    1,
                )
                self.assertEqual(requests.call_count, 2)
                frame, tree = [call.args[0] for call in requests.call_args_list]
                self.assertEqual(
                    frame,
                    b"frico.manifest-pin.v1\0" + expected.encode("ascii") + original,
                )
                self.assertEqual(json.loads(tree)["manifest_sha256"], observed)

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
            *,
            expected_tree_sha256: str | None = None,
        ) -> OverlayReport:
            report = verify(
                stage,
                manifest_sha,
                paths,
                files,
                file_limit,
                expected_tree_sha256=expected_tree_sha256,
            )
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
        pin = hashlib.sha256((self.stage / "manifest.json").read_bytes()).hexdigest()
        for options in ((), ("--expected-manifest-sha256", pin)):
            with self.subTest(options=options):
                result = self.cli_verify(
                    *options, FRICO_RS_BIN=str(self.stage / "absent-frico-rs")
                )
                self.assertEqual((result.returncode, result.stdout), (1, ""))
                self.assertIn(
                    "offline Rust artifact engine is unavailable",
                    json.loads(result.stderr)["error"],
                )

    def test_cli_invalid_json_preserves_parse_refusal(self) -> None:
        path = self.stage / "manifest.json"
        path.write_bytes(b"{ invalid JSON")
        result = self.cli_verify(
            "--expected-manifest-sha256",
            "0" * 64,
            FRICO_RS_BIN=str(self.stage / "absent-frico-rs"),
        )
        self.assertEqual((result.returncode, result.stdout), (1, ""))
        self.assertIn(
            f"Cannot parse {path}: invalid UTF-8/JSON",
            json.loads(result.stderr)["error"],
        )

    def test_cli_schema_refusal_requires_engine_to_report_a_manifest_pin_match(
        self,
    ) -> None:
        raw = b'{"staged_files":[]}'
        (self.stage / "manifest.json").write_bytes(raw)
        expected = hashlib.sha256(raw).hexdigest()
        options = ("--expected-manifest-sha256", expected)

        missing = self.cli_verify(
            *options, FRICO_RS_BIN=str(self.stage / "absent" / "frico-rs")
        )
        self.assertEqual((missing.returncode, missing.stdout), (1, ""))
        self.assertEqual(
            json.loads(missing.stderr),
            {
                "error": (
                    "The offline Rust artifact engine is unavailable or incompatible."
                )
            },
        )

        paired = self.cli_verify(*options)
        self.assertEqual((paired.returncode, paired.stderr), (2, ""))
        report = json.loads(paired.stdout)
        self.assertFalse(report["verified"])
        self.assertEqual(report["verification_scope"], "pinned_manifest_and_policy")
        self.assertEqual(report["manifest_sha256"], expected)
        self.assertIn(
            "overlay/ contains zero regular files (empty staged overlay is invalid)",
            report["errors"],
        )

        malformed = self.cli_verify(
            "--expected-manifest-sha256",
            "not-a-pin",
            FRICO_RS_BIN=str(self.stage / "absent" / "frico-rs"),
        )
        self.assertEqual((malformed.returncode, malformed.stderr), (2, ""))
        report = json.loads(malformed.stdout)
        self.assertEqual(
            report["verification_scope"], "self_supplied_manifest_and_policy"
        )
        self.assertIn("Invalid expected_manifest_sha256: 'not-a-pin'", report["errors"])
