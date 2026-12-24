# SPDX-License-Identifier: MIT

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path

from frico.recovery import PARTITION_ROLES, SCHEMA_VERSION, RecoveryError, verify_recovery_manifest


class RecoveryManifestTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.manifest = self.root / "manifest.json"

    def add_reference(self, role: str) -> dict[str, str | int]:
        name = f"{role}.fixture"
        data = f"Fictitious bytes for {role}\n".encode()
        target = self.root / name
        target.write_bytes(data)
        target.chmod(0o600)
        return {"role": role, "path": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}

    def write_manifest(self, entries: list[dict[str, str | int]]) -> None:
        self.manifest.write_text(json.dumps({"schema_version": SCHEMA_VERSION, "files": entries}), encoding="utf-8")
        self.manifest.chmod(0o600)

    def assert_refused(self, code: str) -> None:
        with self.assertRaises(RecoveryError) as caught:
            verify_recovery_manifest(self.manifest)
        self.assertEqual(caught.exception.code, code)
        self.assertNotIn(str(self.root), str(caught.exception))

    def test_archive_layout_and_unslotted_abl_do_not_fill_partition_roles(self) -> None:
        self.write_manifest([self.add_reference(role) for role in ("stock_archive", "gpt_layout", "abl")])
        report = verify_recovery_manifest(self.manifest)
        self.assertTrue(report["stock_archive_reference_matched"])
        self.assertTrue(report["gpt_layout_reference_matched"])
        self.assertTrue(report["unslotted_abl_reference_matched"])
        self.assertEqual(report["matched_partition_role_count"], 0)
        self.assertFalse(report["checklist_complete"])

    def test_all_roles_verify_byte_matches_only_and_corruption_can_invalidate_them(self) -> None:
        entries = [self.add_reference(role) for role in (*PARTITION_ROLES, "stock_archive", "gpt_layout")]
        self.write_manifest(entries)
        report = verify_recovery_manifest(self.manifest)
        self.assertTrue(report["checklist_complete"])
        self.assertFalse(report["stock_provenance_verified"])
        self.assertFalse(report["restore_capability_verified"])
        self.assertEqual(report["missing_partition_roles"], [])
        target = self.root / str(entries[0]["path"])
        target.write_bytes(bytes(int(entries[0]["size"])))
        self.assert_refused("RECOVERY_REFERENCE_MISMATCH")
        target.write_bytes(b"truncated")
        self.assert_refused("RECOVERY_REFERENCE_MISMATCH")

    def test_invalid_roles_paths_schemas_sizes_and_digests(self) -> None:
        entry = self.add_reference("abl")
        for change in (
            {"role": "verified_complete"}, {"path": "../abl.fixture"}, {"path": "./abl.fixture"},
            {"path": "hidden//abl.fixture"}, {"path": "Pico-Serial.fixture"}, {"size": True},
            {"size": 32 * 1024**3 + 1}, {"sha256": "A" * 64}, {"verified": True},
        ):
            with self.subTest(change=change):
                self.write_manifest([entry | change])
                self.assert_refused("INVALID_RECOVERY_MANIFEST")
        self.write_manifest([entry, entry | {"role": "devinfo"}])
        self.assert_refused("INVALID_RECOVERY_MANIFEST")
        self.write_manifest([entry, self.add_reference("gpt_layout") | {"role": "abl"}])
        self.assert_refused("INVALID_RECOVERY_MANIFEST")
        self.write_manifest([entry])
        raw = self.manifest.read_text(encoding="utf-8")
        self.manifest.write_text(raw.replace('"size":', '"size": 1, "size":'), encoding="utf-8")
        self.assert_refused("INVALID_RECOVERY_MANIFEST")

    def test_missing_unprivate_symlink_and_hardlink_inputs_are_refused(self) -> None:
        entry = self.add_reference("abl")
        target = self.root / str(entry["path"])
        self.write_manifest([entry])
        target.chmod(0o640)
        self.assert_refused("UNSAFE_RECOVERY_PATH")
        target.chmod(0o600)
        self.manifest.chmod(0o644)
        self.assert_refused("UNSAFE_RECOVERY_PATH")
        self.manifest.chmod(0o600)
        alias = self.root / "alias"
        os.link(target, alias)
        self.assert_refused("UNSAFE_RECOVERY_PATH")
        alias.unlink()
        alias.symlink_to(target)
        self.write_manifest([entry | {"path": alias.name}])
        self.assert_refused("UNSAFE_RECOVERY_PATH")
        alias.unlink()
        self.assert_refused("UNSAFE_RECOVERY_PATH")
        self.write_manifest([entry | {"path": self.manifest.name}])
        self.assert_refused("UNSAFE_RECOVERY_PATH")
