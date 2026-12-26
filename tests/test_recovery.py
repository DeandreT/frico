# SPDX-License-Identifier: MIT

from collections.abc import Sequence
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest

from tests.test_compat_and_cli import _sample_probe_report

from frico.cli import main
from frico.recovery import (
    PARTITION_ROLES,
    SCHEMA_VERSION,
    SCOPED_SCHEMA_VERSION,
    RecoveryError,
    verify_recovery_manifest,
)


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
        return {
            "role": role,
            "path": name,
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        }

    def write_manifest(
        self,
        entries: list[dict[str, str | int]],
        requested: Sequence[object] | None = None,
    ) -> None:
        manifest: dict[str, object] = {
            "schema_version": SCHEMA_VERSION,
            "files": entries,
        }
        if requested is not None:
            manifest.update(
                schema_version=SCOPED_SCHEMA_VERSION,
                requested_partition_roles=list(requested),
            )
        self.manifest.write_text(json.dumps(manifest), encoding="utf-8")
        self.manifest.chmod(0o600)

    def assert_refused(self, code: str) -> None:
        with self.assertRaises(RecoveryError) as caught:
            verify_recovery_manifest(self.manifest)
        self.assertEqual(caught.exception.code, code)
        self.assertNotIn(str(self.root), str(caught.exception))

    def test_archive_layout_and_unslotted_abl_do_not_fill_partition_roles(self) -> None:
        self.write_manifest(
            [
                self.add_reference(role)
                for role in ("stock_archive", "gpt_layout", "abl")
            ]
        )
        report = verify_recovery_manifest(self.manifest)
        if report["scope"] != "listed_reference_bytes_only":
            self.fail(f"expected checklist scope, got {report['scope']!r}")
        self.assertTrue(report["stock_archive_reference_matched"])
        self.assertTrue(report["gpt_layout_reference_matched"])
        self.assertTrue(report["unslotted_abl_reference_matched"])
        self.assertEqual(report["matched_partition_role_count"], 0)
        self.assertFalse(report["checklist_complete"])
        self.assertNotIn("scope_complete", report)
        self.assertNotIn("requested_partition_roles", report)

    def test_all_roles_verify_byte_matches_only_and_corruption_can_invalidate_them(
        self,
    ) -> None:
        entries = [
            self.add_reference(role)
            for role in (*PARTITION_ROLES, "stock_archive", "gpt_layout")
        ]
        self.write_manifest(entries)
        report = verify_recovery_manifest(self.manifest)
        if report["scope"] != "listed_reference_bytes_only":
            self.fail(f"expected checklist scope, got {report['scope']!r}")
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
            {"role": "verified_complete"},
            {"path": "../abl.fixture"},
            {"path": "./abl.fixture"},
            {"path": "hidden//abl.fixture"},
            {"path": "Pico-Serial.fixture"},
            {"size": True},
            {"size": 32 * 1024**3 + 1},
            {"sha256": "A" * 64},
            {"verified": True},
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
        self.manifest.write_text(
            raw.replace('"size":', '"size": 1, "size":'), encoding="utf-8"
        )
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

    def test_requested_scope_matches_only_exact_roles_and_keeps_request_order(
        self,
    ) -> None:
        requested = ["recovery", "vbmeta", "boot", "dtbo_a", "dtbo_b", "abl", "persist"]
        entries = [self.add_reference(role) for role in reversed(requested)]
        self.write_manifest(entries, requested)
        evidence = verify_recovery_manifest(self.manifest)
        self.assertEqual(
            evidence,
            {
                "scope": "requested_partition_roles",
                "matched_file_count": len(entries),
                "matched_byte_count": sum(int(entry["size"]) for entry in entries),
                "stock_archive_reference_matched": False,
                "gpt_layout_reference_matched": False,
                "requested_partition_roles": requested,
                "matched_partition_roles": requested,
                "missing_partition_roles": [],
                "scope_complete": True,
                "stock_provenance_verified": False,
                "restore_capability_verified": False,
            },
        )

    def test_omissions_and_optional_references_do_not_satisfy_requested_roles(
        self,
    ) -> None:
        requested = ["recovery_a", "recovery_b", "boot"]
        self.write_manifest([], requested)
        no_files = verify_recovery_manifest(self.manifest)
        if no_files["scope"] != "requested_partition_roles":
            self.fail(f"expected scoped recovery, got {no_files['scope']!r}")
        self.assertEqual(no_files["missing_partition_roles"], requested)
        self.assertFalse(no_files["scope_complete"])
        entries = [
            self.add_reference(role)
            for role in ("stock_archive", "gpt_layout", "recovery_b")
        ]
        self.write_manifest(entries, requested)
        report = verify_recovery_manifest(self.manifest)
        if report["scope"] != "requested_partition_roles":
            self.fail(f"expected scoped recovery, got {report['scope']!r}")
        self.assertTrue(report["stock_archive_reference_matched"])
        self.assertTrue(report["gpt_layout_reference_matched"])
        self.assertEqual(report["matched_partition_roles"], ["recovery_b"])
        self.assertEqual(report["missing_partition_roles"], ["recovery_a", "boot"])
        self.assertFalse(report["scope_complete"])

    def test_invalid_scope_or_listed_roles_fail_without_matching_any_files(
        self,
    ) -> None:
        for requested in (
            [],
            ["recovery", "recovery"],
            ["recov"],
            ["stock_archive"],
            ["gpt_layout"],
            ["boot", "boot_a"],
            ["recovery_b", "recovery"],
            ["abl", "abl_b"],
            ["dtbo", "dtbo_b"],
            ["vbmeta_a", "vbmeta"],
            [True],
            [{}],
            ["boot"] * 16,
        ):
            with self.subTest(requested=requested):
                self.write_manifest([], requested)
                self.assert_refused("INVALID_RECOVERY_MANIFEST")
        for requested, listed in (
            ("boot", "boot_a"),
            ("boot_a", "boot"),
            ("recovery", "recovery_b"),
            ("dtbo_a", "dtbo_b"),
            ("vbmeta", "private_label"),
            ("persist", "devinfo"),
        ):
            with self.subTest(requested=requested, listed=listed):
                self.write_manifest([self.add_reference(listed)], [requested])
                self.assert_refused("INVALID_RECOVERY_MANIFEST")
        entry = self.add_reference("recovery")
        self.write_manifest([entry, entry | {"role": "gpt_layout"}], ["recovery"])
        self.assert_refused("INVALID_RECOVERY_MANIFEST")
        self.write_manifest([entry, entry | {"path": "other.bin"}], ["recovery"])
        self.assert_refused("INVALID_RECOVERY_MANIFEST")

    def test_scoped_manifest_strict_json_and_existing_limits(self) -> None:
        entry = self.add_reference("recovery")
        self.write_manifest([entry], ["recovery"])
        valid = self.manifest.read_text(encoding="utf-8")
        for raw in (
            valid.replace(
                '"requested_partition_roles":',
                '"requested_partition_roles": [], "requested_partition_roles":',
            ),
            valid.replace('"role":', '"role": "boot", "role":'),
            valid.replace('"size":', '"unrecognized": NaN, "size":'),
            valid.replace(
                '"requested_partition_roles": ["recovery"]',
                '"requested_partition_roles": "recovery"',
            ),
            valid.replace(SCOPED_SCHEMA_VERSION, SCHEMA_VERSION),
            valid + " " * (16 * 1024),
        ):
            self.manifest.write_text(raw, encoding="utf-8")
            self.assert_refused("INVALID_RECOVERY_MANIFEST")
        limit = 32 * 1024**3
        self.write_manifest(
            [entry | {"size": limit}, self.add_reference("stock_archive")], ["recovery"]
        )
        self.assert_refused("INVALID_RECOVERY_MANIFEST")
        all_slotted = [
            *PARTITION_ROLES,
            "recovery_a",
            "recovery_b",
        ]
        self.write_manifest(
            [
                self.add_reference(role)
                for role in (*all_slotted, "stock_archive", "gpt_layout")
            ],
            all_slotted,
        )
        self.assert_refused("INVALID_RECOVERY_MANIFEST")

    def test_scoped_manifest_refuses_aliases_and_unsafe_ancestors(self) -> None:
        entry = self.add_reference("recovery")
        target = self.root / str(entry["path"])
        alias = self.root / "layout.fixture"
        os.link(target, alias)
        self.write_manifest(
            [entry, entry | {"role": "gpt_layout", "path": alias.name}], ["recovery"]
        )
        self.assert_refused("UNSAFE_RECOVERY_PATH")
        alias.unlink()
        alias.symlink_to(target)
        self.write_manifest([entry | {"path": alias.name}], ["recovery"])
        self.assert_refused("UNSAFE_RECOVERY_PATH")

        ancestor = self.root / "synthetic-ancestor"
        nested = ancestor / "private"
        nested.mkdir(parents=True, mode=0o700)
        self.manifest = nested / "scoped.json"
        self.write_manifest([], ["recovery"])
        ancestor.chmod(0o777)
        self.assert_refused("UNSAFE_RECOVERY_PATH")
        ancestor.chmod(0o1777)
        self.assertEqual(
            verify_recovery_manifest(self.manifest)["missing_partition_roles"],
            ["recovery"],
        )

    def test_scoped_cli_reports_coverage_without_claiming_restore(
        self,
    ) -> None:
        probe = self.root / "probe.json"
        probe.write_text(json.dumps(_sample_probe_report()), encoding="utf-8")
        entry = self.add_reference("recovery")
        self.write_manifest([entry], ["recovery", "boot"])

        def assess(fmt: str, use_manifest: bool = True) -> tuple[int, str]:
            args = ["assess", str(probe), "--format", fmt]
            if use_manifest:
                args += ["--recovery-manifest", str(self.manifest)]
            output = io.StringIO()
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                rc = main(args)
            text = output.getvalue()
            for sentinel in (
                str(self.root),
                str(entry["path"]),
                str(entry["sha256"]),
                "Fictitious bytes",
            ):
                self.assertNotIn(sentinel, text)
            return rc, text

        rc, text = assess("text")
        self.assertEqual(rc, 0)
        self.assertIn("Requested roles: recovery, boot", text)
        self.assertIn("Matched roles: recovery", text)
        self.assertIn("Missing roles: boot", text)
        self.assertNotIn("Requested roles:", assess("text", use_manifest=False)[1])
        rc, output = assess("json")
        self.assertEqual(rc, 0)
        report = json.loads(output)
        baseline = json.loads(assess("json", use_manifest=False)[1])
        self.assertIsNone(baseline["recovery_evidence"])
        self.assertFalse(report["recovery_evidence"]["scope_complete"])
        self.write_manifest([entry], ["recovery"])
        complete = json.loads(assess("json")[1])
        self.assertTrue(complete["recovery_evidence"]["scope_complete"])
        for key in (
            "native_boot_ready",
            "ram_boot_ready",
            "device_installation_allowed",
        ):
            self.assertIs(report[key], False)
            self.assertIs(complete[key], False)
        for assessment in (report, complete):
            gate = next(
                gate
                for gate in assessment["gates"]
                if gate["gate_id"] == "pre_install_backup_and_recovery"
            )
            self.assertEqual(gate["status"], "WARN")
            self.assertEqual(gate["evidence"]["unsatisfied_prerequisites"], [])
            self.assertEqual(assessment["blocked_gates"], ["bootloader_authorization"])
            self.assertFalse(gate["evidence"]["stock_os_recovery_path_verified"])
            self.assertFalse(gate["evidence"]["full_os_backup_available"])
        (self.root / str(entry["path"])).write_bytes(bytes(int(entry["size"])))
        for fmt in ("text", "json"):
            rc, output = assess(fmt)
            self.assertEqual(rc, 2)
            self.assertIn("RECOVERY_REFERENCE_MISMATCH", output)
