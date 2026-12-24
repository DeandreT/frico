# SPDX-License-Identifier: MIT
"""Synthetic staged-report checks through the production paired engine."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest

from frico_native._imports import import_frico_system
from frico_native._staged_reports import ReportPin, staged_report_mismatches


class TestStagedReports(unittest.TestCase):
    def setUp(self) -> None:
        import_frico_system()
        scratch = tempfile.TemporaryDirectory(prefix="frico-report-tree-")
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        payload = b'{"synthetic": true}\n'
        self.pins: list[ReportPin] = [
            {
                "name": name,
                "sha256": hashlib.sha256(payload).hexdigest(),
                "size_bytes": len(payload),
            }
            for name in ("z.json", "a.json")
        ]
        for pin in self.pins:
            (self.root / pin["name"]).write_bytes(payload)

    def test_exact_set_and_stable_mismatch_indexes(self) -> None:
        self.assertEqual(staged_report_mismatches(self.root, self.pins, 1024), [])
        (self.root / "z.json").write_bytes(b'{"synthetic": null}\n')
        self.assertEqual(staged_report_mismatches(self.root, self.pins, 1024), [0])
        (self.root / "a.json").write_bytes(b"x")
        self.assertEqual(staged_report_mismatches(self.root, self.pins, 1024), [0, 1])
        (self.root / "a.json").unlink()
        self.assertIsNone(staged_report_mismatches(self.root, self.pins, 1024))

    def test_shape_and_modes_refuse_without_leaking_unknown_names(self) -> None:
        from frico_system.native_boundary import _response, _run_request

        (self.root / "a.json").unlink()
        (self.root / "a.json").symlink_to("z.json")
        self.assertIsNone(staged_report_mismatches(self.root, self.pins, 1024))
        (self.root / "a.json").unlink()
        os.mkfifo(self.root / "a.json", 0o600)
        self.assertIsNone(staged_report_mismatches(self.root, self.pins, 1024))
        (self.root / "a.json").unlink()
        (self.root / "a.json").write_bytes(b"x")
        sentinel = self.root / "synthetic-unlisted-canary"
        sentinel.write_bytes(b"synthetic-only")
        request = {
            "operation": "verify_staged_tree",
            "policy": "native_reports",
            "root_hex": os.fsencode(self.root).hex(),
            "max_file_bytes": 1024,
            "files": self.pins,
        }
        code, stdout = _run_request(json.dumps(request).encode(), output_limit=2048)
        self.assertNotIn(os.fsencode(sentinel.name), stdout)
        self.assertEqual(
            _response(code, stdout), (False, {"code": "STAGED_TREE_REFUSED"})
        )
        sentinel.unlink()
        self.root.chmod(0o750)
        self.assertIsNone(staged_report_mismatches(self.root, self.pins, 1024))

    def test_bound_and_symlinked_root(self) -> None:
        self.assertIsNone(staged_report_mismatches(self.root, self.pins, 1))
        with tempfile.TemporaryDirectory(prefix="frico-report-symlink-") as temp:
            alias = Path(temp) / "alias"
            alias.symlink_to(self.root, target_is_directory=True)
            self.assertIsNone(staged_report_mismatches(alias, self.pins, 1024))
            nested = alias / "nested"
            (self.root / "nested").mkdir(mode=0o700)
            self.assertIsNone(staged_report_mismatches(nested, self.pins, 1024))
