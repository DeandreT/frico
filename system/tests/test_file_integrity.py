# SPDX-License-Identifier: MIT
"""Paired-engine file, pin, and pinned byte handoff regressions."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from frico_system import native_boundary
from frico_system.integrity import (
    FileCheck,
    IntegrityError,
    check_files,
    load_pinned_lockfile,
    normalize_sha256,
    sha256_file_bounded,
    verify_file_sha256,
)
from frico_system.vfs import VirtualRootFS


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class FileIntegrityTests(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory(prefix="frico-file-")
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.file = self.root / os.fsdecode(b"blob-\xff")
        self.file.write_bytes(b"example")

    def test_file_policy_and_reporting(self) -> None:
        pin = _sha(b"example")
        self.assertEqual(normalize_sha256(f"\x1c{pin.upper()}\u00a0"), pin)
        self.assertEqual(verify_file_sha256(self.file, pin, max_bytes=7), (pin, 7))
        with self.assertRaisesRegex(IntegrityError, "Mismatch|mismatch"):
            verify_file_sha256(self.file, "0" * 64, label="fixture")
        with self.assertRaisesRegex(IntegrityError, "Invalid fixture sha256 pin"):
            verify_file_sha256(self.root / "missing", "not-a-digest", label="fixture")
        with self.assertRaisesRegex(IntegrityError, "exceeds size limit"):
            sha256_file_bounded(self.file, max_bytes=6)
        link = self.root / "alias"
        link.symlink_to(self.file)
        with self.assertRaisesRegex(IntegrityError, "Cannot safely open"):
            sha256_file_bounded(link)
        self.assertEqual(sha256_file_bounded(link, follow_symlinks=True), (pin, 7))
        sub = self.root / "sub"
        sub.mkdir()
        aliased_parent = sub / "parent-alias"
        aliased_parent.symlink_to(self.root, target_is_directory=True)
        self.assertEqual(sha256_file_bounded(aliased_parent / self.file.name), (pin, 7))
        fifo = sub / "fifo"
        os.mkfifo(fifo)
        with self.assertRaisesRegex(IntegrityError, "non-regular file"):
            sha256_file_bounded(fifo)

    def test_lockfile_is_parsed_from_the_verified_bytes(self) -> None:
        lockfile = self.root / "packages.lock"
        pin = _sha(b"example")
        original = f"# pin\n{pin.upper()} *./pkg.tar.zst\n{pin}  pkg.tar.zst\n".encode()
        lockfile.write_bytes(original)
        call = native_boundary._run_request

        def replace_after_check(
            payload: bytes, *, output_limit: int | None = None
        ) -> tuple[int, bytes]:
            code, stdout = call(payload, output_limit=output_limit)
            self.assertEqual(code, 0)
            self.assertEqual(
                json.loads(stdout)["result"], {"pins": [["pkg.tar.zst", pin]]}
            )
            lockfile.write_text(f"{pin}  replacement.tar.zst\n", encoding="utf-8")
            return code, stdout

        with patch.object(
            native_boundary, "_run_request", side_effect=replace_after_check
        ) as run:
            self.assertEqual(
                load_pinned_lockfile(lockfile, _sha(original)), {"pkg.tar.zst": pin}
            )
            run.assert_called_once()
        with self.assertRaisesRegex(IntegrityError, "SHA-256 mismatch for lockfile"):
            load_pinned_lockfile(lockfile, _sha(original))
        lockfile.write_bytes(original)
        with self.assertRaisesRegex(IntegrityError, "exceeds size limit"):
            load_pinned_lockfile(lockfile, _sha(original), max_bytes=len(original) - 1)
        for filename in ("../../wrong", "./../wrong", "/wrong", "./..", "./.", "./"):
            raw = f"{pin}  {filename}\n".encode()
            lockfile.write_bytes(raw)
            with (
                self.subTest(filename=filename),
                self.assertRaisesRegex(IntegrityError, "non-basename"),
            ):
                load_pinned_lockfile(lockfile, _sha(raw))

    def test_lockfile_syntax_and_sanitized_refusals(self) -> None:
        pin = _sha(b"example")
        lockfile = self.root / "packages.lock"
        raw = f"# comment\r\n{pin} *first.pkg\u2028{pin.upper()}\u00a0*./second.pkg\n".encode()
        lockfile.write_bytes(raw)
        self.assertEqual(
            list(load_pinned_lockfile(lockfile, _sha(raw)).items()),
            [("first.pkg", pin), ("second.pkg", pin)],
        )
        raw = f"# comment\r\n{pin} *first.pkg\u2028PRIVATE_LINE_EXAMPLE".encode()
        lockfile.write_bytes(raw)
        with self.assertRaisesRegex(IntegrityError, "Malformed line 3") as exc:
            load_pinned_lockfile(lockfile, _sha(raw))
        self.assertNotIn("PRIVATE_LINE_EXAMPLE", str(exc.exception))
        raw = f"{pin}  first.pkg\n{'0' * 64}  ./first.pkg\n".encode()
        lockfile.write_bytes(raw)
        with self.assertRaisesRegex(IntegrityError, "Conflicting SHA-256 entries"):
            load_pinned_lockfile(lockfile, _sha(raw))
        lockfile.write_bytes(b"\xff")
        with self.assertRaisesRegex(IntegrityError, "not valid UTF-8 at byte 0"):
            load_pinned_lockfile(lockfile, _sha(b"\xff"))

    def test_ordered_results_and_vfs_batch_large_input(self) -> None:
        pin = _sha(b"example")
        results = list(
            check_files(
                [FileCheck(self.file), FileCheck(self.file, 0), FileCheck(self.file)]
            )
        )
        self.assertEqual(results[0], (pin, 7))
        self.assertIsInstance(results[1], IntegrityError)
        self.assertEqual(results[2], (pin, 7))
        tree = self.root / "tree"
        tree.mkdir()
        for i in range(300):
            (tree / f"file-{i:03}").write_bytes(b"example")
        vfs = VirtualRootFS(self.root / "blobs")
        with patch.object(
            native_boundary, "_run_request", wraps=native_boundary._run_request
        ) as run:
            summary = vfs.add_local_directory(tree)
        self.assertEqual(summary["entries"], 300)
        self.assertEqual(vfs.entries["file-299"].sha256, pin)
        self.assertEqual(run.call_count, 3)
