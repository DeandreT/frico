# SPDX-License-Identifier: MIT
"""Exercise the offline verifier with small generated captures only."""

from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import preserve
import receive
from test_continuity import DATA, GEOMETRY, PREFIX, REFS, TAIL
import verify_backup


class VerifyBackup(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.images = self.root / "images"
        self.saved = self.root / "preserved"
        # Use the actual installed.json writer with synthetic decoded records.
        # Only the request goes to a local pipe. No recipient or endpoint.
        frames = [GEOMETRY, b"images"]
        for data in REFS.values():
            frames.extend((data, sha256(data).digest()))
        frames.append(b"complete")
        reader, writer = os.pipe()
        try:
            with (
                patch.object(receive, "load_recipient", return_value=None),
                patch.object(receive, "_records", return_value=iter(frames).__next__),
            ):
                receive.receive(writer, self.root)
        finally:
            os.close(writer)
            os.close(reader)
        records = iter(
            (GEOMETRY, b"userdata", PREFIX, TAIL, sha256(DATA).digest(), b"complete")
        )
        manifest = preserve.preserve(self.root, GEOMETRY, records.__next__)
        installed = json.dumps(
            {
                role: {"bytes": len(data), "sha256": sha256(data).hexdigest()}
                for role, data in REFS.items()
            },
            indent=2,
        ).encode()
        self.args = [
            "--images",
            str(self.images),
            "--preserved",
            str(self.saved),
            "--installed-sha256",
            sha256(installed).hexdigest(),
            "--manifest-sha256",
            manifest,
            "--geometry-sha256",
            sha256(GEOMETRY).hexdigest(),
        ]

    def command(self, success: bool) -> None:
        output, errors = StringIO(), StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            status = verify_backup.main(self.args)
        self.assertEqual(status, 0 if success else 1)
        self.assertEqual(bool(output.getvalue()), success)
        self.assertEqual(bool(errors.getvalue()), not success)
        for private in self.args[1::2]:
            self.assertNotIn(private, output.getvalue() + errors.getvalue())

    def test_fixed_size_and_read_only(self) -> None:
        self.assertEqual(preserve.CAPACITY, 113_885_650_944)
        self.command(False)  # No product option permits a fixture-sized capture.

        def snapshot() -> dict[Path, os.stat_result]:
            return {path: path.lstat() for path in self.root.rglob("*")}

        before = snapshot()
        with patch.object(preserve, "CAPACITY", len(DATA)):
            self.command(True)
        after = snapshot()
        self.assertEqual(before.keys(), after.keys())
        for path, info in before.items():
            self.assertEqual(info.st_ctime_ns, after[path].st_ctime_ns)
            self.assertEqual(info.st_mtime_ns, after[path].st_mtime_ns)

    def test_three_independent_pins(self) -> None:
        with patch.object(preserve, "CAPACITY", len(DATA)):
            for i in (5, 7, 9):
                pin = self.args[i]
                self.args[i] = "0" * 64
                self.command(False)
                self.args[i] = pin
                with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
                    verify_backup.main(self.args[: i - 1] + self.args[i + 1 :])

    def test_wrong_layout_with_matching_geometry_pin(self) -> None:
        with (
            patch.object(preserve, "CAPACITY", len(DATA)),
            patch.object(verify_backup, "_contents", side_effect=AssertionError),
        ):
            for layout in (
                GEOMETRY.replace(b"dtbo", b"boot"),
                GEOMETRY.replace(b"vbmeta", b"other"),
                GEOMETRY.replace(b"sdf 1 2048", b"sde 2 2056"),
                GEOMETRY.replace(b"2056 userdata", b"2048 userdata"),
            ):
                for folder in (self.images, self.saved):
                    path = folder / "geometry.txt"
                    path.chmod(0o600)
                    path.write_bytes(layout)
                self.args[9] = sha256(layout).hexdigest()
                self.command(False)

    def test_complete_extents_and_geometry(self) -> None:
        with patch.object(preserve, "CAPACITY", len(DATA)):
            for path in (
                *(self.images / f"{role}.img" for role in REFS),
                self.saved / "userdata.img",
                self.images / "geometry.txt",
                self.saved / "geometry.txt",
            ):
                with self.subTest(name=path.name):
                    original = path.read_bytes()
                    path.chmod(0o600)
                    # Touch only the last byte, including boot padding and the
                    # part of userdata beyond the first complete read chunk.
                    path.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
                    self.command(False)
                    path.write_bytes(original[:-1])
                    self.command(False)
                    path.write_bytes(original + b"x")
                    self.command(False)
                    path.write_bytes(original)
            self.command(True)

    def test_reencoded_manifests_even_with_matching_pins(self) -> None:
        with patch.object(preserve, "CAPACITY", len(DATA)):
            for path, i in (
                (self.images / "installed.json", 5),
                (self.saved / "manifest.json", 7),
            ):
                original, pin = path.read_bytes(), self.args[i]
                changed = json.dumps(
                    json.loads(original), separators=(",", ":")
                ).encode()
                path.chmod(0o600)
                path.write_bytes(changed)
                self.args[i] = sha256(changed).hexdigest()
                self.command(False)
                path.write_bytes(original)
                self.args[i] = pin

    def test_missing_and_redirected(self) -> None:
        path = self.saved / "userdata.img"
        path.rename(self.root / "copy")
        with patch.object(preserve, "CAPACITY", len(DATA)):
            self.command(False)
            path.symlink_to("../copy")
            self.command(False)
