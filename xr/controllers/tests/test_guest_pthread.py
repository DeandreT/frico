# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Controller pthread staging against synthetic packages and the paired verifier."""

from __future__ import annotations

from contextlib import redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
from typing import BinaryIO
import unittest
from unittest.mock import patch

from frico_xr_controllers import verifier

_PTHREAD = "usr/lib/libpthread.so.0"
_ELF = b"\x7fELF\x02\x01" + bytes(10) + b"\x03\x00\xb7\x00" + bytes(44)
_STAGING_ERROR = "pinned glibc archive failed controller dependency verification"


class GuestPthreadTests(unittest.TestCase):
    def setUp(self) -> None:
        scratch = TemporaryDirectory(prefix="controller-pthread-")
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.inputs = self.root / "private-inputs"
        self.inputs.mkdir()
        self.archive = self.inputs / "fixture-glibc.pkg.tar.zst"
        self.base = self.root / "base"
        self.dest = self.base / _PTHREAD
        self.dest.parent.mkdir(parents=True)
        self.service, self.client = verifier._load_service_and_client_diag()

    def _package(self, members: dict[str, bytes | str]) -> verifier._ServicePins:
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w") as archive:
            for name, data in {
                ".PKGINFO": b"license = LGPL-2.1-or-later\n",
                **members,
            }.items():
                entry = tarfile.TarInfo(name)
                if isinstance(data, str):
                    entry.type = tarfile.SYMTYPE
                    entry.linkname = data
                    archive.addfile(entry)
                else:
                    entry.size = len(data)
                    archive.addfile(entry, io.BytesIO(data))
        body = subprocess.run(
            ["zstd", "-q", "-c"], input=raw.getvalue(), capture_output=True, check=True
        ).stdout
        self.archive.write_bytes(body)
        return {
            "icd_manifest_path": "/usr/share/vulkan/icd.d/fixture.json",
            "packages": [
                {
                    "name": "glibc",
                    "filename": self.archive.name,
                    "size": len(body),
                    "sha256": hashlib.sha256(body).hexdigest(),
                }
            ],
        }

    def _stage(self, pins: verifier._ServicePins) -> None:
        verifier._stage_guest_pthread(
            self.inputs, self.base, pins, self.client, scratch_dir=self.root
        )

    def test_extraction_uses_the_snapshot_after_archive_replacement(self) -> None:
        pins = self._package({_PTHREAD: _ELF, "usr/lib/ignored.so": b"not selected"})
        extract = self.client._extract_allowlisted_from_pkg

        def replace_original(
            path: Path, members: set[str], verified: BinaryIO
        ) -> tuple[list[str], dict[str, tuple[str, bytes | str]]]:
            self.assertEqual(members, {_PTHREAD})
            path.unlink()
            os.mkfifo(path)
            return extract(path, members, verified)

        with patch.object(
            self.client, "_extract_allowlisted_from_pkg", side_effect=replace_original
        ):
            self._stage(pins)
        self.assertTrue(stat.S_ISFIFO(self.archive.lstat().st_mode))
        self.assertEqual(self.dest.read_bytes(), _ELF)
        self.assertFalse((self.dest.parent / "ignored.so").exists())
        reference = self.root / "ordinary-file"
        reference.touch()
        self.assertEqual(
            stat.S_IMODE(self.dest.stat().st_mode),
            stat.S_IMODE(reference.stat().st_mode),
        )

    def test_rejects_wrong_pin_size_and_unsafe_archives_before_extraction(self) -> None:
        self._package({_PTHREAD: _ELF})
        for case in ("digest", "size", "symlink", "FIFO", "oversized"):
            with self.subTest(case=case):
                self.archive.unlink()
                pins = self._package({_PTHREAD: _ELF})
                pin = pins["packages"][0]
                if case == "digest":
                    pin["sha256"] = "0" * 64
                elif case == "size":
                    pin["size"] += 1
                elif case == "symlink":
                    other = self.root / "real-archive"
                    self.archive.rename(other)
                    self.archive.symlink_to(other)
                elif case == "FIFO":
                    self.archive.unlink()
                    os.mkfifo(self.archive)
                else:
                    with self.archive.open("wb") as output:
                        output.truncate(128 * 1024 * 1024 + 1)
                with (
                    patch.object(
                        self.client, "_extract_allowlisted_from_pkg"
                    ) as extract,
                    self.assertRaisesRegex(
                        verifier.ControllerActionsError, _STAGING_ERROR
                    ),
                ):
                    self._stage(pins)
                extract.assert_not_called()
                self.assertFalse(self.dest.exists())

    def test_member_rules_and_destination_collisions(self) -> None:
        for data in (b"not ELF", "libpthread-other.so"):
            with (
                self.subTest(data=data),
                self.assertRaisesRegex(
                    verifier.ControllerActionsError, "not an ARM64 ELF"
                ),
            ):
                self._stage(self._package({_PTHREAD: data}))
        pins = self._package({_PTHREAD: _ELF})
        self._stage(pins)
        before = self.dest.stat().st_ino
        self._stage(pins)
        self.assertEqual(self.dest.stat().st_ino, before)
        self.dest.write_bytes(b"preexisting")
        with self.assertRaisesRegex(verifier.ControllerActionsError, "conflicts"):
            self._stage(pins)
        self.assertEqual(self.dest.read_bytes(), b"preexisting")
        self.dest.unlink()
        target = self.root / "symlink-target"
        target.write_bytes(_ELF)
        self.dest.symlink_to(target)
        with self.assertRaisesRegex(verifier.ControllerActionsError, "conflicts"):
            self._stage(pins)
        self.assertTrue(self.dest.is_symlink())

    def test_cli_rejects_untrusted_pair_without_leaking_paths(self) -> None:
        pins = self._package({_PTHREAD: _ELF})
        untrusted = self.root / "frico-rs"
        real_engine = os.environ.get(
            "FRICO_RS_BIN", str(Path(sys.prefix) / "bin/frico-rs")
        )
        untrusted.symlink_to(real_engine)

        def stage_fixture(
            _inputs: Path, base_root: Path, _icd_root: Path, *, repo_root: Path
        ) -> verifier._StageResult:
            self.assertEqual(repo_root, verifier.REPO_ROOT)
            (base_root / _PTHREAD).parent.mkdir(parents=True)
            return {"verified_package_count": 1}

        output = io.StringIO()
        with (
            patch.dict(os.environ, {"FRICO_RS_BIN": str(untrusted)}),
            patch.object(
                verifier,
                "_load_service_and_client_diag",
                return_value=(self.service, self.client),
            ) as load,
            patch.object(verifier, "compile_controller_actions_client"),
            patch.object(
                self.service, "resolve_service_closure_pins", return_value=pins
            ),
            patch.object(
                self.service,
                "verify_and_stage_service_inputs",
                side_effect=stage_fixture,
            ),
            patch.object(
                self.client,
                "_collect_host_qemu_emu_binds",
                return_value=("/fixture/ld.so", []),
            ),
            patch.object(self.client, "_extract_allowlisted_from_pkg") as extract,
            patch.object(self.service, "_run_service_case_in_bwrap") as run_service,
            redirect_stdout(output),
        ):
            code = verifier.main(
                ["run", "--inputs-dir", str(self.inputs), "--work-dir", str(self.root)]
            )
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(output.getvalue())["error"], _STAGING_ERROR)
        self.assertNotIn(str(self.root), output.getvalue())
        load.assert_called_once_with(verifier.REPO_ROOT)
        extract.assert_not_called()
        run_service.assert_not_called()
