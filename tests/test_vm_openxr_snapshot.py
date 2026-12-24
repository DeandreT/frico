# SPDX-License-Identifier: MIT
"""Exercise the vm-boot OpenXR package fallback without compiling or booting."""

from __future__ import annotations

from hashlib import sha256
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
from typing import BinaryIO
import unittest
from unittest.mock import patch

from tools._frico_dev_parts import vm

HEADER = b"#define XR_SYNTHETIC_TEST 1\n"
HEADER_PATH = "usr/include/openxr/openxr.h"
SYSTEM_HEADER = Path("/usr/include/openxr/openxr.h")


class VmOpenXrSnapshotTests(unittest.TestCase):
    def setUp(self) -> None:
        scratch = TemporaryDirectory(prefix="frico-oxr-snapshot-test-")
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.repo = self.root / "repo"
        (self.repo / "xr").mkdir(parents=True)
        self.inputs = self.root / "inputs"
        self.inputs.mkdir()
        self.package = self.inputs / "openxr.pkg.tar.zst"
        self.commands: list[list[str]] = []

    def _set_archive(self, *, link: bool = False) -> bytes:
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w") as archive:
            entry = tarfile.TarInfo(HEADER_PATH)
            if link:
                entry.type = tarfile.SYMTYPE
                entry.linkname = "other.h"
                archive.addfile(entry)
            else:
                entry.size = len(HEADER)
                archive.addfile(entry, io.BytesIO(HEADER))
        if sys.version_info >= (3, 14):
            from compression import zstd

            payload = zstd.compress(raw.getvalue())
        else:
            zstd_bin = shutil.which("zstd")
            if zstd_bin is None:
                self.skipTest("zstd codec required for synthetic archive")
            payload = subprocess.run(
                [zstd_bin, "-q", "-c"],
                input=raw.getvalue(),
                capture_output=True,
                check=True,
            ).stdout
        self.package.write_bytes(payload)
        manifest = self.repo / vm.VM_MANIFEST_REL
        manifest.parent.mkdir(parents=True, exist_ok=True)
        manifest.write_text(
            json.dumps(
                {
                    "packages": [],
                    "xr_profile": {
                        "packages": [
                            {
                                "name": "openxr",
                                "filename": self.package.name,
                                "size": len(payload),
                                "sha256": sha256(payload).hexdigest(),
                            }
                        ]
                    },
                }
            ),
            encoding="utf-8",
        )
        return payload

    def _run(self, *, system_headers: bool = False) -> int:
        is_file = Path.is_file

        def visible(path: Path) -> bool:
            return system_headers if path == SYSTEM_HEADER else is_file(path)

        def runner(
            command: list[str], **_kwargs: object
        ) -> subprocess.CompletedProcess[str]:
            self.commands.append(command)
            if command[0] == "fixture-make":
                header = (
                    Path(
                        next(
                            arg.split("=", 1)[1]
                            for arg in command
                            if arg.startswith("OPENXR_INCLUDE_DIR=")
                        )
                    )
                    / "openxr.h"
                )
                if system_headers:
                    self.assertEqual(header, SYSTEM_HEADER)
                else:
                    self.assertEqual(header.read_bytes(), HEADER)
                    self.assertEqual(header.stat().st_mode & 0o777, 0o600)
            return subprocess.CompletedProcess(command, 0, "", "")

        with patch.object(Path, "is_file", visible):
            return vm.run_vm_boot(
                inputs_dir=self.inputs,
                repo_root=self.repo,
                kernel_override="synthetic-kernel",
                verify_only=True,
                zig_bin="fixture-zig",
                make_bin="fixture-make",
                runner=runner,
            )

    def test_vm_boot_consumes_snapshot_after_archive_alias_target_is_replaced(
        self,
    ) -> None:
        self._set_archive()
        original = self.root / "resolved-package"
        self.package.rename(original)
        self.package.symlink_to(original)
        decode = vm._extract_openxr_headers

        def replace_before_decode(snapshot: BinaryIO, name: str, out: Path) -> Path:
            self.assertEqual(name, self.package.name)
            replacement = original.with_suffix(".replacement")
            replacement.write_bytes(b"not a package")
            replacement.replace(original)
            return decode(snapshot, name, out)

        with patch.object(
            vm, "_extract_openxr_headers", side_effect=replace_before_decode
        ):
            self.assertEqual(self._run(), 0)
        self.assertEqual(len(self.commands), 3)
        self.assertEqual(self.commands[-1][1:4], ["-m", "frico_vm", "verify-inputs"])
        self.assertEqual(original.read_bytes(), b"not a package")

    def test_vm_boot_refuses_tampering_oversize_missing_and_header_symlinks(
        self,
    ) -> None:
        payload = self._set_archive()
        for replacement, diagnostic in (
            (b"x" * len(payload), "pinned verification failed"),
            (payload + b"x", "pinned verification failed"),
            (None, "Missing pinned offline input"),
        ):
            with self.subTest(diagnostic=diagnostic):
                if replacement is None:
                    self.package.unlink()
                else:
                    self.package.write_bytes(replacement)
                with self.assertRaisesRegex(vm.DevToolError, diagnostic):
                    self._run()
        self._set_archive(link=True)
        with self.assertRaisesRegex(
            vm.DevToolError, "Unexpected non-regular OpenXR header"
        ):
            self._run()
        self.assertEqual(self.commands, [])

    def test_system_headers_do_not_need_the_archive_engine(self) -> None:
        self._set_archive()
        with (
            patch.dict("os.environ", {"FRICO_RS_BIN": str(self.root / "frico-rs")}),
            patch.object(
                vm, "_extract_openxr_headers_from_pkg", side_effect=AssertionError
            ),
        ):
            self.assertEqual(self._run(system_headers=True), 0)
        self.assertEqual(len(self.commands), 3)

    def test_fallback_without_pairing_refuses_before_running_tools(self) -> None:
        self._set_archive()
        with (
            patch.dict("os.environ", {"FRICO_RS_BIN": str(self.root / "frico-rs")}),
            self.assertRaisesRegex(
                vm.DevToolError, "Rust artifact engine is unavailable"
            ),
        ):
            self._run()
        self.assertEqual(self.commands, [])
