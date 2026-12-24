# SPDX-License-Identifier: MIT
"""Exercise the real pinned package entry point and Rust validation boundary."""

from __future__ import annotations

import bz2
import gzip
import hashlib
import io
import lzma
from pathlib import Path
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from frico_system import _arch_index, vfs
from frico_system.vfs import ResourceLimits, VfsError, VirtualRootFS

INFO = b"pkgname = sample\npkgver = 1-1\narch = any\nlicense = MIT\nlicense = 0BSD\n"
LONG_NAME = "bin/" + "x" * 140


def package_bytes(format_id: int, *, pax: dict[str, str] | None = None) -> bytes:
    output = io.BytesIO()
    name = LONG_NAME if format_id != tarfile.USTAR_FORMAT else "bin/tool"
    with tarfile.open(fileobj=output, mode="w", format=format_id) as archive:
        hardlink = tarfile.TarInfo("bin/copy")
        hardlink.type = tarfile.LNKTYPE
        hardlink.linkname = name
        archive.addfile(hardlink)
        symlink = tarfile.TarInfo("bin/sym")
        symlink.type = tarfile.SYMTYPE
        symlink.linkname = "/" + name
        archive.addfile(symlink)
        tool = tarfile.TarInfo(name)
        tool.mode = 0o751
        tool.uid = 42
        tool.gid = 17
        tool.mtime = 12.5 if format_id == tarfile.PAX_FORMAT else 12
        tool.size = 7
        tool.pax_headers = pax or {}
        archive.addfile(tool, io.BytesIO(b"payload"))
        for metadata, data in (("./.INSTALL", b"never execute"), ("./.PKGINFO", INFO)):
            member = tarfile.TarInfo(metadata)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    return output.getvalue()


class ArchIndexTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = TemporaryDirectory(prefix="frico-arch-index-")
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)

    def stage(
        self, data: bytes, suffix: str = ".tar", limits: ResourceLimits | None = None
    ) -> tuple[VirtualRootFS, Path, str]:
        package = self.directory / f"sample.pkg{suffix}"
        package.write_bytes(data)
        return (
            VirtualRootFS(self.directory / "blobs", limits=limits),
            package,
            hashlib.sha256(data).hexdigest(),
        )

    def assert_empty(self, root: VirtualRootFS) -> None:
        self.assertFalse(root.entries)
        self.assertFalse(root.packages)
        self.assertFalse(root.skipped_install_scripts)
        self.assertEqual(list(root.blob_dir.iterdir()), [])

    def test_projection_uses_index_for_ustar_gnu_and_pax(self) -> None:
        for format_id in (tarfile.USTAR_FORMAT, tarfile.GNU_FORMAT, tarfile.PAX_FORMAT):
            with self.subTest(format_id=format_id):
                data = package_bytes(format_id)
                root, package, pin = self.stage(data)
                # No production path can fall back to the Python TAR walker.
                with patch.object(
                    tarfile, "open", side_effect=AssertionError("walked TAR")
                ):
                    record = root.add_arch_package(package, pin, pin_source="fixture")
                root.finalize()
                name = LONG_NAME if format_id != tarfile.USTAR_FORMAT else "bin/tool"
                tool_path = "usr/" + name
                tool = root.entries[tool_path]
                self.assertEqual(
                    (tool.uid, tool.gid, tool.mode, tool.mtime), (42, 17, 0o751, 12)
                )
                assert tool.content_path is not None
                self.assertEqual(tool.content_path.read_bytes(), b"payload")
                self.assertEqual(root.entries["usr/bin/copy"].linkname, tool_path)
                self.assertEqual(root.entries["usr/bin/copy"].mode, 0o751)
                self.assertEqual(root.entries["usr/bin/sym"].linkname, "/" + name)
                self.assertEqual(record.licenses, ["MIT", "0BSD"])
                self.assertEqual(record.pin_source, "fixture")
                self.assertTrue(record.has_install_script)
                self.assertNotIn(".PKGINFO", root.entries)
                self.assertNotIn(".INSTALL", root.entries)

    def test_late_tar_refusals_leave_no_projection(self) -> None:
        valid = package_bytes(tarfile.USTAR_FORMAT)
        cases = {
            "bad_checksum": valid[:512] + b"X" + valid[513:],
            "truncated_tar": valid[: 512 * 8],
            "invalid_trailer": valid[:-1] + b"x",
            "malformed_pax": package_bytes(tarfile.PAX_FORMAT).replace(
                b"14 mtime=12.5\n", b"99 mtime=12.5\n"
            ),
            "path_traversal": package_bytes(tarfile.PAX_FORMAT, pax={"path": "a/../b"}),
            "metadata_alias": package_bytes(
                tarfile.PAX_FORMAT, pax={"path": "/.INSTALL"}
            ),
            "unsupported_pax_key": package_bytes(
                tarfile.PAX_FORMAT, pax={"GNU.sparse.size": "9"}
            ),
        }
        for code, data in cases.items():
            with self.subTest(code=code):
                root, package, pin = self.stage(data)
                error = (
                    "invalid_pax|invalid_pax_number"
                    if code == "malformed_pax"
                    else code
                )
                if code == "bad_checksum":
                    error = "invalid TAR checksum"
                with self.assertRaisesRegex(VfsError, error):
                    root.add_arch_package(package, pin)
                self.assert_empty(root)

    def test_decoder_trailer_and_decoded_budget(self) -> None:
        data = package_bytes(tarfile.USTAR_FORMAT)
        for suffix, packed in (
            (".gz", gzip.compress(data)[:-1]),
            (".xz", lzma.compress(data) + b"trailing garbage"),
            (".bz2", bz2.compress(data) + b"trailing garbage"),
            (".tar", data),
        ):
            with self.subTest(suffix=suffix):
                limits = (
                    ResourceLimits(max_uncompressed_bytes=len(data) - 1)
                    if suffix == ".tar"
                    else None
                )
                root, package, pin = self.stage(packed, suffix, limits)
                with self.assertRaises(VfsError):
                    root.add_arch_package(package, pin)
                self.assert_empty(root)

    def test_external_decoder_must_exit_successfully_and_is_reaped(self) -> None:
        data = package_bytes(tarfile.USTAR_FORMAT)
        for code, body in (
            ("rc=7", "sys.exit(7)"),
            ("timed out", "import time; time.sleep(30)"),
        ):
            with self.subTest(code=code):
                root, package, pin = self.stage(data, ".zst")
                process = subprocess.Popen(
                    [
                        sys.executable,
                        "-c",
                        f"import sys; sys.stdout.buffer.write({data!r}); sys.stdout.buffer.flush(); {body}",
                    ],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                )
                self.addCleanup(process.wait)
                assert process.stdout is not None
                with (
                    patch.object(
                        vfs,
                        "_open_archive_stream",
                        return_value=(process.stdout, process, None),
                    ),
                    patch.object(_arch_index, "_TIMEOUT", 0.5),
                    self.assertRaisesRegex(VfsError, code),
                ):
                    root.add_arch_package(package, pin)
                self.assertIsNotNone(process.returncode)
                self.assertTrue(process.stdout.closed)
                self.assert_empty(root)
