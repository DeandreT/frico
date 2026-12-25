# SPDX-License-Identifier: MIT
"""Test the selective adapter with the real paired Rust engine."""

from __future__ import annotations

import bz2
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import replace
import gzip
import hashlib
import io
import lzma
import os
from pathlib import Path
import subprocess
import tarfile
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from frico_system import _archive_codec
from frico_system._file_integrity import verified_package_snapshot
from frico_system.package_archive import (
    ArchiveError,
    ArchiveLimits,
    SelectiveArchive,
    open_selective_archive,
)
from frico_system.vfs import VfsError, VirtualRootFS

LIMITS = ArchiveLimits(64 * 1024**2, 200 * 1024**2, 32 * 1024**2)
INFO = b"pkgname = sample\npkgver = 1\narch = any\nlicense = MIT\n"


def _member(
    name: str, kind: bytes = tarfile.REGTYPE, *, target: str = ""
) -> tarfile.TarInfo:
    member = tarfile.TarInfo(name)
    member.type = kind
    member.linkname = target
    return member


def _tar(
    *records: tuple[tarfile.TarInfo, bytes], dialect: int = tarfile.PAX_FORMAT
) -> bytes:
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w", format=dialect) as writer:
        for member, data in records:
            member.size = len(data)
            writer.addfile(member, io.BytesIO(data) if data else None)
    return output.getvalue()


class SelectivePackageArchiveTests(unittest.TestCase):
    def setUp(self) -> None:
        temp_dir = TemporaryDirectory(prefix="selective-package-")
        self.addCleanup(temp_dir.cleanup)
        self.root = Path(temp_dir.name)

    @contextmanager
    def _open(
        self,
        data: bytes,
        suffix: str = ".tar",
        *,
        limits: ArchiveLimits = LIMITS,
        expected_size: int | None = None,
    ) -> Generator[SelectiveArchive, None, None]:
        path = self.root / f"sample.pkg{suffix}"
        path.write_bytes(data)
        sha = hashlib.sha256(data).hexdigest()
        with (
            verified_package_snapshot(
                path, sha, max_bytes=len(data), directory=self.root
            ) as (snapshot, _),
            open_selective_archive(
                snapshot,
                archive_name=path.name,
                directory=self.root,
                limits=limits,
                expected_size=len(data) if expected_size is None else expected_size,
            ) as archive,
        ):
            yield archive

    def _zstd(self, data: bytes) -> bytes:
        zstd = _archive_codec.find_system_binary("zstd")
        if zstd is None:
            self.skipTest("system zstd encoder unavailable")
        return subprocess.run(
            [str(zstd), "-c", "--no-progress"],
            input=data,
            capture_output=True,
            timeout=5,
            check=True,
        ).stdout

    def test_five_codecs_and_fixed_zstd_fallback(self) -> None:
        payload = b"verified bytes"
        raw = _tar((_member("usr/share/sample"), payload))
        split = len(raw) // 2 + 3
        for suffix, packed in (
            (".tar", raw),
            (".gz", gzip.compress(raw[:split]) + gzip.compress(raw[split:])),
            (
                ".xz",
                lzma.compress(raw[:split]) + b"\0" * 4 + lzma.compress(raw[split:]),
            ),
            (".bz2", bz2.compress(raw[:split]) + bz2.compress(raw[split:])),
        ):
            with self.subTest(suffix=suffix), self._open(packed, suffix) as archive:
                self.assertEqual(archive.decoded_bytes, len(raw))
                self.assertEqual(
                    b"".join(archive.iter_content(archive.members[0])), payload
                )

        zstd = self._zstd(raw[:split]) + self._zstd(raw[split:])
        with self._open(zstd, ".zst") as archive:
            self.assertEqual(
                b"".join(archive.iter_content(archive.members[0])), payload
            )
        with (
            patch.object(_archive_codec, "load_stdlib_zstd", return_value=None),
            self._open(zstd, ".zst") as archive,
        ):
            self.assertEqual(
                b"".join(archive.iter_content(archive.members[0])), payload
            )
        with (
            patch.object(_archive_codec, "load_stdlib_zstd", return_value=None),
            self.assertRaisesRegex(ArchiveError, "zstd decompression failed"),
            self._open(zstd[:-1], ".zst"),
        ):
            self.fail("a failing decoder exposed an archive")

    def test_ordered_raw_names_and_forward_targets(self) -> None:
        first = b"a" * (65_536 + 5)
        second = b"second"
        hardlink = _member("copy", tarfile.LNKTYPE)
        hardlink.pax_headers = {"linkpath": "./dir//./file"}
        file = _member("placeholder")
        file.pax_headers = {"path": "./dir//./file"}
        raw = _tar(
            (hardlink, b""),
            (_member("./", tarfile.DIRTYPE), b""),
            (file, first),
            (_member("./dir//./file"), second),
            (_member("/absolute\\spelling"), b"literal"),
            (_member("./.hidden"), b"hidden"),
            (_member("dir/link", tarfile.SYMTYPE, target="/root\\literal"), b""),
            (_member("dir/fifo", tarfile.FIFOTYPE), b""),
            (_member("dir/char", tarfile.CHRTYPE), b""),
            (_member(".INSTALL"), b"not executed"),
        )
        with self._open(raw) as archive:
            self.assertIsNone(archive.pkginfo)
            self.assertEqual(archive.install_scripts, 1)
            self.assertEqual(
                [(entry.name, entry.kind) for entry in archive.members],
                [
                    ("copy", "hardlink"),
                    ("./", "dir"),
                    ("./dir//./file", "file"),
                    ("./dir//./file", "file"),
                    ("/absolute\\spelling", "file"),
                    ("./.hidden", "file"),
                    ("dir/link", "symlink"),
                    ("dir/fifo", "fifo"),
                    ("dir/char", "character_device"),
                ],
            )
            self.assertEqual(archive.members[0].link, "./dir//./file")
            self.assertEqual(archive.members[6].link, "/root\\literal")
            target, duplicate = archive.members[2:4]
            stream = archive.iter_content(target)
            head = next(stream)
            self.assertEqual(len(head), 65_536)
            self.assertEqual(raw[target.offset : target.offset + target.size], first)
            self.assertEqual(b"".join(archive.iter_content(duplicate)), second)
            self.assertEqual(head + b"".join(stream), first)
            for invalid in (
                archive.members[0],
                archive.members[1],
                archive.members[-1],
                replace(target),
            ):
                with self.assertRaises(ArchiveError):
                    next(archive.iter_content(invalid))
        with self.assertRaisesRegex(ArchiveError, "closed"):
            next(archive.iter_content(target))

    def test_selective_metadata_is_optional_but_vfs_remains_strict(self) -> None:
        raw = _tar((_member("./usr/first"), b"payload"))
        with self._open(raw) as archive:
            self.assertIsNone(archive.pkginfo)
        vfs = VirtualRootFS(self.root / "blobs")
        path = self.root / "sample.pkg.tar"
        with self.assertRaisesRegex(VfsError, "missing .PKGINFO"):
            vfs.add_arch_package(path, hashlib.sha256(raw).hexdigest())
        denied = _tar(
            (_member("usr/first"), b"payload"),
            (_member(".PKGINFO"), INFO.replace(b"MIT", b"proprietary")),
        )
        with self._open(denied) as archive:
            assert archive.pkginfo is not None
            self.assertEqual(archive.pkginfo.licenses, ("proprietary",))
        with self.assertRaisesRegex(VfsError, "non-allowlisted license"):
            vfs.add_arch_package(path, hashlib.sha256(denied).hexdigest())
        self.assertFalse(vfs.entries)
        self.assertFalse(list(vfs.blob_dir.iterdir()))

    def test_gnu_effective_spelling_is_not_the_short_header_placeholder(self) -> None:
        name = "./" + "long-segment/" * 10 + "/./leaf"
        raw = _tar(
            (_member("forward", tarfile.LNKTYPE, target=name), b""),
            (_member(name), b"a"),
            dialect=tarfile.GNU_FORMAT,
        )
        with self._open(raw) as archive:
            link, target = archive.members
            self.assertEqual(link.link, name)
            self.assertEqual(target.name, name)
            self.assertEqual(b"".join(archive.iter_content(target)), b"a")

    def test_limits_truncation_and_trailers_are_not_partial_results(self) -> None:
        raw = _tar((_member("one"), b"data"))
        for data, suffix, message in (
            (raw[:512], ".tar", "truncated_tar"),
            (raw[:-1] + b"x", ".tar", "invalid_trailer"),
            (gzip.compress(raw)[:-1], ".gz", "end-of-stream"),
            (lzma.compress(raw) + b"invalid", ".xz", "compressed frame"),
            (bz2.compress(raw) + b"invalid", ".bz2", "compressed frame"),
        ):
            with (
                self.subTest(suffix=suffix, message=message),
                self.assertRaisesRegex(ArchiveError, message),
                self._open(data, suffix),
            ):
                self.fail("an incomplete archive escaped")
        for limits, message in (
            (replace(LIMITS, compressed_bytes=len(raw) - 1), "compressed limit"),
            (replace(LIMITS, decoded_bytes=len(raw) - 1), "decoded limit"),
        ):
            with (
                self.assertRaisesRegex(ArchiveError, message),
                self._open(raw, limits=limits),
            ):
                self.fail("an oversized archive escaped")
        with (
            self.assertRaisesRegex(ArchiveError, "size does not match"),
            self._open(raw, expected_size=len(raw) + 1),
        ):
            self.fail("a mismatched size pin escaped")
        with (
            self._open(raw, limits=replace(LIMITS, member_bytes=3)) as archive,
            self.assertRaisesRegex(ArchiveError, "content limit"),
        ):
            next(archive.iter_content(archive.members[0]))

    def test_invalid_unselected_members_and_metadata_refuse(self) -> None:
        sparse = _member("unused")
        sparse.pax_headers = {"GNU.sparse.size": "5"}
        for record, error in (
            ((_member("a/../unused"), b""), "path_traversal"),
            (
                (_member("ignored", tarfile.LNKTYPE, target="../file"), b""),
                "path_traversal",
            ),
            ((_member("/.INSTALL"), b"alias"), "metadata_alias"),
            (
                (_member(".MTREE", tarfile.SYMTYPE, target="elsewhere"), b""),
                "invalid_package_metadata_type",
            ),
            ((_member(".PKGINFO"), b"not metadata"), "invalid_pkginfo"),
            ((_member(".PKGINFO"), INFO + b"\xff"), "invalid_pkginfo_utf8"),
            ((_member("ignored", tarfile.FIFOTYPE), b"oops"), "nonfile_payload"),
            ((sparse, b""), "unsupported_pax_key"),
        ):
            raw = _tar((_member("first"), b"data"), record)
            with (
                self.subTest(error=error),
                self.assertRaisesRegex(ArchiveError, error),
                self._open(raw),
            ):
                self.fail("the valid prefix became observable")

    def test_named_file_is_not_a_verified_snapshot(self) -> None:
        path = self.root / "named.tar"
        path.write_bytes(_tar((_member("file"), b"payload")))
        with (
            path.open("rb") as named,
            self.assertRaisesRegex(ArchiveError, "anonymous read-only snapshot"),
            open_selective_archive(
                named,
                archive_name=path.name,
                directory=self.root,
                limits=LIMITS,
            ),
        ):
            self.fail("a named original was accepted")
        self.assertTrue(path.is_file())
        self.assertEqual(os.listdir(self.root), [path.name])
