# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Paired offline tests for shared exact Arch package projection."""

from __future__ import annotations

from collections.abc import Generator
from contextlib import contextmanager
import hashlib
import io
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tarfile
from tempfile import TemporaryDirectory
from typing import BinaryIO
import unittest
from unittest.mock import patch

from frico_system import _arch_index, package_projection
from frico_system._file_integrity import FileDigest
from frico_system.package_projection import (
    MAX_DECODED_PACKAGE_BYTES,
    MAX_EXACT_MEMBER_BYTES,
    ArchiveError,
    PackagePin,
    extract_exact_package,
)
from tests.fixtures import compress_zstd, open_zstd_writer

VALID_PKGINFO = b"pkgname = demo\npkgver = 1.0-1\narch = aarch64\nlicense = MIT\n"


def _member(
    name: str,
    kind: bytes = tarfile.REGTYPE,
    *,
    mode: int = 0o644,
    target: str = "",
) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.type = kind
    info.mode = mode
    info.linkname = target
    return info


def _tar(
    *records: tuple[tarfile.TarInfo, bytes],
    dialect: int = tarfile.PAX_FORMAT,
) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=dialect) as writer:
        for info, data in records:
            info.size = len(data)
            writer.addfile(info, io.BytesIO(data) if data else None)
    return buf.getvalue()


def _write_pin(root: Path, filename: str, raw: bytes) -> PackagePin:
    packed = compress_zstd(raw) if filename.endswith(".zst") else raw
    path = root / filename
    path.write_bytes(packed)
    return PackagePin(path, filename, len(packed), hashlib.sha256(packed).hexdigest())


class PackageProjectionTests(unittest.TestCase):
    def setUp(self) -> None:
        temp_dir = TemporaryDirectory(prefix="pkg-proj-")
        self.addCleanup(temp_dir.cleanup)
        self.root = Path(temp_dir.name)

    def test_exact_order_duplicates_hardlinks_symlinks_and_effective_names(
        self,
    ) -> None:
        long_dir = "usr/lib/" + "segment-" * 14
        long_file = f"{long_dir}/payload.so"
        long_link = f"{long_dir}/alias.so"
        raw = _tar(
            (_member("./", tarfile.DIRTYPE, mode=0o755), b""),
            (_member(".PKGINFO"), VALID_PKGINFO),
            (_member(".INSTALL"), b"post_install() { :; }\n"),
            # Forward + out-of-selection hardlink target appears later and is not allowlisted.
            (_member("usr/bin/fwd", tarfile.LNKTYPE, target="usr/lib/unselected"), b""),
            (_member("usr/share/dup", mode=0o644), b"first"),
            (_member("usr/share/dup", mode=0o755), b"second"),
            (_member("usr/lib/liba.so", tarfile.SYMTYPE, target="liba.so.1"), b""),
            (_member("usr/lib/unselected", mode=0o750), b"target-bytes"),
            (
                _member(
                    "usr/lib/systemd/system/system-systemd\\x2dcryptsetup.slice",
                    mode=0o644,
                ),
                b"[Slice]\n",
            ),
            (_member(long_link, tarfile.LNKTYPE, target=long_file), b""),
            (_member(long_file, mode=0o640), b"long-bytes"),
            dialect=tarfile.GNU_FORMAT,
        )
        pin = _write_pin(self.root, "demo-1.0-1-aarch64.pkg.tar.zst", raw)
        allowlist = (
            long_link,
            "usr/lib/liba.so",
            "usr/share/dup",
            "usr/bin/fwd",
        )
        entries = extract_exact_package(pin, allowlist)
        self.assertEqual([e.path for e in entries], list(allowlist))
        self.assertEqual(entries[0].mode, stat.S_IFREG | 0o644)
        self.assertEqual(entries[0].data, b"long-bytes")
        self.assertEqual(entries[1].mode, stat.S_IFLNK | 0o777)
        self.assertEqual(entries[1].data, b"liba.so.1")
        self.assertEqual(entries[2].mode, stat.S_IFREG | 0o755)
        self.assertEqual(entries[2].data, b"second")
        self.assertEqual(entries[3].mode, stat.S_IFREG | 0o755)
        self.assertEqual(entries[3].data, b"target-bytes")

        # PAX effective path and linkpath override header placeholders.
        pax_file = _member("placeholder-file", mode=0o755)
        pax_file.pax_headers = {"path": long_file}
        pax_link = _member("placeholder-link", tarfile.LNKTYPE)
        pax_link.pax_headers = {"path": long_link, "linkpath": long_file}
        pax_pin = _write_pin(
            self.root,
            "pax-1.0-1-aarch64.pkg.tar.zst",
            _tar((pax_link, b""), (pax_file, b"pax-bytes"), dialect=tarfile.PAX_FORMAT),
        )
        pax_entries = extract_exact_package(pax_pin, (long_link,))
        self.assertEqual(len(pax_entries), 1)
        self.assertEqual(pax_entries[0].path, long_link)
        self.assertEqual(pax_entries[0].mode, stat.S_IFREG | 0o755)
        self.assertEqual(pax_entries[0].data, b"pax-bytes")

    def test_exact_refuses_missing_types_bad_links_metadata_and_late_corruption(
        self,
    ) -> None:
        sparse = _member("usr/share/unused")
        sparse.pax_headers = {"GNU.sparse.size": "5"}
        cases: list[tuple[str, bytes, tuple[str, ...], str]] = [
            (
                "missing",
                _tar((_member("usr/bin/a"), b"ok")),
                ("usr/bin/a", "usr/bin/missing"),
                "missing required allowlisted files",
            ),
            (
                "selected_dir",
                _tar((_member("usr/share/dir", tarfile.DIRTYPE, mode=0o755), b"")),
                ("usr/share/dir",),
                "Unsupported tar member type",
            ),
            (
                "selected_fifo",
                _tar((_member("usr/share/pipe", tarfile.FIFOTYPE), b"")),
                ("usr/share/pipe",),
                "Unsupported tar member type",
            ),
            (
                "abs_symlink",
                _tar((_member("usr/lib/l", tarfile.SYMTYPE, target="/usr/lib/t"), b"")),
                ("usr/lib/l",),
                "Absolute symlink target not permitted",
            ),
            (
                "escape_symlink",
                _tar(
                    (
                        _member("usr/lib/l", tarfile.SYMTYPE, target="../../../etc/x"),
                        b"",
                    )
                ),
                ("usr/lib/l",),
                "link_escape",
            ),
            (
                "chained_hardlink",
                _tar(
                    (_member("usr/bin/a"), b"ok"),
                    (_member("usr/bin/b", tarfile.LNKTYPE, target="usr/bin/a"), b""),
                    (_member("usr/bin/c", tarfile.LNKTYPE, target="usr/bin/b"), b""),
                ),
                ("usr/bin/c",),
                "missing or non-regular",
            ),
            (
                "abs_hardlink",
                _tar(
                    (_member("usr/bin/a"), b"ok"),
                    (_member("usr/bin/b", tarfile.LNKTYPE, target="/usr/bin/a"), b""),
                ),
                ("usr/bin/b",),
                "Unsafe tar member path",
            ),
            (
                "unselected_leading_slash",
                _tar((_member("usr/bin/a"), b"ok"), (_member("/etc/evil"), b"x")),
                ("usr/bin/a",),
                "Unsafe tar member path",
            ),
            (
                "unselected_traversal",
                _tar((_member("usr/bin/a"), b"ok"), (_member("usr/../evil"), b"x")),
                ("usr/bin/a",),
                "path_traversal",
            ),
            (
                "malformed_pkginfo",
                _tar(
                    (_member(".PKGINFO"), b"pkgname = broken\n"),
                    (_member("usr/bin/a"), b"ok"),
                ),
                ("usr/bin/a",),
                "invalid_pkginfo",
            ),
            (
                "late_sparse",
                _tar((_member("usr/bin/a"), b"ok"), (sparse, b"")),
                ("usr/bin/a",),
                "unsupported_pax_key",
            ),
            (
                "late_corrupt_trailer",
                _tar((_member("usr/bin/a"), b"ok"))[:-1] + b"!",
                ("usr/bin/a",),
                "invalid_trailer",
            ),
        ]
        for label, raw, allowlist, pattern in cases:
            with self.subTest(case=label):
                pin = _write_pin(self.root, f"{label}.pkg.tar.zst", raw)
                with self.assertRaisesRegex(ArchiveError, pattern):
                    extract_exact_package(pin, allowlist)

    def test_exact_enforces_32_mib_member_and_200_mib_decoded_caps(self) -> None:
        oversized = bytes(MAX_EXACT_MEMBER_BYTES + 1)
        raw = _tar(
            (_member("usr/bin/small", mode=0o755), b"small-ok"),
            (_member("usr/lib/big.bin", mode=0o644), oversized),
            (
                _member("usr/lib/big.link", tarfile.LNKTYPE, target="usr/lib/big.bin"),
                b"",
            ),
        )
        pin = _write_pin(self.root, "cap32.pkg.tar.zst", raw)
        # Unselected >32 MiB file inside a <=200 MiB TAR is skipped cleanly.
        small = extract_exact_package(pin, ("usr/bin/small",))
        self.assertEqual(len(small), 1)
        self.assertEqual(small[0].data, b"small-ok")
        # Selecting the >32 MiB file directly or via hardlink fails closed.
        with self.assertRaisesRegex(ArchiveError, "content limit"):
            extract_exact_package(pin, ("usr/lib/big.bin",))
        with self.assertRaisesRegex(ArchiveError, "content limit"):
            extract_exact_package(pin, ("usr/lib/big.link",))

        # Decoded TAR >200 MiB fails closed before yielding any members.
        buf = io.BytesIO()
        chunk = bytes(1024 * 1024)
        total = MAX_DECODED_PACKAGE_BYTES + 1024 * 1024
        with (
            open_zstd_writer(buf) as zf,
            tarfile.open(fileobj=zf, mode="w|") as tf,
        ):
            info = tarfile.TarInfo("usr/lib/huge.bin")
            info.size = total
            tf.addfile(
                info,
                _ZeroStream(total, chunk),
            )
        packed = buf.getvalue()
        huge_path = self.root / "cap200.pkg.tar.zst"
        huge_path.write_bytes(packed)
        huge_pin = PackagePin(
            huge_path,
            huge_path.name,
            len(packed),
            hashlib.sha256(packed).hexdigest(),
        )
        with self.assertRaisesRegex(ArchiveError, "decoded limit"):
            extract_exact_package(huge_pin, ("usr/lib/huge.bin",))

    def test_replacement_and_absent_or_obsolete_engine(self) -> None:
        good_raw = _tar((_member("usr/bin/tool", mode=0o755), b"original-payload"))
        bad_raw = _tar((_member("usr/bin/tool", mode=0o755), b"replaced-payload"))
        pin = _write_pin(self.root, "swap.pkg.tar.zst", good_raw)
        bad_bytes = compress_zstd(bad_raw)

        # Replacement after verified_package_snapshot opens the anonymous fd cannot affect output.
        original_snapshot = package_projection.verified_package_snapshot

        @contextmanager
        def swap_after_snapshot(
            path: Path,
            expected_sha256: str,
            *,
            max_bytes: int,
            directory: Path,
            label: str | None = None,
            reject_symlink_ancestry: bool = False,
        ) -> Generator[tuple[BinaryIO, FileDigest], None, None]:
            with original_snapshot(
                path,
                expected_sha256,
                max_bytes=max_bytes,
                directory=directory,
                label=label,
                reject_symlink_ancestry=reject_symlink_ancestry,
            ) as opened:
                pin.path.write_bytes(bad_bytes)
                yield opened

        with patch.object(
            package_projection, "verified_package_snapshot", swap_after_snapshot
        ):
            entries = extract_exact_package(pin, ("usr/bin/tool",))
        self.assertEqual(entries[0].data, b"original-payload")

        # Now that pin.path on disk holds replaced bytes, fresh extraction refuses the mismatch.
        with self.assertRaises(ArchiveError):
            extract_exact_package(pin, ("usr/bin/tool",))

        # Restore original file, then replace with a leaf symlink -> refused.
        pin.path.write_bytes(compress_zstd(good_raw))
        target = self.root / "symlink-target"
        pin.path.rename(target)
        pin.path.symlink_to(target)
        with self.assertRaises(ArchiveError):
            extract_exact_package(pin, ("usr/bin/tool",))
        pin.path.unlink()
        target.rename(pin.path)

        # Absent engine refuses.
        with (
            patch.dict(
                os.environ, {"FRICO_RS_BIN": str(self.root / "missing-frico-rs")}
            ),
            self.assertRaises(ArchiveError),
        ):
            extract_exact_package(pin, ("usr/bin/tool",))

        # Obsolete/incompatible ELF engine refuses.
        obsolete = self.root / "obsolete-frico-rs"
        shutil.copyfile("/usr/bin/true", obsolete)
        obsolete.chmod(0o700)
        with (
            patch.dict(os.environ, {"FRICO_RS_BIN": str(obsolete)}),
            self.assertRaises(ArchiveError),
        ):
            extract_exact_package(pin, ("usr/bin/tool",))

        # Simulated legacy VFS-only header (missing profile="selective") refuses.
        real_popen = subprocess.Popen

        def legacy_header_popen(
            args: tuple[str, str],
            *,
            executable: str,
            stdin: BinaryIO,
            stdout: int,
            stderr: int,
            env: dict[str, str],
            pass_fds: tuple[int, ...],
        ) -> subprocess.Popen[bytes]:
            rewritten = (
                (args[0], "arch-tar-index-v1")
                if args[1] == "arch-tar-select-v1"
                else args
            )
            return real_popen(
                rewritten,
                executable=executable,
                stdin=stdin,
                stdout=stdout,
                stderr=stderr,
                env=env,
                pass_fds=pass_fds,
            )

        with (
            patch.object(_arch_index.subprocess, "Popen", legacy_header_popen),
            self.assertRaisesRegex(ArchiveError, "Missing or incompatible"),
        ):
            extract_exact_package(pin, ("usr/bin/tool",))


class _ZeroStream(io.RawIOBase):
    def __init__(self, remaining: int, chunk: bytes) -> None:
        self._remaining = remaining
        self._chunk = chunk

    def readable(self) -> bool:
        return True

    def read(self, size: int = -1) -> bytes:
        if self._remaining <= 0:
            return b""
        want = (
            len(self._chunk)
            if size is None or size < 0
            else min(size, len(self._chunk))
        )
        take = min(want, self._remaining)
        self._remaining -= take
        return self._chunk[:take]
