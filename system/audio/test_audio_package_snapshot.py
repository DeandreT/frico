# SPDX-License-Identifier: MIT
"""Exercise both audio package consumers through the paired snapshot transport."""

from __future__ import annotations

from collections.abc import Generator
from contextlib import contextmanager
import hashlib
from importlib import import_module
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
from typing import BinaryIO
import unittest
from unittest.mock import patch

import check_audio_stack as audio

from frico_system import native_boundary
from frico_system._file_integrity import FileDigest
from frico_system.integrity import IntegrityError

# The audio entry point adds the sibling source paths for standalone execution.
packages = import_module("_frico_audio_packages")
_MEMBER = "etc/pipewire/pipewire.conf.d/51-pico4-quantum.conf"
_ORIGINAL = b"synthetic original configuration\n"
_REPLACEMENT = b"synthetic replacement configuration\n"


def _tar(name: str, member: bytes, *, license_id: str = "MIT") -> bytes:
    out = io.BytesIO()
    metadata = (
        f"pkgname = {name}\npkgver = 1-1\narch = aarch64\nlicense = {license_id}\n"
    )
    with tarfile.open(fileobj=out, mode="w") as archive:
        for path, data in ((".PKGINFO", metadata.encode()), (_MEMBER, member)):
            info = tarfile.TarInfo(path)
            info.size = len(data)
            info.mode = 0o644
            archive.addfile(info, io.BytesIO(data))
    return out.getvalue()


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class TestAudioPackageSnapshot(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory(prefix="frico-audio-snapshot-")
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)

    def test_inspection_and_extraction_consume_only_verified_bytes(self) -> None:
        original = _tar("original", _ORIGINAL)
        replacement = _tar("replacement", _REPLACEMENT)
        pkg = self.root / "fixture.pkg.tar"
        new = self.root / "replacement.pkg.tar"
        verified_snapshot = packages.verified_package_snapshot

        @contextmanager
        def replace_source(
            path: Path, expected_sha256: str, *, max_bytes: int, directory: Path
        ) -> Generator[tuple[BinaryIO, FileDigest], None, None]:
            with verified_snapshot(
                path, expected_sha256, max_bytes=max_bytes, directory=directory
            ) as evidence:
                new.write_bytes(replacement)
                new.replace(path)
                yield evidence

        for consumer in ("inspection", "unpinned inspection", "extraction"):
            with self.subTest(consumer=consumer):
                pkg.write_bytes(original)
                with (
                    patch.object(packages, "verified_package_snapshot", replace_source),
                    patch.object(
                        native_boundary,
                        "_run_request",
                        wraps=native_boundary._run_request,
                    ) as bridge,
                ):
                    if consumer == "extraction":
                        extracted = audio._safe_extract_into_private_root(
                            pkg, _sha(original), self.root / "out"
                        )
                        self.assertEqual(extracted[_MEMBER], _sha(_ORIGINAL))
                        self.assertEqual(
                            (self.root / "out" / _MEMBER).read_bytes(), _ORIGINAL
                        )
                    else:
                        expected = (
                            None
                            if consumer == "unpinned inspection"
                            else _sha(original)
                        )
                        metadata = audio.inspect_arch_pkg_metadata(
                            pkg, expected_sha256=expected
                        )
                        self.assertEqual(metadata["pkginfo"]["pkgname"], "original")
                        self.assertEqual(
                            metadata["members"][_MEMBER]["sha256"], _sha(_ORIGINAL)
                        )
                        self.assertEqual(
                            (metadata["sha256"], metadata["compressed_bytes"]),
                            (_sha(original), len(original)),
                        )
                operations = [
                    json.loads(call.args[0])["operation"]
                    for call in bridge.call_args_list
                ]
                expected_operations = ["stage_pinned_package"]
                if consumer == "unpinned inspection":
                    expected_operations.insert(0, "hash_files")
                self.assertEqual(operations, expected_operations)
                self.assertEqual(pkg.read_bytes(), replacement)

    def test_unpinned_source_replaced_after_first_hash_is_refused(self) -> None:
        pkg = self.root / "fixture.pkg.tar"
        replacement = self.root / "different.pkg.tar"
        pkg.write_bytes(_tar("original", _ORIGINAL))
        replacement.write_bytes(_tar("replacement", _REPLACEMENT))
        real_hash = packages.sha256_file_bounded

        def replace_after_hash(
            path: Path, *, max_bytes: int, follow_symlinks: bool
        ) -> FileDigest:
            digest = real_hash(
                path, max_bytes=max_bytes, follow_symlinks=follow_symlinks
            )
            replacement.replace(path)
            return digest

        with (
            patch.object(packages, "sha256_file_bounded", replace_after_hash),
            patch.object(packages, "_decode_pkg_snapshot") as decoder,
            self.assertRaisesRegex(
                IntegrityError, "SHA-256 mismatch for package fixture"
            ),
        ):
            audio.inspect_arch_pkg_metadata(pkg)
        decoder.assert_not_called()

    def test_zstd_backends_share_the_verified_stream_and_limit(self) -> None:
        stdlib = packages._stdlib_zstd
        external = shutil.which("zstd")
        if stdlib is None and external is None:
            self.skipTest("No zstd backend available")
        raw = _tar("synthetic", _ORIGINAL)
        if stdlib is not None:
            compressed = stdlib.compress(raw)
        else:
            assert external is not None
            compressed = subprocess.run(
                [external, "-c"], input=raw, capture_output=True, check=True, timeout=10
            ).stdout
        pkg = self.root / "fixture.pkg.tar.ZSTD"
        bad = self.root / "malformed.pkg.tar.zst"
        pkg.write_bytes(compressed)
        bad.write_bytes(b"not zstd")
        backends = ["stdlib"] if stdlib is not None else []
        if external is not None:
            backends.append("external")

        for backend in backends:
            implementation = stdlib if backend == "stdlib" else None
            with (
                self.subTest(backend=backend),
                patch.object(packages, "_stdlib_zstd", implementation),
                patch.object(subprocess, "Popen", wraps=subprocess.Popen) as launches,
            ):
                info = audio.inspect_arch_pkg_metadata(
                    pkg, expected_sha256=_sha(compressed)
                )
                self.assertEqual(info["pkginfo"]["pkgname"], "synthetic")
                extracted = audio._safe_extract_into_private_root(
                    pkg, _sha(compressed), self.root / backend
                )
                self.assertEqual(extracted, {_MEMBER: _sha(_ORIGINAL)})
                self.assertEqual(
                    audio._decompress_pkg_tar_bounded(pkg, max_bytes=len(raw)), raw
                )
                with self.assertRaisesRegex(
                    audio.AudioDiagError, "fixture.pkg.tar.ZSTD exceeded"
                ):
                    audio._decompress_pkg_tar_bounded(pkg, max_bytes=len(raw) - 1)
                if implementation is None:
                    with self.assertRaisesRegex(
                        audio.AudioDiagError, "zstd failed on malformed"
                    ):
                        audio.inspect_arch_pkg_metadata(
                            bad, expected_sha256=_sha(b"not zstd")
                        )
                    codec_calls = [
                        call
                        for call in launches.call_args_list
                        if call.args[0][0] == external
                    ]
                    self.assertEqual(len(codec_calls), 5)
                    for call in codec_calls:
                        self.assertEqual(
                            call.args[0], [external, "-dc", "--no-progress"]
                        )
                        self.assertTrue(hasattr(call.kwargs["stdin"], "fileno"))
                        self.assertNotIn("pass_fds", call.kwargs)
                else:
                    with self.assertRaises((implementation.ZstdError, EOFError)):
                        audio.inspect_arch_pkg_metadata(
                            bad, expected_sha256=_sha(b"not zstd")
                        )

    def test_refusals_precede_decoding_and_no_follow_is_preserved(self) -> None:
        raw = _tar("fixture", _ORIGINAL)
        pkg = self.root / "fixture.pkg.tar"
        pkg.write_bytes(raw)
        alias = self.root / "symlink.pkg.tar"
        alias.symlink_to(pkg)
        missing = self.root / "missing.pkg.tar"
        out = self.root / "out"
        with patch.object(packages, "_decode_pkg_snapshot") as decoder:
            for path in (alias, missing):
                with self.subTest(path=path.name):
                    for pin in (_sha(raw), None):
                        with self.assertRaisesRegex(
                            IntegrityError, "Cannot safely open"
                        ):
                            audio.inspect_arch_pkg_metadata(path, expected_sha256=pin)
                    with self.assertRaisesRegex(IntegrityError, "Cannot safely open"):
                        audio._safe_extract_into_private_root(path, _sha(raw), out)
            with patch.object(packages, "MAX_PKG_COMPRESSED_BYTES", len(raw) - 1):
                for pin in (_sha(raw), None):
                    with self.assertRaisesRegex(IntegrityError, "exceeds size limit"):
                        audio.inspect_arch_pkg_metadata(pkg, expected_sha256=pin)
                with self.assertRaisesRegex(IntegrityError, "exceeds size limit"):
                    audio._safe_extract_into_private_root(pkg, _sha(raw), out)
            with patch.dict(
                os.environ, {"FRICO_RS_BIN": str(self.root / "missing-engine")}
            ):
                for pin in (_sha(raw), None):
                    with self.assertRaisesRegex(
                        IntegrityError, "offline Rust artifact engine is unavailable"
                    ):
                        audio.inspect_arch_pkg_metadata(pkg, expected_sha256=pin)
                with self.assertRaisesRegex(
                    IntegrityError, "offline Rust artifact engine is unavailable"
                ):
                    audio._safe_extract_into_private_root(pkg, _sha(raw), out)
        decoder.assert_not_called()
        self.assertFalse(out.exists())

    def test_tar_labels_license_and_member_pins_are_preserved(self) -> None:
        raw = _tar("fixture", _ORIGINAL)
        pkg = self.root / "fixture.pkg.tar"
        pkg.write_bytes(raw)
        self.assertEqual(
            audio._decompress_pkg_tar_bounded(pkg, max_bytes=len(raw)), raw
        )
        with self.assertRaisesRegex(
            audio.AudioDiagError, "Archive fixture.pkg.tar exceeded"
        ):
            audio._decompress_pkg_tar_bounded(pkg, max_bytes=len(raw) - 1)
        unsupported = self.root / "fixture.pkg.tar.gz"
        unsupported.write_bytes(raw)
        with self.assertRaisesRegex(IntegrityError, "SHA-256 mismatch for package"):
            audio.inspect_arch_pkg_metadata(unsupported, expected_sha256="0" * 64)
        with self.assertRaisesRegex(
            audio.AudioDiagError, "Unsupported package extension: fixture.pkg.tar.gz"
        ):
            audio.inspect_arch_pkg_metadata(unsupported, expected_sha256=_sha(raw))
        malformed = self.root / "malformed.pkg.tar"
        malformed.write_bytes(b"not tar")
        with self.assertRaises(tarfile.ReadError):
            audio.inspect_arch_pkg_metadata(malformed, expected_sha256=_sha(b"not tar"))
        with self.assertRaisesRegex(audio.AudioDiagError, "Member digest mismatch"):
            audio._safe_extract_into_private_root(
                pkg,
                _sha(raw),
                self.root / "member-refused",
                expected_member_digests={_MEMBER: {"sha256": "0" * 64}},
            )
        self.assertFalse((self.root / "member-refused" / _MEMBER).exists())
        forbidden = _tar("fixture", _ORIGINAL, license_id="LicenseRef-Closed")
        pkg.write_bytes(forbidden)
        with self.assertRaisesRegex(audio.AudioDiagError, "LicenseRef-Closed"):
            audio._safe_extract_into_private_root(
                pkg, _sha(forbidden), self.root / "license-refused"
            )
        self.assertFalse((self.root / "license-refused" / _MEMBER).exists())
