# SPDX-License-Identifier: MIT
"""Offline package admission tests at the native boot initramfs boundary."""

from __future__ import annotations

from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import replace
import gzip
import hashlib
import io
import os
from pathlib import Path
import stat
import tarfile
import tempfile
from typing import Any, BinaryIO
import unittest
from unittest.mock import patch

from frico_vm import _native_boot_bootstrap as bootstrap
from frico_vm.manifest import PackageSpec, RuntimeManifest, load_manifest
from frico_vm.native_boot import NativeBootError

if __package__:
    from .native_boot_cases.scripts import _synthetic_static_elf
    from .test_initramfs import _parse_cpio_newc
else:
    from native_boot_cases.scripts import _synthetic_static_elf
    from test_initramfs import _parse_cpio_newc


class NativeBootPackageSnapshotTests(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.glibc_path = self.root / "glibc.pkg.tar"
        self.busybox_target = self.root / "busybox-backing"
        self.busybox_path = self.root / "busybox.pkg.tar.gz"
        self.busybox_path.symlink_to(self.busybox_target.name)
        manifest = load_manifest()
        glibc = next(pkg for pkg in manifest.packages if pkg.name == "glibc")
        busybox = next(pkg for pkg in manifest.packages if pkg.name == "busybox")
        self.glibc = self._write_package(
            replace(glibc, filename=self.glibc_path.name),
            self.glibc_path,
            {
                "usr/lib/ld-linux-aarch64.so.1": "libc.so.6",
                "usr/lib/libc.so.6": b"libc",
            },
        )
        self.busybox = self._write_package(
            replace(busybox, filename=self.busybox_path.name),
            self.busybox_target,
            {"usr/bin/busybox": b"busybox"},
        )
        self.manifest = replace(manifest, packages=(self.glibc, self.busybox))

    def _write_package(
        self, pin: PackageSpec, dest: Path, members: dict[str, bytes | str]
    ) -> PackageSpec:
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as archive:
            for path, payload in members.items():
                entry = tarfile.TarInfo(path)
                if isinstance(payload, str):
                    entry.type = tarfile.SYMTYPE
                    entry.linkname = payload
                    archive.addfile(entry)
                else:
                    entry.mode = 0o751 if path.startswith("usr/bin/") else 0o640
                    entry.size = len(payload)
                    archive.addfile(entry, io.BytesIO(payload))
        data = buf.getvalue()
        if pin.filename.endswith(".gz"):
            data = gzip.compress(data, mtime=0)
        dest.write_bytes(data)
        return replace(
            pin,
            size=len(data),
            sha256=hashlib.sha256(data).hexdigest(),
        )

    def _build(
        self, manifest: RuntimeManifest, output: Path
    ) -> tuple[Path, str, int, dict[str, Any]]:
        return bootstrap.build_native_bootstrap_initramfs(
            manifest,
            self.root,
            output,
            expected_digest_paths=(),
            ld_list_targets=(),
            ephemeral_overlay=True,
        )

    def test_bootstrap_uses_admitted_bytes_after_replacing_sources(self) -> None:
        # The only mocked build step supplies unexecuted PID 1 fixture bytes.
        with patch.object(
            bootstrap, "_build_native_guest_init", return_value=_synthetic_static_elf()
        ):
            reference, ref_sha, ref_size, ref_disclosure = self._build(
                self.manifest, self.root / "reference.gz"
            )
            actual, sha, size, disclosure = self._build_with_source_replacement()
        payload = actual.read_bytes()
        self.assertEqual(payload, reference.read_bytes())
        self.assertEqual((sha, size, disclosure), (ref_sha, ref_size, ref_disclosure))
        self.assertEqual(actual.stat().st_mode & 0o777, 0o600)
        self.assertTrue(self.busybox_path.is_symlink())
        self.assertEqual(list(self.root.glob("frico-vm-pkg-*")), [])
        entries = _parse_cpio_newc(gzip.decompress(payload))
        self.assertEqual(
            entries["usr/bin/busybox"][:2], (stat.S_IFREG | 0o755, b"busybox")
        )
        self.assertEqual(
            entries["usr/lib/libc.so.6"][:2], (stat.S_IFREG | 0o644, b"libc")
        )
        self.assertEqual(
            entries["usr/lib/ld-linux-aarch64.so.1"][:2],
            (stat.S_IFLNK | 0o777, b"libc.so.6"),
        )

    def _build_with_source_replacement(self) -> tuple[Path, str, int, dict[str, Any]]:
        from frico_system import _file_integrity

        original = _file_integrity.verified_package_snapshot
        replaced: list[Path] = []

        @contextmanager
        def replace_after_admission(
            path: Path, expected_sha256: str, *, max_bytes: int, directory: Path
        ) -> Generator[tuple[BinaryIO, _file_integrity.FileDigest], None, None]:
            with original(
                path, expected_sha256, max_bytes=max_bytes, directory=directory
            ) as snapshot:
                # A fresh open through either original input name now sees different bytes.
                replacement = self.root / "replacement"
                replacement.write_bytes(b"!" * max_bytes)
                replacement.replace(path)
                replaced.append(path)
                yield snapshot

        with patch.object(
            _file_integrity, "verified_package_snapshot", replace_after_admission
        ):
            result = self._build(self.manifest, self.root / "replaced.gz")
        self.assertEqual(replaced, [self.glibc_path, self.busybox_target])
        return result

    def test_refused_bootstrap_never_extracts_or_builds_init(self) -> None:
        tests = (
            (
                replace(self.glibc, size=self.glibc.size + 1, sha256="!" * 64),
                "glibc.*size mismatch",
            ),
            (replace(self.glibc, sha256="!" * 64), "glibc.*Invalid.*sha256 pin"),
            (replace(self.busybox, sha256="0" * 64), "busybox.*SHA-256 mismatch"),
            (
                replace(self.busybox, filename="missing.tar"),
                "Missing verified bootstrap package",
            ),
        )
        with (
            patch.object(bootstrap, "extract_allowlisted_entries") as extract,
            patch.object(bootstrap, "_build_native_guest_init") as build_init,
            patch.object(bootstrap, "encode_cpio_newc") as encode,
        ):
            output = self.root / "refused.gz"
            for pin, error in tests:
                with (
                    self.subTest(error=error),
                    self.assertRaisesRegex(NativeBootError, error),
                ):
                    self._build(replace(self.manifest, packages=(pin,)), output)
            with (
                patch.dict(os.environ, {"FRICO_RS_BIN": str(self.root / "no-engine")}),
                self.assertRaisesRegex(NativeBootError, "glibc.*engine.*unavailable"),
            ):
                self._build(self.manifest, output)
            extract.assert_not_called()
            build_init.assert_not_called()
            encode.assert_not_called()
        self.assertFalse(output.exists())
        self.assertEqual(list(self.root.glob("frico-vm-pkg-*")), [])
