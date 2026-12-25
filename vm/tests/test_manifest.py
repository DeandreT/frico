# SPDX-License-Identifier: MIT
"""Offline unit tests for frico_vm.manifest provenance, kernel profiles, and error handling."""

from __future__ import annotations

from contextlib import redirect_stderr
from dataclasses import replace
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

from frico_vm.cli import main as cli_main
from frico_vm.manifest import (
    ARM64_IMAGE_MAGIC,
    DEFAULT_MANIFEST_PATH,
    ELF_CLASS_64,
    ELF_DATA_LSB,
    ELF_MACHINE_AARCH64,
    ELF_MAGIC,
    ManifestError,
    inspect_arm64_kernel_image,
    load_manifest,
    validate_aarch64_elf_bytes,
    verify_inputs,
    verify_kernel_file,
)


def make_arm64_image(
    *, little_endian: bool = True, page_code: int = 1, size: int = 256
) -> bytes:
    buf = bytearray(max(size, 64))
    flags = (0 if little_endian else 1) | ((page_code & 0x3) << 1)
    struct.pack_into("<Q", buf, 16, len(buf))
    struct.pack_into("<Q", buf, 24, flags)
    buf[56:60] = ARM64_IMAGE_MAGIC
    return bytes(buf)


def make_elf_header(
    *,
    machine: int = ELF_MACHINE_AARCH64,
    elf_class: int = ELF_CLASS_64,
    endian: int = ELF_DATA_LSB,
) -> bytes:
    buf = bytearray(64)
    buf[0:4] = ELF_MAGIC
    buf[4] = elf_class
    buf[5] = endian
    buf[6] = 1
    struct.pack_into("<H", buf, 16, 3)  # ET_DYN
    struct.pack_into("<H", buf, 18, machine)
    return bytes(buf)


class ManifestTests(unittest.TestCase):
    def test_default_manifest_has_base_phoenix_kernel_and_xr_profile(self) -> None:
        manifest = load_manifest(DEFAULT_MANIFEST_PATH)
        self.assertEqual(manifest.schema_version, 1)
        self.assertEqual(manifest.name, "holo-core-aarch64-preview-mash-20251118.3")
        self.assertFalse(manifest.scope_boundaries["pico4_hardware_booted"])
        self.assertFalse(manifest.scope_boundaries["steamvr_executed"])
        self.assertFalse(manifest.scope_boundaries["proprietary_or_eula_artifacts"])

        self.assertEqual(
            manifest.select_kernel("default").id, "debian-trixie-arm64-linux"
        )
        phoenix = manifest.select_kernel("phoenix-7.2-15")
        self.assertEqual(phoenix.compressed, "gzip")
        self.assertEqual(phoenix.expected_uname_r_prefix, "7.2.0-pico4")
        with self.assertRaises(ManifestError):
            manifest.select_kernel("nonexistent-kernel")

        pkg_names = {p.name for p in manifest.packages}
        self.assertTrue(
            {"glibc", "bash", "readline", "ncurses", "busybox", "filesystem"}.issubset(
                pkg_names
            )
        )
        self.assertIn("usr/bin/bash", manifest.expected_member_digests)

        self.assertIsNotNone(manifest.xr_profile)
        assert manifest.xr_profile is not None
        xr_names = {p.name for p in manifest.xr_profile.packages}
        self.assertEqual(xr_names, {"openxr", "jsoncpp", "gcc-libs"})
        self.assertIn(
            "usr/lib/libopenxr_loader.so.1.1.53",
            manifest.xr_profile.expected_member_digests,
        )

    def test_kernel_header_inspection_raw_and_gzip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            raw_bytes = make_arm64_image(little_endian=True, page_code=1, size=512)
            good = root / "Image"
            good.write_bytes(raw_bytes)
            info = inspect_arm64_kernel_image(good)
            self.assertTrue(info.little_endian)
            self.assertEqual(info.page_size_hint, "4K")
            self.assertIsNone(info.compressed)
            self.assertEqual(info.size, 512)

            gz_path = root / "Image.gz"
            with (
                gz_path.open("wb") as f,
                gzip.GzipFile(filename="", mode="wb", fileobj=f, mtime=0) as gz,
            ):
                gz.write(raw_bytes)
            gz_info = inspect_arm64_kernel_image(gz_path)
            self.assertEqual(gz_info.compressed, "gzip")
            self.assertEqual(gz_info.decompressed_size, 512)
            self.assertEqual(
                gz_info.decompressed_sha256, hashlib.sha256(raw_bytes).hexdigest()
            )

            bad_gz = root / "bad.gz"
            with (
                bad_gz.open("wb") as f,
                gzip.GzipFile(filename="", mode="wb", fileobj=f, mtime=0) as gz,
            ):
                gz.write(b"not-an-arm64-image" * 8)
            with self.assertRaises(ManifestError):
                inspect_arm64_kernel_image(bad_gz)

            big_endian = root / "Image-be"
            big_endian.write_bytes(make_arm64_image(little_endian=False))
            with self.assertRaises(ManifestError):
                inspect_arm64_kernel_image(big_endian)

            bad_magic = root / "bad"
            bad_magic.write_bytes(b"\x00" * 128)
            with self.assertRaises(ManifestError):
                inspect_arm64_kernel_image(bad_magic)

    def test_aarch64_elf_header_validation(self) -> None:
        validate_aarch64_elf_bytes(make_elf_header(), "good")
        with self.assertRaises(ManifestError):
            validate_aarch64_elf_bytes(make_elf_header(machine=62), "x86_64")
        with self.assertRaises(ManifestError):
            validate_aarch64_elf_bytes(b"not-an-elf", "text")

    def test_malformed_manifests_raise_manifest_error_without_traceback(self) -> None:
        bad_payloads = [
            "{not valid json",
            json.dumps([]),
            json.dumps({"schema_version": 1}),
            json.dumps({"schema_version": True, "name": "x"}),
            json.dumps(
                {
                    "schema_version": 1,
                    "name": "x",
                    "kernel": "not-a-dict",
                    "packages": [],
                }
            ),
            json.dumps(
                {
                    "schema_version": 1,
                    "name": "x",
                    "kernel": {
                        "id": "k",
                        "filename": "k",
                        "description": "k",
                        "url": "https://example.invalid/k",
                        "license": "GPL-2.0-only",
                        "size": "not-an-int",
                        "sha256": "0" * 64,
                    },
                    "packages": [],
                }
            ),
            json.dumps(
                {
                    "schema_version": 1,
                    "name": "x",
                    "kernel": {
                        "id": "k",
                        "filename": "k",
                        "description": "k",
                        "url": "https://example.invalid/k",
                        "license": "GPL-2.0-only",
                        "size": True,
                        "sha256": "0" * 64,
                    },
                    "packages": [],
                }
            ),
            json.dumps(
                {
                    "schema_version": 1,
                    "name": "x",
                    "kernel": {
                        "id": "k",
                        "filename": "k",
                        "description": "k",
                        "url": "https://example.invalid/k",
                        "license": "GPL-2.0-only",
                        "size": 64,
                        "sha256": "0" * 64,
                    },
                    "packages": [{"name": "missing-other-fields"}],
                }
            ),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            for idx, payload in enumerate(bad_payloads):
                mpath = Path(tmp) / f"bad-{idx}.json"
                mpath.write_text(payload, encoding="utf-8")
                with self.assertRaises(
                    ManifestError, msg=f"case {idx} should raise ManifestError"
                ):
                    load_manifest(mpath)
                err_buf = io.StringIO()
                with redirect_stderr(err_buf):
                    rc = cli_main(["manifest", "--manifest", str(mpath)])
                self.assertEqual(rc, 1)
                self.assertIn("error:", err_buf.getvalue())
                self.assertNotIn("Traceback", err_buf.getvalue())

    def test_verify_inputs_pass_tamper_override_and_xr_elf_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inputs = root / "inputs"
            (inputs / "kernel").mkdir(parents=True)
            (inputs / "holo").mkdir(parents=True)

            kern_bytes = make_arm64_image(size=512)
            kern_path = inputs / "kernel" / "test-arm64-linux"
            kern_path.write_bytes(kern_bytes)
            kern_sha = hashlib.sha256(kern_bytes).hexdigest()

            pkg_bytes = b"synthetic-pkg-payload"
            pkg_path = inputs / "holo" / "demo-1.0-1-aarch64.pkg.tar"
            pkg_path.write_bytes(pkg_bytes)
            pkg_sha = hashlib.sha256(pkg_bytes).hexdigest()

            xr_pkg_bytes = b"synthetic-xr-pkg"
            xr_pkg_path = inputs / "holo" / "openxr-1.1.53-1-aarch64.pkg.tar"
            xr_pkg_path.write_bytes(xr_pkg_bytes)
            xr_pkg_sha = hashlib.sha256(xr_pkg_bytes).hexdigest()

            mpath = root / "manifest.json"
            mpath.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "name": "synthetic-test",
                        "kernel": {
                            "id": "test-kernel",
                            "filename": "test-arm64-linux",
                            "description": "Synthetic ARM64 kernel",
                            "url": "https://example.invalid/kernel",
                            "license": "GPL-2.0-only",
                            "size": len(kern_bytes),
                            "sha256": kern_sha,
                        },
                        "packages": [
                            {
                                "name": "demo",
                                "repo": "core",
                                "version": "1.0-1",
                                "arch": "aarch64",
                                "filename": pkg_path.name,
                                "url": "https://example.invalid/demo",
                                "license": ["MIT"],
                                "packager": "Test",
                                "size": len(pkg_bytes),
                                "sha256": pkg_sha,
                                "extract_files": ["usr/bin/demo"],
                            }
                        ],
                        "xr_profile": {
                            "description": "Synthetic XR",
                            "packages": [
                                {
                                    "name": "openxr",
                                    "repo": "extra",
                                    "version": "1.1.53-1",
                                    "arch": "aarch64",
                                    "filename": xr_pkg_path.name,
                                    "url": "https://example.invalid/openxr",
                                    "license": ["Apache-2.0"],
                                    "packager": "Test",
                                    "size": len(xr_pkg_bytes),
                                    "sha256": xr_pkg_sha,
                                    "extract_files": ["usr/lib/libopenxr_loader.so.1"],
                                }
                            ],
                        },
                    }
                ),
                encoding="utf-8",
            )
            manifest = load_manifest(mpath)

            ok_rep = verify_inputs(manifest, inputs)
            self.assertTrue(ok_rep.passed, ok_rep.errors)
            self.assertEqual(len(ok_rep.verified_inputs), 2)

            # Tamper package -> must fail
            pkg_path.write_bytes(pkg_bytes + b"!")
            bad_rep = verify_inputs(manifest, inputs)
            self.assertFalse(bad_rep.passed)
            self.assertTrue(any("SHA-256 mismatch" in e for e in bad_rep.errors))

            # Restore package, supply alternate valid ARM64 kernel
            pkg_path.write_bytes(pkg_bytes)
            alt_kern = root / "alt-Image"
            alt_kern.write_bytes(make_arm64_image(size=1024))
            _, pinned, errs = verify_kernel_file(
                manifest.kernel, alt_kern, allow_unpinned_kernel=False
            )
            self.assertFalse(pinned)
            self.assertTrue(errs)

            _, pinned_ov, errs_ov = verify_kernel_file(
                manifest.kernel, alt_kern, allow_unpinned_kernel=True
            )
            self.assertFalse(pinned_ov)
            self.assertEqual(errs_ov, [])

            # XR mode validates caller ELF binaries
            good_probe = root / "probe"
            good_probe.write_bytes(make_elf_header(machine=ELF_MACHINE_AARCH64))
            bad_mock = root / "mock-x86"
            bad_mock.write_bytes(make_elf_header(machine=62))
            xr_bad = verify_inputs(
                manifest,
                inputs,
                enable_xr=True,
                xr_probe_bin=good_probe,
                xr_mock_runtime=bad_mock,
            )
            self.assertFalse(xr_bad.passed)
            self.assertTrue(any("expected AArch64" in e for e in xr_bad.errors))

            good_mock = root / "mock-arm64"
            good_mock.write_bytes(make_elf_header(machine=ELF_MACHINE_AARCH64))
            xr_ok = verify_inputs(
                manifest,
                inputs,
                enable_xr=True,
                xr_probe_bin=good_probe,
                xr_mock_runtime=good_mock,
            )
            self.assertTrue(xr_ok.passed, xr_ok.errors)

    def test_paired_pins_preserve_order_across_batches_and_check_decoded_bytes(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            original = load_manifest()
            raw = make_arm64_image()
            kernel_bytes = gzip.compress(raw, mtime=0)
            kernel = replace(
                original.select_kernel("phoenix-7.2-15"),
                filename="fixture-Image.gz",
                size=len(kernel_bytes),
                sha256=hashlib.sha256(kernel_bytes).hexdigest(),
                decompressed_size=len(raw),
                decompressed_sha256=hashlib.sha256(raw).hexdigest(),
            )
            (root / kernel.filename).write_bytes(kernel_bytes)
            payload = b"valid"
            packages = tuple(
                replace(
                    original.packages[0],
                    name=f"demo-{i}",
                    filename=f"demo-{i}.pkg.tar.zst",
                    size=len(payload),
                    sha256=hashlib.sha256(payload).hexdigest(),
                )
                for i in range(130)
            )
            for package in packages:
                (root / package.filename).write_bytes(payload)
            first = root / packages[0].filename
            first.rename(root / "archive")
            first.symlink_to("archive")
            manifest = replace(original, kernel=kernel, packages=packages)
            verified = verify_inputs(manifest, root)
            self.assertTrue(verified.passed, verified.errors)
            self.assertEqual(
                [v.path for v in verified.verified_inputs[1:]],
                [str(root / pkg.filename) for pkg in packages],
            )

            decoded_mismatch = replace(
                manifest, kernel=replace(kernel, decompressed_sha256="0" * 64)
            )
            refused = verify_inputs(decoded_mismatch, root)
            self.assertEqual(len(refused.errors), 1)
            self.assertIn("Decompressed kernel SHA-256 mismatch", refused.errors[0])

            first.write_bytes(payload + b"!")
            (root / packages[1].filename).unlink()
            (root / packages[129].filename).write_bytes(b"other")
            errors = verify_inputs(manifest, root).errors
            self.assertEqual(len(errors), 4)
            self.assertTrue(
                errors[0].startswith(
                    f"Package size mismatch for {packages[0].filename}:"
                )
            )
            self.assertTrue(
                errors[1].startswith(
                    f"Package SHA-256 mismatch for {packages[0].filename}:"
                )
            )
            self.assertTrue(
                errors[2].startswith(f"Missing package {packages[1].filename!r}")
            )
            self.assertTrue(
                errors[3].startswith(
                    f"Package SHA-256 mismatch for {packages[129].filename}:"
                )
            )

    def test_file_checks_refuse_missing_and_invalid_pairing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            original = load_manifest()
            raw = make_arm64_image()
            kernel = replace(
                original.kernel,
                filename="fixture-Image",
                size=len(raw),
                sha256=hashlib.sha256(raw).hexdigest(),
            )
            (root / kernel.filename).write_bytes(raw)
            package = replace(
                original.packages[0],
                filename="fixture.pkg.tar.zst",
                size=3,
                sha256=hashlib.sha256(b"pkg").hexdigest(),
            )
            (root / package.filename).write_bytes(b"pkg")
            manifest = replace(original, kernel=kernel, packages=(package,))
            engine = root / "frico-rs"
            for present in (False, True):
                with (
                    self.subTest(present=present),
                    patch.dict(os.environ, FRICO_RS_BIN=str(engine)),
                ):
                    if present:
                        engine.write_bytes(b"invalid executable")
                        engine.chmod(0o700)
                    report = verify_inputs(manifest, root, allow_unpinned_kernel=True)
                    self.assertFalse(report.passed)
                    self.assertIsNone(report.kernel_header)
                    self.assertEqual(report.verified_inputs, ())
                    self.assertEqual(
                        report.errors,
                        (
                            "The offline Rust artifact engine is unavailable or incompatible.",
                        )
                        * 2,
                    )


if __name__ == "__main__":
    unittest.main()
