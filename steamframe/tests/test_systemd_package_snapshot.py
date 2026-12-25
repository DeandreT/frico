# SPDX-License-Identifier: MIT
"""Offline paired tests for verified Steam Frame systemd package snapshot consumption."""

from __future__ import annotations

from collections.abc import Callable, Generator
from contextlib import ExitStack, contextmanager
from dataclasses import replace
import gzip
import hashlib
import inspect
import io
import json
import os
from pathlib import Path
import stat
import sys
import tarfile
from tempfile import TemporaryDirectory
from typing import BinaryIO
import unittest
from unittest.mock import patch

from test_systemd_vm import _make_fake_arm64_kernel_image, _make_valid_fixture_manifest

from frico_steamframe import _systemd_guest_helper, systemd_vm
from tests.fixtures import (
    build_elf64_bytes,
    compress_zstd_bytes,
    synthetic_static_aarch64_smoke_elf,
)


def _tar_member(
    name: str,
    kind: bytes = tarfile.REGTYPE,
    *,
    mode: int = 0o644,
    linkname: str = "",
) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name=name)
    info.type = kind
    info.mode = mode
    info.linkname = linkname
    return info


def _build_tar(
    *records: tuple[tarfile.TarInfo, bytes],
    fmt: int = tarfile.PAX_FORMAT,
) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:", format=fmt) as tf:
        for member, data in records:
            member.size = len(data)
            tf.addfile(member, io.BytesIO(data) if data else None)
    return buf.getvalue()


def _write_pinned_zst(dest: Path, raw_tar: bytes) -> tuple[int, str]:
    compressed = compress_zstd_bytes(raw_tar)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(compressed)
    return len(compressed), hashlib.sha256(compressed).hexdigest()


def _write_manifest(
    root: Path,
    *,
    kernel_bytes: bytes,
    packages: list[dict[str, object]],
    member_digests: dict[str, dict[str, object]],
    manifest_name: str = "manifest.json",
) -> Path:
    manifest_data = {
        "schema_version": 1,
        "name": "fixture-systemd-package-snapshot",
        "description": "Synthetic offline package snapshot fixture",
        "scope_boundaries": {
            "pico4_hardware_booted": False,
            "steamvr_executed": False,
            "proprietary_or_eula_artifacts": False,
        },
        "primary_sources": {},
        "kernel": {
            "id": "fixture-kernel",
            "filename": "test-arm64-linux",
            "description": "Synthetic ARM64 kernel header",
            "url": "https://example.invalid/linux",
            "license": "GPL-2.0-only",
            "size": len(kernel_bytes),
            "sha256": hashlib.sha256(kernel_bytes).hexdigest(),
            "expected_uname_r_prefix": "6.12.",
            "provenance": "fixture",
        },
        "packages": packages,
        "expected_member_digests": member_digests,
    }
    path = root / manifest_name
    path.write_text(json.dumps(manifest_data, indent=2), encoding="utf-8")
    return path


def _critical_members() -> dict[str, bytes]:
    return {
        "usr/lib/systemd/systemd": build_elf64_bytes(
            machine=183, needed_libs=["libc.so.6"]
        ),
        "usr/lib/libsystemd.so.0.40.0": build_elf64_bytes(
            machine=183, needed_libs=["libc.so.6"]
        ),
        "usr/lib/libc.so.6": build_elf64_bytes(machine=183),
    }


def _critical_digest_specs(members: dict[str, bytes]) -> dict[str, dict[str, object]]:
    return {
        path: {"sha256": hashlib.sha256(data).hexdigest(), "require_aarch64_elf": True}
        for path, data in members.items()
    }


def _make_mock_qemu(
    root: Path,
    *,
    name: str = "mock-qemu",
    check_initrd_sha: bool = False,
    marker: Path | None = None,
) -> Path:
    qemu = root / name
    marker_line = (
        f"Path({str(marker)!r}).write_text('launched', encoding='utf-8')\n"
        if marker is not None
        else ""
    )
    check_line = (
        "assert hashlib.sha256(initrd.read_bytes()).hexdigest() == os.environ['EXPECTED_INITRD_SHA256']\n"
        if check_initrd_sha
        else "assert initrd.is_file() and initrd.stat().st_size > 0\n"
    )
    qemu.write_text(
        f"#!{sys.executable}\n"
        "import hashlib, os, sys\n"
        "from pathlib import Path\n"
        + marker_line
        + "kernel = Path(sys.argv[sys.argv.index('-kernel') + 1])\n"
        + "initrd = Path(sys.argv[sys.argv.index('-initrd') + 1])\n"
        + "assert kernel.is_file() and kernel.stat().st_size > 0\n"
        + check_line,
        encoding="utf-8",
    )
    qemu.chmod(0o500)
    return qemu


class SystemdPackageSnapshotTests(unittest.TestCase):
    def setUp(self) -> None:
        self.build_helper = self.enterContext(
            patch.object(
                _systemd_guest_helper,
                "_build_steamframe_smoke_helper",
                return_value=synthetic_static_aarch64_smoke_elf(),
            )
        )
        self.root = Path(self.enterContext(TemporaryDirectory(prefix="sf-pkg-snap-")))
        self.manifest_path, self.inputs = _make_valid_fixture_manifest(self.root)
        self.manifest = systemd_vm.load_systemd_manifest(self.manifest_path)
        self.pkg = self.manifest.packages[0]
        self.pkg_path = self.inputs / self.pkg.filename
        self.pkg_bytes = self.pkg_path.read_bytes()
        self.kernel_path = self.inputs / self.manifest.kernel.filename
        self.kernel_bytes = self.kernel_path.read_bytes()
        self.qemu_marker = self.root / "qemu-launched"
        self.qemu = _make_mock_qemu(self.root, marker=self.qemu_marker)

    def _run_probe(
        self, *, allow_unpinned_kernel: bool = False
    ) -> systemd_vm.SystemdBootReport:
        return systemd_vm.run_systemd_boot_probe(
            self.manifest,
            inputs_dir=self.inputs,
            qemu_bin=str(self.qemu),
            allow_unpinned_kernel=allow_unpinned_kernel,
        )

    def test_no_stale_verify_packages_skip_and_all_callers_enforce_pins(self) -> None:
        sig = inspect.signature(systemd_vm._build_verified_guest_bundle)
        self.assertNotIn("verify_packages", sig.parameters)

        wrong_sha = self.pkg_bytes[:-1] + bytes([self.pkg_bytes[-1] ^ 0xFF])
        oversized = self.pkg_bytes + b"\x00"
        undersized_manifest = replace(
            self.manifest,
            packages=(replace(self.pkg, size=len(self.pkg_bytes) + 1),),
        )

        cases: tuple[tuple[str, systemd_vm.SystemdManifest, bytes, str], ...] = (
            ("wrong_sha256", self.manifest, wrong_sha, "mismatch"),
            ("oversized", self.manifest, oversized, "size mismatch"),
            ("undersized_pin", undersized_manifest, self.pkg_bytes, "size mismatch"),
        )
        for label, manifest, payload, pattern in cases:
            with self.subTest(case=label):
                self.pkg_path.write_bytes(payload)
                out_direct = self.root / f"direct-{label}.cpio.gz"
                out_build = self.root / f"build-{label}.cpio.gz"
                with patch.object(systemd_vm, "build_systemd_qemu_command") as command:
                    with self.assertRaisesRegex(systemd_vm.SystemdVmError, pattern):
                        systemd_vm.collect_systemd_userspace_entries(
                            manifest, self.inputs
                        )
                    with self.assertRaisesRegex(systemd_vm.SystemdVmError, pattern):
                        systemd_vm._build_verified_guest_bundle(manifest, self.inputs)
                    with self.assertRaisesRegex(systemd_vm.SystemdVmError, pattern):
                        systemd_vm.verified_systemd_guest_entries(manifest, self.inputs)
                    with self.assertRaisesRegex(systemd_vm.SystemdVmError, pattern):
                        systemd_vm._write_systemd_initramfs(
                            manifest, self.inputs, out_direct, ()
                        )
                    with self.assertRaisesRegex(systemd_vm.SystemdVmError, pattern):
                        systemd_vm.build_systemd_initramfs(
                            manifest, self.inputs, out_build
                        )
                    with self.assertRaisesRegex(systemd_vm.SystemdVmError, pattern):
                        systemd_vm.run_systemd_boot_probe(
                            manifest, inputs_dir=self.inputs, qemu_bin=str(self.qemu)
                        )
                    command.assert_not_called()
                self.build_helper.assert_not_called()
                self.assertFalse(out_direct.exists())
                self.assertFalse(out_build.exists())

    def test_post_preflight_package_replacement_fails_before_output_or_launch(
        self,
    ) -> None:
        tampered = self.pkg_bytes[:-1] + bytes([self.pkg_bytes[-1] ^ 0xAA])
        orig_verify_public = systemd_vm.verify_systemd_inputs
        orig_verify_internal = systemd_vm._verify_systemd_inputs

        for mode in ("atomic_replace", "in_place"):
            with self.subTest(mode=mode):
                self.pkg_path.write_bytes(self.pkg_bytes)
                self.kernel_path.write_bytes(self.kernel_bytes)

                def mutate_pkg(replace_mode: str = mode) -> None:
                    if replace_mode == "atomic_replace":
                        staged = self.inputs / f"replacement-{replace_mode}.pkg.tar.zst"
                        staged.write_bytes(tampered)
                        staged.replace(self.pkg_path)
                    else:
                        self.pkg_path.write_bytes(tampered)

                def verify_then_replace_public(
                    manifest: systemd_vm.SystemdManifest,
                    inputs_dir: Path,
                    *,
                    kernel_override: Path | None = None,
                    allow_unpinned_kernel: bool = False,
                    mutate: Callable[[], None] = mutate_pkg,
                ) -> systemd_vm.SystemdInputVerificationReport:
                    report = orig_verify_public(
                        manifest,
                        inputs_dir,
                        kernel_override=kernel_override,
                        allow_unpinned_kernel=allow_unpinned_kernel,
                    )
                    self.assertTrue(report.passed, report.errors)
                    mutate()
                    return report

                out_path = self.root / f"post-preflight-{mode}.cpio.gz"
                with (
                    patch.object(
                        systemd_vm,
                        "verify_systemd_inputs",
                        side_effect=verify_then_replace_public,
                    ),
                    self.assertRaisesRegex(systemd_vm.SystemdVmError, "mismatch"),
                ):
                    systemd_vm.build_systemd_initramfs(
                        self.manifest, self.inputs, out_path
                    )
                self.assertFalse(out_path.exists())

                for unpinned_kernel in (False, True):
                    self.pkg_path.write_bytes(self.pkg_bytes)
                    if unpinned_kernel:
                        self.kernel_path.write_bytes(self.kernel_bytes[:-1] + b"x")
                    else:
                        self.kernel_path.write_bytes(self.kernel_bytes)

                    def verify_then_replace_internal(
                        manifest: systemd_vm.SystemdManifest,
                        inputs_dir: Path,
                        kernel_override: Path | None,
                        allow_unpinned_kernel: bool,
                        inspect_kernel: Callable[
                            [Path], _systemd_guest_helper._KernelHeaderInfoLike
                        ]
                        | None = None,
                        *,
                        mutate: Callable[[], None] = mutate_pkg,
                    ) -> systemd_vm.SystemdInputVerificationReport:
                        report = orig_verify_internal(
                            manifest,
                            inputs_dir,
                            kernel_override,
                            allow_unpinned_kernel,
                            inspect_kernel,
                        )
                        self.assertTrue(report.passed, report.errors)
                        mutate()
                        return report

                    with (
                        patch.object(
                            systemd_vm,
                            "_verify_systemd_inputs",
                            side_effect=verify_then_replace_internal,
                        ),
                        patch.object(
                            systemd_vm, "build_systemd_qemu_command"
                        ) as command,
                        self.assertRaisesRegex(systemd_vm.SystemdVmError, "mismatch"),
                    ):
                        self._run_probe(allow_unpinned_kernel=unpinned_kernel)
                    command.assert_not_called()
                    self.assertFalse(self.qemu_marker.exists())

    def test_post_snapshot_replacement_still_extracts_verified_package_bytes(
        self,
    ) -> None:
        projection = systemd_vm._import_package_projection()
        from frico_system import _file_integrity

        real_snapshot = _file_integrity.verified_package_snapshot
        tampered = self.pkg_bytes[:-1] + bytes([self.pkg_bytes[-1] ^ 0x55])

        for mode in ("atomic_replace", "in_place"):
            with self.subTest(mode=mode):
                self.pkg_path.write_bytes(self.pkg_bytes)
                baseline_out = self.root / f"baseline-{mode}.cpio.gz"
                baseline = systemd_vm.build_systemd_initramfs(
                    self.manifest, self.inputs, baseline_out
                )
                pkg_target = self.pkg_path.resolve(strict=True)

                @contextmanager
                def snapshot_then_replace(
                    path: Path,
                    expected_sha256: str,
                    *,
                    max_bytes: int,
                    directory: Path,
                    label: str | None = None,
                    reject_symlink_ancestry: bool = False,
                    replace_mode: str = mode,
                    target: Path = pkg_target,
                ) -> Generator[tuple[BinaryIO, tuple[str, int]], None, None]:
                    with real_snapshot(
                        path,
                        expected_sha256,
                        max_bytes=max_bytes,
                        directory=directory,
                        label=label,
                        reject_symlink_ancestry=reject_symlink_ancestry,
                    ) as result:
                        if Path(path).resolve() == target:
                            if replace_mode == "atomic_replace":
                                staged = (
                                    self.inputs / f"late-{replace_mode}.pkg.tar.zst"
                                )
                                staged.write_bytes(tampered)
                                staged.replace(self.pkg_path)
                            else:
                                self.pkg_path.write_bytes(tampered)
                        yield result

                def patch_snapshot(stack: ExitStack) -> None:
                    stack.enter_context(
                        patch.object(
                            _file_integrity,
                            "verified_package_snapshot",
                            side_effect=snapshot_then_replace,
                        )
                    )
                    if hasattr(projection, "verified_package_snapshot"):
                        stack.enter_context(
                            patch.object(
                                projection,
                                "verified_package_snapshot",
                                side_effect=snapshot_then_replace,
                            )
                        )

                self.pkg_path.write_bytes(self.pkg_bytes)
                with ExitStack() as stack:
                    patch_snapshot(stack)
                    entries, digests = systemd_vm.collect_systemd_userspace_entries(
                        self.manifest, self.inputs
                    )
                    self.assertEqual(len(entries), len(self.pkg.extract_files))
                    self.assertEqual(
                        set(digests), set(self.manifest.expected_member_digests)
                    )

                self.pkg_path.write_bytes(self.pkg_bytes)
                qemu_checked = _make_mock_qemu(
                    self.root, name=f"mock-qemu-checked-{mode}", check_initrd_sha=True
                )
                with ExitStack() as stack:
                    patch_snapshot(stack)
                    stack.enter_context(
                        patch.dict(
                            os.environ, {"EXPECTED_INITRD_SHA256": baseline.sha256}
                        )
                    )
                    report = systemd_vm.run_systemd_boot_probe(
                        self.manifest,
                        inputs_dir=self.inputs,
                        qemu_bin=str(qemu_checked),
                    )
                self.assertEqual(report.qemu_exit_code, 0, report.console_output)
                self.assertNotEqual(self.pkg_path.read_bytes(), self.pkg_bytes)

    def test_missing_and_incompatible_engine_refuse_without_output_or_launch(
        self,
    ) -> None:
        missing_engine = str(self.root / "missing" / "frico-rs")
        out_missing = self.root / "missing-engine.cpio.gz"
        with (
            patch.dict(os.environ, {"FRICO_RS_BIN": missing_engine}),
            patch.object(systemd_vm, "build_systemd_qemu_command") as command,
        ):
            with self.assertRaisesRegex(
                systemd_vm.SystemdVmError, "offline Rust artifact"
            ):
                systemd_vm.collect_systemd_userspace_entries(self.manifest, self.inputs)
            with self.assertRaisesRegex(
                systemd_vm.SystemdVmError, "offline Rust artifact"
            ):
                systemd_vm.verified_systemd_guest_entries(self.manifest, self.inputs)
            with self.assertRaisesRegex(
                systemd_vm.SystemdVmError, "offline Rust artifact"
            ):
                systemd_vm.build_systemd_initramfs(
                    self.manifest, self.inputs, out_missing
                )
            with self.assertRaisesRegex(
                systemd_vm.SystemdVmError, "offline Rust artifact"
            ):
                self._run_probe()
            command.assert_not_called()
        self.assertFalse(out_missing.exists())
        self.assertFalse(self.qemu_marker.exists())

        # Wrong executable pinned via FRICO_RS_BIN (returns obsolete bridge reply)
        wrong_engine = self.root / "wrong-frico-rs"
        wrong_engine.write_text(
            f"#!{sys.executable}\n"
            'print(\'{"protocol":"frico.artifact.bridge.v0","result":[]}\')\n',
            encoding="utf-8",
        )
        wrong_engine.chmod(0o700)
        out_wrong = self.root / "wrong-engine.cpio.gz"
        with (
            patch.dict(os.environ, {"FRICO_RS_BIN": str(wrong_engine)}),
            patch.object(systemd_vm, "build_systemd_qemu_command") as command,
        ):
            with self.assertRaisesRegex(
                systemd_vm.SystemdVmError, "offline Rust artifact"
            ):
                systemd_vm.collect_systemd_userspace_entries(self.manifest, self.inputs)
            with self.assertRaisesRegex(
                systemd_vm.SystemdVmError, "offline Rust artifact"
            ):
                systemd_vm.build_systemd_initramfs(
                    self.manifest, self.inputs, out_wrong
                )
            with self.assertRaisesRegex(
                systemd_vm.SystemdVmError, "offline Rust artifact"
            ):
                self._run_probe()
            command.assert_not_called()
        self.assertFalse(out_wrong.exists())
        self.assertFalse(self.qemu_marker.exists())

        # Incompatible / obsolete engine protocol (bridge v0 and invalid selective header)
        systemd_vm._import_package_projection()
        from frico_system import _arch_index, native_boundary

        old_bridge_reply = b'{"protocol":"frico.artifact.bridge.v0","result":[]}'
        out_old = self.root / "old-bridge.cpio.gz"
        with (
            patch.object(
                native_boundary, "_run_request", return_value=(0, old_bridge_reply)
            ),
            patch.object(systemd_vm, "build_systemd_qemu_command") as command,
        ):
            with self.assertRaisesRegex(
                systemd_vm.SystemdVmError, "unavailable or incompatible"
            ):
                systemd_vm.collect_systemd_userspace_entries(self.manifest, self.inputs)
            with self.assertRaisesRegex(
                systemd_vm.SystemdVmError, "unavailable or incompatible"
            ):
                systemd_vm.build_systemd_initramfs(self.manifest, self.inputs, out_old)
            with self.assertRaisesRegex(
                systemd_vm.SystemdVmError, "unavailable or incompatible"
            ):
                self._run_probe()
            command.assert_not_called()
        self.assertFalse(out_old.exists())

        # Engine that lacks arch-tar-select-v1 / returns bad index header
        out_idx = self.root / "bad-index.cpio.gz"
        with (
            patch.object(
                _arch_index,
                "index_spool",
                side_effect=_arch_index.ArchiveError(
                    "Missing or incompatible Rust Arch index header"
                ),
            ),
            patch.object(systemd_vm, "build_systemd_qemu_command") as command,
        ):
            with self.assertRaisesRegex(systemd_vm.SystemdVmError, "Rust Arch index"):
                systemd_vm.collect_systemd_userspace_entries(self.manifest, self.inputs)
            with self.assertRaisesRegex(systemd_vm.SystemdVmError, "Rust Arch index"):
                systemd_vm.build_systemd_initramfs(self.manifest, self.inputs, out_idx)
            with self.assertRaisesRegex(systemd_vm.SystemdVmError, "Rust Arch index"):
                self._run_probe()
            command.assert_not_called()
        self.build_helper.assert_not_called()
        self.assertFalse(out_idx.exists())

    def test_legacy_parity_hardlinks_symlinks_order_resolution_and_cpio(self) -> None:
        work = self.root / "parity"
        inputs = work / "inputs"
        inputs.mkdir(parents=True)
        kernel_bytes = _make_fake_arm64_kernel_image()
        (inputs / "test-arm64-linux").write_bytes(kernel_bytes)

        members = _critical_members()
        helper_data = b"#!/bin/sh\necho ok\n"
        hidden_target_data = b"out-of-selection-hardlink-target\n"
        pkginfo = (
            b"pkgname = parity-pkg\npkgver = 1.0-1\narch = aarch64\nlicense = MIT\n"
        )

        # Deliberately reversed order vs allowlist, leading './', duplicate (last wins),
        # forward hardlink, out-of-selection hardlink, valid relative symlink, and dir entry.
        raw_tar = _build_tar(
            (_tar_member(".PKGINFO", mode=0o644), pkginfo),
            (_tar_member("./usr/", tarfile.DIRTYPE, mode=0o755), b""),
            (_tar_member("usr/lib/os-release", mode=0o644), b"OLD=stale\n"),
            (
                _tar_member(
                    "./usr/bin/forward-link",
                    tarfile.LNKTYPE,
                    linkname="./usr/libexec/hidden-target",
                ),
                b"",
            ),
            (
                _tar_member("./usr/libexec/hidden-target", mode=0o750),
                hidden_target_data,
            ),
            (
                _tar_member(
                    "usr/lib/libsystemd.so.0",
                    tarfile.SYMTYPE,
                    mode=0o777,
                    linkname="libsystemd.so.0.40.0",
                ),
                b"",
            ),
            (_tar_member("./usr/bin/helper", mode=0o755), helper_data),
            (
                _tar_member("./usr/lib/os-release", mode=0o600),
                b"ID=steamos\nVERSION_CODENAME=holo\n",
            ),
            (
                _tar_member("usr/lib/libc.so.6", mode=0o755),
                members["usr/lib/libc.so.6"],
            ),
            (
                _tar_member("usr/lib/libsystemd.so.0.40.0", mode=0o755),
                members["usr/lib/libsystemd.so.0.40.0"],
            ),
            (
                _tar_member("usr/lib/systemd/systemd", mode=0o755),
                members["usr/lib/systemd/systemd"],
            ),
        )

        # Place archive in subdir holo/ and expose via symlink to non-.zst basename
        pkg_filename = "parity-fixture-1.0-1-aarch64.pkg.tar.zst"
        real_blob = inputs / "holo" / "blob-data"
        pkg_size, pkg_sha = _write_pinned_zst(real_blob, raw_tar)
        pkg_link = inputs / "holo" / pkg_filename
        pkg_link.symlink_to("blob-data")

        allowlist = [
            "usr/lib/systemd/systemd",
            "usr/lib/libsystemd.so.0.40.0",
            "usr/lib/libsystemd.so.0",
            "usr/lib/libc.so.6",
            "usr/bin/forward-link",
            "usr/bin/helper",
            "usr/lib/os-release",
        ]
        manifest_path = _write_manifest(
            work,
            kernel_bytes=kernel_bytes,
            packages=[
                {
                    "name": "systemd",
                    "repo": "holo",
                    "version": "1.0-1",
                    "arch": "aarch64",
                    "filename": pkg_filename,
                    "url": "https://example.invalid/parity.pkg.tar.zst",
                    "license": ["MIT"],
                    "packager": "Fixture",
                    "size": pkg_size,
                    "sha256": pkg_sha,
                    "overpressure_lock_match": False,
                    "extract_files": allowlist,
                }
            ],
            member_digests=_critical_digest_specs(members),
        )
        manifest = systemd_vm.load_systemd_manifest(manifest_path)

        # Compare against legacy vm/frico_vm/initramfs.extract_allowlisted_entries
        _, vm_initramfs = systemd_vm._import_vm_helpers()
        legacy_entries = vm_initramfs.extract_allowlisted_entries(
            pkg_link, tuple(allowlist)
        )
        new_entries, new_digests = systemd_vm.collect_systemd_userspace_entries(
            manifest, inputs
        )

        self.assertEqual([e.path for e in new_entries], allowlist)
        self.assertEqual(new_entries, legacy_entries)
        self.assertEqual(set(new_digests), set(manifest.expected_member_digests))

        # Verify exact modes and data of hardlink, symlink, duplicate regular file
        by_path = {e.path: e for e in new_entries}
        self.assertEqual(by_path["usr/bin/forward-link"].mode, stat.S_IFREG | 0o755)
        self.assertEqual(by_path["usr/bin/forward-link"].data, hidden_target_data)
        self.assertEqual(by_path["usr/lib/libsystemd.so.0"].mode, stat.S_IFLNK | 0o777)
        self.assertEqual(
            by_path["usr/lib/libsystemd.so.0"].data, b"libsystemd.so.0.40.0"
        )
        self.assertEqual(by_path["usr/lib/os-release"].mode, stat.S_IFREG | 0o644)
        self.assertEqual(
            by_path["usr/lib/os-release"].data, b"ID=steamos\nVERSION_CODENAME=holo\n"
        )

        # Verify byte-identical CPIO initramfs output against legacy extracted entries
        out_new = work / "new.cpio.gz"
        report = systemd_vm.build_systemd_initramfs(manifest, inputs, out_new)

        CpioEntry = vm_initramfs.CpioEntry
        legacy_base = [
            CpioEntry(path="bin", mode=stat.S_IFLNK | 0o777, data=b"usr/bin"),
            CpioEntry(path="sbin", mode=stat.S_IFLNK | 0o777, data=b"usr/bin"),
            CpioEntry(path="usr/sbin", mode=stat.S_IFLNK | 0o777, data=b"bin"),
            CpioEntry(path="lib", mode=stat.S_IFLNK | 0o777, data=b"usr/lib"),
            CpioEntry(path="lib64", mode=stat.S_IFLNK | 0o777, data=b"usr/lib"),
            CpioEntry(path="var/run", mode=stat.S_IFLNK | 0o777, data=b"../run"),
            CpioEntry(
                path="etc/os-release",
                mode=stat.S_IFLNK | 0o777,
                data=b"../usr/lib/os-release",
            ),
            CpioEntry(
                path="etc/hostname",
                mode=stat.S_IFREG | 0o644,
                data=b"frico-steamframe-vm\n",
            ),
            CpioEntry(
                path="etc/nsswitch.conf",
                mode=stat.S_IFREG | 0o644,
                data=systemd_vm.MINIMAL_NSSWITCH_CONF.encode("utf-8"),
            ),
            CpioEntry(
                path="etc/machine-id",
                mode=stat.S_IFREG | 0o444,
                data=systemd_vm.DETERMINISTIC_TEST_MACHINE_ID.encode("ascii"),
            ),
        ]
        legacy_dev = [
            CpioEntry(
                path="dev/console",
                mode=stat.S_IFCHR | 0o600,
                rdev_major=5,
                rdev_minor=1,
            ),
            CpioEntry(
                path="dev/null", mode=stat.S_IFCHR | 0o666, rdev_major=1, rdev_minor=3
            ),
        ]
        legacy_merged = systemd_vm._merge_entries_deterministically(
            legacy_base
            + legacy_entries
            + systemd_vm.build_frico_systemd_unit_entries()
            + legacy_dev
        )
        legacy_cpio = vm_initramfs.encode_cpio_newc(legacy_merged)
        self.assertEqual(gzip.decompress(out_new.read_bytes()), legacy_cpio)
        self.assertEqual(report.entry_count, len(legacy_merged))

        # Clean-base sysroot caller parity (no smoke units, no test machine-id, no char devs)
        sysroot_entries = systemd_vm.verified_systemd_guest_entries(
            manifest, inputs, include_smoke_units=False, include_test_machine_id=False
        )
        sysroot_paths = {e.path for e in sysroot_entries}
        self.assertTrue(set(allowlist) <= sysroot_paths)
        self.assertNotIn("dev/console", sysroot_paths)
        self.assertNotIn("etc/machine-id", sysroot_paths)

    def test_wrong_members_malformed_archives_and_size_caps_fail_closed(self) -> None:
        members = _critical_members()
        base_records: list[tuple[tarfile.TarInfo, bytes]] = [
            (_tar_member(path, mode=0o755), data) for path, data in members.items()
        ]
        kernel_bytes = _make_fake_arm64_kernel_image()

        def build_and_expect_failure(
            name: str,
            raw_bytes: bytes,
            allowlist: list[str],
            *,
            compress: bool = True,
            digest_overrides: dict[str, dict[str, object]] | None = None,
        ) -> None:
            case_dir = self.root / f"neg-{name}"
            inputs = case_dir / "inputs"
            inputs.mkdir(parents=True)
            (inputs / "test-arm64-linux").write_bytes(kernel_bytes)
            pkg_file = inputs / f"{name}-1.0-1-aarch64.pkg.tar.zst"
            if compress:
                pkg_size, pkg_sha = _write_pinned_zst(pkg_file, raw_bytes)
            else:
                pkg_file.write_bytes(raw_bytes)
                pkg_size = len(raw_bytes)
                pkg_sha = hashlib.sha256(raw_bytes).hexdigest()
            manifest_path = _write_manifest(
                case_dir,
                kernel_bytes=kernel_bytes,
                packages=[
                    {
                        "name": "systemd",
                        "repo": "fixture",
                        "version": "1.0-1",
                        "arch": "aarch64",
                        "filename": pkg_file.name,
                        "url": "https://example.invalid/neg.pkg.tar.zst",
                        "license": ["MIT"],
                        "packager": "Fixture",
                        "size": pkg_size,
                        "sha256": pkg_sha,
                        "overpressure_lock_match": False,
                        "extract_files": allowlist,
                    }
                ],
                member_digests=(
                    digest_overrides
                    if digest_overrides is not None
                    else _critical_digest_specs(members)
                ),
            )
            manifest = systemd_vm.load_systemd_manifest(manifest_path)
            out_path = case_dir / "out.cpio.gz"
            with self.assertRaises(systemd_vm.SystemdVmError):
                systemd_vm.collect_systemd_userspace_entries(manifest, inputs)
            with self.assertRaises(systemd_vm.SystemdVmError):
                systemd_vm.build_systemd_initramfs(manifest, inputs, out_path)
            self.assertFalse(out_path.exists())

        base_allow = list(members.keys())
        # Wrong/missing/unsafe members
        build_and_expect_failure(
            "missing-member",
            _build_tar(*base_records),
            [*base_allow, "usr/bin/missing"],
        )
        build_and_expect_failure(
            "selected-dir",
            _build_tar(
                *base_records,
                (_tar_member("usr/share/dir", tarfile.DIRTYPE, mode=0o755), b""),
            ),
            [*base_allow, "usr/share/dir"],
        )
        build_and_expect_failure(
            "selected-fifo",
            _build_tar(
                *base_records,
                (_tar_member("usr/share/pipe", tarfile.FIFOTYPE, mode=0o644), b""),
            ),
            [*base_allow, "usr/share/pipe"],
        )
        build_and_expect_failure(
            "abs-symlink",
            _build_tar(
                *base_records,
                (
                    _tar_member(
                        "usr/bin/bad",
                        tarfile.SYMTYPE,
                        mode=0o777,
                        linkname="/etc/passwd",
                    ),
                    b"",
                ),
            ),
            [*base_allow, "usr/bin/bad"],
        )
        build_and_expect_failure(
            "escape-symlink",
            _build_tar(
                *base_records,
                (
                    _tar_member(
                        "usr/bin/esc",
                        tarfile.SYMTYPE,
                        mode=0o777,
                        linkname="../../../../etc/passwd",
                    ),
                    b"",
                ),
            ),
            [*base_allow, "usr/bin/esc"],
        )
        build_and_expect_failure(
            "chained-hardlink",
            _build_tar(
                *base_records,
                (_tar_member("usr/bin/real", mode=0o755), b"ok"),
                (
                    _tar_member(
                        "usr/bin/link1", tarfile.LNKTYPE, linkname="usr/bin/real"
                    ),
                    b"",
                ),
                (
                    _tar_member(
                        "usr/bin/link2", tarfile.LNKTYPE, linkname="usr/bin/link1"
                    ),
                    b"",
                ),
            ),
            [*base_allow, "usr/bin/link2"],
        )
        build_and_expect_failure(
            "bad-member-sha",
            _build_tar(
                (
                    _tar_member("usr/lib/systemd/systemd", mode=0o755),
                    build_elf64_bytes(machine=183, needed_libs=["libm.so.6"]),
                ),
                (
                    _tar_member("usr/lib/libsystemd.so.0.40.0", mode=0o755),
                    members["usr/lib/libsystemd.so.0.40.0"],
                ),
                (
                    _tar_member("usr/lib/libc.so.6", mode=0o755),
                    members["usr/lib/libc.so.6"],
                ),
            ),
            base_allow,
        )
        build_and_expect_failure(
            "nonreg-verified-member",
            _build_tar(
                (
                    _tar_member(
                        "usr/lib/systemd/systemd",
                        tarfile.SYMTYPE,
                        mode=0o777,
                        linkname="other",
                    ),
                    b"",
                ),
                (
                    _tar_member("usr/lib/libsystemd.so.0.40.0", mode=0o755),
                    members["usr/lib/libsystemd.so.0.40.0"],
                ),
                (
                    _tar_member("usr/lib/libc.so.6", mode=0o755),
                    members["usr/lib/libc.so.6"],
                ),
            ),
            base_allow,
        )

        # Malformed or late archives (pinned to exact sha256/size so archive reader catches them)
        valid_tar = _build_tar(*base_records)
        build_and_expect_failure("truncated-tar", valid_tar[:512], base_allow)
        build_and_expect_failure("trailing-garbage", valid_tar[:-1] + b"X", base_allow)
        build_and_expect_failure(
            "truncated-zst",
            compress_zstd_bytes(valid_tar)[:-4],
            base_allow,
            compress=False,
        )
        build_and_expect_failure(
            "unselected-traversal",
            _build_tar(*base_records, (_tar_member("a/../unused", mode=0o644), b"x")),
            base_allow,
        )
        build_and_expect_failure(
            "bad-pkginfo",
            _build_tar(
                *base_records,
                (_tar_member(".PKGINFO", mode=0o644), b"not-valid-pkginfo"),
            ),
            base_allow,
        )

        # Exact 32 MiB regular member cap, 32 MiB hardlink target cap, and 200 MiB decoded cap
        over_member = b"\x00" * (32 * 1024 * 1024 + 1)
        build_and_expect_failure(
            "member-over-32mib",
            _build_tar(
                *base_records,
                (_tar_member("usr/share/huge.bin", mode=0o644), over_member),
            ),
            [*base_allow, "usr/share/huge.bin"],
        )
        build_and_expect_failure(
            "hardlink-over-32mib",
            _build_tar(
                *base_records,
                (_tar_member("usr/share/huge-target.bin", mode=0o644), over_member),
                (
                    _tar_member(
                        "usr/share/huge-link.bin",
                        tarfile.LNKTYPE,
                        linkname="usr/share/huge-target.bin",
                    ),
                    b"",
                ),
            ),
            [*base_allow, "usr/share/huge-link.bin"],
        )
        # 201 MiB decoded tar (7 x 29 MiB zero-filled unselected members -> tiny zst, >200 MiB decoded)
        filler_chunk = b"\x00" * (29 * 1024 * 1024)
        over_decoded_records = [
            *base_records,
            *[
                (_tar_member(f"usr/share/pad-{i}.bin", mode=0o644), filler_chunk)
                for i in range(7)
            ],
        ]
        build_and_expect_failure(
            "decoded-over-200mib", _build_tar(*over_decoded_records), base_allow
        )


if __name__ == "__main__":
    unittest.main()
