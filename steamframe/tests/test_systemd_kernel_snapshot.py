# SPDX-License-Identifier: MIT
"""Check the Steam Frame initramfs-to-boot kernel handoff with synthetic inputs."""

from dataclasses import replace
import gzip
from hashlib import sha256
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from typing import TYPE_CHECKING
import unittest
from unittest.mock import patch

from frico_steamframe import _systemd_guest_helper, systemd_vm

if TYPE_CHECKING or __package__:
    from .fixtures import synthetic_static_aarch64_smoke_elf
    from .test_systemd_vm import _make_valid_fixture_manifest
else:
    from test_systemd_vm import _make_valid_fixture_manifest

    from tests.fixtures import synthetic_static_aarch64_smoke_elf


class SystemdKernelSnapshotTests(unittest.TestCase):
    def setUp(self) -> None:
        self.enterContext(
            patch.object(
                _systemd_guest_helper,
                "_build_steamframe_smoke_helper",
                return_value=synthetic_static_aarch64_smoke_elf(),
            )
        )
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        manifest_path, self.inputs = _make_valid_fixture_manifest(self.root)
        self.manifest = systemd_vm.load_systemd_manifest(manifest_path)
        self.kernel = self.inputs / self.manifest.kernel.filename
        self.raw = self.kernel.read_bytes()
        self.qemu = self.root / "mock-qemu"
        self.qemu.write_text(
            f"#!{sys.executable}\n"
            "import os, sys\n"
            "from pathlib import Path\n"
            "kernel = Path(sys.argv[sys.argv.index('-kernel') + 1])\n"
            "assert kernel.read_bytes().hex() == os.environ['EXPECTED_KERNEL_BYTES']\n"
            "assert Path(sys.argv[sys.argv.index('-initrd') + 1]).is_file()\n"
        )
        self.qemu.chmod(0o500)

    def run_probe(self, *, unpinned: bool = False) -> systemd_vm.SystemdBootReport:
        return systemd_vm.run_systemd_boot_probe(
            self.manifest,
            inputs_dir=self.inputs,
            qemu_bin=str(self.qemu),
            allow_unpinned_kernel=unpinned,
        )

    def assert_boot_bytes(
        self, expected: bytes, *, unpinned: bool = False
    ) -> systemd_vm.SystemdBootReport:
        with patch.dict(os.environ, {"EXPECTED_KERNEL_BYTES": expected.hex()}):
            report = self.run_probe(unpinned=unpinned)
        # The stub proves byte consumption, not a systemd guest verdict.
        self.assertEqual(report.qemu_exit_code, 0, report.console_output)
        self.assertEqual(
            set(report.verified_member_digests),
            set(self.manifest.expected_member_digests),
        )
        image = Path(report.qemu_command[report.qemu_command.index("-kernel") + 1])
        self.assertNotEqual(image, self.kernel)
        self.assertFalse(image.exists())
        return report

    def test_raw_and_gzip_boot_from_snapshot_after_real_initramfs_build(self) -> None:
        vm_manifest, _ = systemd_vm._import_vm_helpers()
        build_initramfs = systemd_vm._write_systemd_initramfs

        def replace_after_build(
            manifest: systemd_vm.SystemdManifest,
            inputs: Path,
            output: Path,
            extra_entries: tuple[object, ...],
        ) -> systemd_vm.SystemdInitramfsReport:
            report = build_initramfs(manifest, inputs, output, extra_entries)
            self.kernel.unlink()
            self.kernel.write_bytes(b"not the kernel admitted before the build")
            return report

        for payload in (self.raw, gzip.compress(self.raw, mtime=0)):
            with self.subTest(compressed=payload != self.raw):
                original = self.root / "original"
                original.write_bytes(payload)
                self.kernel.unlink()
                self.kernel.symlink_to(original)
                self.manifest = replace(
                    self.manifest,
                    kernel=replace(
                        self.manifest.kernel,
                        size=len(payload),
                        sha256=sha256(payload).hexdigest(),
                    ),
                )
                with (
                    patch.object(
                        systemd_vm, "_write_systemd_initramfs", replace_after_build
                    ),
                    patch.object(
                        vm_manifest,
                        "inspect_arm64_kernel_image",
                        wraps=vm_manifest.inspect_arm64_kernel_image,
                    ) as inspect,
                ):
                    self.assert_boot_bytes(payload)
                    inspect.assert_called_once()

    def test_bad_or_unpaired_kernel_fails_before_build_or_boot(self) -> None:
        vm_manifest, _ = systemd_vm._import_vm_helpers()
        with (
            patch.object(vm_manifest, "inspect_arm64_kernel_image") as inspect,
            patch.object(systemd_vm, "_write_systemd_initramfs") as build,
            patch.object(systemd_vm, "build_systemd_qemu_command") as command,
        ):
            self.kernel.unlink()
            with self.assertRaisesRegex(
                systemd_vm.SystemdVmError, "Missing kernel input"
            ):
                self.run_probe()
            for payload, reason in (
                (self.raw + b"x", "Kernel size mismatch"),
                (self.raw[:-1] + b"x", "Kernel SHA-256 mismatch"),
            ):
                self.kernel.write_bytes(payload)
                with self.assertRaisesRegex(systemd_vm.SystemdVmError, reason):
                    self.run_probe()
            self.kernel.write_bytes(self.raw)
            with (
                patch.dict(
                    os.environ, {"FRICO_RS_BIN": str(self.root / "missing/frico-rs")}
                ),
                self.assertRaisesRegex(
                    systemd_vm.SystemdVmError, "offline Rust artifact"
                ),
            ):
                self.run_probe()
            inspect.assert_not_called()
            build.assert_not_called()
            command.assert_not_called()

    def test_explicit_unpinned_opt_out_is_only_for_the_kernel(self) -> None:
        vm_manifest, _ = systemd_vm._import_vm_helpers()
        unpinned = self.raw[:-1] + b"x"
        self.kernel.write_bytes(unpinned)
        with patch.object(vm_manifest, "verified_package_path") as pin_kernel:
            report = self.assert_boot_bytes(unpinned, unpinned=True)
            pin_kernel.assert_not_called()
        self.assertNotIn("kernel_version_prefix", report.checks)
