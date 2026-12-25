# SPDX-License-Identifier: MIT
"""Exercise exact kernel admission with a synthetic QEMU command."""

from collections.abc import Callable
from dataclasses import replace
import gzip
from hashlib import sha256
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from frico_vm import manifest as vm_manifest
from frico_vm import runner
from test_runner import MOCK_QEMU_BODY, _make_arm64_image, _write_mock_qemu


class KernelSnapshotTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.kernel = self.root / "kernel"
        self.raw = _make_arm64_image(512)
        self.compressed = gzip.compress(self.raw, mtime=0)
        self.initrd = self.root / "initrd"
        self.initrd.write_bytes(b"synthetic initramfs")
        self.manifest = vm_manifest.load_manifest()
        self.manifest = replace(
            self.manifest,
            kernel=replace(
                self.manifest.kernel,
                size=len(self.raw),
                sha256=sha256(self.raw).hexdigest(),
            ),
        )
        self.qemu = _write_mock_qemu(
            self.root / "mock-qemu",
            "from pathlib import Path\n"
            "import os, sys\n"
            "kernel = Path(sys.argv[sys.argv.index('-kernel') + 1])\n"
            "assert kernel.read_bytes().hex() == os.environ['EXPECTED_KERNEL_BYTES']\n"
            + MOCK_QEMU_BODY,
        )

    def run_probe(self, *, unpinned: bool = False) -> runner.BootProbeReport:
        return runner.run_qemu_boot_probe(
            self.manifest,
            kernel_path=self.kernel,
            initramfs_path=self.initrd,
            qemu_bin=str(self.qemu),
            allow_unpinned_kernel=unpinned,
            workdir=self.root,
        )

    def pin_gzip(self) -> None:
        self.manifest = replace(
            self.manifest,
            kernel=replace(
                self.manifest.kernel,
                compressed="gzip",
                size=len(self.compressed),
                sha256=sha256(self.compressed).hexdigest(),
                decompressed_size=len(self.raw),
                decompressed_sha256=sha256(self.raw).hexdigest(),
            ),
        )

    def assert_boot_bytes(
        self, data: bytes, *, pinned: bool, unpinned: bool = False
    ) -> None:
        with patch.dict(os.environ, {"EXPECTED_KERNEL_BYTES": self.raw.hex()}):
            report = self.run_probe(unpinned=unpinned)
        self.assertTrue(report.overall_passed, report.failures)
        self.assertEqual(report.kernel_pinned, pinned)
        self.assertEqual(report.kernel_sha256, sha256(data).hexdigest())
        image = Path(report.qemu_command[report.qemu_command.index("-kernel") + 1])
        self.assertNotEqual(image, self.kernel)
        self.assertFalse(image.exists())
        self.assertEqual(list(self.root.glob("frico-vm-kern-*")), [])

    def test_pinned_raw_keeps_legacy_symlink_and_survives_replacement(self) -> None:
        original = self.root / "actual-Image"
        original.write_bytes(self.raw)
        self.kernel.symlink_to(original.name)
        build_command = runner.build_qemu_command

        def replace_before_command(
            *,
            qemu_bin: str,
            kernel_path: Path,
            initramfs_path: Path | None,
            ext4_root_path: Path | None,
            cpu: str,
            memory_mb: int,
            smp: int,
            probe_mode: str,
            init_path: str,
            systemd_unit: str | None,
            steamframe_systemd: bool,
        ) -> list[str]:
            original.unlink()
            original.write_bytes(b"not the admitted kernel")
            return build_command(
                qemu_bin=qemu_bin,
                kernel_path=kernel_path,
                initramfs_path=initramfs_path,
                ext4_root_path=ext4_root_path,
                cpu=cpu,
                memory_mb=memory_mb,
                smp=smp,
                probe_mode=probe_mode,
                init_path=init_path,
                systemd_unit=systemd_unit,
                steamframe_systemd=steamframe_systemd,
            )

        with patch.object(runner, "build_qemu_command", replace_before_command):
            self.assert_boot_bytes(self.raw, pinned=True)

    def test_gzip_decompresses_admitted_bytes_once_and_accepts_the_raw_pin(
        self,
    ) -> None:
        self.pin_gzip()
        self.kernel.write_bytes(self.compressed)
        inspect = vm_manifest.inspect_arm64_kernel_image

        def replace_before_inspection(
            path: Path,
            *,
            allow_gzip: bool = True,
            _file_digest: Callable[[Path], tuple[int, str]] | None = None,
            _snapshot: vm_manifest._KernelSnapshot | None = None,
            _decompressed_output: Callable[[], Path] | None = None,
        ) -> vm_manifest.KernelHeaderInfo:
            path.unlink()
            path.write_bytes(b"not the verified gzip")
            return inspect(
                path,
                allow_gzip=allow_gzip,
                _file_digest=_file_digest,
                _snapshot=_snapshot,
                _decompressed_output=_decompressed_output,
            )

        with (
            patch.object(
                vm_manifest, "inspect_arm64_kernel_image", replace_before_inspection
            ),
            patch.object(vm_manifest.gzip, "open", wraps=gzip.open) as decompress,
        ):
            self.assert_boot_bytes(self.compressed, pinned=True)
            decompress.assert_called_once()
        self.kernel.write_bytes(self.raw)
        self.assert_boot_bytes(self.raw, pinned=True)

    def test_missing_oversize_changed_and_unpaired_stop_before_decompression(
        self,
    ) -> None:
        self.pin_gzip()
        with (
            patch.object(vm_manifest.gzip, "open") as decompress,
            patch.object(runner, "build_qemu_command") as command,
        ):
            with self.assertRaisesRegex(runner.RunnerError, "not a regular file"):
                self.run_probe()
            for payload, reason in (
                (self.compressed + b"x", "Kernel size mismatch"),
                (
                    self.compressed[:-1] + bytes([self.compressed[-1] ^ 1]),
                    "Kernel SHA-256 mismatch",
                ),
            ):
                self.kernel.write_bytes(payload)
                with self.assertRaisesRegex(runner.RunnerError, reason):
                    self.run_probe()
            self.kernel.write_bytes(self.compressed)
            with (
                patch.dict(
                    os.environ, {"FRICO_RS_BIN": str(self.root / "missing/frico-rs")}
                ),
                self.assertRaisesRegex(runner.RunnerError, "offline Rust artifact"),
            ):
                self.run_probe()
            decompress.assert_not_called()
            command.assert_not_called()

    def test_independent_decompressed_pin_blocks_launch_and_cleans_output(self) -> None:
        self.pin_gzip()
        self.kernel.write_bytes(self.compressed)
        self.manifest = replace(
            self.manifest,
            kernel=replace(self.manifest.kernel, decompressed_sha256="0" * 64),
        )
        with (
            patch.object(runner, "build_qemu_command") as command,
            self.assertRaisesRegex(
                runner.RunnerError, "Decompressed kernel SHA-256 mismatch"
            ),
        ):
            self.run_probe()
        command.assert_not_called()
        self.assertEqual(list(self.root.glob("frico-vm-kern-*")), [])

    def test_explicit_unpinned_keeps_observed_digest_and_works_without_engine(
        self,
    ) -> None:
        self.pin_gzip()
        self.kernel.write_bytes(self.raw)
        self.manifest = replace(
            self.manifest,
            kernel=replace(self.manifest.kernel, decompressed_sha256="0" * 64),
        )
        with patch.dict(
            os.environ, {"FRICO_RS_BIN": str(self.root / "missing/frico-rs")}
        ):
            self.assert_boot_bytes(self.raw, pinned=False, unpinned=True)
