# SPDX-License-Identifier: MIT
"""Exercise kernel admission through the Btrfs launcher and receiver without booting."""

from argparse import Namespace
from array import array
from collections.abc import Generator
from contextlib import contextmanager
import fcntl
import gzip
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import socket
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from frico_vm import guest_compose as bootstrap
from frico_vm import guest_compose_btrfs as btrfs
from frico_vm import guest_compose_btrfs_launcher as launcher
from frico_vm.guest_compose_btrfs_receiver import SelectionPins
from native_boot_cases.scripts import _synthetic_static_elf
from test_guest_compose_btrfs import F_ADD_SEALS, TARGET

NONCE = "a" * 32
VOLUME = b"synthetic sealed bytes, not a filesystem"
IMAGE = b"synthetic decompressed Image"


class BtrfsKernelTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source = self.root / "private-inputs/Image.gz"
        self.source.parent.mkdir()
        self.compressed = gzip.compress(IMAGE, mtime=0)
        self.source.write_bytes(self.compressed)
        self.kernel = Namespace(
            size=len(self.compressed),
            sha256=sha256(self.compressed).hexdigest(),
            decompressed_size=len(IMAGE),
            decompressed_sha256=sha256(IMAGE).hexdigest(),
        )
        init = self.root / "compose-init"
        self.init = _synthetic_static_elf()
        init.write_bytes(self.init)
        self.bootstrap = btrfs.Bootstrap(
            self.source, init, sha256(self.init).hexdigest()
        )

        writer = os.memfd_create("kernel-test-volume", os.MFD_ALLOW_SEALING)
        self.addCleanup(os.close, writer)
        self.assertEqual(os.write(writer, VOLUME), len(VOLUME))
        fcntl.fcntl(writer, F_ADD_SEALS, btrfs.REQUIRED_SEALS)
        self.readonly = os.open(f"/proc/self/fd/{writer}", os.O_RDONLY | os.O_CLOEXEC)
        self.addCleanup(os.close, self.readonly)
        self.pins = SelectionPins(
            "1" * 64, 512, len(VOLUME), sha256(VOLUME).hexdigest(), 5
        )
        self.selection = launcher.Selector(
            self.root / "selector",
            "2" * 64,
            self.root / "unused.img",
            "fixture",
            self.pins,
        )
        self.receipt = json.dumps(
            {
                "schema_version": 1,
                "source_sha256": self.pins.source_sha256,
                "source_bytes": 8192,
                "disk_bytes": 8192,
                "partition_offset_bytes": self.pins.partition_offset_bytes,
                "volume_bytes": self.pins.volume_bytes,
                "volume_sha256": self.pins.volume_sha256,
                "filesystem": "btrfs",
                "geometry": {"num_devices": 1},
            }
        ).encode()

    def send_volume(
        self, _executable: Path, _selection: launcher.Selector, peer: socket.socket
    ) -> Mock:
        peer.sendmsg(
            [self.receipt],
            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array("i", [self.readonly]))],
        )
        return Mock(**{"wait.return_value": 0, "poll.return_value": 0})

    def read_bootstrap(
        self, command: list[str], *, fd: int, cwd: Path, timeout: float
    ) -> tuple[int, None, bytes]:
        self.assertEqual(os.pread(fd, len(VOLUME) + 1, 0), VOLUME)
        image = Path(command[command.index("-kernel") + 1])
        initramfs = Path(command[command.index("-initrd") + 1])
        self.assertEqual(image.read_bytes(), IMAGE)
        cpio = gzip.decompress(initramfs.read_bytes())
        self.assertIn(self.init, cpio)
        self.assertIn(TARGET.index, cpio)
        self.assertEqual(set(cwd.iterdir()), {image, initramfs})
        console = (
            f"FRICO_COMPOSE_BTRFS {NONCE} pass 5 1 1 0\n"
            f"FRICO_COMPOSE_BTRFS {NONCE} shutdown\n"
            "reboot: Power down\n"
        )
        return 0, None, console.encode()

    def run_launcher(self, *, decoded: bool, error: str | None = None) -> None:
        with (
            patch.object(
                launcher,
                "_copy_pinned_selector",
                return_value=self.selection.executable,
            ),
            patch.object(launcher, "_start_selector", side_effect=self.send_volume),
            patch.object(
                launcher.TargetSnapshot, "from_verified_target", return_value=TARGET
            ),
            patch.object(btrfs, "load_manifest") as manifest,
            patch.object(btrfs.secrets, "token_hex", return_value=NONCE),
            patch.object(btrfs.gzip, "open", wraps=gzip.open) as decode,
            patch.object(
                btrfs, "run_bounded", side_effect=self.read_bootstrap
            ) as launch,
        ):
            manifest.return_value.select_kernel.return_value = self.kernel
            result = launcher.compose_with_selector(
                self.selection,
                self.bootstrap,
                target_stage=self.root / "unused-target",
                target_manifest_sha256="3" * 64,
                work_dir=self.root,
            )
            manifest.return_value.select_kernel.assert_called_once_with(
                "phoenix-7.2-15"
            )
        self.assertEqual(result.get("error"), error)
        self.assertEqual(result["passed"], error is None)
        self.assertEqual(result["qemu_started"], error is None)
        self.assertTrue(result["system_byte_identical"])
        self.assertNotIn(str(self.root), json.dumps(result))
        self.assertEqual(decode.call_count, int(decoded))
        self.assertEqual(launch.call_count, int(error is None))
        self.assertEqual(list(self.root.glob("compose-btrfs-*")), [])
        self.assertEqual(list(self.root.glob("btrfs-selector-*")), [])

    def test_admits_pinned_kernel_through_real_adapters(self) -> None:
        self.run_launcher(decoded=True)

    def test_only_admitted_bytes_reach_the_decoder_after_replacement(self) -> None:
        verify = bootstrap.verified_package_path

        @contextmanager
        def replace_sources(
            candidate: Path,
            size: int,
            digest: str,
            *,
            follow_symlinks: bool,
            directory: Path,
        ) -> Generator[Path, None, None]:
            self.assertFalse(follow_symlinks)
            self.assertNotEqual(candidate, self.source)
            with verify(
                candidate, size, digest, follow_symlinks=False, directory=directory
            ) as admitted:
                self.source.rename(self.source.with_suffix(".old"))
                self.source.write_bytes(b"replacement source")
                candidate.write_bytes(b"replacement private candidate")
                yield admitted

        with patch.object(bootstrap, "verified_package_path", replace_sources):
            self.run_launcher(decoded=True)
        self.assertEqual(self.source.read_bytes(), b"replacement source")

    def test_missing_size_and_digest_fail_before_decoding(self) -> None:
        self.source.unlink()
        self.run_launcher(decoded=False, error="bootstrap_failed")
        for raw, error in (
            (self.compressed + b"x", "input_limit"),
            (self.compressed[:-1], "kernel_pin"),
            (b"x" + self.compressed[1:], "kernel_pin"),
        ):
            with self.subTest(error=error, size=len(raw)):
                self.source.write_bytes(raw)
                self.run_launcher(decoded=False, error=error)

    def test_confined_lookup_refuses_leaf_and_directory_aliases(self) -> None:
        target = self.source.rename(self.source.with_suffix(".original"))
        self.source.symlink_to(target.name)
        self.run_launcher(decoded=False, error="invalid_member")
        self.source.unlink()
        target.rename(self.source)
        parent = self.source.parent
        moved = parent.rename(self.root / "moved-inputs")
        parent.symlink_to(moved.name, target_is_directory=True)
        self.run_launcher(decoded=False, error="bootstrap_failed")

    def test_absent_or_wrong_paired_engine_refuses_before_decoding(self) -> None:
        wrong_engine = self.root / "frico-rs"
        with patch.dict(os.environ, {"FRICO_RS_BIN": str(wrong_engine)}):
            self.run_launcher(decoded=False, error="kernel_pin")
            # A trusted host ELF exiting successfully is still not the artifact engine.
            shutil.copyfile("/usr/bin/true", wrong_engine)
            wrong_engine.chmod(0o500)
            self.run_launcher(decoded=False, error="kernel_pin")

    def test_malformed_source_and_independent_transformed_image_checks(self) -> None:
        with patch.object(self.kernel, "sha256", self.kernel.sha256 + " "):
            self.run_launcher(decoded=False, error="kernel_pin")
        with patch.object(self.kernel, "decompressed_size", len(IMAGE) - 1):
            self.run_launcher(decoded=True, error="kernel_pin")
        with patch.object(self.kernel, "decompressed_sha256", "0" * 64):
            self.run_launcher(decoded=True, error="kernel_pin")
        invalid_gzip = b"synthetic malformed gzip"
        self.source.write_bytes(invalid_gzip)
        self.kernel.size = len(invalid_gzip)
        self.kernel.sha256 = sha256(invalid_gzip).hexdigest()
        self.run_launcher(decoded=True, error="bootstrap_failed")
