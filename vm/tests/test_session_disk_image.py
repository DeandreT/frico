# SPDX-License-Identifier: MIT
"""Exercise session image bounds and admission with a local synthetic Btrfs root."""

from dataclasses import replace
import fcntl
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from frico_vm import _session_disk_image as session
from frico_vm._board_layer import F_GET_SEALS, REQUIRED_SEALS
from frico_vm._native_boot_contract import NativeBootError
from frico_vm._native_disk_image import (
    BOOT_OFFSET,
    SESSION_BOOT_SIZE,
    SESSION_DISK_SIZE,
    SESSION_INITRAMFS_FILENAME,
    SESSION_ROOT_OFFSET,
    SESSION_ROOT_SIZE,
    _copy_span,
    digest_span,
)
from frico_vm._stream_digest import sha256_stream

_TEST_BOOTARGS = "console=ttyAMA0,115200 rdinit=/init panic=-1 loglevel=4"
_IMAGE_TOOLS = ("blkid", "debugfs", "dtc", "e2fsck", "mkfs.btrfs", "mke2fs", "sfdisk")


def _file_pin(path: Path) -> session.FilePin:
    with path.open("rb") as stream:
        return session.FilePin(path.stat().st_size, sha256_stream(stream))


def _image(*, text_offset: int = 0, image_size: int = 1 << 20, flags: int = 8) -> bytes:
    header = bytearray(64)
    struct.pack_into("<QQQ", header, 8, text_offset, image_size, flags)
    header[56:60] = b"ARM\x64"
    return bytes(header) + bytes(17 * 4096) + b"fixture"


class TestSessionDiskImage(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)

    def test_rejects_unapproved_or_unsafe_bootargs_before_staging(self) -> None:
        artifact = self.work / "missing"
        output = self.work / "never-published.img"
        pin = session.FilePin(0, "0" * 64)
        for command in (_TEST_BOOTARGS + " init=/bin/sh", "console=ttyAMA0; reset"):
            with (
                self.subTest(command=command),
                self.assertRaisesRegex(NativeBootError, "fixed approved line"),
            ):
                session.build_session_disk(
                    output,
                    kernel=artifact,
                    kernel_pin=pin,
                    initramfs=artifact,
                    initramfs_pin=pin,
                    root=artifact,
                    root_pin=pin,
                    bootargs=command,
                )
        for command in ("console=ttyAMA0\nreset", "console='ttyAMA0'", "x" * 1025):
            with (
                self.subTest(fixed_line=command),
                patch.object(session, "SESSION_BOOTARGS", command),
                self.assertRaisesRegex(NativeBootError, "unsafe"),
            ):
                session._boot_script(64, 1)
        self.assertFalse(output.exists())

    def test_arm64_resident_bounds_and_in_place_boot(self) -> None:
        kernel = self.work / "Image"
        kernel.write_bytes(_image(image_size=session.MAX_KERNEL_BYTES))
        session._check_kernel_header(kernel)
        for header in (
            _image(image_size=session.MAX_KERNEL_BYTES + 1),
            _image(image_size=0),
            _image(flags=0),
            _image(text_offset=0x80000),
        ):
            kernel.write_bytes(header)
            with self.assertRaisesRegex(NativeBootError, "kernel region"):
                session._check_kernel_header(kernel)
        script = session._boot_script(
            session.MAX_KERNEL_BYTES, session.MAX_INITRAMFS_BYTES
        )
        self.assertIn(f"setenv bootargs '{_TEST_BOOTARGS}' && ".encode(), script)
        self.assertNotIn(b" root=", script)
        self.assertIn(b"setenv initrd_high 0xffffffffffffffff && ", script)
        self.assertIn(b"setenv fdt_high 0x90000000; then\n", script)
        self.assertIn(b"load nvme 0:1 44000000 /Image 10000000", script)
        self.assertIn(
            b"load nvme 0:1 60000000 /session-initrd.cpio.gz 20000000", script
        )
        self.assertIn(b"booti 44000000 60000000:${filesize} 40000000", script)
        self.assertTrue(script.endswith(b"reset\n"))

    def test_caps_and_exact_root_length(self) -> None:
        kernel = session.FilePin(session.MAX_KERNEL_BYTES, "a" * 64)
        initrd = session.FilePin(session.MAX_INITRAMFS_BYTES, "b" * 64)
        root = session.FilePin(SESSION_ROOT_SIZE, "c" * 64)
        session._check_input_pins(kernel, initrd, root)
        oversized_kernel = replace(kernel, size_bytes=kernel.size_bytes + 1)
        oversized_initrd = replace(initrd, size_bytes=initrd.size_bytes + 1)
        short_root = replace(root, size_bytes=root.size_bytes - 4096)
        for pins, label in (
            ((oversized_kernel, initrd, root), "kernel"),
            ((kernel, oversized_initrd, root), "initramfs"),
            ((kernel, initrd, short_root), "Btrfs"),
        ):
            with (
                self.subTest(label=label),
                self.assertRaisesRegex(NativeBootError, label),
            ):
                session._check_input_pins(*pins)

    def _check_qemu_args(self, argv: list[str]) -> None:
        self.assertEqual(argv[0], "/usr/bin/qemu-system-aarch64")
        for flag, value in (
            ("-m", "2816M"),
            ("-monitor", "none"),
            ("-serial", "stdio"),
            ("-nic", "none"),
        ):
            self.assertEqual(argv[argv.index(flag) + 1], value)
        for flag in ("-kernel", "-initrd", "-dtb", "-append", "-drive"):
            self.assertNotIn(flag, argv)
        block_nodes = [
            json.loads(argv[i + 1]) for i, v in enumerate(argv) if v == "-blockdev"
        ]
        self.assertEqual(len(block_nodes), 2)
        self.assertTrue(all(node["read-only"] is True for node in block_nodes))

    @unittest.skipUnless(
        all(Path("/usr/bin", tool).exists() for tool in _IMAGE_TOOLS),
        "requires disk fixture tools",
    )
    def test_build_verify_seals_and_reject_wrong_firmware_and_p2(self) -> None:
        kernel = self.work / "kernel"
        kernel.write_bytes(_image())
        initrd = self.work / "initrd"
        initrd.write_bytes(b"header" + bytes(17 * 4096) + b"initrd fixture")
        root = self.work / "root.btrfs"
        with root.open("xb") as stream:
            stream.truncate(SESSION_ROOT_SIZE)
        subprocess.run(
            ["/usr/bin/mkfs.btrfs", "-q", "-f", str(root)],
            check=True,
            capture_output=True,
        )
        firmware = self.work / "firmware"
        firmware.write_bytes(b"fixture, never used as firmware")
        fw_pin = _file_pin(firmware)
        output = self.work / "session.img"
        kernel_pin, initrd_pin, root_pin = map(_file_pin, (kernel, initrd, root))
        pin = session.build_session_disk(
            output,
            kernel=kernel,
            kernel_pin=kernel_pin,
            initramfs=initrd,
            initramfs_pin=initrd_pin,
            root=root,
            root_pin=root_pin,
            bootargs=_TEST_BOOTARGS,
        )
        self.assertEqual(pin.kernel, kernel_pin)
        self.assertEqual(pin.initramfs, initrd_pin)
        self.assertEqual(pin.root, root_pin)
        self.assertEqual(pin.disk.size_bytes, SESSION_DISK_SIZE)
        self.assertEqual(
            pin.bootargs_sha256, hashlib.sha256(_TEST_BOOTARGS.encode()).hexdigest()
        )

        # Inspect on-disk ext2 allocation with stock tools, including an indirect hole.
        boot = self.work / "boot.ext2"
        with output.open("rb") as src, boot.open("xb") as dst:
            src.seek(BOOT_OFFSET)
            self.assertEqual(
                _copy_span(src, SESSION_BOOT_SIZE, dst), pin.boot_partition_sha256
            )
            dst.truncate(SESSION_BOOT_SIZE)
        for name, original in (("Image", kernel), (SESSION_INITRAMFS_FILENAME, initrd)):
            with self.subTest(file=name):
                block = subprocess.check_output(
                    ["/usr/bin/debugfs", "-R", f"bmap /{name} 12", str(boot)],
                    stderr=subprocess.PIPE,
                )
                self.assertGreater(int(block), 0)
                packed = subprocess.check_output(
                    ["/usr/bin/debugfs", "-R", f"cat /{name}", str(boot)],
                    stderr=subprocess.PIPE,
                )
                self.assertEqual(packed, original.read_bytes())
        boot.unlink()

        with patch.object(session, "FIRMWARE_SIZE", fw_pin.size_bytes):
            with (
                self.assertRaisesRegex(NativeBootError, "SHA-256 or length"),
                session.open_session_disk(output, firmware, pin=pin),
            ):
                self.fail("untrusted firmware must not reach the launch handle")
            with patch.object(session, "FIRMWARE_SHA256", fw_pin.sha256):
                with session.open_session_disk(output, firmware, pin=pin) as opened:
                    for fd in opened.pass_fds:
                        seals = fcntl.fcntl(fd, F_GET_SEALS)
                        self.assertEqual(seals & REQUIRED_SEALS, REQUIRED_SEALS)
                        with self.assertRaises(OSError):
                            os.pwrite(fd, b"x", 0)
                    if Path("/usr/bin/qemu-system-aarch64").is_file():
                        self._check_qemu_args(opened.qemu_args())
                    opened.verify_unchanged()
                output.chmod(0o600)
                with output.open("r+b") as stream:
                    stream.seek(SESSION_ROOT_OFFSET + SESSION_ROOT_SIZE - 1)
                    stream.write(b"x")
                    stream.flush()
                    changed = digest_span(stream, 0, SESSION_DISK_SIZE)
                tampered = replace(pin, disk=replace(pin.disk, sha256=changed))
                with (
                    self.assertRaisesRegex(NativeBootError, "partition bytes"),
                    session.open_session_disk(output, firmware, pin=tampered),
                ):
                    self.fail("changed p2 must not reach the launch handle")
