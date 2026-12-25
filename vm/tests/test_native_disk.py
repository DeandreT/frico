# SPDX-License-Identifier: MIT
"""Pinned native firmware-disk admission, GPT reproduction and serial gates."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from frico_vm import native_boot, native_disk
from frico_vm._native_boot_contract import (
    DSP_HELPER_REL,
    NATIVE_KEY_DIGEST_CHECKS,
    NATIVE_LD_LIST_BASE_TARGETS,
    NativeBootError,
)
from frico_vm._native_disk_image import (
    BOOT_SIZE,
    ROOT_OFFSET,
    SOURCE_DATE_EPOCH,
    TAIL_SIZE,
    build_boot_partition,
    build_gpt_disk,
    digest_span,
)
from frico_vm._stream_digest import sha256_stream


class TestNativeDisk(unittest.TestCase):
    def setUp(self) -> None:
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.disk_set = self.root / "package"
        self.disk_set.mkdir(mode=0o700)
        self.firmware = self.root / "bios"
        firmware_bytes = b"test firmware"
        self.firmware.write_bytes(firmware_bytes)
        self.fw_pin = hashlib.sha256(firmware_bytes).hexdigest()
        for name, value in (
            ("FIRMWARE_SHA256", self.fw_pin),
            ("FIRMWARE_SIZE", len(firmware_bytes)),
        ):
            override = patch.object(native_disk, name, value)
            override.start()
            self.addCleanup(override.stop)
        self.disk = self.disk_set / native_disk.DISK_FILENAME
        self.manifest = self.disk_set / native_disk.MANIFEST_FILENAME

    def manifest_for(
        self, disk_sha: str, boot_sha: str, root_sha: str
    ) -> native_disk.DiskManifest:
        return native_disk.DiskManifest(
            schema=native_disk.SCHEMA,
            boot_ready=False,
            flashable_image=False,
            pico4_hardware_booted=False,
            suitable_for_device_deployment=False,
            firmware_sha256=self.fw_pin,
            bundle_manifest_sha256="1" * 64,
            disk_sha256=disk_sha,
            disk_size_bytes=ROOT_OFFSET + 4096 + TAIL_SIZE,
            boot_partition_sha256=boot_sha,
            kernel_sha256="2" * 64,
            initramfs_sha256="3" * 64,
            boot_script_sha256="4" * 64,
            root_sha256=root_sha,
            root_size_bytes=4096,
            profile_capabilities={
                "has_mount_binary": True,
                "has_empty_machine_id_mountpoint": True,
                "has_ld_so_cache": False,
                "has_dsp_runtime_helper": True,
                "has_standalone_session": False,
            },
            expected_guest_digests={
                path: "5" * 64
                for path, _, required in NATIVE_KEY_DIGEST_CHECKS
                if required or path == DSP_HELPER_REL
            },
            ld_list_targets=list(NATIVE_LD_LIST_BASE_TARGETS),
            static_profile_gaps=[],
        )

    def write_manifest(self, doc: native_disk.DiskManifest) -> str:
        raw = native_disk._json_bytes(doc)
        self.manifest.write_bytes(raw)
        self.manifest.chmod(0o600)
        return hashlib.sha256(raw).hexdigest()

    def test_manifest_and_firmware_must_match_independent_pins(self) -> None:
        doc = self.manifest_for("1" * 64, "2" * 64, "3" * 64)
        pin = self.write_manifest(doc)
        self.disk.touch(mode=0o600)
        with self.disk.open("r+b") as stream:
            stream.truncate(doc["disk_size_bytes"])
        with patch.object(native_disk, "_run_native_serial") as qemu:
            with self.assertRaisesRegex(NativeBootError, "manifest SHA-256"):
                native_disk.boot_native_disk(
                    self.disk_set, manifest_sha256="0" * 64, firmware=self.firmware
                )
            self.firmware.write_bytes(b"fake firmware")
            with self.assertRaisesRegex(NativeBootError, "SHA-256 or length"):
                native_disk.boot_native_disk(
                    self.disk_set, manifest_sha256=pin, firmware=self.firmware
                )
            qemu.assert_not_called()

    def test_manifest_cannot_omit_the_required_dsp_witness(self) -> None:
        doc = self.manifest_for("1" * 64, "2" * 64, "3" * 64)
        del doc["expected_guest_digests"][DSP_HELPER_REL]
        raw = native_disk._json_bytes(doc)
        with self.assertRaisesRegex(NativeBootError, "Invalid native disk manifest"):
            native_disk._parse_manifest(raw, hashlib.sha256(raw).hexdigest())

    @unittest.skipUnless(Path("/usr/bin/sfdisk").exists(), "requires local sfdisk")
    def test_gpt_preserves_root_and_refuses_tamper_even_with_a_new_disk_pin(
        self,
    ) -> None:
        # GPT mechanics only: these stand-ins are never passed to QEMU.
        root = self.root / "root.ext4"
        root_bytes = b"root" * 1024
        root.write_bytes(root_bytes)
        root_sha = hashlib.sha256(root_bytes).hexdigest()
        boot = self.root / "boot.ext2"
        with boot.open("xb") as stream:
            stream.truncate(BOOT_SIZE)
        with boot.open("rb") as stream:
            boot_sha = digest_span(stream, 0, BOOT_SIZE)

        disk_sha = build_gpt_disk(
            self.disk,
            boot,
            root,
            boot_sha=boot_sha,
            root_sha=root_sha,
            root_size=len(root_bytes),
        )
        self.disk.chmod(0o600)
        doc = self.manifest_for(disk_sha, boot_sha, root_sha)
        pin = self.write_manifest(doc)
        self.assertEqual(
            native_disk.verify_native_disk(
                self.disk_set, manifest_sha256=pin, firmware=self.firmware
            ),
            doc,
        )
        with self.disk.open("r+b") as stream:
            stream.seek(ROOT_OFFSET)
            stream.write(b"X")
            stream.seek(0)
            new_disk_sha = sha256_stream(stream)

        with patch.object(native_disk, "_run_native_serial") as qemu:
            with self.assertRaisesRegex(NativeBootError, "SHA-256 or length"):
                native_disk.boot_native_disk(
                    self.disk_set, manifest_sha256=pin, firmware=self.firmware
                )
            doc["disk_sha256"] = new_disk_sha
            pin = self.write_manifest(doc)
            with self.assertRaisesRegex(NativeBootError, "partition bytes"):
                native_disk.boot_native_disk(
                    self.disk_set, manifest_sha256=pin, firmware=self.firmware
                )
            qemu.assert_not_called()

    @unittest.skipUnless(Path("/usr/bin/mke2fs").exists(), "requires local e2fsprogs")
    def test_boot_filesystem_reproduces_for_same_inputs(self) -> None:
        image = self.root / "Image"
        script = self.root / "boot.scr"
        kernel_bytes = b"x" * 4096 + bytes(16 * 4096) + b"y"
        image.write_bytes(kernel_bytes)
        script.write_bytes(b"standard script stand-in")
        partition = self.root / "first.ext2"
        self.assertEqual(
            build_boot_partition(image, (script,), partition, "test"),
            build_boot_partition(image, (script,), self.root / "second.ext2", "test"),
        )
        block = subprocess.check_output(
            ["/usr/bin/debugfs", "-R", "bmap /Image 12", str(partition)],
            stderr=subprocess.PIPE,
        )
        self.assertGreater(int(block), 0)
        raw = subprocess.check_output(
            ["/usr/bin/debugfs", "-R", "cat /Image", str(partition)],
            stderr=subprocess.PIPE,
        )
        self.assertEqual(raw, kernel_bytes)

    @unittest.skipUnless(Path("/usr/bin/fdtget").exists(), "requires local dtc tools")
    def test_firmware_script_has_a_reproducible_fit_timestamp(self) -> None:
        script = self.root / "boot.scr"
        digest = native_disk._build_boot_script(script, 142133256, 1992398)
        stamp = subprocess.check_output(
            ["/usr/bin/fdtget", "-t", "u", str(script), "/", "timestamp"], text=True
        )
        self.assertEqual(stamp.strip(), str(SOURCE_DATE_EPOCH))
        script.unlink()
        self.assertEqual(
            native_disk._build_boot_script(script, 142133256, 1992398), digest
        )

    def test_firmware_command_has_only_read_only_disk_and_firmware(self) -> None:
        command = native_disk._firmware_qemu_command(15, 16)
        for forbidden in ("-kernel", "-append", "-initrd", "-dtb", "-drive", "-net"):
            self.assertNotIn(forbidden, command)
        self.assertEqual(command[command.index("-bios") + 1], "/proc/self/fd/16")
        self.assertEqual(command[command.index("-nic") + 1], "none")
        self.assertEqual(command[command.index("-add-fd") + 1], "fd=15,set=1")
        nodes = [
            json.loads(command[i + 1])
            for i, arg in enumerate(command)
            if arg == "-blockdev"
        ]
        self.assertEqual(len(nodes), 2)
        self.assertTrue(all(node["read-only"] is True for node in nodes))


class TestNativeSerialModes(unittest.TestCase):
    def test_direct_and_firmware_preserve_guest_only_nonce(self) -> None:
        for gpt_root in (False, True):
            with self.subTest(gpt_root=gpt_root):
                program = (
                    "import select, sys\n"
                    "print('FRICO_VM_HANDSHAKE_READY', flush=True)\n"
                )
                if gpt_root:
                    program += (
                        "assert not select.select([sys.stdin], [], [], 0.2)[0]\n"
                        "print('FRICO_NATIVE_BOOTSTRAP_SWITCH_ROOT=1', flush=True)\n"
                        "print('FRICO_VM_HANDSHAKE_READY', flush=True)\n"
                    )
                program += "assert input() == 'FRICO_PING fresh'\nprint('received')\n"
                serial = native_boot._run_native_serial(
                    [sys.executable, "-c", program],
                    nonce="fresh",
                    timeout=10,
                    gpt_root=gpt_root,
                )
                self.assertTrue(serial.handshake_sent)
                self.assertEqual(serial.exit_code, 0, serial.console)
                self.assertIn("received", serial.console)
