# SPDX-License-Identifier: MIT

from dataclasses import replace
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from frico_vm._session_disk_image import FilePin, SessionDiskPin
from frico_vm.session_disk import verify_session_disk
from frico_vm.session_disk_manifest import (
    BOOTARGS_SHA256,
    DISK_BYTES,
    DISK_FILENAME,
    INITRD_MAX,
    MANIFEST_FILENAME,
    ROOT_BYTES,
    SessionDiskError,
    SessionManifest,
    parse_manifest,
)
from frico_vm.session_disk_serial import SessionHandshake


def _manifest() -> SessionManifest:
    return SessionManifest(
        mode="routed",
        image=SessionDiskPin(
            disk=FilePin(DISK_BYTES, "1" * 64),
            boot_partition_sha256="2" * 64,
            root=FilePin(ROOT_BYTES, "3" * 64),
            kernel=FilePin(142_133_256, "4" * 64),
            initramfs=FilePin(205_494_676, "5" * 64),
            boot_script_sha256="6" * 64,
            bootargs_sha256=BOOTARGS_SHA256,
        ),
        witness_sha256="7" * 64,
        graphics_manifest_sha256="8" * 64,
        xr_manifest_sha256="9" * 64,
        audio_client_sha256="a" * 64,
        frame_verifier=FilePin(4096, "b" * 64),
        kernel_resident_bytes=161_021_952,
        unpacked_initramfs_bytes=565_377_768,
    )


def _parse_fresh(raw: bytes) -> SessionManifest:
    return parse_manifest(raw, hashlib.sha256(raw).hexdigest())


class TestSessionManifest(unittest.TestCase):
    def test_refuses_modified_mismatched_or_ambiguous_contents(self) -> None:
        manifest = _manifest()
        raw = manifest.encode()
        self.assertEqual(_parse_fresh(raw), manifest)
        original_pin = hashlib.sha256(raw).hexdigest()
        with self.assertRaisesRegex(SessionDiskError, "session_manifest_pin"):
            parse_manifest(
                replace(manifest, mode="no-wireplumber").encode(), original_pin
            )

        for name, value in (
            ("firmware_sha256", "f" * 64),
            ("guest_source_bundle_sha256", "f" * 64),
            ("guest_ram_mib", 768),
            ("flashable_image", True),
        ):
            with self.subTest(name=name):
                doc = json.loads(raw)
                doc[name] = value
                altered = (
                    json.dumps(doc, separators=(",", ":"), sort_keys=True) + "\n"
                ).encode()
                with self.assertRaisesRegex(
                    SessionDiskError, "session_manifest_identity"
                ):
                    _parse_fresh(altered)
        with self.assertRaisesRegex(SessionDiskError, "session_manifest_identity"):
            _parse_fresh(b'{"mode":"routed",' + raw[1:])

    def test_refuses_wrong_root_size_bootargs_and_load_memory(self) -> None:
        manifest = _manifest()
        for image in (
            replace(manifest.image, root=FilePin(ROOT_BYTES + 512, "3" * 64)),
            replace(manifest.image, bootargs_sha256="f" * 64),
            replace(manifest.image, initramfs=FilePin(INITRD_MAX + 1, "5" * 64)),
        ):
            with self.subTest(image=image), self.assertRaises(SessionDiskError):
                _parse_fresh(replace(manifest, image=image).encode())
        with self.assertRaisesRegex(SessionDiskError, "session_manifest_size"):
            _parse_fresh(
                replace(manifest, unpacked_initramfs_bytes=2 * ROOT_BYTES).encode()
            )

    def test_verify_only_calls_the_read_only_image_seam(self) -> None:
        manifest = _manifest()
        with TemporaryDirectory() as temp:
            package = Path(temp)
            raw = manifest.encode()
            record = package / MANIFEST_FILENAME
            record.write_bytes(raw)
            record.chmod(0o400)
            (package / DISK_FILENAME).touch()
            firmware = package.parent / "u-boot.bin"
            manifest_sha256 = hashlib.sha256(raw).hexdigest()
            with (
                patch("frico_vm.session_disk.open_session_disk") as open_disk,
                patch("frico_vm.session_disk.run_session_serial") as boot,
            ):
                self.assertEqual(
                    verify_session_disk(
                        package, manifest_sha256=manifest_sha256, firmware=firmware
                    ),
                    manifest,
                )
                open_disk.assert_called_once_with(
                    package / DISK_FILENAME, firmware, pin=manifest.image
                )
                open_disk.return_value.__enter__.return_value.verify_unchanged.assert_called_once()
                boot.assert_not_called()
                record.chmod(0o600)
                with self.assertRaisesRegex(SessionDiskError, "session_manifest_file"):
                    verify_session_disk(
                        package, manifest_sha256=manifest_sha256, firmware=firmware
                    )


class TestSessionHandshake(unittest.TestCase):
    def test_only_exact_linux_ready_releases_one_challenge(self) -> None:
        nonce = "a" * 32
        manifest = _manifest()
        ready = manifest.ready_record
        handshake = SessionHandshake(manifest, nonce)
        self.assertIsNone(handshake.accept(b"U-Boot"))
        self.assertFalse(handshake.sent)
        with self.assertRaisesRegex(SessionDiskError, "session_serial_ready"):
            handshake.accept(ready)
        with self.assertRaisesRegex(SessionDiskError, "session_serial_order"):
            handshake.accept(f"FRICO_COMPOSE_BOOT {nonce} handoff digest".encode())
        for line in (
            b"   Loading Device Tree to 000000008fff0000, end 000000008fffffff ... OK",
            b"Starting kernel ...",
            manifest.layout_record,
        ):
            self.assertIsNone(handshake.accept(line))
        with self.assertRaisesRegex(SessionDiskError, "session_serial_ready"):
            handshake.accept(ready.replace(b"routed", b"no-wireplumber"))
        self.assertEqual(
            handshake.accept(ready + b"\r"),
            b"FRICO_SESSION_DISK_CHALLENGE " + nonce.encode() + b"\n",
        )
        with self.assertRaisesRegex(SessionDiskError, "session_serial_ready"):
            handshake.accept(ready)
        with self.assertRaisesRegex(SessionDiskError, "session_serial_nonce"):
            handshake.accept(b"FRICO_COMPOSE_BOOT handoff digest")
        with self.assertRaisesRegex(SessionDiskError, "session_serial_nonce"):
            handshake.accept(b"FRICO_COMPOSE_BOOT " + b"b" * 32 + b" handoff digest")
        self.assertIsNone(
            handshake.accept(f"FRICO_COMPOSE_BOOT {nonce} handoff digest".encode())
        )

    def test_refuses_overlap_unexpected_relocation_and_wrong_guest_initrd(self) -> None:
        manifest = _manifest()
        handshake = SessionHandshake(manifest, "a" * 32)
        for line in (
            b"Loading Device Tree to 000000008fff0000, end 0000000090000010 ... OK",
            b"Loading Device Tree to 0000000060001000, end 0000000060002000 ... OK",
            b"Loading Device Tree to 000000005ffff000, end 0000000060000000 ... OK",
        ):
            with self.assertRaisesRegex(SessionDiskError, "session_firmware_fdt"):
                handshake.accept(line)
        with self.assertRaisesRegex(SessionDiskError, "session_firmware_relocation"):
            handshake.accept(b"Loading Ramdisk to 70000000, end 7c000000 ... OK")
        handshake.accept(
            b"Loading Device Tree to 000000008fff0000, end 000000008fffffff ... OK"
        )
        handshake.accept(b"Starting kernel ...")
        with self.assertRaisesRegex(SessionDiskError, "session_guest_layout"):
            handshake.accept(b"FRICO_SESSION_DISK_LAYOUT 70000000 7c3f9994")
