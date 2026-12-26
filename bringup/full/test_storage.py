# SPDX-License-Identifier: MIT
"""Host-only persistent image tests."""

import gzip
import hashlib
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

from frico_vm.initramfs import CpioEntry, encode_cpio_newc
from pack import entries, persistent_home
from storage import prepare, reuse, seed_desktop, verity_digest


class StorageTests(unittest.TestCase):
    def test_seed_desktop(self) -> None:
        raw = encode_cpio_newc(
            [
                CpioEntry(name, 0o40755)
                for name in ("usr", "usr/bin", "usr/share", "usr/share/licenses")
            ]
            + [
                CpioEntry("usr/bin/FEX", 0o100755, b"fixture"),
                CpioEntry("usr/share/licenses/test", 0o100644, b"notice"),
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            content = directory / "content"
            content.mkdir()
            layer = directory / "layer.gz"
            layer.write_bytes(gzip.compress(raw))
            with self.assertRaisesRegex(ValueError, "unexpected Wine"):
                seed_desktop(content, layer)
            self.assertFalse((content / "upper").exists())
            with (
                patch("storage.DESKTOP_SIZE", len(raw) - 1),
                self.assertRaisesRegex(ValueError, "oversized"),
            ):
                seed_desktop(content, layer)
            with patch("storage.DESKTOP_SHA256", hashlib.sha256(raw).hexdigest()):
                seed_desktop(content, layer)
                with self.assertRaises(FileExistsError):
                    seed_desktop(content, layer)
            usr = content / "upper/usr"
            self.assertFalse((usr / "share/licenses").exists())
            self.assertEqual(
                (usr / "share/frico-wine-licenses/test").read_bytes(), b"notice"
            )
            self.assertEqual((usr / "bin/FEX").stat().st_mode, 0o100755)
            self.assertEqual((usr / "local/bin/frico-fex").stat().st_mode, 0o100755)
            tool = usr / "local/share/steam/compatibilitytools.d/frico-wine-fex"
            self.assertEqual((tool / "frico-wine-tool").stat().st_mode, 0o100755)
            self.assertEqual((tool / "compatibilitytool.vdf").stat().st_mode, 0o100644)

    def test_repack_requires_same_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            image = Path(tmp) / "root"
            spec = Path(tmp) / "state.spec"
            image.write_bytes(bytes(8192))
            spec.write_text(f"{'a' * 32}\n{verity_digest(image)}\n", encoding="ascii")
            self.assertEqual(reuse(image, spec), spec.read_bytes())
            image.write_bytes(b"x" * 8192)
            with self.assertRaisesRegex(ValueError, "does not match"):
                reuse(image, spec)

    def test_persistent_mount_uses_live_bind_source(self) -> None:
        unit = persistent_home([])
        self.assertEqual(unit.path, "private/etc/systemd/system/home.mount")
        self.assertEqual(unit.mode, 0o100644)
        self.assertEqual(
            unit.data,
            b"[Mount]\nWhat=/run/frico-home\nWhere=/home\nType=none\nOptions=bind\n",
        )
        memory = Path(__file__).resolve().parents[1] / "memory" / "overlay"
        with self.assertRaisesRegex(ValueError, "compressed home"):
            persistent_home(entries(None, [memory]))

    def test_descriptor_and_partial_hash_block(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            image = Path(tmp) / "fixture"
            page = b"x" * 4096
            image.write_bytes(page * 2)
            root = hashlib.sha256(
                (hashlib.sha256(page).digest() * 2).ljust(4096, b"\0")
            )
            descriptor = bytearray(256)
            descriptor[:3] = bytes([1, 1, 12])
            struct.pack_into("<Q", descriptor, 8, 8192)
            descriptor[16:48] = root.digest()
            self.assertEqual(
                verity_digest(image), hashlib.sha256(descriptor).hexdigest()
            )
            image.write_bytes(page + b"x")
            with self.assertRaises(ValueError):
                verity_digest(image)

    def test_rejects_unpaired_and_undersized_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            image = directory / "fixture"
            image.write_bytes(bytes(69632))
            with self.assertRaisesRegex(ValueError, "GiB"):
                prepare(image, directory, 1, "")
            with self.assertRaisesRegex(ValueError, "Btrfs"):
                prepare(image, directory, 2, "")
            with image.open("r+b") as stream:
                stream.seek(65536 + 64)
                stream.write(b"_BHRfS_M")
            with self.assertRaisesRegex(ValueError, "changed"):
                prepare(image, directory, 2, "a" * 64)
            self.assertFalse((directory / "state.ext4").exists())
