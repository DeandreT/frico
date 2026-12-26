# SPDX-License-Identifier: MIT
"""Host-only persistent image tests."""

import hashlib
from pathlib import Path
import struct
import tempfile
import unittest

from pack import entries, persistent_home
from storage import prepare, reuse, verity_digest


class StorageTests(unittest.TestCase):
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
