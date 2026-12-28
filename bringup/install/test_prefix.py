# SPDX-License-Identifier: MIT
"""Small generated pairs only. Exercise legacy and proposed media checks."""

import gzip
import hashlib
from pathlib import Path
import stat
import struct
import subprocess
import tempfile
import unittest
import uuid

from frico_vm.initramfs import CpioEntry, encode_cpio_newc
from guard_guest import ARMED, NORMAL, PREFIX_LAYOUT
from installer import BLOCK, inspected_plan, plan
from interrupted_guest import MIB, PAGE, SIZE
from pack import wrap_boot
from provision import embedded
from sparse_peer import sparse
from storage import reuse, verity_digest

OFFSET = SIZE - PAGE


def validate(data: bytes, spec: bytes, root: Path, pin: bytes) -> None:
    """The original pair's independently retained spec pin survives repacks."""
    if len(data) != SIZE or hashlib.sha256(spec).digest() != pin:
        raise ValueError("wrong extent or pair")
    sb = data[1024:2048]
    identity = uuid.UUID(bytes=sb[104:120])
    legacy = f"{identity.hex}\n{verity_digest(root)}\n".encode()
    if spec not in (legacy, legacy + PREFIX_LAYOUT):
        raise ValueError("unknown or inconsistent layout")
    end = SIZE if spec == legacy else OFFSET
    if (
        sb[56:58] != b"\x53\xef"
        or int.from_bytes(sb[24:28], "little") != 2
        or int.from_bytes(sb[4:8], "little") * PAGE != end
        or any(sb[336:340])
        or (end == OFFSET and data[end:] != NORMAL)
    ):
        raise ValueError("invalid filesystem or guard")


def repack(media: Path, pin: bytes) -> None:
    spec = (media / "state.spec").read_bytes()
    root = media / "seed/frame.btrfs"
    validate((media / "state.ext4").read_bytes(), spec, root, pin)
    wrap_fixture(media, spec)


def wrap_fixture(media: Path, spec: bytes) -> None:
    root = media / "seed/frame.btrfs"
    root_spec = f"btrfs\n{root.stat().st_size}\n{hashlib.sha256(root.read_bytes()).hexdigest()}\n5\n"
    entries = [
        CpioEntry(name, stat.S_IFREG | 0o400, value)
        for name, value in (("root.spec", root_spec.encode()), ("state.spec", spec))
    ]
    if spec.startswith(b"FRICO_STATE_V2\n"):
        # Marker only; this synthetic ramdisk is never executed.
        entries.append(
            CpioEntry("init", stat.S_IFREG | 0o755, b"FRICO_STATE_V2 guard verified")
        )
    archive = gzip.compress(encode_cpio_newc(entries), mtime=0)
    (media / "initramfs.gz").write_bytes(archive)
    wrap_boot(media, b"generated kernel", b"generated dt", archive)
    if embedded(media, "state.spec") != spec:
        raise ValueError("repack lost layout")


def pair(media: Path, guarded: bool) -> bytes:
    seed = media / "seed"
    seed.mkdir()
    root = seed / "frame.btrfs"
    root.write_bytes(b"F" * MIB)
    disk = media / "state.ext4"
    identity = uuid.uuid4()
    end = OFFSET if guarded else SIZE
    subprocess.run(
        [
            "mkfs.ext4",
            "-q",
            "-b",
            str(PAGE),
            "-O",
            "verity",
            "-U",
            str(identity),
            "-d",
            seed,
            disk,
            str(end // PAGE),
        ],
        check=True,
    )
    spec = f"{identity.hex}\n{verity_digest(root)}\n".encode()
    if guarded:
        with disk.open("ab") as f:
            f.write(NORMAL)
        spec += PREFIX_LAYOUT
    subprocess.run(["e2fsck", "-fn", disk], check=True, stdout=subprocess.DEVNULL)
    stored = subprocess.check_output(["debugfs", "-R", "cat /frame.btrfs", disk])
    if stored != root.read_bytes():
        raise ValueError("wrong generated file")
    (media / "state.spec").write_bytes(spec)
    pin = hashlib.sha256(spec).digest()
    repack(media, pin)
    return pin


class Prefix(unittest.TestCase):
    def test_pair_and_repack(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            geometry = Path(tmp) / "geometry.txt"
            geometry.write_text("sda 1 2048 256 boot\nsdb 1 2048 133120 userdata\n")
            for guarded in (False, True):
                media = Path(tmp) / str(guarded)
                media.mkdir()
                pin = pair(media, guarded)
                root = media / "seed/frame.btrfs"
                path = media / "state.spec"
                spec = path.read_bytes()
                disk = media / "state.ext4"
                raw = disk.read_bytes()
                wire = plan(
                    disk,
                    False,
                    geometry.read_bytes(),
                    bytes.fromhex(spec[:32].decode()),
                )
                self.assertEqual(len(wire), 65 + 32 * (SIZE // BLOCK))
                if not guarded:
                    self.assertEqual(reuse(root, path), spec)
                    self.assertEqual(inspected_plan(media, root, geometry, False), wire)
                    continue
                # The historical third-line fixture remains unsupported.
                with self.assertRaises(ValueError):
                    reuse(root, path)
                with self.assertRaises(ValueError):
                    inspected_plan(media, root, geometry, False)
                self.assertEqual(wire[-32:], hashlib.sha256(raw[-BLOCK:]).digest())
                repack(media, pin)
                self.assertEqual(embedded(media, "state.spec"), spec)
                legacy = spec.removesuffix(PREFIX_LAYOUT)
                for bad in (
                    legacy,
                    spec[:-1],
                    spec + b"extra\n",
                    spec.replace(b"v1", b"v2"),
                    spec.replace(b"67104768", b"67108864"),
                    spec.replace(b"4096", b"512"),
                    b"0" * 32 + spec[32:],
                ):
                    path.write_bytes(bad)
                    with self.assertRaises(ValueError):
                        repack(media, pin)
                    with self.assertRaises(ValueError):
                        validate(raw, bad, root, hashlib.sha256(bad).digest())
                self.assertEqual(embedded(media, "state.spec"), spec)
                for bad_disk in (
                    raw[:-1],
                    raw + NORMAL,
                    raw[:OFFSET] + ARMED,
                    raw[:-1] + b"?",
                    raw[:1028] + (SIZE // PAGE).to_bytes(4, "little") + raw[1032:],
                ):
                    with self.assertRaises(ValueError):
                        validate(bad_disk, spec, root, pin)

    def test_sparse(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            media = Path(tmp)
            pair(media, True)
            disk = media / "state.ext4"
            encoded = media / "sparse"
            subprocess.run(["img2simg", disk, encoded, str(PAGE)], check=True)
            raw = disk.read_bytes()
            backing = media / "backing"
            before = b"P" * MIB + b"Z" * SIZE + b"T" * MIB
            backing.write_bytes(before)
            # Deliberately skip an all-zero range: DONT_CARE leaves stale bytes.
            at = next(
                i for i in range(0, SIZE, BLOCK) if raw[i : i + BLOCK] == bytes(BLOCK)
            )
            skip = struct.pack(
                "<I4H4I2H2I",
                0xED26FF3A,
                1,
                0,
                28,
                12,
                PAGE,
                SIZE // PAGE,
                1,
                0,
                0xCAC3,
                0,
                SIZE // PAGE,
                12,
            )
            with backing.open("r+b") as out:
                self.assertEqual(sparse(memoryview(skip), out, SIZE, 0), 0)
            self.assertEqual(backing.read_bytes(), before)
            self.assertNotEqual(
                before[MIB + at : MIB + at + BLOCK], raw[at : at + BLOCK]
            )
            with backing.open("r+b") as out:
                self.assertEqual(
                    sparse(memoryview(encoded.read_bytes()), out, SIZE, 0), SIZE
                )
            self.assertEqual(backing.read_bytes(), before[:MIB] + raw + before[-MIB:])
