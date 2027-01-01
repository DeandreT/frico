# SPDX-License-Identifier: MIT
"""Synthetic receiver data only. Exercise the real Android v2 packing tools."""

from dataclasses import replace
import gzip
import os
from pathlib import Path
import stat
import struct
import tempfile
import unittest
from unittest.mock import patch

import frame_assembly as host
import frame_plan
import frame_wire
from frico_vm.initramfs import CpioEntry
from installer import sha
import measure
import pack
from state_spec import StateSpec
from storage import verity_digest
from test_frame_plan import GEOMETRY, LINKS, REFS, SOURCE


def synthetic_init() -> bytes:
    # Inert ET_EXEC vector with one executable load segment. Never run it.
    data = bytearray(256)
    data[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into(
        "<HHIQQQIHHHHHH", data, 16, 2, 183, 1, 0x400078, 64, 0, 0, 64, 56, 1, 0, 0, 0
    )
    struct.pack_into("<IIQQQQQQ", data, 64, 1, 5, 0, 0x400000, 0x400000, 256, 256, 4096)
    markers = b"FRICO_FRAME_RECEIVE_V1\nFRICO_INSTALL_V1\n"
    data[128 : 128 + len(markers)] = markers
    return bytes(data)


class Assembly(unittest.TestCase):
    def setUp(self) -> None:
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.images = root / "images"
        self.media = root / "media"
        self.init = root / "release" / "phoenix-frame-receive"
        self.board = root / "board"
        self.frame = root / "roots" / "previous"
        self.path = root / "roots" / "candidate"
        self.out = root / "private" / "receiver"
        for directory in (
            self.images,
            self.media,
            self.init.parent,
            self.board,
            self.frame.parent,
            self.out.parent,
        ):
            directory.mkdir(mode=0o700)
        for name in (
            "installed.json",
            "boot.img",
            "recovery.img",
            "dtbo.img",
            "vbmeta.img",
        ):
            (self.images / name).touch()
        for name in ("boot.img", "initramfs.gz"):
            (self.media / name).touch()
        self.frame.write_bytes(b"O" * 8192)
        self.path.write_bytes(b"C" * 4096)
        self.candidate = frame_plan.Candidate(
            SOURCE,
            frame_wire.Expected(
                4096,
                sha(self.path.read_bytes()),
                bytes.fromhex(verity_digest(self.path)),
            ),
        )
        self.state = StateSpec(
            bytes(range(16)).hex(), verity_digest(self.frame), 106 << 30
        )
        (self.media / "state.spec").write_bytes(self.state.encode())
        self.geometry = self.images / "geometry.txt"
        self.pair = self.enterContext(patch.object(measure, "paired_references"))
        self.set_geometry(65536)
        self.init.write_bytes(synthetic_init())
        self.pin = sha(self.init.read_bytes()).hex()
        # Replace only the release pin set. kernel_inputs still verifies all files.
        components = []
        for component in pack.KERNEL_PIN.files:
            data = component.canonical_name.encode()[: component.max_bytes]
            (self.board / component.canonical_name).write_bytes(data)
            components.append(
                replace(component, sha256=sha(data).hex(), expected_size=len(data))
            )
        self.enterContext(
            patch.object(
                pack, "KERNEL_PIN", replace(pack.KERNEL_PIN, files=tuple(components))
            )
        )
        self.elf = self.enterContext(patch.object(pack, "verify_static_aarch64_elf"))

    def set_geometry(self, size: int) -> None:
        geometry = GEOMETRY.replace(b"16 boot", f"{size // 512} boot".encode())
        self.geometry.write_bytes(geometry)
        self.pair.return_value = (
            geometry,
            size.to_bytes(8, "little") + REFS[8:],
            self.state,
        )
        self.pins = frame_plan.Predecessor(
            sha(geometry).hex(),
            sha(b"capture").hex(),
            sha(self.state.encode()).hex(),
            sha(b"acknowledged plan").hex(),
            sha(self.frame.read_bytes()).hex(),
            LINKS,
            False,
        )
        self.reviewed = frame_plan.prepare(
            self.path,
            self.candidate,
            images=self.images,
            media=self.media,
            frame=self.frame,
            pins=self.pins,
        )

    def assemble(self) -> host.Identity:
        return host.assemble(
            self.path,
            self.candidate,
            reviewed=self.reviewed,
            images=self.images,
            media=self.media,
            frame=self.frame,
            pins=self.pins,
            init=self.init,
            init_sha256=self.pin,
            board=self.board,
            output=self.out,
        )

    def verify(self, approved: host.Identity) -> host.Verified:
        return host.verify(
            self.out,
            approved=approved,
            reviewed=self.reviewed,
            init=self.init,
            board=self.board,
            geometry=self.geometry,
        )

    def test_reopen(self) -> None:
        identity = self.assemble()
        self.elf.assert_called_with("exec_4m", synthetic_init())
        self.assertEqual(
            identity.boot_sha256, sha((self.out / "boot.img").read_bytes()).hex()
        )
        raw = gzip.decompress((self.out / "initramfs.gz").read_bytes())
        self.assertEqual(identity.archive_sha256, sha(raw).hex())
        self.assertTrue(b"install.plan\0" not in raw)
        self.assertTrue(b"install.key\0" not in raw)
        self.assertTrue(synthetic_init() in raw)
        verified = self.verify(identity)
        self.assertTrue(verified.key == (self.out / "records/frame.key").read_bytes())
        self.assertTrue(self.verify(identity).key == verified.key)
        verified.unchanged()
        with self.assertRaises(FileExistsError):
            self.assemble()
        (self.out / "boot.img").chmod(0o600)
        with self.assertRaises(ValueError):
            verified.unchanged()
        with self.assertRaises(ValueError):
            self.verify(identity)

    def test_binary_role_and_approval(self) -> None:
        for data in (
            synthetic_init() + b"changed",
            b"FRICO_GUARDED_INSTALL_V2",
            b"FRICO_FRAME_FIXTURE_V1",
            synthetic_init() + b"FRICO_FRAME_FIXTURE_V1",
            synthetic_init() + b"FRICO_GUARDED_INSTALL_V2",
        ):
            self.init.write_bytes(data)
            self.pin = sha(
                synthetic_init() if data.endswith(b"changed") else data
            ).hex()
            with self.assertRaises(ValueError):
                self.assemble()
        self.elf.assert_not_called()
        self.init.write_bytes(b"invalid ELF FRICO_FRAME_RECEIVE_V1")
        self.pin = sha(self.init.read_bytes()).hex()
        self.elf.side_effect = ValueError("invalid executable")
        with self.assertRaisesRegex(ValueError, "invalid executable"):
            self.assemble()
        self.assertFalse(self.out.exists())

    def test_mixed_inputs(self) -> None:
        self.reviewed = self.reviewed[:-1]
        with self.assertRaises(ValueError):
            self.assemble()
        self.set_geometry(65536)
        self.candidate = replace(self.candidate, provenance=sha(b"other"))
        with self.assertRaises(ValueError):
            self.assemble()
        self.assertFalse(list(self.out.parent.iterdir()))

    def test_wrong_board_and_fit(self) -> None:
        self.set_geometry(8192)
        with self.assertRaisesRegex(ValueError, "boot limit"):
            self.assemble()
        self.set_geometry(65536)
        kernel = self.board / "Image.gz"
        kernel.write_bytes(bytes(kernel.stat().st_size))
        with self.assertRaisesRegex(ValueError, "kernel release mismatch"):
            self.assemble()
        self.assertFalse(list(self.out.parent.iterdir()))

    def test_packing_failure(self) -> None:
        def fail(stage: Path, *args: bytes) -> None:
            self.assertTrue((stage / "records/claimed").is_file())
            (stage / "boot.img").write_bytes(b"partial")
            raise OSError("wrapper failed")

        with patch.object(pack, "wrap_boot", fail), self.assertRaises(OSError):
            self.assemble()
        self.assertFalse(list(self.out.parent.iterdir()))

    def test_no_extra_archive_members(self) -> None:
        base = pack.entries(None, [])
        for extra in ("install.key", "install.plan", "state", "init"):
            with (
                patch.object(
                    pack,
                    "entries",
                    return_value=[*base, CpioEntry(extra, stat.S_IFREG | 0o400)],
                ),
                self.assertRaises(ValueError),
            ):
                self.assemble()
        self.assertFalse(list(self.out.parent.iterdir()))

    def test_drift_while_packing(self) -> None:
        wrap = pack.wrap_boot

        def change(stage: Path, *args: bytes) -> None:
            wrap(stage, *args)
            self.path.write_bytes(b"different")

        with patch.object(pack, "wrap_boot", change), self.assertRaises(ValueError):
            self.assemble()
        self.assertFalse(list(self.out.parent.iterdir()))

    def test_mixed_packages(self) -> None:
        first = self.assemble()
        original = self.out
        self.out = self.out.with_name("second")
        second = self.assemble()
        with self.assertRaises(ValueError):
            self.verify(first)
        with self.assertRaises(ValueError):
            self.verify(replace(second, boot_sha256=first.boot_sha256))
        for path in ("boot.img", "initramfs.gz", "records/frame.key"):
            member = self.out / path
            original_data = member.read_bytes()
            member.chmod(0o600)
            member.write_bytes((original / path).read_bytes())
            member.chmod(0o400)
            with self.assertRaises(ValueError):
                self.verify(second)
            member.chmod(0o600)
            member.write_bytes(original_data)
            member.chmod(0o400)
        self.verify(second)

    def test_host_members(self) -> None:
        approved = self.assemble()
        extra = self.out / "install.key"
        extra.touch()
        with self.assertRaises(ValueError):
            self.verify(approved)
        extra.unlink()
        key = self.out / "records/frame.key"
        other = self.out.parent / "alias"
        os.link(key, other)
        with self.assertRaises(ValueError):
            self.verify(approved)
        key.unlink()
        key.symlink_to(other)
        with self.assertRaises((ValueError, OSError)):
            self.verify(approved)

    def test_preflight_requires_external_inputs(self) -> None:
        identity = self.assemble()
        reviewed = self.reviewed
        for wrong in (b"FRICOI02" + reviewed[8:], reviewed[:-1] + b"x"):
            self.reviewed = wrong
            with self.assertRaises(ValueError):
                self.verify(identity)
        self.reviewed = reviewed
        with self.assertRaises(ValueError):
            self.verify(replace(identity, init_sha256=sha(b"other").hex()))
        self.geometry.write_bytes(GEOMETRY)
        with self.assertRaises(ValueError):
            self.verify(identity)

    def test_publication_reopens_destination(self) -> None:
        publish = host.preserve._publish

        def change(stage: Path, dest: Path) -> None:
            publish(stage, dest)
            if dest == self.out:
                (dest / "records/frame.trust").chmod(0o600)

        with (
            patch.object(host.preserve, "_publish", change),
            self.assertRaisesRegex(ValueError, "member attributes"),
        ):
            self.assemble()
        self.assertTrue(self.out.is_dir())
        with self.assertRaises(FileExistsError):
            self.assemble()

    def test_wrapper_substitution(self) -> None:
        wrap = pack.wrap_boot

        def substitute(stage: Path, *args: bytes) -> None:
            wrap(stage, *args)
            with (stage / "boot.img").open("r+b") as f:
                f.seek(64)
                f.write(b"wrong command")

        with patch.object(pack, "wrap_boot", substitute), self.assertRaises(ValueError):
            self.assemble()
        self.assertFalse(list(self.out.parent.iterdir()))
