# SPDX-License-Identifier: MIT
"""Exercise bootstrap admission and decoding without running a guest or filesystem tool."""

from argparse import Namespace
from collections.abc import Iterator
from contextlib import contextmanager
import gzip
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import tarfile
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from frico_vm import guest_compose as compose
from test_guest_compose import raw_header

PACKAGE_FILES = {
    "busybox": ("usr/bin/busybox",),
    "glibc": ("usr/lib/ld-linux-aarch64.so.1", "usr/lib/libc.so.6"),
    "attr": ("usr/bin/getfattr", "usr/lib/libattr.so.1", "usr/lib/libattr.so.1.1.2502"),
}
NONCE = "a" * 32


class BootstrapTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.inputs = self.root / "private-inputs"
        self.inputs.mkdir()
        self.bundle = self.root / "bundle"
        (self.bundle / "board").mkdir(parents=True)
        self.disk = self.root / "system.ext4"
        self.disk.write_bytes(raw_header())
        self.disk_pin = sha256(self.disk.read_bytes()).hexdigest()
        self.manifest = self.root / "attr.json"
        self.image = b"synthetic decompressed kernel"
        self.sources = {"kernel": self.bundle / "board/Image.gz"}
        self.sources["kernel"].write_bytes(gzip.compress(self.image, mtime=0))
        self.kernel = Namespace(
            decompressed_size=len(self.image),
            decompressed_sha256=sha256(self.image).hexdigest(),
        )
        self.pin_source("kernel")
        self.package_pins = {}
        for name, files in PACKAGE_FILES.items():
            source = self.sources[name] = self.inputs / f"{name}.pkg.tar"
            with tarfile.open(source, "w") as archive:
                for filename in (*files, "usr/bin/unused"):
                    member = tarfile.TarInfo(filename)
                    if filename == "usr/lib/libattr.so.1":
                        member.type = tarfile.SYMTYPE
                        member.linkname = "libattr.so.1.1.2502"
                        archive.addfile(member)
                    else:
                        payload = self.member_bytes(filename)
                        member.size = len(payload)
                        archive.addfile(member, io.BytesIO(payload))
            self.package_pins[name] = Namespace(
                filename=source.name, name=name, repo="foss"
            )
            self.pin_source(name)

    @staticmethod
    def member_bytes(name: str) -> bytes:
        return f"synthetic member payload: {name}".encode()

    def pin_source(self, name: str) -> None:
        pin = self.kernel if name == "kernel" else self.package_pins[name]
        data = self.sources[name].read_bytes()
        pin.size = len(data)
        pin.sha256 = sha256(data).hexdigest()

    def run_bootstrap(self) -> dict[str, object]:
        self.manifest.write_text(
            json.dumps({"packages": [vars(self.package_pins["attr"])]})
        )
        args = Namespace(
            system=self.disk,
            system_sha256=self.disk_pin,
            work_dir=self.root,
            bundle_dir=self.bundle,
            bundle_manifest_sha256="0" * 64,
            inputs_dir=self.inputs,
            timeout=5,
            metadata_fixture=False,
        )
        self.initramfs = b""

        def run_tool(
            command: list[str], *, fd: int, cwd: Path, timeout: float
        ) -> tuple[int, None, bytes]:
            if command[0] == "e2fsck-fixture":
                return 0, None, b""
            self.assertEqual(command[0], "qemu-fixture")
            image = Path(command[command.index("-kernel") + 1])
            initrd = Path(command[command.index("-initrd") + 1])
            self.assertEqual(image.read_bytes(), self.image)
            self.initramfs = gzip.decompress(initrd.read_bytes())
            self.assertEqual(set(cwd.iterdir()), {image, initrd})
            console = (
                f"FRICO_COMPOSE {NONCE} pass 0 1 0\n"
                f"FRICO_COMPOSE {NONCE} shutdown\n"
                "reboot: Power down\n"
            )
            return 0, None, console.encode()

        tools = {"e2fsck": "e2fsck-fixture", "qemu-system-aarch64": "qemu-fixture"}
        with (
            patch.object(compose, "ATTR_MANIFEST", self.manifest),
            patch.object(compose, "load_manifest") as manifest,
            patch.object(
                compose, "checked_bundle", return_value=([], b"synthetic index", 0, 0)
            ),
            patch.object(compose.secrets, "token_hex", return_value=NONCE),
            patch.object(compose.shutil, "which", side_effect=tools.get),
            patch.object(compose, "run_bounded", side_effect=run_tool) as tool,
        ):
            manifest.return_value.select_kernel.return_value = self.kernel
            manifest.return_value.packages = [
                self.package_pins[name] for name in ("busybox", "glibc")
            ]
            result = compose.run(args)
            manifest.return_value.select_kernel.assert_called_once_with(
                "phoenix-7.2-15"
            )
        self.assertTrue(result["system_byte_identical"])
        self.assertEqual(list(self.root.glob("frico-compose-*")), [])
        self.assertEqual(tool.call_count, 2 if result["qemu_started"] else 1)
        return result

    def assert_refused(self, reason: str) -> None:
        report = self.run_bootstrap()
        self.assertEqual(report["error"], reason)
        self.assertFalse(report["qemu_started"])
        self.assertNotIn(str(self.root), json.dumps(report))

    def assert_contents(self) -> None:
        self.assertTrue(self.initramfs)
        for files in PACKAGE_FILES.values():
            for name in files:
                self.assertIn(name.encode() + b"\0", self.initramfs)
                if name == "usr/lib/libattr.so.1":
                    self.assertIn(b"libattr.so.1.1.2502", self.initramfs)
                else:
                    self.assertIn(self.member_bytes(name), self.initramfs)
        self.assertNotIn(b"usr/bin/unused", self.initramfs)
        self.assertIn(b"synthetic index", self.initramfs)

    def test_reads_pinned_inputs_from_existing_search_locations(self) -> None:
        fallback = self.inputs / "holo"
        fallback.mkdir()
        self.sources["busybox"].rename(fallback / self.sources["busybox"].name)
        self.assertTrue(self.run_bootstrap()["passed"])
        self.assert_contents()

    def test_decoders_use_admitted_bytes_after_paths_are_replaced(self) -> None:
        verify = compose.verified_package_path
        sources = {path.name: path for path in self.sources.values()}
        admitted_names = []

        @contextmanager
        def replacing(
            candidate: Path,
            size: int,
            digest: str,
            *,
            follow_symlinks: bool,
            directory: Path,
        ) -> Iterator[Path]:
            with verify(
                candidate,
                size,
                digest,
                follow_symlinks=follow_symlinks,
                directory=directory,
            ) as admitted:
                original = sources[candidate.name]
                self.assertNotEqual(admitted, candidate)
                self.assertNotEqual(candidate, original)
                original.rename(original.with_suffix(".old"))
                original.write_bytes(b"replaced original")
                candidate.write_bytes(b"replaced candidate")
                admitted_names.append(admitted.name)
                yield admitted

        with patch.object(compose, "verified_package_path", replacing):
            self.assertTrue(self.run_bootstrap()["passed"])
        self.assertEqual(admitted_names, list(sources))
        self.assert_contents()

    def test_wrong_digests_and_lengths_fail_before_decoding_the_input(self) -> None:
        for name, source in self.sources.items():
            original = source.read_bytes()
            reason = "kernel_pin" if name == "kernel" else f"bootstrap_pin_{name}"
            for content, error in (
                (bytes([original[0] ^ 1]) + original[1:], reason),
                (original[:-1], reason),
                (original + b"x", "input_limit"),
            ):
                with self.subTest(name=name, error=error, size=len(content)):
                    source.write_bytes(content)
                    self.assert_refused(error)
            source.write_bytes(original)

    def test_leaf_and_ancestor_aliases_are_rejected(self) -> None:
        for name in ("kernel", "busybox"):
            source = self.sources[name]
            target = source.rename(source.with_suffix(".regular"))
            source.symlink_to(target.name)
            with self.subTest(name=name, alias="leaf"):
                self.assert_refused("invalid_member")
            source.unlink()
            target.rename(source)

        alias = self.root / "alias"
        alias.symlink_to(self.inputs, target_is_directory=True)
        with patch.object(self, "inputs", alias):
            self.assert_refused("bootstrap_failed")
        board = self.bundle / "board"
        moved = board.rename(self.bundle / "real-board")
        board.symlink_to(moved.name, target_is_directory=True)
        self.assert_refused("bootstrap_failed")

    def test_missing_pair_refuses_even_correct_pins(self) -> None:
        with patch.dict(
            os.environ, {"FRICO_RS_BIN": str(self.root / "missing/frico-rs")}
        ):
            self.assert_refused("kernel_pin")

    def test_pin_syntax_stays_strict(self) -> None:
        self.package_pins["attr"].sha256 += " "
        self.assert_refused("bootstrap_pin_attr")

    def test_independent_image_pin_and_decode_errors(self) -> None:
        original_pin = self.kernel.decompressed_sha256
        self.kernel.decompressed_sha256 = "0" * 64
        self.assert_refused("kernel_pin")
        self.kernel.decompressed_sha256 = original_pin

        for name in ("busybox", "kernel"):
            with self.subTest(name=name):
                self.sources[name].write_bytes(b"malformed private fixture bytes")
                self.pin_source(name)
                self.assert_refused("bootstrap_failed")
