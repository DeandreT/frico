# SPDX-License-Identifier: MIT
"""Offline admission integrity tests for paired Rust package, manifest, ext4, and ELF checks."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
from dataclasses import dataclass, replace
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import struct
import tempfile
from types import SimpleNamespace
from typing import BinaryIO
import unittest
from unittest import mock

from frico_vm import ext4_root, guest_xr, initramfs, runner
from frico_vm import manifest as vm_manifest
from frico_vm._native_boot_inputs import (
    _import_frico_system_ext4,
    _validate_native_ext4_regular_file,
    _verify_file_digest,
)
from frico_vm._runner_qemu import (
    EXT4_SUPERBLOCK_MAGIC,
    EXT4_SUPERBLOCK_MAGIC_OFFSET,
    MAX_EXT4_IMAGE_BYTES,
    RunnerError,
    validate_ext4_image_file,
)
from frico_vm.cli import main as cli_main
from frico_vm.manifest import (
    DEFAULT_MANIFEST_PATH,
    ELF_CLASS_64,
    ELF_DATA_LSB,
    ELF_MACHINE_AARCH64,
    ELF_MAGIC,
    ManifestError,
    _read_aarch64_elf_file,
    load_manifest,
    validate_aarch64_elf_file,
)
from frico_vm.native_boot import (
    MAX_MANIFEST_JSON_BYTES,
    MAX_NATIVE_EXT4_BYTES,
    NativeBootError,
    _read_bundled_ext4_manifest,
)


def _make_elf(
    *,
    machine: int = ELF_MACHINE_AARCH64,
    elf_class: int = ELF_CLASS_64,
    endian: int = ELF_DATA_LSB,
    tail: bytes = b"",
    phoff: int = 0,
    phentsize: int = 0,
    phnum: int = 0,
) -> bytes:
    buf = bytearray(64)
    buf[0:4] = ELF_MAGIC
    buf[4] = elf_class
    buf[5] = endian
    buf[6] = 1
    struct.pack_into("<HHI", buf, 16, 3, machine, 1)
    struct.pack_into("<Q", buf, 32, phoff)
    struct.pack_into("<H", buf, 52, 64)
    struct.pack_into("<HH", buf, 54, phentsize, phnum)
    return bytes(buf) + tail


def _make_ext4_bytes(size: int = 4096, *, valid_magic: bool = True) -> bytes:
    buf = bytearray(size)
    if valid_magic and size >= EXT4_SUPERBLOCK_MAGIC_OFFSET + 2:
        buf[EXT4_SUPERBLOCK_MAGIC_OFFSET : EXT4_SUPERBLOCK_MAGIC_OFFSET + 2] = (
            EXT4_SUPERBLOCK_MAGIC
        )
    return bytes(buf)


def _make_outdated_engine(root: Path, *, exit_zero: bool = False) -> Path:
    """Create a real ELF executable named frico-rs that speaks no paired Frico protocol."""
    bin_dir = root / ("outdated-ok" if exit_zero else "outdated-fail")
    bin_dir.mkdir(mode=0o700, exist_ok=True)
    source = Path("/usr/bin/true" if exit_zero else "/usr/bin/false")
    target = bin_dir / "frico-rs"
    shutil.copyfile(source, target)
    target.chmod(0o700)
    return target


def _make_arm64_kernel(size: int = 128) -> bytes:
    buf = bytearray(size)
    struct.pack_into("<Q", buf, 16, size)
    struct.pack_into("<Q", buf, 24, 1 << 1)  # LE + 4K
    buf[56:60] = b"ARM\x64"
    return bytes(buf)


@dataclass(frozen=True)
class _FakePkg:
    name: str
    version: str
    repo: str
    filename: str
    size: int
    sha256: str


@dataclass(frozen=True)
class _FakeSel:
    pkgname: str
    filename: str
    sha256: str


class VmAdmissionIntegrityTests(unittest.TestCase):
    def setUp(self) -> None:
        # Mirror standalone PYTHONPATH=vm:vm/tests invocation by letting production
        # sibling loaders register system/src and src before test-only spy imports.
        _import_frico_system_ext4()
        vm_manifest._import_elf_session()
        temporary = tempfile.TemporaryDirectory(prefix="frico-vm-admit-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.root.chmod(0o700)
        self.missing_engine = str(self.root / "absent" / "frico-rs")
        self.outdated_fail = str(_make_outdated_engine(self.root, exit_zero=False))
        self.outdated_zero = str(_make_outdated_engine(self.root, exit_zero=True))

    def test_verify_steamframe_joint_inputs_uses_paired_rust_digests_and_order(
        self,
    ) -> None:
        inputs = self.root / "joint-inputs"
        inputs.mkdir(mode=0o700)

        kern_bytes = _make_arm64_kernel(256)
        (inputs / "test-Image").write_bytes(kern_bytes)
        busy_bytes = b"busybox-fixture"
        glibc_bytes = b"glibc-fixture"
        xr_loader_bytes = b"xr-loader-fixture"
        (inputs / "busybox.pkg").write_bytes(busy_bytes)
        (inputs / "glibc.pkg").write_bytes(glibc_bytes)
        (inputs / "openxr.pkg").write_bytes(xr_loader_bytes)

        base = load_manifest(DEFAULT_MANIFEST_PATH)
        assert base.xr_profile is not None
        kern_spec = replace(
            base.kernel,
            filename="test-Image",
            size=len(kern_bytes),
            sha256=hashlib.sha256(kern_bytes).hexdigest(),
            compressed=None,
            decompressed_size=None,
            decompressed_sha256=None,
        )
        busy_spec = replace(
            next(p for p in base.packages if p.name == "busybox"),
            filename="busybox.pkg",
            size=len(busy_bytes),
            sha256=hashlib.sha256(busy_bytes).hexdigest(),
        )
        glibc_spec = replace(
            next(p for p in base.packages if p.name == "glibc"),
            filename="glibc.pkg",
            size=len(glibc_bytes),
            sha256=hashlib.sha256(glibc_bytes).hexdigest(),
        )
        xr_spec = replace(
            base.xr_profile.packages[0],
            filename="openxr.pkg",
            size=len(xr_loader_bytes),
            sha256=hashlib.sha256(xr_loader_bytes).hexdigest(),
        )
        manifest = replace(
            base,
            kernel=kern_spec,
            alternate_kernels={
                "phoenix-7.2-15": replace(kern_spec, id="phoenix-7.2-15")
            },
            packages=(busy_spec, glibc_spec),
            xr_profile=replace(base.xr_profile, packages=(xr_spec,)),
        )

        # 19 synthetic Steam Frame systemd packages (include one symlink alias)
        sf_pkgs: list[_FakePkg] = []
        for idx in range(19):
            payload = f"sf-pkg-{idx}".encode("ascii")
            fname = f"sf-{idx:02d}.pkg.tar.zst"
            if idx == 0:
                backing = inputs / "sf-00-backing.bin"
                backing.write_bytes(payload)
                (inputs / fname).symlink_to(backing.name)
            else:
                (inputs / fname).write_bytes(payload)
            sf_pkgs.append(
                _FakePkg(
                    name=f"sf-{idx:02d}",
                    version="257.7-1",
                    repo="deckard",
                    filename=fname,
                    size=len(payload),
                    sha256=hashlib.sha256(payload).hexdigest(),
                )
            )
        fake_sf_mod = SimpleNamespace(
            load_systemd_manifest=lambda: SimpleNamespace(packages=tuple(sf_pkgs))
        )

        # Curated PICO 4 SHA256SUMS + 12 curated target packages
        sums_bytes = b"0" * 64 + b"  target-00.pkg.tar.zst\n"
        (inputs / "SHA256SUMS").write_bytes(sums_bytes)
        target_sels: list[_FakeSel] = []
        for idx in range(12):
            payload = f"target-pkg-{idx}".encode("ascii")
            fname = f"target-{idx:02d}.pkg.tar.zst"
            (inputs / fname).write_bytes(payload)
            target_sels.append(
                _FakeSel(
                    pkgname=f"target-{idx:02d}",
                    filename=fname,
                    sha256=hashlib.sha256(payload).hexdigest(),
                )
            )
        fake_target = SimpleNamespace(
            UPSTREAM_PIN={"sha256sums_sha256": hashlib.sha256(sums_bytes).hexdigest()},
            resolve_package_selection=lambda profile="default": tuple(target_sels),
        )

        # Optional Vulkan ICD loader delta
        vk_bytes = b"vulkan-icd-loader-fixture"
        vk_name = "vulkan-icd-loader-1.4.328-1-aarch64.pkg.tar.zst"
        (inputs / vk_name).write_bytes(vk_bytes)
        fake_xr_diag = SimpleNamespace(
            VULKAN_ICD_LOADER_DELTA_PIN={
                "name": "vulkan-icd-loader",
                "version": "1.4.328-1",
                "repo": "extra",
                "filename": vk_name,
                "size": len(vk_bytes),
                "sha256": hashlib.sha256(vk_bytes).hexdigest(),
            }
        )

        probe = self.root / "probe-arm64"
        mock_rt = self.root / "mock-arm64.so"
        driver_probe = self.root / "driver-arm64"
        probe.write_bytes(_make_elf(tail=b"probe"))
        mock_rt.write_bytes(_make_elf(tail=b"mock"))
        driver_probe.write_bytes(_make_elf(tail=b"driver"))

        fake_drv = SimpleNamespace(
            verify_package_inputs=lambda _m, _d: {
                "passed": True,
                "errors": [],
                "verified": [],
            }
        )

        with (
            mock.patch.object(
                ext4_root, "_import_frico_steamframe", return_value=fake_sf_mod
            ),
            mock.patch.object(
                ext4_root,
                "_import_frico_target",
                return_value=(fake_target, None, None),
            ),
            mock.patch.object(
                ext4_root, "_import_frico_xr_monado_diag", return_value=fake_xr_diag
            ),
            mock.patch.object(
                ext4_root, "_import_frico_xr_driver_smoke", return_value=fake_drv
            ),
            mock.patch.object(
                ext4_root,
                "_load_composed_driver_manifest",
                return_value=(None, None, None),
            ),
            mock.patch.object(
                vm_manifest,
                "sha256_file",
                side_effect=AssertionError("pure-Python hash used"),
            ),
        ):
            ok_rep = ext4_root.verify_steamframe_joint_inputs(
                manifest,
                inputs,
                enable_xr=True,
                xr_probe_bin=probe,
                xr_mock_runtime=mock_rt,
                xr_driver_probe_bin=driver_probe,
            )
            self.assertTrue(ok_rep.passed, ok_rep.errors)
            roles = [item.role for item in ok_rep.verified_inputs]
            self.assertEqual(roles.count("steamframe_package"), 19)
            self.assertEqual(roles.count("target_sha256sums"), 1)
            self.assertEqual(roles.count("pico4_target_package"), 12)
            self.assertEqual(roles.count("xr_vulkan_delta_package"), 1)
            self.assertEqual(roles.count("xr_driver_probe_bin"), 1)

            # Mutate one item in each of the 4 groups and check exact ordered diagnostics
            (inputs / "sf-01.pkg.tar.zst").write_bytes(b"wrong-sf-size")
            (inputs / "SHA256SUMS").write_bytes(b"bad-sums")
            (inputs / "target-03.pkg.tar.zst").write_bytes(b"wrong-target")
            (inputs / vk_name).write_bytes(b"wrong-vk")
            bad_rep = ext4_root.verify_steamframe_joint_inputs(
                manifest,
                inputs,
                enable_xr=True,
                xr_probe_bin=probe,
                xr_mock_runtime=mock_rt,
                xr_driver_probe_bin=driver_probe,
            )
            self.assertFalse(bad_rep.passed)
            self.assertEqual(len(bad_rep.errors), 6)
            self.assertIn(
                "Steam Frame package size mismatch for sf-01.pkg.tar.zst",
                bad_rep.errors[0],
            )
            self.assertIn(
                "Steam Frame package SHA-256 mismatch for sf-01.pkg.tar.zst",
                bad_rep.errors[1],
            )
            self.assertIn("Target SHA256SUMS digest mismatch", bad_rep.errors[2])
            self.assertIn(
                "Target package SHA-256 mismatch for target-03.pkg.tar.zst",
                bad_rep.errors[3],
            )
            self.assertIn("Vulkan ICD loader package size mismatch", bad_rep.errors[4])
            self.assertIn(
                "Vulkan ICD loader package SHA-256 mismatch", bad_rep.errors[5]
            )

            # Restore inputs and verify missing + outdated engine fail closed
            (inputs / "sf-01.pkg.tar.zst").write_bytes(b"sf-pkg-1")
            (inputs / "SHA256SUMS").write_bytes(sums_bytes)
            (inputs / "target-03.pkg.tar.zst").write_bytes(b"target-pkg-3")
            (inputs / vk_name).write_bytes(vk_bytes)
            for engine in (self.missing_engine, self.outdated_fail, self.outdated_zero):
                with (
                    self.subTest(engine=engine),
                    mock.patch.dict(os.environ, {"FRICO_RS_BIN": engine}),
                ):
                    refused = ext4_root.verify_steamframe_joint_inputs(
                        manifest,
                        inputs,
                        enable_xr=True,
                        xr_probe_bin=probe,
                        xr_mock_runtime=mock_rt,
                        xr_driver_probe_bin=driver_probe,
                    )
                    self.assertFalse(refused.passed)
                    self.assertTrue(
                        any(
                            "engine" in err.lower() or "inspector" in err.lower()
                            for err in refused.errors
                        ),
                        refused.errors,
                    )

    def test_verify_file_digest_paired_rust_symlinks_and_engine_refusals(self) -> None:
        real_pkg = self.root / "busybox-real.pkg"
        payload = b"busybox-payload"
        real_pkg.write_bytes(payload)
        link_pkg = self.root / "busybox-link.pkg"
        link_pkg.symlink_to(real_pkg.name)
        digest = hashlib.sha256(payload).hexdigest()

        with mock.patch.object(
            vm_manifest,
            "sha256_file",
            side_effect=AssertionError("pure-Python hash used"),
        ):
            self.assertEqual(
                _verify_file_digest(real_pkg, len(payload), digest),
                (True, "ok", len(payload), digest),
            )
            self.assertEqual(
                _verify_file_digest(link_pkg, len(payload), digest),
                (True, "ok", len(payload), digest),
            )
            ok_sz, msg_sz, actual_sz, actual_sha = _verify_file_digest(
                real_pkg, len(payload) + 1, digest
            )
            self.assertFalse(ok_sz)
            self.assertIn("size mismatch", msg_sz)
            self.assertEqual((actual_sz, actual_sha), (len(payload), digest))

            ok_sha, msg_sha, _, _ = _verify_file_digest(
                real_pkg, len(payload), "0" * 64
            )
            self.assertFalse(ok_sha)
            self.assertIn("SHA-256 mismatch", msg_sha)

            ok_dir, msg_dir, sz_dir, sha_dir = _verify_file_digest(
                self.root, 0, "0" * 64
            )
            self.assertFalse(ok_dir)
            self.assertEqual((sz_dir, sha_dir), (0, ""))
            self.assertTrue(msg_dir)

            for engine in (self.missing_engine, self.outdated_fail, self.outdated_zero):
                with (
                    self.subTest(engine=engine),
                    mock.patch.dict(os.environ, {"FRICO_RS_BIN": engine}),
                ):
                    ok_eng, msg_eng, sz_eng, sha_eng = _verify_file_digest(
                        real_pkg, len(payload), digest
                    )
                    self.assertFalse(ok_eng)
                    self.assertEqual((sz_eng, sha_eng), (0, ""))
                    self.assertIn("engine", msg_eng.lower())

    def test_read_bundled_ext4_manifest_uses_check_manifest_pin_bounds_and_refusals(
        self,
    ) -> None:
        from frico_system import native_boundary

        small = self.root / "small.manifest.json"
        small_bytes = b'{"entries":[],"image":{}}'
        small.write_bytes(small_bytes)
        small_expected = {
            "manifest_size_bytes": len(small_bytes),
            "manifest_sha256": hashlib.sha256(small_bytes).hexdigest(),
        }
        with mock.patch.object(
            native_boundary,
            "check_manifest_pin",
            wraps=native_boundary.check_manifest_pin,
        ) as pin_spy:
            parsed = _read_bundled_ext4_manifest(small, small_expected)
        self.assertEqual(parsed, {"entries": [], "image": {}})
        pin_spy.assert_called_once_with(
            small_bytes, small_expected["manifest_sha256"], allow_large=True
        )

        # > 8 MiB and <= 16 MiB must pass via allow_large=True (matching frico_native's 16 MiB cap)
        large = self.root / "large.manifest.json"
        large_bytes = small_bytes.ljust(8 * 1024 * 1024 + 64, b" ")
        large.write_bytes(large_bytes)
        large_expected = {
            "manifest_size_bytes": len(large_bytes),
            "manifest_sha256": hashlib.sha256(large_bytes).hexdigest(),
        }
        self.assertEqual(
            _read_bundled_ext4_manifest(large, large_expected),
            {"entries": [], "image": {}},
        )

        # Symlink refused
        sym = self.root / "sym.manifest.json"
        sym.symlink_to(small.name)
        with self.assertRaisesRegex(NativeBootError, "must be a regular file"):
            _read_bundled_ext4_manifest(sym, small_expected)

        # Same-size mutation and growth both refused
        flipped = self.root / "flipped.manifest.json"
        flipped.write_bytes(b'{"entries":[ ],"image":{}}')
        with self.assertRaisesRegex(
            NativeBootError, "changed after native bundle verification"
        ):
            _read_bundled_ext4_manifest(
                flipped,
                {
                    "manifest_size_bytes": len(flipped.read_bytes()),
                    "manifest_sha256": small_expected["manifest_sha256"],
                },
            )
        with self.assertRaisesRegex(
            NativeBootError, "changed after native bundle verification"
        ):
            _read_bundled_ext4_manifest(flipped, small_expected)

        # Non-canonical or bool pin rejected without crashing
        for bad_expected in (
            {
                "manifest_size_bytes": True,
                "manifest_sha256": small_expected["manifest_sha256"],
            },
            {
                "manifest_size_bytes": len(small_bytes),
                "manifest_sha256": small_expected["manifest_sha256"].upper(),
            },
            {"manifest_size_bytes": len(small_bytes), "manifest_sha256": None},
        ):
            with self.assertRaisesRegex(
                NativeBootError, "changed after native bundle verification"
            ):
                _read_bundled_ext4_manifest(small, bad_expected)

        # > 32 MiB caller limit rejected via sparse file without allocating 32 MiB
        oversize = self.root / "oversize.manifest.json"
        with oversize.open("wb") as fh:
            fh.truncate(MAX_MANIFEST_JSON_BYTES + 1)
        with self.assertRaisesRegex(NativeBootError, "exceeds size limit"):
            _read_bundled_ext4_manifest(oversize, small_expected)

        # > 16 MiB and <= 32 MiB with fabricated matching expected_size fails closed under the 16 MiB Rust cap
        over_wire = self.root / "over-wire.manifest.json"
        over_wire_bytes = small_bytes.ljust(16 * 1024 * 1024 + 1, b" ")
        over_wire.write_bytes(over_wire_bytes)
        over_wire_expected = {
            "manifest_size_bytes": len(over_wire_bytes),
            "manifest_sha256": hashlib.sha256(over_wire_bytes).hexdigest(),
        }
        with self.assertRaisesRegex(NativeBootError, "unavailable or incompatible"):
            _read_bundled_ext4_manifest(over_wire, over_wire_expected)

        # Missing / outdated engine fails closed
        for engine in (self.missing_engine, self.outdated_fail, self.outdated_zero):
            with (
                self.subTest(engine=engine),
                mock.patch.dict(os.environ, {"FRICO_RS_BIN": engine}),
                self.assertRaisesRegex(NativeBootError, "unavailable or incompatible"),
            ):
                _read_bundled_ext4_manifest(small, small_expected)

    def test_ext4_validators_pin_inode_refuse_late_change_oversize_symlink_and_bad_engine(
        self,
    ) -> None:
        from frico_system import _ext4_input

        valid_bytes = _make_ext4_bytes(4096, valid_magic=True)
        expected_sha = hashlib.sha256(valid_bytes).hexdigest()
        img = self.root / "disk.ext4"
        img.write_bytes(valid_bytes)

        with mock.patch.object(
            vm_manifest,
            "sha256_file",
            side_effect=AssertionError("pure-Python hash used"),
        ):
            self.assertEqual(
                _validate_native_ext4_regular_file(img), (4096, expected_sha)
            )
            self.assertEqual(validate_ext4_image_file(img), (4096, expected_sha))
            self.assertEqual(
                guest_xr._unchanged_disk(img, (4096, expected_sha)), expected_sha
            )

        # Path safety, device, symlink, non-regular, short, bad magic, and caller-specific oversize caps
        sym = self.root / "disk-link.ext4"
        sym.symlink_to(img.name)
        short = self.root / "short.ext4"
        short.write_bytes(b"short")
        bad_magic = self.root / "plain.ext4"
        bad_magic.write_bytes(_make_ext4_bytes(4096, valid_magic=False))
        over_runner = self.root / "over-512m.ext4"
        with over_runner.open("wb") as fh:
            fh.seek(EXT4_SUPERBLOCK_MAGIC_OFFSET)
            fh.write(EXT4_SUPERBLOCK_MAGIC)
            fh.truncate(MAX_EXT4_IMAGE_BYTES + 4096)
        over_native = self.root / "over-1g.ext4"
        with over_native.open("wb") as fh:
            fh.seek(EXT4_SUPERBLOCK_MAGIC_OFFSET)
            fh.write(EXT4_SUPERBLOCK_MAGIC)
            fh.truncate(MAX_NATIVE_EXT4_BYTES + 4096)

        for bad_path, pattern in (
            (Path(str(img) + "\n"), "Unsafe characters"),
            (Path("/dev/null"), "Refusing"),
            (sym, "Refusing symlink"),
            (self.root, "non-regular"),
            (short, "outside permitted bounds"),
            (bad_magic, "missing 0xEF53"),
            (over_native, "outside permitted bounds"),
        ):
            with (
                self.subTest(fn="native", path=bad_path),
                self.assertRaisesRegex(NativeBootError, pattern),
            ):
                _validate_native_ext4_regular_file(bad_path)

        for bad_path, pattern in (
            (Path(str(img) + "\r"), "Unsafe characters"),
            (Path("/dev/null"), "Refusing device"),
            (sym, "Refusing symlink"),
            (self.root, "non-regular"),
            (short, "outside permitted bounds"),
            (bad_magic, "missing 0xEF53"),
            (over_runner, "outside permitted bounds"),
        ):
            with (
                self.subTest(fn="runner", path=bad_path),
                self.assertRaisesRegex(RunnerError, pattern),
            ):
                validate_ext4_image_file(bad_path)

        # Late replacement (os.replace) AND in-place mutation between open/magic and Rust hash must fail
        real_hash = _ext4_input.sha256_file_bounded
        replacement = self.root / "replacement.ext4"
        replacement.write_bytes(_make_ext4_bytes(4096, valid_magic=True))

        def swap_before_hash(
            path: Path, *, max_bytes: int | None = None, follow_symlinks: bool = False
        ) -> tuple[str, int]:
            os.replace(replacement, img)
            return real_hash(path, max_bytes=max_bytes, follow_symlinks=follow_symlinks)

        with (
            mock.patch.object(
                _ext4_input, "sha256_file_bounded", side_effect=swap_before_hash
            ),
            self.assertRaisesRegex(RunnerError, "changed while being verified"),
        ):
            validate_ext4_image_file(img)

        def mutate_in_place(
            path: Path, *, max_bytes: int | None = None, follow_symlinks: bool = False
        ) -> tuple[str, int]:
            with img.open("r+b") as fh:
                fh.seek(2048)
                fh.write(b"\x99")
            return real_hash(path, max_bytes=max_bytes, follow_symlinks=follow_symlinks)

        with (
            mock.patch.object(
                _ext4_input, "sha256_file_bounded", side_effect=mutate_in_place
            ),
            self.assertRaisesRegex(NativeBootError, "changed while being verified"),
        ):
            _validate_native_ext4_regular_file(img)

        # Missing & outdated engine fail closed on both ext4 validators
        img.write_bytes(valid_bytes)
        for engine in (self.missing_engine, self.outdated_fail, self.outdated_zero):
            with (
                self.subTest(engine=engine),
                mock.patch.dict(os.environ, {"FRICO_RS_BIN": engine}),
            ):
                with self.assertRaisesRegex(NativeBootError, "engine"):
                    _validate_native_ext4_regular_file(img)
                with self.assertRaisesRegex(RunnerError, "engine"):
                    validate_ext4_image_file(img)

    def test_runner_ext4_post_boot_readback_with_stubbed_qemu(self) -> None:
        base = load_manifest(DEFAULT_MANIFEST_PATH)
        kern_bytes = _make_arm64_kernel(256)
        kern = self.root / "Image"
        kern.write_bytes(kern_bytes)
        manifest = replace(
            base,
            kernel=replace(
                base.kernel,
                filename=kern.name,
                size=len(kern_bytes),
                sha256=hashlib.sha256(kern_bytes).hexdigest(),
                compressed=None,
                decompressed_size=None,
                decompressed_sha256=None,
            ),
        )
        disk = self.root / "root.ext4"
        disk.write_bytes(_make_ext4_bytes(4096, valid_magic=True))

        stub_ok = self.root / "qemu-stub-ok.sh"
        stub_ok.write_text(
            "#!/bin/sh\n"
            "printf 'FRICO_VM_HANDSHAKE_READY\\n'\n"
            "read -r _cmd nonce\n"
            "printf 'FRICO_VM_HANDSHAKE_PONG=%s\\nFRICO_VM_RESULT=PASS\\nreboot: Power down\\n' \"$nonce\"\n",
            encoding="ascii",
        )
        stub_ok.chmod(0o700)

        stub_mut = self.root / "qemu-stub-mut.sh"
        stub_mut.write_text(
            "#!/bin/sh\n"
            f"printf 'X' | dd of='{disk}' bs=1 seek=2048 count=1 conv=notrunc 2>/dev/null\n"
            "printf 'FRICO_VM_RESULT=PASS\\nreboot: Power down\\n'\n",
            encoding="ascii",
        )
        stub_mut.chmod(0o700)

        with mock.patch.object(
            vm_manifest,
            "sha256_file",
            side_effect=AssertionError("pure-Python hash used"),
        ):
            rep_ok = runner.run_qemu_boot_probe(
                manifest,
                kernel_path=kern,
                ext4_root_path=disk,
                qemu_bin=str(stub_ok),
                nonce="stub-1",
            )
        self.assertEqual(rep_ok.ext4_sha256_before, rep_ok.ext4_sha256_after)
        self.assertTrue(rep_ok.checks["ext4_image_unchanged"])
        self.assertTrue(rep_ok.checks["serial_handshake"])

        rep_mut = runner.run_qemu_boot_probe(
            manifest,
            kernel_path=kern,
            ext4_root_path=disk,
            qemu_bin=str(stub_mut),
            nonce="stub-2",
        )
        self.assertNotEqual(rep_mut.ext4_sha256_before, rep_mut.ext4_sha256_after)
        self.assertFalse(rep_mut.checks["ext4_image_unchanged"])

    def test_validate_aarch64_elf_file_paired_rust_single_open_caps_symlinks_and_errors(
        self,
    ) -> None:
        from frico import _elf_session

        good_bytes = _make_elf(tail=b"arm64-probe")
        good_sha = hashlib.sha256(good_bytes).hexdigest()
        good = self.root / "probe.elf"
        good.write_bytes(good_bytes)
        good_link = self.root / "probe-link.elf"
        good_link.symlink_to(good.name)

        with mock.patch.object(
            vm_manifest,
            "sha256_file",
            side_effect=AssertionError("pure-Python hash used"),
        ):
            self.assertEqual(
                validate_aarch64_elf_file(good, "probe"), (len(good_bytes), good_sha)
            )
            # Default preserves legacy follow_symlinks=True; explicit follow_symlinks=False refuses symlink
            self.assertEqual(
                validate_aarch64_elf_file(good_link, "probe"),
                (len(good_bytes), good_sha),
            )
            with self.assertRaisesRegex(ManifestError, "Refusing symlink"):
                validate_aarch64_elf_file(good_link, "probe", follow_symlinks=False)
            self.assertEqual(
                _read_aarch64_elf_file(good, "probe", max_bytes=1024),
                (len(good_bytes), good_sha, good_bytes),
            )

        # Malformed, truncated, foreign-arch, bad phdr table, non-regular, and oversize
        cases: list[tuple[str, bytes, str]] = [
            ("text.bin", b"not-an-elf", "not a valid ELF"),
            ("trunc.elf", _make_elf()[:40], "truncated ELF64 header"),
            ("x86.elf", _make_elf(machine=62), "expected AArch64"),
            ("elf32.elf", _make_elf(elf_class=1), "expected AArch64"),
            ("be.elf", _make_elf(endian=2), "expected AArch64"),
            (
                "bad-phdr.elf",
                _make_elf(phoff=64, phentsize=56, phnum=4),
                "out of bounds",
            ),
        ]
        for name, data, pattern in cases:
            path = self.root / name
            path.write_bytes(data)
            with (
                self.subTest(case=name),
                self.assertRaisesRegex(ManifestError, pattern),
            ):
                validate_aarch64_elf_file(path, "fixture")

        for non_reg in (self.root / "missing.elf", self.root, Path("/dev/null")):
            with self.assertRaisesRegex(ManifestError, "not a regular file"):
                validate_aarch64_elf_file(non_reg, "fixture")

        with self.assertRaisesRegex(ManifestError, "exceeds size limit"):
            validate_aarch64_elf_file(good, "fixture", max_bytes=len(good_bytes) - 1)

        # Late replacement AND in-place write between ELF inspection and Rust hash must fail
        real_inspect = _elf_session.inspect_steamframe
        replacement = self.root / "swap.elf"
        replacement.write_bytes(_make_elf(tail=b"swapped-out"))

        def swap_after_inspect(handle: BinaryIO) -> dict[str, object]:
            facts = real_inspect(handle)
            os.replace(replacement, good)
            return facts

        with (
            mock.patch.object(
                _elf_session, "inspect_steamframe", side_effect=swap_after_inspect
            ),
            self.assertRaisesRegex(ManifestError, "changed while being verified"),
        ):
            validate_aarch64_elf_file(good, "probe")

        good.write_bytes(good_bytes)

        def pwrite_after_inspect(handle: BinaryIO) -> dict[str, object]:
            facts = real_inspect(handle)
            with good.open("r+b") as fh:
                fh.seek(64)
                fh.write(b"X")
            return facts

        with (
            mock.patch.object(
                _elf_session, "inspect_steamframe", side_effect=pwrite_after_inspect
            ),
            self.assertRaisesRegex(ManifestError, "changed while being verified"),
        ):
            _read_aarch64_elf_file(good, "probe", max_bytes=1024)

        # Missing & outdated engine fail closed on validate_aarch64_elf_file and CLI verify
        good.write_bytes(good_bytes)
        for engine in (self.missing_engine, self.outdated_fail, self.outdated_zero):
            with (
                self.subTest(engine=engine),
                mock.patch.dict(os.environ, {"FRICO_RS_BIN": engine}),
                self.assertRaisesRegex(ManifestError, "inspector|engine"),
            ):
                validate_aarch64_elf_file(good, "probe")

        # Verify CLI native-boot --verify-only still returns exit code 2 when engine is unavailable
        bundle = self.root / "bad-bundle"
        bundle.mkdir(mode=0o700)
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with (
            mock.patch.dict(os.environ, {"FRICO_RS_BIN": self.missing_engine}),
            redirect_stdout(out_buf),
            redirect_stderr(err_buf),
        ):
            rc = cli_main(
                [
                    "native-boot",
                    "--bundle-dir",
                    str(bundle),
                    "--inputs-dir",
                    str(self.root),
                    "--xr-probe-bin",
                    str(good),
                    "--verify-only",
                    "--format",
                    "json",
                ]
            )
        self.assertEqual(rc, 2)
        payload = json.loads(out_buf.getvalue())
        self.assertFalse(payload["passed"])
        self.assertTrue(
            any(
                "inspector" in err.lower() or "engine" in err.lower()
                for err in payload["errors"]
            ),
            payload["errors"],
        )

    def test_initramfs_build_reads_xr_elf_from_pinned_fd_without_unchecked_reopen(
        self,
    ) -> None:
        """initramfs XR staging must not reopen host_path after validate_aarch64_elf_file."""
        from test_initramfs import InitramfsTests, _parse_cpio_newc

        from frico import _elf_session

        initrd_dir = self.root / "initrd"
        initrd_dir.mkdir(mode=0o700)
        inputs, mpath, _, _ = InitramfsTests()._build_synthetic_fixture(initrd_dir)
        manifest = load_manifest(mpath)
        probe = self.root / "xr-probe"
        mock_rt = self.root / "xr-mock.so"
        probe_bytes = _make_elf(tail=b"probe-pinned")
        mock_bytes = _make_elf(tail=b"mock-pinned")
        probe.write_bytes(probe_bytes)
        mock_rt.write_bytes(mock_bytes)

        orig_read_bytes = Path.read_bytes

        def guard_read_bytes(path_obj: Path) -> bytes:
            if path_obj in (probe, mock_rt):
                raise AssertionError(f"unchecked reopen of {path_obj}")
            return orig_read_bytes(path_obj)

        out_cpio = self.root / "xr-pinned.cpio.gz"
        with mock.patch.object(
            Path, "read_bytes", autospec=True, side_effect=guard_read_bytes
        ):
            rep = initramfs.build_initramfs(
                manifest,
                inputs,
                out_cpio,
                enable_xr=True,
                xr_probe_bin=probe,
                xr_mock_runtime=mock_rt,
                init_script="#!/bin/sh\n",
            )
        parsed = _parse_cpio_newc(gzip.decompress(out_cpio.read_bytes()))
        self.assertEqual(parsed["usr/bin/frico-xr-probe"][1], probe_bytes)
        self.assertEqual(
            parsed["usr/lib/libfrico_mock_openxr_runtime.so"][1], mock_bytes
        )
        self.assertEqual(
            rep.caller_xr_fixtures["usr/bin/frico-xr-probe"],
            hashlib.sha256(probe_bytes).hexdigest(),
        )

        # Late swap during build_initramfs ELF admission (second inspect of probe) must fail closed
        real_inspect = _elf_session.inspect_steamframe
        replacement = self.root / "xr-probe-swap"
        replacement.write_bytes(_make_elf(tail=b"tampered"))
        probe_ino = probe.stat().st_ino
        probe_seen = {"count": 0}

        def swap_on_build_read(handle: BinaryIO) -> dict[str, object]:
            facts = real_inspect(handle)
            if os.fstat(handle.fileno()).st_ino == probe_ino:
                probe_seen["count"] += 1
                if probe_seen["count"] == 2:
                    os.replace(replacement, probe)
            return facts

        with (
            mock.patch.object(
                _elf_session, "inspect_steamframe", side_effect=swap_on_build_read
            ),
            self.assertRaisesRegex(
                initramfs.InitramfsError, "changed while being verified"
            ),
        ):
            initramfs.build_initramfs(
                manifest,
                inputs,
                self.root / "xr-swap.cpio.gz",
                enable_xr=True,
                xr_probe_bin=probe,
                xr_mock_runtime=mock_rt,
                init_script="#!/bin/sh\n",
            )
        self.assertEqual(probe_seen["count"], 2)


if __name__ == "__main__":
    unittest.main()
