# SPDX-License-Identifier: MIT
"""Offline unit tests for frico_vm.initramfs fresh-only output, safe extraction, and XR staging."""

from __future__ import annotations

from contextlib import redirect_stderr
import gzip
import hashlib
import io
import json
from pathlib import Path
import stat
import struct
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from frico_vm import initramfs as initramfs_mod
from frico_vm._boot_probe_init import (
    BOOT_PROBE_OPTIONS_NAME,
    encode_boot_probe_options,
)
from frico_vm.cli import main as cli_main
from frico_vm.initramfs import (
    CpioEntry,
    InitramfsError,
    build_initramfs,
    encode_cpio_newc,
    extract_allowlisted_entries,
)
from frico_vm.manifest import (
    ARM64_IMAGE_MAGIC,
    ELF_CLASS_64,
    ELF_DATA_LSB,
    ELF_MACHINE_AARCH64,
    ELF_MAGIC,
    load_manifest,
)


def _make_arm64_image(size: int = 256) -> bytes:
    buf = bytearray(size)
    struct.pack_into("<Q", buf, 16, size)
    struct.pack_into("<Q", buf, 24, 1 << 1)  # LE + 4K
    buf[56:60] = ARM64_IMAGE_MAGIC
    return bytes(buf)


def _make_static_aarch64_exec() -> bytes:
    image = bytearray(128)
    image[0:4] = ELF_MAGIC
    image[4] = ELF_CLASS_64
    image[5] = ELF_DATA_LSB
    image[6] = 1
    struct.pack_into(
        "<HHIQQQIHHHHHH",
        image,
        16,
        2,
        ELF_MACHINE_AARCH64,
        1,
        0x400000,
        64,
        0,
        0,
        64,
        56,
        1,
        0,
        0,
        0,
    )
    struct.pack_into("<IIQQQQQQ", image, 64, 1, 5, 0, 0x400000, 0x400000, 128, 128, 4096)
    return bytes(image)


def _make_aarch64_elf(tag: bytes = b"demo") -> bytes:
    buf = bytearray(64)
    buf[0:4] = ELF_MAGIC
    buf[4] = ELF_CLASS_64
    buf[5] = ELF_DATA_LSB
    buf[6] = 1
    struct.pack_into("<H", buf, 16, 3)
    struct.pack_into("<H", buf, 18, ELF_MACHINE_AARCH64)
    return bytes(buf) + tag


def _parse_cpio_newc(raw: bytes) -> dict[str, tuple[int, bytes, int, int]]:
    pos = 0
    result: dict[str, tuple[int, bytes, int, int]] = {}
    while pos < len(raw):
        assert raw[pos : pos + 6] == b"070701", f"bad magic at {pos}"
        hdr = raw[pos : pos + 110].decode("ascii")
        mode = int(hdr[14:22], 16)
        uid = int(hdr[22:30], 16)
        gid = int(hdr[30:38], 16)
        mtime = int(hdr[46:54], 16)
        filesize = int(hdr[54:62], 16)
        rmaj = int(hdr[78:86], 16)
        rmin = int(hdr[86:94], 16)
        namesize = int(hdr[94:102], 16)
        assert uid == 0 and gid == 0 and mtime == 0
        name_start = pos + 110
        name = raw[name_start : name_start + namesize - 1].decode("utf-8")
        data_start = name_start + namesize
        data_start += (4 - (data_start % 4)) % 4
        data = raw[data_start : data_start + filesize]
        pos = data_start + filesize
        pos += (4 - (pos % 4)) % 4
        if name == "TRAILER!!!":
            break
        result[name] = (mode, data, rmaj, rmin)
    return result


def _write_tar(path: Path, members: list[tuple[str, str, bytes | str]]) -> None:
    with tarfile.open(path, "w:") as tf:
        for name, kind, payload in members:
            ti = tarfile.TarInfo(name=name)
            if kind == "reg":
                assert isinstance(payload, bytes)
                ti.type = tarfile.REGTYPE
                ti.size = len(payload)
                ti.mode = 0o755
                tf.addfile(ti, io.BytesIO(payload))
            elif kind == "sym":
                assert isinstance(payload, str)
                ti.type = tarfile.SYMTYPE
                ti.linkname = payload
                tf.addfile(ti)
            elif kind == "lnk":
                assert isinstance(payload, str)
                ti.type = tarfile.LNKTYPE
                ti.linkname = payload
                tf.addfile(ti)


class InitramfsTests(unittest.TestCase):
    def _build_synthetic_fixture(self, root: Path) -> tuple[Path, Path, bytes, bytes]:
        inputs = root / "inputs"
        (inputs / "kernel").mkdir(parents=True)
        (inputs / "holo").mkdir(parents=True)

        kern_bytes = _make_arm64_image()
        kern_path = inputs / "kernel" / "test-linux"
        kern_path.write_bytes(kern_bytes)

        bash_elf = _make_aarch64_elf(b"holo-bash")
        libm_elf = _make_aarch64_elf(b"holo-libm")
        loader_elf = _make_aarch64_elf(b"holo-openxr-loader")

        base_pkg = inputs / "holo" / "glibc-2.42-1-aarch64.pkg.tar"
        _write_tar(
            base_pkg,
            [
                ("usr/bin/bash", "reg", bash_elf),
                ("usr/bin/sh", "sym", "bash"),
                ("usr/bin/hardcopy", "lnk", "usr/bin/bash"),
                ("usr/lib/libm.so.6", "reg", libm_elf),
                ("usr/share/doc/unwanted.txt", "reg", b"should-not-be-included"),
            ],
        )
        base_bytes = base_pkg.read_bytes()

        xr_pkg = inputs / "holo" / "openxr-1.1.53-1-aarch64.pkg.tar"
        _write_tar(
            xr_pkg,
            [
                ("usr/lib/libopenxr_loader.so.1.1.53", "reg", loader_elf),
                ("usr/lib/libopenxr_loader.so.1", "sym", "libopenxr_loader.so.1.1.53"),
            ],
        )
        xr_bytes = xr_pkg.read_bytes()

        mpath = root / "manifest.json"
        mpath.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "name": "synthetic-initramfs",
                    "kernel": {
                        "id": "k",
                        "filename": "test-linux",
                        "description": "Synthetic",
                        "url": "https://example.invalid/k",
                        "license": "GPL-2.0-only",
                        "size": len(kern_bytes),
                        "sha256": hashlib.sha256(kern_bytes).hexdigest(),
                    },
                    "packages": [
                        {
                            "name": "glibc",
                            "repo": "core",
                            "version": "2.42-1",
                            "arch": "aarch64",
                            "filename": base_pkg.name,
                            "url": "https://example.invalid/glibc",
                            "license": ["LGPL-2.1-or-later"],
                            "packager": "Test",
                            "size": len(base_bytes),
                            "sha256": hashlib.sha256(base_bytes).hexdigest(),
                            "extract_files": ["usr/bin/bash", "usr/bin/sh", "usr/bin/hardcopy"],
                        }
                    ],
                    "expected_member_digests": {
                        "usr/bin/bash": {
                            "sha256": hashlib.sha256(bash_elf).hexdigest(),
                            "require_aarch64_elf": True,
                        }
                    },
                    "xr_profile": {
                        "description": "Synthetic XR profile",
                        "extra_extract_from_base": {
                            "glibc": ["usr/lib/libm.so.6"],
                        },
                        "packages": [
                            {
                                "name": "openxr",
                                "repo": "extra",
                                "version": "1.1.53-1",
                                "arch": "aarch64",
                                "filename": xr_pkg.name,
                                "url": "https://example.invalid/openxr",
                                "license": ["Apache-2.0"],
                                "packager": "Test",
                                "size": len(xr_bytes),
                                "sha256": hashlib.sha256(xr_bytes).hexdigest(),
                                "extract_files": [
                                    "usr/lib/libopenxr_loader.so.1",
                                    "usr/lib/libopenxr_loader.so.1.1.53",
                                ],
                            }
                        ],
                        "expected_member_digests": {
                            "usr/lib/libopenxr_loader.so.1.1.53": {
                                "sha256": hashlib.sha256(loader_elf).hexdigest(),
                                "require_aarch64_elf": True,
                            },
                            "usr/lib/libm.so.6": {
                                "sha256": hashlib.sha256(libm_elf).hexdigest(),
                                "require_aarch64_elf": True,
                            },
                        },
                        "expected_guest_xr_facts": {
                            "mock_profile": "steam_frame_ref",
                        },
                    },
                }
            ),
            encoding="utf-8",
        )
        return inputs, mpath, bash_elf, loader_elf

    def test_cpio_newc_roundtrip(self) -> None:
        encoded = encode_cpio_newc(
            [
                CpioEntry(path="dev", mode=stat.S_IFDIR | 0o755),
                CpioEntry(path="dev/console", mode=stat.S_IFCHR | 0o600, rdev_major=5, rdev_minor=1),
                CpioEntry(path="init", mode=stat.S_IFREG | 0o755, data=b"#!/bin/sh\n"),
            ]
        )
        parsed = _parse_cpio_newc(encoded)
        self.assertEqual(parsed["dev/console"][2:], (5, 1))
        self.assertEqual(parsed["init"][1], b"#!/bin/sh\n")

    def test_build_initramfs_deterministic_and_filtered(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inputs, mpath, bash_elf, _ = self._build_synthetic_fixture(root)
            manifest = load_manifest(mpath)
            static_init = _make_static_aarch64_exec()

            out_a = root / "a.cpio.gz"
            out_b = root / "b.cpio.gz"
            with patch.object(
                initramfs_mod, "_build_boot_probe_init", return_value=static_init
            ) as build_init:
                rep_a = build_initramfs(manifest, inputs, out_a)
                rep_b = build_initramfs(manifest, inputs, out_b)
            self.assertEqual(build_init.call_count, 2)
            self.assertEqual(rep_a.sha256, rep_b.sha256)
            self.assertEqual(out_a.read_bytes(), out_b.read_bytes())

            parsed = _parse_cpio_newc(gzip.decompress(out_a.read_bytes()))
            self.assertIn("usr/bin/bash", parsed)
            self.assertIn("usr/bin/sh", parsed)
            self.assertEqual(parsed["usr/bin/hardcopy"][1], bash_elf)
            self.assertIn("dev/console", parsed)
            self.assertEqual(parsed["init"][0], stat.S_IFREG | 0o755)
            self.assertEqual(parsed["init"][1], static_init)
            self.assertEqual(parsed[BOOT_PROBE_OPTIONS_NAME][0], stat.S_IFREG | 0o400)
            self.assertEqual(
                parsed[BOOT_PROBE_OPTIONS_NAME][1],
                encode_boot_probe_options(expect_ext4_root=False, enable_xr=False),
            )
            self.assertNotIn("usr/lib/libm.so.6", parsed)
            self.assertNotIn("usr/share/doc/unwanted.txt", parsed)

    def test_build_initramfs_fresh_only_refuses_overwrite_symlinks_and_handles_io_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inputs, mpath, _, _ = self._build_synthetic_fixture(root)
            manifest = load_manifest(mpath)

            # 1. Existing regular file must NOT be overwritten
            existing = root / "existing.cpio.gz"
            existing.write_bytes(b"precious-input-data")
            with self.assertRaises(InitramfsError):
                build_initramfs(manifest, inputs, existing)
            self.assertEqual(existing.read_bytes(), b"precious-input-data")

            # 2. Existing symlink (pointing to a file) must NOT be followed or overwritten
            target = root / "target.dat"
            target.write_bytes(b"do-not-clobber")
            sym_live = root / "live-link.cpio.gz"
            sym_live.symlink_to(target)
            with self.assertRaises(InitramfsError):
                build_initramfs(manifest, inputs, sym_live)
            self.assertEqual(target.read_bytes(), b"do-not-clobber")

            # 3. Dangling symlink must ALSO be refused (no file created at target)
            dangling_target = root / "would-be-created.dat"
            sym_dangling = root / "dangling-link.cpio.gz"
            sym_dangling.symlink_to(dangling_target)
            with self.assertRaises(InitramfsError):
                build_initramfs(manifest, inputs, sym_dangling)
            self.assertFalse(dangling_target.exists())

            # 4. IO error (parent path is a regular file) reported cleanly without traceback in CLI
            blocker = root / "file-not-dir"
            blocker.write_bytes(b"x")
            impossible_out = blocker / "initramfs.cpio.gz"
            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                rc = cli_main(
                    [
                        "build-initramfs",
                        "--manifest",
                        str(mpath),
                        "--inputs-dir",
                        str(inputs),
                        "--output",
                        str(impossible_out),
                    ]
                )
            self.assertEqual(rc, 1)
            self.assertIn("error:", err_buf.getvalue())
            self.assertNotIn("Traceback", err_buf.getvalue())

    def test_build_initramfs_optional_xr_stages_loader_probe_mock_and_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inputs, mpath, _, loader_elf = self._build_synthetic_fixture(root)
            manifest = load_manifest(mpath)

            probe_bin = root / "frico-xr-probe"
            probe_bin.write_bytes(_make_aarch64_elf(b"probe-cli"))
            mock_rt = root / "libfrico_mock_openxr_runtime.so"
            mock_rt.write_bytes(_make_aarch64_elf(b"mock-rt"))

            out_xr = root / "xr.cpio.gz"
            static_init = _make_static_aarch64_exec()
            with patch.object(
                initramfs_mod, "_build_boot_probe_init", return_value=static_init
            ):
                rep = build_initramfs(
                    manifest,
                    inputs,
                    out_xr,
                    enable_xr=True,
                    xr_probe_bin=probe_bin,
                    xr_mock_runtime=mock_rt,
                )
            self.assertTrue(rep.enable_xr)
            self.assertIn("usr/bin/frico-xr-probe", rep.caller_xr_fixtures)
            self.assertIn("usr/lib/libfrico_mock_openxr_runtime.so", rep.caller_xr_fixtures)

            parsed = _parse_cpio_newc(gzip.decompress(out_xr.read_bytes()))
            self.assertEqual(parsed["usr/lib/libopenxr_loader.so.1.1.53"][1], loader_elf)
            self.assertIn("usr/lib/libm.so.6", parsed)
            self.assertIn("usr/bin/frico-xr-probe", parsed)
            self.assertIn("usr/lib/libfrico_mock_openxr_runtime.so", parsed)
            rt_manifest = json.loads(parsed["etc/openxr/frico_mock_runtime.json"][1].decode("utf-8"))
            self.assertEqual(
                rt_manifest["runtime"]["library_path"], "/usr/lib/libfrico_mock_openxr_runtime.so"
            )
            self.assertEqual(parsed["init"][0], stat.S_IFREG | 0o755)
            self.assertEqual(parsed["init"][1], static_init)
            self.assertEqual(parsed[BOOT_PROBE_OPTIONS_NAME][0], stat.S_IFREG | 0o400)
            self.assertEqual(
                parsed[BOOT_PROBE_OPTIONS_NAME][1],
                encode_boot_probe_options(
                    expect_ext4_root=False,
                    enable_xr=True,
                    mock_profile="steam_frame_ref",
                ),
            )

    def test_rejects_traversal_and_symlink_escape(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bad_trav = root / "trav.tar"
            _write_tar(bad_trav, [("../escape", "reg", b"x"), ("usr/bin/ok", "reg", b"y")])
            with self.assertRaises(InitramfsError):
                extract_allowlisted_entries(bad_trav, ("usr/bin/ok",))

            bad_sym = root / "sym.tar"
            _write_tar(bad_sym, [("usr/bin/badlink", "sym", "../../../etc/passwd")])
            with self.assertRaises(InitramfsError):
                extract_allowlisted_entries(bad_sym, ("usr/bin/badlink",))


if __name__ == "__main__":
    unittest.main()
