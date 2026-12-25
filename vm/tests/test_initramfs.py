# SPDX-License-Identifier: MIT
"""Offline unit tests for frico_vm.initramfs fresh-only output, safe extraction, and XR staging."""

from __future__ import annotations

from collections.abc import Generator
from contextlib import contextmanager, redirect_stderr
import gc
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
from types import FrameType
from typing import IO
import unittest
from unittest.mock import patch
import warnings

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
    struct.pack_into(
        "<IIQQQQQQ", image, 64, 1, 5, 0, 0x400000, 0x400000, 128, 128, 4096
    )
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


def _compress_zst_via_host_cli(raw: bytes) -> bytes:
    zstd_bin = shutil.which("zstd")
    if zstd_bin is None:
        raise unittest.SkipTest("host zstd CLI unavailable")
    proc = subprocess.run(
        [zstd_bin, "-q", "--no-progress", "-c"],
        input=raw,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", errors="replace").strip()
        raise AssertionError(f"host zstd failed: {detail}")
    return proc.stdout


@contextmanager
def _external_test_deadline(seconds: int) -> Generator[None, None, None]:
    """Fail boundedly via SIGALRM if a child-process drain ever deadlocks or hangs."""

    def _on_alarm(_signum: int, _frame: FrameType | None) -> None:
        raise TimeoutError(f"test exceeded external deadline ({seconds}s)")

    prev_handler = signal.signal(signal.SIGALRM, _on_alarm)
    prev_alarm = signal.alarm(seconds)
    try:
        yield
    finally:
        signal.alarm(prev_alarm)
        signal.signal(signal.SIGALRM, prev_handler)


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
                            "extract_files": [
                                "usr/bin/bash",
                                "usr/bin/sh",
                                "usr/bin/hardcopy",
                            ],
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
                CpioEntry(
                    path="dev/console",
                    mode=stat.S_IFCHR | 0o600,
                    rdev_major=5,
                    rdev_minor=1,
                ),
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

    def test_build_initramfs_fresh_only_refuses_overwrite_symlinks_and_handles_io_errors(
        self,
    ) -> None:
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

    def test_build_initramfs_optional_xr_stages_loader_probe_mock_and_manifest(
        self,
    ) -> None:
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
            self.assertIn(
                "usr/lib/libfrico_mock_openxr_runtime.so", rep.caller_xr_fixtures
            )

            parsed = _parse_cpio_newc(gzip.decompress(out_xr.read_bytes()))
            self.assertEqual(
                parsed["usr/lib/libopenxr_loader.so.1.1.53"][1], loader_elf
            )
            self.assertIn("usr/lib/libm.so.6", parsed)
            self.assertIn("usr/bin/frico-xr-probe", parsed)
            self.assertIn("usr/lib/libfrico_mock_openxr_runtime.so", parsed)
            rt_manifest = json.loads(
                parsed["etc/openxr/frico_mock_runtime.json"][1].decode("utf-8")
            )
            self.assertEqual(
                rt_manifest["runtime"]["library_path"],
                "/usr/lib/libfrico_mock_openxr_runtime.so",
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
            _write_tar(
                bad_trav, [("../escape", "reg", b"x"), ("usr/bin/ok", "reg", b"y")]
            )
            with self.assertRaises(InitramfsError):
                extract_allowlisted_entries(bad_trav, ("usr/bin/ok",))

            bad_sym = root / "sym.tar"
            _write_tar(bad_sym, [("usr/bin/badlink", "sym", "../../../etc/passwd")])
            with self.assertRaises(InitramfsError):
                extract_allowlisted_entries(bad_sym, ("usr/bin/badlink",))

    def test_host_zstd_fallback_extracts_symlink_to_non_zst_target_without_warnings(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tar_path = root / "payload.tar"
            bash_elf = _make_aarch64_elf(b"zstd-symlink-bash")
            _write_tar(
                tar_path,
                [
                    ("usr/bin/bash", "reg", bash_elf),
                    ("usr/bin/sh", "sym", "bash"),
                    ("usr/bin/hardcopy", "lnk", "usr/bin/bash"),
                ],
            )
            real_blob = root / "blob-data"
            real_blob.write_bytes(_compress_zst_via_host_cli(tar_path.read_bytes()))
            pkg_link = root / "fixture-1.0-1-aarch64.pkg.tar.zst"
            pkg_link.symlink_to("blob-data")

            # Verify <3.14 version gate returns None so the CLI fallback runs on older Python.
            with patch.object(initramfs_mod.sys, "version_info", (3, 12, 0)):
                self.assertIsNone(
                    initramfs_mod._decompress_zstd_via_stdlib(pkg_link, pkg_link.name)
                )

            seen_cmds: list[list[str]] = []
            seen_stdins: list[IO[bytes] | int | None] = []
            seen_procs: list[subprocess.Popen[bytes]] = []
            real_popen = subprocess.Popen

            def _capture_popen(
                cmd: list[str],
                *,
                stdin: IO[bytes] | int | None = None,
                stdout: int | None = None,
                stderr: int | None = None,
            ) -> subprocess.Popen[bytes]:
                seen_cmds.append(list(cmd))
                seen_stdins.append(stdin)
                proc = real_popen(
                    cmd,
                    stdin=stdin,
                    stdout=stdout,
                    stderr=stderr,
                )
                seen_procs.append(proc)
                return proc

            allowlist = ("usr/bin/bash", "usr/bin/sh", "usr/bin/hardcopy")
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always", ResourceWarning)
                with (
                    patch.object(
                        initramfs_mod, "_decompress_zstd_via_stdlib", return_value=None
                    ),
                    patch.object(
                        initramfs_mod.subprocess, "Popen", side_effect=_capture_popen
                    ),
                ):
                    fallback_entries = extract_allowlisted_entries(pkg_link, allowlist)
                gc.collect()

            self.assertEqual(
                [w for w in caught if issubclass(w.category, ResourceWarning)], []
            )
            self.assertEqual(len(seen_cmds), 1)
            self.assertEqual(seen_cmds[0][1:], ["-dc"])
            self.assertNotIn("-f", seen_cmds[0])
            self.assertNotIn("--force", seen_cmds[0])
            self.assertTrue(getattr(seen_stdins[0], "closed", False))
            self.assertIsNotNone(seen_procs[0].poll())
            self.assertTrue(
                seen_procs[0].stdout is not None and seen_procs[0].stdout.closed
            )
            self.assertTrue(
                seen_procs[0].stderr is not None and seen_procs[0].stderr.closed
            )

            self.assertEqual([e.path for e in fallback_entries], list(allowlist))
            self.assertEqual(fallback_entries[0].data, bash_elf)
            self.assertEqual(fallback_entries[1].data, b"bash")
            self.assertEqual(fallback_entries[2].data, bash_elf)

            # On Python 3.14+, stdlib and host-zstd fallback must match identically on pkg_link.
            if sys.version_info >= (3, 14):
                stdlib_entries = extract_allowlisted_entries(pkg_link, allowlist)
                self.assertEqual(stdlib_entries, fallback_entries)

    def test_host_zstd_fallback_rejects_invalid_and_non_regular_inputs_cleanly(
        self,
    ) -> None:
        if shutil.which("zstd") is None:
            self.skipTest("host zstd CLI unavailable")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            corrupt_blob = root / "corrupt-blob"
            corrupt_blob.write_bytes(b"\x28\xb5\x2f\xfd\x00\xff\xff\x00")
            corrupt_link = root / "corrupt-1.0-1.pkg.tar.zst"
            corrupt_link.symlink_to("corrupt-blob")

            plain_bad = root / "plain-bad.pkg.tar.zst"
            plain_bad.write_bytes(b"definitely not zstd\n")

            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always", ResourceWarning)
                with patch.object(
                    initramfs_mod, "_decompress_zstd_via_stdlib", return_value=None
                ):
                    for bad_path in (corrupt_link, plain_bad):
                        with self.assertRaisesRegex(
                            InitramfsError, "zstd decompression failed"
                        ):
                            extract_allowlisted_entries(bad_path, ("usr/bin/ok",))
                gc.collect()
            self.assertEqual(
                [w for w in caught if issubclass(w.category, ResourceWarning)], []
            )

            # Directory and FIFO targets must be refused before spawning zstd.
            subdir = root / "dir-target"
            subdir.mkdir()
            dir_link = root / "dir.pkg.tar.zst"
            dir_link.symlink_to("dir-target")

            fifo_target = root / "fifo-target"
            os.mkfifo(fifo_target)
            fifo_link = root / "fifo.pkg.tar.zst"
            fifo_link.symlink_to("fifo-target")

            with (
                patch.object(
                    initramfs_mod, "_decompress_zstd_via_stdlib", return_value=None
                ),
                patch.object(initramfs_mod.subprocess, "Popen") as popen_mock,
            ):
                for non_reg in (dir_link, fifo_link):
                    with self.assertRaisesRegex(InitramfsError, "not a regular file"):
                        extract_allowlisted_entries(non_reg, ("usr/bin/ok",))
            popen_mock.assert_not_called()

            if sys.version_info >= (3, 14):
                with self.assertRaisesRegex(InitramfsError, "Failed decompressing"):
                    extract_allowlisted_entries(corrupt_link, ("usr/bin/ok",))
                with self.assertRaisesRegex(InitramfsError, "not a regular file"):
                    extract_allowlisted_entries(fifo_link, ("usr/bin/ok",))

    def test_host_zstd_fallback_enforces_byte_cap_and_cleans_up_child_and_pipes(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bomb_blob = root / "bomb-blob"
            bomb_blob.write_bytes(_compress_zst_via_host_cli(b"\x00" * 65536))
            bomb_link = root / "bomb-1.0-1.pkg.tar.zst"
            bomb_link.symlink_to("bomb-blob")

            seen_procs: list[subprocess.Popen[bytes]] = []
            real_popen = subprocess.Popen

            def _capture_popen(
                cmd: list[str],
                *,
                stdin: IO[bytes] | int | None = None,
                stdout: int | None = None,
                stderr: int | None = None,
            ) -> subprocess.Popen[bytes]:
                proc = real_popen(
                    cmd,
                    stdin=stdin,
                    stdout=stdout,
                    stderr=stderr,
                )
                seen_procs.append(proc)
                return proc

            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always", ResourceWarning)
                with (
                    patch.object(initramfs_mod, "MAX_DECOMPRESSED_TAR_BYTES", 4096),
                    patch.object(
                        initramfs_mod, "_decompress_zstd_via_stdlib", return_value=None
                    ),
                    patch.object(
                        initramfs_mod.subprocess, "Popen", side_effect=_capture_popen
                    ),
                    self.assertRaisesRegex(InitramfsError, "exceeds byte cap"),
                ):
                    extract_allowlisted_entries(bomb_link, ("usr/bin/ok",))
                gc.collect()

            self.assertEqual(
                [w for w in caught if issubclass(w.category, ResourceWarning)], []
            )
            self.assertEqual(len(seen_procs), 1)
            self.assertIsNotNone(seen_procs[0].poll())
            self.assertTrue(
                seen_procs[0].stdout is not None and seen_procs[0].stdout.closed
            )
            self.assertTrue(
                seen_procs[0].stderr is not None and seen_procs[0].stderr.closed
            )

            if sys.version_info >= (3, 14):
                with (
                    patch.object(initramfs_mod, "MAX_DECOMPRESSED_TAR_BYTES", 4096),
                    self.assertRaisesRegex(InitramfsError, "exceeds limit"),
                ):
                    extract_allowlisted_entries(bomb_link, ("usr/bin/ok",))

    def test_host_zstd_fallback_handles_missing_binary_and_timeout_cleanly(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pkg = root / "sample.pkg.tar.zst"
            pkg.write_bytes(b"\x28\xb5\x2f\xfd")

            with (
                patch.object(
                    initramfs_mod, "_decompress_zstd_via_stdlib", return_value=None
                ),
                patch.object(initramfs_mod.shutil, "which", return_value=None),
                self.assertRaisesRegex(InitramfsError, "zstd executable not found"),
            ):
                extract_allowlisted_entries(pkg, ("usr/bin/ok",))

            real_popen = subprocess.Popen
            for mode, stall_code in (
                ("open_pipes", "import time; time.sleep(30)"),
                (
                    "closed_pipes_before_exit",
                    "import os, time; os.close(1); os.close(2); time.sleep(30)",
                ),
            ):
                with self.subTest(stall_mode=mode):
                    seen_procs: list[subprocess.Popen[bytes]] = []

                    def _spawn_stall_child(
                        _cmd: list[str],
                        *,
                        stdin: IO[bytes] | int | None = None,
                        stdout: int | None = None,
                        stderr: int | None = None,
                        code: str = stall_code,
                        procs: list[subprocess.Popen[bytes]] = seen_procs,
                    ) -> subprocess.Popen[bytes]:
                        proc = real_popen(
                            [sys.executable, "-c", code],
                            stdin=stdin,
                            stdout=stdout,
                            stderr=stderr,
                        )
                        procs.append(proc)
                        return proc

                    started = time.monotonic()
                    try:
                        with (
                            _external_test_deadline(5),
                            warnings.catch_warnings(record=True) as caught,
                        ):
                            warnings.simplefilter("always", ResourceWarning)
                            with (
                                patch.object(
                                    initramfs_mod,
                                    "_decompress_zstd_via_stdlib",
                                    return_value=None,
                                ),
                                patch.object(
                                    initramfs_mod, "_ZSTD_CLI_TIMEOUT_SECONDS", 0.15
                                ),
                                patch.object(
                                    initramfs_mod.shutil,
                                    "which",
                                    return_value="/usr/bin/zstd",
                                ),
                                patch.object(
                                    initramfs_mod.subprocess,
                                    "Popen",
                                    side_effect=_spawn_stall_child,
                                ),
                                self.assertRaisesRegex(InitramfsError, "timed out"),
                            ):
                                extract_allowlisted_entries(pkg, ("usr/bin/ok",))
                            gc.collect()
                    finally:
                        for proc in seen_procs:
                            if proc.poll() is None:
                                proc.kill()
                                proc.wait()
                    elapsed = time.monotonic() - started
                    self.assertLess(elapsed, 4.0)
                    self.assertEqual(
                        [w for w in caught if issubclass(w.category, ResourceWarning)],
                        [],
                    )
                    self.assertEqual(len(seen_procs), 1)
                    self.assertIsNotNone(seen_procs[0].poll())
                    self.assertTrue(
                        seen_procs[0].stdout is not None and seen_procs[0].stdout.closed
                    )
                    self.assertTrue(
                        seen_procs[0].stderr is not None and seen_procs[0].stderr.closed
                    )

    def test_host_zstd_fallback_drains_large_concurrent_stderr_without_deadlock(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tar_path = root / "payload.tar"
            bash_elf = _make_aarch64_elf(b"concurrent-stderr-ok")
            _write_tar(tar_path, [("usr/bin/bash", "reg", bash_elf)])
            raw_tar = tar_path.read_bytes()
            pkg = root / "concurrent.pkg.tar.zst"
            pkg.write_bytes(raw_tar)

            real_popen = subprocess.Popen

            # 1. Normal success: child writes >192 KiB to stderr (exceeding 64 KiB Linux pipe
            #    buffer) BEFORE/concurrently with writing full tar payload to stdout.
            ok_procs: list[subprocess.Popen[bytes]] = []

            def _spawn_noisy_ok_child(
                _cmd: list[str],
                *,
                stdin: IO[bytes] | int | None = None,
                stdout: int | None = None,
                stderr: int | None = None,
            ) -> subprocess.Popen[bytes]:
                script = (
                    "import sys; "
                    "data = sys.stdin.buffer.read(); "
                    "sys.stderr.buffer.write(b'W' * 196608); sys.stderr.buffer.flush(); "
                    "sys.stdout.buffer.write(data); sys.stdout.buffer.flush()"
                )
                proc = real_popen(
                    [sys.executable, "-c", script],
                    stdin=stdin,
                    stdout=stdout,
                    stderr=stderr,
                )
                ok_procs.append(proc)
                return proc

            try:
                with (
                    _external_test_deadline(5),
                    warnings.catch_warnings(record=True) as caught_ok,
                ):
                    warnings.simplefilter("always", ResourceWarning)
                    with (
                        patch.object(
                            initramfs_mod,
                            "_decompress_zstd_via_stdlib",
                            return_value=None,
                        ),
                        patch.object(
                            initramfs_mod.shutil, "which", return_value="/usr/bin/zstd"
                        ),
                        patch.object(
                            initramfs_mod.subprocess,
                            "Popen",
                            side_effect=_spawn_noisy_ok_child,
                        ),
                    ):
                        entries = extract_allowlisted_entries(pkg, ("usr/bin/bash",))
                    gc.collect()
            finally:
                for proc in ok_procs:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait()

            self.assertEqual(
                [w for w in caught_ok if issubclass(w.category, ResourceWarning)], []
            )
            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0].data, bash_elf)
            self.assertEqual(len(ok_procs), 1)
            self.assertEqual(ok_procs[0].poll(), 0)
            self.assertTrue(
                ok_procs[0].stdout is not None and ok_procs[0].stdout.closed
            )
            self.assertTrue(
                ok_procs[0].stderr is not None and ok_procs[0].stderr.closed
            )

            # 2. Failure with >192 KiB stderr: drains without deadlock, caps error text <= 4096 B.
            err_procs: list[subprocess.Popen[bytes]] = []

            def _spawn_noisy_fail_child(
                _cmd: list[str],
                *,
                stdin: IO[bytes] | int | None = None,
                stdout: int | None = None,
                stderr: int | None = None,
            ) -> subprocess.Popen[bytes]:
                script = (
                    "import sys; "
                    "sys.stderr.buffer.write(b'E' * 196608); sys.stderr.buffer.flush(); "
                    "sys.exit(2)"
                )
                proc = real_popen(
                    [sys.executable, "-c", script],
                    stdin=stdin,
                    stdout=stdout,
                    stderr=stderr,
                )
                err_procs.append(proc)
                return proc

            try:
                with (
                    _external_test_deadline(5),
                    warnings.catch_warnings(record=True) as caught_err,
                ):
                    warnings.simplefilter("always", ResourceWarning)
                    with (
                        patch.object(
                            initramfs_mod,
                            "_decompress_zstd_via_stdlib",
                            return_value=None,
                        ),
                        patch.object(
                            initramfs_mod.shutil, "which", return_value="/usr/bin/zstd"
                        ),
                        patch.object(
                            initramfs_mod.subprocess,
                            "Popen",
                            side_effect=_spawn_noisy_fail_child,
                        ),
                        self.assertRaises(InitramfsError) as exc_ctx,
                    ):
                        extract_allowlisted_entries(pkg, ("usr/bin/bash",))
                    gc.collect()
            finally:
                for proc in err_procs:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait()

            self.assertEqual(
                [w for w in caught_err if issubclass(w.category, ResourceWarning)], []
            )
            msg = str(exc_ctx.exception)
            self.assertIn("zstd decompression failed", msg)
            self.assertIn("rc=2", msg)
            self.assertLessEqual(
                len(msg), initramfs_mod._ZSTD_CLI_MAX_STDERR_BYTES + 256
            )
            self.assertEqual(len(err_procs), 1)
            self.assertEqual(err_procs[0].poll(), 2)
            self.assertTrue(
                err_procs[0].stdout is not None and err_procs[0].stdout.closed
            )
            self.assertTrue(
                err_procs[0].stderr is not None and err_procs[0].stderr.closed
            )


if __name__ == "__main__":
    unittest.main()
