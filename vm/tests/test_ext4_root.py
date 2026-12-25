# SPDX-License-Identifier: MIT
"""Offline unit tests for frico_vm.ext4_root assembly via sibling frico_system and NVMe runner checks."""

from __future__ import annotations

from contextlib import redirect_stderr
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from frico_vm import ext4_root as ext4_root_mod
from frico_vm._boot_probe_init import (
    BOOT_PROBE_OPTIONS_NAME,
    encode_boot_probe_options,
)
from frico_vm.cli import main as cli_main
from frico_vm.ext4_root import OverlayMountSpec, build_ext4_rootfs
from frico_vm.manifest import (
    ARM64_IMAGE_MAGIC,
    DEFAULT_MANIFEST_PATH,
    ELF_CLASS_64,
    ELF_DATA_LSB,
    ELF_MACHINE_AARCH64,
    ELF_MAGIC,
    load_manifest,
)
from frico_vm.runner import (
    EXT4_SUPERBLOCK_MAGIC,
    EXT4_SUPERBLOCK_MAGIC_OFFSET,
    RunnerError,
    build_qemu_command,
    run_qemu_boot_probe,
    validate_ext4_image_file,
)


def _make_arm64_image(size: int = 256) -> bytes:
    buf = bytearray(size)
    struct.pack_into("<Q", buf, 16, size)
    struct.pack_into("<Q", buf, 24, 1 << 1)
    buf[56:60] = ARM64_IMAGE_MAGIC
    return bytes(buf)


def _make_aarch64_elf(tag: bytes = b"demo") -> bytes:
    buf = bytearray(64)
    buf[0:4] = ELF_MAGIC
    buf[4] = ELF_CLASS_64
    buf[5] = ELF_DATA_LSB
    buf[6] = 1
    struct.pack_into("<H", buf, 16, 3)
    struct.pack_into("<H", buf, 18, ELF_MACHINE_AARCH64)
    return bytes(buf) + tag


def _make_fake_ext4(path: Path, size: int = 4096) -> Path:
    buf = bytearray(size)
    buf[EXT4_SUPERBLOCK_MAGIC_OFFSET : EXT4_SUPERBLOCK_MAGIC_OFFSET + 2] = (
        EXT4_SUPERBLOCK_MAGIC
    )
    path.write_bytes(bytes(buf))
    return path


def _write_pkg_tar(path: Path, pkginfo: str, files: list[tuple[str, bytes]]) -> bytes:
    with tarfile.open(path, "w:") as tf:
        for name, data in [(".PKGINFO", pkginfo.encode("utf-8")), *files]:
            ti = tarfile.TarInfo(name=name)
            ti.size = len(data)
            ti.mode = 0o755 if name.startswith("usr/bin/") else 0o644
            tf.addfile(ti, io.BytesIO(data))
    return path.read_bytes()


MOCK_EXT4_QEMU_BODY = r"""
import os, sys

argv = sys.argv[1:]
behavior = os.environ.get("MOCK_EXT4_BEHAVIOR", "pass")

# Refuse if -initrd slipped into direct ext4 boot mode
if "-initrd" in argv:
    sys.stderr.write("unexpected -initrd in direct ext4 boot\n")
    sys.exit(9)

fstype = "tmpfs" if behavior == "wrong_fstype" else "ext4"
opts = "rw,relatime" if behavior == "rw_root" else "ro,relatime,ro,norecovery"
write_rc = "0" if behavior == "rw_root" else "1"
zram_sha = (
    "0" * 64
    if behavior == "bad_pico4_sha"
    else "f37bebf116496cac778724b1270030c500559c54e7b828daff7b28cb4da8ac8a"
)

lines = [
    "FRICO_VM_BOOT_START=1",
    "FRICO_VM_EXT4_ROOT_MODE=1",
    f"FRICO_VM_ROOT_FSTYPE={fstype}",
    "FRICO_VM_ROOT_SOURCE=/dev/root",
    "FRICO_VM_ROOT_DEV_MAJMIN=259:0",
    "FRICO_VM_ROOT_BLOCK_DEV=nvme0n1",
    f"FRICO_VM_ROOT_OPTS={opts}",
    f"FRICO_VM_ROOT_WRITE_RC={write_rc}",
    "FRICO_VM_ASSEMBLY_INFO_PRESENT=1",
    f"FRICO_VM_PICO4_ZRAM_SHA256={zram_sha}",
    "FRICO_VM_PICO4_SYSCTL_SHA256=335e235d1c7ec9aaf434e07e5b9e8415077cb4c99088ee43765f58abc2d369dc",
    "FRICO_VM_PICO4_PRESET_SHA256=e144487e69f248d0aea93f1b90b0fa5f7e81069effd565760900f2cf4cce9d6e",
    "FRICO_VM_UNAME_S=Linux",
    "FRICO_VM_UNAME_M=aarch64",
    "FRICO_VM_UNAME_R=7.2.0-pico4",
    "FRICO_VM_PROC_VERSION=Linux version 7.2.0-pico4 (overpressure@pico4)",
    "FRICO_VM_CPU_ARCH=8",
    "FRICO_VM_PAGESIZE=4096",
    "FRICO_VM_LONG_BIT=64",
    "FRICO_VM_GLIBC_CONF=glibc 2.42",
    "FRICO_VM_BASH_VERSION=5.3.3(1)-release",
    "FRICO_VM_MACHTYPE=aarch64-unknown-linux-gnu",
    "FRICO_VM_BASH_BANNER=GNU bash, version 5.3.3(1)-release (aarch64-unknown-linux-gnu)",
    "FRICO_VM_LDSO_BANNER=ld.so (GNU libc) stable release version 2.42.",
    "FRICO_VM_LIBC_BANNER=GNU C Library (GNU libc) stable release version 2.42.",
    "FRICO_VM_BUSYBOX_BANNER=BusyBox v1.36.1-2.2 multi-call binary.",
    "FRICO_VM_BASH_SHA256=e2c3e8bd1eff2f7b3f867a84cafb7d419ce0d4f627705d81c9bf03a92bee770f",
    "FRICO_VM_LIBC_SHA256=ed2e29411d8f82e2860458d0e1f281333a98509f5d47234c9cb5d6e3f925a18e",
    "FRICO_VM_LDSO_SHA256=a814ebde7a77b799144a08d790de3d9e7defdaf6df3396131d06e89214d0c3e1",
    "FRICO_VM_BUSYBOX_SHA256=29c8eb905313f8a7cac187f827c8911d9b1a3d989f3c0bf5b777458b63a6f0e9",
    "FRICO_VM_LDD_BASH_BEGIN",
    "\tlibreadline.so.8 => /usr/lib/libreadline.so.8",
    "\tlibc.so.6 => /usr/lib/libc.so.6",
    "\t/lib/ld-linux-aarch64.so.1 => /lib/ld-linux-aarch64.so.1",
    "\tlibncursesw.so.6 => /usr/lib/libncursesw.so.6",
    "FRICO_VM_LDD_BASH_END",
    "FRICO_VM_HANDSHAKE_READY",
]
sys.stdout.write("\n".join(lines) + "\n")
sys.stdout.flush()

ping = sys.stdin.readline().strip()
nonce = ping.split(" ", 1)[1] if ping.startswith("FRICO_PING ") else "missing"

if behavior == "mutate_disk":
    # Simulate an unauthorized write to prove host before/after hash check catches it
    for idx, tok in enumerate(argv):
        if tok == "-blockdev" and idx + 1 < len(argv):
            import json as _json
            bd = _json.loads(argv[idx + 1])
            if bd.get("driver") == "file":
                p = bd["filename"]
                with open(p, "r+b") as fh:
                    fh.seek(0)
                    fh.write(b"MUTATED!")

tail = [
    f"FRICO_VM_HANDSHAKE_PONG={nonce}",
    "FRICO_VM_FAIL_EXIT_RC=42",
    "FRICO_VM_FAIL_MISSING_RC=127",
    "FRICO_VM_PROBE_MODE=normal",
    "FRICO_VM_RESULT=PASS",
    "FRICO_VM_SHUTDOWN_REQUEST=1",
    "[    1.100000] reboot: Power down",
]
sys.stdout.write("\n".join(tail) + "\n")
sys.stdout.flush()
sys.exit(0)
"""


class Ext4RootTests(unittest.TestCase):
    def test_default_manifest_has_ext4_profile_and_community_kernel_wording(
        self,
    ) -> None:
        manifest = load_manifest(DEFAULT_MANIFEST_PATH)
        self.assertIsNotNone(manifest.ext4_profile)
        assert manifest.ext4_profile is not None
        self.assertEqual(manifest.ext4_profile.default_kernel_profile, "phoenix-7.2-15")
        self.assertEqual(manifest.ext4_profile.block_device, "/dev/nvme0n1")
        self.assertEqual(
            [p.name for p in manifest.ext4_profile.packages], ["pico4-base"]
        )
        phoenix = manifest.select_kernel("phoenix-7.2-15")
        self.assertIn("not an official PICO kernel", phoenix.description)

    def test_qemu_command_ext4_uses_ro_json_blockdev_and_systemd_hooks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # Include comma/colon in filename to prove JSON -blockdev avoids QEMU option interpolation
            img = _make_fake_ext4(Path(tmp) / "root,test:01.ext4")
            cmd = build_qemu_command(
                qemu_bin="/usr/bin/qemu-system-aarch64",
                kernel_path=Path(tmp) / "Image",
                ext4_root_path=img,
                init_path="/usr/lib/systemd/systemd",
                systemd_unit="frico-guest-probe.target",
            )
            self.assertNotIn("-initrd", cmd)
            self.assertIn("-nodefaults", cmd)
            self.assertIn("-nic", cmd)
            self.assertEqual(cmd[cmd.index("-nic") + 1], "none")

            blockdevs = [
                json.loads(cmd[i + 1])
                for i, tok in enumerate(cmd)
                if tok == "-blockdev"
            ]
            self.assertEqual(len(blockdevs), 2)
            self.assertEqual(blockdevs[0]["driver"], "file")
            self.assertIs(blockdevs[0]["read-only"], True)
            self.assertEqual(blockdevs[0]["filename"], str(img.resolve()))
            self.assertEqual(blockdevs[1]["driver"], "raw")
            self.assertIs(blockdevs[1]["read-only"], True)
            self.assertEqual(blockdevs[1]["file"], blockdevs[0]["node-name"])

            append = cmd[cmd.index("-append") + 1]
            self.assertIn("root=/dev/nvme0n1", append)
            self.assertIn("rootfstype=ext4", append)
            self.assertIn("rootflags=ro,noload", append)
            self.assertIn("rootwait", append)
            self.assertIn("init=/usr/lib/systemd/systemd", append)
            self.assertIn("systemd.unit=frico-guest-probe.target", append)

            with self.assertRaises(RunnerError):
                build_qemu_command(
                    qemu_bin="q",
                    kernel_path=Path("/tmp/k"),
                    ext4_root_path=img,
                    init_path="/init;evil",
                )
            with self.assertRaises(RunnerError):
                build_qemu_command(
                    qemu_bin="q",
                    kernel_path=Path("/tmp/k"),
                    ext4_root_path=img,
                    systemd_unit="bad unit",
                )

    def test_validate_ext4_image_file_rejects_symlinks_dev_and_non_ext4(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            valid = _make_fake_ext4(root / "valid.ext4")
            size, digest = validate_ext4_image_file(valid)
            self.assertEqual(size, 4096)
            self.assertEqual(len(digest), 64)

            sym = root / "link.ext4"
            sym.symlink_to(valid)
            with self.assertRaises(RunnerError):
                validate_ext4_image_file(sym)

            not_ext4 = root / "plain.bin"
            not_ext4.write_bytes(b"\x00" * 4096)
            with self.assertRaises(RunnerError):
                validate_ext4_image_file(not_ext4)

            with self.assertRaises(RunnerError):
                validate_ext4_image_file(Path("/dev/null"))

    def test_build_ext4_rootfs_via_frico_system_with_overlay_hook(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inputs = root / "inputs"
            (inputs / "kernel").mkdir(parents=True)
            (inputs / "holo").mkdir(parents=True)
            (inputs / "overpressure").mkdir(parents=True)

            kern_bytes = _make_arm64_image(size=512)
            (inputs / "kernel" / "test-linux").write_bytes(kern_bytes)

            bash_elf = _make_aarch64_elf(b"holo-bash")
            holo_pkg_bytes = _write_pkg_tar(
                inputs / "holo" / "bash-5.3.3-2-aarch64.pkg.tar",
                "pkgname = bash\npkgver = 5.3.3-2\narch = aarch64\nlicense = GPL-3.0-or-later\n",
                [("usr/bin/bash", bash_elf), ("usr/lib/os-release", b"ID=arch\n")],
            )

            zram_conf = b"[zram0]\nzram-size = ram\n"
            p4_pkg_bytes = _write_pkg_tar(
                inputs / "overpressure" / "pico4-base-2026.12.4-1-any.pkg.tar",
                "pkgname = pico4-base\npkgver = 2026.12.4-1\narch = any\nlicense = Unlicense\n",
                [("usr/lib/systemd/zram-generator.conf.d/50-pico4.conf", zram_conf)],
            )

            # Future systemd guest service/target overlay hook fixture
            ov_dir = root / "systemd-overlay"
            (ov_dir / "usr/lib/systemd/system").mkdir(parents=True)
            (ov_dir / "usr/lib/systemd/system/frico-future.service").write_text(
                "[Unit]\nDescription=Future systemd hook fixture\n", encoding="utf-8"
            )

            mpath = root / "manifest.json"
            mpath.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "name": "synthetic-ext4",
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
                                "name": "bash",
                                "repo": "core",
                                "version": "5.3.3-2",
                                "arch": "aarch64",
                                "filename": "bash-5.3.3-2-aarch64.pkg.tar",
                                "url": "https://example.invalid/bash",
                                "license": ["GPL-3.0-or-later"],
                                "packager": "Test",
                                "size": len(holo_pkg_bytes),
                                "sha256": hashlib.sha256(holo_pkg_bytes).hexdigest(),
                                "extract_files": ["usr/bin/bash", "usr/lib/os-release"],
                            }
                        ],
                        "expected_member_digests": {
                            "usr/bin/bash": {
                                "sha256": hashlib.sha256(bash_elf).hexdigest(),
                                "require_aarch64_elf": True,
                            }
                        },
                        "ext4_profile": {
                            "description": "Synthetic ext4 profile",
                            "default_kernel_profile": "k",
                            "volume_label": "frico-test-ext4",
                            "block_device": "/dev/nvme0n1",
                            "packages": [
                                {
                                    "name": "pico4-base",
                                    "repo": "overpressure",
                                    "version": "2026.12.4-1",
                                    "arch": "any",
                                    "filename": "pico4-base-2026.12.4-1-any.pkg.tar",
                                    "url": "https://example.invalid/pico4-base",
                                    "license": ["Unlicense"],
                                    "packager": "Test",
                                    "size": len(p4_pkg_bytes),
                                    "sha256": hashlib.sha256(p4_pkg_bytes).hexdigest(),
                                    "extract_files": [
                                        "usr/lib/systemd/zram-generator.conf.d/50-pico4.conf"
                                    ],
                                }
                            ],
                            "expected_member_digests": {
                                "usr/lib/systemd/zram-generator.conf.d/50-pico4.conf": {
                                    "sha256": hashlib.sha256(zram_conf).hexdigest(),
                                    "require_aarch64_elf": False,
                                }
                            },
                        },
                    }
                ),
                encoding="utf-8",
            )
            manifest = load_manifest(mpath)
            out_img = root / "out" / "rootfs.ext4"
            out_img.parent.mkdir()
            static_init = bytearray(128)
            static_init[0:4] = ELF_MAGIC
            static_init[4] = ELF_CLASS_64
            static_init[5] = ELF_DATA_LSB
            static_init[6] = 1
            struct.pack_into(
                "<HHIQQQIHHHHHH",
                static_init,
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
                "<IIQQQQQQ",
                static_init,
                64,
                1,
                5,
                0,
                0x400000,
                0x400000,
                128,
                128,
                4096,
            )
            init_bytes = bytes(static_init)
            with patch.object(
                ext4_root_mod, "_build_boot_probe_init", return_value=init_bytes
            ) as build_init:
                rep = build_ext4_rootfs(
                    manifest,
                    inputs,
                    out_img,
                    work_dir=root / "work",
                    overlays=(OverlayMountSpec(path=ov_dir),),
                )
            self.assertEqual(build_init.call_count, 1)
            self.assertTrue(rep.e2fsck_verified)
            self.assertEqual(rep.overlay_count, 1)
            self.assertEqual(rep.frico_system_packages, ("pico4-base-2026.12.4-1",))
            sys_manifest = json.loads(
                Path(rep.system_manifest_path).read_text(encoding="utf-8")
            )
            entry_by_path = {e["path"].lstrip("/"): e for e in sys_manifest["entries"]}
            entry_paths = set(entry_by_path)
            self.assertIn("usr/bin/bash", entry_paths)
            self.assertIn(
                "usr/lib/systemd/zram-generator.conf.d/50-pico4.conf", entry_paths
            )
            self.assertIn("usr/lib/systemd/system/frico-future.service", entry_paths)
            self.assertIn("usr/share/frico/assembly-info.json", entry_paths)
            self.assertIn("init", entry_paths)
            self.assertIn(BOOT_PROBE_OPTIONS_NAME, entry_paths)
            self.assertEqual(
                entry_by_path["init"]["sha256"],
                hashlib.sha256(init_bytes).hexdigest(),
            )
            self.assertEqual(
                entry_by_path[BOOT_PROBE_OPTIONS_NAME]["sha256"],
                hashlib.sha256(
                    encode_boot_probe_options(expect_ext4_root=True, enable_xr=False)
                ).hexdigest(),
            )

            # Verify valid ext4 image magic & private 0600 permissions
            self.assertEqual(os.stat(out_img).st_mode & 0o777, 0o600)
            image_info = validate_ext4_image_file(out_img)
            _, img_sha = image_info
            self.assertEqual(img_sha, rep.sha256)

            second_img = out_img.with_name("rootfs-second.ext4")
            with patch.object(
                ext4_root_mod, "_build_boot_probe_init", return_value=init_bytes
            ):
                second = build_ext4_rootfs(
                    manifest,
                    inputs,
                    second_img,
                    work_dir=root / "work-second",
                    overlays=(OverlayMountSpec(path=ov_dir),),
                )
            self.assertTrue(second.e2fsck_verified)
            self.assertEqual(validate_ext4_image_file(second_img), image_info)
            self.assertEqual(second.sha256, img_sha)

    def test_ext4_runner_checks_pass_and_catch_failures(self) -> None:
        manifest = load_manifest(DEFAULT_MANIFEST_PATH)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            kern = root / "Image"
            kern.write_bytes(_make_arm64_image(size=512))
            ext4 = _make_fake_ext4(root / "root.ext4")
            mock_qemu = root / "mock-ext4-qemu"
            mock_qemu.write_text(
                f"#!{sys.executable}\n{MOCK_EXT4_QEMU_BODY}\n", encoding="utf-8"
            )
            mock_qemu.chmod(0o755)

            old_beh = os.environ.get("MOCK_EXT4_BEHAVIOR")
            try:
                os.environ["MOCK_EXT4_BEHAVIOR"] = "pass"
                ok = run_qemu_boot_probe(
                    manifest,
                    kernel_path=kern,
                    ext4_root_path=ext4,
                    qemu_bin=str(mock_qemu),
                    kernel_profile="phoenix-7.2-15",
                    allow_unpinned_kernel=True,
                    initramfs_provenance="frico_system_ext4_run",
                    nonce="ext4-ok-1",
                )
                self.assertTrue(ok.overall_passed, ok.failures)
                self.assertEqual(ok.root_mode, "ext4")
                self.assertEqual(ok.ext4_sha256_before, ok.ext4_sha256_after)

                for beh, failed_check in (
                    ("wrong_fstype", "ext4_root_mounted"),
                    ("rw_root", "ext4_root_readonly"),
                    ("bad_pico4_sha", "pico4_open_pkg_digests"),
                    ("mutate_disk", "ext4_image_unchanged"),
                ):
                    ext4_case = _make_fake_ext4(root / f"root-{beh}.ext4")
                    os.environ["MOCK_EXT4_BEHAVIOR"] = beh
                    rep = run_qemu_boot_probe(
                        manifest,
                        kernel_path=kern,
                        ext4_root_path=ext4_case,
                        qemu_bin=str(mock_qemu),
                        kernel_profile="phoenix-7.2-15",
                        allow_unpinned_kernel=True,
                        initramfs_provenance="frico_system_ext4_run",
                        nonce=f"ext4-{beh}",
                    )
                    self.assertFalse(rep.overall_passed, f"{beh} should fail")
                    self.assertFalse(
                        rep.checks[failed_check],
                        f"{beh} expected {failed_check} to fail",
                    )
            finally:
                if old_beh is None:
                    os.environ.pop("MOCK_EXT4_BEHAVIOR", None)
                else:
                    os.environ["MOCK_EXT4_BEHAVIOR"] = old_beh

    def test_cli_rejects_ext4_hooks_in_initramfs_mode(self) -> None:
        err_buf = io.StringIO()
        with redirect_stderr(err_buf):
            rc = cli_main(
                [
                    "run",
                    "--inputs-dir",
                    "/nonexistent",
                    "--root-mode",
                    "initramfs",
                    "--systemd-unit",
                    "multi-user.target",
                ]
            )
        self.assertEqual(rc, 1)
        self.assertIn("require --root-mode ext4", err_buf.getvalue())
        self.assertNotIn("Traceback", err_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
