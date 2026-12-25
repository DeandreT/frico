# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Unmocked producer-to-VM-host integration tests for board-layer composition."""

from __future__ import annotations

import fcntl
import functools
import gzip
import hashlib
import importlib
import json
import os
from pathlib import Path
import shutil
import struct
import sys
import tempfile
from types import ModuleType
import unittest
from unittest import mock

from frico_vm import _board_layer as board_mod
from frico_vm import guest_compose_btrfs as btrfs
from frico_vm.guest_compose import REPO, ComposeError
from frico_vm.guest_compose_btrfs import Bootstrap, VerifiedVolume


def _load_optional_native_modules() -> (
    tuple[ModuleType, ModuleType, ModuleType, ModuleType] | None
):
    native_src = str(REPO / "native" / "src")
    native_tests = str(REPO / "native" / "tests")
    for entry in (native_src, native_tests):
        if entry not in sys.path:
            sys.path.insert(0, entry)
    try:
        bl_mod = importlib.import_module("frico_native.board_layer")
        builder_mod = importlib.import_module("frico_native.builder")
        bl_fixtures = importlib.import_module("_board_layer_fixtures")
        native_fixtures = importlib.import_module("fixtures")
    except ImportError:
        return None
    return bl_mod, builder_mod, bl_fixtures, native_fixtures


_NATIVE_MODS = _load_optional_native_modules()


def _make_sealed_memfd(payload: bytes) -> int:
    writer = os.memfd_create("test-int-sealed", os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
    try:
        os.write(writer, payload)
        fcntl.fcntl(writer, board_mod.F_ADD_SEALS, board_mod.REQUIRED_SEALS)
        return os.open(f"/proc/self/fd/{writer}", os.O_RDONLY | os.O_CLOEXEC)
    finally:
        os.close(writer)


def _fake_static_aarch64_elf() -> bytes:
    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + (b"\x00" * 8)
    ehdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH", 2, 183, 1, 0x400078, 64, 0, 0, 64, 56, 1, 64, 0, 0
    )
    phdr = struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, 136, 136, 4096)
    return ehdr + phdr + (b"\x00" * 16)


def _decode_cpio_names(initrd_path: Path) -> dict[str, bytes]:
    raw = gzip.decompress(initrd_path.read_bytes())
    entries: dict[str, bytes] = {}
    pos = 0
    while pos < len(raw):
        assert raw[pos : pos + 6] == b"070701"
        namesize = int(raw[pos + 94 : pos + 102], 16)
        filesize = int(raw[pos + 54 : pos + 62], 16)
        pos += 110
        name = raw[pos : pos + namesize - 1].decode("utf-8")
        pos = (pos + namesize + 3) & ~3
        data = raw[pos : pos + filesize]
        pos = (pos + filesize + 3) & ~3
        if name == "TRAILER!!!":
            break
        entries[name] = data
    return entries


@unittest.skipUnless(
    _NATIVE_MODS is not None,
    "frico_native.board_layer producer not present in this tree",
)
class TestProducerToVmHostIntegration(unittest.TestCase):
    def test_unmocked_producer_export_to_sealed_vm_host_and_tamper_refusal(
        self,
    ) -> None:
        assert _NATIVE_MODS is not None
        bl_mod, builder_mod, bl_fixtures, native_fixtures = _NATIVE_MODS
        if shutil.which("dtc") is None:
            self.skipTest("dtc unavailable")
        for tool in ("mke2fs", "e2fsck", "debugfs"):
            if not (Path("/usr/bin") / tool).is_file() and shutil.which(tool) is None:
                self.skipTest(f"{tool} unavailable")

        with tempfile.TemporaryDirectory(prefix="frico-vm-bl-int-") as td:
            root = Path(td)
            scratch = root / "scratch"
            scratch.mkdir(mode=0o700)
            work = root / "work"
            work.mkdir(mode=0o700)
            kdir = root / "kernel"
            pdir = root / "pkgs"
            bundle = root / "bundle"
            export_dir = root / "board-export"

            with (
                bl_fixtures.helper_pin_env(root),
                bl_fixtures.synthetic_default_catalog(pdir) as (sums_path, sums_sha),
            ):
                kpin = native_fixtures.build_complete_integration_kernel_dir(kdir)
                base_dir, _ = native_fixtures.populate_full_pico4_runtime_base(
                    root / "base", include_wireplumber_template=True
                )
                builder_mod.build_native_bundle(
                    kernel_dir=kdir,
                    pkg_dir=pdir,
                    out_dir=bundle,
                    sha256sums_path=sums_path,
                    work_dir=root / "w-bundle",
                    base_dir=base_dir,
                    include_manager_profile=True,
                    include_standalone_session=True,
                    include_wifi=True,
                    include_audio=True,
                    kernel_pin_spec=kpin,
                    expected_sha256sums_sha256=sums_sha,
                    verify_integration_pins=False,
                )
                export_res = bl_mod.export_board_layer(
                    bundle,
                    export_dir,
                    work_dir=root / "w-export",
                    kernel_pin_spec=kpin,
                    verify_integration_pins=False,
                )
                manifest_sha = str(export_res["manifest_sha256"])
                self.assertEqual(export_res["overlay_root"], "/overlay")

                # 1. Default unpatched verifier enforces production pins and refuses synthetic kernel.
                with (
                    self.assertRaises(ComposeError) as prod_ctx,
                    board_mod.open_verified_board_layer(
                        export_dir,
                        bundle=bundle,
                        expected_manifest_sha256=manifest_sha,
                        scratch=scratch,
                    ),
                ):
                    pass
                self.assertEqual(str(prod_ctx.exception), "board_layer_verification")

                # 2. Binding only the synthetic kernel fixture pin onto the real verify_board_layer
                # exercises the full unmocked producer verifier + canonical index parser + host sealing.
                bound_verify = functools.partial(
                    bl_mod.verify_board_layer,
                    kernel_pin_spec=kpin,
                    verify_integration_pins=False,
                )
                # Also verify read-only 0500/0400 export permissions work end-to-end.
                for fname in board_mod.BOARD_EXPORT_FILES:
                    os.chmod(export_dir / fname, 0o400)
                os.chmod(export_dir, 0o500)

                vol_bytes = b"V" * 65536
                vol_sha = hashlib.sha256(vol_bytes).hexdigest()
                vol_fd = _make_sealed_memfd(vol_bytes)
                kernel_gz = root / "Image.gz"
                kernel_gz.write_bytes(gzip.compress(b"KERNEL-INT"))
                init_elf = _fake_static_aarch64_elf()
                init_path = root / "compose-init"
                init_path.write_bytes(init_elf)
                init_sha = hashlib.sha256(init_elf).hexdigest()

                try:
                    with (
                        mock.patch.object(bl_mod, "verify_board_layer", bound_verify),
                        board_mod.open_verified_board_layer(
                            export_dir,
                            bundle=bundle,
                            expected_manifest_sha256=manifest_sha,
                            scratch=scratch,
                        ) as verified_board,
                    ):
                        self.assertEqual(
                            verified_board.index_summary.features,
                            ("audio", "manager", "standalone", "wifi"),
                        )
                        self.assertEqual(
                            verified_board.index_summary.audio_units,
                            (
                                "pipewire.service",
                                "wireplumber.service",
                                "wireplumber@.service",
                            ),
                        )
                        self.assertGreater(verified_board.index_summary.leaves, 0)

                        def _mock_qemu(
                            command: list[str],
                            *,
                            fds: tuple[int, ...],
                            cwd: Path,
                            timeout: float,
                            clean_env: bool = False,
                        ) -> tuple[int, None, bytes]:
                            del fds, cwd, timeout, clean_env
                            initrd = Path(command[command.index("-initrd") + 1])
                            cpio = _decode_cpio_names(initrd)
                            nonce = (
                                cpio["compose-options"].decode("ascii").split(" ", 1)[0]
                            )
                            receipt = board_mod.compute_board_receipt_sha256(
                                nonce=nonce,
                                subvolid=5,
                                volume_sha256=vol_sha,
                                board_image_bytes=verified_board.image_bytes,
                                board_image_sha256=verified_board.image_sha256,
                                board_index_sha256=verified_board.index_sha256,
                                features_csv=verified_board.index_summary.features_csv,
                                leaves=verified_board.index_summary.leaves,
                                shared=2,
                                metadata_fixture=False,
                            )
                            console = (
                                f"FRICO_COMPOSE_BTRFS_BOARD {nonce} pass 5 "
                                f"{verified_board.index_summary.leaves} 2 0 {receipt}\n"
                                f"FRICO_COMPOSE_BTRFS_BOARD {nonce} shutdown\n"
                                "reboot: Power down\n"
                            ).encode("ascii")
                            return 0, None, console

                        with (
                            mock.patch.object(
                                btrfs,
                                "_kernel_image",
                                side_effect=lambda _src, dst: dst.write_bytes(
                                    b"KERNEL"
                                ),
                            ),
                            mock.patch.object(
                                btrfs, "run_bounded_fds", side_effect=_mock_qemu
                            ),
                        ):
                            report = btrfs.compose_verified_volume_with_board_layer(
                                VerifiedVolume(vol_fd, len(vol_bytes), vol_sha, 5),
                                Bootstrap(kernel_gz, init_path, init_sha),
                                verified_board,
                                work,
                                timeout=20,
                            )
                    self.assertTrue(report["passed"], report)
                    self.assertEqual(
                        report["board_features"],
                        ["audio", "manager", "standalone", "wifi"],
                    )
                    self.assertEqual(
                        report["board_audio_units"],
                        [
                            "pipewire.service",
                            "wireplumber.service",
                            "wireplumber@.service",
                        ],
                    )
                    self.assertTrue(report["board_byte_identical"])
                    self.assertFalse(report["board_layer_executed"])
                    self.assertNotIn(str(root), json.dumps(report))

                    # 3. Post-export tampering of board-layer.ext4 is refused.
                    os.chmod(export_dir, 0o700)
                    img_path = export_dir / board_mod.BOARD_LAYER_IMAGE
                    os.chmod(img_path, 0o600)
                    raw_img = bytearray(img_path.read_bytes())
                    raw_img[-1] ^= 0xFF
                    img_path.write_bytes(bytes(raw_img))
                    with (
                        mock.patch.object(bl_mod, "verify_board_layer", bound_verify),
                        self.assertRaises(ComposeError) as tamper_ctx,
                        board_mod.open_verified_board_layer(
                            export_dir,
                            bundle=bundle,
                            expected_manifest_sha256=manifest_sha,
                            scratch=scratch,
                        ),
                    ):
                        pass
                    self.assertEqual(
                        str(tamper_ctx.exception), "board_layer_verification"
                    )
                finally:
                    os.close(vol_fd)
                    os.chmod(export_dir, 0o700)
                    for fname in board_mod.BOARD_EXPORT_FILES:
                        p = export_dir / fname
                        if p.exists():
                            os.chmod(p, 0o600)


if __name__ == "__main__":
    unittest.main()
