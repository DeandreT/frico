# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Verify fixed GPT-root selection and its serial proof without launching QEMU."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import stat
import tempfile
from typing import cast
import unittest
from unittest.mock import patch

from frico_vm import _native_boot_bootstrap as bootstrap
from frico_vm._native_boot_console import evaluate_native_boot_console
from frico_vm._native_boot_contract import (
    DSP_HELPER_REL,
    NATIVE_LD_LIST_BASE_TARGETS,
    NativeBootError,
)
from frico_vm.manifest import load_manifest
from frico_vm.native_boot import _import_frico_target_dsp_helper_asset

if __package__:
    from .native_boot_cases.fixtures import _build_valid_native_console
else:
    from native_boot_cases.fixtures import _build_valid_native_console


class NativeGptRootTests(unittest.TestCase):
    def test_initramfs_adds_only_the_fixed_gpt_marker_with_default_dsp(self) -> None:
        manifest = replace(load_manifest(), packages=())
        with (
            tempfile.TemporaryDirectory() as temp,
            patch.object(bootstrap, "_build_native_guest_init", return_value=b"stub"),
            patch.object(
                bootstrap, "encode_cpio_newc", wraps=bootstrap.encode_cpio_newc
            ) as encode,
        ):
            root = Path(temp)
            bootstrap.build_native_bootstrap_initramfs(
                manifest,
                root,
                root / "direct.gz",
                expected_digest_paths=(DSP_HELPER_REL,),
                ld_list_targets=(),
                has_dsp_runtime_helper=True,
            )
            direct = {entry.path: entry for entry in encode.call_args.args[0]}
            bootstrap.build_native_bootstrap_initramfs(
                manifest,
                root,
                root / "gpt.gz",
                gpt_root=True,
                expected_digest_paths=(DSP_HELPER_REL,),
                ld_list_targets=(),
                has_dsp_runtime_helper=True,
            )
            gpt = {entry.path: entry for entry in encode.call_args.args[0]}
        marker = gpt.pop("native-boot-gpt-root-v1")
        self.assertEqual(marker.data, b"1\n")
        self.assertEqual(marker.mode, stat.S_IFREG | 0o400)
        self.assertEqual(gpt, direct)
        self.assertEqual(direct["native-boot-options-v1"].data, b"\0")
        self.assertIn(
            b"\nExecStart=/run/frico-native-check/probe strict --digests=4000 --ld=000 --dsp\n",
            gpt["ephemeral-run/systemd/system/frico-native-probe.service"].data,
        )
        self.assertNotIn(DSP_HELPER_REL, gpt)

    def test_initramfs_rejects_gpt_with_overlay_or_external_probes(self) -> None:
        manifest = replace(load_manifest(), packages=())
        with (
            tempfile.TemporaryDirectory() as temp,
            patch.object(bootstrap, "_build_native_guest_init") as build,
        ):
            root = Path(temp)
            for mode in ("overlay", "xr", "driver", "standalone"):
                with (
                    self.subTest(mode=mode),
                    self.assertRaisesRegex(NativeBootError, "strict native boot"),
                ):
                    bootstrap.build_native_bootstrap_initramfs(
                        manifest,
                        root,
                        root / "refused.gz",
                        expected_digest_paths=(),
                        ld_list_targets=(),
                        gpt_root=True,
                        ephemeral_overlay=mode == "overlay",
                        xr_probe_bin=root / "unused" if mode == "xr" else None,
                        xr_driver_probe_bin=root / "unused"
                        if mode == "driver"
                        else None,
                        has_standalone_session=mode == "standalone",
                    )
            build.assert_not_called()
            self.assertFalse((root / "refused.gz").exists())

    def evaluate(
        self,
        *,
        source: str | None,
        device: str,
        gpt_root: bool,
        root_opts: str = "ro,noload",
        ephemeral_overlay: bool = False,
        expected_dsp_sha256: str | None = None,
        reported_dsp_sha256: str | None = None,
    ) -> tuple[dict[str, bool], tuple[str, ...]]:
        console, digests, _, targets = _build_valid_native_console(
            ld_targets=NATIVE_LD_LIST_BASE_TARGETS, root_opts=root_opts
        )
        console = console.replace(
            "FRICO_NATIVE_ROOT_SOURCE=/dev/nvme0n1\n",
            f"FRICO_NATIVE_ROOT_SOURCE={source}\n" if source is not None else "",
        ).replace(
            "FRICO_NATIVE_ROOT_BLOCK_DEV=nvme0n1\n",
            f"FRICO_NATIVE_ROOT_BLOCK_DEV={device}\n",
        )
        if expected_dsp_sha256 is not None:
            digests[DSP_HELPER_REL] = expected_dsp_sha256
        if reported_dsp_sha256 is not None:
            console = console.replace(
                "FRICO_NATIVE_ROOT_CLEAN=1\n",
                f"FRICO_NATIVE_ROOT_CLEAN=1\nFRICO_NATIVE_DSP_HELPER_SHA256={reported_dsp_sha256}\n",
            )
        _, checks, failures, *_ = evaluate_native_boot_console(
            console,
            gpt_root=gpt_root,
            ephemeral_overlay=ephemeral_overlay,
            nonce="frico-natnonce",
            handshake_sent=True,
            qemu_exit_code=0,
            timed_out=False,
            ext4_sha256_before="c" * 64,
            ext4_sha256_after="c" * 64,
            ext4_size_before=4096,
            ext4_size_after=4096,
            profile_capabilities={
                "has_dsp_runtime_helper": expected_dsp_sha256 is not None,
                "has_standalone_session": False,
            },
            expected_guest_digests=digests,
            ld_list_targets=targets,
        )
        return checks, failures

    def test_console_proves_only_the_selected_read_only_root(self) -> None:
        for gpt_root, expected in ((False, "nvme0n1"), (True, "nvme0n1p2")):
            with self.subTest(gpt_root=gpt_root):
                _, failures = self.evaluate(
                    source=f"/dev/{expected}", device=expected, gpt_root=gpt_root
                )
                self.assertEqual(failures, ())
            other = "nvme0n1" if gpt_root else "nvme0n1p2"
            for source, device, opts in (
                (other, other, "ro,noload"),
                (expected, "nvme0n1p1", "ro,noload"),
                (expected, expected, "rw,noload"),
                (expected, expected, "ro"),
            ):
                with self.subTest(
                    gpt_root=gpt_root, source=source, device=device, opts=opts
                ):
                    checks, _ = self.evaluate(
                        source=f"/dev/{source}",
                        device=device,
                        gpt_root=gpt_root,
                        root_opts=opts,
                    )
                    self.assertFalse(checks["direct_ro_nvme_ext4_root"])

    def test_console_requires_the_source_marker_only_for_gpt(self) -> None:
        _, failures = self.evaluate(source=None, device="nvme0n1", gpt_root=False)
        self.assertEqual(failures, ())
        for source in (None, "/dev/nvme0n1"):
            with self.subTest(source=source):
                checks, _ = self.evaluate(
                    source=source, device="nvme0n1p2", gpt_root=True
                )
                self.assertFalse(checks["direct_ro_nvme_ext4_root"])

    def test_gpt_console_checks_the_pinned_default_dsp_digest(self) -> None:
        dsp_sha256 = _import_frico_target_dsp_helper_asset().DSP_RUNTIME_ELF.sha256
        for reported in (dsp_sha256, "0" * 64, None):
            with self.subTest(reported=reported):
                checks, failures = self.evaluate(
                    source="/dev/nvme0n1p2",
                    device="nvme0n1p2",
                    gpt_root=True,
                    expected_dsp_sha256=dsp_sha256,
                    reported_dsp_sha256=reported,
                )
                self.assertEqual(
                    checks["native_file_digests_match_manifest"], reported == dsp_sha256
                )
                self.assertEqual(not failures, reported == dsp_sha256)

    def test_console_rejects_gpt_with_overlay_and_non_boolean_mode(self) -> None:
        with self.assertRaisesRegex(NativeBootError, "strict native boot"):
            self.evaluate(
                source="/dev/nvme0n1p2",
                device="nvme0n1p2",
                gpt_root=True,
                ephemeral_overlay=True,
            )
        with self.assertRaisesRegex(NativeBootError, "must be a bool"):
            self.evaluate(
                source="/dev/nvme0n1p2", device="nvme0n1p2", gpt_root=cast(bool, "gpt")
            )
