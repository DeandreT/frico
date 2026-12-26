# SPDX-License-Identifier: MIT
"""Synthetic USB root selection, archive and evidence checks."""

from contextlib import nullcontext
from dataclasses import replace
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, call, patch

from frico_vm import _native_android as android
from frico_vm import _native_boot_bootstrap as bootstrap
from frico_vm import _native_boot_init as init
from frico_vm import _package_snapshot, native_boot
from frico_vm._native_boot_console import parse_native_boot_console
from frico_vm._native_boot_services import (
    evaluate_ephemeral_overlay_services,
    usb_witness,
)
from frico_vm.manifest import load_manifest

from tests.native_android_qemu import qualify

_SERIAL = """FRICO_NATIVE_USB_ROOT=FRICO-USB-ROOT-1 8:0 xhci_hcd usb-storage 08:06:50 removable ro
FRICO_NATIVE_OVERLAY_UPPER_EMPTY=1
FRICO_NATIVE_BOOTSTRAP_OVERLAY=1
FRICO_NATIVE_BOOTSTRAP_SWITCH_ROOT=1
FRICO_NATIVE_ROOT_FSTYPE=overlay
FRICO_NATIVE_ROOT_OPTS=rw,relatime,rw,lowerdir=/run/frico-native-lower,upperdir=/ephemeral-state/upper,workdir=/ephemeral-state/work,uuid=on
FRICO_NATIVE_RUN_FSTYPE=tmpfs
FRICO_NATIVE_LOWER_FSTYPE=ext4
FRICO_NATIVE_LOWER_SOURCE=/dev/sda
FRICO_NATIVE_LOWER_DEV_MAJMIN=8:0
FRICO_NATIVE_LOWER_BLOCK_DEV=sda
FRICO_NATIVE_LOWER_OPTS=ro,relatime,ro,norecovery
FRICO_NATIVE_LOWER_WRITE_RC=1
FRICO_NATIVE_OVERLAY_WRITE_RC=0
FRICO_VM_HANDSHAKE_PONG=test
FRICO_NATIVE_USB_LIVE=test 8:0 tmpfs
FRICO_VM_RESULT=PASS
"""


class UsbRoot(unittest.TestCase):
    def test_collector_failure_preserves_first_cause_and_both_postchecks(self) -> None:
        fixture = Mock(
            passed=True,
            kernel_path="kernel",
            kernel_sha256="a" * 64,
            ext4_path="original",
            ext4_size_bytes=396361728,
            ext4_sha256="2a6945f8d80bdb388ca474ac1e43f468838524c87b4dc7ae53289f0622cffac3",
            expected_guest_digests={},
            ld_list_targets=(),
            profile_capabilities={},
        )
        failure = native_boot.NativeBootError("collector")
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.object(
                native_boot, "verify_native_boot_inputs", return_value=fixture
            ),
            patch.object(
                _package_snapshot,
                "verified_package_path",
                side_effect=[nullcontext(Path("kernel")), nullcontext(Path("private"))],
            ),
            patch.object(native_boot, "_decompress_gzip_kernel"),
            patch.object(
                native_boot,
                "build_native_bootstrap_initramfs",
                return_value=(None, "b" * 64, 4096, {}),
            ) as build,
            patch.object(android, "run_android", side_effect=failure) as launch,
            patch.object(
                native_boot,
                "_measure_native_ext4",
                side_effect=[OSError("fixture"), (1, "changed")],
            ) as measure,
            self.assertRaisesRegex(native_boot.NativeBootError, "collector") as error,
        ):
            qualify(
                Path("bundle"),
                Path("inputs"),
                Path(tmp),
                android.AndroidCapture(),
                usb_root=True,
            )
        self.assertIs(error.exception, failure)
        self.assertTrue(build.call_args.kwargs["usb_root"])
        self.assertTrue(launch.call_args.kwargs["usb_root"])
        self.assertEqual(
            measure.call_args_list, [call(Path("private")), call(Path("original"))]
        )
        self.assertEqual(len(vars(failure)["__notes__"]), 2)

    def test_only_devices_change(self) -> None:
        default = android._command(4, 5, 6, 7)
        usb = android._command(4, 5, 6, 7, usb_root=True)
        self.assertEqual(default[:-4], usb[:-4])
        self.assertEqual(
            usb[-4:],
            [
                "-device",
                "qemu-xhci,id=xhci",
                "-device",
                "usb-storage,bus=xhci.0,port=1,drive=frico-native-raw,removable=on,serial=FRICO-USB-ROOT-1",
            ],
        )
        self.assertFalse(any("nvme" in s or "usb-host" in s for s in usb))
        nodes = [
            json.loads(usb[i + 1]) for i, arg in enumerate(usb) if arg == "-blockdev"
        ]
        self.assertEqual([n["read-only"] for n in nodes], [True, True])
        self.assertEqual(nodes[0]["filename"], "/proc/self/fd/6")
        self.assertEqual(nodes[1]["node-name"], "frico-native-raw")

    def test_reject_other_profiles_before_inputs(self) -> None:
        with patch.object(native_boot, "verify_native_boot_inputs") as verify:
            for capture, stock_user in (
                (None, False),
                (android.AndroidCapture(), False),
                (None, True),
            ):
                with self.assertRaises(native_boot.NativeBootError):
                    native_boot.run_native_filesystem_boot_check(
                        Path("bundle"),
                        Path("inputs"),
                        usb_root=True,
                        android=capture,
                        stock_user=stock_user,
                    )
            verify.assert_not_called()

    def test_archive_and_feature(self) -> None:
        with (
            tempfile.TemporaryDirectory() as temp,
            patch.object(init, "_build_static", return_value=b"stub") as build,
            patch.object(
                bootstrap, "encode_cpio_newc", wraps=bootstrap.encode_cpio_newc
            ) as encode,
        ):
            root = Path(temp)

            def make(
                usb: bool, *, gpt: bool = False, android_user: bool = True
            ) -> dict[str, bootstrap.CpioEntry]:
                bootstrap.build_native_bootstrap_initramfs(
                    replace(load_manifest(), packages=()),
                    root,
                    root / f"{usb}.gz",
                    stock_user=True,
                    vendor_default=True,
                    ephemeral_overlay=True,
                    request_logind=True,
                    android_user=android_user,
                    usb_root=usb,
                    gpt_root=gpt,
                    expected_digest_paths=(),
                    ld_list_targets=(),
                )
                return {entry.path: entry for entry in encode.call_args.args[0]}

            with self.assertRaises(native_boot.NativeBootError):
                make(True, gpt=True)
            with self.assertRaises(native_boot.NativeBootError):
                make(True, android_user=False)
            build.assert_not_called()
            normal = make(False)
            self.assertEqual(build.call_args.args[1], ["--features", "android-user"])
            usb = make(True)
            self.assertEqual(build.call_args.args[1], ["--features", "usb-root"])
            self.assertEqual(usb.pop("native-boot-usb-root-v1").data, b"1\n")
            self.assertEqual(usb, normal)
            self.assertEqual(usb["native-boot-options-v1"].data, b"Q")

    def test_unique_ordered_storage_witness(self) -> None:
        self.assertTrue(usb_witness(_SERIAL, "test"))
        self.assertFalse(usb_witness(_SERIAL, "different"))
        for row in _SERIAL.splitlines():
            if "USB_" in row or "LOWER_DEV_MAJMIN" in row:
                self.assertFalse(usb_witness(_SERIAL + row, "test"))
                self.assertFalse(usb_witness(_SERIAL.replace(row, ""), "test"))
        for value in (
            "08:06:50",
            "removable",
            "FRICO-USB-ROOT-1",
            "8:0",
            "tmpfs",
            "xhci_hcd",
            "usb-storage",
        ):
            self.assertFalse(usb_witness(_SERIAL.replace(value, "other"), "test"))

    def test_mount_contract(self) -> None:
        def passes(text: str, usb: bool = True) -> bool:
            checks, _, _ = evaluate_ephemeral_overlay_services(
                parse_native_boot_console(text), {}, usb_root=usb
            )
            return all(
                checks[key]
                for key in (
                    "ephemeral_overlay_and_lower_ro_ext4",
                    "lower_ro_disk_write_blocked",
                    "ephemeral_overlay_ram_writable",
                )
            )

        self.assertTrue(passes(_SERIAL))
        self.assertFalse(passes(_SERIAL, False))
        for before, after in (
            ("sda", "nvme0n1"),
            ("SOURCE=/dev/sda", "SOURCE=/dev/sda1"),
            ("MAJMIN=8:0", "MAJMIN=8:1"),
            ("ro,relatime", "rw,relatime"),
            ("norecovery", "sync"),
            ("upperdir=/ephemeral-state", "upperdir=/other"),
            ("LOWER_WRITE_RC=1", "LOWER_WRITE_RC=0"),
            ("OVERLAY_WRITE_RC=0", "OVERLAY_WRITE_RC=1"),
        ):
            self.assertFalse(passes(_SERIAL.replace(before, after)), before)
