# SPDX-License-Identifier: MIT
"""Offline initramfs and console fixtures. No QEMU or guest binary execution."""

import io
import stat
import unittest

from frico_vm.guest_fex_openxr import (
    ARM_INTERP,
    SERVICE,
    check_launch_paths,
    evaluate,
    native_mode,
)
from frico_vm.guest_gamescope import Initrd, SmokeError

CONSOLE = b"""FRICO_KERNEL=7.2.0-pico4
FRICO_NO_NETWORK_OR_GPU=yes
FRICO_UDMABUF_NODE=0:992:660
FXR ENOEXEC absent XR_ERROR_RUNTIME_FAILURE
FXR live 32 28 00:19 101 4000000 63000
FXR Monado v25.1.0 Simulated HMD READY BEGIN LOCAL VIEW stereo STOPPING END destroyed
FRICO_INIT_RESULT=0
FRICO_SHUTDOWN=poweroff
[  44.500000] reboot: Power down
"""


class GuestOpenXR(unittest.TestCase):
    def test_unprivileged_launch_paths(self) -> None:
        archive = Initrd(io.BytesIO())
        archive.link("lib", "usr/lib")
        for name in (
            ARM_INTERP,
            SERVICE,
            "usr/lib/libc.so.6",
            "usr/share/vulkan/icd.d/lvp.json",
        ):
            archive.file(name, b"", native_mode(name))
        for name in (
            "usr/bin/FEX",
            "usr/bin/FEXServer",
            "probe",
            "init",
            "guest-run",
            "rootfs/lib64/ld-linux-x86-64.so.2",
        ):
            archive.file(name, b"", 0o755)
        check_launch_paths(archive)
        for name in ("usr/lib/libc.so.6", "usr/share/vulkan/icd.d/lvp.json"):
            self.assertEqual(archive.entries[name], stat.S_IFREG | 0o644)
        for name in (
            ARM_INTERP,
            "rootfs/lib64/ld-linux-x86-64.so.2",
            "usr",
            "usr/lib",
            "usr/bin",
            "rootfs",
            "rootfs/lib64",
        ):
            original = archive.entries[name]
            archive.entries[name] = original & ~0o111
            with self.subTest(name=name), self.assertRaises(SmokeError):
                check_launch_paths(archive)
            archive.entries[name] = original

    def test_complete(self) -> None:
        result = evaluate(0, CONSOLE.replace(b"\n", b"\r\n"))
        self.assertEqual(result["shared_inode"], 101)
        self.assertEqual(result["separation_um"], 63000)

    def test_missing_or_repeated(self) -> None:
        for line in CONSOLE.splitlines(keepends=True):
            for replacement in (b"", line * 2):
                with (
                    self.subTest(line=line, replacement=replacement),
                    self.assertRaises(SmokeError),
                ):
                    evaluate(0, CONSOLE.replace(line, replacement))

    def test_failed_or_inconsistent(self) -> None:
        with self.assertRaises(SmokeError):
            evaluate(1, CONSOLE)
        for before, after in (
            (b"32 28", b"28 28"),
            (b"101", b"0"),
            (b"63000", b"0"),
            (b"63000", b"250000"),
            (b"v25.1.0", b"v25.2.0"),
            (b"XR_ERROR_RUNTIME_FAILURE", b"XR_ERROR_RUNTIME_UNAVAILABLE"),
        ):
            with self.subTest(before=before), self.assertRaises(SmokeError):
                evaluate(0, CONSOLE.replace(before, after))
