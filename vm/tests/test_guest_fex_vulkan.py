# SPDX-License-Identifier: MIT
"""Offline evidence and package admission tests for the FEX Vulkan VM."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from frico_vm import guest_fex_vulkan as v


class VulkanBridge(unittest.TestCase):
    def test_bridge(self) -> None:
        colors = bytes.fromhex("00ff00ffff0000ff")
        pixels = bytes.fromhex("ff0000ff" * 8 + "00ff00ff" * 8) * 8
        records = [
            b"VK: 7.2.0-pico4 aarch64 4096 ENOEXEC",
            b"VK: mapped FEX x86-64 guest-thunk arm64-host-thunk arm64-loader arm64-lavapipe",
            b"VK: pixels " + pixels.hex().encode(),
            b"VK: missing-ICD incompatible-driver",
            b"VK: missing-thunk dlopen-failed",
            b"[    2.0] reboot: Power down",
        ]
        log = b"\r\n".join(records)
        self.assertEqual(v.evaluate(0, log, colors)["pixels_sha256"], v.sha256(pixels))
        for record in records:
            with self.subTest(record=record[:25]), self.assertRaises(v.SmokeError):
                v.evaluate(0, log.replace(record, b""), colors)
        for marker in (
            b"4096",
            b"guest-thunk",
            b"arm64-host-thunk",
            b"arm64-loader",
            b"arm64-lavapipe",
            b"ENOEXEC",
            b"ff0000ff",
        ):
            with self.subTest(marker=marker), self.assertRaises(v.SmokeError):
                v.evaluate(0, log.replace(marker, b"bad"), colors)
        with self.assertRaises(v.SmokeError):
            v.evaluate(1, log, colors)
        with self.assertRaises(v.SmokeError):
            v.evaluate(0, log, bytes(range(8)))
        with self.assertRaises(v.SmokeError):
            v.evaluate(0, log, bytes(8))

    def test_wrong_architecture(self) -> None:
        x86 = b"\x7fELF\x02\x01\x01" + bytes(11) + b"\x3e\x00"
        v.machine(x86, 62)
        with self.assertRaisesRegex(v.SmokeError, "wrong_library_arch"):
            v.machine(x86, 183)

    def test_tampered_archive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "file").write_bytes(b"bad")
            with (
                v.directory(base) as fd,
                self.assertRaisesRegex(v.SmokeError, "input_pin"),
            ):
                v.copy(fd, base, "file", 3, v.sha256(b"abc"))
