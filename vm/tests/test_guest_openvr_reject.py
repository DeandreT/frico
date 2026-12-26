# SPDX-License-Identifier: MIT
"""Synthetic receipts and in-memory fixture checks; no package or VM access."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from frico_vm import guest_openvr_reject as probe
from frico_vm.guest_compose import ComposeError, directory
from frico_vm.guest_gamescope import SmokeError

NONCE = "ab" * 16


def transcript() -> list[bytes]:
    return [
        b"FRICO_KERNEL=7.2.0-pico4",
        b"FRICO_NO_NETWORK_OR_GPU=yes",
        b"FRICO_UDMABUF_NODE=0:992:660",
        b"FRICO_IDENTITY=12345:992:0000000000000000",
        b"FRICO_UDMABUF_RW=yes",
        b"FRICO_OPENVR_INPUTS=" + NONCE.encode(),
        *(
            f"FRICO_OPENVR_REJECT={NONCE} {code} 1 0 -".encode()
            for code in (110, 100, 101, 102, 104)
        ),
        f"FRICO_OPENVR_REJECT={NONCE} 105 1 1 IVRClientCore_003".encode(),
        b"FRICO_OPENVR_REAPED=yes",
        b"FRICO_INIT_RESULT=0",
        b"FRICO_SHUTDOWN=poweroff",
        b"[  11.021] reboot: Power down",
    ]


class TestRejection(unittest.TestCase):
    def test_public_source_pins(self) -> None:
        pins, packages, kernel = probe.inputs()
        self.assertEqual(len(packages), 96)
        self.assertEqual(sum(p["size"] for p in packages) + kernel.size, 143088165)
        self.assertEqual(kernel.filename, "phoenix-7.2-15-Image.gz")
        self.assertEqual(pins["expected_members"]["usr/bin/gamescope"], probe.GAME)
        self.assertEqual(
            [
                p["sha256"]
                for p in pins["packages"]
                if p["name"] == "overpressure-gamescope"
            ],
            ["8fc066cde3ab95650cbf830f3a51f7495e389fae4e79414a83dabe6c4e6e62dc"],
        )

    def test_protocol(self) -> None:
        lines = transcript()
        probe.evaluate(0, b"\r\n".join(lines), NONCE)
        for i in range(len(lines)):
            with self.subTest(missing=i), self.assertRaises(SmokeError):
                probe.evaluate(0, b"\n".join(lines[:i] + lines[i + 1 :]), NONCE)
        for i in range(len(lines) - 1):
            with self.subTest(duplicate=i), self.assertRaises(SmokeError):
                probe.evaluate(0, b"\n".join(lines[: i + 1] + lines[i:]), NONCE)

    def test_wrong_outcome(self) -> None:
        data = b"\n".join(transcript())
        for old, new in (
            (b"104 1 0 -", b"104 1 1 IVRClientCore_003"),
            (b"101 1 0 -", b"102 1 0 -"),
            (b"105 1 1", b"105 0 1"),
            (b"IVRClientCore_003", b"IVRClientCore_004"),
            (b"FRICO_OPENVR_REAPED=yes", b"Failed to create backend."),
            (b"FRICO_INIT_RESULT=0", b"FRICO_INIT_RESULT=1"),
            (b"FRICO_IDENTITY=12345", b"FRICO_IDENTITY=0"),
        ):
            with self.subTest(old=old), self.assertRaises(SmokeError):
                probe.evaluate(0, data.replace(old, new), NONCE)
        with self.assertRaises(SmokeError):
            probe.evaluate(1, data, NONCE)
        with self.assertRaises(SmokeError):
            probe.evaluate(0, data, "00" * 16)
        with self.assertRaisesRegex(SmokeError, "case_105_diagnostic"):
            probe.evaluate(0, b"FRICO_OPENVR_FAILURE=105 diagnostic\n" + data, NONCE)

    def test_disjoint_paths_and_one_export_location(self) -> None:
        # Record the plan without assembling an initramfs.
        with patch.object(probe.gfx, "Initrd", autospec=True) as initrd:
            layer = initrd.return_value
            layer.entries = {}
            tools = probe.Helpers(b"supervisor", b"reject", b"empty")
            probe.add_controls(layer, tools, NONCE)
            paths = {c.args[0]: c.args[1] for c in layer.file.call_args_list}
            self.assertEqual(
                [k for k, v in paths.items() if v == b"reject"],
                ["opt/steamvr/bin/linuxarm64/vrclient.so"],
            )
            self.assertEqual(paths["opt/decoy/bin/linux64/vrclient.so"], b"empty")
            self.assertEqual(
                paths["opt/no-export/bin/linuxarm64/vrclient.so"], b"empty"
            )
            self.assertEqual(
                layer.put.call_args.args[0], "opt/no-client/bin/linuxarm64"
            )
            layer.entries = {"opt/absent": 1}
            with self.assertRaises(SmokeError):
                probe.add_controls(layer, tools, NONCE)

    def test_synthetic_helper_pin_and_link_refusal(self) -> None:
        data = b"\x7fELF\x02\x01" + bytes(10) + b"\x03\x00\xb7\x00" + bytes(44)
        digest = hashlib.sha256(data).hexdigest()
        with tempfile.TemporaryDirectory() as tmp, directory(Path(tmp)) as parent:
            path = Path(tmp) / "test"
            path.write_bytes(data)
            path.chmod(0o600)
            self.assertEqual(probe.library(parent, "test", 64, digest), data)
            with self.assertRaises(SmokeError):
                probe.library(parent, "test", 64, "0" * 64)
            path.chmod(0o666)
            with self.assertRaises(SmokeError):
                probe.library(parent, "test", 64, digest)
            path.chmod(0o600)
            (Path(tmp) / "link").symlink_to(path)
            with self.assertRaises(ComposeError):
                probe.library(parent, "link", 64, digest)
            (Path(tmp) / "hard").hardlink_to(path)
            with self.assertRaises(SmokeError):
                probe.library(parent, "test", 64, digest)

    def test_synthetic_input_changed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, directory(Path(tmp)) as parent:
            path = Path(tmp) / "synthetic"
            path.write_bytes(b"abc")
            pin: probe.gfx._ArchivePin = {
                "filename": "synthetic",
                "size": 3,
                "sha256": hashlib.sha256(b"abc").hexdigest(),
            }
            probe.unchanged(parent, [pin])
            path.write_bytes(b"abd")
            with self.assertRaises(SmokeError):
                probe.unchanged(parent, [pin])

    def test_refuse_root_before_any_input(self) -> None:
        with (
            patch.object(probe.os, "geteuid", return_value=0),
            patch.object(probe, "inputs") as inputs,
            contextlib.redirect_stdout(io.StringIO()) as output,
        ):
            self.assertEqual(
                probe.main(
                    ["--inputs-dir", "a", "--helpers-dir", "b", "--work-dir", "c"]
                ),
                1,
            )
            inputs.assert_not_called()
            self.assertEqual(json.loads(output.getvalue())["reason"], "root_host")
