# SPDX-License-Identifier: MIT
"""Fixed guest graphics transport controls, without launching QEMU."""

from __future__ import annotations

from contextlib import redirect_stdout
import hashlib
import importlib
from io import BytesIO, StringIO
import json
from pathlib import Path
import subprocess
from types import ModuleType
import unittest
from unittest.mock import patch

from frico_vm import curated_boot_user_graphics as graphics
from frico_vm.curated_boot_driver import KERNEL_CMDLINE, build_curated_boot_qemu_command
from frico_vm.curated_boot_user_graphics import POLICY, _read_frames
from frico_vm.guest_gamescope import SmokeError

Image: ModuleType | None
try:
    Image = importlib.import_module("PIL.Image")
except ImportError:
    Image = None

NONCE = "a" * 32
CONTEXT = "b" * 64
MANIFEST = "c" * 64
BOOT_START = f"FRICO_COMPOSE_BOOT {NONCE} handoff {CONTEXT}\n".encode()
BOOT_PASS = f"FRICO_COMPOSE_BOOT {NONCE} pass {CONTEXT}\n".encode()
GRAPHICS = f"FRICO_USER_GRAPHICS {NONCE} {POLICY} {CONTEXT} {MANIFEST}\n".encode()


def frame_packet(color: str, *, width: int = 320) -> bytes:
    assert Image is not None
    output = BytesIO()
    Image.new("RGB", (width, 240), color).save(output, format="PNG")
    data = output.getvalue()
    head = f"FRICO_USER_GRAPHICS_FRAME {len(data)} {hashlib.sha256(data).hexdigest()}\n"
    rows = [data[i : i + 64].hex() for i in range(0, len(data), 64)]
    return (head + "\n".join(rows) + "\nFRICO_USER_GRAPHICS_END\n").encode()


class TestGraphicsTransport(unittest.TestCase):
    def test_only_graphics_uses_the_larger_qemu_memory_budget(self) -> None:
        with patch(
            "frico_vm.curated_boot_qemu._check_qemu_binary",
            return_value="/usr/bin/qemu-system-aarch64",
        ):
            ordinary = build_curated_boot_qemu_command(
                kernel_image=Path("/fixture/Image"),
                initramfs=Path("/fixture/initrd"),
                volume_fd=3,
            )
            graphics_cmd = build_curated_boot_qemu_command(
                kernel_image=Path("/fixture/Image"),
                initramfs=Path("/fixture/initrd"),
                volume_fd=3,
                user_graphics=True,
            )
        memory = ordinary.index("-m") + 1
        self.assertEqual(ordinary[memory], "768M")
        self.assertEqual(graphics_cmd[memory], "2304M")
        self.assertEqual(ordinary[:memory], graphics_cmd[:memory])
        self.assertEqual(ordinary[memory + 1 :], graphics_cmd[memory + 1 :])
        self.assertEqual(
            graphics_cmd[graphics_cmd.index("-append") + 1], KERNEL_CMDLINE
        )

    def test_missing_pillow_refuses_before_staging_or_compilation(self) -> None:
        sentinel = "/private/unused-input-path"
        options = [
            "--packages",
            sentinel,
            "--user-service-packages",
            sentinel,
            "--gamescope-packages",
            sentinel,
            "--kernel-gzip",
            sentinel,
            "--work-dir",
            sentinel,
        ]
        captured = StringIO()
        with (
            patch.dict("sys.modules", {"PIL": None, "PIL.Image": None}),
            patch.object(graphics, "private_work_dir") as work_dir,
            patch.object(graphics, "verify_guest_source_bundle") as verify_bundle,
            patch.object(graphics, "_build") as build,
            patch.object(graphics, "prepare_curated_fixture") as fixture,
            redirect_stdout(captured),
        ):
            code = graphics.main(options)
        self.assertEqual(code, 1)
        work_dir.assert_not_called()
        verify_bundle.assert_not_called()
        build.assert_not_called()
        fixture.assert_not_called()
        raw = captured.getvalue()
        self.assertNotIn(sentinel, raw)
        self.assertEqual(
            json.loads(raw),
            {
                "error": "missing_pillow",
                "graphics_protocol": POLICY,
                "passed": False,
            },
        )

    def test_read_frames_refuses_missing_pillow_cleanly(self) -> None:
        payload = b"\x89PNG\r\n\x1a\n" + b"\x00" * 16
        head = f"FRICO_USER_GRAPHICS_FRAME {len(payload)} {hashlib.sha256(payload).hexdigest()}\n"
        packet = (head + payload.hex() + "\nFRICO_USER_GRAPHICS_END\n").encode()
        with (
            patch.dict("sys.modules", {"PIL": None, "PIL.Image": None}),
            self.assertRaisesRegex(SmokeError, "^missing_pillow$"),
        ):
            _read_frames(
                BOOT_START + GRAPHICS + packet + packet + BOOT_PASS,
                nonce=NONCE,
                manifest=MANIFEST,
                verifier=Path("/fixed/test"),
            )

    @unittest.skipIf(Image is None, "Pillow is required for PNG frame checks")
    def test_exact_pair_is_delivered_to_the_rust_verdict(self) -> None:
        first, second = frame_packet("blue"), frame_packet("green")
        with patch("frico_vm.curated_boot_user_graphics.subprocess.run") as run:
            run.return_value = subprocess.CompletedProcess([], 0, b"70000 5520\n", b"")
            frames = _read_frames(
                BOOT_START + GRAPHICS + first + second + BOOT_PASS,
                nonce=NONCE,
                manifest=MANIFEST,
                verifier=Path("/fixed/test"),
            )
        delivered = run.call_args.kwargs["input"]
        self.assertEqual(delivered[:4], b"\x00\x00\xff\xff")
        self.assertEqual(delivered[-4:], b"\x00\x80\x00\xff")
        self.assertEqual(len(delivered), 2 * 320 * 240 * 4)
        self.assertEqual(frames["repainted_pixels"], 5520)

    @unittest.skipIf(Image is None, "Pillow is required for PNG frame checks")
    def test_context_duplicate_packet_and_wrong_geometry_are_refused(self) -> None:
        first, second = frame_packet("blue"), frame_packet("green")
        for console in (
            BOOT_START + BOOT_PASS + GRAPHICS + first + second,
            BOOT_START + GRAPHICS + first + second + second + BOOT_PASS,
            BOOT_START
            + GRAPHICS.replace(MANIFEST.encode(), b"d" * 64)
            + first
            + second
            + BOOT_PASS,
            BOOT_START
            + GRAPHICS
            + first
            + frame_packet("green", width=319)
            + BOOT_PASS,
            BOOT_START + GRAPHICS + second + BOOT_PASS,
        ):
            with self.subTest(length=len(console)), self.assertRaises(SmokeError):
                _read_frames(
                    console,
                    nonce=NONCE,
                    manifest=MANIFEST,
                    verifier=Path("/fixed/test"),
                )
