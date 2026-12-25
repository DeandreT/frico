# SPDX-License-Identifier: MIT
"""Fixed guest graphics transport controls, without launching QEMU."""

from __future__ import annotations

from contextlib import nullcontext, redirect_stdout
import hashlib
import importlib
from io import BytesIO, StringIO
import json
from pathlib import Path
import subprocess
from types import ModuleType, SimpleNamespace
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

    def test_read_frames_verdict_classification_and_privacy(self) -> None:
        secret = "/private/secret/verifier.log"
        if Image is not None:
            pair = frame_packet("blue") + frame_packet("green")
            decode_ctx = nullcontext()
        else:
            raw = b"\x89PNG\r\n\x1a\n" + b"\x00" * 16
            digest = hashlib.sha256(raw).hexdigest()
            head = f"FRICO_USER_GRAPHICS_FRAME {len(raw)} {digest}\n"
            pair = (head + raw.hex() + "\nFRICO_USER_GRAPHICS_END\n").encode() * 2
            decode_ctx = patch.object(
                graphics,
                "decode_png_rgba",
                return_value=SimpleNamespace(tobytes=lambda: b""),
            )
        console = BOOT_START + GRAPHICS + pair + BOOT_PASS
        cases: tuple[tuple[str, int, bytes, bytes, str | None], ...] = (
            ("size", 1, b"graphics_frame_size\n", b"", "graphics_frame_size"),
            ("alpha", 1, b"graphics_frame_alpha\n", b"", "graphics_frame_alpha"),
            ("background", 1, b"graphics_background\n", b"", "graphics_background"),
            ("repaint", 1, b"graphics_repaint\n", b"", "graphics_repaint"),
            ("empty", 1, b"", b"", None),
            ("unknown", 1, b"graphics_other\n", b"", None),
            ("outer_code", 1, b"graphics_frame_verdict\n", b"", None),
            ("missing_newline", 1, b"graphics_repaint", b"", None),
            ("crlf", 1, b"graphics_repaint\r\n", b"", None),
            ("padded", 1, b" graphics_repaint\n", b"", None),
            ("mixed_secret", 1, f"graphics_repaint\n{secret}\n".encode(), b"", None),
            ("malformed_bytes", 1, b"\xff\xfe\n", b"", None),
            ("oversized", 1, b"graphics_repaint\n" + b"x" * 64, b"", None),
            ("exit_2", 2, b"graphics_repaint\n", b"", None),
            ("signal_exit", -11, b"graphics_repaint\n", b"", None),
            ("nonempty_stderr", 1, b"graphics_repaint\n", f"{secret}\n".encode(), None),
            ("false_success_error_rc0", 0, b"graphics_repaint\n", b"", None),
            ("false_success_stderr", 0, b"70000 5520\n", f"{secret}\n".encode(), None),
            ("false_success_counts_rc1", 1, b"70000 5520\n", b"", None),
            ("false_success_bad_counts", 0, b"70000\n", b"", None),
        )
        run_path = Path("/fixed/test")
        with decode_ctx:
            for label, rc, out, err, expected in cases:
                done = subprocess.CompletedProcess([], rc, out, err)
                with (
                    self.subTest(case=label),
                    patch.object(graphics.subprocess, "run", return_value=done),
                    self.assertRaises(graphics._FrameVerdictError) as ctx,
                ):
                    _read_frames(
                        console, nonce=NONCE, manifest=MANIFEST, verifier=run_path
                    )
                self.assertEqual(str(ctx.exception), "graphics_frame_verdict")
                self.assertEqual(ctx.exception.detail, expected)
                self.assertNotIn(secret, repr(ctx.exception))
            ok = subprocess.CompletedProcess([], 0, b"70000 5520\n", b"")
            with patch.object(graphics.subprocess, "run", return_value=ok):
                frames = _read_frames(
                    console, nonce=NONCE, manifest=MANIFEST, verifier=run_path
                )
            self.assertEqual(
                (frames["background_pixels"], frames["repainted_pixels"]), (70000, 5520)
            )

    def test_main_json_frame_verdict_detail_and_generic_fallbacks(self) -> None:
        sentinel = "/private/unused-input-path"
        flags = (
            "--packages",
            "--user-service-packages",
            "--gamescope-packages",
            "--kernel-gzip",
            "--work-dir",
        )
        options = [item for flag in flags for item in (flag, sentinel)]
        fake_pil = {"PIL": ModuleType("PIL"), "PIL.Image": ModuleType("PIL.Image")}
        pillow_ctx = (
            nullcontext() if Image is not None else patch.dict("sys.modules", fake_pil)
        )
        timeout = subprocess.TimeoutExpired(
            [sentinel], 5, f"graphics_repaint\n{sentinel}\n".encode(), sentinel.encode()
        )
        verdict = "graphics_frame_verdict"
        err = graphics._FrameVerdictError
        cases: list[tuple[Exception, str, str | None]] = [
            *[(err(c), verdict, c) for c in graphics._FRAME_VERDICT_DETAILS.values()],
            (err(None), verdict, None),
            (SmokeError("graphics_evidence"), "graphics_evidence", None),
            (graphics.FixtureError("fixture_invalid"), "fixture_invalid", None),
            (timeout, "graphics_fixture", None),
        ]
        with pillow_ctx:
            for exc, error, detail in cases:
                captured = StringIO()
                with (
                    self.subTest(error=error, detail=detail),
                    patch.object(graphics, "private_work_dir", side_effect=exc),
                    redirect_stdout(captured),
                ):
                    code = graphics.main(options)
                raw = captured.getvalue()
                expected: dict[str, object] = {
                    "error": error,
                    "graphics_protocol": POLICY,
                    "passed": False,
                }
                if detail is not None:
                    expected["error_detail"] = detail
                self.assertEqual(code, 1)
                self.assertNotIn(sentinel, raw)
                self.assertEqual(json.loads(raw), expected)

    def test_graphics_only_console_rejects_xr_audio_and_combined_av_markers(
        self,
    ) -> None:
        base = BOOT_START + GRAPHICS + BOOT_PASS
        graphics._check_graphics_only_console(base)
        for marker in (
            b"FRICO_USER_XR ",
            b"FRICO_USER_AUDIO ",
            b"FRICO_USER_AV ",
            b"  FRICO_USER_AV ",
        ):
            with (
                self.subTest(marker=marker),
                self.assertRaisesRegex(SmokeError, "^graphics_evidence$"),
            ):
                graphics._check_graphics_only_console(base + marker + b"payload\n")
