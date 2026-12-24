# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors

import base64
import hashlib
import io
from pathlib import Path
import random
import sys
import tempfile
import unittest

from frico_vm import guest_gamescope as smoke

try:
    from PIL import Image
except ImportError:
    Image = None


def image_bytes(pixels, size=(320, 240), mode="RGB", **options):
    image = Image.new(mode, size)
    image.putdata(pixels)
    buffer = io.BytesIO()
    image.save(buffer, format="PNG", **options)
    return buffer.getvalue()


def client_pixels():
    return [(255, 0, 0) if 40 <= x < 280 and
            (abs(x - 40 - y) <= 20 or abs(x - 40 + y - 239) <= 20)
            else (0, 0, 255) for y in range(240) for x in range(320)]


def transcript(png):
    return b"\n".join((
        b"FRICO_KERNEL=7.2.0-pico4",
        b"FRICO_NO_NETWORK_OR_GPU=yes",
        b"FRICO_UDMABUF_NODE=0:992:660",
        b"FRICO_IDENTITY=12345:992:0000000000000000",
        b"FRICO_UDMABUF_RW=yes",
        b"FRICO_STOCK_MEMBERS=yes",
        b"FRICO_SOFTWARE_BACKEND=llvmpipe",
        b"FRICO_XWAYLAND_AND_XLOGO=ready",
        f"FRICO_PNG_SIZE={len(png)}".encode(),
        b"FRICO_PNG_SHA256=" + hashlib.sha256(png).hexdigest().encode(),
        b"FRICO_PNG_BEGIN",
        base64.encodebytes(png).rstrip(b"\n"),
        b"FRICO_PNG_END",
        b"FRICO_GAMESCOPE_REAPED=yes",
        b"FRICO_GUEST_SUCCESS=yes",
        b"FRICO_INIT_RESULT=0",
        b"FRICO_SHUTDOWN=poweroff",
        b"[   19.425312] reboot: Power down",
    ))


@unittest.skipIf(Image is None, "Pillow is required for screenshot checks")
class CaptureTests(unittest.TestCase):
    def test_complete_client_capture(self):
        frame = image_bytes(client_pixels())
        report = smoke.evaluate_guest(0, transcript(frame).replace(b"\n", b"\r\n"))
        self.assertEqual((report["width"], report["height"], report["pattern"]), (320, 240, "xlogo"))
        self.assertEqual(report["sha256"], hashlib.sha256(frame).hexdigest())

    def test_correct_histogram_is_not_a_frame_proof(self):
        pixels = client_pixels()
        striped = sorted(pixels, reverse=True)
        random.Random(19).shuffle(pixels)
        for label, bad in (("stripes", striped), ("scrambled", pixels)):
            with self.subTest(pattern=label):
                with self.assertRaisesRegex(smoke.SmokeError, "^capture_pattern$"):
                    smoke.evaluate_guest(0, transcript(image_bytes(bad)))

    def test_five_disconnected_rectangles_with_matching_histogram(self):
        red, blue = (255, 0, 0), (0, 0, 255)
        rectangles = [(x, y, 63, 60) for x in (46, 211) for y in (10, 170)]
        rectangles.append((130, 96, 60, 48))
        pixels = [
            red if any(left <= x < left + w and top <= y < top + h for left, top, w, h in rectangles)
            else blue
            for y in range(240) for x in range(320)
        ]
        self.assertEqual(pixels.count(red), client_pixels().count(red))
        with self.assertRaisesRegex(smoke.SmokeError, "^capture_pattern$"):
            smoke.evaluate_guest(0, transcript(image_bytes(pixels)))

    def test_vertical_rectangles_do_not_follow_the_diagonals(self):
        pixels = [
            (255, 0, 0) if (
                ((74 <= x <= 117 or 202 <= x <= 245) and (19 <= y <= 92 or 147 <= y <= 220))
                or (144 <= x <= 176 and 108 <= y <= 131)
            ) else (0, 0, 255)
            for y in range(240) for x in range(320)
        ]
        with_approaches = pixels.copy()
        diagonal = client_pixels()
        for first in (96, 128):
            rows = slice(first * 320, (first + 16) * 320)
            with_approaches[rows] = diagonal[rows]
        for label, frame in (("reported rectangles", pixels), ("rectangles with center approaches", with_approaches)):
            with self.subTest(label=label):
                with self.assertRaisesRegex(smoke.SmokeError, "^capture_pattern$"):
                    smoke.evaluate_guest(0, transcript(image_bytes(frame)))

    def test_diagonals_must_approach_the_center(self):
        pixels = client_pixels()
        for first in (96, 132):
            pixels[first * 320:(first + 12) * 320] = [(0, 0, 255)] * (12 * 320)
        with self.assertRaisesRegex(smoke.SmokeError, "^capture_pattern$"):
            smoke.evaluate_guest(0, transcript(image_bytes(pixels)))

    def test_occluded_blue_gap_is_not_an_x(self):
        pixels = client_pixels()
        for y in range(48, 64):
            pixels[y * 320 + 150:y * 320 + 171] = [(255, 0, 0)] * 21
        with self.assertRaisesRegex(smoke.SmokeError, "^capture_pattern$"):
            smoke.evaluate_guest(0, transcript(image_bytes(pixels)))

    def test_transparent_foreground_and_background_do_not_count(self):
        pixels = client_pixels()
        cases = {
            "hidden foreground": image_bytes([(*p, 0 if p[0] else 255) for p in pixels], mode="RGBA"),
            "hidden background": image_bytes([(*p, 255 if p[0] else 0) for p in pixels], mode="RGBA"),
            "RGB transparency key": image_bytes(pixels, transparency=(255, 0, 0)),
        }
        for label, frame in cases.items():
            with self.subTest(label=label):
                with self.assertRaisesRegex(smoke.SmokeError, "^capture_colors$"):
                    smoke.evaluate_guest(0, transcript(frame))
        # Sparse filtered pixels are fine: the opaque interiors still prove the pattern.
        frame = image_bytes([(*p, 192 if i % 19 == 0 else 255) for i, p in enumerate(pixels)], mode="RGBA")
        self.assertEqual(smoke.evaluate_guest(0, transcript(frame))["pattern"], "xlogo")

    def test_wrong_geometry_and_corrupted_png(self):
        inexact = image_bytes(client_pixels(), (240, 320))
        with self.assertRaisesRegex(smoke.SmokeError, "^capture_geometry$"):
            smoke.evaluate_guest(0, transcript(inexact))
        good = image_bytes(client_pixels())
        for bad in (good[:-8], good + good[-12:]):
            with self.assertRaisesRegex(smoke.SmokeError, "^capture_png$"):
                smoke.evaluate_guest(0, transcript(bad))

    def test_rejects_partial_malformed_and_contradictory_protocol(self):
        good = transcript(image_bytes(client_pixels()))
        cases = [
            (1, good, "qemu_exit"),
            (0, good.replace(b"FRICO_UDMABUF_RW=yes\n", b""), "guest_protocol"),
            (0, good.replace(b"FRICO_INIT_RESULT=0", b"FRICO_INIT_RESULT=1"), "guest_protocol"),
            (0, good.replace(b"FRICO_GAMESCOPE_REAPED=yes\n", b""), "guest_protocol"),
            (0, good.replace(b"FRICO_STOCK_MEMBERS=yes", b"FRICO_STOCK_MEMBERS=yes\nFRICO_STOCK_MEMBERS=yes"),
             "guest_protocol"),
            (0, good.replace(b"FRICO_SOFTWARE_BACKEND=llvmpipe", b"FRICO_SOFTWARE_BACKEND=turnip"),
             "guest_protocol"),
            (0, good.rsplit(b"\n", 1)[0], "guest_shutdown"),
            (0, good + b"\n[   19.500000] Kernel panic", "guest_shutdown"),
            (0, good.replace(b"FRICO_PNG_BEGIN\n", b"FRICO_PNG_BEGIN\n!!!\n"), "capture_transfer"),
            (0, good.replace(b"FRICO_PNG_SHA256=", b"FRICO_PNG_SHA256=0"), "capture_metadata"),
            (0, good + b"\nFRICO_GUEST_ERROR=/untrusted/path", "guest_failure"),
        ]
        for code, output, reason in cases:
            with self.subTest(reason=reason):
                with self.assertRaisesRegex(smoke.SmokeError, f"^{reason}$"):
                    smoke.evaluate_guest(code, output)


class ConfinementTests(unittest.TestCase):
    def test_sandbox_lib64_stays_under_read_only_usr(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            usr = root / "usr"
            (usr / "lib").mkdir(parents=True)
            lib64 = usr / "lib64"
            self.assertEqual(smoke.sandbox_lib64(usr), "usr/lib")
            lib64.mkdir()
            self.assertEqual(smoke.sandbox_lib64(usr), "usr/lib64")
            lib64.rmdir()
            lib64.symlink_to("lib")
            self.assertEqual(smoke.sandbox_lib64(usr), "usr/lib")
            lib64.unlink()
            lib64.symlink_to(root)
            self.assertEqual(smoke.sandbox_lib64(usr), "usr/lib")

    def test_pinned_copy_refuses_wrong_bytes_and_symlink(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "real").write_bytes(b"verified")
            (root / "link").symlink_to("real")
            with smoke.directory(root) as fd:
                digest = hashlib.sha256(b"verified").hexdigest()
                smoke.verified_copy(fd, "real", 8, digest, root / "copy")
                self.assertEqual((root / "copy").read_bytes(), b"verified")
                with self.assertRaisesRegex(smoke.SmokeError, "^input_digest$"):
                    smoke.verified_copy(fd, "real", 8, "0" * 64, root / "bad")
                with self.assertRaises(smoke.ComposeError):
                    smoke.verified_copy(fd, "link", 8, digest, root / "symlink")

    def test_initramfs_rejects_symlink_ancestor_and_escaping_link(self):
        writer = smoke.Initrd(io.BytesIO())
        writer.link("usr/lib", "/usr/lib64")
        with self.assertRaisesRegex(smoke.SmokeError, "^initrd_symlink_ancestor$"):
            writer.file("usr/lib/child", b"not written")
        with self.assertRaisesRegex(smoke.SmokeError, "^escaping_initrd_link$"):
            writer.link("usr/root-link", "/etc/passwd")

    def test_console_timeout_and_output_limit(self):
        with self.assertRaisesRegex(smoke.SmokeError, "^guest_timeout$"):
            smoke.run_bounded([sys.executable, "-c", "import time; time.sleep(30)"],
                              timeout=0.15, limit=4096, label="guest")
        with self.assertRaisesRegex(smoke.SmokeError, "^guest_output_limit$"):
            smoke.run_bounded([sys.executable, "-c", "print('x' * 4096)"],
                              timeout=2, limit=128, label="guest")


if __name__ == "__main__":
    unittest.main()
