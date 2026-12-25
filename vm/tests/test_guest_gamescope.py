# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors

import base64
from contextlib import contextmanager, redirect_stdout
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import random
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from frico_vm import guest_gamescope as smoke
from frico_vm import guest_xr_visible as visible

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


def guest_run_image():
    image = bytearray(120)
    image[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHIQQQIHHHHHH", image, 16, 2, 183, 1,
                     0x400000, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    struct.pack_into("<IIQQQQQQ", image, 64, 1, 5, 0,
                     0x400000, 0x400000, 120, 120, 4096)
    return image


class ConfinementTests(unittest.TestCase):
    def test_guest_run_requires_matching_static_arm64_input(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "guest-gamescope"
            image = guest_run_image()
            path.write_bytes(image)
            pin = hashlib.sha256(image).hexdigest()
            self.assertEqual(smoke.read_guest_run(path, pin), bytes(image))
            with self.assertRaisesRegex(smoke.SmokeError, "^guest_run_digest$"):
                smoke.read_guest_run(path, "0" * 64)
            alias = path.with_name("alias")
            alias.symlink_to(path)
            with self.assertRaises(smoke.ComposeError):
                smoke.read_guest_run(alias, pin)
            path.chmod(0o662)
            with self.assertRaisesRegex(smoke.SmokeError, "^invalid_guest_run$"):
                smoke.read_guest_run(path, pin)
            path.chmod(0o600)
            for kind in (2, 3):
                struct.pack_into("<I", image, 64, kind)
                path.write_bytes(image)
                with self.assertRaisesRegex(smoke.SmokeError, "^guest_run_not_static_aarch64$"):
                    smoke.read_guest_run(path, hashlib.sha256(image).hexdigest())
            # Static PIE (ET_DYN without PT_DYNAMIC/PT_INTERP) remains accepted.
            static_pie = guest_run_image()
            struct.pack_into("<H", static_pie, 16, 3)
            path.write_bytes(static_pie)
            pie_pin = hashlib.sha256(static_pie).hexdigest()
            self.assertEqual(smoke.read_guest_run(path, pie_pin), bytes(static_pie))

            # Newly enforced strict static-ELF checks reject bad header/entry/segment invariants.
            strict_bad = []
            for label, patcher in (
                ("ident_version", lambda b: b.__setitem__(6, 0)),
                ("e_version", lambda b: struct.pack_into("<I", b, 20, 0)),
                ("ehsize", lambda b: struct.pack_into("<H", b, 52, 60)),
                ("phentsize", lambda b: struct.pack_into("<H", b, 54, 64)),
                ("entry_zero", lambda b: struct.pack_into("<Q", b, 24, 0)),
                ("entry_unaligned", lambda b: struct.pack_into("<Q", b, 24, 0x400001)),
                (
                    "partial_4byte_entry",
                    lambda b: (
                        struct.pack_into("<Q", b, 24, 0x400074),
                        struct.pack_into("<Q", b, 96, 118),
                    ),
                ),
                ("filesz_gt_memsz", lambda b: struct.pack_into("<Q", b, 104, 112)),
            ):
                mutated = guest_run_image()
                patcher(mutated)
                strict_bad.append((label, bytes(mutated)))
            dynamic_pie = guest_run_image() + bytearray(56)
            struct.pack_into("<H", dynamic_pie, 16, 3)
            struct.pack_into("<H", dynamic_pie, 56, 2)
            struct.pack_into("<I", dynamic_pie, 120, 2)
            strict_bad.append(("et_dyn_with_pt_dynamic", bytes(dynamic_pie)))
            for label, payload in strict_bad:
                path.write_bytes(payload)
                with (
                    self.subTest(case=label),
                    self.assertRaisesRegex(smoke.SmokeError, "^guest_run_not_static_aarch64$"),
                ):
                    smoke.read_guest_run(path, hashlib.sha256(payload).hexdigest())

            # Missing paired engine fails closed cleanly with no fallback.
            path.write_bytes(static_pie)
            with (
                patch.dict(os.environ, FRICO_RS_BIN="/nonexistent/frico-rs"),
                self.assertRaisesRegex(smoke.SmokeError, "^input_or_fixture_error$"),
            ):
                smoke.read_guest_run(path, pie_pin)

            path.write_bytes(b"\0" * (smoke.MAX_GUEST_RUN_BYTES + 1))
            with self.assertRaisesRegex(smoke.SmokeError, "^invalid_guest_run$"):
                smoke.read_guest_run(path, pin)

    def test_default_guest_run_and_explicit_script_override_are_separate(self) -> None:
        raw = b"synthetic kernel"
        kernel = SimpleNamespace(filename="kernel.gz", decompressed_size=len(raw),
                                 decompressed_sha256=smoke.sha256(raw))
        pins = {"expected_members": {}, "runtime_links": {}}

        def runtime_members(
            _path: Path, _pin: dict[str, object], initrd: smoke.Initrd, _expected: dict[str, str]
        ) -> set[str]:
            for name in (
                "usr/share/vulkan/icd.d/lvp_icd.json", "usr/share/X11/xkb",
                "usr/share/xkeyboard-config-2/rules/evdev", "usr/share/X11/app-defaults/XLogo",
            ):
                initrd.file(name, b"")
            return set()

        self.assertFalse(
            Path(smoke.__file__).with_name("guest_gamescope_init.sh").exists()
        )
        fake_init = bytes(guest_run_image())
        with (
            tempfile.TemporaryDirectory() as folder,
            patch.object(smoke, "extract_package", side_effect=runtime_members),
            patch.object(
                smoke, "build_guest_gamescope_init", return_value=fake_init
            ) as build_init,
        ):
            root = Path(folder)
            variants = (
                ("default", {"guest_run": b"inert-prebuilt"}, b"inert-prebuilt"),
                ("override", {"guest_scripts": {"init": b"caller-init", "guest-run": b"caller-run"}},
                 b"caller-run"),
            )
            for name, args, expected in variants:
                build_init.reset_mock()
                scratch = root / name
                (scratch / "pinned").mkdir(parents=True)
                (scratch / "pinned" / kernel.filename).write_bytes(gzip.compress(raw))
                guest = smoke.assemble(scratch, pins, [{"filename": "inert"}], kernel, **args)
                archive = gzip.decompress((guest / "initrd.gz").read_bytes())
                self.assertIn(b"guest-run\0", archive)
                self.assertIn(expected, archive)
                if name == "default":
                    build_init.assert_called_once_with(scratch)
                    self.assertIn(fake_init, archive)
                else:
                    build_init.assert_not_called()
                    self.assertIn(b"caller-init", archive)
            with self.assertRaisesRegex(smoke.SmokeError, "^missing_guest_run$"):
                smoke.assemble(root, pins, [], kernel)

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
                for name, size, reason in (
                    ("missing", 8, "missing_input"),
                    ("real", 7, "input_size"),
                    ("real", smoke.MAX_INPUT_BYTES + 1, "invalid_input_pin"),
                    ("../real", 8, "invalid_input_pin"),
                ):
                    with self.assertRaisesRegex(smoke.SmokeError, f"^{reason}$"):
                        smoke.verified_copy(fd, name, size, digest, root / "rejected")
                with self.assertRaises(FileExistsError):
                    smoke.verified_copy(fd, "real", 8, digest, root / "copy")
            self.assertEqual({p.name for p in root.iterdir()}, {"real", "link", "copy"})

    def test_visible_xr_stages_the_held_inode_after_path_replacement(self):
        payload = bytes(range(256)) * 300
        regular_at = smoke.regular_at
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            output = root / "output"
            output.mkdir()
            (root / "package").write_bytes(payload)
            (root / "replacement").write_bytes(b"x" * len(payload))

            @contextmanager
            def replace_after_open(*args, **kwargs):
                with regular_at(*args, **kwargs) as source:
                    (root / "replacement").replace(root / "package")
                    yield source

            pin = {"filename": "package", "size": len(payload), "sha256": smoke.sha256(payload)}
            with patch.object(smoke, "regular_at", replace_after_open):
                visible.copy_pins(root, [pin], output)
            self.assertEqual((output / "package").read_bytes(), payload)
            with self.assertRaisesRegex(smoke.SmokeError, "^input_changed$"):
                visible.require_pins_unchanged(root, [pin])

    def test_copy_rejects_short_stream_and_changed_fd_stamp_before_publishing(self):
        verify = smoke.verify_held_vm_input
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source, dest = root / "source", root / "dest"
            payload = b"pinned package"
            digest = smoke.sha256(payload)

            def alter_before_read(role, size, pin, chunks):
                if short:
                    source.write_bytes(payload[:-1])
                else:
                    source.chmod(0o400)
                self.assertFalse(dest.exists())
                return verify(role, size, pin, chunks)

            with smoke.directory(root) as fd:
                for short in (True, False):
                    source.write_bytes(payload)
                    with patch.object(smoke, "verify_held_vm_input", alter_before_read):
                        with self.assertRaisesRegex(smoke.SmokeError, "^input_changed$"):
                            smoke.verified_copy(fd, "source", len(payload), digest, dest)
                    self.assertEqual(set(root.iterdir()), {source})

    @unittest.skipIf(Image is None, "Pillow is required by the Gamescope CLI")
    def test_cli_stages_authenticated_sources_before_assembly(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            inputs, work = root / "inputs", root / "work"
            inputs.mkdir()
            work.mkdir(mode=0o700)
            payloads = {name: name.encode() for name in (*smoke.VERSIONS, "busybox", "kernel")}
            for name, data in payloads.items():
                (inputs / name).write_bytes(data)

            def pin(name):
                data = payloads[name]
                return {"filename": name, "size": len(data), "sha256": smoke.sha256(data)}

            pins = root / "pins.json"
            pins.write_text(json.dumps({
                "schema_version": 1, "expected_members": {},
                "bootstrap": {"package": "busybox", "kernel_profile": "test"},
                "packages": [{"name": name, "version": ver, **pin(name)}
                             for name, ver in smoke.VERSIONS.items()],
            }))
            manifest = SimpleNamespace(
                select_kernel=lambda _: SimpleNamespace(**pin("kernel")),
                packages=[SimpleNamespace(name="busybox", **pin("busybox"))],
                expected_member_digests={"usr/bin/busybox": SimpleNamespace(sha256="0" * 64)},
            )
            runner = root / "guest-gamescope"
            image = guest_run_image()
            runner.write_bytes(image)

            def inspect_staging(scratch, *_args, guest_run):
                self.assertEqual(guest_run, image)
                self.assertEqual({p.name: p.read_bytes() for p in (scratch / "pinned").iterdir()},
                                 payloads)
                raise smoke.SmokeError("staging_fixture_complete")

            output = io.StringIO()
            with (patch.object(smoke, "PINS", pins),
                  patch.object(smoke, "load_manifest", return_value=manifest),
                  patch.object(smoke, "trusted_tool"),
                  patch.object(smoke, "assemble", inspect_staging),
                  patch.object(smoke, "run_bounded") as boot, redirect_stdout(output)):
                self.assertEqual(smoke.main([
                    "--inputs-dir", str(inputs), "--work-dir", str(work),
                    "--guest-run", str(runner), "--guest-run-sha256", smoke.sha256(image),
                ]), 1)
            boot.assert_not_called()
            self.assertEqual(json.loads(output.getvalue())["reason"], "staging_fixture_complete")
            self.assertEqual(list(work.iterdir()), [])

    @unittest.skipIf(Image is None, "Pillow is required by the Gamescope CLI")
    def test_cli_verifies_guest_run_and_reports_unpaired_engine(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            runner = root / "guest-gamescope"
            image = guest_run_image()
            runner.write_bytes(image)
            argv = (
                sys.executable, "-B", "-m", "frico_vm.guest_gamescope",
                "--inputs-dir", str(root / "missing"), "--work-dir", str(root / "work"),
                "--guest-run", str(runner), "--guest-run-sha256", smoke.sha256(image),
            )
            # A bad pin must fail before the deliberately missing input/work dirs.
            env = {**os.environ, "PYTHONPATH": str(Path(smoke.__file__).resolve().parents[1])}
            for arguments, env, reason in (
                ((*argv[:-1], "0" * 64), env, "guest_run_digest"),
                (argv, {**env, "FRICO_RS_BIN": str(root / "frico-rs")}, "input_or_fixture_error"),
            ):
                with self.subTest(reason=reason):
                    result = subprocess.run(arguments, env=env, capture_output=True, timeout=10)
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertEqual(json.loads(result.stdout), {
                        "schema_version": 1, "passed": False, "reason": reason,
                    })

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
