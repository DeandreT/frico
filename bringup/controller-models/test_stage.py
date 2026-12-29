# SPDX-License-Identifier: MIT
"""Synthetic block-transfer checks; no controller calibration data."""

from contextlib import redirect_stderr
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from stage import (
    RENDER,
    SYSTEMS,
    build_parser,
    dump,
    reconstruct,
    render_models,
    verify_render,
    verify_system,
)


class BuildTests(unittest.TestCase):
    def test_selector_and_legacy_default(self) -> None:
        args = ["--ota", "stock.zip", "--phoenix", "src", "--output", "/private/out"]
        parse_args = build_parser().parse_args
        self.assertEqual(parse_args(args).expected_component_set, "b10113")
        self.assertIsNone(parse_args(args).render_output)
        for build in ("b10102", "b10113"):
            selected = parse_args([*args, "--expected-component-set", build])
            self.assertEqual(selected.expected_component_set, build)
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
            parse_args([*args, "--expected-component-set", "unknown"])
        self.assertEqual(error.exception.code, 2)

    def test_selected_size_and_digest_are_both_required(self) -> None:
        pins = {
            "b10102": (3, hashlib.sha256(b"one").hexdigest()),
            "b10113": (3, hashlib.sha256(b"two").hexdigest()),
        }
        with tempfile.TemporaryDirectory() as tmp, patch.dict(SYSTEMS, pins):
            image = Path(tmp) / "system.img"
            image.write_bytes(b"one")
            verify_system(image, "b10102")
            with self.assertRaisesRegex(ValueError, "b10113"):
                verify_system(image, "b10113")
            image.write_bytes(b"two")
            verify_system(image, "b10113")
            with self.assertRaisesRegex(ValueError, "b10102"):
                verify_system(image, "b10102")
            SYSTEMS["b10113"] = (4, pins["b10113"][1])
            with self.assertRaisesRegex(ValueError, "b10113"):
                verify_system(image, "b10113")


class RenderTests(unittest.TestCase):
    """Generated dependency records only, no stock geometry or images."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.root = self.work / "layer" / RENDER
        for hand in ("left", "right"):
            name = "pico4_controller_" + hand
            folder = self.root / name
            folder.mkdir(parents=True)
            components: dict[str, dict[str, object]] = {
                key: {"component_local": {"origin": [0, 0, 0]}}
                for key in (
                    "aim",
                    "tip",
                    "openxr_aim",
                    "grip",
                    "handgrip",
                    "openxr_grip",
                )
            }
            for part, suffix in (
                ("body", "_body" if hand == "left" else ""),
                ("status", "_status"),
                ("button", "_button"),
            ):
                mesh = name + suffix + ".obj"
                components[part] = {"filename": mesh}
                (folder / mesh).write_text(
                    f"mtllib {name}.mtl\nusemtl {name}\nf 1 2 3\n"
                )
            if hand == "left":
                (folder / f"{name}.obj").write_bytes(
                    (folder / f"{name}_body.obj").read_bytes()
                )
            (folder / f"{name}.json").write_text(json.dumps({"components": components}))
            (folder / f"{name}.mtl").write_text(f"newmtl {name}\nmap_Kd {name}.png\n")
            (folder / f"{name}.png").write_bytes(b"\x89PNG\r\n\x1a\nfixture")

    def test_each_dependency_required(self) -> None:
        verify_render(self.root)
        for folder in sorted(self.root.iterdir()):
            for file in sorted(folder.iterdir()):
                with self.subTest(file=file.name):
                    data = file.read_bytes()
                    file.unlink()
                    with self.assertRaises((ValueError, FileNotFoundError)):
                        verify_render(self.root)
                    file.write_bytes(data)
        (self.root / "pico4_controller_left").rename(self.work / "missing")
        with self.assertRaisesRegex(ValueError, "both"):
            verify_render(self.root)

    def test_wrong_hand_texture_and_alias(self) -> None:
        name = "pico4_controller_right"
        material = self.root / name / f"{name}.mtl"
        material.write_text(f"newmtl {name}\nmap_Kd pico4_controller_left.png\n")
        with self.assertRaisesRegex(ValueError, "texture"):
            verify_render(self.root)
        material.unlink()
        material.symlink_to(self.root / name / f"{name}.obj")
        with self.assertRaisesRegex(ValueError, "local"):
            verify_render(self.root)

    def test_refuse_unpinned_converter_and_empty_dump(self) -> None:
        tool = self.work / "tooling/controllers/controllermodel.py"
        tool.parent.mkdir(parents=True)
        tool.write_text("raise AssertionError")
        with self.assertRaisesRegex(ValueError, "converter"):
            render_models(self.work, self.work)
        with (
            patch("stage.subprocess.run"),
            self.assertRaisesRegex(ValueError, "missing"),
        ):
            dump(self.work / "system.img", "/missing", self.work / "empty")


class TransferTests(unittest.TestCase):
    def test_scattered_new_and_sparse_blocks(self) -> None:
        plan = b"4\n3\n0\n0\nerase 2,3,4\nnew 4,2,3,0,1\nzero 2,1,2\n"
        a, b, zero = b"a" * 4096, b"b" * 4096, bytes(4096)
        image = io.BytesIO()
        reconstruct(plan, io.BytesIO(a + b), image, 4 * 4096)
        self.assertEqual(image.getvalue().ljust(4 * 4096, b"\0"), b + zero + a + zero)

    def test_invalid_transfer(self) -> None:
        for command in (b"move 2,0,1", b"new 2,0,2", b"new 3,0,1", b"new 2,-1,0"):
            with self.subTest(command=command), self.assertRaises(ValueError):
                reconstruct(
                    b"4\n1\n0\n0\n" + command,
                    io.BytesIO(bytes(4096)),
                    io.BytesIO(),
                    4096,
                )

    def test_stream_must_match_plan(self) -> None:
        for length in (4095, 4097):
            with self.subTest(length=length), self.assertRaises(ValueError):
                reconstruct(
                    b"4\n1\n0\n0\nnew 2,0,1",
                    io.BytesIO(bytes(length)),
                    io.BytesIO(),
                    4096,
                )
