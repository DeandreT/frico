# SPDX-License-Identifier: MIT
"""Synthetic #354 receipts. No application, X server or guest is started."""

from __future__ import annotations

from copy import deepcopy
import io
import json
import math
from typing import Any
import unittest
from unittest.mock import create_autospec, patch

from frico_vm import guest_fex_visible as visible
from frico_vm.guest_gamescope import Initrd, SmokeError

from tests import test_guest_fex_openxr_stereo as stereo
from tests.test_guest_xr_visible import Image, ImageDraw, packet, png

NONCE = bytes.fromhex("35d27c426b0f2456")


def tiles(nonce: bytes = NONCE, defect: str = "") -> bytes:
    assert Image is not None and ImageDraw is not None
    image = Image.new("RGBA", (640, 240), "black")
    for eye in range(2):
        half = Image.new("RGBA", (320, 240), ("red", "lime")[eye])
        draw = ImageDraw.Draw(half)
        palette = (("blue", "cyan"), ("yellow", "magenta"))[eye]
        for row, byte in enumerate(nonce[eye * 4 : eye * 4 + 4]):
            for column in range(8):
                x, y = 80 + column * 20, 60 + row * 30
                draw.rectangle((x, y, x + 19, y + 29), fill=palette[byte >> column & 1])
        if eye == 1:
            if defect == "partial":
                draw.rectangle((160, 120, 179, 149), fill="black")
            if defect == "missing":
                continue
            if defect == "mirror":
                half = half.transpose(Image.Transpose.FLIP_LEFT_RIGHT)
            if defect == "flip":
                half = half.transpose(Image.Transpose.FLIP_TOP_BOTTOM)
            if defect == "duplicate":
                half = image.crop((0, 0, 320, 240))
            if defect == "transparent":
                half.putpixel((0, 0), (0, 255, 0, 0))
        image.paste(half, ((1 - eye if defect == "swapped" else eye) * 320, 0))
    buf = io.BytesIO()
    image.save(buf, format="PNG")
    return buf.getvalue()


def edited(*boxes: tuple[int, int, int, int, str]) -> bytes:
    assert Image is not None and ImageDraw is not None
    image = Image.open(io.BytesIO(tiles())).convert("RGBA")
    draw = ImageDraw.Draw(image)
    for x, y, w, h, color in boxes:
        draw.rectangle((x, y, x + w - 1, y + h - 1), fill=color)
    buf = io.BytesIO()
    image.save(buf, format="PNG")
    return buf.getvalue()


def report() -> dict[str, Any]:
    data = stereo.render_report()
    data.update(
        recommended_view_size=[896, 1007],
        fov_mutable=True,
        view_properties_result="XR_SUCCESS",
        swapchain_format_selected="VK_FORMAT_R8G8B8A8_SRGB",
        total_wait_frames=13,
        frame_attempts_recorded=13,
        rendered_frames_submitted=13,
    )
    frame = data["frames"][0]
    frame["projection"] = []
    frame["submitted_layer_count"] = 3
    frame["view_result"] = "XR_SUCCESS"
    frame["view_count"] = 2
    frame["view_valid"] = True
    frame["head_in_local"] = [0, 0, 0, 1, 0, 1.6, 0]
    for eye, key in enumerate(("left_eye", "right_eye")):
        pose = [0, 0, 0, 1, (-0.0315, 0.0315)[eye], 1.6, 0]
        frame["projection"].append(
            {
                "located_pose": pose,
                "submitted_pose": pose.copy(),
                "located_fov": [
                    math.atan(v)
                    for v in (-0.916331174, 0.916331174, 0.986818187, -0.986818187)
                ],
                "submitted_fov": [
                    math.atan(v)
                    for v in (-1.900538731, 1.900538731, 2.068112538, -2.068300364)
                ],
            }
        )
        index = frame[key]["image_index"]
        view = frame["projection"][-1]
        view.update(
            view_pose=[0, 0, 0, 1, pose[4], 0, 0],
            view_fov=view["located_fov"].copy(),
            quad_pose=[0, 0, 0, 1, pose[4], 2 * 0.986818187 / 1007, -1],
            size=[0.916331174, 0.986818187 * 1006 / 1007],
            visibility=eye + 1,
            local_space=True,
            view_space=True,
            background=[eye, index, 0, 0, 0, 896, 496],
            chart=[eye, index, 0, 224, 500, 448, 503],
        )
        frame[key].update(
            released_image=[eye, index],
            pixel_fnv1a=("95295db2215c70e5", "4f1849f81956df85")[eye],
            width=896,
            height=1007,
            verified_pixel_count=896 * 1007,
            center_pixels_verified=456 * 511,
            bg_pixels_verified=896 * 1007 - 456 * 511,
        )
    data["frames"] = [
        dict(
            deepcopy(frame),
            frame_index=i,
            predicted_display_time=492621928 + i * 16000000,
            view_time=492621928 + i * 16000000,
            local_time=492621928 + i * 16000000,
            submission_time=492621928 + i * 16000000,
        )
        for i in range(13)
    ]
    return data


def console(data: dict[str, Any], image: bytes) -> bytes:
    source = stereo.StereoEvidence()
    source.setUp()
    observations = source.console().splitlines()[3:5]
    for step, (left, right) in enumerate(((0, 0), (3, 0), (3, 3), (3, 3))):
        objects = "ipc:00:19:2:8192" + "".join(
            f",mem:00:01:{n}:3620864" for n in range(100, 100 + left + right)
        )
        observations.append(
            f"SX maps {step} 20 {left} {right} 896 1007 896 1007 18 {objects} {objects}".encode()
        )
    maps = b"\n".join(observations)
    return (
        b"FRICO_VISIBLE_IDENTITY 12345 992 0 0660\n"
        + packet("BASELINE", png("neutral"))
        + maps
        + b"\nFRICO_VISIBLE_XCB verified\nFRICO_VISIBLE_FRONT 8\n"
        + packet("CAPTURE", image)
        + b"FRICO_VISIBLE_PROGRESS 9 10 12\nSX reaped\n"
        + packet("CLIENT", json.dumps(data).encode())
        + b"FRICO_VISIBLE_CLEAN monado 0 gamescope 143\nFRICO_VISIBLE_SHUTDOWN poweroff\n[ 45.0] reboot: Power down\n"
    )


class VisibleFex(unittest.TestCase):
    def test_namespace_and_withholding(self) -> None:
        # Observe names only. Never serialize a guest or open package inputs.
        outer = create_autospec(Initrd, instance=True)
        inner = visible.Inner(outer)
        inner.file("rootfs/lib64/libvulkan.so.1", b"synthetic guest thunk")
        inner.file("usr/lib/libvulkan_lvp.so", b"synthetic software ICD")
        inner.link("lib", "usr/lib")
        self.assertEqual(
            [call.args[0] for call in outer.put.call_args_list],
            [
                "xr/usr/share/frico-bridge/libvulkan.so.1",
                "xr/usr/lib/libvulkan_lvp.so",
                "xr/lib",
            ],
        )
        self.assertIn("usr/share/frico-bridge/libvulkan.so.1", inner.digests)
        with self.assertRaises(SmokeError):
            inner.link("lib64", "../usr/lib")

    def test_nonce_orientation(self) -> None:
        with patch.object(
            visible.secrets, "randbits", side_effect=[0, 0xFFFFFFFF]
        ) as bits:
            self.assertEqual(visible.words(visible.challenge()), (1, 0x7EFFFF7F))
            self.assertEqual(bits.call_count, 2)
        for bad in (b"", b"\0" * 8, NONCE + b"\0"):
            with self.assertRaises(SmokeError):
                visible.words(bad)

    def test_valid(self) -> None:
        result = visible.evaluate(0, console(report(), tiles()), NONCE)
        self.assertEqual(result["frames"], 13)
        self.assertEqual(result["capture_between_submissions"], [9, 12])
        self.assertEqual(
            result["eye_backing"],
            [[("00:01", n) for n in range(first, first + 3)] for first in (100, 103)],
        )

    def test_projection_integrity(self) -> None:
        image = tiles()
        for name, bad in (
            ("fov_mutable", 1),
            ("fov_mutable", False),
            ("view_properties_result", "XR_ERROR_RUNTIME_FAILURE"),
            ("swapchain_format_selected", "VK_FORMAT_R8G8B8A8_UNORM"),
        ):
            data = report()
            data[name] = bad
            with self.subTest(name=name), self.assertRaises(SmokeError):
                visible.evaluate(0, console(data, image), NONCE)
        for name, bad in (
            ("located_pose", [0, 0, 0, 1, 0, 0, 0]),
            ("submitted_pose", [0, 0, 0, 1, -0.0315, 1.6, 0]),
            ("submitted_fov", [0, 0, 0, 0]),
            ("located_fov", [float("nan")] * 4),
            ("located_fov", [False] * 4),
            ("submitted_fov", None),
        ):
            data = report()
            data["frames"][-1]["projection"][1][name] = bad
            with self.subTest(name=name), self.assertRaises(SmokeError):
                visible.evaluate(0, console(data, image), NONCE)
        data = report()
        view = data["frames"][0]["projection"][0]
        view["submitted_fov"][2] += 0.0001
        with self.assertRaisesRegex(SmokeError, "guard_angular_extent"):
            visible.evaluate(0, console(data, image), NONCE)
        data = report()
        for f in data["frames"]:
            f["left_eye"]["pixel_fnv1a"] = "a" * 16
        with self.assertRaisesRegex(SmokeError, "guard_readback"):
            visible.evaluate(0, console(data, image), NONCE)

    def test_eye_order_and_report_size(self) -> None:
        data = report()
        data["frames"][1]["projection"].reverse()
        with self.assertRaisesRegex(SmokeError, "layer_binding"):
            visible.evaluate(0, console(data, tiles()), NONCE)
        data = report()
        frame = data["frames"][0]
        # A nonidentity rotation around Z carries the interocular vector too.
        for eye, view in enumerate(frame["projection"]):
            pose = [
                0.0,
                0.0,
                math.sin(0.015),
                math.cos(0.015),
                (-0.0315, 0.0315)[eye] * math.cos(0.03),
                1.6 + (-0.0315, 0.0315)[eye] * math.sin(0.03),
                0.0,
            ]
            view["located_pose"] = view["submitted_pose"] = pose
        frame["head_in_local"] = frame["projection"][0]["located_pose"][:4] + [
            0,
            1.6,
            0,
        ]
        visible.evaluate(0, console(data, tiles()), NONCE)
        data["frames"] = [frame] * 96
        self.assertLess(len(json.dumps(data, separators=(",", ":"))), 512 * 1024)

    def test_layer_mutations(self) -> None:
        image = tiles()
        for k, v in (
            ("visibility", 2),
            ("visibility", True),
            ("local_space", False),
            ("view_space", False),
            ("view_pose", [0, 0, 0, 1, 0, 0, 0]),
            ("quad_pose", [0, 0, 0, 1, 0, 0, -1]),
            ("size", [1, 1]),
            ("view_fov", [0] * 4),
        ):
            data = report()
            data["frames"][-1]["projection"][0][k] = v
            with self.subTest(field=k), self.assertRaises(SmokeError):
                visible.evaluate(0, console(data, image), NONCE)
        for key in ("chart", "background", "released_image"):
            for index in range(2 if key == "released_image" else 7):
                data = report()
                f = data["frames"][0]
                target = (
                    f["right_eye"] if key == "released_image" else f["projection"][1]
                )
                target[key][index] += 1
                with self.subTest(key=key, index=index), self.assertRaises(SmokeError):
                    visible.evaluate(0, console(data, image), NONCE)
        for key in (
            "view_time",
            "local_time",
            "submission_time",
            "submitted_layer_count",
        ):
            data = report()
            data["frames"][1][key] -= 1
            with self.assertRaises(SmokeError):
                visible.evaluate(0, console(data, image), NONCE)
        data = report()
        data["frames"][0]["head_in_local"][5] += 0.01
        with self.assertRaisesRegex(SmokeError, "head_relation"):
            visible.evaluate(0, console(data, image), NONCE)
        stale = bytes([NONCE[0] ^ 2]) + NONCE[1:]
        with self.assertRaisesRegex(SmokeError, "guard_readback"):
            visible.evaluate(0, console(report(), tiles(stale)), stale)

    def test_full_phase_and_filter_footprint(self) -> None:
        # Independent corner-ray support bound for any two normalized wobble poses.
        a = math.tan(math.radians(42.5))
        b = a * 70 / 65
        delta = 4 * math.atan(math.sqrt(18) / 64)
        radius = math.hypot(1, a, b)
        for t, extent, dimension in ((a, 1.900538731, 896), (b, 2.068112538, 496)):
            slope = math.tan(
                math.atan(t) + math.asin(radius * math.sin(delta) / math.hypot(1, t))
            )
            self.assertGreater((extent - slope) * dimension / (2 * extent), 14)
        # Any linear mixture preserves R+B on the left and G+B on
        # the right. Even at half weight these cannot both classify high.
        peak = ((188 / 255 + 0.055) / 1.055) ** 2.4

        def srgb(value: float) -> int:
            return round(
                255
                * (
                    12.92 * value
                    if value <= 0.0031308
                    else 1.055 * value ** (1 / 2.4) - 0.055
                )
            )

        self.assertTrue(70 < srgb(peak / 2) < 150)
        for eye, colors in enumerate(((1, 4, 6), (2, 3, 5))):
            for first in colors:
                for second in colors:
                    for step in range(257):
                        rgb = [
                            srgb(
                                peak
                                * (
                                    (256 - step) * bool(first & bit)
                                    + step * bool(second & bit)
                                )
                                / 256
                            )
                            for bit in (1, 2, 4)
                        ]
                        if any(70 < c < 150 for c in rgb):
                            continue
                        self.assertIn(
                            sum(1 << i for i, c in enumerate(rgb) if c >= 150),
                            colors,
                            eye,
                        )

    def test_actual_pixels_required(self) -> None:
        for defect in (
            "mirror",
            "flip",
            "swapped",
            "duplicate",
            "missing",
            "partial",
            "transparent",
        ):
            with self.subTest(defect=defect), self.assertRaises(SmokeError):
                visible.screenshot(tiles(defect=defect), NONCE)
        for wrong in (png("neutral"), png("stereo")):
            with self.assertRaises(SmokeError):
                visible.screenshot(wrong, NONCE)
        # A single stale interior cell on either side must fail even though
        # every other pixel, the client report and the transport hash agree.
        for index in (1, 5):
            stale = bytearray(NONCE)
            stale[index] ^= 8
            with self.assertRaisesRegex(SmokeError, "challenge_region"):
                visible.evaluate(0, console(report(), tiles(bytes(stale))), NONCE)

    def test_narrow_runs_at_each_eye_boundary(self) -> None:
        for x, y, w, h in (
            (0, 0, 4, 240),
            (316, 0, 4, 240),
            (320, 0, 4, 240),
            (636, 0, 4, 240),
            (0, 0, 320, 3),
            (320, 237, 320, 3),
            (75, 0, 100, 2),
        ):
            with self.subTest(box=(x, y, w, h)):
                result = visible.screenshot(edited((x, y, w, h, "black")), NONCE)
                eyes = result["eyes"]
                assert isinstance(eyes, list)
                self.assertEqual(
                    eyes[x // 320],
                    {
                        "background": 57600 - w * h,
                        "grid": 19200,
                        "wrong": 0,
                        "border_black": w * h,
                    },
                )
        # A corner can qualify on both axes without double subtraction.
        result = visible.screenshot(edited((0, 0, 4, 3, "black")), NONCE)
        eyes = result["eyes"]
        assert isinstance(eyes, list)
        self.assertEqual(
            eyes[0],
            {"background": 57588, "grid": 19200, "wrong": 0, "border_black": 12},
        )

    def test_invalid_runs_and_colors(self) -> None:
        for box in (
            (0, 0, 5, 240, "black"),
            (320, 236, 320, 4, "black"),
            (1, 0, 2, 240, "black"),
            (320, 1, 320, 2, "black"),
            (310, 10, 2, 210, "black"),
            (320, 0, 4, 240, "#000001"),
            (0, 0, 320, 2, "white"),
            (0, 0, 320, 1, "#000000fe"),
        ):
            with self.subTest(box=box), self.assertRaises(SmokeError):
                visible.screenshot(edited(box), NONCE)
        # A right-angle connection to the edge cannot rescue detached rows.
        with self.assertRaisesRegex(SmokeError, "eye_coverage"):
            visible.screenshot(
                edited((0, 0, 1, 240, "black"), (0, 2, 220, 2, "black")), NONCE
            )

    def test_exact_eye_limits(self) -> None:
        # 399 wrong pixels, then 400, including a detached black pixel.
        wrong = ((10, 10, 19, 21, "white"),)
        visible.screenshot(edited(*wrong), NONCE)
        with self.assertRaisesRegex(SmokeError, "eye_coverage"):
            visible.screenshot(edited(*wrong, (1, 10, 1, 1, "black")), NONCE)
        # 960 exempt pixels plus 3840 unclassified pixels leave 72000.
        boundary = ((0, 0, 320, 3, "black"), (0, 3, 320, 12, "#808080"))
        visible.screenshot(edited(*boundary), NONCE)
        with self.assertRaisesRegex(SmokeError, "eye_coverage"):
            visible.screenshot(edited(*boundary, (0, 15, 1, 1, "#808080")), NONCE)

    def test_individual_regions_and_incomplete_output(self) -> None:
        # 122/128 passes; 121/128 fails. Background: 3192/3360 is exactly 95%.
        for x, y, w, h in ((86, 67, 6, 1), (410, 18, 14, 12)):
            visible.screenshot(edited((x, y, w, h, "white")), NONCE)
            with self.assertRaisesRegex(SmokeError, "challenge_region"):
                visible.screenshot(
                    edited((x, y, w, h, "white"), (x + w, y, 1, 1, "white")), NONCE
                )
        # Shift the grid by eight pixels: centers still match but the interiors do not.
        assert Image is not None
        image = Image.open(io.BytesIO(tiles())).convert("RGBA")
        grid = image.crop((80, 60, 240, 180))
        image.paste("red", (80, 60, 240, 180))
        image.paste(grid, (88, 60))
        buf = io.BytesIO()
        image.save(buf, format="PNG")
        with self.assertRaisesRegex(SmokeError, "challenge_region"):
            visible.screenshot(buf.getvalue(), NONCE)
        # Missing side strip avoids all 72 regions. A blank eye pair also fails.
        for box in ((320, 0, 20, 240, "black"), (0, 0, 640, 240, "black")):
            with self.assertRaises(SmokeError):
                visible.screenshot(edited(box), NONCE)

    def test_non_neutral_baseline(self) -> None:
        raw = console(report(), tiles()).replace(
            packet("BASELINE", png("neutral")), packet("BASELINE", tiles())
        )
        with self.assertRaises(SmokeError):
            visible.evaluate(0, raw, NONCE)

    def test_independent_controls(self) -> None:
        good = console(report(), tiles())
        for old, new in (
            (b"SX withheld 1", b"SX withheld 0"),
            (b"SX maps 2", b"SX maps 1"),
            (b"mem:00:01:100", b"mem:00:01:118"),
            (b"SX reaped", b""),
            (b"XCB verified", b"XCB unknown"),
            (b"FRONT 8", b"FRONT 7"),
            (b"9 10 12", b"9 12 12"),
            (b"9 10 12", b"9 10 11"),
            (b"gamescope 143", b"gamescope 1"),
            (b"Power down", b"panic"),
        ):
            self.assertIn(old, good)
            with self.subTest(old=old), self.assertRaises(SmokeError):
                visible.evaluate(0, good.replace(old, new, 1), NONCE)
        for key, value in (
            ("image_index", 3),
            ("readback_verified", False),
            ("mismatched_pixels", 1),
        ):
            data = report()
            data["frames"][-1]["right_eye"][key] = value
            with self.subTest(key=key), self.assertRaises(SmokeError):
                visible.evaluate(0, console(data, tiles()), NONCE)
        for key, value in (
            ("submitted_projection_views", 1),
            ("submitted_layer_count", 0),
            ("end_frame_result", "XR_ERROR_RUNTIME_FAILURE"),
        ):
            data = report()
            data["frames"][-1][key] = value
            with self.subTest(key=key), self.assertRaises(SmokeError):
                visible.evaluate(0, console(data, tiles()), NONCE)
