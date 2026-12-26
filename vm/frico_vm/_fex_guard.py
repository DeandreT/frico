# SPDX-License-Identifier: MIT
"""Independent checks for LOCAL projection and two VIEW charts in the translated client."""

from __future__ import annotations

from functools import lru_cache
import math
from typing import cast

from . import _fex_stereo_evidence as evidence
from .guest_gamescope import SmokeError, require


@lru_cache(maxsize=4)
def source_hash(eye: int, word: int, bgra: bool) -> str:
    """Derive the byte stream from the host challenge, including the full exterior."""

    def pixel(bits: int) -> bytes:
        order = (4, 2, 1) if bgra else (1, 2, 4)
        return bytes(188 if bits & channel else 0 for channel in order) + b"\xff"

    bg, low, high = (1, 4, 6) if eye == 0 else (2, 3, 5)
    background = pixel(bg)
    # Extend the outermost cell four texels on each side, including corners.
    rows = [background * 896] * 496
    for row, height in enumerate((129, 126, 126, 130)):
        cells = b"".join(
            pixel(high if word & (1 << (8 * row + col)) else low)
            * (60 if col in (0, 7) else 56)
            for col in range(8)
        )
        rows.extend([background * 220 + cells + background * 220] * height)
    value = 14695981039346656037
    for line in rows:
        for byte in line:
            value = ((value ^ byte) * 1099511628211) & 0xFFFFFFFFFFFFFFFF
    return f"{value:016x}"


def vector(record: evidence.Report, name: str, length: int) -> list[float]:
    values = record.get(name)
    if (
        not isinstance(values, list)
        or len(values) != length
        or not all(type(v) in (float, int) and -1000 < v < 1000 for v in values)
    ):
        raise SmokeError("guard_" + name)
    return [float(v) for v in values]


def integers(actual: object, expected: list[int]) -> bool:
    return (
        isinstance(actual, list)
        and all(type(n) is int for n in actual)
        and actual == expected
    )


def same_rotation(p: list[float], q: list[float]) -> bool:
    return min(math.dist(p[:4], q[:4]), math.dist(p[:4], [-v for v in q[:4]])) < 1e-5


def check_chart(
    view: evidence.Report,
    data: evidence.Report,
    eye: int,
    a: float,
    b: float,
    original: list[float],
) -> None:
    image = data["image_index"]
    if type(image) is not int:
        raise SmokeError("image_index")
    slot = [eye, image]
    require(
        integers(data.get("released_image"), slot)
        and integers(view.get("background"), [*slot, 0, 0, 0, 896, 496])
        and integers(view.get("chart"), [*slot, 0, 224, 500, 448, 503])
        and view.get("local_space") is True
        and view.get("view_space") is True
        and type(view.get("visibility")) is int
        and view.get("visibility") == eye + 1,
        "layer_binding",
    )
    relative = vector(view, "view_pose", 7)
    quad = vector(view, "quad_pose", 7)
    width, height = vector(view, "size", 2)
    # The simulated device has parallel views, with a 63 mm eye relation.
    require(
        same_rotation(relative, [0, 0, 0, 1])
        and math.dist(relative[4:], [(eye - 0.5) * 0.063, 0, 0]) < 1e-5
        and vector(view, "view_fov", 4) == original,
        "view_geometry",
    )
    x, y, z = [v - u for u, v in zip(relative[4:], quad[4:], strict=True)]
    require(
        same_rotation(relative, quad)
        and abs(z + 1) < 1e-5
        and abs(x) < 1e-5
        and abs(width - a) < 1e-5
        and abs(y + height / 2 - 505 * b / 1007) < 1e-5
        and abs(y - height / 2 + 501 * b / 1007) < 1e-5,
        "chart_geometry",
    )


def verify(
    report: evidence.Report,
    last: evidence.Snapshot,
    frames: int,
    words: tuple[int, int],
) -> None:
    fmt = report.get("swapchain_format_selected")
    require(
        report.get("view_properties_result") == "XR_SUCCESS"
        and report.get("fov_mutable") is True
        and fmt in ("VK_FORMAT_R8G8B8A8_SRGB", "VK_FORMAT_B8G8R8A8_SRGB")
        and last.sizes == ((896, 1007),) * 2
        and last.counts == (3, 3),
        "guard_configuration",
    )
    evidence.verify_translated_frames(report, last, frames, grid_pixels=456 * 511)
    # Derive the pinned optical tangents from a centered 65 x 70 mm eye.
    a = math.tan(math.radians(85 / 2))
    b = a * 70 / 65
    for frame in cast(list[evidence.Report], report["frames"]):
        require(
            frame.get("submitted_layer_count") == 3
            and frame.get("view_result") == "XR_SUCCESS"
            and frame.get("view_valid") is True
            and type(frame.get("view_count")) is int
            and frame.get("view_count") == 2
            and all(
                type(frame.get(k)) is int
                and frame[k] == frame["predicted_display_time"]
                for k in ("view_time", "local_time", "submission_time")
            ),
            "layer_timing",
        )
        views = frame.get("projection")
        if not isinstance(views, list) or len(views) != 2:
            raise SmokeError("guard_views")
        poses: list[list[float]] = []
        for eye, name in enumerate(("left_eye", "right_eye")):
            view = views[eye]
            if not isinstance(view, dict):
                raise SmokeError("guard_view")
            pose = vector(view, "located_pose", 7)
            require(
                pose == vector(view, "submitted_pose", 7)
                and abs(math.hypot(*pose[:4]) - 1) < 1e-4,
                "guard_pose",
            )
            poses.append(pose)
            original = vector(view, "located_fov", 4)
            submitted = vector(view, "submitted_fov", 4)
            require(
                all(
                    abs(angle - math.atan(t)) < 5e-6
                    for angle, t in zip(original, (-a, a, b, -b), strict=True)
                ),
                "guard_optics",
            )
            require(
                all(abs(angle) < math.pi / 2 for angle in submitted), "guard_frustum"
            )
            left, right, up, down = map(math.tan, submitted)
            # Original guard reference rays constrain the exterior FOV independently.
            rays = (
                left + (right - left) * 340 / 896,
                left + (right - left) * 556 / 896,
                up + (down - up) * 383 / 1007,
                up + (down - up) * 623 / 1007,
            )
            require(
                all(
                    abs(actual - expected) < 1e-5
                    for actual, expected in zip(
                        rays,
                        (-a / 2, a / 2, 505 * b / 1007, -501 * b / 1007),
                        strict=True,
                    )
                ),
                "guard_angular_extent",
            )
            data = cast(evidence.Report, frame[name])
            check_chart(view, data, eye, a, b, original)
            require(
                all(
                    type(data.get(k)) is int
                    for k in (
                        "width",
                        "height",
                        "verified_pixel_count",
                        "center_pixels_verified",
                        "bg_pixels_verified",
                        "mismatched_pixels",
                    )
                )
                and data["pixel_fnv1a"]
                == source_hash(eye, words[eye], fmt == "VK_FORMAT_B8G8R8A8_SRGB"),
                "guard_readback",
            )
        separation = math.dist(poses[0][4:], poses[1][4:])
        reported = frame.get("stereo_view_separation_m")
        require(
            isinstance(reported, (int, float))
            and not isinstance(reported, bool)
            and abs(separation - 0.063) < 1e-5
            and abs(reported - separation) <= 0.000051,
            "guard_separation",
        )

        # The pinned stereo device has parallel eyes along the head's X axis.
        # Check in LOCAL coordinates so a rotating head is not treated as fixed.
        x, y, z, w = poses[0][:4]
        right_axis = (1 - 2 * (y * y + z * z), 2 * (x * y + w * z), 2 * (x * z - w * y))
        delta = [r - l for l, r in zip(poses[0][4:], poses[1][4:], strict=True)]
        require(
            abs(sum(a * b for a, b in zip(poses[0][:4], poses[1][:4], strict=True)))
            > 0.9999
            and math.dist(delta, [axis * separation for axis in right_axis]) < 0.0001,
            "guard_eye_order",
        )

        head = vector(frame, "head_in_local", 7)
        require(
            all(same_rotation(head, p) for p in poses)
            and math.dist(
                head[4:],
                [(l + r) / 2 for l, r in zip(poses[0][4:], poses[1][4:], strict=True)],
            )
            < 1e-5,
            "head_relation",
        )
