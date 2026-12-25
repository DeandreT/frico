# SPDX-License-Identifier: MIT
"""Strict receipt checks for a stock Gamescope stereo capture."""

from __future__ import annotations

from collections.abc import Callable, Iterator
import json
import re
from types import ModuleType

from .guest_gamescope import (
    MAX_CAPTURE_BYTES,
    SmokeError,
    _Image,
    _pillow_image,
    decode_png_rgba,
    decode_transfer,
    require,
    sha256,
)
from .guest_xr import _StereoEvaluator

SIZE = (640, 240)
EYE_SIZE = (896, 1007)
MAX_CLIENT_BYTES = 512 * 1024
MAX_FRAMES = 96
MIN_CAPTURE_DELTA = 3
PACKET_END = b"FRICO_VISIBLE_END"
KNOWN_FAILURES = {
    b"baseline_timeout",
    b"window_pixels_not_ready",
    b"no_post_capture_submission",
    b"capture_timeout",
    b"capture_transfer_timeout",
    b"xr_exited_before_capture",
    b"xr_exited_during_capture",
    b"initial_projection_timeout",
    b"gamescope_teardown",
    b"gamescope_forced_kill",
    b"gamescope_exit",
    b"monado_forced_kill",
    b"monado_exit",
}


def pillow() -> ModuleType:
    try:
        return _pillow_image()
    except ImportError as exc:
        raise SmokeError("missing_pillow") from exc


def rgb_class(r: int, g: int, b: int) -> str | None:
    if r >= 150 and g <= 70 and b <= 70:
        return "red"
    if b >= 150 and r <= 70 and g <= 70:
        return "blue"
    if g >= 150 and r <= 70 and b <= 70:
        return "green"
    if r >= 150 and g >= 150 and b <= 70:
        return "yellow"
    return None


def capture(png: bytes, *, baseline: bool) -> dict[str, object]:
    rgba = decode_png_rgba(png, SIZE)
    require(rgba.getchannel("A").getextrema() == (255, 255), "capture_transparency")
    pixels = rgba.convert("RGB")

    def rgb_data(image: _Image) -> Iterator[tuple[int, int, int]]:
        raw = image.tobytes()
        return zip(raw[::3], raw[1::3], raw[2::3])

    def region(
        eye: _Image,
        box: tuple[int, int, int, int],
        predicate: Callable[[int, int, int], bool],
    ) -> bool:
        x0, y0, x1, y1 = box
        pixels_here = rgb_data(eye.crop(box))
        return sum(predicate(*p) for p in pixels_here) * 100 >= 95 * (x1 - x0) * (
            y1 - y0
        )

    counts = []
    for index, (bg, center) in enumerate((("red", "blue"), ("green", "yellow"))):
        eye = pixels.crop((index * 320, 0, (index + 1) * 320, 240))
        totals = {"red": 0, "blue": 0, "green": 0, "yellow": 0}
        for pixel in rgb_data(eye):
            tag = rgb_class(*pixel)
            if tag:
                totals[tag] += 1
        counts.append(totals)
        if baseline:
            require(
                not any(totals.values())
                and region(
                    eye,
                    (32, 24, 288, 216),
                    lambda r, g, b: r == g == b and 22 <= r <= 42,
                ),
                "baseline_not_neutral",
            )
            continue
        require(
            49000 <= totals[bg] <= 64000
            and 13000 <= totals[center] <= 24500
            and not any(
                value >= 400 for key, value in totals.items() if key not in (bg, center)
            ),
            "capture_eye_colors",
        )
        boxes = (
            ((98, 73, 222, 167), center),
            ((26, 24, 62, 216), bg),
            ((258, 24, 294, 216), bg),
            ((90, 18, 230, 42), bg),
            ((90, 198, 230, 222), bg),
        )
        for box, expected in boxes:
            require(
                region(
                    eye,
                    box,
                    lambda r, g, b, expected=expected: rgb_class(r, g, b) == expected,
                ),
                "capture_eye_regions",
            )
    return {
        "width": SIZE[0],
        "height": SIZE[1],
        "sha256": sha256(png),
        "left_right_colors": counts,
    }


def packet(
    lines: list[bytes], index: int, name: bytes, max_bytes: int
) -> tuple[bytes, int]:
    prefix = b"FRICO_VISIBLE_" + name + b" "
    m = re.fullmatch(
        re.escape(prefix) + rb"([1-9]\d{0,5}) ([0-9a-f]{64})", lines[index]
    )
    if m is None or int(m[1]) > max_bytes:
        raise SmokeError("packet_metadata")
    try:
        end = lines.index(PACKET_END, index + 1)
        body = lines[index + 1 : end]
        require(body and all(len(line) == 76 for line in body[:-1]), "packet_size")
    except (ValueError, IndexError) as exc:
        raise SmokeError("packet_encoding") from exc
    return decode_transfer(body, int(m[1]), m[2]), end


def qualify(code: int, console: bytes, stereo: _StereoEvaluator) -> dict[str, object]:
    lines = console.replace(b"\r\n", b"\n").splitlines()
    require(code == 0, "qemu_exit")
    faults = [
        line.partition(b"=")[2]
        for line in lines
        if line.startswith(b"FRICO_VISIBLE_ERROR=")
    ]
    if faults:
        raise SmokeError(
            faults[0].decode("ascii")
            if faults[0] in KNOWN_FAILURES
            else "guest_failure"
        )
    protocol = [
        (i, line) for i, line in enumerate(lines) if line.startswith(b"FRICO_VISIBLE_")
    ]
    tags = tuple(line.partition(b" ")[0] for _, line in protocol)
    require(
        tags
        == (
            b"FRICO_VISIBLE_IDENTITY",
            b"FRICO_VISIBLE_BASELINE",
            PACKET_END,
            b"FRICO_VISIBLE_XCB",
            b"FRICO_VISIBLE_FRONT",
            b"FRICO_VISIBLE_CAPTURE",
            PACKET_END,
            b"FRICO_VISIBLE_PROGRESS",
            b"FRICO_VISIBLE_CLIENT",
            PACKET_END,
            b"FRICO_VISIBLE_CLEAN",
            b"FRICO_VISIBLE_SHUTDOWN",
        ),
        "guest_protocol",
    )
    exit_status = re.fullmatch(
        rb"FRICO_VISIBLE_CLEAN monado 0 gamescope (0|143)", protocol[10][1]
    )
    if exit_status is None:
        raise SmokeError("guest_lifecycle")
    require(
        protocol[0][1] == b"FRICO_VISIBLE_IDENTITY 12345 992 0 0660"
        and protocol[3][1] == b"FRICO_VISIBLE_XCB verified"
        and protocol[11][1] == b"FRICO_VISIBLE_SHUTDOWN poweroff"
        and re.fullmatch(rb"\[\s*\d+\.\d+\] reboot: Power down", lines[-1]),
        "guest_lifecycle",
    )
    front = re.fullmatch(rb"FRICO_VISIBLE_FRONT ([1-9]\d?)", protocol[4][1])
    progress = re.fullmatch(
        rb"FRICO_VISIBLE_PROGRESS ([1-9]\d?) ([1-9]\d?) ([1-9]\d?)", protocol[7][1]
    )
    if front is None or progress is None:
        raise SmokeError("capture_progress")
    window = int(front[1])
    before, complete, continued = map(int, progress.groups())
    require(
        8 <= window <= before <= complete < continued <= MAX_FRAMES
        and continued - before >= MIN_CAPTURE_DELTA,
        "capture_progress",
    )
    baseline, _ = packet(lines, protocol[1][0], b"BASELINE", MAX_CAPTURE_BYTES)
    screenshot, _ = packet(lines, protocol[5][0], b"CAPTURE", MAX_CAPTURE_BYTES)
    raw, _ = packet(lines, protocol[8][0], b"CLIENT", MAX_CLIENT_BYTES)
    try:
        report = json.loads(raw)
        require(type(report) is dict, "client_report")
        frame_count = report["rendered_frames_submitted"]
        require(
            type(frame_count) is int
            and continued <= frame_count <= MAX_FRAMES
            and report["recommended_view_size"] == list(EYE_SIZE),
            "client_progress",
        )
        valid, _, _ = stereo.evaluate_stereo_frame_outcome(
            "stereo_vulkan_render",
            0,
            report,
            "",
            "",
            True,
            expected_frames=frame_count,
        )
        require(valid, "client_stereo")
        for frame in report["frames"]:
            for eye in (frame["left_eye"], frame["right_eye"]):
                require(
                    (eye["width"], eye["height"]) == EYE_SIZE, "client_eye_geometry"
                )
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        raise SmokeError("client_report") from exc
    return {
        "baseline": capture(baseline, baseline=True),
        "capture": capture(screenshot, baseline=False),
        "window_submission": window,
        "capture_between_submissions": [before, continued],
        "image_complete_submission": complete,
        "post_image_submission": continued,
        "frames": frame_count,
        "source_eye_size": list(EYE_SIZE),
        "zero_mismatched_source_pixels": True,
        "monado_exit_status": 0,
        "gamescope_exit_status": int(exit_status[1]),
        "clean_shutdown": True,
    }
