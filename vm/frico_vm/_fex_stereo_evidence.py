# SPDX-License-Identifier: MIT
"""Evaluate the native observer independently of the translated render report."""

from __future__ import annotations

from dataclasses import dataclass
import json
import re
from typing import cast

from .guest_gamescope import SmokeError, require
from .guest_xr import _stereo_helpers

Object = tuple[str, int]
Report = dict[str, object]


@dataclass(frozen=True)
class Snapshot:
    counts: tuple[int, int]
    sizes: tuple[tuple[int, int], tuple[int, int]]
    ipc: Object
    service: dict[Object, int]
    client: dict[Object, int]


def objects(text: str) -> tuple[Object, dict[Object, int]]:
    ipc: Object | None = None
    images: dict[Object, int] = {}
    entries = text.split(",")
    require(len(entries) <= 96, "map_limit")
    for item in entries:
        match = re.fullmatch(
            r"(ipc|mem):([0-9a-f]+:[0-9a-f]+):([1-9]\d{0,19}):([1-9]\d{0,15})", item
        )
        if not match:
            raise SmokeError("mapping")
        key = (str(match[2]), int(match[3]))
        require(key != ipc and key not in images, "duplicate_mapping")
        if match[1] == "ipc":
            require(ipc is None, "multiple_ipc")
            ipc = key
        else:
            images[key] = int(match[4])
    if ipc is None:
        raise SmokeError("missing_ipc")
    return ipc, images


def snapshot(line: str, step: int, service: int, client: int) -> Snapshot:
    fields = line.split()
    require(
        len(fields) == 13
        and fields[:2] == ["SX", "maps"]
        and all(re.fullmatch(r"\d{1,10}", n) for n in fields[2:11]),
        "snapshot",
    )
    phase, pid, left, right, lw, lh, rw, rh, server = map(int, fields[2:11])
    require((phase, pid, server) == (step, client, service), "process_identity")
    require(all(1 <= n <= 16384 for n in (lw, lh, rw, rh)), "dimensions")
    require(
        (left == 0 if step == 0 else 1 <= left <= 16)
        and (right == 0 if step < 2 else 1 <= right <= 16),
        "image_counts",
    )
    ipc, native = objects(fields[11])
    other, translated = objects(fields[12])
    require(ipc == other, "ipc_identity")
    return Snapshot((left, right), ((lw, lh), (rw, rh)), ipc, native, translated)


def verify_backing(steps: list[Snapshot]) -> list[list[Object]]:
    require(len(steps) == 4, "checkpoint_count")
    base, left, both, submitted = steps
    require(
        all(s.ipc == base.ipc and s.sizes == base.sizes for s in steps)
        and left.counts[0] == both.counts[0]
        and submitted.counts == both.counts,
        "changed_swapchains",
    )
    # Exclude everything already visible on either side. A newly mapped
    # duplicate of an existing service object cannot prove a new allocation.
    seen = set(base.service) | set(base.client) | {base.ipc}
    result: list[list[Object]] = []
    for eye, s in enumerate((left, both)):
        width, height = s.sizes[eye]
        keys = sorted(
            k
            for k in (s.service.keys() & s.client.keys()) - seen
            if s.service[k] == s.client[k] and s.service[k] >= width * height * 4
        )
        require(len(keys) == s.counts[eye], "eye_backing")
        for later in steps[eye + 2 :]:
            require(
                all(
                    later.service.get(k) == s.service[k] == later.client.get(k)
                    for k in keys
                ),
                "lost_backing",
            )
        result.append(keys)
        seen.update(s.service)
        seen.update(s.client)
    return result


def decode(line: str, prefix: str) -> Report:
    require(line.startswith(prefix) and len(line) <= 33000, "client_report")
    try:
        data: object = json.loads(line[len(prefix) :])
    except ValueError as exc:
        raise SmokeError("client_json") from exc
    if not isinstance(data, dict):
        raise SmokeError("client_object")
    return cast(Report, data)


def withheld(report: Report) -> None:
    require(
        report.get("tool") == "frico-xr-stereo-frame"
        and report.get("mode") == "render"
        and report.get("session_mode") == "vulkan_graphics_stereo"
        and report.get("loader_ok") is True
        and report.get("vulkan_loader_ok") is False
        and report.get("error_detail") == "failed loading libvulkan.so.1"
        and report.get("session_lifecycle_ok") is False
        and report.get("frames") == []
        and all(
            report.get(k, "missing") is None
            for k in (
                "create_instance_result",
                "create_session_result",
                "create_swapchain_result",
                "vk_create_instance_result",
                "vk_create_device_result",
            )
        )
        and all(
            type(report.get(k)) is int and report[k] == 0
            for k in (
                "extension_count",
                "swapchains_created",
                "frame_attempts_recorded",
                "rendered_frames_submitted",
            )
        ),
        "withheld_fallback",
    )


def verify_frames(report: Report, last: Snapshot) -> None:
    # The pinned runtime contains 45 XrExtensionProperties records; the
    # Khronos loader adds XR_EXT_debug_utils. No ambient API layers are staged.
    passed, errors, _ = _stereo_helpers().evaluate_stereo_frame_outcome(
        "stereo_vulkan_render", 0, report, "", "", True, expected_frames=2
    )
    require(passed, errors[0] if errors else "stereo")
    verify_translated_frames(report, last, 2)


def verify_translated_frames(
    report: Report, last: Snapshot, frames: int, *, grid_pixels: int | None = None
) -> None:
    """Additional FEX checks after the common stereo evaluator passes."""
    require(
        report.get("runtime_version") == "25.1.0"
        and "v25.1.0" in str(report.get("runtime_name"))
        and report.get("vulkan_device_name") == "llvmpipe (LLVM 21.1.5, 128 bits)"
        and report.get("rendered_frames_submitted") == frames
        and report.get("frame_attempts_recorded") == frames
        and report.get("recommended_view_size") == list(last.sizes[0])
        and report.get("error_detail") is None,
        "render_identity",
    )
    hashes: list[str] = []
    for i, frame in enumerate(cast(list[Report], report["frames"])):
        require(
            type(frame.get("frame_index")) is int and frame["frame_index"] == i,
            "frame_order",
        )
        for eye, key in enumerate(("left_eye", "right_eye")):
            data = cast(Report, frame[key])
            index = data.get("image_index")
            require(type(index) is int and 0 <= index < last.counts[eye], "image_index")
            w, h = last.sizes[eye]
            center = (
                grid_pixels
                if grid_pixels is not None
                else max(w // 2, 1) * max(h // 2, 1)
            )
            require(
                (data["width"], data["height"]) == (w, h)
                and data["center_pixels_verified"] == center
                and data["bg_pixels_verified"] == w * h - center,
                "pixel_counts",
            )
            digest = str(data["pixel_fnv1a"])
            require(
                re.fullmatch("[a-f0-9]{16}", digest) and digest != "0" * 16, "eye_hash"
            )
            if i == 0:
                hashes.append(digest)
            else:
                require(hashes[eye] == digest, "changed_pattern")


def evaluate(code: int, console: bytes) -> Report:
    require(
        code == 0
        and len(console) <= 256 << 10
        and console.count(b"reboot: Power down") == 1
        and re.search(rb"\[\s*\d+\.\d+\] reboot: Power down\s*\Z", console),
        "shutdown",
    )
    lines = [
        line.decode("ascii")
        for line in console.splitlines()
        if line.startswith((b"FRICO_", b"SX "))
    ]
    require(
        len(lines) == 13
        and lines[:3]
        == [
            "FRICO_KERNEL=7.2.0-pico4",
            "FRICO_NO_NETWORK_OR_GPU=yes",
            "FRICO_UDMABUF_NODE=0:992:660",
        ]
        and lines[-3:]
        == ["SX reaped", "FRICO_INIT_RESULT=0", "FRICO_SHUTDOWN=poweroff"],
        "protocol",
    )
    result, last = observations(lines[3:9])
    report = decode(lines[9], "SX render 0 ")
    verify_frames(report, last)
    return {**result, "report": report}


def observations(lines: list[str]) -> tuple[Report, Snapshot]:
    require(len(lines) == 6, "observation_count")
    withheld(decode(lines[0], "SX withheld 1 "))
    healthy = re.fullmatch(r"SX ENOEXEC healthy (\d{1,10}) (\d{1,10})", lines[1])
    live = re.match(r"SX maps 0 (\d{1,10}) ", lines[2])
    if healthy is None or live is None:
        raise SmokeError("service_health")
    service, control, client = int(healthy[1]), int(healthy[2]), int(live[1])
    require(
        len({service, control, client}) == 3 and min(service, control, client) > 1,
        "processes",
    )
    stages = [snapshot(lines[2 + i], i, service, client) for i in range(4)]
    backing = verify_backing(stages)
    return {
        "service": service,
        "client": client,
        "ipc": stages[0].ipc,
        "eye_backing": backing,
    }, stages[-1]
