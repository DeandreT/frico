# SPDX-License-Identifier: MIT
"""Measure a single 1:1 replay. Report late/held poses alongside tracked ones."""

from itertools import pairwise
import math
from pathlib import Path
from statistics import mean, median
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from camera_motion import Sample, sample, verified_case, verify_rows

PERIOD = 480_000_000
TICKS_MS = 19_200
POSITION_VALID = 1 << 1
POSITION_TRACKED = 1 << 5


def timing(label: str, ns: list[int]) -> None:
    if ns:
        print(
            label,
            "ms min/median/max",
            *(round(v / 1e6, 3) for v in (min(ns), median(ns), max(ns))),
        )


def errors(
    label: str, samples: list[Sample], epoch: int, speed: float, height: float
) -> None:
    # Fixed PICO4_HMD_IN_BODY rotated into this rig's world axes. No fitted
    # origin, time shift, rescaling or subtraction of the stationary run.
    observations = [
        ((t - epoch) / 1e9, p) for t, p in samples if 0 <= t - epoch <= 23 * PERIOD
    ]
    print(label, "samples in trajectory", len(observations))
    for start, end in ((0.0, 2.4), (2.4, 11.04)):
        window = [(t, p) for t, p in observations if start <= t <= end]
        if not window:
            print(f"{start:g}-{end:g}s no samples; error unavailable")
            continue
        signed = [p[2] + 0.052 - speed * t for t, p in window]
        distances = [
            math.dist(p, (-0.04, height - 0.025, speed * t - 0.052)) for t, p in window
        ]
        t0, p0 = window[0]
        t1, p1 = window[-1]
        print(
            f"{start:g}-{end:g}s actual={t0:.4f}..{t1:.4f}s "
            f"z={p0[2]:.5f}..{p1[2]:.5f}m delta={p1[2] - p0[2]:.5f}m "
            f"expected={speed * (t1 - t0):.5f}m signed Z min/mean/max mm="
            f"{min(signed) * 1000:.2f}/{mean(signed) * 1000:.2f}/{max(signed) * 1000:.2f} "
            f"3D median/max mm={median(distances) * 1000:.2f}/{max(distances) * 1000:.2f}"
        )


def xrt_report(rows: list[list[str]], epoch: int, speed: float) -> None:
    valid: list[Sample] = []
    tracked: list[Sample] = []
    invalid = 0
    for fields in rows:
        if not 0 <= int(fields[0]) - epoch <= 23 * PERIOD:
            continue
        flags = int(fields[9])
        # Undefined coordinates can be finite. Check validity before parsing.
        if not flags & POSITION_VALID:
            invalid += 1
            continue
        valid.append(sample(fields, 2))
        if flags & POSITION_TRACKED:
            tracked.append(valid[-1])

    total = invalid + len(valid)
    print(
        f"XRT trajectory total={total} invalid={invalid} "
        f"valid-but-untracked={len(valid) - len(tracked)} tracked={len(tracked)}"
    )
    if total:
        print(
            f"XRT availability valid={len(valid)}/{total} tracked={len(tracked)}/{total}"
        )
    else:
        print("XRT availability unavailable: no trajectory samples")
    for label, data in (("XRT position-valid", valid), ("XRT tracked", tracked)):
        if len(data) < 2:
            print(label, "gap unavailable: fewer than two samples")
        else:
            timing(label + " gap", [b[0] - a[0] for a, b in pairwise(data)])
        errors(label, data, epoch, speed, 0.0)


def transport(lines: list[str]) -> list[int]:
    cams = [
        list(map(int, line.split()[1:])) for line in lines if line.startswith("CAM ")
    ]
    assert [i for i, _, _ in cams] == list(range(24))
    sof = [t for _, t, _ in cams]
    delivered = [d for _, _, d in cams]
    print("camera sets/s", 23e9 / (delivered[-1] - delivered[0]))
    timing("SOF period", [b - a for a, b in pairwise(sof)])
    timing("complete set period", [b - a for a, b in pairwise(delivered)])
    timing("SOF to last slot", [d - t for _, t, d in cams])
    (imu,) = [line for line in lines if line.startswith("IMU ")]
    pairs, batches, span, age, gap = map(int, imu.split()[1:])
    print(
        "IMU pairs/batches",
        pairs,
        batches,
        "batch Hz",
        (batches - 1) * 19_200_000 / span,
        "worst oldest sample age/gap ms",
        age / TICKS_MS,
        gap / TICKS_MS,
    )
    return sof


def report(log: str, name: str) -> None:
    case, found, tail = log.split(f"CASE {name}\n", 1)[1].partition(
        f"END {name} status="
    )
    assert found and "CASE " not in case
    status = int(tail.splitlines()[0])
    speed = 0.0225 if name == "moving" else 0.0
    print(name, "m/s", speed, "raw wait status", status)
    if status:
        verify_rows(case, name)
        print("FAILED: no clean shutdown; post-cleanup transport counters unavailable")
        sof = []
    else:
        sof = transport(verified_case(log, name).splitlines())
    images: list[Sample] = []
    latency: list[int] = []
    xrt: list[list[str]] = []
    poses: list[Sample] = []
    print("fusion gap reports", case.count("following SLAM after a gap"))
    for line in case.splitlines():
        if "POSECSV " in line and not line.startswith("POSECSV "):
            print("interleaved log:", line.split("POSECSV ")[0])
            line = line[line.index("POSECSV ") :]
        if line.startswith("SLAMCSV "):
            fields = line[8:].split(",")
            images.append(sample(fields, 5))
            latency.append(int(fields[1]) - int(fields[0]))
        elif line.startswith("POSECSV "):
            xrt.append(line[8:].split(","))
        elif line.startswith("OPENVR "):
            poses.append(sample(line.split()[1:], 1))
        elif any(
            marker in line
            for marker in ("SLAM: ", "Basalt: replaced", "Basalt: dropped")
        ):
            print(line)
    timing("image period", [b[0] - a[0] for a, b in pairwise(images)])
    arrivals = [t + lag for (t, _), lag in zip(images, latency)]
    timing("fusion period", [b - a for a, b in pairwise(arrivals)])
    if len(arrivals) > 1:
        print("fusion Hz", (len(arrivals) - 1) * 1e9 / (arrivals[-1] - arrivals[0]))
    if not sof:
        # Only a complete sequence can establish the first exposure without
        # the transport counters. Never fill in missing observations.
        assert len(images) == 24
        sof = [images[0][0] + i * PERIOD for i in range(24)]
    slots = [min(range(24), key=lambda i: abs(t - sof[i])) for t, _ in images]
    print(
        "visual updates",
        len(images),
        "missing exposure indices",
        sorted(set(range(24)) - set(slots)),
    )
    timing("image to fusion", latency)
    timing("sampled valid OpenVR gap", [b[0] - a[0] for a, b in pairwise(poses)])
    print("visual lag >500 ms", sum(v > 500_000_000 for v in latency))
    if not images:
        print("No visual initialization; prediction unavailable")
        return
    assert slots == sorted(set(slots))
    assert all(abs(t - sof[i]) < 20_000_000 for i, (t, _) in zip(slots, images))
    epoch = images[0][0] - slots[0] * PERIOD
    print(
        "last image s, measured Z, expected Z",
        (images[-1][0] - epoch) / 1e9,
        images[-1][1][2],
        speed * slots[-1] * 0.48,
    )
    xrt_report(xrt, epoch, speed)
    errors(
        "OpenVR valid callback (position flags unavailable)", poses, epoch, speed, 1.6
    )


if __name__ == "__main__":
    text = Path("result").read_text(errors="replace")
    for arm in ("stationary", "moving"):
        report(text, arm)
    if "BASALT HOST PASS\n" not in text or any(
        f"END {arm} status=0\n" not in text for arm in ("stationary", "moving")
    ):
        sys.exit("FAILED: incomplete guest lifecycle")
    print("Guest lifecycle passed; continuous position tracking is not certified")
