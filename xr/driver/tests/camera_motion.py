# SPDX-License-Identifier: MIT
"""Compare the OpenVR host's observations with Monado's own tracked relations."""

import math
from pathlib import Path

Sample = tuple[int, tuple[float, float, float]]


def sample(fields: list[str], start: int) -> Sample:
    p = float(fields[start]), float(fields[start + 1]), float(fields[start + 2])
    assert all(map(math.isfinite, p))
    return int(fields[0]), p


def displacement(
    samples: list[Sample], start: int, name: str, scale: int
) -> list[float]:
    # Image timestamps advance at quarter speed. OpenVR asks for a prediction
    # at guest time, so only compare its distance to XRT, not to image time.
    windows = [
        [
            p
            for t, p in samples
            if a <= round((t - start) / (1000 * scale)) < a + 480_000
        ]
        for a in (480_000, 1_320_000, 2_160_000)
    ]
    assert all(len(w) >= 2 for w in windows), (name, list(map(len, windows)))
    points = [tuple(sum(p[i] for p in w) / len(w) for i in range(3)) for w in windows]
    first, mid, last = points
    distance = math.dist(first, last)
    print(name, "displacement (m)", round(distance, 4))
    if name.startswith("moving"):
        # At image time expect 0.09 m/s across 1.68 seconds.
        if scale == 1:
            assert 0.09 < distance < 0.22
        assert distance > 0.09
        assert min(math.dist(first, mid), math.dist(mid, last)) > 0.03
    else:
        assert max(math.dist(first, p) for w in windows for p in w) < 0.04
    return [b - a for a, b in zip(first, last)]


def verified_case(log: str, name: str) -> str:
    end = f"END {name} status=0\n"
    case, found, _ = log.split(f"CASE {name}\n", 1)[1].partition(end)
    assert found and "CASE " not in case
    verify_rows(case, name)
    stages = [
        "Basalt with cam_count=4",
        "SqrtKeypointVioEstimator initialized",
        "SLAM tracking (Basalt)",
        "Stopping HMD pose update thread",
        "Finished VIOFilter",
        "SLAM: ",
        "CLEANUP valid=",
    ]
    positions = [case.index(stage) for stage in stages]
    assert positions == sorted(positions)
    assert "FIXTURE station close" in case and "FIXTURE SSC close" in case
    assert "Using VIO config /usr/share/pico4-basalt/pico4-vio.json" in case
    return case


def verify_rows(case: str, name: str) -> None:
    assert "CAPTURE closed sets=24\n" in case
    scans = [
        list(map(int, line.split()[1:]))
        for line in case.splitlines()
        if line.startswith("SCAN ")
    ]
    assert len(scans) == 24
    with Path("tree/views").open("rb") as views:
        for i, scan in enumerate(scans):
            frame = i if name == "moving" else 0
            expected = [i]
            for camera in (0, 2, 1, 3):
                views.seek(((4 * frame + camera) * 480 + 240) * 640)
                row = views.read(640)
                assert len(row) == 640 and max(row) > min(row)
                expected.append(sum(x * (16 + 2 * p) for x, p in enumerate(row, 1)))
            assert scan == expected, (name, scan, expected)
    for slot in range(1, 5):
        assert len({s[slot] for s in scans}) == (24 if name == "moving" else 1)


def check(log: str, name: str) -> None:
    case = verified_case(log, name)
    poses: list[Sample] = []
    tracked: list[Sample] = []
    images: list[Sample] = []
    arrival: list[int] = []
    for line in case.splitlines():
        if line.startswith("OPENVR "):
            poses.append(sample(line.split()[1:], 1))
        elif line.startswith("POSECSV "):
            fields = line.removeprefix("POSECSV ").split(",")
            # xrt_defines.h: position valid (1 << 1), tracked (1 << 5).
            if int(fields[9]) & 0x22 == 0x22:
                tracked.append(sample(fields, 2))
        elif line.startswith("SLAMCSV "):
            fields = line.removeprefix("SLAMCSV ").split(",")
            images.append(sample(fields, 5))
            arrival.append(int(fields[1]))
    print(name, "visual updates", len(images), "tracked samples", len(tracked))
    assert len({t for t, _ in images}) >= 12
    # The driver converts 19.2 MHz QTimer ticks to ns. Use microseconds
    # throughout so ns rounding cannot move an exposure across a boundary.
    assert round((images[-1][0] - images[0][0]) / 1000) >= 2_400_000
    visual = displacement(images, images[0][0], name + " SLAM", 1)
    driver = displacement(tracked, arrival[0], name + " XRT", 4)
    host = displacement(poses, arrival[0], name + " OpenVR", 4)
    assert math.dist(driver, host) < 0.04
    if name == "moving":
        assert visual[2] > 0.09 and host[2] > 0.09
        for t, p in images:
            elapsed = (t - images[0][0]) / 1e9
            if elapsed >= 0.6:
                assert abs(p[2] - 0.09 * elapsed) < 0.02


if __name__ == "__main__":
    text = Path("result").read_text(errors="replace")
    for arm in ("stationary", "moving"):
        check(text, arm)
