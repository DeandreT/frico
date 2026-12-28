# SPDX-License-Identifier: MIT
"""Score native PICO queries inside a disposable guest. Export counts only."""

import bisect
from collections import Counter
from itertools import pairwise
import math
import os
from pathlib import Path
import subprocess
import sys
import time

MS = 1_000_000
RUN = Path("/run/user/1000")
LOG = Path(".local/share/Steam/logs/vrserver.txt")


def require(ok: bool, reason: str) -> None:
    if not ok:
        raise RuntimeError(reason)


def rows(path: Path) -> list[list[str]]:
    return [
        s.replace(",", " ").split()
        for s in path.read_text().splitlines()
        if not s.startswith("#")
    ]


def check_frames() -> None:
    frames = [list(map(int, r)) for r in rows(RUN / "frames.txt")]
    require(len(frames) == 96, "incomplete camera input")
    with Path("/views").open("rb") as views:
        for i, (frame, slot, sof, checksum) in enumerate(frames):
            require((frame, slot) == (24 * (i // 4), i % 4), "frame order")
            require(sof == frames[0][2] + (i // 4) * 480 * MS, "frame clock")
            views.seek(((i // 4 * 4 + (0, 2, 1, 3)[slot]) * 480 + 240) * 640)
            row = views.read(640)
            require(len(row) == 640 and min(row) < max(row), "blank input")
            require(
                sum((16 + 2 * x) * k for k, x in enumerate(row, 1)) == checksum, "scan"
            )
    for slot in range(4):
        require(len({r[3] for r in frames[slot::4]}) == 24, "stationary views")
    print("NATIVE verified 96 moving rows")


def interior(times: list[int], start: int, end: int) -> range:
    # Include both bracketing observations. Never extend a state over a gap.
    i = bisect.bisect_right(times, start) - 1
    j = bisect.bisect_left(times, end)
    if (
        i < 0
        or j >= len(times)
        or any(times[k + 1] - times[k] > 25 * MS for k in range(i, j))
    ):
        return range(0)
    return range(i, j + 1)


def verify_schedule(visual: list[list[str]]) -> int:
    trace = rows(RUN / "measurement.trace")
    schedule = [
        ms
        for ms in range(750, 12501, 250)
        if not (5000 < ms < 6500 or 8500 < ms < 10000)
    ]
    print("NATIVE VIT lifecycle", dict(Counter(r[0] for r in trace)))
    require(
        [r[0] for r in trace]
        == ["create", "start", "epoch"] + ["pop"] * len(schedule) + ["stop", "destroy"],
        "provider lifecycle",
    )
    origin = int(trace[2][2])
    require(
        int(trace[-2][2]) == len(schedule) and int(trace[-2][3]) > 0, "provider drain"
    )
    require(all(int(a[1]) <= int(b[1]) for a, b in pairwise(trace)), "provider clock")
    print(
        "NATIVE sensor origin, start, stop, images",
        origin,
        trace[1][1],
        trace[-2][1],
        trace[-2][3],
    )
    require(len(visual) == len(schedule), "measurement count")
    print(
        "NATIVE measurement age range ms",
        [round(f(int(r[1]) - int(r[0]) for r in visual) / MS, 3) for f in (min, max)],
    )
    for ms, pop, fix in zip(schedule, trace[3:], visual):
        image = origin + ms * MS
        require(
            int(pop[2]) == int(fix[0]) == image and int(pop[3]) >= image + 40 * MS,
            "scheduled timestamp",
        )
        require(image <= int(pop[1]) <= int(fix[1]), "delivery clock")
        require(
            math.dist(tuple(map(float, fix[5:8])), (0, 0, max(0, ms - 6500) * 0.00003))
            < 0.0002,
            "measurement translation",
        )
    return origin


def verify_episodes(
    origin: int, visual: list[list[str]], eligible: dict[tuple[str, int], list[int]]
) -> None:
    require(all(int(r[2]) in (1, 2, 4) for r in visual), "unaccepted measurement")
    by_ms = {(int(r[0]) - origin) // MS: i for i, r in enumerate(visual, 1)}
    for last, resume in ((5000, 6500), (8500, 10000)):
        before, after = by_ms[last], by_ms[resume]
        expiry = origin + (last + 500) * MS
        arrival = int(visual[after - 1][1])
        require(
            int(visual[after - 1][2]) == 4 and arrival > expiry,
            "missing stale recovery",
        )
        for state, epoch in [("tracked", before), ("held", before), ("tracked", after)]:
            queries = eligible.get((state, epoch), [])
            print(
                "NATIVE episode",
                last,
                state,
                epoch,
                len(queries),
                "relative ms",
                [(q - origin) // MS for q in queries[:1] + queries[-1:]],
            )
            require(len(queries) >= 2, "missing episode coverage")
        print("NATIVE expiry/recovery ms", last + 500, (arrival - origin) // MS)


def score(moving: bool, synthetic: bool = False) -> None:
    imu = [list(map(int, r)) for r in rows(RUN / "imu.txt")]
    times = [r[2] for r in imu]
    require(times == sorted(times) and len(times) > 1, "IMU clock")
    # Translate architectural counter ticks to the guest's monotonic clock.
    offsets = [a - t * 10000 // 192 for a, t, _, _ in imu]
    offset = max(offsets)
    require(
        all(offset <= b - t * 10000 // 192 + MS for _, t, b, _ in imu), "clock drift"
    )
    fresh = [0 <= t - newest <= 19200 * 25 and b - a <= MS for a, t, b, newest in imu]
    poses: list[list[str]] = []
    visual: list[list[str]] = []
    fixes: list[tuple[int, int]] = []
    if moving:
        check_frames()
        poses = rows(Path("fusion_pose.csv"))
        visual = rows(Path("fusion_slam.csv"))
        print("NATIVE fusion results", dict(Counter(int(r[2]) for r in visual)))
        fixes = [(int(r[1]), int(r[0])) for r in visual if int(r[2]) in (1, 2, 4)]
        require(
            all(int(r[2]) in (0, 1, 2, 3, 4) for r in visual),
            "unexpected reset or runaway",
        )
        require(any(int(r[2]) == 1 for r in visual), "no acquisition")
        require(all(image <= arrival for arrival, image in fixes), "image clock")
    at = [int(p[0]) for p in poses]
    arrivals = [a for a, _ in fixes]
    require(at == sorted(at) and arrivals == sorted(arrivals), "unordered diagnostics")
    native = rows(Path("native.txt"))
    if synthetic:
        ticks, delivered = map(int, rows(RUN / "warmup.txt")[0])
        warm = ticks * 10000 // 192 + offset
        invalid = [int(r[0]) for r in native if int(r[4]) == 0]
        invalid_201 = [int(r[0]) for r in native if int(r[4]) == 0 and int(r[5]) == 201]
        print(
            "NATIVE invalid 201 count and first/last relative ms",
            len(invalid_201),
            [(q - warm) // MS for q in invalid_201[:1] + invalid_201[-1:]],
        )
        print(
            "NATIVE sensor 200th pair, delivery, first query ns",
            warm,
            delivered,
            native[0][0],
        )
        print(
            "NATIVE invalid count and first/last relative ms",
            len(invalid),
            [(q - warm) // MS for q in invalid[:1] + invalid[-1:]],
        )
    print(
        "NATIVE all class/connected/valid/result",
        dict(Counter(tuple(map(int, r[2:6])) for r in native)),
    )
    counts: Counter[tuple[str, int, int, int, int]] = Counter()
    excluded: Counter[str] = Counter()
    eligible: dict[tuple[str, int], list[int]] = {}
    motion: dict[str, list[list[float]]] = {}
    periods: dict[str, set[int]] = {}
    rotation = []
    positions = []
    held_z: dict[int, list[float]] = {}
    previous = 0
    for row in native:
        begin, end, device, connected, valid, result = map(int, row[:6])
        require(previous <= begin <= end, "query clock")
        previous = end
        values = list(map(float, row[6:]))
        require(
            len(values) == 18 and all(map(math.isfinite, values)), "matrix or velocity"
        )
        # Exclude boundaries even if the application is reading an older pose.
        lo, hi = begin - 100 * MS, end + 10 * MS
        window = interior(times, lo, hi)
        if end - begin > 10 * MS:
            excluded["query duration"] += 1
            continue
        if not window or not all(fresh[i] for i in window):
            excluded["IMU coverage" if not window else "IMU freshness"] += 1
            continue
        state, epoch = "rotation", 0
        if moving:
            span = interior(at, lo, hi)
            epoch = bisect.bisect_right(arrivals, lo)
            if not span:
                excluded["pose coverage"] += 1
                continue
            if not epoch or epoch != bisect.bisect_right(arrivals, hi):
                excluded[
                    "before acquisition" if not epoch else "measurement boundary"
                ] += 1
                continue
            flags = {int(poses[i][9]) & 0x33 for i in span}
            if any(not 0 <= int(poses[i][1]) - at[i] <= 10 * MS for i in span):
                excluded["request skew"] += 1
                continue
            # Orientation valid/tracked (0x11); position valid (2), tracked (32).
            expiry = fixes[epoch - 1][1] + 500 * MS
            if flags == {0x33} and hi < expiry:
                state = "tracked"
            elif flags == {0x13} and lo > expiry:
                state = "held"
            else:
                excluded[
                    "expiry boundary" if lo <= expiry <= hi else "relation flags"
                ] += 1
                continue
        counts[state, device, connected, valid, result] += 1
        eligible.setdefault((state, epoch), []).append(begin)
        periods.setdefault(state, set()).add(epoch)
        if device == connected == valid == 1:
            rotation.append(values[2])
            positions.append(values[11])
            if synthetic:
                phase = (
                    "stationary"
                    if fixes[epoch - 1][1] - int(visual[0][0]) < 5750 * MS
                    else "moving"
                )
                motion.setdefault(phase + " " + state, []).append(values)
            if state == "held":
                held_z.setdefault(epoch, []).append(values[11])
    print(
        "NATIVE samples",
        len(native),
        "eligible",
        sum(counts.values()),
        "states",
        dict(counts),
    )
    print("NATIVE epochs", {k: len(v) for k, v in periods.items()})
    print("NATIVE first exclusion", dict(excluded))
    require(
        sum(counts.values()) + sum(excluded.values()) == len(native), "query accounting"
    )
    if synthetic:
        for phase, values in motion.items():
            print(
                "NATIVE",
                phase,
                "valid samples",
                len(values),
                "XYZ span mm",
                [
                    round(
                        1000 * (max(v[i] for v in values) - min(v[i] for v in values)),
                        3,
                    )
                    for i in (3, 7, 11)
                ],
                "Z velocity range mm/s",
                [round(1000 * f(v[14] for v in values), 3) for f in (min, max)],
                "max angular speed",
                round(max(math.hypot(*v[15:]) for v in values), 5),
                "rotation span",
                round(
                    max(
                        max(v[i] for v in values) - min(v[i] for v in values)
                        for i in (0, 1, 2, 4, 5, 6, 8, 9, 10)
                    ),
                    6,
                ),
            )
        origin = verify_schedule(visual)
        verify_episodes(origin, visual, eligible)
    require(
        bool(native) and int(native[-1][1]) - int(native[0][0]) >= 12_000 * MS,
        "short observation",
    )
    if positions:
        print(
            "NATIVE valid Z span mm", round(1000 * (max(positions) - min(positions)), 2)
        )
    if moving:
        paired = periods.get("tracked", set()) & periods.get("held", set())
        print(
            "NATIVE paired epochs",
            len(paired),
            "held Z span mm per epoch",
            [round(1000 * (max(z) - min(z)), 2) for z in held_z.values() if len(z) > 1],
        )
        require(len(paired) >= 2, "insufficient tracked-to-held overlap")
    else:
        require(
            bool(rotation) and max(rotation) - min(rotation) > 0.02,
            "no native rotation",
        )


def mapped(pid: int, names: list[str]) -> bool:
    try:
        paths = {
            line.split()[-1]
            for line in Path(f"/proc/{pid}/maps").read_text().splitlines()
            if "r-x" in line
        }
        return all(
            any(
                p.endswith("/" + Path(n).name) and os.path.samefile(p, n) for p in paths
            )
            for n in names
        )
    except OSError:
        return False


def main() -> None:
    require(os.getuid() == 1000 and Path("/run/pico-test").exists(), "guest")
    moving = Path("/moving").exists()
    synthetic = sys.argv[1:] == ["--measurement-input"]
    env = dict(
        os.environ, LD_PRELOAD="/run/sensors.so", PICO4_FUSION_CSV=str(Path.cwd())
    )
    if synthetic:
        require(moving and Path("/run/measurements.txt").is_file(), "measurement input")
        env["VIT_SYSTEM_LIBRARY_PATH"] = "/run/measurement_vit.so"
    print(
        "NATIVE arm",
        "synthetic VIT" if synthetic else "moving" if moving else "rotation",
        flush=True,
    )
    with Path("server.log").open("xb") as log:
        server = subprocess.Popen(
            ["/usr/share/deckard/select_steamvr.sh", "bin/linuxarm64/vrserver"],
            env=env,
            stdout=log,
            stderr=subprocess.STDOUT,
        )
    for _ in range(150):
        if LOG.exists() and b"Initializing Pulse Audio" in LOG.read_bytes():
            break
        time.sleep(0.1)
    time.sleep(1)
    client = subprocess.Popen(["/run/native"])
    paired = False
    runtime = "/opt/steamvr/bin/linuxarm64/"
    names = [
        runtime + "vrserver",
        "/usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so",
        "/run/sensors.so",
    ]
    if synthetic:
        names.append("/run/measurement_vit.so")
    elif moving:
        names.append("/usr/lib/libbasalt.so.2.0.1")
    deadline = time.monotonic() + 30
    while client.poll() is None and time.monotonic() < deadline:
        if not paired and mapped(
            client.pid, [runtime + "libopenvr_api.so", runtime + "vrclient.so"]
        ):
            for p in Path("/proc").glob("[0-9]*/maps"):
                if mapped(int(p.parent.name), names):
                    if synthetic:
                        require("libbasalt" not in p.read_text(), "unexpected Basalt")
                        print("NATIVE live measurement provider; no Basalt")
                    paired = True
                    break
        time.sleep(0.1)
    print("NATIVE live pair", paired, "client", client.wait(timeout=2), flush=True)
    print("NATIVE passive server", server.wait(timeout=40), flush=True)
    text = Path("server.log").read_text(errors="replace") + LOG.read_text(
        errors="replace"
    )
    markers = [
        "Tracking cameras failed to start",
        "SLAM tracking (Basalt)",
        "Using VIO config /usr/share/pico4-basalt/pico4-vio.json",
        "IMU stream lost",
        "VRMsg_StartVRCompositor",
        "Stopping HMD pose update thread",
        "Finished VIOFilter",
        "FIXTURE SSC close",
        "FIXTURE station close",
        "Graceful exit",
    ]
    checks = [s in text for s in markers]
    print("NATIVE markers", dict(zip(markers, checks)), flush=True)
    require(
        not checks[3]
        and not checks[4]
        and not LOG.with_name("vrcompositor.txt").exists(),
        "loss or compositor",
    )
    # The driver labels the whole external VIT path "Basalt", regardless of provider.
    require(
        checks[:3] == [not moving, moving, not synthetic], "unexpected camera state"
    )
    gone = (
        subprocess.run(
            ["pgrep", "-x", "vrserver|vrcompositor|vrstartup|vrcmd"],
            stdout=subprocess.DEVNULL,
            check=False,
        ).returncode
        == 1
    )
    print("NATIVE runtime gone", gone)
    score(moving, synthetic)
    require(
        paired
        and gone
        and client.returncode == server.returncode == 0
        and checks[5]
        and (synthetic or checks[6])
        and all(checks[7:]),
        "mapping or lifecycle",
    )
    print("NATIVE coverage and lifecycle complete")


if __name__ == "__main__":
    main()
