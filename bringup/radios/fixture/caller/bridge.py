# SPDX-License-Identifier: MIT
from collections.abc import Callable
from itertools import pairwise
import json
import os
from pathlib import Path
import subprocess
import time

missed = False


def notify(key: str, ack: str | None = None) -> bool:
    global missed
    try:
        fd = os.open("/run/station.pipe", os.O_WRONLY | os.O_NONBLOCK)
        try:
            os.write(fd, (key + "\n").encode())
        finally:
            os.close(fd)
        if ack:
            end = min(time.monotonic() + (55 if key == "stop" else 32), 2250)
            while time.monotonic() < end:
                if Path("/run/station." + ack).exists():
                    return True
                time.sleep(0.2)
            print("STATION_INCOMPLETE", key, flush=True)
            missed = True
            return False
        return True
    except TimeoutError:
        raise
    except OSError:
        missed = True
        print("STATION_INCOMPLETE", key, flush=True)
        return False


def sample_coverage(root: Path) -> bool:
    samples = []
    complete = True
    try:
        for line in (root / "station.rows").read_text().splitlines():
            if line.startswith(("POINT ", "STATION")):
                print(line, flush=True)
            if line == "STATION_INCOMPLETE":
                complete = False
            if line.startswith("STATION "):
                samples.append(json.loads(line[8:]))
        *before, marker, after = samples
        previous = 0
        for row in before:
            if (
                row["phase"] != "before"
                or not previous <= row["start_ns"] < row["end_ns"]
            ):
                return False
            previous = row["end_ns"]
        second = 1_000_000_000
        initial = before[0]["end_ns"]
        # A blind interval longer than one cadence plus a whole sample
        # cannot demonstrate continued observation of the transition.
        for left, right in pairwise(before):
            if (
                left["end_ns"] < 1284 * second
                and right["start_ns"] > 893 * second
                and right["start_ns"] - left["end_ns"] > (20 + 25) * second
            ):
                return False
        return bool(
            complete
            and initial <= 893 * second
            and any(
                893 * second <= row["start_ns"] and row["end_ns"] <= 1284 * second
                for row in before
            )
            and before[-1]["start_ns"] >= max(1500 * second, initial + 1000 * second)
            and marker["event"] == "teardown"
            and after["phase"] == "after"
            and previous <= marker["ns"] <= after["start_ns"] < after["end_ns"]
        )
    except TimeoutError:
        raise
    except (OSError, ValueError, IndexError, KeyError, TypeError):
        return False


def timeline_coverage(root: Path) -> bool:
    events = []
    complete = True
    try:
        rows = (root / "station.rows").read_text().splitlines()
        samples = [json.loads(line[8:]) for line in rows if line.startswith("STATION ")]
        if "STATION_INCOMPLETE timeline" in rows:
            complete = False
        for line in (root / "station.events/timeline").read_text().splitlines():
            event = json.loads(line)
            events.append(event)
            print("TIMELINE", line, flush=True)
            if "gap" in event or "incomplete" in event:
                complete = False
            if "baseline" in event and not event["baseline"]["station_watch"]:
                print("STATION_INCOMPLETE station-watch", flush=True)
                complete = False
        if events[0]["seen_ns"] > samples[0]["start_ns"]:
            print("STATION_INCOMPLETE initial", flush=True)
            complete = False
        complete = bool(
            complete
            and "baseline" in events[0]
            and all(a["seen_ns"] <= b["seen_ns"] for a, b in pairwise(events))
            and events[-1].get("closed") is True
            and events[-1]["seen_ns"] >= samples[-1]["end_ns"]
        )
    except TimeoutError:
        raise
    except (OSError, ValueError, IndexError, KeyError, TypeError):
        complete = False
    return complete


def report(root: Path = Path("/run")) -> bool:
    samples = sample_coverage(root)
    timeline = timeline_coverage(root)
    if not samples:
        print("STATION_INCOMPLETE samples", flush=True)
    if not timeline:
        print("STATION_INCOMPLETE timeline", flush=True)
    if missed or not (root / "station.done").exists():
        print("STATION_INCOMPLETE handback", flush=True)
        return False
    return samples and timeline


def masked(user: list[str], pids: Callable[[str], list[int]]) -> None:
    for name in ("steam", "steamvr"):
        state = subprocess.check_output(
            [
                *user,
                "systemctl",
                "--user",
                "show",
                name + ".service",
                "-p",
                "LoadState",
                "-p",
                "ActiveState",
                "-p",
                "MainPID",
            ],
            text=True,
            timeout=10,
            stderr=subprocess.DEVNULL,
        )
        assert set(state.splitlines()) == {
            "LoadState=masked",
            "ActiveState=inactive",
            "MainPID=0",
        }
    assert not pids("steam|steamwebhelper")
    print("MASKED inactive empty", flush=True)
