# SPDX-License-Identifier: MIT
from collections.abc import Callable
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
            end = min(time.monotonic() + (55 if key == "stop" else 26), 2250)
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


def report(root: Path = Path("/run")) -> bool:
    complete = (root / "station.done").exists() and not missed
    samples = []
    events = []
    try:
        for line in (root / "station.rows").read_text().splitlines():
            if line.startswith(("POINT ", "STATION")):
                print(line, flush=True)
            if line.startswith("STATION_INCOMPLETE"):
                complete = False
            if line.startswith("STATION "):
                samples.append(json.loads(line[8:]))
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
        complete = (
            complete
            and "baseline" in events[0]
            and samples[0]["phase"] == "before"
            and samples[-2]["event"] == "teardown"
            and samples[-1]["phase"] == "after"
            and events[-1].get("closed") is True
            and events[-1]["seen_ns"] >= samples[-1]["end_ns"]
        )
    except (OSError, ValueError, IndexError, KeyError, TypeError):
        complete = False
    if not complete:
        print("STATION_INCOMPLETE coverage", flush=True)
    return complete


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
