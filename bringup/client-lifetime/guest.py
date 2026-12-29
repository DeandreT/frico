# SPDX-License-Identifier: MIT
"""Only the generated ARM64 fixture may invoke this file."""

import os
from pathlib import Path
import select
import signal
import subprocess as sp
import time

assert os.getuid() == 1000 and Path(__file__) == Path("/run/guest.py")
assert Path("/run/manifest").read_text().startswith('["lifetime",')
assert Path("/usr/lib/systemd/libsystemd-shared-257.7-2.2.so").is_file()


def ctl(*args: str) -> str:
    return sp.check_output(["systemctl", "--user", *args], text=True).strip()


ACTORS = ""
units = [
    "gamescope-session.target",
    "gamescope-session.service",
    "steamvr.service",
    "steam.service",
    "graphical-session.target",
]
target, display, vr, client, graphical = ["life-" + u for u in units]
graph = {}
for unit in units:
    print("LIFE", unit, flush=True)
    graph["life-" + unit] = {}
    for line in ctl(
        "show",
        unit,
        "-p",
        "Type,ActiveState,PartOf,Wants,Requires,BindsTo,After,Before,Restart,RestartMode,RestartUSec,TimeoutStartUSec,TimeoutStopUSec,StartLimitBurst,StartLimitIntervalUSec,StopWhenUnneeded,PropagatesStopTo,RefuseManualStart,RefuseManualStop",
    ).splitlines():
        prop, value = line.split("=", 1)
        if prop in (
            "PartOf",
            "Requires",
            "Wants",
            "BindsTo",
            "Before",
            "After",
            "PropagatesStopTo",
        ):
            value = " ".join(sorted(set(value.split()).intersection(units)))
        if value:
            print("LIFE", prop, value)
            graph["life-" + unit][prop] = value


def show(unit: str, key: str) -> str:
    return ctl("show", unit, "-p", key, "--value")


assert all(row["ActiveState"] == "inactive" for row in graph.values())
assert "steamvr.service" in graph[display]["PartOf"].split()
assert "gamescope-session.service" in graph[vr]["After"].split()
assert "steamvr.service" in graph[client]["After"].split()
assert "steam-health-check" in show("steam.service", "ExecStartPre")
assert all(graph[u]["Restart"] == "always" for u in (vr, client))
runtime = Path("/run/user/1000")
work = runtime / "lifetime"
work.mkdir()
os.chdir(work)
Path("actors").write_text(ACTORS)
for name in ("events", "notify", "commit"):
    os.mkfifo(name)
events = os.open("events", os.O_RDWR)
gates = {name: os.open(name, os.O_RDWR) for name in ("notify", "commit")}
directory = runtime / "systemd/user"
directory.mkdir(parents=True, exist_ok=True)
actor = f"/usr/bin/bash {work}/actors"


def install(unit: str, body: str) -> None:
    # Project only relationships among these five units. Never pull in a
    # vendor unit, its hooks or a graphical session.
    props = graph[unit]
    text = "[Unit]\n"
    for key in ("Wants", "Requires", "PartOf", "BindsTo", "After", "PropagatesStopTo"):
        if key in props:
            text += key + "=" + " ".join("life-" + x for x in props[key].split()) + "\n"
    for key in ("StopWhenUnneeded", "RefuseManualStart", "RefuseManualStop"):
        text += f"{key}={props[key]}\n"
    if body:
        text += "StartLimitBurst=5\nStartLimitIntervalSec=10\n[Service]\n"
        text += f"Restart={props['Restart']}\nRestartSec={props['RestartUSec']}\n"
        text += f"TimeoutStartSec={props['TimeoutStartUSec']}\nTimeoutStopSec={props['TimeoutStopUSec']}\n"
        text += body.replace("@", actor)
    (directory / unit).write_text(text)


install(target, "")
install(graphical, "")
install(display, "Type=notify\nNotifyAccess=all\nExecStart=@ display\n")
install(
    vr,
    """ExecStartPre=@ pre
ExecStart=@ waiter
ExecStop=@ shutdown
ExecStopPost=@ account
""",
)
install(
    client,
    """ExecStartPre=@ health
ExecStartPre=@ prepare
ExecStart=@ client
""",
)
ctl("daemon-reload")


history: list[tuple[str, str, int, str]] = []


def until(kind: str) -> tuple[str, str, int, str]:
    deadline = time.monotonic() + 60
    while True:
        assert select.select([events], [], [], max(0, deadline - time.monotonic()))[
            0
        ], kind
        line = bytearray()
        while (b := os.read(events, 1)) != b"\n":
            line.extend(b)
        event, invocation, pid, detail = line.decode().split()
        history.append((event, invocation, int(pid), detail))
        print("LIFE", event, detail if event in ("shutdown", "account") else "-")
        if event == kind:
            return history[-1]


def ready() -> tuple[str, int]:
    generation = until("display")[1]
    os.write(gates["notify"], b"go\n")
    child = int(until("usable")[3])
    assert show(display, "ActiveState") == "active"
    return generation, child


def launched(generation: str) -> tuple[str, int, int]:
    _, invocation, pid, bound = until("client")
    assert bound == generation
    assert [e[0] for e in history if e[1] == invocation] == [
        "health",
        "prepare",
        "committed",
        "client",
    ]
    assert show(client, "InvocationID") == invocation
    return invocation, pid, int(Path("helper").read_text())


def loss(child: int) -> tuple[str, int]:
    Path("missing").touch()
    os.kill(child, signal.SIGKILL)
    assert until("shutdown")[3] == "0"
    assert until("account")[3] == "exit-code:0"
    Path("missing").unlink()
    return ready()


def recover(previous: str) -> bool:
    # An experiment with positive launch and replacement witnesses, not
    # an inference from the waiter's exit code or a unit stop notification.
    if any(show(u, "ActiveState") != "active" for u in (target, display, vr, client)):
        return False
    replacement = show(display, "InvocationID")
    invocation = show(client, "InvocationID")
    if previous == replacement or show(client, "SubState") != "running":
        return False
    launches = [
        e
        for e in history
        if e[0] == "client" and e[1] == invocation and e[3] == previous
    ]
    if not launches:
        return False
    pid, helper = launches[-1][2], int(Path("helper").read_text())
    assert all(Path(f"/proc/{p}").exists() for p in (pid, helper))
    ctl("--job-mode=fail", "try-restart", client)
    assert not any(Path(f"/proc/{p}").exists() for p in (pid, helper))
    return True


def stop(unit: str) -> None:
    ctl("stop", unit)
    assert show(unit, "ActiveState") == "inactive"
    assert not show(unit, "Job") or show(unit, "Job") == "0"


def teardown() -> None:
    # Observe target stop independently. Explicit cleanup is not SDDM.
    remaining = [u for u in graph if show(u, "ActiveState") != "inactive"]
    print("LIFE remaining", *remaining)
    ctl("stop", target, client, vr, display)
    assert all(show(unit, "ActiveState") == "inactive" for unit in graph)
    before = len(history)
    while select.select([events], [], [], 1)[0]:
        until("account")
    assert not remaining, ("survived stop", remaining)
    assert all(e[0] in ("shutdown", "account") for e in history[before:])


def check_startup(start: int) -> None:
    # Include intervening records consumed while waiting for each milestone.
    trace = [e[0] for e in history[start:]]
    assert trace == [
        "display",
        "account",
        "display",
        "usable",
        "shutdown",
        "account",
    ], trace


ctl("--no-block", "start", target)
first, child = ready()
old = launched(first)
second, child = loss(child)
assert first != second
assert recover(first)
fresh = launched(second)
assert old[0] != fresh[0]
assert not recover(first)
print("LIFE spanning and recovery verified")
stop(target)
assert not recover(second)
teardown()

Path("blocked").touch()
ctl("--no-block", "start", target)
first, child = ready()
prep = until("prepare")
second, child = loss(child)
assert show(client, "SubState") == "start-pre"
assert show(client, "InvocationID") == prep[1]
assert not recover(first)
os.write(gates["commit"], b"go\n")
assert launched(second)[0] == prep[1]
Path("blocked").unlink()
print("LIFE uninterrupted preparation verified")
stop(vr)
assert not recover(second)
teardown()

startup = len(history)
Path("reject").touch()
ctl("--no-block", "start", vr)
rejected = until("display")[1]
os.write(gates["notify"], b"go\n")
assert until("account")[3].startswith("exit-code:")
retried, _ = ready()
assert retried != rejected
assert not recover(rejected)
stop(vr)
teardown()
check_startup(startup)
print("LIFE startup retry without client verified")

# Negative controls are separate from the measured scenarios. Leave VR
# running on purpose; explicit cleanup must still run before rejection.
print("LIFE begin negative controls")
ctl("--no-block", "start", vr)
ready()
try:
    teardown()
except AssertionError as exc:
    reason, survivors = exc.args[0]
    assert reason == "survived stop" and vr in survivors
    assert all(show(unit, "ActiveState") == "inactive" for unit in graph)
else:
    raise AssertionError("cleanup masked an active service")

# Replay through the same FIFO, slipping a client between retry milestones.
replay = len(history)
for kind in (
    "display",
    "account",
    "display",
    "client",
    "usable",
    "shutdown",
    "account",
):
    os.write(events, f"{kind} synthetic 0 -\n".encode())
until("usable")
until("account")
try:
    check_startup(replay)
except AssertionError as exc:
    assert "client" in exc.args[0]
else:
    raise AssertionError("retry consumed an unexpected client")
print("LIFE both negative controls rejected")
print("LIFE PASS")
