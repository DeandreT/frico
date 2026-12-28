# SPDX-License-Identifier: MIT
"""Disposable Frame guest only. Never activate the graphical target."""

import io
import os
from pathlib import Path
import signal
import subprocess as sp
import tarfile

HOME = Path("/home/steamos")
RUN = Path("/run/user/1000")
PENDING = HOME / ".local/share/.frico-steam-repair/pending"
COMPLETE = HOME / ".local/share/Steam/.install-complete"
HELPER = "/usr/libexec/frico/steam-repair"
HEALTH = "/usr/share/deckard/steam-health-check"
EARLY = "frico-steam-pending.service"
VR = "steamvr.service"
STEAM = "steam.service"
TARGET = "gamescope-session.target"
PIPE = RUN / "test-archive"


def ctl(*args: str) -> str:
    return sp.check_output(["systemctl", "--user", *args], text=True).strip()


def show(unit: str, prop: str) -> str:
    return ctl("show", unit, "-p", prop, "--value")


def graph() -> None:
    # Inspect the assembled graph before substituting any launch command.
    assert EARLY in show(TARGET, "Wants").split()
    deps = ctl("list-dependencies", "--plain", "--all", "--full", TARGET).split()
    print("ORDER target", EARLY in deps, VR in deps, STEAM in deps)
    assert VR in deps and STEAM in deps
    assert "gamescope-session.service" in show(EARLY, "After").split()
    for unit in (STEAM, VR):
        assert unit in show(EARLY, "Before").split()
        assert show(unit, "Restart") == "always"
    for unit in (STEAM, VR, EARLY):
        assert show(unit, "TimeoutStartUSec") == "1min 30s"
        assert show(unit, "TimeoutStopUSec") == "20s"
    assert VR in show("gamescope-session.service", "PartOf").split()
    pre = show(STEAM, "ExecStartPre")
    assert pre.index("steam-health-check --track-started") < pre.index(
        HELPER + " prepare"
    )
    assert HELPER + " launch " in show(STEAM, "ExecStart")
    result = sp.run(
        [
            "systemd-analyze",
            "--user",
            "--man=no",
            "--generators=no",
            "--recursive-errors=no",
            "verify",
            TARGET,
            EARLY,
            STEAM,
            VR,
        ],
        check=False,
        capture_output=True,
    )
    if result.returncode:
        print("ORDER verify", result.returncode, result.stderr[:1000])
    assert b"ordering cycle" not in (result.stdout + result.stderr).lower()
    assert result.returncode == 0
    print("ORDER graph verified")


def probe() -> None:
    # Use the real Before= edge, but replace VR with a harmless timestamp.
    units = HOME / ".config/systemd/user"
    units.mkdir(parents=True, exist_ok=True)
    # Vendor .wants links survive a replacement service file.
    wants = units / (VR + ".wants")
    wants.mkdir()
    for name in show(VR, "Wants").split():
        (wants / name).symlink_to("/dev/null")
    (units / VR).write_text(
        f"[Unit]\nWants={EARLY}\n[Service]\nType=oneshot\nRemainAfterExit=yes\n"
        "ExecStart=/usr/bin/touch %t/vr-started\n"
    )
    ctl("daemon-reload")
    assert "/usr/bin/touch" in show(VR, "ExecStart")
    assert not show(VR, "ExecStartPre")
    assert not show(VR, "ExecStopPost")
    assert show(VR, "Wants").split() == [EARLY]
    assert EARLY in show(VR, "After").split()


def attempt(interrupt: bool) -> None:
    ready = RUN / "vr-started"
    ready.unlink(missing_ok=True)
    sp.run([HEALTH, "--repair-now"], check=True)
    start = sp.Popen(["systemctl", "--user", "start", VR])
    # The only reader is the helper's tar. Hold EOF until a concurrent
    # request returns. No elapsed-time assumption determines the ordering.
    with PIPE.open("wb", buffering=0) as stream:
        assert not COMPLETE.exists() and PENDING.exists()
        assert not ready.exists()
        sp.run([HEALTH, "--repair-now"], check=True)
        assert not ready.exists()
        if interrupt:
            ctl("kill", "--signal=KILL", EARLY)
        else:
            with tarfile.open(fileobj=stream, mode="w|") as archive:
                for name in (
                    "steamrtarm64/steam",
                    "steamrtarm64/steamwebhelper",
                    "RUNSTEAM.sh",
                ):
                    data = b"#!/bin/sh\nexit 99\n"
                    item = tarfile.TarInfo(name)
                    item.mode = 0o755
                    item.size = len(data)
                    archive.addfile(item, io.BytesIO(data))
    assert start.wait() == 0
    assert ready.exists()
    assert show(VR, "Result") == "success"
    if interrupt:
        assert show(EARLY, "ActiveState") == "failed"
        assert show(EARLY, "Result") == "signal"
        assert PENDING.exists() and not COMPLETE.exists()
        blocked()
    else:
        assert show(EARLY, "Result") == "success"
        assert not PENDING.exists() and COMPLETE.exists()
    ctl("stop", VR)


def blocked() -> None:
    result = sp.run(
        [HELPER, "desktop", "/usr/bin/false"],
        capture_output=True,
        check=False,
    )
    assert result.returncode == 1 and b"repair required before launch" in result.stderr


def main() -> None:
    assert __debug__ and os.getuid() == 1000 and Path.home() == HOME
    assert (
        b"linux,dummy-virt"
        in Path("/sys/firmware/devicetree/base/compatible").read_bytes()
    )
    assert HOME.stat().st_dev == Path("/dev/vdb").stat().st_rdev
    assert Path("/usr/lib/steam/steam.tar.zst").readlink() == PIPE
    signal.alarm(300)
    graph()
    probe()
    os.mkfifo(PIPE)
    ctl("start", VR)
    assert show(EARLY, "ConditionResult") == "no"
    assert not PENDING.exists() and not COMPLETE.exists()
    ctl("stop", VR)
    sp.run(["/usr/share/deckard/steamvr_first_init.sh"], check=True)
    attempt(True)
    print("ORDER interruption visible")
    attempt(False)
    # Any second extraction would block on the empty FIFO.
    sp.run([HELPER, "prepare"], check=True)
    ctl("start", VR)
    assert show(EARLY, "ConditionResult") == "no"
    assert COMPLETE.exists() and not PENDING.exists()
    ctl("stop", VR)
    sp.run([HEALTH, "--repair-now"], check=True)
    assert COMPLETE.exists() and PENDING.exists()
    blocked()
    attempt(False)
    print("ORDER done")


if __name__ == "__main__":
    main()
