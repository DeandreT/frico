# SPDX-License-Identifier: MIT
"""Disposable Frame guest only. Run the session graph with inert launchers."""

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
GRAPHICAL = "graphical-session.target"
GAMESCOPE = "gamescope-session.service"
LOGIN = "frico-steam-login.service"
UNITS = HOME / ".config/systemd/user"
EVENT = RUN / "vr-event"
PIPE = RUN / "test-archive"


def ctl(*args: str) -> str:
    return sp.check_output(["systemctl", "--user", *args], text=True).strip()


def show(unit: str, prop: str) -> str:
    return ctl("show", unit, "-p", prop, "--value")


def graph() -> None:
    # Inspect the assembled graph before substituting any launch command.
    assert EARLY in show(TARGET, "Wants").split()
    assert GAMESCOPE in show(TARGET, "BindsTo").split()
    assert GAMESCOPE in show(VR, "Requires").split()
    assert GRAPHICAL in show(LOGIN, "PartOf").split()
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
            LOGIN,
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


def probe() -> int:
    # Preserve the packaged [Unit] sections and target. Mask peripheral
    # wants and replace the three executables before starting anything.
    UNITS.mkdir(parents=True, exist_ok=True)
    pre = "graphical-session-pre.target"
    keep = (GAMESCOPE, VR, STEAM, EARLY, GRAPHICAL, pre, "basic.target")
    for unit in (TARGET, GAMESCOPE, VR, STEAM, GRAPHICAL, pre):
        for name in show(unit, "Wants").split():
            if name not in keep and not (UNITS / name).is_symlink():
                (UNITS / name).symlink_to("/dev/null")
    seed = UNITS / (GAMESCOPE + ".d/60-pico4-seed.conf")
    seed.parent.mkdir()
    seed.symlink_to("/dev/null")
    for name in (GAMESCOPE, VR, STEAM):
        vendor = (Path("/usr/lib/systemd/user") / name).read_text()
        service = "[Service]\n"
        if name != GAMESCOPE:
            service += "Restart=always\nTimeoutStopSec=20\n"
        if name == VR:
            service += "ExecStartPre=/bin/sh -c 'echo V > %t/vr-event'\n"
        if name == GAMESCOPE:
            service += (
                "ExecStartPre=/bin/sh -c 'if test -e %t/hold; then "
                "echo G > %t/vr-event; exec sleep infinity; fi'\n"
            )
        (UNITS / name).write_text(
            vendor.split("[Service]")[0]
            + service
            + "ExecStart=/usr/bin/sleep infinity\n"
        )
    ctl("daemon-reload")
    for name in (GAMESCOPE, VR, STEAM):
        assert "/usr/bin/sleep infinity" in show(name, "ExecStart")
        assert "deckard" not in show(name, "ExecStartPre")
        assert not show(name, "ExecStopPost")
    # After reload the inactive oneshot can be unloaded. Query the
    # declaring unit directly so its reverse edges exist in the manager.
    assert VR in show(EARLY, "Before").split()
    os.mkfifo(EVENT)
    return os.open(EVENT, os.O_RDWR)


def archive() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name in (
            "steamrtarm64/steam",
            "steamrtarm64/steamwebhelper",
            "RUNSTEAM.sh",
        ):
            data = b"#!/bin/sh\nexit 99\n"
            item = tarfile.TarInfo(name)
            item.mode = 0o755
            item.size = len(data)
            tar.addfile(item, io.BytesIO(data))
    return buf.getvalue()


def attempt(fd: int, interrupt: bool) -> None:
    assert PENDING.exists()
    print("ORDER pending login", interrupt)
    PIPE.unlink()
    os.mkfifo(PIPE)
    start = sp.Popen(["systemctl", "--user", "start", TARGET])
    # The only reader is the helper's tar. Hold EOF until a concurrent
    # request returns. No elapsed-time assumption determines the ordering.
    with PIPE.open("wb", buffering=0) as stream:
        assert not COMPLETE.exists() and PENDING.exists()
        assert show(VR, "ActiveState") == "inactive"
        sp.run([HEALTH, "--repair-now"], check=True)
        assert show(VR, "ActiveState") == "inactive"
        if interrupt:
            ctl("kill", "--signal=KILL", EARLY)
        else:
            stream.write(archive())
    assert start.wait() == 0
    assert os.read(fd, 2) == b"V\n"
    PIPE.unlink()
    PIPE.write_bytes(archive())
    assert show(VR, "Result") == "success"
    if interrupt:
        assert show(EARLY, "ActiveState") == "failed"
        assert show(EARLY, "Result") == "signal"
        assert PENDING.exists() and not COMPLETE.exists()
        blocked()
    else:
        assert show(EARLY, "Result") == "success"
        assert not PENDING.exists() and COMPLETE.exists()


def restart(fd: int, *, baseline: bool = False) -> None:
    assert PENDING.exists()
    names = (VR, GAMESCOPE, TARGET, GRAPHICAL, STEAM)
    before = [show(u, "InvocationID") for u in names]
    assert all(before)
    ctl("kill", "--signal=KILL", VR)
    assert os.read(fd, 2) == b"V\n"
    after = [show(u, "InvocationID") for u in names]
    assert all(after)
    changed = [a != b for a, b in zip(before, after)]
    print("ORDER restart", baseline, changed, PENDING.exists(), show(EARLY, "Result"))
    assert changed == [True, True, True, False, False]
    assert PENDING.exists() != baseline
    if not baseline:
        blocked()


def logout() -> None:
    ctl("stop", VR)
    ctl("stop", TARGET, GRAPHICAL)
    assert show(GRAPHICAL, "ActiveState") == "inactive"
    assert not (RUN / "frico-steam-login").exists()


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
    signal.alarm(850)
    graph()
    fd = probe()
    PIPE.write_bytes(archive())
    ctl("start", TARGET)
    assert os.read(fd, 2) == b"V\n"
    assert show(EARLY, "ConditionResult") == "no"
    assert not PENDING.exists() and not COMPLETE.exists()
    logout()
    sp.run(["/usr/share/deckard/steamvr_first_init.sh"], check=True)
    sp.run([HEALTH, "--repair-now"], check=True)
    attempt(fd, True)
    restart(fd)
    assert show(EARLY, "Result") == "signal"
    logout()
    print("ORDER interruption visible")
    attempt(fd, False)
    sp.run([HEALTH, "--repair-now"], check=True)
    restart(fd)
    assert COMPLETE.exists()
    sp.run([HELPER, "prepare"], check=True)
    assert COMPLETE.exists() and not PENDING.exists()
    logout()
    print("ORDER mandatory recovery")
    ctl("start", TARGET)
    assert os.read(fd, 2) == b"V\n"
    assert show(EARLY, "ConditionResult") == "no"
    assert COMPLETE.exists() and not PENDING.exists()
    sp.run([HEALTH, "--repair-now"], check=True)
    restart(fd)
    (RUN / "hold").touch()
    ctl("kill", "--signal=KILL", VR)
    assert os.read(fd, 2) == b"G\n"
    assert show(EARLY, "Job")
    logout()
    (RUN / "hold").unlink()
    assert PENDING.exists() and COMPLETE.exists()
    print("ORDER healthy skip and teardown")
    attempt(fd, False)
    logout()
    print("ORDER renewed login")

    # Negative control: restore the original pending-only condition, retaining
    # the same target link, helper, ordering and inert client units.
    (UNITS / EARLY).write_text(
        "[Unit]\nAfter=gamescope-session.service\nBefore=steamvr.service steam.service\n"
        "ConditionPathExists=%h/.local/share/.frico-steam-repair/pending\n"
        f"[Service]\nType=oneshot\nExecStart={HELPER} prepare\n"
        "TimeoutStartSec=90s\nTimeoutStopSec=20s\n"
    )
    ctl("daemon-reload")
    ctl("start", TARGET)
    assert os.read(fd, 2) == b"V\n"
    assert show(EARLY, "ConditionResult") == "no"
    for _ in range(2):
        sp.run([HEALTH, "--repair-now"], check=True)
        restart(fd, baseline=True)
        assert COMPLETE.exists()
    logout()
    os.close(fd)
    print("ORDER baseline repeated after skip and success")
    print("ORDER done")


if __name__ == "__main__":
    main()
