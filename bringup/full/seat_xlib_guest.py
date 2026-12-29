# SPDX-License-Identifier: MIT
"""System observer for the disposable, client-free installed Xlib comparison."""

import ctypes
import os
from pathlib import Path
import secrets
import shutil
import signal
import subprocess as sp
import sys
import time

from seat_foreground import foreground
from seat_xlib import launch_history, lineage, record

HOME = Path("/home/steamos")
WORK = HOME / "xlib813"
RT = WORK / "SteamLinuxRuntime_4"
PROVIDER = "/usr/share/guestos/fex-mesa"
TRACE = Path("/sys/kernel/tracing/instances/x813")
ENV = {
    "HOME": str(HOME),
    "USER": "steamos",
    "LOGNAME": "steamos",
    "PATH": "/usr/bin",
    "XDG_RUNTIME_DIR": "/run/user/1000",
    "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus",
    "LC_ALL": "C",
    "DISPLAY": ":1",
}
Identity = tuple[str, str, str, str]


def check(ok: bool, why: str) -> None:
    if not ok:
        raise RuntimeError(why)


def stage(name: str) -> None:
    print("X813", name, round(time.monotonic(), 3), flush=True)


def command(
    *args: str,
    user: bool = False,
    cwd: Path | None = None,
    limit: int = 12,
    capture: bool = False,
) -> str:
    result = sp.run(
        args,
        check=False,
        timeout=limit,
        text=True,
        cwd=cwd,
        stdout=sp.PIPE if capture else None,
        user=1000 if user else None,
        group=1000 if user else None,
        extra_groups=[] if user else None,
        env=ENV if user else None,
    )
    check(result.returncode == 0, f"{args[0]} exit {result.returncode}")
    return (result.stdout or "").strip()


def unit(name: str) -> dict[str, str]:
    properties = (
        "LoadState",
        "ActiveState",
        "SubState",
        "Type",
        "MainPID",
        "NRestarts",
        "InvocationID",
    )
    data = command(
        "systemctl",
        "--user",
        "show",
        name,
        *(f"--property={key}" for key in properties),
        user=True,
        capture=True,
    )
    return dict(line.split("=", 1) for line in data.splitlines())


def seat(prior: Identity | None = None) -> Identity:
    session = foreground(prior[0] if prior else None)
    u = unit("gamescope-session.service")
    for key, value in (
        ("Type", "notify"),
        ("ActiveState", "active"),
        ("SubState", "running"),
        ("NRestarts", "0"),
    ):
        check(u.get(key) == value, "Gamescope " + key)
    proc = Path("/proc") / u["MainPID"]
    check(
        proc.stat().st_uid == 1000 and (proc / "exe").samefile("/usr/bin/gamescope"),
        "Gamescope executable or UID",
    )
    args = (proc / "cmdline").read_bytes().decode().split("\0")
    for name, val in (
        ("backend", "headless"),
        ("xwayland-count", "2"),
        ("nested-width", "1280"),
        ("nested-height", "800"),
        ("output-width", "1280"),
        ("output-height", "800"),
    ):
        flag = "--" + name
        check(
            args.count(flag) == 1
            and args[args.index(flag) + 1 : args.index(flag) + 2] == [val],
            "Gamescope " + name,
        )
    for client in ("steam.service", "steamvr.service"):
        state = unit(client)
        for key, val in (
            ("LoadState", "masked"),
            ("MainPID", "0"),
            ("ActiveState", "inactive"),
        ):
            check(state.get(key) == val, client + " " + key)
    check(
        sp.run(
            ["pgrep", "-u", "1000", "-x", "steam|steamwebhelper|vrserver|vrcompositor"],
            check=False,
            stdout=sp.DEVNULL,
            timeout=8,
        ).returncode
        == 1,
        "client exclusion",
    )
    current = (
        session,
        u["MainPID"],
        u["InvocationID"],
        (proc / "stat").read_text().split()[21],
    )
    check(
        len(current[2]) == 32 and (prior is None or prior == current),
        "Gamescope generation changed",
    )
    return current


def screens() -> None:
    command(
        "python3",
        "-Bc",
        """import ctypes as c
x=c.CDLL("libX11.so.6")
x.XOpenDisplay.restype=c.c_void_p
for d in [b":0",b":1"]:
 p=c.c_void_p(x.XOpenDisplay(d))
 if not p: raise RuntimeError("open display "+d.decode())
 if (x.XDisplayWidth(p,0),x.XDisplayHeight(p,0))!=(1280,800): raise RuntimeError("dimensions "+d.decode())
 x.XCloseDisplay(p)
for lib in ("libXcomposite.so.1","libpng16.so.16"): c.CDLL(lib)
""",
        user=True,
        limit=25,
    )
    stage("both screens verified")


def prepare(*, graphical_client: bool = True, direct: bool = False) -> None:
    stage("home")
    check(
        Path("/home").samefile("/run/frico-home") and HOME.stat().st_uid == 1000,
        "home bind or UID",
    )
    fs, opts = command(
        "findmnt", "-n", "-T", str(HOME), "-o", "FSTYPE,OPTIONS", capture=True
    ).split()
    check(
        fs == "ext4" and "noexec" not in opts.split(",") and "rw" in opts.split(","),
        "writable executable ext4 home",
    )
    check(shutil.disk_usage(HOME).free > 3 << 30, "home capacity")
    stage("payload identity")
    devices = [
        d
        for d in Path("/sys/class/block").glob("nvme*n*")
        if not (d / "partition").exists()
        and (d / "device/serial").is_file()
        and (d / "device/serial").read_text().strip() == "XLIB813"
    ]
    check(len(devices) == 1, "payload namespace count")
    dev = "/dev/" + devices[0].name
    check(
        command("blkid", "-s", "UUID", "-o", "value", dev, capture=True)
        == Path("/etc/x813-uuid").read_text().strip(),
        "payload UUID",
    )
    command("blockdev", "--setro", dev)
    check(
        command("blockdev", "--getro", dev, capture=True) == "1",
        "payload not read-only",
    )
    Path("/run/inputs").mkdir(mode=0o755)
    Path("/run/inputs").chmod(0o755)
    command("mount", "-t", "ext4", "-o", "ro,noload,nodev,nosuid", dev, "/run/inputs")
    flags = set(
        command(
            "findmnt", "-n", "-M", "/run/inputs", "-o", "OPTIONS", capture=True
        ).split(",")
    )
    for flag in ("ro", "nodev", "nosuid"):
        check(flag in flags, "missing mount option " + flag)
    check(bool({"noload", "norecovery"} & flags), "missing ext4 journal suppression")
    check("noexec" not in flags, "payload noexec")
    stage("payload extraction")
    command("mkdir", "-m700", str(WORK), user=True)
    command(
        "tar",
        "--no-same-owner",
        "--checkpoint=15000",
        "-xf",
        "/run/inputs/input.tar",
        cwd=WORK,
        limit=950,
        user=True,
    )
    command("umount", "/run/inputs")
    stage("payload pins")
    command("sha256sum", "-c", "/etc/x813-pins", cwd=WORK, user=True, limit=180)
    if direct:
        stage("private runtime extraction")
        command(
            "tar", "-xJf", "SteamLinuxRuntime_4.tar.xz", cwd=WORK, user=True, limit=950
        )
        command("sha256sum", "-c", "/etc/direct-shell", cwd=WORK, user=True)
        command("chmod", "700", "local-fex", cwd=WORK, user=True)
    stage("pv-verify")
    command("pressure-vessel-arm64/bin/pv-verify", cwd=RT, limit=480, user=True)
    command("mkdir", "-p", "var", cwd=RT, user=True)
    for option, path in (
        ("-w", "var"),
        ("-x", "./_v2-entry-point"),
        (
            "-x",
            "../client"
            if graphical_client
            else str(next(RT.glob("steamrt4_platform_*/files/bin/bash"))),
        ),
        *(
            (
                ("-x", "../linuxarm64/steam-launch-wrapper"),
                ("-x", "../steamrtarm64/reaper"),
            )
            if not direct
            else ()
        ),
        ("-x", "/usr/bin/FEX"),
        ("-x", "/usr/bin/FEXServer"),
    ):
        stage("access " + path)
        command("test", option, path, cwd=RT, user=True)


def translated(pid: int) -> tuple[str, str]:
    proc = Path("/proc") / str(pid)
    check(proc.stat().st_uid == 1000, "translated UID")
    paths = {
        parts[5]
        for line in (proc / "maps").read_text().splitlines()
        if len(parts := line.split(maxsplit=5)) == 6
    }
    for file in ("/usr/bin/FEX", str(WORK / "client")):
        check(
            any(
                path in paths and (proc / ("root" + path)).samefile(file)
                for path in (file, "/run/host" + file)
            ),
            "missing mapping " + Path(file).name,
        )
    check(any("/libX11.so." in path for path in paths), "missing Xlib mapping")
    ns = os.readlink(proc / "ns/mnt")
    check(ns != os.readlink("/proc/self/ns/mnt"), "unchanged namespace")
    return (proc / "stat").read_text().split()[21], ns


def trace_start() -> None:
    if not TRACE.parent.is_dir():
        command("mount", "-t", "tracefs", "tracefs", "/sys/kernel/tracing")
    TRACE.mkdir()
    (TRACE / "tracing_on").write_text("0")
    (TRACE / "trace_clock").write_text("global")
    (TRACE / "buffer_size_kb").write_text("4096")
    for event in ("exec", "fork", "exit"):
        (TRACE / f"events/sched/sched_process_{event}/enable").write_text("1")
    for event in ("sys_exit_execve", "sys_enter_exit_group"):
        switch = TRACE / f"events/syscalls/{event}/enable"
        if switch.exists():
            switch.write_text("1")
        else:
            stage(event + " unavailable")


def trace_check(initial: int, pid: int | None, programs: list[str]) -> None:
    (TRACE / "tracing_on").write_text("0")
    trace = (TRACE / "trace").read_text()
    _, reached, events = launch_history(trace, initial, programs)
    stage("ordered exec prefix " + str(reached) + "/" + str(len(programs)))
    for event in events[-24:]:
        stage(event)
    stats = list((TRACE / "per_cpu").glob("cpu*/stats"))
    check(len(stats) == 4, "trace CPU count")
    for stat in stats:
        lines = stat.read_text().splitlines()
        losses = [
            int(line.split(":")[1])
            for line in lines
            if "overrun" in line or "dropped" in line
        ]
        check(bool(losses) and not any(losses), "trace loss or missing counters")
    if pid is not None:
        lineage(trace, initial, pid, programs)
        stage("lineage verified")


INNER = r"""
set -eu
cd "$HOME/xlib813"
trap 'echo "$?" >inner-status' EXIT
echo platform > inner-stage
. /usr/lib/os-release
[[ $HOSTTYPE:$EUID:$ID:$VERSION_ID == x86_64:1000:steamrt:4 ]]
[[ $VARIANT_ID == com.valvesoftware.steamruntime.platform-amd64_i386-steamrt4 ]]
[[ $BUILD_ID == 4.0.20261110.268882 ]]
echo namespace > inner-stage
ns=$(readlink /proc/self/ns/mnt)
[[ -n $ns && $ns != "$2" && -r /run/host/usr/lib/os-release ]]
echo client > inner-stage
./client "$1" &
pid=$!
echo "$pid" >child
status=0
wait "$pid" || status=$?
echo "$status" >child-status
(( status == 0 )) || exit "$status"
echo "$1" >exit-ok
"""


def wait_phase(phase: int, p: sp.Popen[bytes]) -> str:
    end = time.monotonic() + (30 if phase else 400)
    path = WORK / f"phase{phase}"
    while time.monotonic() < end:
        if path.is_file():
            return path.read_text()
        check(p.poll() is None, f"early wrapper return {p.returncode}")
        time.sleep(0.25)
    raise TimeoutError(f"phase {phase}")


def exercise(identity: Identity) -> None:
    stage("subreaper and trace setup")
    check(ctypes.CDLL(None).prctl(36, 1, 0, 0, 0) == 0, "subreaper")
    trace_start()
    token = secrets.token_hex(16)
    programs = [
        str(WORK / "linuxarm64/steam-launch-wrapper"),
        str(WORK / "steamrtarm64/reaper"),
        str(RT / "_v2-entry-point"),
    ]
    launch_env = dict(
        ENV,
        STEAM_LAUNCH_WRAPPER_AUDIO_NAMESPACE="0",
        STEAM_COMPAT_MACHINE_ARCHITECTURE="aarch64-linux-gnu",
        STEAM_COMPAT_EMULATOR=str(WORK / "local-fex/emulator.json"),
        STEAM_COMPAT_GRAPHICS_PROVIDER=PROVIDER + "/graphics_provider.json",
    )
    outer = os.readlink("/proc/self/ns/mnt")
    with (WORK / "runtime.log").open("xb") as log:
        stage("FEXServer")
        server = sp.Popen(
            ["FEXServer", "--foreground", "--persistent", "420"],
            cwd=WORK,
            stdout=log,
            stderr=sp.STDOUT,
            user=1000,
            group=1000,
            extra_groups=[],
            env=dict(launch_env, FEX_ROOTFS=PROVIDER),
        )
        time.sleep(2)
        check(server.poll() is None, f"early FEXServer return {server.returncode}")
        stage("launch")
        (TRACE / "tracing_on").write_text("1")
        p = sp.Popen(
            [
                programs[0],
                "--",
                programs[1],
                "SteamLaunch",
                "--",
                programs[2],
                "--verb=waitforexitandrun",
                "--",
                "/usr/bin/bash",
                "-ec",
                INNER,
                "probe",
                token,
                outer,
            ],
            stdout=log,
            stderr=sp.STDOUT,
            cwd=RT,
            user=1000,
            group=1000,
            extra_groups=[],
            env=launch_env,
        )
        window = None
        client = None
        for phase in (0, 1):
            stage(f"phase {phase} record")
            try:
                window = record(wait_phase(phase, p), token, phase, window)
                pid = int((WORK / "child").read_text())
            except Exception:
                stage(f"launcher status {p.poll()} server status {server.poll()}")
                if phase == 0:
                    trace_check(p.pid, None, programs)
                raise
            if phase == 0:
                trace_check(p.pid, pid, programs)
                client = pid, translated(pid)
            check((pid, translated(pid)) == client, "changed child before capture")
            foreground(identity[0])
            stage(f"phase {phase} capture")
            command(
                "python3",
                "-Bu",
                "-c",
                f'from seat_xlib import compare;compare({window},"{token}",{phase})',
                cwd=Path("/usr/libexec"),
                limit=108,
                user=True,
            )
            check((pid, translated(pid)) == client, "changed child after capture")
            seat(identity)
            stage(f"phase verified {phase}")
            release = WORK / "release"
            with release.open("x") as out:
                os.fchmod(out.fileno(), 0o644)
                out.write(token)
            release.rename(WORK / f"ack{phase}")
        stage("return")
        result = p.wait(timeout=120)
        stage(f"launcher status {result}")
        check((WORK / "inner-status").read_text().strip() == "0", "inner shell status")
        check(
            (WORK / "done").read_text() == token
            and (WORK / "exit-ok").read_text().strip() == token,
            "missing natural return",
        )
        check((WORK / "child-status").read_text().strip() == "0", "nonzero child")
        stage("natural client exit zero")
        check(result == 0, f"wrapper exit {result}")
        check(not Path(f"/proc/{pid}").exists(), "client remains")
        command(
            "python3",
            "-Bu",
            "-c",
            f"from seat_xlib import window_gone;window_gone({window})",
            cwd=Path("/usr/libexec"),
            user=True,
        )
        stage("CLI exit zero and window gone")
        check(server.wait(timeout=500) == 0, f"FEXServer exit {server.returncode}")
        end = time.monotonic() + 60
        while True:
            try:
                child, status = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                break
            if child:
                print("orphan status", status)
            check(time.monotonic() < end, "descendant drain timeout")
            time.sleep(0.2)
        seat(identity)
        screens()
        stage("PASS drained")


def ready(*, graphical_client: bool = True, direct: bool = False) -> Identity:
    signal.alarm(3400)
    check(
        os.geteuid() == 0
        and "frico813=1" in Path("/proc/cmdline").read_text().split()
        and b"linux,dummy-virt"
        in Path("/sys/firmware/devicetree/base/compatible").read_bytes().split(b"\0"),
        "expected disposable guest",
    )
    for device in Path("/sys/class/net").iterdir():
        if device.name != "lo":
            check(
                not (device / "device").exists()
                and not int((device / "flags").read_text(), 16) & 1,
                "unexpected network",
            )
    stage("user manager")
    end = time.monotonic() + 600
    while time.monotonic() < end:
        if (
            Path("/run/user/1000/bus").exists()
            and sp.run(
                [
                    "systemctl",
                    "--user",
                    "is-active",
                    "--quiet",
                    "gamescope-session.service",
                ],
                check=False,
                timeout=10,
                user=1000,
                group=1000,
                extra_groups=[],
                env=ENV,
            ).returncode
            == 0
        ):
            break
        time.sleep(5)
    else:
        raise TimeoutError("Gamescope readiness")
    stage("initial identity")
    identity = seat()
    values = command("systemctl", "--user", "show-environment", user=True, capture=True)
    sockets = [
        line.partition("=")[2]
        for line in values.splitlines()
        if line.startswith("GAMESCOPE_WAYLAND_DISPLAY=")
    ]
    check(len(sockets) == 1 and bool(sockets[0]), "Gamescope socket")
    ENV["GAMESCOPE_WAYLAND_DISPLAY"] = sockets[0]
    screens()
    prepare(graphical_client=graphical_client, direct=direct)
    seat(identity)
    return identity


def main() -> None:
    identity = ready()
    try:
        exercise(identity)
    finally:
        for name in ("inner-stage", "child-status", "inner-status"):
            path = WORK / name
            if path.is_file():
                value = path.read_text().strip()
                if (
                    name == "inner-stage"
                    and value in ("platform", "namespace", "client")
                ) or (
                    name in ("child-status", "inner-status")
                    and value.isdecimal()
                    and len(value) <= 3
                ):
                    print("X813", name, value)


if __name__ == "__main__":
    try:
        main()
    except sp.TimeoutExpired as exc:
        print("X813 command timeout", exc.timeout, file=sys.stderr)
        sys.exit(1)
