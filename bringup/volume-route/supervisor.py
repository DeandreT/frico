# SPDX-License-Identifier: MIT
"""One ordinary-account guest worker. The host scores QMP pixels separately."""

import ctypes as c
import os
from pathlib import Path
import re
import signal
import subprocess as sp
import sys
import time

if __name__ == "__main__":
    sys.path.insert(0, "/opt/idle")

from typing import NoReturn

import login
import route
from route import require
import scanout

ROOT = Path("/opt/idle")


def log(*fields: object) -> None:
    print("DRM1152", *fields, flush=True)


def preflight() -> None:
    require("frico.drm-session=once" in Path("/proc/cmdline").read_text().split())
    require(Path("/run/seat-keys-virt").is_file())
    require(
        Path("/sys/firmware/devicetree/base/compatible").read_bytes()
        == b"linux,dummy-virt\0"
    )
    require(os.uname().release == route.RELEASE and os.uname().machine == "aarch64")
    require(os.listdir("/sys/class/net") == ["lo"])
    require(
        not any(
            k in os.environ
            for k in (
                "DISPLAY",
                "WAYLAND_DISPLAY",
                "XAUTHORITY",
                "LD_PRELOAD",
                "LD_LIBRARY_PATH",
            )
        )
    )
    require(not any(Path("/sys/class/input").glob("event*")))
    require(not any(Path("/dev/input").glob("event*")))
    require(not processes("gamescope") and not processes("Xwayland"))
    route.check_gpu(Path("/sys/class/drm/card0"))
    for name, mode in (
        ("uinput", os.W_OK),
        ("udmabuf", os.R_OK | os.W_OK),
        ("dri/card0", os.R_OK | os.W_OK),
    ):
        path = Path("/dev") / name
        route.device(path)
        login.check(os.access(path, mode), name)
        log("permission", name)
    for name in ("libX11.so.6", "libXRes.so.1", "libdrm.so.2", "libxcb.so.1"):
        c.CDLL(name)
    for path in (
        ROOT / "idle",
        Path(route.ARGS[0]),
        Path("/usr/bin/Xwayland"),
        Path("/usr/bin/udevadm"),
    ):
        login.check(os.access(path, os.R_OK | os.X_OK), path.name)
    for name in (
        "lvp.json",
        "lib/libvulkan_lvp.so",
        "lib/libLLVM.so.23.1",
        "lib/libdisplay-info.so.4",
    ):
        login.check(os.access(ROOT / name, os.R_OK), name)
    route.verified(Path(route.ARGS[0]).read_bytes(), route.ELF)


def processes(name: str) -> dict[int, bytes]:
    found = {}
    for proc in Path("/proc").glob("[0-9]*"):
        try:
            if (
                proc.stat().st_uid == 1000
                and (proc / "comm").read_text().strip() == name
            ):
                found[int(proc.name)] = (proc / "cmdline").read_bytes().split(b"\0")[1]
        except (FileNotFoundError, ProcessLookupError):
            continue
    return found


def servers() -> tuple[int, int]:
    found = processes("Xwayland")
    require(len(found) == 2 and set(found.values()) == {b":0", b":1"})
    first, second = sorted(found, key=found.__getitem__)
    return first, second


def ticks(pid: int) -> int:
    return int(Path(f"/proc/{pid}/stat").read_bytes().rsplit(b") ", 1)[1].split()[19])


def tags(bound: route.Binding) -> None:
    scanout.verify_keys(bound)
    for dev in bound.nodes[1:]:
        data = Path(f"/run/udev/data/c{os.major(dev.number)}:{os.minor(dev.number)}")
        props = dict(
            line[2:].split("=", 1)
            for line in data.read_text().splitlines()
            if line.startswith("E:")
        )
        require(props.get("ID_INPUT") == props.get("ID_INPUT_KEY") == "1")
        require(
            "ID_INPUT_KEYBOARD" not in props
            and props.get("ID_SEAT", "seat0") == "seat0"
        )
        require(props.get("LIBINPUT_IGNORE_DEVICE", "0") == "0")
        require(
            any(
                route.device(p) == dev
                and p.stat().st_gid == 994
                and os.access(p, os.R_OK)
                for p in Path("/dev/input").glob("event*")
            )
        )


def wait_x(
    game: sp.Popen[bytes],
    pair: tuple[int, int],
    starts: tuple[int, ...],
    deadline: float,
    surface: sp.Popen[bytes] | None = None,
    window: int = 0,
    born: int = 0,
    *,
    once: bool = False,
) -> None:
    """Retry only normal X startup states. Keep both original server identities."""

    def current() -> None:
        require(game.poll() is None and servers() == pair)
        require(scanout.servers(game.pid, pair) == starts)
        if surface is not None:
            require(
                window > 0 and surface.poll() is None and ticks(surface.pid) == born
            )

    while True:
        current()
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError()
        result = sp.run(
            [
                sys.executable,
                "-IB",
                ROOT / "ready.py",
                str(game.pid),
                str(window),
                str(surface.pid if surface else 0),
            ],
            stdin=sp.DEVNULL,
            timeout=remaining,
            check=False,
        )
        current()
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError()
        if result.returncode == 0:
            return
        if once or result.returncode != 75:
            result.check_returncode()
        time.sleep(min(0.5, remaining))


def helper(mode: str) -> sp.Popen[bytes]:
    return sp.Popen(
        [ROOT / "idle", mode],
        env=dict(os.environ, FRICO_IDLE_DRM="once"),
        stdin=sp.PIPE,
        stdout=sp.PIPE,
    )


def send(proc: sp.Popen[bytes], text: str) -> None:
    if proc.stdin is None:
        raise ValueError("missing helper stdin")
    proc.stdin.write(text.encode() + b"\n")
    proc.stdin.flush()


def stop(proc: sp.Popen[bytes] | None, name: str) -> bool:
    if proc is None:
        return True
    try:
        require(proc.poll() is None)
        if name == "gamescope":
            proc.terminate()
        else:
            send(proc, "Q")
        code = proc.wait(timeout=16)
        log("exit", name, code)
        if name == "producer":
            require(
                proc.stdout is not None and proc.stdout.readline(64) == b"REMOVED\n"
            )
        return code == 0
    except (OSError, ValueError, sp.TimeoutExpired):
        log("drain-failed", name, proc.poll())
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        return False


def timeout(*_: object) -> NoReturn:
    raise TimeoutError()


def settle() -> None:
    sp.run(["/usr/bin/udevadm", "settle", "--timeout=10"], timeout=15, check=True)


def main() -> int:
    stage = "session"
    producer = game = surface = None
    complete = False
    signal.signal(signal.SIGALRM, timeout)
    signal.alarm(540)
    try:
        sd = login.Login()
        sid = login.validate(sd, os.environ, report=log)
        log("session-ok", "census=incomplete")
        stage = "coldplug-settle"
        settle()
        log("coldplug-settled")
        stage = "access"
        preflight()
        mask = int((ROOT / "challenge").read_text())
        require(0 < mask < 65536 and mask.bit_count() == 8)
        stage = "producer"
        producer = helper("producer")
        if producer.stdout is None:
            raise ValueError("missing producer stdout")
        nodes = producer.stdout.readline(160).decode().split()
        require(len(nodes) == 3 and nodes[0] == "NODES")
        stage = "producer-settle"
        settle()
        stage = "producer"
        binding = route.bind(producer, *nodes[1:])
        tags(binding)
        log("producer-ready", "uinput=created", "udmabuf-use=unmeasured")
        stage = "compositor"
        login.validate(sd, os.environ, sid, report=log)
        env = dict(
            os.environ,
            LIBSEAT_BACKEND="logind",
            VK_DRIVER_FILES="/opt/idle/lvp.json",
            LD_LIBRARY_PATH="/opt/idle/lib",
        )
        game = sp.Popen(route.ARGS, env=env, stdin=sp.DEVNULL)
        start = ticks(game.pid)
        until = time.monotonic() + 280
        while len(processes("Xwayland")) < 2:
            require(game.poll() is None and time.monotonic() < until)
            time.sleep(0.5)
        stage = "servers"
        pair = servers()
        starts = scanout.servers(game.pid, pair)
        wait_x(game, pair, starts, until)
        log("servers-ok")
        stage = "descriptors"
        held = route.snapshot(game.pid, start, binding)
        log("descriptors-ok")
        stage = "surface"
        surface = helper("surface")
        born = ticks(surface.pid)
        if surface.stdout is None:
            raise ValueError("missing surface stdout")
        event = surface.stdout.readline(80).decode().split()
        require(len(event) == 2 and event[0] == "WINDOW")
        window = int(event[1])
        log("WINDOW", window)
        stage = "mapping"
        wait_x(game, pair, starts, time.monotonic() + 40, surface, window, born)
        log("viewable", window)
        for index, pattern in enumerate((mask, mask ^ 65535), 1):
            stage = f"draw{index}"
            send(surface, f"{pattern:x}")
            ack = surface.stdout.readline(80).decode().strip()
            require(ack == f"DRAW {index} {window}")
            log(ack)
            time.sleep(15)
            stage = f"bracket{index}"
            for side in range(2):
                if side:
                    time.sleep(10)
                login.validate(sd, os.environ, sid, report=log)
                require(
                    game.poll() is None
                    and surface.poll() is None
                    and ticks(surface.pid) == born
                )
                require(servers() == pair and scanout.servers(game.pid, pair) == starts)
                require(route.snapshot(game.pid, start, binding) == held)
                tags(binding)
                wait_x(
                    game,
                    pair,
                    starts,
                    time.monotonic() + 15,
                    surface,
                    window,
                    born,
                    once=True,
                )
                state = sp.check_output(
                    [ROOT / "idle", "observe"],
                    env=dict(os.environ, FRICO_IDLE_DRM="once"),
                    timeout=15,
                    text=True,
                ).strip()
                scanout.Sample.parse(ack, state)
                log(state)
        complete = True
    except login.Failure as exc:
        log(
            "incomplete",
            stage,
            f"operation={exc.operation}",
            f"errno={exc.number or '-'}",
        )
    except (OSError, ValueError, sp.SubprocessError, IndexError, AttributeError) as exc:
        detail = exc.errno if isinstance(exc, OSError) else "-"
        if isinstance(exc, sp.CalledProcessError):
            detail = f"exit={exc.returncode}"
        log("incomplete", stage, type(exc).__name__, detail)
    finally:
        signal.alarm(0)
        a = stop(surface, "surface")
        b = stop(game, "gamescope")
        try:
            time.sleep(2)
            gone = not processes("Xwayland") and not re.search(
                r"@?/tmp/\.X11-unix/X[01]$",
                Path("/proc/net/unix").read_text(),
                re.MULTILINE,
            )
        finally:
            d = stop(producer, "producer")
        log("drain", int(a), int(b), int(gone), int(d))
    return 0 if complete and a and b and gone and d else 1


if __name__ == "__main__":
    sys.exit(main())
