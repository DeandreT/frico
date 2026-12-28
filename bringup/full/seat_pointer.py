# SPDX-License-Identifier: MIT
"""Drive the private motion control, with no desktop or host input."""

import os
from pathlib import Path
import select
import stat
import subprocess
import tempfile
import time

CONTROL = "/usr/libexec/seat-pointer"
RUNTIME = Path("/run/user/1000")
MARKER = Path("/run/frico-pointer-only")


def manager(*args: str) -> str:
    return subprocess.check_output(
        ["systemctl", "--user", *args], text=True, timeout=10
    ).strip()


def verify() -> tuple[int, str, int]:
    values = dict(
        line.split("=", 1)
        for line in manager(
            "show",
            "gamescope-session.service",
            "-p",
            "MainPID",
            "-p",
            "Type",
            "-p",
            "ActiveState",
            "-p",
            "SubState",
            "-p",
            "NRestarts",
            "-p",
            "InvocationID",
        ).splitlines()
    )
    pid = int(values["MainPID"])
    invocation = values["InvocationID"]
    info = MARKER.lstat()
    if (
        values["Type"] != "notify"
        or values["ActiveState"] != "active"
        or values["SubState"] != "running"
        or pid < 2
        or values["NRestarts"] != "0"
        or len(invocation) != 32
        or info.st_uid != 0
        or not stat.S_ISREG(info.st_mode)
        or stat.S_IMODE(info.st_mode) != 0o444
        or MARKER.read_text() != f"{pid} {invocation}\n"
    ):
        raise RuntimeError("unverified compositor")
    for unit in ("steam.service", "steamvr.service"):
        if manager("show", unit, "-p", "LoadState", "--value") != "masked":
            raise RuntimeError("unmasked client")
    if (
        subprocess.run(
            ["pgrep", "-u", "1000", "-x", "steam|steamwebhelper|vrserver|vrcompositor"],
            check=False,
            stdout=subprocess.DEVNULL,
        ).returncode
        != 1
    ):
        raise RuntimeError("unexpected client")
    return pid, invocation, info.st_ino


def composition() -> None:
    with tempfile.TemporaryDirectory(dir=RUNTIME) as folder:
        fifo = Path(folder) / "frame.png"
        os.mkfifo(fifo, 0o600)
        fd = os.open(fifo, os.O_RDWR | os.O_NONBLOCK)
        try:
            with subprocess.Popen(
                ["gamescopectl", "screenshot", str(fifo), "3"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            ) as cmd:
                buf = bytearray()
                start = time.monotonic()
                try:
                    while time.monotonic() - start < 38 and len(buf) < 6000000:
                        if cmd.poll() is None and time.monotonic() - start > 8:
                            raise TimeoutError("command")
                        if select.select([fd], [], [], 0.2)[0]:
                            buf.extend(os.read(fd, 65536))
                            if buf.endswith(b"\0\0\0\0IEND\xaeB`\x82"):
                                break
                    else:
                        raise TimeoutError("incomplete frame", len(buf))
                    if cmd.wait(3):
                        raise RuntimeError("composition request")
                finally:
                    if cmd.poll() is None:
                        cmd.kill()
        finally:
            os.close(fd)
    result = subprocess.check_output([CONTROL, "png"], input=buf, timeout=10)
    print("composition", round(time.monotonic(), 2), result.decode().strip())


def run(display: str, identity: tuple[int, str, int]) -> None:
    if verify() != identity:
        raise RuntimeError("compositor replaced")
    print("display", display)
    with subprocess.Popen(
        [CONTROL, display], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
    ) as child:
        assert child.stdout and child.stdin
        try:
            for marker, action in (("READY", "m"), ("DONE", "q")):
                for line in child.stdout:
                    print(line.rstrip())
                    if line.strip() == marker:
                        break
                else:
                    print("control stopped", child.wait(5))
                    return
                time.sleep(4)
                if verify() != identity:
                    raise RuntimeError("compositor replaced")
                try:
                    composition()
                except (TimeoutError, RuntimeError, subprocess.SubprocessError) as exc:
                    print("composition unavailable", type(exc).__name__, str(exc))
                if verify() != identity:
                    raise RuntimeError("compositor replaced")
                child.stdin.write(action)
                child.stdin.flush()
            print("control exit", child.wait(5))
        finally:
            if child.poll() is None:
                child.kill()


def main() -> None:
    if (
        os.getuid() != 1000
        or not MARKER.is_file()
        or b"linux,dummy-virt"
        not in Path("/sys/firmware/devicetree/base/compatible")
        .read_bytes()
        .split(b"\0")
    ):
        raise SystemExit("offline guest only")
    identity = verify()
    print("notified gamescope", identity[0])
    (socket,) = [
        line.split("=", 1)[1]
        for line in manager("show-environment").splitlines()
        if line.startswith("GAMESCOPE_WAYLAND_DISPLAY=")
    ]
    os.environ["GAMESCOPE_WAYLAND_DISPLAY"] = socket
    for display in (":0", ":1"):
        run(display, identity)
    if verify() != identity:
        raise RuntimeError("compositor replaced")


if __name__ == "__main__":
    try:
        main()
    except (
        OSError,
        RuntimeError,
        subprocess.SubprocessError,
        KeyError,
        ValueError,
    ) as exc:
        raise SystemExit(f"pointer control stopped: {exc}") from None
