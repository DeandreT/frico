# SPDX-License-Identifier: MIT
"""Hold each palette until the independent X server capture is complete."""

import ctypes
import filecmp
import os
from pathlib import Path
import select
import shutil
import subprocess
import sys
import time


def verify(tool: Path) -> None:
    wine = tool / "files/lib/wine"
    required = {
        Path.cwd() / "orbit.exe",
        wine / "aarch64-unix/ntdll.so",
        wine / "aarch64-unix/winevulkan.so",
        wine / "aarch64-windows/libarm64ecfex.dll",
        Path.cwd() / "sw/libvulkan_lvp.so",
    }
    for maps in Path("/proc").glob("[0-9]*/maps"):
        try:
            paths = {
                Path(line.split(maxsplit=5)[5])
                for line in maps.read_text().splitlines()
                if "/" in line
            }
        except OSError:
            continue
        if Path.cwd() / "orbit.exe" not in paths:
            continue
        print("LIVE", maps)
        for path in sorted(paths):
            if path in required or path.name.startswith(
                ("d3d11.", "dxgi.", "winevulkan.", "libvulkan", "wined3d.")
            ):
                print("MAP", path)
        if not required <= paths or not (maps.parent / "ns/mnt").samefile(
            "/proc/self/ns/mnt"
        ):
            raise SystemExit("Missing translated Vulkan stack in runtime")
        for name in ("dxgi.dll", "d3d11.dll"):
            (mapped,) = [path for path in paths if path.name == name]
            packaged = wine / "dxvk/aarch64-windows" / name
            if not filecmp.cmp(mapped, packaged, shallow=False):
                raise SystemExit(f"Unexpected renderer: {mapped}")
        print("PACKAGED-DXVK")
        return
    raise SystemExit("No live orbit process")


def main(tool: Path, target: str) -> None:
    drive = Path(os.environ["WINEPREFIX"]) / "drive_c"
    libc = ctypes.CDLL(None)
    fd = libc.inotify_init()
    if libc.inotify_add_watch(fd, bytes(drive), 8) < 0:
        raise SystemExit("Cannot watch prefix")
    with Path("orbit.log").open("xb") as log:
        app = subprocess.Popen(
            [tool / "proton", "runinprefix", target], stdout=log, stderr=log
        )
        pid = os.pidfd_open(app.pid)
        deadline = time.monotonic() + 480
        for ready, ack in (("first", "seen"), ("painted", "captured")):
            while not (drive / ready).exists():
                events, _, _ = select.select(
                    [fd, pid], [], [], max(0, deadline - time.monotonic())
                )
                if fd not in events:
                    raise SystemExit(f"Missing {ready}: exit={app.poll()}")
                os.read(fd, 65536)
            # Present queues work asynchronously on the software adapter.
            time.sleep(8)
            shutil.copyfile("fb/Xvfb_screen0", ready + ".xwd")
            print("CAPTURE", ready)
            try:
                if ready == "painted":
                    verify(tool)
            finally:
                (drive / ack).touch(exist_ok=False)
        result = app.wait(timeout=90)
        print("ORBIT-EXIT", result)
        if result:
            raise SystemExit("Client failed")


if __name__ == "__main__":
    main(Path(sys.argv[1]), sys.argv[2])
