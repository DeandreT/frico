# SPDX-License-Identifier: MIT
"""Check the live D3D12 renderer and two raw RGBA8 texture copies."""

import ctypes
import filecmp
import os
from pathlib import Path
import select
import subprocess
import sys
import time


def verify(tool: Path, raw: bytes) -> None:
    red = b"\xff\x00\x00\xff"
    cyan = b"\x00\xff\xff\xff"
    row = red * 64
    patch = red * 16 + cyan * 32 + red * 16
    if raw != row * 4 + row + patch * 2 + row:
        raise SystemExit("Incorrect texture readback")
    print("RGBA8: 64 changed pixels, 192 preserved")
    wine = tool / "files/lib/wine"
    required = {
        Path.cwd() / "readback.exe",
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
        if Path.cwd() / "readback.exe" not in paths:
            continue
        print("LIVE", maps)
        for path in sorted(paths):
            if path in required or path.name.startswith(
                ("d3d12", "dxgi.", "winevulkan.", "libvulkan")
            ):
                print("MAP", path)
        if not required <= paths or not (maps.parent / "ns/mnt").samefile(
            "/proc/self/ns/mnt"
        ):
            raise SystemExit("Missing translated Vulkan stack in runtime")
        for name in ("d3d12.dll", "d3d12core.dll", "dxgi.dll"):
            (mapped,) = [path for path in paths if path.name == name]
            renderer = "dxvk" if name == "dxgi.dll" else "vkd3d-proton"
            packaged = wine / renderer / "aarch64-windows" / name
            if not filecmp.cmp(mapped, packaged, shallow=False):
                raise SystemExit(f"Unexpected renderer: {mapped}")
        print("PACKAGED-VKD3D-PROTON")
        return
    raise SystemExit("No live readback process")


def main(tool: Path, target: str) -> None:
    drive = Path(os.environ["WINEPREFIX"]) / "drive_c"
    libc = ctypes.CDLL(None)
    fd = libc.inotify_init()
    if libc.inotify_add_watch(fd, bytes(drive), 8) < 0:
        raise SystemExit("Cannot watch prefix")
    with Path("readback.log").open("xb") as log:
        app = subprocess.Popen(
            [tool / "proton", "runinprefix", target], stdout=log, stderr=log
        )
        pid = os.pidfd_open(app.pid)
        deadline = time.monotonic() + 360
        while True:
            events, _, _ = select.select(
                [fd, pid], [], [], max(0, deadline - time.monotonic())
            )
            if fd not in events:
                raise SystemExit(f"Missing readback: exit={app.poll()}")
            if b"pixels\0" in os.read(fd, 65536):
                break
        try:
            verify(tool, (drive / "pixels").read_bytes())
        finally:
            (drive / "checked").touch(exist_ok=False)
        result = app.wait(timeout=60)
        print("READBACK-EXIT", result)
        if result:
            raise SystemExit("Client failed")


if __name__ == "__main__":
    main(Path(sys.argv[1]), sys.argv[2])
