# SPDX-License-Identifier: MIT
"""Check the live D3D12 renderer and either texture copies or X11 frames."""

import ctypes
import filecmp
import os
from pathlib import Path
import select
import struct
import subprocess
import sys
import time


def readback(raw: bytes) -> None:
    red = b"\xff\x00\x00\xff"
    cyan = b"\x00\xff\xff\xff"
    row = red * 64
    patch = red * 16 + cyan * 32 + red * 16
    if raw != row * 4 + row + patch * 2 + row:
        raise SystemExit("Incorrect texture readback")
    print("RGBA8: 64 changed pixels, 192 preserved")


def frame(raw: bytes, left: int) -> None:
    """Validate every BGR pixel of the Xvfb root, ignoring unused padding."""
    header = struct.unpack_from(">25I", raw)
    start = header[0] + 12 * header[19]
    if (
        header[0] < 100
        or header[1:8] != (7, 2, 24, 320, 240, 0, 0)
        or header[11:17] != (32, 1280, 4, 0xFF0000, 0xFF00, 0xFF)
        or len(raw) != start + 320 * 240 * 4
    ):
        raise SystemExit("Unexpected XWD layout")
    red, cyan = b"\0\0\xff\0", b"\xff\xff\0\0"
    row = red * 320
    patch = red * left + cyan * 80 + red * (240 - left)
    pixels = bytearray(raw[start:])
    pixels[3::4] = bytes(320 * 240)
    if pixels != row * 60 + patch * 120 + row * 60:
        raise SystemExit(f"Incorrect X11 frame at x={left}")
    print("X11-PASS", left)


def _emit(*args: object) -> None:
    # Emit each small renderer marker line in one formatted write on unbuffered pipes.
    sys.stdout.write(" ".join(map(str, args)) + "\n")
    sys.stdout.flush()


def verify(tool: Path, exe: Path) -> int:
    wine = tool / "files/lib/wine"
    required = {
        exe,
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
        if exe not in paths:
            continue
        _emit("LIVE", maps)
        for path in sorted(paths):
            if path in required or path.name.startswith(
                ("d3d12", "dxgi.", "winevulkan.", "libvulkan")
            ):
                _emit("MAP", path)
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
        _emit("PACKAGED-VKD3D-PROTON")
        return int(maps.parent.name)
    raise SystemExit("No live D3D12 process")


def main(tool: Path, target: str, verb: str = "runinprefix") -> None:
    if verb not in ("runinprefix", "waitforexitandrun"):
        raise SystemExit("Unexpected Proton verb")
    visible = target.endswith("\\swap12.exe")
    exe = Path.cwd() / ("swap12.exe" if visible else "readback.exe")
    drive = Path(os.environ["WINEPREFIX"]) / "drive_c"
    libc = ctypes.CDLL(None)
    fd = libc.inotify_init()
    if libc.inotify_add_watch(fd, bytes(drive), 8) < 0:
        raise SystemExit("Cannot watch prefix")
    with Path("readback.log").open("xb") as log:
        app = subprocess.Popen([tool / "proton", verb, target], stdout=log, stderr=log)
        child = None
        frame_error = None
        pid = os.pidfd_open(app.pid)
        deadline = time.monotonic() + 360
        stages = (
            [("first", "seen"), ("second", "checked")]
            if visible
            else [("pixels", "checked")]
        )
        for ready, ack in stages:
            while True:
                events, _, _ = select.select(
                    [fd, pid], [], [], max(0, deadline - time.monotonic())
                )
                if fd not in events:
                    raise SystemExit(f"Missing {ready}: exit={app.poll()}")
                if ready.encode() + b"\0" in os.read(fd, 65536):
                    break
            try:
                if visible:
                    time.sleep(8)  # Present can complete before X11 updates.
                    raw = Path("fb/Xvfb_screen0").read_bytes()
                    try:
                        frame(raw, 40 if ready == "first" else 200)
                    except SystemExit as error:
                        frame_error = error
                        print(error)
                else:
                    readback((drive / "pixels").read_bytes())
                if ack == "checked":
                    client = verify(tool, exe)
                    if verb == "waitforexitandrun":
                        child = os.pidfd_open(client)
            finally:
                (drive / ack).touch(exist_ok=False)
        if child is not None:
            if not select.select([child], [], [], 60)[0]:
                raise SystemExit("Swapchain process still running")
            print("SWAP12-CHILD-EXITED")
        result = app.wait(timeout=60)
        if child is not None:
            print("WRAPPER-EXIT", result)
        else:
            print("SWAP12-EXIT" if visible else "READBACK-EXIT", result)
        if result:
            raise SystemExit("Client failed")
        if frame_error:
            raise frame_error


if __name__ == "__main__":
    main(
        Path(sys.argv[1]),
        sys.argv[2],
        sys.argv[3] if len(sys.argv) > 3 else "runinprefix",
    )
