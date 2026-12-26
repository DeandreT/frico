# SPDX-License-Identifier: MIT
"""Inside the offline ARM64 guest only. Observe startup, then request close."""

import ctypes as c
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time


def main() -> None:
    home = Path.home()
    if (
        os.getuid() != 1000
        or Path.cwd() != home / "title"
        or home != Path("/home/steamos")
    ):
        raise SystemExit("Expected private guest")
    tool = Path(sys.argv[1])
    reuse = sys.argv[3:] == ["title-reuse"]
    x = c.CDLL("libX11.so.6")
    x.XOpenDisplay.restype = c.c_void_p
    display = c.c_void_p(x.XOpenDisplay(None))
    if not display:
        raise SystemExit("No display")
    root = x.XDefaultRootWindow(display)

    def atom(name: bytes) -> int:
        return int(x.XInternAtom(display, name, 0))

    def clients() -> list[int]:
        count = c.c_ulong()
        data = c.POINTER(c.c_ulong)()
        status = x.XGetWindowProperty(
            display,
            root,
            atom(b"_NET_CLIENT_LIST"),
            0,
            256,
            0,
            33,
            c.byref(c.c_ulong()),
            c.byref(c.c_int()),
            c.byref(count),
            c.byref(c.c_ulong()),
            c.byref(data),
        )
        if status:
            raise SystemExit("X11 client list unavailable")
        result = [int(data[i]) for i in range(count.value)]
        x.XFree(data)
        return result

    def title() -> int:
        # Watch window manager notifications; never activate a menu or dialog.
        event = (c.c_long * 24)()
        while True:
            for window in clients():
                name = c.c_char_p()
                if x.XFetchName(display, window, c.byref(name)):
                    text = name.value or b""
                    x.XFree(name)
                    print("X11", window, text[:80])
                    if text.startswith(b"OpenTTD 16.0"):
                        return window
            x.XNextEvent(display, c.byref(event))

    signal.alarm(420)
    x.XSelectInput(display, root, 1 << 22)  # PropertyChangeMask
    x.XSync(display, 0)
    with (home / "title.log").open("xb") as log:
        proc = subprocess.Popen(
            [
                str(tool / "proton"),
                "waitforexitandrun" if reuse else "runinprefix",
                sys.argv[2],
                *([] if reuse else ["-v", "win32"]),
                "-m",
                "null",
                "-s",
                "null",
                "-I",
                "OpenGFX",
                "-r",
                "800x600",
                "-x",
                "-c",
                r"C:\openttd.cfg",
            ],
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        window = title()
        print("OpenTTD 16.0 window", window)
        time.sleep(45)  # Allow the automatic title viewport to draw under TCG.
        wine = tool / "files/lib/wine"
        required = {
            str(Path.cwd() / "openttd.exe"),
            str(wine / "aarch64-windows/libarm64ecfex.dll"),
            str(wine / "aarch64-unix/ntdll.so"),
        }
        for maps in Path("/proc").glob("[0-9]*/maps"):
            try:
                paths = {
                    line.split(maxsplit=5)[-1].strip()
                    for line in maps.read_text().splitlines()
                }
            except OSError:
                continue
            if required <= paths and (maps.parent / "ns/mnt").samefile(
                "/proc/self/ns/mnt"
            ):
                print("LIVE", maps, *sorted(required))
                break
        else:
            raise SystemExit("No translated game process")
        shutil.copyfile(home / "fb/Xvfb_screen0", home / "title.xwd")
        protocols = c.POINTER(c.c_ulong)()
        count = c.c_int()
        delete = atom(b"WM_DELETE_WINDOW")
        if (
            not x.XGetWMProtocols(display, window, c.byref(protocols), c.byref(count))
            or delete not in protocols[: count.value]
        ):
            raise SystemExit("Window does not accept close")
        x.XFree(protocols)
        # XClientMessageEvent, native LP64: type, serial, send_event, display,
        # window, message_type, format, data.l[0..4]. Timestamp is CurrentTime.
        event = (c.c_long * 24)(
            33, 0, 1, display.value, window, atom(b"WM_PROTOCOLS"), 32, delete
        )
        if not x.XSendEvent(display, window, 0, 0, c.byref(event)):
            raise SystemExit("Close request failed")
        x.XSync(display, 0)
        print("WM_DELETE_WINDOW sent")
        rc = proc.wait(timeout=100)
        print("OPENTTD-EXIT", rc)
        if rc or window in clients():
            raise SystemExit("Title did not exit cleanly")


if __name__ == "__main__":
    main()
