#!/usr/bin/python3.14 -B
# SPDX-License-Identifier: MIT
"""Guest-only runner installed as /guest-run by the stock overlay check."""

import base64
import os
from pathlib import Path
import subprocess
import sys
import time
from typing import Any

import seat_capture

runtime = Path("/run/gfx/runtime")
paths: list[Path] = []


def audit(event: str, args: tuple[Any, ...]) -> None:
    if event == "subprocess.Popen" and args[0] == seat_capture.CLIENT[0]:
        path = Path(args[1][-1])
        if (
            path in paths
            or path.parents[2] != runtime
            or path.parts[-2:] != ("live", "frame.png")
            or os.path.lexists(path)
        ):
            raise RuntimeError("unexpected request path")
        paths.append(path)


def observe() -> None:
    sys.addaudithook(audit)
    os.environ["GAMESCOPE_WAYLAND_DISPLAY"] = "gamescope-0"
    with subprocess.Popen(
        ["/stock-overlay"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
    ) as fixture:
        assert fixture.stdin is not None and fixture.stdout is not None
        for i in range(2):
            before = fixture.stdout.readline().strip()
            print("BEFORE", time.monotonic(), before, flush=True)
            if not before.startswith(f"{i} 0 "):
                raise RuntimeError("missing drawable precondition")
            records = []
            try:
                png = seat_capture.capture(runtime, report=records.append)
            finally:
                retired = len(paths) == i + 1 and all(
                    not os.path.lexists(p.parents[1]) for p in paths
                )
                print("REQUEST", paths[-1:], records, "retired", retired, flush=True)
            if not retired or records[0]["forced"] or records[0]["bytes"] != len(png):
                raise RuntimeError("capture cleanup or size")
            fixture.stdin.write("c")
            fixture.stdin.flush()
            after = fixture.stdout.readline().strip()
            print("AFTER", time.monotonic(), after, flush=True)
            if after != before.replace(f"{i} 0 ", f"{i} 1 ", 1):
                raise RuntimeError("drawable or focus changed")
            print("PNG", i, base64.b64encode(png).decode(), flush=True)
        status = fixture.wait(timeout=5)
        print("FIXTURE_EXIT", status, flush=True)
        if status:
            raise RuntimeError("fixture exit")
    (runtime / "observed").touch()


def main() -> None:
    if os.getuid() != 12345 or os.uname().machine != "aarch64" or not runtime.is_dir():
        raise RuntimeError("private guest only")
    if sys.argv[1:] == ["observe"]:
        observe()
        return
    os.environ.update(
        HOME="/run/gfx/home",
        LANG="C",
        LC_ALL="C",
        XDG_RUNTIME_DIR=str(runtime),
        XDG_CACHE_HOME="/run/gfx/xdg-cache",
        XDG_CONFIG_HOME="/run/gfx/home/.config",
        XDG_DATA_HOME="/run/gfx/home/.local/share",
        LP_NUM_THREADS="2",
        VK_DRIVER_FILES="/usr/share/vulkan/icd.d/lvp_icd.json",
        VK_ICD_FILENAMES="/usr/share/vulkan/icd.d/lvp_icd.json",
    )
    subprocess.run(["/usr/bin/busybox", "sha256sum", "-c", "/check.sha256"], check=True)
    game = subprocess.Popen(
        [
            "/usr/bin/gamescope",
            "--backend",
            "headless",
            "-W",
            "320",
            "-H",
            "240",
            "-w",
            "320",
            "-h",
            "240",
            "-r",
            "30",
            "--",
            "/guest-run",
            "observe",
        ]
    )
    try:
        status = game.wait(timeout=230)
    except subprocess.TimeoutExpired:
        game.kill()
        print("GAMESCOPE_FORCED", game.wait(), flush=True)
        raise
    print("GAMESCOPE_EXIT", status, time.monotonic(), flush=True)
    if status:
        raise RuntimeError("compositor exit")
    marker = runtime / "observed"
    if not marker.exists():
        raise RuntimeError("observer did not complete")
    marker.unlink()


if __name__ == "__main__":
    main()
