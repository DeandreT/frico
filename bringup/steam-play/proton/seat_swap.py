# SPDX-License-Identifier: MIT
"""Two cooperating observers: SteamRT owns the PE, the seat owns composition."""
import concurrent.futures as futures
import os
from pathlib import Path
import select
import subprocess as sp
import sys
import time

from d3d12 import verify
from seat_pixels import event, score

HOME = Path.home()
DRIVE = HOME / "compat/pfx/drive_c"
STAGES = (("first", "seen"), ("second", "checked"))


def sample(mode: str, timeout: float) -> bytes:
    return sp.check_output([sys.executable, "seat_pixels.py", mode], timeout=timeout)


def runtime(tool: Path, target: str) -> None:
    failed = False
    child = None
    with open("readback.log", "xb") as log:
        app = sp.Popen([tool / "proton", "waitforexitandrun", target], stdout=log, stderr=log)
        deadline = time.monotonic() + 480
        for ready, ack in STAGES:
            while not (DRIVE / ready).exists():
                if app.poll() is not None or time.monotonic() >= deadline:
                    event("missing", ready)
                    failed = True
                    break
                time.sleep(.1)
            if not (DRIVE / ready).exists():
                break
            event("ready", ready)
            end = time.monotonic() + 136
            try:
                try:
                    pid = verify(tool, HOME / "swap12.exe")
                    if child is None:
                        child = os.pidfd_open(pid)
                    elif select.select([child], [], [], 0)[0]:
                        raise RuntimeError("client replaced")
                    maps = Path(f"/proc/{pid}/maps").read_text()
                    event("renderer", pid, "gamescope-wsi-mapped",
                          "libVkLayer_FROG_gamescope_wsi" in maps)
                    environ = Path(f"/proc/{pid}/environ").read_bytes().split(b"\0")
                    for key in ("GAMESCOPE_WAYLAND_DISPLAY", "ENABLE_GAMESCOPE_WSI",
                                "DISABLE_GAMESCOPE_WSI", "DXVK_HDR", "ENABLE_HDR_WSI"):
                        event(key, next((v for v in environ if v.startswith(key.encode() + b"=")), "unset"))
                except (Exception, SystemExit) as exc:
                    event("renderer failure", exc)
                    failed = True
                xid = b""
                while time.monotonic() < end and not (DRIVE / ack).exists():
                    if not xid:
                        try:
                            xid = sample("id", 4)
                            event("runtime XID", xid)
                            (DRIVE / (ready + ".xid")).write_bytes(xid)
                        except (OSError, sp.SubprocessError):
                            event("runtime focus unavailable")
                    time.sleep(.5)
                failed |= not xid or not (DRIVE / ack).exists()
            finally:
                (DRIVE / ack).touch()
        if child is None or not select.select([child], [], [], 60)[0]:
            event("child exit unverified")
            failed = True
        else:
            event("SWAP12-CHILD-EXITED")
            os.close(child)
        result = app.wait(timeout=60)
        event("WRAPPER-EXIT", result)
        if failed or result:
            raise SystemExit(1)


def seat() -> None:
    baseline: dict[str, bytes] = {}
    passed = True
    xid = None
    with futures.ThreadPoolExecutor(max_workers=3) as pool:
        for phase, (ready, ack) in enumerate(STAGES):
            limit = time.monotonic() + (620 if not phase else 100)
            while not (DRIVE / ready).exists():
                if (HOME / ".runtime-exit").exists() or time.monotonic() > limit:
                    raise RuntimeError("missing " + ready)
                time.sleep(.1)
            event("seat phase", ready)
            end = time.monotonic() + 127
            hits: set[str] = set()
            try:
                for attempt in range(3):
                    if time.monotonic() + 5 >= end or (DRIVE / ack).exists():
                        break
                    time.sleep(4)
                    event("sample", ready, attempt)
                    jobs = {pool.submit(sample, mode, min(timeout, max(1, end-time.monotonic()))): mode
                            for mode, timeout in (("window", 8), ("pixmap", 8), ("full", 41))}
                    for job in futures.as_completed(jobs):
                        mode = jobs[job]
                        try:
                            pixels = job.result()
                            focused = None
                            if mode != "full":
                                header, pixels = pixels.split(b"\n", 1)
                                current, focused = header.split()
                                if xid is None:
                                    xid = current
                                if current != xid:
                                    passed = False
                                    raise ValueError("XID changed")
                            ok, delta = score(pixels, phase, baseline.get(mode))
                            event(ready, attempt, mode, xid, "match", ok, "changed", delta,
                                  "duplicate", baseline.get(mode) == pixels)
                            if ok and (mode == "full" or focused == b"1"):
                                hits.add(mode)
                                if not phase:
                                    baseline[mode] = pixels
                        except Exception as exc:
                            event(ready, attempt, mode, "unavailable", exc)
                    if len(hits) == 3:
                        break
                identity = DRIVE / (ready + ".xid")
                while not identity.exists() and time.monotonic() < end and not (DRIVE / ack).exists():
                    time.sleep(.2)
                passed &= (len(hits) == 3 and identity.exists() and identity.read_bytes() == xid
                           and not (DRIVE / ack).exists())
            finally:
                (DRIVE / ack).touch()
                event("ack", ack)
    if not passed:
        raise SystemExit("incomplete seat evidence")
    event("SEAT-PIXELS-PASS")


if __name__ == "__main__":
    if os.getuid() != 1000 or not (HOME / ".swap730").is_file() or os.getenv("DISPLAY") != ":1":
        raise SystemExit("requires the disposable game Xwayland")
    if len(sys.argv) == 3:
        runtime(Path(sys.argv[1]), sys.argv[2])
    else:
        seat()
