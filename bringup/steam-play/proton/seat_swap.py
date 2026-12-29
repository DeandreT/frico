# SPDX-License-Identifier: MIT
"""Two cooperating observers: SteamRT owns the PE, the seat owns composition."""

from concurrent import futures
import importlib.util
import os
from pathlib import Path
import re
import secrets
import select
import stat
import subprocess as sp
import sys
import time
from types import ModuleType

from d3d12 import verify
from seat_pixels import event, score

HOME = Path.home()
DRIVE = HOME / "compat/pfx/drive_c"
STAGES = (("first", "seen"), ("second", "checked"))
FIRST_WAIT = 480
SECOND_WAIT = 100
CAPTURE_MODULE = Path("/usr/libexec/seat_capture.py")


def begin_exchange(drive: Path) -> bytes:
    for ready, ack in STAGES:
        for name in (ready, ack, ready + ".xid", ready + ".present"):
            if os.path.lexists(drive / name):
                raise RuntimeError("stale exchange: " + name)
    run = secrets.token_hex(16).encode()
    with (drive / "seat.run").open("xb") as stream:
        stream.write(run)
    return run


def record(path: Path) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 128:
            raise ValueError("invalid exchange file")
        return os.read(fd, 129)
    finally:
        os.close(fd)


def check_present(
    drive: Path, phase: int, run: bytes, previous: bytes | None, source: str
) -> bytes:
    ready, _ = STAGES[phase]
    raw = record(drive / (ready + ".present"))
    match = re.fullmatch(
        rb"PRESENT fence=([12]) wrong=(0|[1-9][0-9]{0,5}) "
        rb"adapter=(llvmpipe|lavapipe|other|unresolved) run=([0-9a-f]{32})\n",
        raw,
    )
    if not match or match[4] != run or int(match[1]) != phase + 1:
        raise ValueError("invalid or stale " + ready + " receipt")
    event(source, raw.split(b" run=")[0].decode())
    adapter: bytes = match[3]
    if match[2] != b"0" or adapter not in (b"llvmpipe", b"lavapipe"):
        raise ValueError("readback or software adapter failed")
    if previous is not None and adapter != previous:
        raise ValueError("adapter evidence changed")
    return adapter


def launch(
    verifier: list[str], entry: list[str], observer: list[str], home: Path
) -> int:
    """Record the two command statuses even when the observer also fails."""
    done = home / ".runtime-exit"
    success = home / ".inner-ok"
    started = home / ".app-start"
    if any(os.path.lexists(p) for p in (done, success, started)):
        raise RuntimeError("stale launch marker")
    runtime_dir = home / "SteamLinuxRuntime_4-arm64"
    event("VERIFY-START")
    result = sp.call(verifier, cwd=runtime_dir)
    event("VERIFY-RETURN", result)
    if result:
        event("ENTRY-SKIPPED", "SEAT-SKIPPED")
        return result

    event("ENTRY-ATTEMPT")
    with sp.Popen(entry, cwd=runtime_dir) as process:
        while not started.exists() and process.poll() is None:
            time.sleep(0.1)
        seat_process = None
        if started.exists():
            event("SEAT-START")
            seat_process = sp.Popen(observer, cwd=home)
        result = process.wait()
        event("ENTRY-RETURN", result)
        done.touch(exist_ok=False)
    if seat_process is None:
        event("SEAT-SKIPPED")
        return result or 1
    seat_result = seat_process.wait()
    event("SEAT-RETURN", seat_result)
    event("INNER-COMPLETED", success.is_file())
    return result or seat_result or int(not success.is_file())


def outer() -> int:
    namespace = os.readlink("/proc/self/ns/mnt")
    result = launch(
        ["timeout", "--verbose", "-k", "5", "90", "pressure-vessel/bin/pv-verify"],
        [
            "timeout",
            "--verbose",
            "-k",
            "10",
            "1630",
            "./_v2-entry-point",
            "--verb=waitforexitandrun",
            "--",
            "/usr/bin/bash",
            str(HOME / "seat_swap.sh"),
            "inner",
            namespace,
        ],
        [sys.executable, "-Bu", "seat_swap.py", "seat"],
        HOME,
    )
    event("APP-RETURN", result)
    return result


def sample(mode: str, timeout: float) -> bytes:
    return sp.check_output([sys.executable, "seat_pixels.py", mode], timeout=timeout)


def load_capture() -> ModuleType:
    spec = importlib.util.spec_from_file_location("seat_capture", CAPTURE_MODULE)
    if spec is None or spec.loader is None:
        raise ImportError("missing seat capture loader")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Composition:
    """One serial requester across both phases, owned by the outer seat."""

    pending = False

    def capture(self, end: float) -> bytes:
        if self.pending:
            raise RuntimeError("unresolved composition")
        deadline = min(end, time.monotonic() + 41)
        helper = load_capture()
        runtime = Path(os.environ["XDG_RUNTIME_DIR"])
        # The helper has no dispatch timestamp. Include setup in the delivery cap.
        budget = min(30, deadline - time.monotonic())
        if budget <= 0:
            raise TimeoutError("phase expired")
        records: list[dict[str, object]] = []
        info = None
        self.pending = True
        try:
            data = helper.capture(runtime, timeout=budget, report=records.append)
        finally:
            if len(records) == 1:
                info = records[0]
                self.pending = (
                    info["request"] is not None and info["completion"] is None
                )
                event(
                    "typed-transfer",
                    info["outcome"],
                    "request",
                    info["request"],
                    "first",
                    info["first"],
                    "completion",
                    info["completion"],
                    "exit",
                    info["exit"],
                    "cleanup",
                    info["cleanup"],
                    "returncode",
                    info["returncode"],
                    "forced",
                    info["forced"],
                    "bytes",
                    info["bytes"],
                )
        if (
            len(records) != 1
            or info is None
            or info["outcome"] != "ok"
            or info["completion"] is None
        ):
            raise RuntimeError("missing successful composition receipt")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("decode deadline")
        # Only the decoder can be interrupted here. The requester is already reaped.
        pixels = sp.check_output(
            [sys.executable, "seat_pixels.py", "full"], input=data, timeout=remaining
        )
        if time.monotonic() > deadline:
            raise TimeoutError("late decode")
        return pixels


def runtime(tool: Path, target: str) -> None:
    failed = False
    child = None
    run = begin_exchange(DRIVE)
    adapter = None
    with open("readback.log", "xb") as log:
        event("WRAPPER-START")
        (HOME / ".app-start").touch(exist_ok=False)
        app = sp.Popen(
            [tool / "proton", "waitforexitandrun", target], stdout=log, stderr=log
        )
        deadline = time.monotonic() + FIRST_WAIT
        for phase, (ready, ack) in enumerate(STAGES):
            while not (DRIVE / ready).exists():
                if app.poll() is not None or time.monotonic() >= deadline:
                    event("missing", ready)
                    failed = True
                    break
                time.sleep(0.1)
            if not (DRIVE / ready).exists():
                break
            end = time.monotonic() + 136
            try:
                event("ready", ready)
                try:
                    adapter = check_present(DRIVE, phase, run, adapter, "runtime")
                except (OSError, ValueError) as exc:
                    event("runtime receipt failure", ready, exc)
                    failed = True
                try:
                    pid = verify(tool, HOME / "swap12.exe")
                    if child is None:
                        child = os.pidfd_open(pid)
                    elif select.select([child], [], [], 0)[0]:
                        raise RuntimeError("client replaced")
                    maps = Path(f"/proc/{pid}/maps").read_text()
                    event(
                        "renderer",
                        pid,
                        "gamescope-wsi-mapped",
                        "libVkLayer_FROG_gamescope_wsi" in maps,
                    )
                    environ = Path(f"/proc/{pid}/environ").read_bytes().split(b"\0")
                    for key in (
                        "GAMESCOPE_WAYLAND_DISPLAY",
                        "ENABLE_GAMESCOPE_WSI",
                        "DISABLE_GAMESCOPE_WSI",
                        "DXVK_HDR",
                        "ENABLE_HDR_WSI",
                    ):
                        event(
                            key,
                            next(
                                (
                                    v
                                    for v in environ
                                    if v.startswith(key.encode() + b"=")
                                ),
                                "unset",
                            ),
                        )
                except (Exception, SystemExit) as exc:  # noqa: BLE001 - still acknowledge both phases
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
                    time.sleep(0.5)
                failed |= not xid or not (DRIVE / ack).exists()
            finally:
                (DRIVE / ack).touch()
            deadline = time.monotonic() + SECOND_WAIT
        if child is None or not select.select([child], [], [], 60)[0]:
            event("child exit unverified")
            failed = True
        else:
            event("SWAP12-CHILD-EXITED")
            os.close(child)
        try:
            result = app.wait(timeout=60)
        except sp.TimeoutExpired:
            event("WRAPPER-EXIT", "unknown: wait timed out")
            raise
        event("WRAPPER-EXIT", result)
        if failed or result:
            raise SystemExit(result or 1)


def seat() -> None:
    composition = Composition()
    baseline: dict[str, bytes] = {}
    passed = True
    xid = None
    run = record(DRIVE / "seat.run")
    adapter = None
    with futures.ThreadPoolExecutor(max_workers=3) as pool:
        for phase, (ready, ack) in enumerate(STAGES):
            limit = time.monotonic() + (SECOND_WAIT if phase else FIRST_WAIT)
            while not (DRIVE / ready).exists():
                if (HOME / ".runtime-exit").exists() or time.monotonic() > limit:
                    raise RuntimeError("missing " + ready)
                time.sleep(0.1)
            end = time.monotonic() + 127
            hits: set[str] = set()
            try:
                event("seat phase", ready)
                try:
                    adapter = check_present(DRIVE, phase, run, adapter, "seat")
                except (OSError, ValueError) as exc:
                    event("seat receipt failure", ready, exc)
                    passed = False
                for attempt in range(3):
                    if time.monotonic() + 5 >= end or (DRIVE / ack).exists():
                        break
                    time.sleep(4)
                    event("sample", ready, attempt)
                    remaining = end - time.monotonic()
                    if remaining <= 0 or (DRIVE / ack).exists():
                        break
                    jobs = {
                        pool.submit(sample, mode, min(8, remaining)): mode
                        for mode in ("window", "pixmap")
                    }
                    jobs[pool.submit(composition.capture, end)] = "full"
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
                            event(
                                ready,
                                attempt,
                                mode,
                                xid,
                                "match",
                                ok,
                                "changed",
                                delta,
                                "duplicate",
                                baseline.get(mode) == pixels,
                            )
                            if ok and (mode == "full" or focused == b"1"):
                                hits.add(mode)
                                if not phase:
                                    baseline[mode] = pixels
                        except Exception as exc:  # noqa: BLE001 - record each independent delivery
                            event(
                                ready,
                                attempt,
                                mode,
                                "unavailable",
                                type(exc).__name__ if mode == "full" else exc,
                            )
                    if len(hits) == 3:
                        break
                identity = DRIVE / (ready + ".xid")
                while (
                    not identity.exists()
                    and time.monotonic() < end
                    and not (DRIVE / ack).exists()
                ):
                    time.sleep(0.2)
                passed &= (
                    not composition.pending
                    and time.monotonic() <= end
                    and len(hits) == 3
                    and identity.exists()
                    and identity.read_bytes() == xid
                    and not (DRIVE / ack).exists()
                )
            finally:
                # Sample the monotonic timestamp immediately before touch as the
                # publication attempt start (not exact filesystem visibility).
                # Touch still releases the reached phase if logging is unavailable;
                # emit the saved timestamp only after touch succeeds.
                published = time.monotonic()
                (DRIVE / ack).touch()
                event("ack", ack, timestamp=published)
    if not passed:
        raise SystemExit("incomplete seat evidence")
    event("SEAT-PIXELS-PASS")


if __name__ == "__main__":
    if (
        os.getuid() != 1000
        or not (HOME / ".swap730").is_file()
        or os.getenv("DISPLAY") != ":1"
    ):
        raise SystemExit("requires the disposable game Xwayland")
    if len(sys.argv) == 3:
        runtime(Path(sys.argv[1]), sys.argv[2])
    elif sys.argv[1:] == ["seat"]:
        seat()
    elif len(sys.argv) == 1:
        raise SystemExit(outer())
    else:
        raise SystemExit("unexpected arguments")
