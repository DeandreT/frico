# SPDX-License-Identifier: MIT
"""Guest-only direct-display selection diagnostic. No standalone presentation."""

import ctypes
import json
import os
from pathlib import Path
import re
import runpy
import struct
import subprocess
import threading
import time

HOME = Path("/home/steamos")
STEAM = HOME / ".local/share/Steam"
SELECTOR = ["/usr/share/deckard/select_steamvr.sh", "bin/linuxarm64/vrstartup"]
TRACE = Path("/run/user/1000/frame-wsi")
RECORD = struct.Struct("<7Qq")
MOTION = Path("/run/frame-motion")
ARCTURUS = b"/opt/steamvr/drivers/cv/bin/linuxarm64/libArcturusPerception.so"
PACKAGE = Path("/run/frame-package")
PRESTOP = Path("/run/frame-prestop")
LATE = Path("/run/frame-late")
REQUIREMENTS = Path("/run/vrreq")
CHILDREN = ("vrserver", "vrcompositor")
LOADER = r"|cannot open shared object|undefined symbol|not found|dlopen|error|failed|drivers/cv|perception"


def check_package(root: Path, settings: Path) -> None:
    config = json.loads(settings.read_bytes())
    if config["driver_cv"]["enable"] is not False or motion_value(settings) != "false":
        raise ValueError("Unexpected package control settings")
    if root.resolve(strict=True) != root:
        raise ValueError("Redirected runtime")
    for name in ("vrstartup", "vrserver", "vrcompositor"):
        tool = root / "bin/linuxarm64" / name
        if (
            tool.resolve(strict=True) != tool
            or not tool.is_file()
            or not os.access(tool, os.X_OK)
        ):
            raise ValueError("Unexpected runtime executable")
    drivers = root / "drivers"
    if drivers.resolve(strict=True) != drivers:
        raise ValueError("Redirected drivers")
    cv = drivers / "cv"
    if "cv" in os.listdir(drivers) and (cv.is_symlink() or os.listdir(cv)):
        raise ValueError("Unexpected CV package contents")
    print("FRAME-PACKAGE selected tools executable; cv absent or empty; settings false")


def motion_value(path: Path) -> str:
    try:
        value = json.loads(path.read_bytes())["steamvr"]["motionSmoothing"]
    except (OSError, ValueError, KeyError, TypeError):
        return "unknown"
    return str(value).lower() if type(value) is bool else "unknown"


def prepare_motion(home: Path, choice: str) -> Path:
    registry = json.loads((home / ".config/openvr/openvrpaths.vrpath").read_bytes())
    config = home / ".local/share/Steam/config"
    if registry["config"] != [str(config)] or registry["runtime"] != ["/opt/steamvr"]:
        raise ValueError("Unexpected OpenVR paths")
    path = config / "steamvr.vrsettings"
    data = path.read_bytes()
    key = b'"motionSmoothing" : false'
    if (
        choice not in ("false", "true")
        or data.count(key) != 1
        or motion_value(path) != "false"
    ):
        raise ValueError("Expected the original PICO motion setting")
    if choice == "true":
        path.write_bytes(data.replace(key, b'"motionSmoothing" : true'))
    if motion_value(path) != choice:
        raise ValueError("Motion setting mismatch")
    return path


def identity(exe: Path) -> tuple[str, str]:
    # Field 22 follows a parenthesized comm which may itself contain ')'.
    fields = exe.with_name("stat").read_text().rsplit(")", 1)[1].split()
    if fields[0] in ("Z", "X", "x"):
        raise ProcessLookupError("Child exited during identity check")
    return exe.parent.name, fields[19]


Identities = dict[str, tuple[str, str]]


def child_snapshot(
    original: Identities, phase: str, proc: Path = Path("/proc")
) -> bool:
    live = {name: [] for name in CHILDREN}
    for exe in proc.glob("[0-9]*/exe"):
        try:
            target = exe.readlink()
            if target.name in live and target.parent == Path(
                "/opt/steamvr/bin/linuxarm64"
            ):
                live[target.name].append(identity(exe))
        except OSError:
            continue
    ok = True
    for name, current in live.items():
        if len(current) == 1:
            original.setdefault(name, current[0])
        first = original.get(name)
        if not current:
            state = "gone" if first else "absent"
        elif len(current) != 1:
            state = "multiple"
        else:
            state = "live" if first == current[0] else "replaced"
        print("FRAME-LIVE", phase, name, state, *(first or ("-", "-")))
        ok &= state == "live"
    return ok


def observe_return(
    code: int, *, prestop: bool, original: Identities | None, probe: bool = False
) -> None:
    if not prestop:
        return
    delay = 15.0
    if original is not None:
        live = child_snapshot(original, "begin")
        begin = time.monotonic_ns()
        print("FRAME-WINDOW", begin, code)
        if probe and code == 0 and live:
            try:
                runpy.run_path("/run/requirements.py")["observe"](
                    REQUIREMENTS, STEAM / "logs", original, child_snapshot, begin
                )
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                print("REQ-UNAVAILABLE", type(error).__name__)
        elif probe:
            print("REQ-SKIP startup-or-pair")
        if probe:
            delay = max(0, 15 - (time.monotonic_ns() - begin) / 1e9)
        if code != 0 and not (code == 255 and live):
            print("FRAME-SKIP", code)
            return
    elif code != 0:
        return
    time.sleep(delay)
    print("FRAME-PRESTOP", time.monotonic_ns())
    if original is not None:
        child_snapshot(original, "end")


def launch_env(single: bool) -> dict[str, str]:
    return dict(
        os.environ,
        LD_PRELOAD="/run/sensors.so",
        PICO4_SLAM="0",
        LP_NUM_THREADS="1" if single else "2",
    )


def cold_codegen(env: dict[str, str], marker: Path, home: Path) -> None:
    mode = marker.read_bytes()
    if mode not in (b"default\n", b"nopt\n") or "GALLIVM_PERF" in env:
        raise ValueError("Unexpected Gallivm option")
    cache = home / "frame-codegen-cache"
    cache.mkdir(mode=0o700)
    env["MESA_SHADER_CACHE_DIR"] = str(cache)
    if mode == b"nopt\n":
        env["GALLIVM_PERF"] = "nopt"


def renderer_one_worker(exe: Path, original: Identities, maps: bytes) -> bool:
    if not any(
        b" r-x" in row and row.endswith(b" /usr/lib/libvulkan_lvp.so")
        for row in maps.splitlines()
    ):
        return False
    try:
        entries = exe.with_name("environ").read_bytes().split(b"\0")
        current = identity(exe)
    except OSError:
        return False
    settings = [item for item in entries if item.startswith(b"LP_NUM_THREADS=")]
    return settings == [b"LP_NUM_THREADS=1"] and current == original.get("vrcompositor")


def sample_motion(
    done: threading.Event, original: Identities | None = None, single: bool = False
) -> None:
    # Sample only the actual compositor. An unreadable or short-lived mapping
    # is not negative evidence. Keep reporting out of the command wait path.
    samples = capped = 0
    seen = set()
    verified = False
    while not done.wait(0.1):
        for exe in Path("/proc").glob("[0-9]*/exe"):
            if exe.parent.name in seen:
                continue
            try:
                target = exe.readlink()
                if (
                    original is not None
                    and target.name in CHILDREN
                    and target.name not in original
                    and target.parent == Path("/opt/steamvr/bin/linuxarm64")
                ):
                    original.setdefault(target.name, identity(exe))
                if str(target) != "/opt/steamvr/bin/linuxarm64/vrcompositor":
                    continue
                with exe.with_name("maps").open("rb") as f:
                    data = f.read(1024 * 1024)
                if single and not verified and original is not None:
                    verified = renderer_one_worker(exe, original, data)
            except OSError:
                continue
            if len(data) == 1024 * 1024:
                capped += 1
            samples += 1
            if ARCTURUS + b"\n" in data:
                seen.add(exe.parent.name)
                print("MOTION-MAPPED", exe.parent.name, time.monotonic_ns())
    print("MOTION-SAMPLES", samples, "capped", capped)
    if single:
        setting = "LP_NUM_THREADS=1" if verified else "unverified"
        print("FRAME-LVP vrcompositor", setting)


def trace_snapshot() -> None:
    data = TRACE.read_bytes()
    attempts = int.from_bytes(data[:8], "little")
    print("TRACE-SLOTS", attempts, time.monotonic_ns(), time.time_ns())
    for index, record in enumerate(RECORD.iter_unpack(data[8:]), 1):
        if index <= attempts:
            print("TRACE-SLOT", index, *record)
    print("TRACE-END", attempts, flush=True)


def running() -> set[str]:
    # A renamed main thread can hide a live process from pgrep -x.
    live = set()
    for exe in Path("/proc").glob("[0-9]*/exe"):
        try:
            target = exe.readlink()
        except (FileNotFoundError, PermissionError, ProcessLookupError):
            continue
        if target.name in {"vrserver", "vrcompositor", "vrstartup"}:
            live.add(target.name)
    return live


def inspect_display() -> None:
    settings = json.loads((STEAM / "config/steamvr.vrsettings").read_bytes())
    defaults = Path("/opt/steamvr/resources/settings/default.vrsettings")
    direct = json.loads(defaults.read_bytes())["direct_mode"]
    if "direct_mode" in settings or settings["steamvr"]["forcedDriver"] != "monado":
        raise RuntimeError("Unexpected session settings")
    print("FRAME-DEFAULTS", direct["enable"], direct["count"])
    drm = ctypes.CDLL("libdrm.so.2")
    with open("/dev/dri/card0", "r+b", buffering=0) as card:
        if drm.drmIsMaster(card.fileno()) != 1:
            raise RuntimeError("DRM master unavailable")
        print("FRAME-MASTER available")
    # modetest queries the connector and formats the kernel's mode timings.
    report = subprocess.check_output(["modetest", "-M", "virtio_gpu", "-c"], text=True)
    connector = Path("/sys/class/drm/card0-Virtual-1")
    if (connector / "status").read_text().strip() != "connected":
        raise RuntimeError("Missing virtual display")
    edid = (connector / "edid").read_bytes()
    if not edid:
        print("FRAME-EDID absent")
    else:
        if (
            len(edid) < 128
            or len(edid) != 128 * (1 + edid[126])
            or any(sum(edid[i : i + 128]) % 256 for i in range(0, len(edid), 128))
        ):
            raise RuntimeError("Invalid EDID")
        match = any(
            direct[f"edidVid{i}"]
            in {int.from_bytes(edid[8:10], e) for e in ("big", "little")}
            and direct[f"edidPid{i}"] == int.from_bytes(edid[10:12], "little")
            for i in range(direct["count"])
        )
        print("FRAME-EDID", "listed" if match else "unlisted")
    for line in report.splitlines():
        if re.match(r"^\s*(?:#\d+\s+)?\d+x\d+", line):
            print("FRAME-MODE", line.strip())
    if "4320x2160" not in (connector / "modes").read_text().splitlines():
        raise RuntimeError("No matching DRM extent")


def motion_choice(marker: Path, package: Path, *, observe: bool) -> str | None:
    choice = marker.read_text().strip() if marker.exists() else None
    if observe and not (package.is_file() and choice == "false"):
        raise ValueError("Expected PICO selection and false control")
    return choice


def main(*, trace: bool = False) -> None:
    clocks: dict[str, tuple[int, int, int]] = {}

    def mark(label: str) -> None:
        if trace:
            clocks[label] = time.monotonic_ns(), time.time_ns(), time.monotonic_ns()

    if (
        os.getuid() != 1000
        or Path.cwd() != HOME
        or not Path("/run/pico-test").is_file()
        or b"linux,dummy-virt"
        not in Path("/sys/firmware/devicetree/base/compatible")
        .read_bytes()
        .split(b"\0")
    ):
        raise RuntimeError("Expected the isolated virt guest")
    inspect_display()
    observe = trace and PRESTOP.exists()
    original = {} if observe and LATE.is_file() else None
    choice = motion_choice(MOTION, PACKAGE, observe=observe) if trace else None
    single = (
        original is not None
        and Path("/run/frame-first").is_file()
        and Path("/run/frame-one-worker").is_file()
    )
    motion = None
    done = observer = None
    if choice is not None:
        motion = prepare_motion(HOME, choice)
        print("MOTION-VALUE before", motion_value(motion))
        if PACKAGE.exists():
            check_package(Path("/opt/steamvr"), motion)
        done = threading.Event()
        observer = threading.Thread(
            target=sample_motion, args=(done, original, single), daemon=True
        )
        observer.start()
    env = launch_env(single)
    codegen = Path("/run/frame-codegen")
    if codegen.is_file():
        cold_codegen(env, codegen, HOME)
    elif Path("/run/frame-cache").is_dir():
        env["MESA_SHADER_CACHE_DIR"] = "/run/frame-cache"
    lead = TRACE.with_name("pico4-display-lead-us")
    if trace:
        keys = ("PICO4_FRAMES_AHEAD", "PICO4_VSYNC_LEAD_US", "PICO4_LAZY_DEPTH_CLEAR")
        if tuple(env[k] for k in keys) != ("1", "5000", "1"):
            raise RuntimeError("Unexpected pacing settings")
        if os.path.lexists(lead):
            raise RuntimeError("Stale lead file")
        print("TRACE-START", time.monotonic_ns(), time.time_ns())
    with open("startup.log", "xb") as out:
        mark("launch")
        launch = subprocess.run(
            ["timeout", "-k", "5", "110", *SELECTOR],
            check=False,
            env=env,
            stdout=out,
            stderr=subprocess.STDOUT,
        )
        mark("returned")
    print("FRAME-STARTUP", launch.returncode)
    if trace:
        print(
            "TRACE-RETURN",
            time.monotonic_ns(),
            lead.is_file() and lead.read_bytes() == b"5000\n",
        )
    probe = original is not None and REQUIREMENTS.is_file()
    observe_return(launch.returncode, prestop=observe, original=original, probe=probe)
    shutdown = "vrserver" in running()
    if shutdown:
        mark("shutdown")
        stop = subprocess.run(
            ["timeout", "-k", "4", "40", *SELECTOR, "-shutdown"],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.STDOUT,
        )
        mark("stopped")
        print("FRAME-SHUTDOWN", stop.returncode)
    time.sleep(4)
    mark("snapshot")
    if motion:
        assert done is not None and observer is not None
        done.set()
        observer.join()
        print("MOTION-VALUE after", motion_value(motion))
    extra = (
        r"|CVPMotion|Arcturus|motion.?smoothing|motion.?estimation|steamvr\.vrsettings"
        if motion
        else ""
    )
    pattern = re.compile(
        r"DIRECT-WSI|FIXTURE SSC|Window Bounds|display frequency|4320|"
        r"direct (mode|display)|selected display|HMD swapchain|WSI|"
        r"Invalid device|SM8650|SM8250|fatal|compositor.*(exit|connect)|"
        r"VR_Init error|IPC|307|Graceful exit|HmdNotFound|vrcompositor.*pid|"
        r"refresh rate|displayfrequency|platform|linux,dummy-virt|failed to load"
        + extra
        + (LOADER if motion and PACKAGE.exists() else ""),
        re.IGNORECASE,
    )
    logs = STEAM / "logs"
    if trace:
        runpy.run_path("/run/bootstrap.py")["report"](logs, clocks)
    if probe:
        print("REQ-SHUTDOWN", "invoked" if shutdown else "no-live-server")
        try:
            text = (logs / "vrserver.txt").read_text()
            print(
                "REQ-SERVER idle/graceful/unexpected/launches/quit-sent",
                text.count("Shutting down server after"),
                text.count("Graceful exit"),
                text.lower().count("compositor exited unexpectedly"),
                text.count("Starting vrcompositor process: "),
                text.count("Sending Quit event"),
            )
        except (OSError, UnicodeError):
            print("REQ-SERVER unavailable")
    for path in [
        Path("startup.log"),
        *(logs / f"{name}.txt" for name in ("vrserver", "vrcompositor", "vrstartup")),
    ]:
        if path.is_file():
            for line in path.read_text(errors="replace").splitlines():
                if pattern.search(line) and "edid" not in line.lower():
                    print(path.name, line[:400])
    if running():
        raise RuntimeError("VR process remained")
    print("FRAME-SELECTION-END")


if __name__ == "__main__":
    if Path("/run/trace-display").exists():
        with TRACE.open("xb") as output:
            output.truncate(8 + 128 * RECORD.size)
        try:
            main(trace=True)
        finally:
            trace_snapshot()
    else:
        main()
