# SPDX-License-Identifier: MIT
"""Offline virtual seat only. Never forward wrapper or application logs."""

import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import secrets
import subprocess as sp
import sys
import time

from evidence import LIB, NAME, Pair, Rejected, Trace, require

HERE = Path(__file__).resolve().parent
HOME = Path.home()
RUNTIME = HOME / "SteamLinuxRuntime_4-arm64"
SW = HOME / "sw"
ICD = SW / "libvulkan_lvp.so"
HOST = Path("/run/host")
MANIFEST = Path(
    "usr/share/vulkan/implicit_layer.d/VkLayer_FROG_gamescope_wsi.aarch64.json"
)
JSON_PIN = "4d2341c975524bfe2b13bca4febf0f3e6d2eb53430d5984d82fdafa92fc0b90f"
SO_PIN = "485072be02e7a997606483c9fe976c57a5d92a4cd46fd302b6e98950911059e9"
ENABLE, DISABLE = "ENABLE_GAMESCOPE_WSI", "DISABLE_GAMESCOPE_WSI"
SOCKET = "GAMESCOPE_WAYLAND_DISPLAY"


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def identity(path: Path) -> str:
    s = path.stat()
    return f"{s.st_dev}:{s.st_ino}"


def manager() -> dict[str, str]:
    values = sp.check_output(
        ["systemctl", "--user", "show-environment"],
        timeout=10,
        stderr=sp.DEVNULL,
        text=True,
    )
    env = dict(
        row.split("=", 1)
        for row in values.splitlines()
        if row.partition("=")[0] in (ENABLE, DISABLE, SOCKET)
    )
    require(env == {ENABLE: "1", SOCKET: "gamescope-0"}, "manager choice")
    return env


LOADER_PINS = {
    "aa5b75c7984d7d4169422ba7eab2fc013f2f186fb6fd627660c16225e23f60b6": "frame",
    "22b6ce3145007566e3e47ce1f379135ba9b83e734cba2edc2d0c3e1b28ffeea7": "steamrt4",
}


def inventory(trace: Trace) -> Path | None:
    # Pressure-vessel may rewrite the absolute library path or rename the JSON.
    trace.phase = "host-json"
    original = HOST / MANIFEST
    require(digest(original) == JSON_PIN, "host manifest")
    source = json.loads(original.read_bytes())["layer"]
    trace.phase = "host-library"
    require(
        source["name"] == NAME and digest(HOST / "usr/lib" / LIB) == SO_PIN,
        "host library",
    )
    found = []
    for path in sorted(trace.manifests):
        trace.phase = "runtime-json"
        manifest = Path(path)
        if manifest.parent.name != "implicit_layer.d":
            continue
        layer = json.loads(manifest.read_bytes()).get("layer", {})
        if layer.get("name") != NAME:
            continue
        # pressure-vessel can add this field while rewriting an absolute path.
        trace.phase = "architecture"
        require(layer.pop("library_arch", "64") == "64", "layer architecture")
        trace.phase = "policy"
        require(
            {**layer, "library_path": source["library_path"]} == source, "layer policy"
        )
        trace.phase = "runtime-library"
        lib = Path(layer["library_path"])
        require(lib.is_absolute() and digest(lib) == SO_PIN, "runtime library")
        found.append(lib)
    trace.phase = "unique-manifest"
    require(len(found) <= 1, "ambiguous manifest")
    trace.manifest_ok = bool(found)
    return found[0] if found else None


def loader_provider(paths: set[Path], trace: Trace) -> str:
    trace.phase = "loader-count"
    loaders = [p for p in paths if p.name.startswith("libvulkan.so")]
    require(len(loaders) == 1, "missing or ambiguous loader")
    path = loaders[0]
    trace.phase = "loader-name"
    require(path.name == "libvulkan.so.1.4.309", "unexpected loader")
    trace.phase = "symbol-owner"
    with path.open("rb") as stream:
        st = os.fstat(stream.fileno())
        require(f"{st.st_dev}:{st.st_ino}" == trace.loader, "loader symbol owner")
        trace.owner_ok = True
        trace.phase = "loader-pin"
        pin = hashlib.file_digest(stream, "sha256").hexdigest()
    require(pin in LOADER_PINS, "unapproved loader bytes")
    trace.provider = LOADER_PINS[pin]
    return trace.provider


def mapped(pid: int, trace: Trace, library: Path | None) -> str:
    proc = Path("/proc") / str(pid)
    trace.phase = "executable"
    require((proc / "exe").samefile(HERE / "present"), "renderer identity")
    trace.phase = "namespace"
    require((proc / "ns/mnt").samefile("/proc/self/ns/mnt"), "renderer namespace")
    paths = set()
    trace.phase = "maps"
    for line in (proc / "maps").read_text().splitlines():
        fields = line.split(None, 5)
        if len(fields) != 6 or "x" not in fields[1]:
            continue
        path = Path(fields[5])
        if "libvulkan" in path.name or "gamescope_wsi" in path.name:
            trace.phase = (
                "map-layer"
                if "gamescope_wsi" in path.name
                else (
                    "map-loader"
                    if path.name.startswith("libvulkan.so")
                    else "map-driver"
                )
            )
            major, minor = fields[3].split(":")
            require(
                identity(path)
                == f"{os.makedev(int(major, 16), int(minor, 16))}:{fields[4]}",
                "changed mapping",
            )
            paths.add(path)
    trace.phase = "icd"
    require(any(p.samefile(ICD) for p in paths), "ICD")
    trace.icd_ok = True
    trace.phase = "layer"
    layers = [p for p in paths if "gamescope_wsi" in p.name]
    require(
        len(layers) == int(trace.inserted)
        and (not layers or (library and layers[0].samefile(library))),
        "layer mapping",
    )
    trace.layer_ok = True
    return loader_provider(paths, trace)


PHASES = (
    "runtime|socket|choice|driver|dependencies|config|spawn|events|host-json|"
    "host-library|runtime-json|architecture|policy|runtime-library|unique-manifest|"
    "executable|namespace|maps|map-layer|map-loader|map-driver|icd|layer|"
    "loader-count|loader-name|symbol-owner|loader-pin|ack|exit|route"
)
REASONS = {
    Rejected: "predicate",
    FileNotFoundError: "missing",
    PermissionError: "denied",
    OSError: "io",
    json.JSONDecodeError: "json",
    KeyError: "key",
    AttributeError: "attribute",
    sp.TimeoutExpired: "timeout",
    ValueError: "invalid",
}


def stop_record(tag: int, line: str) -> bool:
    reasons = "|".join(REASONS.values())
    return bool(
        re.fullmatch(
            rf"STOP {tag} [0-9]{{1,10}} [01] [01] (true|false|unknown) [01] [01] [012] "
            rf"({PHASES}) ({reasons}|other) [01]{{7}} (none|frame|steamrt4) [012]\n",
            line,
        )
    )


def inner(tag: int, mode: str, namespace: str, socket_id: str, driver: str) -> None:
    trace = Trace(tag)
    try:
        render(trace, mode, namespace, socket_id, driver)
    except Exception as error:  # noqa: BLE001 - only fixed codes cross the pipe
        reason = next(
            (code for kind, code in REASONS.items() if isinstance(error, kind)), "other"
        )
        flags = "".join(
            str(int(bool(value)))
            for value in (
                trace.loader,
                trace.manifests,
                trace.manifest_ok,
                trace.icd_ok,
                trace.layer_ok,
                trace.owner_ok,
                trace.refresh,
            )
        )
        line = (
            f"STOP {tag} {trace.xid} {int(trace.inserted)} {int(trace.surface)} "
            f"{trace.flip} {int(trace.created)} {int(trace.chain)} {trace.frames} "
            f"{trace.phase} {reason} {flags} {trace.provider} {trace.acknowledged}\n"
        )
        if stop_record(tag, line):
            print(line, end="", flush=True)
        raise SystemExit(1) from None


def render(
    trace: Trace, mode: str, namespace: str, socket_id: str, driver: str
) -> None:
    tag = trace.tag
    info = platform.freedesktop_os_release()
    require(
        info["ID"] == "steamrt"
        and info["VERSION_ID"] == "4"
        and info["BUILD_ID"] == "4.0.20261110.268882"
        and info["VARIANT_ID"]
        == "com.valvesoftware.steamruntime.platform-arm64-steamrt4"
        and os.readlink("/proc/self/ns/mnt") != namespace,
        "runtime",
    )
    trace.phase = "socket"
    socket = Path(os.environ[SOCKET])
    require(
        str(socket) == "/run/pressure-vessel/gamescope-socket"
        and socket.is_socket()
        and identity(socket) == socket_id,
        "socket",
    )
    trace.phase = "choice"
    require(
        os.getenv(ENABLE) == ("1" if mode == "inherited" else None)
        and DISABLE not in os.environ
        and os.getenv("DISPLAY") == ":1",
        "choice",
    )
    require(
        not set(os.environ).intersection(
            {
                "SteamAppId",
                "SteamGameId",
                "VK_INSTANCE_LAYERS",
                "VK_LOADER_LAYERS_ENABLE",
                "VK_LOADER_LAYERS_DISABLE",
                "GAMESCOPE_WSI_FORCE_BYPASS",
            }
        ),
        "unexpected override",
    )
    trace.phase = "driver"
    require(digest(ICD) == driver, "ICD pin")
    trace.phase = "dependencies"
    for dep in ("libedit.so.0", "libSPIRV-Tools.so", "libxcb-keysyms.so.1"):
        target = Path("/run/host/usr/lib") / dep
        link = SW / dep
        if target.is_file():
            if not link.is_symlink():
                link.symlink_to(target)
            require(link.readlink() == target, "dependency")
    trace.phase = "config"
    manifest = (
        (SW / "lvp_icd.aarch64.json")
        .read_text()
        .replace("/usr/lib/libvulkan_lvp.so", str(ICD))
    )
    require(json.loads(manifest)["ICD"]["library_path"] == str(ICD), "ICD manifest")
    config = HOME / f"lvp-{tag}.json"
    with config.open("x") as out:
        out.write(manifest)
    env = dict(
        os.environ,
        VK_DRIVER_FILES=str(config),
        VK_ICD_FILENAMES=str(config),
        VK_LOADER_DEBUG="layer,info",
        LIBGL_DRIVERS_PATH=str(SW),
        LP_NUM_THREADS="2",
        LD_LIBRARY_PATH=os.pathsep.join(
            filter(None, [str(SW), os.getenv("LD_LIBRARY_PATH")])
        ),
    )
    observe(trace, env)


def observe(trace: Trace, env: dict[str, str]) -> None:
    tag = trace.tag
    trace.phase = "spawn"
    with sp.Popen(
        [HERE / "present", str(tag)],
        stdin=sp.PIPE,
        stdout=sp.PIPE,
        stderr=sp.STDOUT,
        env=env,
    ) as child:
        assert child.stdout and child.stdin
        try:
            for _ in range(8192):
                trace.phase = "events"
                line = child.stdout.readline(4097)
                if not line:
                    break
                require(len(line) <= 4096, "oversized event")
                if not trace.feed(line.decode(errors="replace").rstrip()):
                    continue
                trace.manifest_ok = trace.icd_ok = trace.layer_ok = trace.owner_ok = (
                    False
                )
                trace.provider = "none"
                lib = inventory(trace)
                provider = mapped(child.pid, trace, lib)
                trace.phase = "ack"
                print(
                    "FRAME",
                    tag,
                    trace.frames,
                    trace.xid,
                    child.pid,
                    int(lib is not None),
                    int(trace.inserted),
                    trace.flip,
                    provider,
                    flush=True,
                )
                ack = f"{tag}:{trace.frames}\n"
                require(sys.stdin.readline(32) == ack, "ack")
                trace.acknowledged += 1
                child.stdin.write(bytes([64 + trace.frames]))
                child.stdin.flush()
            else:
                raise ValueError("event limit")
            trace.phase = "exit"
            require(child.wait(timeout=10) == 0, "renderer exit")
            trace.phase = "route"
            print(
                "END",
                tag,
                trace.route(),
                int(trace.advertised),
                len(trace.timings),
                int(trace.refresh),
                flush=True,
            )
        finally:
            if child.poll() is None:
                child.kill()


def sample(mode: str) -> bytes:
    try:
        return sp.check_output(
            [sys.executable, "-B", HERE / "pixels.py", mode],
            timeout=45 if mode == "full" else 10,
            stderr=sp.DEVNULL,
        )
    except sp.SubprocessError:
        return b""


def launch(
    tag: int, mode: str, driver: str, choice: dict[str, str], seat_id: str
) -> tuple[bool, str]:
    require(manager() == choice, "manager changed")
    env = {
        "HOME": str(HOME),
        "USER": "steamos",
        "LOGNAME": "steamos",
        "PATH": "/usr/bin:/bin",
        "DISPLAY": ":1",
        "XDG_RUNTIME_DIR": "/run/user/1000",
        "LIBGL_ALWAYS_SOFTWARE": "true",
        "GAMESCOPE_WAYLAND_DISPLAY": choice[SOCKET],
    }
    if mode == "inherited":
        env[ENABLE] = choice[ENABLE]
    socket = Path(env["XDG_RUNTIME_DIR"]) / choice[SOCKET]
    require(socket.is_socket() and identity(socket) == seat_id, "seat socket")
    cmd = [
        "timeout",
        "-k",
        "5",
        "480",
        "./_v2-entry-point",
        "--verb=waitforexitandrun",
        "--",
        "/usr/bin/python3",
        "-Bu",
        str(HERE / "seat.py"),
        str(tag),
        mode,
        os.readlink("/proc/self/ns/mnt"),
        seat_id,
        driver,
    ]
    pair = Pair(tag)
    target = None
    with sp.Popen(
        cmd,
        cwd=RUNTIME,
        env=env,
        stdin=sp.PIPE,
        stdout=sp.PIPE,
        stderr=sp.DEVNULL,
        text=True,
    ) as wrapper:
        assert wrapper.stdout and wrapper.stdin

        def record() -> str:
            assert wrapper.stdout
            line = wrapper.stdout.readline(160)
            if stop_record(tag, line):
                print(mode, line.strip(), flush=True)
                raise ValueError("renderer stopped")
            return line

        try:
            for phase in range(2):
                line = record()
                event = re.fullmatch(
                    rf"FRAME {tag} {phase + 1} ([1-9]\d*) ([1-9]\d*) ([01]) ([01]) (true|false|unknown) (frame|steamrt4)\n",
                    line,
                )
                if not event:
                    raise ValueError("missing renderer evidence")
                require(target is None or target == event.groups(), "renderer changed")
                target = event.groups()
                xid = int(event[1])
                time.sleep(4)
                require(sample("id") == str(xid).encode(), "focus before capture")
                modes: list[str] = ["window", "pixmap", "full"]
                with concurrent.futures.ThreadPoolExecutor(3) as pool:
                    images = dict(zip(modes, pool.map(sample, modes), strict=True))
                require(sample("id") == str(xid).encode(), "focus after capture")
                result = pair.capture(tag + phase, xid, images)
                print(mode, line.strip(), "fenced=exact", result, flush=True)
                wrapper.stdin.write(f"{tag}:{phase + 1}\n")
                wrapper.stdin.flush()
            end = record()
            final = re.fullmatch(
                rf"END {tag} (xcb|fallback|override-requested|override-confirmed) ([01]) ([012]) ([01])\n",
                end,
            )
            require(
                final and not wrapper.stdout.read(1) and wrapper.wait(timeout=20) == 0,
                "incomplete run",
            )
            assert final and target
            require(identity(socket) == seat_id, "seat changed")
            _, _, manifest, inserted, flip, provider = target
            route, timing, count, refresh = final.groups()
            expected_route = {
                ("0", "unknown"): "xcb",
                ("1", "false"): "fallback",
                ("1", "true"): "override-confirmed"
                if count == "2"
                else "override-requested",
            }.get((inserted, flip))
            require(
                route == expected_route
                and (timing == "1" or count == "0")
                and (inserted == "1" or refresh == "0"),
                "contradictory feedback",
            )
            current, triple = pair.verdict()
            print(
                mode,
                end.strip(),
                "composition",
                current,
                "three-surface",
                triple,
                flush=True,
            )
            expected = route == "xcb" if mode == "clean" else route != "xcb"
            result: tuple[bool, str] = (
                current and triple and expected and manifest == "1",
                provider,
            )
            return result
        finally:
            if wrapper.poll() is None:
                wrapper.stdin.close()
                wrapper.terminate()


def matched(clean: tuple[bool, str], inherited: tuple[bool, str]) -> bool:
    require(
        clean[1] == inherited[1] and clean[1] in LOADER_PINS.values(), "loader changed"
    )
    return clean[0] and inherited[0]


def main() -> None:
    require(os.getuid() == 1000 and platform.machine() == "aarch64", "guest")
    if len(sys.argv) == 6:
        require(sys.argv[2] in ("clean", "inherited"), "mode")
        inner(int(sys.argv[1]), *sys.argv[2:])
        return
    require(
        Path("/run/frico-proton-guest").is_file()
        and b"linux,dummy-virt\0"
        in Path("/sys/firmware/devicetree/base/compatible").read_bytes()
        and os.getenv("DISPLAY") == ":1"
        and HOME == Path("/home/steamos"),
        "virtual seat",
    )
    driver = sys.argv[1]
    require(re.fullmatch("[a-f0-9]{64}", driver) and digest(ICD) == driver, "driver")
    choice = manager()
    os.environ[SOCKET] = choice[SOCKET]
    seat_id = identity(Path("/run/user/1000") / choice[SOCKET])
    sp.run(
        ["pressure-vessel/bin/pv-verify"],
        cwd=RUNTIME,
        timeout=180,
        stdout=sp.DEVNULL,
        stderr=sp.DEVNULL,
        check=True,
    )
    tag = secrets.randbelow(2**30) + 1
    results = [
        launch(tag + i * 2, mode, driver, choice, seat_id)
        for i, mode in enumerate(("clean", "inherited"))
    ]
    raise SystemExit(int(not matched(*results)))


if __name__ == "__main__":
    try:
        main()
    except Exception:  # noqa: BLE001 - suppress private paths and application output
        print("diagnostic failed", flush=True)
        raise SystemExit(1) from None
