# SPDX-License-Identifier: MIT
"""One installed virtual guest, one pressure-vessel entry, no display."""

import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess as sp
import sys

from evidence import LIB, NAME, Trace, require
import seat

CLIENT = seat.HERE / "discover"
LOADER = Path("usr/lib/libvulkan.so.1.4.309")
VERIFY = "29141b8bf4c02ffd4380c77782a43a8c842d1ecdf41fa80bc245333514f6b634"
DRIVER = "259c8429101181162aef45ed2ca3423adaa9b622e6c3660da09ebe56908b75f2"
SUCCESS = "DISCOVERY frame map=exact owner=exact address=1 policy=exact listed="
EARLY = {1: "loader-open", 2: "lookup", 3: "enum-count", 4: "enum-fill"}
FAILURE = (
    rf"STOP ({seat.PHASES}|{'|'.join(EARLY.values())}|early-unproven) "
    rf"({'|'.join(seat.REASONS.values())}|exit|other) "
    r"map=([01-]{2}) owner=([01-]) address=([01-]) bytes=(none|frame|steamrt4|unknown) "
    r"policy=([01]) listed=([01-])"
)


def mount(path: Path) -> tuple[str, set[str]]:
    candidates = []
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        left, right = line.split(" - ", 1)
        point = Path(left.split()[4])
        if path.is_relative_to(point):
            kind, _, options = right.split()
            candidates.append((len(point.parts), kind, set(options.split(","))))
    _, kind, options = max(candidates, key=lambda item: item[0])
    return kind, options


def layout() -> None:
    kind, options = mount(Path("/"))
    require(
        kind == "overlay"
        and {
            "lowerdir=/private:/board/overlay:/system",
            "upperdir=/ram/upper",
            "workdir=/ram/work",
        }
        <= options
        and not {"index=on", "metacopy=on"} & options
        and mount(Path("/") / LOADER)[0] == "overlay"
        and mount(seat.HOME)[0] == "ext4"
        and Path("/home").samefile("/run/frico-home"),
        "installed mounts",
    )


class Check:
    def __init__(self) -> None:
        self.trace = Trace(0)
        self.mapping = "--"
        self.owner = "-"
        self.address = "-"
        self.pin = "none"
        self.listed: str = "-"

    def refusal(self, error: Exception) -> str:
        reason = next(
            (v for k, v in seat.REASONS.items() if isinstance(error, k)), "other"
        )
        if self.trace.phase in EARLY.values() or isinstance(
            error, sp.CalledProcessError
        ):
            reason = "exit"
        return (
            f"STOP {self.trace.phase} {reason} map={self.mapping} owner={self.owner} "
            f"address={self.address} bytes={self.pin} policy={int(self.trace.manifest_ok)} listed={self.listed}"
        )

    def loader(self, maps: str, address: int) -> None:
        t = self.trace
        t.phase = "maps"
        rows = [line.split(None, 5) for line in maps.splitlines()]
        executable = [row for row in rows if len(row) == 6 and "x" in row[1]]
        loaders = [
            row for row in executable if Path(row[5]).name.startswith("libvulkan.so")
        ]
        t.phase = "loader-count"
        require(len({row[5] for row in loaders}) == 1, "unique loader")
        path = Path(loaders[0][5])
        t.phase = "loader-name"
        require(path.is_absolute() and path.name == LOADER.name, "loader")
        t.phase = "map-loader"
        with path.open("rb") as stream:
            st = os.fstat(stream.fileno())
            device = inode = True
            hits = 0
            for span, _, _, dev, ino, _ in loaders:
                start, end = (int(n, 16) for n in span.split("-"))
                hits += start <= address < end
                major, minor = (int(n, 16) for n in dev.split(":"))
                device &= os.makedev(major, minor) == st.st_dev
                inode &= int(ino) == st.st_ino
            self.mapping = f"{int(device)}{int(inode)}"
            self.address = str(int(hits == 1))
            self.owner = str(int(t.loader == f"{st.st_dev}:{st.st_ino}"))
            # A path hash on disagreement is diagnostic only, never mapped proof.
            self.pin = seat.LOADER_PINS.get(
                hashlib.file_digest(stream, "sha256").hexdigest(), "unknown"
            )
            require(device and inode, "changed mapping")
            t.phase = "symbol-owner"
            require(hits == 1 and self.owner == "1", "symbol")
            require(seat.loader_provider({path}, t) == self.pin == "frame", "provider")
            t.phase = "map-loader"
            require(path.samefile(seat.HOST / LOADER), "Frame origin")
        t.phase = "layer"
        require(
            not any("gamescope_wsi" in row[5] for row in executable), "unexpected layer"
        )

    def held(self, pid: int, address: int) -> None:
        t = self.trace
        proc = Path("/proc") / str(pid)
        t.phase = "executable"
        require((proc / "exe").samefile(CLIENT), "client")
        t.phase = "namespace"
        require((proc / "ns/mnt").samefile("/proc/self/ns/mnt"), "namespace")
        # Keep the path and identity comparisons even if discovery fails.
        failure = None
        try:
            lib = seat.inventory(t)
            require(lib is not None, "missing manifest")
            t.phase = "runtime-library"
            require(lib == seat.HOST / "usr/lib" / LIB, "host rewrite")
            t.phase = "runtime-json"
            require(
                any(
                    re.fullmatch(r"[0-9]+-aarch64-linux-gnu\.json", path.name)
                    and json.loads(path.read_bytes()).get("layer", {}).get("name")
                    == NAME
                    for path in map(Path, t.manifests)
                ),
                "numbered manifest",
            )
        except Exception as error:  # noqa: BLE001 - preserve the specific inventory refusal
            failure = t.phase, error
        t.phase = "maps"
        try:
            self.loader((proc / "maps").read_text(), address)
        except Exception:
            if failure is None:
                raise
        if failure is not None:
            t.phase, error = failure
            raise error
        t.phase = "layer"
        require(self.listed == "1" and not t.inserted, "enumeration or insertion")

    def observe(self, env: dict[str, str]) -> None:
        t = self.trace
        t.phase = "spawn"
        with sp.Popen(
            [CLIENT], env=env, stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.STDOUT
        ) as child:
            assert child.stdout and child.stdin
            try:
                t.phase = "events"
                address = 0
                for _ in range(8192):
                    raw = child.stdout.readline(4097)
                    if not raw or raw.startswith(b"EARLY "):
                        t.phase = "early-unproven"
                        marker = re.fullmatch(rb"EARLY ([1-4])\n", raw)
                        status = child.wait(timeout=10)
                        if (
                            marker
                            and status == int(marker[1])
                            and bool(t.loader) == (status >= 3)
                            and not child.stdout.read(1)
                        ):
                            t.phase = EARLY[status]
                        raise ValueError("early exit")
                    require(raw.endswith(b"\n") and len(raw) <= 4096, "event")
                    line = raw[:-1].decode(errors="replace")
                    if owner := re.fullmatch(
                        r"OWNER ([0-9]+:[1-9][0-9]*) ([0-9a-f]+)", line
                    ):
                        require(not t.loader, "duplicate owner")
                        t.loader, address = owner[1], int(owner[2], 16)
                    elif held := re.fullmatch(r"HELD ([01])", line):
                        require(address and t.loader, "missing owner")
                        self.listed = held[1]
                        self.held(child.pid, address)
                        t.phase = "ack"
                        child.stdin.write(b"A")
                        child.stdin.flush()
                        break
                    else:
                        require(
                            not line.startswith(("OWNER", "HELD", "PROBE")), "protocol"
                        )
                        t.feed(line)
                else:
                    raise ValueError("limit")
                t.phase = "exit"
                require(
                    child.wait(timeout=10) == 0 and not child.stdout.read(1), "child"
                )
            finally:
                if child.poll() is None:
                    child.kill()


def inside(check: Check, namespace: str, loader: str, home: str) -> None:
    release = platform.freedesktop_os_release()
    require(
        release["ID"] == "steamrt"
        and release["VERSION_ID"] == "4"
        and release["BUILD_ID"] == "4.0.20261110.268882"
        and release["VARIANT_ID"]
        == "com.valvesoftware.steamruntime.platform-arm64-steamrt4",
        "runtime",
    )
    check.trace.phase = "namespace"
    require(
        os.readlink("/proc/self/ns/mnt") != namespace
        and mount(seat.HOST / LOADER)[0] == "overlay"
        and seat.identity(seat.HOST / LOADER) == loader
        and mount(seat.HOME)[0] == "ext4"
        and seat.identity(seat.HOME) == home,
        "host mounts",
    )
    check.trace.phase = "choice"
    require(
        not set(os.environ).intersection(
            {
                "DISPLAY",
                "WAYLAND_DISPLAY",
                seat.SOCKET,
                seat.ENABLE,
                seat.DISABLE,
                "SteamAppId",
                "SteamGameId",
                "VK_INSTANCE_LAYERS",
                "VK_LOADER_LAYERS_ENABLE",
                "VK_LOADER_LAYERS_DISABLE",
                "GAMESCOPE_WSI_FORCE_BYPASS",
            }
        ),
        "override",
    )
    check.trace.phase = "driver"
    require(seat.digest(seat.ICD) == DRIVER, "driver")
    check.trace.phase = "dependencies"
    for name in ("libedit.so.0", "libSPIRV-Tools.so", "libxcb-keysyms.so.1"):
        target = seat.HOST / "usr/lib" / name
        link = seat.SW / name
        if target.is_file():
            if not link.is_symlink():
                link.symlink_to(target)
            require(link.readlink() == target, "dependency")
    check.trace.phase = "config"
    config = seat.HOME / "displayless-lvp.json"
    manifest = (
        (seat.SW / "lvp_icd.aarch64.json")
        .read_text()
        .replace("/usr/lib/libvulkan_lvp.so", str(seat.ICD))
    )
    require(
        json.loads(manifest)["ICD"]["library_path"] == str(seat.ICD), "ICD manifest"
    )
    with config.open("x") as out:
        out.write(manifest)
    env = dict(
        os.environ,
        VK_DRIVER_FILES=str(config),
        VK_ICD_FILENAMES=str(config),
        VK_LOADER_DEBUG="layer,info",
        LIBGL_DRIVERS_PATH=str(seat.SW),
        LP_NUM_THREADS="2",
        LD_LIBRARY_PATH=os.pathsep.join(
            filter(None, [str(seat.SW), os.getenv("LD_LIBRARY_PATH")])
        ),
    )
    check.observe(env)


def relay(line: str, status: int) -> bool:
    if status == 0 and line == SUCCESS + "1\n":
        print(line[:-1])
        return True
    if status and line.endswith("\n") and re.fullmatch(FAILURE, line[:-1]):
        print(line[:-1])
    else:
        print("STOP entry unproven")
    return False


def outside(check: Check) -> bool:
    check.trace.phase = "layout"
    require(
        Path("/run/frico-displayless").is_file()
        and b"linux,dummy-virt\0"
        in Path("/sys/firmware/devicetree/base/compatible").read_bytes(),
        "virtual guest",
    )
    layout()
    check.trace.phase = "verifier-pin"
    require(
        seat.digest(seat.RUNTIME / "pressure-vessel/bin/pv-verify") == VERIFY,
        "verifier",
    )
    env = {
        "HOME": str(seat.HOME),
        "USER": "steamos",
        "LOGNAME": "steamos",
        "PATH": "/usr/bin:/bin",
        "XDG_RUNTIME_DIR": "/run/user/1000",
        "LIBGL_ALWAYS_SOFTWARE": "true",
    }
    check.trace.phase = "verifier"
    sp.run(
        ["pressure-vessel/bin/pv-verify"],
        cwd=seat.RUNTIME,
        env=env,
        timeout=180,
        stdout=sp.DEVNULL,
        stderr=sp.DEVNULL,
        check=True,
    )
    check.trace.phase = "entry"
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
        str(Path(__file__).resolve()),
        os.readlink("/proc/self/ns/mnt"),
        seat.identity(Path("/") / LOADER),
        seat.identity(seat.HOME),
    ]
    with sp.Popen(
        cmd, cwd=seat.RUNTIME, env=env, stdout=sp.PIPE, stderr=sp.DEVNULL
    ) as wrapper:
        assert wrapper.stdout
        data = wrapper.stdout.read(161)
        return relay(data.decode("ascii", errors="replace"), wrapper.wait())


if __name__ == "__main__":
    check = Check()
    try:
        require(
            os.getuid() == os.getgid() == 1000
            and platform.machine() == "aarch64"
            and seat.HERE == seat.HOME == Path("/home/steamos"),
            "guest",
        )
        if len(sys.argv) == 1:
            raise SystemExit(int(not outside(check)))
        inside(check, *sys.argv[1:])
        print(SUCCESS + check.listed)
    except Exception as error:  # noqa: BLE001 - never export runtime output
        print(check.refusal(error))
        raise SystemExit(1) from None
