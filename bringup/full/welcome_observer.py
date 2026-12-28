# SPDX-License-Identifier: MIT
"""Root observer in the single-use offline guest. Never print logs or argv."""

import ctypes
import hashlib
import os
from pathlib import Path
import re
import signal
import stat
import subprocess as sp
import sys
import time
from typing import Never

from seat_memory import shared_pair

clock = time.monotonic
HOME = Path("/home/steamos")
STEAM = HOME / ".local/share/Steam"
BIN = STEAM / "steamrtarm64"
USER = [
    "setpriv",
    "--reuid=1000",
    "--regid=1000",
    "--clear-groups",
    "env",
    "-i",
    "PATH=/usr/bin",
    "HOME=/home/steamos",
    "XDG_RUNTIME_DIR=/run/user/1000",
    "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus",
    "LC_ALL=C",
]
FLAGS = [
    "-cef-enable-debugging",
    "-deckard",
    "-gamepadui",
    "-steamdeck",
    "-steamos3",
    "-vrgamepadui",
    "-skipinitialbootstrap",
    "-cef-disable-gpu",
    "-cef-disable-gpu-compositing",
]


def log(*args: object) -> None:
    print("OBS", f"{clock():.3f}", *args, flush=True)


def check(value: object, stage: str) -> None:
    if not value:
        raise RuntimeError(stage)


def command(*args: str) -> str:
    return sp.check_output(args, text=True, timeout=15, stderr=sp.DEVNULL).strip()


def unit(name: str) -> dict[str, str]:
    fields = "MainPID,Type,ActiveState,SubState,Result,NRestarts,InvocationID,ControlGroup,ExecMainCode,ExecMainStatus,TimeoutStopUSec,TimeoutStartUSec"
    return dict(
        row.split("=", 1)
        for row in command(
            *USER, "systemctl", "--user", "show", name + ".service", "-p", fields
        ).splitlines()
    )


def home() -> str:
    fd = os.open("/home", os.O_DIRECTORY)
    try:
        info = Path(f"/proc/self/fdinfo/{fd}").read_text()
        mid = re.search(r"mnt_id:\s*(\d+)", info)[1]
        rows = [
            r
            for r in Path("/proc/self/mountinfo").read_text().splitlines()
            if r.startswith(mid + " ")
        ]
        magic = (ctypes.c_ulong * 64)()
        check(
            len(rows) == 1
            and rows[0].split()[4] == "/home"
            and re.search(r" - btrfs /dev/zram\d+ ", rows[0])
            and ctypes.CDLL(None).fstatfs(fd, magic) == 0
            and magic[0] == 0x9123683E,
            "home",
        )
        return mid
    finally:
        os.close(fd)


def process(pid: int) -> Path:
    return Path("/proc") / str(pid)


def status(pid: int) -> list[str]:
    return (process(pid) / "stat").read_text().rsplit(")", 1)[1].split()


def identity(pid: int) -> tuple[int, str]:
    s = status(pid)
    check(s[0] != "Z" and process(pid).stat().st_uid == 1000, "process-state")
    return pid, s[19]


def pids(name: str) -> list[int]:
    r = sp.run(
        ["pgrep", "-u", "1000", "-x", name],
        check=False,
        capture_output=True,
        text=True,
        timeout=6,
    )
    check(r.returncode in (0, 1), "inventory")
    return sorted(map(int, r.stdout.split()))


def verify_session(session: str) -> None:
    # loginctl 257 accepts one name per -p, unlike systemctl.
    expected = {
        "User": "1000",
        "Seat": "seat0",
        "Active": "yes",
        "Remote": "no",
        "Type": "wayland",
    }
    selectors = [arg for key in expected for arg in ("-p", key)]
    props = command("loginctl", "show-session", session, *selectors).splitlines()
    for key, value in expected.items():
        rows = [row for row in props if row.startswith(key + "=")]
        check(len(rows) == 1, "seat-missing-or-duplicate-" + key)
        check(rows[0] == key + "=" + value, "seat-mismatch-" + key)


def seat() -> tuple:
    g = unit("gamescope-session")
    pid = int(g["MainPID"])
    check(
        g["Type"] == "notify"
        and g["SubState"] == "running"
        and g["NRestarts"] == "0"
        and (process(pid) / "exe").readlink() == Path("/usr/bin/gamescope"),
        "compositor",
    )
    session = command(
        "loginctl", "show-seat", "seat0", "-p", "ActiveSession", "--value"
    )
    verify_session(session)
    servers = pids("Xwayland")
    check(len(servers) == 2, "xwaylands")
    manager = int(command("systemctl", "show", "user@1000", "-p", "MainPID", "--value"))
    return (
        home(),
        session,
        identity(manager),
        identity(pid),
        g["InvocationID"],
        tuple(map(identity, servers)),
    )


def arguments(pid: int) -> list[str]:
    return (process(pid) / "cmdline").read_bytes().rstrip(b"\0").decode().split("\0")


def direct(pid: int, main: int, group: str) -> bool:
    path = process(pid)
    args = arguments(pid)
    return (
        status(pid)[1] == str(main)
        and (path / "exe").samefile(BIN / "steamwebhelper")
        and (path / "cgroup").read_text().strip() == "0::" + group
        and (
            f"-steampid={main}" in args
            or ["-steampid", str(main)] in [args[i : i + 2] for i in range(len(args))]
        )
    )


def mapped(pid: int) -> set[tuple[int, int]]:
    proc = process(pid)
    mapped = set()
    for line in (proc / "maps").read_text().splitlines():
        parts = line.split(None, 5)
        if len(parts) == 6 and re.fullmatch(
            r"/dev/shm/u1000-Shm_[0-9a-fA-F]+", parts[5]
        ):
            major, minor = parts[3].split(":")
            mapped.add((os.makedev(int(major, 16), int(minor, 16)), int(parts[4])))
    held = set()
    for fd in (proc / "fd").iterdir():
        try:
            st = fd.stat()
        except FileNotFoundError:
            continue
        if st.st_size == 25 * 1024 * 1024 + 16 and stat.S_ISREG(st.st_mode):
            held.add((st.st_dev, st.st_ino))
    return mapped & held


def verify_binary(name: str, digest: str) -> None:
    with (BIN / name).open("rb") as src:
        check(
            hashlib.file_digest(src, "sha256").hexdigest() == digest, "binary-" + name
        )


def markers() -> list[int]:
    # Empty home, no relaunch. Only fixed event counters leave this function.
    counts = [0, 0, 0]
    for name in (
        "webhelper.txt",
        "steamwebhelper.log",
        "steamui_system.txt",
        "webhelper_js.txt",
        "steam_output.log",
        "cef_log.txt",
        "steamui_html.txt",
    ):
        path = STEAM / "logs" / name
        if not path.exists():
            continue
        st = path.lstat()
        check(
            stat.S_ISREG(st.st_mode) and st.st_size < 16 * 1024 * 1024, "paint-source"
        )
        with path.open("rb") as f:
            for line in f:
                for i, tag in enumerate((b"BrowserCreated", b"FirstPaint")):
                    counts[i] += int(tag in line)
                # A mention is only corroboration; assets and diagnostic
                # messages can contain paths without navigating to them.
                counts[2] += int(bool(re.search(rb"/oobe/1(?:[/\s\"']|$)", line)))
    return counts


class Trial:
    main = helper = pair = visual = None
    group = ""

    def live(self) -> bool:
        u = unit("steam")
        main = int(u["MainPID"])
        log("steam", main, u["SubState"], u["Result"], u["NRestarts"])
        check(u["NRestarts"] == "0" and u["ActiveState"] != "failed", "startup")
        if not main or u["SubState"] != "running":
            check(not self.main, "client-lost")
            return False
        if not (process(main) / "exe").samefile(BIN / "steam"):
            check(not self.main, "client-replaced")
            return False
        generation = (identity(main), u["InvocationID"])
        check(
            len(generation[1]) == 32 and self.main in (None, generation), "invocation"
        )
        self.group = u["ControlGroup"]
        check(
            self.group.endswith("/steam.service")
            and (process(main) / "cgroup").read_text().strip() == "0::" + self.group,
            "client-group",
        )
        marker = process(main) / "root/etc/steamos-oobe-image"
        st = marker.lstat()
        check(
            stat.S_ISREG(st.st_mode)
            and st.st_size == 0
            and marker.samefile("/etc/steamos-oobe-image"),
            "marker",
        )
        if not self.main:
            self.main = generation
            log(
                "client-root-marker",
                main,
                "empty-regular",
                "factory-api unknown route unknown",
            )
            check(
                (STEAM / ".install-complete").is_file()
                and u["TimeoutStopUSec"] == "20s",
                "install-stop",
            )
            args = arguments(main)[1:]
            log("flags", len(args), "missing", *[f for f in FLAGS if f not in args])
            check(args == FLAGS, "native-argv")
            verify_binary(
                "steam",
                "41083cb8f807a3749a589491de80caef109ddab95e90d9a64cafb5b15c56d406",
            )
            verify_binary(
                "steamwebhelper",
                "e291a18ef998062e2ad0fc2af48ef3f77848db648594992ad09e251e70237b4d",
            )
            verify_binary(
                "steamui.so",
                "430a393aa6133fefe03154a6b14c73b643b84198c22027b3f65835c615b39a3f",
            )
            log("stock-client-helper", u["TimeoutStartUSec"], u["TimeoutStopUSec"])
        helpers = []
        for pid in pids("steamwebhelper"):
            try:
                if direct(pid, main, self.group):
                    helpers.append(identity(pid))
            except FileNotFoundError:
                continue
        check(len(helpers) <= 1, "ambiguous-helper")
        if not helpers:
            check(not self.helper, "helper-lost")
            return False
        check(self.helper in (None, helpers[0]), "helper-replaced")
        self.helper = helpers[0]
        helper = self.helper[0]
        a, b = mapped(main), mapped(helper)
        both = shared_pair(a, b)
        check(self.pair in (None, both), "pair-changed")
        if both:
            self.pair = both
        created, paint, mentions = markers()
        log(
            "helper",
            helper,
            "software",
            *[
                flag in arguments(helper)
                for flag in ("--disable-gpu", "--disable-gpu-compositing")
            ],
            "held-mapped",
            len(a),
            len(b),
            len(a & b),
            "created",
            created,
            "paint",
            paint,
            "stage-one-mentions",
            mentions,
            "free",
            os.statvfs("/dev/shm").f_bavail,
        )
        return bool(both and paint)

    def observe(self) -> None:
        stamp = Path("/run/welcome-empty").read_text().strip()
        check(re.fullmatch(r"\d+\.\d+", stamp) and home(), "empty-volume")
        log("fresh-before-provisioning", stamp)
        while not Path("/run/user/1000/systemd/private").is_socket() and clock() < 900:
            time.sleep(2)
        while clock() < 2100:
            g = unit("gamescope-session")
            if g["SubState"] == "running":
                break
            check(g["ActiveState"] != "failed", "gamescope-start")
            time.sleep(5)
        original = seat()
        vr = unit("steamvr")
        log("steamvr", vr["SubState"], vr["Result"], vr["NRestarts"])
        log(
            "ready",
            original[3][0],
            g["TimeoutStartUSec"],
            "xwayland",
            *(p[0] for p in original[-1]),
        )
        for display in (":0", ":1"):
            command(*USER, "xdpyinfo", "-display", display)
        while clock() < 2100 and not self.live():
            time.sleep(5)
        check(self.pair and self.helper and self.live(), "paint-pair")
        check(seat() == original, "seat-changed")
        env = command(*USER, "systemctl", "--user", "show-environment")
        display = re.search(
            r"^GAMESCOPE_WAYLAND_DISPLAY=[a-zA-Z0-9_.-]+$", env, re.MULTILINE
        )
        check(display, "wayland")
        self.visual = sp.Popen(
            [*USER, display[0], "python3", "-Bu", "/usr/libexec/seat_welcome.py"],
            stdin=sp.PIPE,
            stdout=sp.PIPE,
            stderr=sp.DEVNULL,
            text=True,
        )
        deadline = min(clock() + 760, 2100)
        while clock() < deadline:
            check(self.live(), "pre-capture")
            self.visual.stdin.write("sample\n")
            self.visual.stdin.flush()
            for row in self.visual.stdout:
                if row.startswith("INTERVAL "):
                    seconds = float(row.split()[1])
                    break
                print(row, end="", flush=True)
            else:
                raise RuntimeError("visual-exit")
            check(self.live(), "post-capture")
            log("interval", round(seconds, 3))
            if seconds >= 90:
                check(seat() == original, "seat-replaced")
                log("visual-pass")
                return
            time.sleep(3)
        raise RuntimeError("visual-deadline")

    def stop(self) -> None:
        if self.visual:
            try:
                self.visual.stdin.close()
                self.visual.wait(5)
            except (BrokenPipeError, sp.TimeoutExpired):
                self.visual.kill()
            log("visual-status", self.visual.wait(5))
        log("stop-request")
        if not self.group:
            try:
                before = unit("steam")
                log("pre-stop", before["SubState"], before["MainPID"])
                if before["ControlGroup"].endswith("/steam.service"):
                    self.group = before["ControlGroup"]
            except (OSError, sp.SubprocessError, KeyError):
                log("pre-stop-unavailable")
        proc = sp.Popen(
            [*USER, "systemctl", "--user", "stop", "steam.service"],
            stdout=sp.DEVNULL,
            stderr=sp.DEVNULL,
        )
        exit_status = None
        end = clock() + 50
        while proc.poll() is None and clock() < end:
            if self.helper and exit_status is None:
                try:
                    s = status(self.helper[0])
                    if s[19] == self.helper[1] and s[0] == "Z":
                        exit_status = s[49]
                except FileNotFoundError:
                    pass
            time.sleep(0.02)
        rc = proc.wait(5)
        u = unit("steam")
        remaining = len(pids("steam|steamwebhelper"))
        group = Path("/sys/fs/cgroup" + self.group)
        empty = (
            None
            if not self.group
            else (
                not group.exists()
                or "populated 0" in (group / "cgroup.events").read_text().splitlines()
            )
        )
        log(
            "stop",
            rc,
            "helper-wait",
            exit_status,
            "remaining",
            remaining,
            "empty",
            empty,
            *(
                u[k]
                for k in (
                    "ActiveState",
                    "SubState",
                    "MainPID",
                    "ExecMainCode",
                    "ExecMainStatus",
                    "Result",
                )
            ),
        )
        check(
            not rc
            and empty
            and not remaining
            and u["ActiveState"] == "inactive"
            and u["SubState"] == "dead"
            and u["MainPID"] == "0"
            and u["Result"] == "success"
            and u["ExecMainCode"] == "1"
            and u["ExecMainStatus"] == "0",
            "drain",
        )


if __name__ == "__main__":
    check(
        os.getuid() == 0
        and "frico.welcome=once" in Path("/proc/cmdline").read_text().split()
        and b"linux,dummy-virt"
        in Path("/sys/firmware/devicetree/base/compatible").read_bytes().split(b"\0")
        and not Path("/proc/net/route").read_text().splitlines()[1:],
        "offline",
    )
    trial = Trial()
    result = 0

    def expired(*args: object) -> Never:
        raise TimeoutError()

    signal.signal(signal.SIGALRM, expired)
    for fn in (trial.observe, trial.stop):
        signal.alarm(1900 if fn == trial.observe else 120)
        try:
            fn()
        except Exception as e:  # noqa: BLE001 - always attempt packaged stop
            log(
                fn.__name__,
                "failure",
                type(e).__name__,
                str(e) if type(e) is RuntimeError else "",
                e.__traceback__.tb_next.tb_lineno,
            )
            result = 1
    sys.exit(result)
