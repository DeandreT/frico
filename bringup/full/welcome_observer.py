# SPDX-License-Identifier: MIT
"""Root observer in the single-use offline guest. Never print logs or argv."""

import ctypes
import errno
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

from seat_foreground import foreground, login
from seat_memory import shared_pair

clock = time.monotonic
HOME = Path("/home/steamos")
STEAM = HOME / ".local/share/Steam"
BIN = STEAM / "steamrtarm64"
CGROUP = Path("/sys/fs/cgroup")
CLIENT_UID = 1000
HELPER_SECONDS = 6.0
SOFTWARE = ("--disable-gpu", "--disable-gpu-compositing")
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
            *USER,
            "systemctl",
            "--user",
            "show",
            name + ".service",
            *(f"--property={key}" for key in fields.split(",")),
        ).splitlines()
    )


def home() -> str:
    fd = os.open("/home", os.O_DIRECTORY)
    try:
        info = Path(f"/proc/self/fdinfo/{fd}").read_text()
        mount = re.search(r"mnt_id:\s*(\d+)", info)
        if not mount:
            raise RuntimeError("home-mount-id")
        mid = mount.group(1)
        assert isinstance(mid, str)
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
    check(s[0] != "Z" and process(pid).stat().st_uid == CLIENT_UID, "process-state")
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


def owner(previous: str | None) -> str:
    def query(*args: str) -> str:
        state = login(*args)
        if args[0] == "show-session":
            types = [s[5:] for s in state.splitlines() if s.startswith("Type=")]
            kind = (
                "missing"
                if not types
                else "duplicate"
                if len(types) > 1
                else types[0] or "empty"
            )
            if kind not in {
                "missing",
                "duplicate",
                "empty",
                "wayland",
                "x11",
                "tty",
                "unspecified",
                "mir",
                "web",
            }:
                kind = "other"
            log("session-type", kind, "wayland-expectation", kind == "wayland")
        return state

    try:
        return foreground(previous, query)
    except ValueError as exc:
        raise RuntimeError(str(exc)) from None


def output(args: list[str]) -> None:
    for key, value in (
        ("backend", "headless"),
        ("xwayland-count", "2"),
        ("nested-width", "1280"),
        ("nested-height", "800"),
        ("output-width", "1280"),
        ("output-height", "800"),
    ):
        flag = "--" + key
        check(
            args.count(flag) == 1
            and args[args.index(flag) + 1 : args.index(flag) + 2] == [value],
            "graphics-" + key,
        )


def screens() -> None:
    for display in (":0", ":1"):
        data = command(*USER, "xdpyinfo", "-display", display)
        check(
            re.findall(r"dimensions:\s+(\d+x\d+) pixels", data) == ["1280x800"],
            "screen-" + display,
        )
        log("screen", display, "1280x800")


Process = tuple[int, str]
Seat = tuple[str, str, Process, Process, str, tuple[Process, ...]]


def seat(prior: Seat | None = None) -> Seat:
    session = owner(prior[1] if prior else None)
    g = unit("gamescope-session")
    pid = int(g["MainPID"])
    check(
        g["Type"] == "notify"
        and g["ActiveState"] == "active"
        and len(g["InvocationID"]) == 32
        and g["SubState"] == "running"
        and g["NRestarts"] == "0"
        and (process(pid) / "exe").samefile("/usr/bin/gamescope"),
        "compositor",
    )
    output(arguments(pid))
    servers = pids("Xwayland")
    check(len(servers) == 2, "xwaylands")
    manager = int(command("systemctl", "show", "user@1000", "-p", "MainPID", "--value"))
    current = (
        home(),
        session,
        identity(manager),
        identity(pid),
        g["InvocationID"],
        tuple(map(identity, servers)),
    )
    check(prior is None or prior == current, "seat-generation")
    log("seat-verified", pid, "xwaylands", *servers)
    for server in servers:
        names = [a for a in arguments(server) if a in (":0", ":1")]
        log("xwayland-display", server, names[0] if len(names) == 1 else "unknown")
    return current


def original_pass(seconds: float, generation: int) -> bool:
    check(0 <= seconds <= 760, "visual-duration")
    if seconds < 90:
        return False
    if generation != 1:
        log("diagnostic-only", generation, round(seconds, 3))
        raise RuntimeError("original-discontinuity")
    return True


def survivors(group: Path) -> None:
    """Sample only the stopped unit and its descendants; never emit command lines."""
    roles = {
        "steam",
        "steamwebhelper",
        "steam-runtime-launcher-service",
        "pressure-vessel-wrap",
        "bwrap",
        "reaper",
        "bash",
        "sh",
    }
    todo = [group]
    groups = tasks = 0
    try:
        while todo and groups < 16:
            path = todo.pop()
            groups += 1
            with (path / "cgroup.procs").open() as stream:
                for row in stream:
                    if tasks >= 32:
                        log("residual-limit")
                        return
                    tasks += 1
                    pid = int(row)
                    try:
                        before = status(pid)
                        exe = Path(os.readlink(process(pid) / "exe")).name
                        after = status(pid)
                        if before[19] == after[19] and (
                            process(pid) / "cgroup"
                        ).read_text().strip() == "0::/" + str(
                            path.relative_to("/sys/fs/cgroup")
                        ):
                            log(
                                "residual-role",
                                exe if exe in roles else "other",
                                after[0],
                            )
                        else:
                            log("residual-changed")
                    except OSError:
                        log("residual-unavailable")
            for child in path.iterdir():
                if child.is_dir():
                    todo.append(child)
                    if len(todo) >= 16:
                        break
        log("residual-sample", groups, tasks, "more", bool(todo))
    except (OSError, ValueError, IndexError):
        log("residual-incomplete")


def arguments(pid: int) -> list[str]:
    return (process(pid) / "cmdline").read_bytes().rstrip(b"\0").decode().split("\0")


def verify_helper(helper: Process, main: Process, group: str) -> tuple[bool, ...]:
    pid = helper[0]
    path = process(pid)
    check(identity(pid) == helper, "helper-replaced")
    check(status(pid)[1] == str(main[0]), "helper-parent")
    check((path / "comm").read_bytes() == b"steamwebhelper\n", "helper-name")
    check((path / "exe").samefile(BIN / "steamwebhelper"), "helper-binary")
    check((path / "cgroup").read_text().strip() == "0::" + group, "helper-group")
    args = arguments(pid)
    parents = [
        arg.split("=", 1)[1]
        if "=" in arg
        else (args[i + 1] if i + 1 < len(args) else "")
        for i, arg in enumerate(args)
        if arg == "-steampid" or arg.startswith("-steampid=")
    ]
    check(parents == [str(main[0])], "helper-steampid")
    software = tuple(flag in args for flag in SOFTWARE)
    check(all(software), "helper-software")
    check(identity(pid) == helper, "helper-replaced")
    check(identity(main[0]) == main, "client-replaced")
    return software


def service_helper(main: Process, group: str, prior: Process | None) -> Process | None:
    """The admitted helper must be in this exact unit, never a child cgroup."""
    members = CGROUP / group.lstrip("/") / "cgroup.procs"
    start = clock()
    outer, period = signal.getitimer(signal.ITIMER_REAL)
    budget = min(outer, HELPER_SECONDS) if outer else HELPER_SECONDS
    stage = "members"
    role = "group"
    inspected = 0
    selected = None
    established = False
    complete = 0
    discarded = 0
    excluded: set[int] = set()
    # run() already raises TimeoutError on SIGALRM. Never extend the outer guard.
    try:
        signal.setitimer(signal.ITIMER_REAL, budget)
        # One partial sweep can interrupt either of the two required sweeps.
        # Keep identity evidence even when resetting the consecutive count.
        while complete < 2:
            stage = "members"
            role = "group"
            with members.open("rb") as stream:
                data = stream.read(16385)
            check(len(data) <= 16384, "helper-inventory-limit")
            pids_here = set(map(int, data.splitlines()))
            role = "main"
            check(main[0] in pids_here, "client-group-lost")
            stage = "main"
            check(identity(main[0]) == main, "client-replaced")
            check(
                (process(main[0]) / "cgroup").read_text().strip() == "0::" + group,
                "client-group",
            )
            candidate = None
            partial = False
            for pid in pids_here - {main[0]}:
                role = (
                    "helper"
                    if prior and pid == prior[0]
                    else "candidate"
                    if selected and pid == selected[0]
                    else "unknown"
                )
                stage = "parent"
                try:
                    fields = status(pid)
                    inspected += 1
                    if fields[1] != str(main[0]):
                        check(role == "unknown", "helper-lost")
                        excluded.add(pid)
                        continue
                    stage = "name"
                    if (process(pid) / "comm").read_bytes() != b"steamwebhelper\n":
                        check(role == "unknown", "helper-name")
                        excluded.add(pid)
                        continue
                except OSError as exc:
                    if role != "unknown" or exc.errno not in (
                        errno.ENOENT,
                        errno.ESRCH,
                    ):
                        raise
                    log(
                        "helper-inventory-churn",
                        stage,
                        role,
                        "inspected",
                        inspected,
                        "elapsed",
                        round(clock() - start, 3),
                        type(exc).__name__,
                    )
                    if discarded or partial:
                        raise
                    excluded.add(pid)
                    partial = True
                    # Still check the other members for independent failures.
                    continue
                stage = "identity"
                if role == "unknown":
                    role = "candidate"
                current = (pid, fields[19])
                check(pid not in excluded, "helper-inventory-changed")
                verify_helper(current, main, group)
                check(candidate is None, "ambiguous-helper")
                candidate = current
            stage = "compare"
            role = "helper" if prior else "candidate"
            if established:
                check(candidate == selected, "helper-inventory-changed")
            selected = candidate
            established = established or not partial or candidate is not None
            if prior:
                check(selected is not None, "helper-lost")
                check(selected == prior, "helper-replaced")
            stage = "main"
            role = "main"
            check(identity(main[0]) == main, "client-replaced")
            if clock() - start >= budget:
                raise TimeoutError
            if partial:
                discarded += 1
                complete = 0
            else:
                complete += 1
        stage = "complete"
        if clock() - start >= budget:
            raise TimeoutError
    except (OSError, ValueError, IndexError, RuntimeError) as exc:
        log(
            "helper-inventory-failure",
            stage,
            "inspected",
            inspected,
            "elapsed",
            round(clock() - start, 3),
            type(exc).__name__,
            "role",
            role,
            "complete",
            complete,
            "discarded",
            discarded,
        )
        if isinstance(exc, TimeoutError):
            raise TimeoutError("helper-inventory-" + stage) from exc
        raise
    finally:
        remaining = max(0.0, outer - (clock() - start))
        signal.setitimer(signal.ITIMER_REAL, remaining, period)
    log("helper-inventory", inspected, "elapsed", round(clock() - start, 3))
    return selected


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


ROLES = {
    b"/oobe/1": "welcome",
    b"/oobe/1/language": "language",
    b"/oobe/1/timezone": "timezone",
    b"/oobe/1/network": "network",
}


def markers(roles: set[str] | None = None) -> list[int]:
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
                if roles is not None and b"BViewingPreLoginRoute" in line:
                    # Only complete fixed-form console records. Never emit the line.
                    hit = re.fullmatch(
                        rb"(?:\[[0-9:. -]{1,32}\] )?BViewingPreLoginRoute (/oobe/1(?:/[a-z]+)?)\r?\n",
                        line,
                    )
                    if hit and hit[1] in ROLES:
                        roles.add(ROLES[hit[1]])
    return counts


class Trial:
    evidence_fd: int | None = None
    journal = None
    settled = False
    roles: set[str] | None = None
    original = None
    main = helper = pair = visual = None
    group = ""

    def visual_verdict(self, seconds: float, generation: int, deadline: float) -> bool:
        if self.settled and generation > 1:
            check(0 <= seconds <= 760, "visual-duration")
            if seconds >= 90:
                screens()
                check(clock() <= deadline, "visual-deadline")
                log("settled-pass", generation, round(seconds, 3))
                raise RuntimeError("original-discontinuity")
            return False
        return original_pass(seconds, generation)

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
            log(
                "flags",
                len(args),
                "ordered",
                args == FLAGS,
                "missing",
                *[f for f in FLAGS if f not in args],
            )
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
        selected = service_helper(generation[0], self.group, self.helper)
        if selected is None:
            log("no-direct-helper")
            return False
        self.helper = selected
        helper = self.helper[0]
        a, b = mapped(main), mapped(helper)
        both = shared_pair(a, b)
        check(self.pair in (None, both), "pair-changed")
        if both:
            self.pair = both
        created, paint, mentions = (
            markers(self.roles) if self.roles is not None else markers()
        )
        try:
            software = verify_helper(selected, generation[0], self.group)
        except (OSError, RuntimeError, IndexError, ValueError):
            log(
                "post-evidence-helper-unavailable", "paint", paint, "shared", bool(both)
            )
            raise
        log(
            "helper",
            helper,
            "software",
            *software,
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
        if not Path("/run/user/1000/systemd/private").is_socket():
            raise TimeoutError("manager-deadline")
        while clock() < 2100:
            g = unit("gamescope-session")
            if g["SubState"] == "running":
                break
            check(g["ActiveState"] != "failed", "gamescope-start")
            time.sleep(5)
        else:
            raise TimeoutError("gamescope-deadline")
        original = self.original = seat()
        vr = unit("steamvr")
        log("steamvr", vr["SubState"], vr["Result"], vr["NRestarts"])
        log(
            "ready",
            original[3][0],
            g["TimeoutStartUSec"],
            "xwayland",
            *(p[0] for p in original[-1]),
        )
        screens()
        while clock() < 2100:
            if self.live():
                break
            time.sleep(5)
        else:
            raise TimeoutError("paint-pair-deadline")
        check(self.pair and self.helper and self.live(), "paint-pair")
        seat(original)
        screens()
        env = command(*USER, "systemctl", "--user", "show-environment")
        display = re.search(
            r"^GAMESCOPE_WAYLAND_DISPLAY=[a-zA-Z0-9_.-]+$", env, re.MULTILINE
        )
        if not display:
            raise RuntimeError("wayland")
        script = "seat_settled.py" if self.settled else "seat_welcome.py"
        cutoff = min(clock() + 760, 2100) if self.roles is not None else None
        extra = [f"SEAT_MISMATCH_UNTIL={cutoff}"] if cutoff is not None else []
        if self.evidence_fd is not None:
            extra.append(f"SEAT_PROGRESS_FD={self.evidence_fd}")
            if self.journal is not None and self.journal.late:
                extra.extend(self.journal.prepare())
        self.visual = sp.Popen(
            [*USER, display[0], *extra, "python3", "-Bu", "/usr/libexec/" + script],
            pass_fds=() if self.evidence_fd is None else (self.evidence_fd,),
            stdin=sp.PIPE,
            stdout=sp.PIPE,
            stderr=sp.DEVNULL,
            text=True,
        )
        assert self.visual.stdin is not None and self.visual.stdout is not None
        deadline = min(clock() + 760, 2100)
        generation = 1
        while clock() < deadline:
            if self.settled:
                seat(original)
            check(self.live(), "pre-capture")
            self.visual.stdin.write("sample\n")
            self.visual.stdin.flush()
            diagnostic = None
            for row in self.visual.stdout:
                if self.journal is not None and self.journal.late:
                    self.journal.expect(row)
                if row.startswith("MISMATCH "):
                    _, label = row.split()
                    check(
                        cutoff is not None
                        and diagnostic is None
                        and label
                        in {"current", "prior", "different", "changed", "incomplete"},
                        "diagnostic",
                    )
                    diagnostic = label
                    continue
                if row.startswith("INTERVAL "):
                    _, duration, number = row.split()
                    seconds = float(duration)
                    if diagnostic:
                        check(
                            seconds == 0 and int(number) == generation,
                            "diagnostic-credit",
                        )
                    if self.settled and int(number) != generation:
                        check(
                            int(number) == generation + 1 and seconds == 0,
                            "generation-transition",
                        )
                        if generation == 1:
                            log("original-failed", "configuration")
                    check(int(number) >= generation, "generation-regressed")
                    generation = int(number)
                    break
                print(row, end="", flush=True)
            else:
                if self.visual.wait(5) == -signal.SIGALRM:
                    raise TimeoutError("visual-sample-deadline")
                raise RuntimeError("visual-exit")
            check(self.live(), "post-capture")
            if generation != 1 or self.settled:
                seat(original)
            log("interval", round(seconds, 3), "generation", generation)
            check(clock() <= deadline, "visual-deadline")
            if diagnostic:
                log("mismatch-result", generation, diagnostic)
            if self.visual_verdict(seconds, generation, deadline):
                seat(original)
                screens()
                if self.settled:
                    check(clock() <= deadline, "visual-deadline")
                log("visual-pass")
                return
            time.sleep(3)
        raise TimeoutError("visual-deadline")

    def handback(self) -> None:
        if self.original:
            seat(self.original)
            screens()

    def stop(self) -> None:
        if self.visual:
            try:
                assert self.visual.stdin is not None
                self.visual.stdin.close()
                self.visual.wait(5)
            except (BrokenPipeError, sp.TimeoutExpired):
                self.visual.kill()
            status_code = self.visual.wait(5)
            log("visual-status", status_code)
            if self.journal is not None and status_code < 0:
                self.journal.interrupted = True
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
        if self.journal is not None and self.original:
            self.journal.start(self.original[4], self.original[3][0])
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
        if empty is False:
            survivors(group)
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


def run(trial: Trial, marker: str) -> int:
    check(
        os.getuid() == 0
        and marker in Path("/proc/cmdline").read_text().split()
        and b"linux,dummy-virt"
        in Path("/sys/firmware/devicetree/base/compatible").read_bytes().split(b"\0")
        and not Path("/proc/net/route").read_text().splitlines()[1:],
        "offline",
    )
    result = 0

    def expired(*args: object) -> Never:
        raise TimeoutError()

    signal.signal(signal.SIGALRM, expired)
    for fn in (trial.observe, trial.stop, trial.handback):
        signal.alarm(1900 if fn == trial.observe else 120)
        try:
            fn()
        except Exception as e:  # noqa: BLE001 - always attempt packaged stop
            frame = e.__traceback__
            log(
                fn.__name__,
                "failure",
                type(e).__name__,
                str(e) if type(e) in (RuntimeError, TimeoutError) else "",
                frame.tb_next.tb_lineno if frame and frame.tb_next else 0,
            )
            result = 1
    signal.alarm(0)
    return result


if __name__ == "__main__":
    sys.exit(run(Trial(), "frico.welcome=once"))
