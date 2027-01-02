# SPDX-License-Identifier: MIT
"""Root observer for one automatic installed login, after the paired serial gate."""

import errno
import os
from pathlib import Path
import re
import signal
import subprocess as sp
import sys
from time import monotonic as clock
from time import sleep

from evidence import (
    Progress,
    Stable,
    accepted,
    gate_summary,
    outcomes,
    receipts,
    reported,
    samples,
    stage_summary,
    stop_info_summary,
    verifier_summary,
    wine_exits,
)
from placement import require
import seat_identity
from seat_memory import drained, shared_pair
import state_refs
import welcome_observer as base
import wsi

USER = base.USER
HOME = base.HOME
log = base.log


Identity = tuple[int, str]


def detail(key: str, value: str) -> None:
    """Loss of a diagnostic must not skip a check or interrupt shutdown."""
    try:
        print("SWAP_DETAIL", key, value, flush=True)
    except OSError:
        pass


def unit(name: str) -> dict[str, str]:
    keys = [
        "MainPID",
        "Type",
        "ActiveState",
        "SubState",
        "Result",
        "NRestarts",
        "InvocationID",
        "ControlGroup",
        "ExecMainCode",
        "ExecMainStatus",
        "TimeoutStopUSec",
        "InactiveExitTimestampMonotonic",
        "ActiveEnterTimestampMonotonic",
    ]
    raw = base.command(
        *USER,
        "systemctl",
        "--user",
        "show",
        name + ".service",
        *("--property=" + key for key in keys),
    )
    return dict(line.split("=", 1) for line in raw.splitlines())


def active(u: dict[str, str]) -> bool:
    return u["ActiveState"] == "active" and u["SubState"] == "running"


def automatic_login(deadline: float) -> str:
    """Only an empty seat or the local SDDM greeter may precede the user."""

    class Pending(Exception):
        pass

    def query(*args: str) -> str:
        nonlocal first
        remaining = deadline - clock()
        if remaining <= 0:
            raise TimeoutError("automatic login")
        text = sp.check_output(
            ["loginctl", *args],
            text=True,
            stderr=sp.DEVNULL,
            timeout=min(12, remaining),
        )
        if first and not text.strip():
            raise Pending
        first = False
        if args[0] == "show-session" and "Class=greeter" in text.splitlines():
            require(
                {"Name=sddm", "Remote=no", "Seat=seat0"} <= set(text.splitlines()),
                "unexpected greeter",
            )
            raise Pending
        return text

    while clock() < deadline:
        first = True
        try:
            current = base.foreground(None, query)
            require(clock() <= deadline, "late login")
            return current
        except Pending:
            sleep(min(2, max(0, deadline - clock())))
    raise TimeoutError("automatic login")


def startup(
    name: str, allowance: float, *, deadline: float | None = None
) -> tuple[dict[str, str], float]:
    end = deadline if deadline is not None else clock() + allowance
    generation = None
    while clock() < end:
        u = unit(name)
        require(
            u["NRestarts"] == "0" and u["ActiveState"] != "failed", "startup failure"
        )
        origin = int(u["InactiveExitTimestampMonotonic"]) / 1e6
        if origin:
            require(generation in (None, origin), "startup generation changed")
            generation = origin
            end = (
                origin + allowance
                if deadline is None
                else min(deadline, origin + allowance)
            )
        if active(u):
            entered = int(u["ActiveEnterTimestampMonotonic"]) / 1e6
            elapsed = entered - origin
            log(name, "startup", elapsed, "within-420", elapsed <= 420)
            require(
                0 < origin <= entered <= end
                and (deadline is None or clock() <= deadline),
                "startup bound",
            )
            if name == "steam":
                detail("startup420", "within" if elapsed <= 420 else "over")
            return u, entered
        sleep(min(5, max(0, end - clock())))
    raise TimeoutError(name)


def graphics(pid: int) -> None:
    args = base.arguments(pid)
    for flag, value in (
        ("--backend", "headless"),
        ("--xwayland-count", "2"),
        ("--nested-width", "800"),
        ("--nested-height", "600"),
        ("--output-width", "800"),
        ("--output-height", "600"),
    ):
        require(
            args.count(flag) == 1
            and args[args.index(flag) + 1 : args.index(flag) + 2] == [value],
            "graphics profile",
        )
    require("PerAppId" in args, "connector strategy")
    for display in (":0", ":1"):
        info = base.command(*USER, "xdpyinfo", "-display", display)
        require(
            re.findall(r"dimensions:\s+(\d+x\d+) pixels", info) == ["800x600"],
            "display",
        )


def direct(main: Identity, group: str) -> Identity | None:
    found = []
    for exe in Path("/proc").glob("[0-9]*/exe"):
        pid = int(exe.parent.name)
        try:
            if (
                exe.parent.stat().st_uid == 1000
                and exe.readlink().name == "steamwebhelper"
                and base.status(pid)[1] == str(main[0])
            ):
                found.append(base.identity(pid))
        except (FileNotFoundError, ProcessLookupError):
            continue
    if not found:
        return None
    (helper,) = found
    base.verify_helper(helper, main, group)
    return helper


def check_provision(steam: dict[str, str]) -> None:
    journal = base.command(
        "journalctl",
        "-b",
        "--no-pager",
        "-o",
        "cat",
        "_SYSTEMD_USER_UNIT=steam.service",
        "_UID=1000",
    )
    start, done = "Frico: unpacking Steam repair", "Frico: Steam repair complete"
    require(
        journal.count(start) == journal.count(done) == 1
        and journal.index(start) < journal.index(done)
        and (base.STEAM / ".install-complete").is_file()
        and not (HOME / ".local/share/.frico-steam-repair/pending").exists(),
        "repair",
    )
    require(steam["TimeoutStopUSec"] == "20s", "packaged stop")
    log("repair", 1, 1)


def ready() -> tuple[str, int, Identity, Identity, str, str]:
    deadline = clock() + 540
    session = automatic_login(deadline)
    g, _ = startup("gamescope-session", 540, deadline=deadline)
    base.owner(session)
    game = int(g["MainPID"])
    require(g["Type"] == "notify", "notification")
    graphics(game)
    u, entered = startup("steam", 760)
    main = base.identity(int(u["MainPID"]))
    group = u["ControlGroup"]
    require(
        group.endswith("/steam.service")
        and (base.process(main[0]) / "cgroup").read_text().strip() == "0::" + group,
        "group",
    )
    check_provision(u)
    state = Stable(entered)
    helper = None
    while clock() <= state.end:
        base.owner(session)
        current, compositor = unit("steam"), unit("gamescope-session")
        for old, new in ((g, compositor), (u, current)):
            require(
                active(new)
                and new["NRestarts"] == "0"
                and len(old["InvocationID"]) == 32
                and all(
                    old[k] == new[k]
                    for k in ("MainPID", "InvocationID", "ControlGroup")
                ),
                "unit changed",
            )
        require(base.identity(main[0]) == main, "main changed")
        selected = direct(main, group)
        require(helper is None or helper == selected, "helper changed")
        if selected:
            helper = selected
            require(base.arguments(main[0])[1:] == base.FLAGS, "ordered native flags")
            snapshot = seat_identity.snapshot(
                game,
                main[0],
                Path("/proc"),
                base.BIN / "steam",
                Path("/usr/bin/gamescope"),
            )
            paint = base.markers()[1] > 0
            pair = shared_pair(base.mapped(main[0]), base.mapped(helper[0]))
            base.verify_helper(helper, main, group)
            if state.sample(clock(), (main, helper, snapshot), paint, pair):
                graphics(game)
                base.owner(session)
                require(clock() <= state.end, "late admission")
                assert state.start is not None
                log(
                    "qualified",
                    "flags",
                    9,
                    "paint",
                    paint,
                    "stable",
                    clock() - state.start,
                )
                return session, game, main, helper, group, snapshot
        sleep(2)
    raise TimeoutError("readiness")


def stop(group: str, helper: Identity | None) -> None:
    step = "helper"
    cmd_rc: int | None = None
    cmd_late: bool | None = None
    wait: int | None = None
    helper_observed: str | None = None
    drain_late: bool | None = None
    count: int | None = None
    cgroup_known: bool | None = None
    empty: bool | None = None
    u: dict[str, str] | None = None
    post: list[str] | None = None
    command: sp.Popen[bytes] | None = None

    def poll_helper(*, initial: bool = False) -> None:
        nonlocal wait, helper_observed
        if not helper or wait is not None:
            return
        if not initial and helper_observed != "alive":
            return
        try:
            fields = base.status(helper[0])
        except (FileNotFoundError, ProcessLookupError):
            helper_observed = "pre-gone" if initial else "missed"
            return
        if fields[19] != helper[1]:
            helper_observed = "pre-gone" if initial else "missed"
            return
        if fields[0] == "Z":
            wait = int(fields[49])
        elif initial:
            helper_observed = "alive"

    def read_stop_post() -> list[str]:
        journal = base.command(
            "journalctl",
            "-b",
            "--no-pager",
            "-o",
            "cat",
            "_SYSTEMD_USER_UNIT=steam.service",
            "_UID=1000",
        )
        return [line for line in journal.splitlines() if line.startswith("SWAP_STOP ")]

    try:
        poll_helper(initial=True)
        step = "command"
        deadline = clock() + 35
        command = sp.Popen(
            [*USER, "systemctl", "--user", "stop", "steam.service"],
            stdout=sp.DEVNULL,
            stderr=sp.DEVNULL,
        )
        step = "wait"
        while command.poll() is None and clock() < deadline:
            step = "helper"
            poll_helper()
            step = "wait"
            remaining_wait = deadline - clock()
            if remaining_wait <= 0:
                break
            interval = (
                0.005
                if helper and wait is None and helper_observed == "alive"
                else 0.02
            )
            sleep(min(interval, remaining_wait))
        timed_out = False
        if command.poll() is None:
            timed_out = True
            command.kill()
        cmd_late = timed_out or clock() > deadline
        cmd_rc = command.wait()
        step = "helper"
        poll_helper()
        log("stop-command", cmd_rc, "helper-wait", wait)
        end = clock() + 30
        cg = base.CGROUP / group.lstrip("/")
        settled_at: float | None = None
        while True:
            step = "helper"
            poll_helper()
            step = "unit"
            u = unit("steam")
            step = "pids"
            count = len(base.pids("steam|steamwebhelper"))
            step = "cgroup"
            cgroup_known = bool(group)
            if not cgroup_known:
                empty = False
            else:
                try:
                    empty = (
                        "populated 0" in (cg / "cgroup.events").read_text().splitlines()
                    )
                except OSError as exc:
                    if exc.errno not in (errno.ENOENT, errno.ENODEV):
                        raise
                    empty = not cg.exists()
            settled = (
                empty and not count and u.get("ActiveState") in ("inactive", "failed")
            )
            if settled:
                if settled_at is None:
                    settled_at = clock()
                step = "journal"
                post = read_stop_post()
                if post:
                    break
            else:
                settled_at = None
            remaining_drain = end - clock()
            if remaining_drain <= 0:
                if not settled:
                    step = "journal"
                    post = read_stop_post()
                break
            sleep(min(0.25, remaining_drain))
        drain_late = settled_at is None or settled_at > end
        step = "helper"
        poll_helper()
        step = "done"
        assert (
            u is not None
            and count is not None
            and empty is not None
            and post is not None
        )
        log("stop-post", post == ["SWAP_STOP success exited 0"])
        log(
            "stop",
            u.get("ActiveState", ""),
            u.get("SubState", ""),
            u.get("Result", ""),
            u.get("ExecMainCode", ""),
            u.get("ExecMainStatus", ""),
            u.get("NRestarts", ""),
            "survivors",
            count,
            "empty",
            empty,
        )
        require(
            not cmd_late
            and post == ["SWAP_STOP success exited 0"]
            and not drain_late
            and u.get("NRestarts") == "0"
            and drained(
                cmd_rc, u, helper_status=wait, remaining=count, cgroup_empty=empty
            ),
            "drain",
        )
    finally:
        if command is not None and cmd_rc is None and command.poll() is None:
            command.kill()
            command.wait()
        detail(
            "stop-info",
            stop_info_summary(
                step,
                cmd_rc=cmd_rc,
                cmd_late=cmd_late,
                has_helper=helper is not None,
                helper_wait=wait,
                helper_observed=helper_observed,
                drain_late=drain_late,
                remaining=count,
                cgroup_known=cgroup_known,
                cgroup_empty=empty,
                unit=u,
                post=post,
            ),
        )


def collect(app: sp.Popen[bytes], timeout: float = 1800) -> tuple[bytes, bool]:
    # Popen.__exit__ waits without a bound. Own the pipe and reap directly.
    assert app.stdout is not None
    try:
        output, _ = app.communicate(timeout=timeout)
        return output, False
    except sp.TimeoutExpired as exc:
        try:
            os.killpg(app.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        # A different process group can retain a writer after the leader exits.
        app.stdout.close()
        app.wait(timeout=5)
        partial = exc.output or b""
        assert isinstance(partial, bytes)
        return partial, True
    finally:
        app.stdout.close()


def run() -> int:
    app_rc = None
    observer = 1
    group, helper = "", None
    progress = Progress()
    validation = "skipped"
    try:
        state_refs.main()
        progress.step = "placement"
        require((HOME / ".swap730").is_file(), "placement")
        progress.step = "readiness"
        session, game, main, helper, group, before = ready()
        progress.step = "environment"
        env = base.command(*USER, "systemctl", "--user", "show-environment")
        (socket,) = re.findall(
            r"^GAMESCOPE_WAYLAND_DISPLAY=[a-zA-Z0-9_.-]+$", env, re.MULTILINE
        )
        for key in ("ENABLE_GAMESCOPE_WSI", "DISABLE_GAMESCOPE_WSI"):
            log("manager", key, re.findall(rf"^{key}=([01])$", env, re.MULTILINE))
        progress.step = "launch"
        GUEST_MARKER.touch(exist_ok=False)
        app = sp.Popen(
            [*USER, "DISPLAY=:1", socket, "bash", str(HOME / "seat_swap.sh")],
            stdout=sp.PIPE,
            stderr=sp.STDOUT,
            start_new_session=True,
        )
        progress.step = "collect"
        try:
            output, expired = collect(app)
        finally:
            app_rc = app.returncode
        progress.step = "parse"
        log("invocation-timeout", expired)
        text = output.decode(errors="replace")
        print("SWAP_DETAIL verifier", verifier_summary(text, expired), flush=True)
        result = outcomes(text)
        print("SWAP_DETAIL stages", stage_summary(text, result), flush=True)
        lines = text.splitlines()
        print("SWAP_DETAIL samples", samples(lines), flush=True)
        for row in lines:
            switch = re.fullmatch(
                r"[\d.]+ (ENABLE_GAMESCOPE_WSI|DISABLE_GAMESCOPE_WSI|"
                r"GAMESCOPE_WAYLAND_DISPLAY) (.*)",
                row,
            )
            if switch:
                key, value = switch.groups()
                state = "unset" if value == "unset" else "present"
                if key != "GAMESCOPE_WAYLAND_DISPLAY" and value in (
                    f"b'{key}=0'",
                    f"b'{key}=1'",
                ):
                    state = value[-2]
                log("renderer-setting", key, state)
        wine = wine_exits(lines)
        detail("gates", gate_summary(expired, app_rc, result, wine))
        print(
            "SWAP_DETAIL wine",
            *(
                {True: "zero", False: "nonzero", None: "unknown"}[wine[name]]
                for name in ("steam", "swap12")
            ),
            flush=True,
        )
        progress.step = "post-state"
        state_refs.main()
        progress.step = "foreground"
        base.owner(session)
        progress.step = "graphics"
        graphics(game)
        progress.step = "snapshot"
        after = seat_identity.snapshot(
            game,
            main[0],
            Path("/proc"),
            base.BIN / "steam",
            Path("/usr/bin/gamescope"),
        )
        progress.step = "identity"
        require(before == after, "seat changed")
        progress.step = "helper"
        base.verify_helper(helper, main, group)
        adapter = reported(text, progress)
        detail("agreement", adapter)
        validation = "failed"
        receipts(HOME / "compat/pfx/drive_c", adapter, progress)
        validation = "passed"
        print("SWAP_ADAPTER", adapter, flush=True)
        progress.step = "invocation-timeout" if expired else "acceptance"
        require(not expired and accepted(app_rc, result, wine), "application evidence")
        progress.step = "passed"
        observer = 0
        if "wsi-boundary" in text:
            route, rejection, insertion = wsi.diagnose(HOME, lines)
            detail("wsi", f"{route} {rejection}" if rejection else route)
            if insertion:
                detail("wsi-insert", insertion)
    except (Exception, SystemExit) as exc:  # noqa: BLE001 - report only class and line before cleanup
        assert exc.__traceback__ is not None
        log("observer-failure", type(exc).__name__, exc.__traceback__.tb_lineno)
    finally:
        detail("primary", progress.step)
        detail("validation", validation)
        try:
            vr = unit("steamvr")
            state = vr["ActiveState"]
            print(
                "SWAP_DETAIL steamvr",
                state if state in ("active", "failed", "inactive") else "unknown",
                flush=True,
            )
            log(
                "steamvr",
                vr["ActiveState"],
                vr["Result"],
                vr["ExecMainStatus"],
                vr["NRestarts"],
            )
        except Exception:  # noqa: BLE001 - still attempt service shutdown
            observer = 1
            detail("vrquery", "failed")
        else:
            detail("vrquery", "passed")
        try:
            stop(group, helper)
        except Exception as exc:  # noqa: BLE001 - preserve primary status and redact details
            log("stop-failure", type(exc).__name__)
            observer = 1
            print("SWAP_DETAIL stop unverified", flush=True)
        else:
            print("SWAP_DETAIL stop passed", flush=True)
    log("application-status", app_rc, "observer-status", observer)
    return seat_identity.observation_status(app_rc, observer)


GUEST_MARKER = Path("/run/frico-proton-guest")


if __name__ == "__main__":
    require(
        os.getuid() == 0
        and "frico.swap=once" in Path("/proc/cmdline").read_text().split()
        and b"linux,dummy-virt"
        in Path("/proc/device-tree/compatible").read_bytes().split(b"\0"),
        "guest only",
    )
    sys.exit(run())
