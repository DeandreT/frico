# SPDX-License-Identifier: MIT
"""Direct SteamRT4 shell probe on the disposable installed seat."""

import ctypes
import os
from pathlib import Path
import resource
import subprocess as sp
import time

from seat_exit37 import run_probe
import seat_xlib_guest as seat
from seat_xlib_guest import ENV, PROVIDER, RT, WORK, check, stage


def environment() -> dict[str, str]:
    return dict(
        ENV,
        STEAM_COMPAT_MACHINE_ARCHITECTURE="aarch64-linux-gnu",
        STEAM_COMPAT_EMULATOR=str(WORK / "local-fex/emulator.json"),
        STEAM_COMPAT_GRAPHICS_PROVIDER=PROVIDER + "/graphics_provider.json",
    )


def provider(env: dict[str, str]) -> bool:
    with (WORK / "provider.log").open("xb") as log:
        result = sp.run(
            ["/usr/bin/FEX", "/usr/bin/bash", "-c", 'echo PROVIDER="$HOSTTYPE"'],
            cwd=RT,
            env=dict(env, FEX_ROOTFS=PROVIDER),
            user=1000,
            group=1000,
            extra_groups=[],
            stdout=sp.PIPE,
            stderr=log,
            timeout=120,
            check=False,
        )
    marker = result.stdout.splitlines() == [b"PROVIDER=x86_64"]
    stage(f"outer provider marker={marker} status={result.returncode}")
    return marker and result.returncode == 0


def compare(server: sp.Popen[bytes], env: dict[str, str]) -> bool:
    check(server.poll() is None, "early server return")
    stage(f"server active pid={server.pid}")
    ok = provider(env)
    alive = server.poll() is None
    stage(f"same server after provider={alive}")
    if not ok or not alive:
        return False
    try:
        matched = run_probe(env, direct=True)
    finally:
        alive = server.poll() is None
        stage(f"same server after entry={alive}")
    return matched and alive


def passive(server: sp.Popen[bytes]) -> bool:
    try:
        result = server.wait(timeout=500)
    except sp.TimeoutExpired:
        stage("server still live at passive deadline")
        return False
    stage(f"server return {result}")
    end = time.monotonic() + 60
    while time.monotonic() < end:
        try:
            child, status = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            stage("descendants drained")
            return result == 0
        if child:
            print("adopted", child, os.waitstatus_to_exitcode(status))
        time.sleep(0.2)
    stage("passive descendant deadline")
    return False


def main() -> None:
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    check(
        "direct935=1" in Path("/proc/cmdline").read_text().split(),
        "expected direct seat",
    )
    identity = seat.ready(graphical_client=False, direct=True)
    Path("/proc/sys/kernel/core_pattern").write_text("core")
    handlers = Path("/proc/sys/fs/binfmt_misc")
    check(
        not handlers.is_dir()
        or not any(p.name not in ("register", "status") for p in handlers.iterdir()),
        "binfmt handler",
    )
    check(
        sp.run(
            ["pgrep", "-x", "FEX|FEXServer|FEXInterpreter"],
            stdout=sp.DEVNULL,
            timeout=8,
            check=False,
        ).returncode
        == 1,
        "pre-existing FEX",
    )
    check(ctypes.CDLL(None).prctl(36, 1, 0, 0, 0) == 0, "subreaper")
    env = environment()
    with (WORK / "server.log").open("xb") as log:
        server = sp.Popen(
            ["/usr/bin/FEXServer", "--foreground", "--persistent", "420"],
            cwd=RT,
            stdout=log,
            stderr=sp.STDOUT,
            user=1000,
            group=1000,
            extra_groups=[],
            env=dict(env, FEX_ROOTFS=PROVIDER),
        )
        try:
            time.sleep(2)
            matched = compare(server, env)
            stage(f"direct probe qualified={matched}")
        finally:
            drained = passive(server)
            stage(f"passive shutdown={drained}")
            seat.seat(identity)
            seat.screens()
            stage("final seat verified")
        check(matched and drained, "incomplete direct comparison")


if __name__ == "__main__":
    main()
