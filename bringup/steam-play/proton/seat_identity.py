# SPDX-License-Identifier: MIT
"""Read-only readiness snapshot for the installed guest's system observer."""

import os
from pathlib import Path
import sys
import time


def observation_status(application: int | None, observer: int) -> int:
    """Called by the system observer after its independent shutdown checks."""
    result = (1 if application is None else application) or observer
    print(
        round(time.monotonic(), 3),
        "APP_EXIT",
        application,
        "OBSERVER_EXIT",
        observer,
        "OBSERVE_RC",
        result,
        flush=True,
    )
    return result


def snapshot(
    gamescope: int,
    steam: int,
    proc: Path,
    client: Path,
    compositor: Path,
    uid: int = 1000,
) -> str:
    errors = []

    def identity(pid: int, executable: Path, name: str) -> str:
        process = proc / str(pid)
        try:
            actual = process / "exe"
            owner = process.stat().st_uid
            # The command name can contain spaces or parentheses.
            start = int((process / "stat").read_text().rsplit(")", 1)[1].split()[19])
            print(name, pid, start, owner, actual.readlink(), file=sys.stderr)
            if owner != uid:
                errors.append(f"{name}: UID={owner}")
            if pid <= 1 or not actual.samefile(executable):
                errors.append(f"{name}: unexpected MainPID executable")
            return f"{name}={pid}:{start}"
        except (OSError, ValueError, IndexError) as exc:
            errors.append(f"{name}: {exc}")
            return ""

    game = identity(gamescope, compositor, "gamescope")
    native = identity(steam, client, "steam")
    servers = []
    helper = False
    for exe in proc.glob("[0-9]*/exe"):
        try:
            if exe.parent.stat().st_uid != uid:
                continue
            name = exe.readlink().name
            if name == "Xwayland":
                servers.append(int(exe.parent.name))
            elif name == "steamwebhelper":
                args = (exe.parent / "cmdline").read_bytes().split(b"\0")
                if f"-steampid={steam}".encode() in args:
                    print(
                        "linked helper",
                        exe.parent.name,
                        exe.readlink(),
                        file=sys.stderr,
                    )
                    helper |= exe.samefile(client.with_name("steamwebhelper"))
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue
    print(
        "Xwayland", sorted(servers), "linked helper verified", helper, file=sys.stderr
    )
    if len(servers) != 2:
        errors.append(f"Xwayland count={len(servers)}")
    if not helper:
        errors.append("native web helper missing or unverified")
    if errors:
        raise ValueError("; ".join(errors))
    return f"{game} {native} Xwayland={sorted(servers)}"


if __name__ == "__main__":
    if os.getuid() or b"linux,dummy-virt" not in Path(
        "/sys/firmware/devicetree/base/compatible"
    ).read_bytes().split(b"\0"):
        raise SystemExit("guest system observer required")
    try:
        print(
            snapshot(
                int(sys.argv[1]),
                int(sys.argv[2]),
                Path("/proc"),
                Path("/home/steamos/.local/share/Steam/steamrtarm64/steam"),
                Path("/usr/bin/gamescope"),
            )
        )
    except (OSError, ValueError) as exc:
        raise SystemExit(f"seat identity unavailable: {exc}") from exc
