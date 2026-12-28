# SPDX-License-Identifier: MIT
"""Read-only readiness snapshot for the installed guest's system observer."""
import os
from pathlib import Path
import sys


def snapshot(gamescope: int, steam: int, proc: Path, client: Path, compositor: Path) -> str:
    def identity(pid: int, executable: Path, name: str) -> str:
        process = proc / str(pid)
        if pid <= 1 or not (process / "exe").samefile(executable):
            raise ValueError(f"{name}: unexpected MainPID executable")
        # The command name can contain spaces or parentheses.
        start = int((process / "stat").read_text().rsplit(")", 1)[1].split()[19])
        return f"{name}={pid}:{start}"

    uid = client.stat().st_uid
    game = identity(gamescope, compositor, "gamescope")
    native = identity(steam, client, "steam")
    servers = []
    helper = False
    for path in proc.glob("[0-9]*/comm"):
        try:
            name = path.read_bytes().strip()
            if name not in (b"Xwayland", b"steamwebhelper") or path.parent.stat().st_uid != uid:
                continue
            if name == b"Xwayland":
                servers.append(int(path.parent.name))
            elif (path.parent / "exe").samefile(client.with_name("steamwebhelper")):
                helper = True
        except (FileNotFoundError, ProcessLookupError):
            continue
    if len(servers) != 2:
        raise ValueError(f"Xwayland count={len(servers)}")
    if not helper:
        raise ValueError("native web helper missing")
    return f"{game} {native} Xwayland={sorted(servers)}"


if __name__ == "__main__":
    if os.getuid() or b"linux,dummy-virt" not in Path(
        "/sys/firmware/devicetree/base/compatible"
    ).read_bytes().split(b"\0"):
        raise SystemExit("guest system observer required")
    try:
        print(snapshot(int(sys.argv[1]), int(sys.argv[2]), Path("/proc"),
                       Path("/home/steamos/.local/share/Steam/steamrtarm64/steam"),
                       Path("/usr/bin/gamescope")))
    except (OSError, ValueError) as exc:
        raise SystemExit(f"seat identity unavailable: {exc}") from exc
