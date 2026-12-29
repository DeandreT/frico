# SPDX-License-Identifier: MIT
"""Guest-only checkpoint on newly generated installed state."""

import os
from pathlib import Path
import subprocess
import sys

from state_refs import binds


def check(ok: bool, reason: str) -> None:
    if not ok:
        raise RuntimeError(reason)


def mounted() -> None:
    home = Path("/home")
    info = Path("/proc/self/mountinfo").read_text()
    check(home.samefile("/run/frico-home") and binds(info, home.stat().st_dev), "home")
    mounts = [line.split() for line in info.splitlines()]
    (root,) = [m for m in mounts if m[4] == "/"]
    check(
        root[root.index("-") + 1] == "overlay"
        and "rw" in root[5].split(",")
        and Path("/var/lib").stat().st_dev == Path("/").stat().st_dev,
        "persistent overlay",
    )


def witness(path: Path, data: bytes, uid: int, seed: bool) -> None:
    if seed:
        with path.open("xb") as f:
            os.fchown(f.fileno(), uid, uid)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        directory = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    st = path.lstat()
    check((st.st_uid, st.st_gid) == (uid, uid) and path.read_bytes() == data, "witness")


def main() -> None:
    phase, token = sys.argv[1:]
    check(phase in ("seed", "readback"), "phase")
    seed = phase == "seed"
    mounted()
    witness(Path("/home/frico-recovery"), f"home:{token}".encode(), 1000, seed)
    witness(Path("/var/lib/frico-recovery"), f"var:{token}".encode(), 0, seed)
    mounted()
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    print(f"FRICO_MOUNTED {phase} {boot} {token}", flush=True)
    if not seed:
        # Exercise the real user manager without requiring a display or login.
        subprocess.run(["systemctl", "start", "user@1000.service"], check=True)
        uid = subprocess.check_output(
            [
                "setpriv",
                "--reuid=1000",
                "--regid=1000",
                "--clear-groups",
                "env",
                "XDG_RUNTIME_DIR=/run/user/1000",
                "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus",
                "systemd-run",
                "--user",
                "--quiet",
                "--pipe",
                "--wait",
                "/usr/bin/id",
                "-u",
            ],
            timeout=60,
        )
        check(uid == b"1000\n", "user service")
        print("FRICO_USER_SERVICE_OK", flush=True)
    else:
        # Hold both mounts. The host terminates this QEMU process at the marker.
        import signal

        signal.pause()
        raise RuntimeError("unexpected resume")


if __name__ == "__main__":
    main()
