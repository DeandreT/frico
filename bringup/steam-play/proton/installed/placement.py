# SPDX-License-Identifier: MIT
"""Same-ext4 handoff before user sessions. No unpacking or client priming here."""

import ctypes
import hashlib
import os
from pathlib import Path
import stat
import sys

RUNTIME = "SteamLinuxRuntime_4-arm64"
TOOL = "UMU-Proton-11.0-2e-aarch64"
SCRIPTS = ("seat_swap.sh", "seat_swap.py", "seat_pixels.py", "d3d12.py")
ROOTS = (RUNTIME, TOOL, "sw", "swap12.exe", *SCRIPTS)
COUNT = 16656


def require(value: object, stage: str) -> None:
    if not value:
        raise ValueError(stage)


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def inventory(root: Path, roots: tuple[str, ...] = ROOTS) -> dict[str, tuple[int, str]]:
    # Include link targets and modes; never traverse a release symlink.
    entries: dict[str, tuple[int, str]] = {}

    def visit(path: Path) -> None:
        mode = path.lstat().st_mode
        if stat.S_ISDIR(mode):
            for child in path.iterdir():
                visit(child)
            content = ""
        elif stat.S_ISLNK(mode):
            content = os.readlink(path)
        else:
            require(stat.S_ISREG(mode), "special file")
            content = digest(path)
        entries[str(path.relative_to(root))] = (mode, content)

    for name in roots:
        visit(root / name)
    return entries


def fingerprint(entries: dict[str, tuple[int, str]]) -> str:
    return hashlib.sha256(repr(sorted(entries.items())).encode()).hexdigest()


def place(src: Path, home: Path, expected: str, roots: tuple[str, ...] = ROOTS) -> None:
    require(src.stat().st_dev == home.stat().st_dev, "different filesystem")
    require({p.name for p in src.iterdir()} == set(roots), "payload roots")
    for name in (
        *roots,
        "compat",
        ".steam",
        ".local/share/Steam",
        ".swap730",
        ".app-start",
        ".runtime-exit",
        ".inner-ok",
        "readback.log",
    ):
        require(not os.path.lexists(home / name), "placement collision")
    rename = ctypes.CDLL(None, use_errno=True).renameat2
    for name in roots:
        # RENAME_NOREPLACE also closes the race after the batch preflight.
        if rename(-100, bytes(src / name), -100, bytes(home / name), 1):
            raise OSError(ctypes.get_errno(), "no-replace placement")
    require(fingerprint(inventory(home, roots)) == expected, "placement readback")


def guest() -> None:
    require(
        os.getuid() == 1000
        and "frico.swap=once" in Path("/proc/cmdline").read_text().split()
        and b"linux,dummy-virt"
        in Path("/proc/device-tree/compatible").read_bytes().split(b"\0"),
        "disposable user only",
    )
    home = Path("/home/steamos")
    require(
        home.is_dir()
        and not home.is_symlink()
        and home.stat().st_uid == 1000
        and Path("/home").samefile("/run/frico-home")
        and home.stat().st_dev == Path("/dev/nvme0n1p1").stat().st_rdev,
        "state home",
    )
    place(
        Path("/home/.swap-payload"),
        home,
        Path("/usr/libexec/swap.inventory").read_text().strip(),
    )
    for relative in (
        RUNTIME + "/pressure-vessel/bin/pv-verify",
        RUNTIME + "/_v2-entry-point",
        TOOL + "/proton",
    ):
        require(os.access(home / relative, os.X_OK), "executable")
    (home / RUNTIME / "var").mkdir(exist_ok=True)
    require(os.access(home / RUNTIME / "var", os.W_OK), "runtime var")
    (home / ".swap730").touch(exist_ok=False)


if __name__ == "__main__":
    try:
        guest()
    except Exception as exc:  # noqa: BLE001 - expose only the failure class
        sys.exit("placement failed: " + type(exc).__name__)
