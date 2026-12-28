#!/usr/bin/python3 -IB
# SPDX-License-Identifier: MIT
"""User-only admission and restartable repair for Frame's unpacked client."""

from collections.abc import Generator
from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import stat
import subprocess
import sys

ARCHIVE = Path("/usr/lib/steam/steam.tar.zst")
DIRS = Path(__file__).with_suffix(".dirs")
SELECT = "/usr/share/deckard/select_steam.sh"
RUN = Path("/usr/share/deckard/RUNSTEAM.sh")
VR = "/usr/bin/steamvr"


def directory(path: Path) -> None:
    path.mkdir(mode=0o700, exist_ok=True)
    if not stat.S_ISDIR(path.lstat().st_mode):
        raise ValueError(f"unsafe directory: {path.name}")


@contextmanager
def opened(path: Path, lock: bool = False) -> Generator[int, None, None]:
    fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if lock:
            fcntl.flock(fd, fcntl.LOCK_EX)
        yield fd
    finally:
        os.close(fd)


def marker(path: Path) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("invalid repair marker")
        os.fsync(fd)
    finally:
        os.close(fd)
    with opened(path.parent) as parent:
        os.fsync(parent)


def birth(proc: Path) -> str:
    return (proc / "stat").read_bytes().rsplit(b") ", 1)[1].split()[19].decode()


def active(runtime: Path) -> bool:
    # Registration covers the selector/shell -> client exec interval too.
    for entry in runtime.glob("pid-*"):
        _, pid, started = entry.name.split("-")
        try:
            if birth(Path("/proc") / pid) == started:
                return True
        except (FileNotFoundError, ProcessLookupError):
            pass
        entry.unlink()
    # Also catch an already-running or re-execed native client.
    for proc in Path("/proc").glob("[0-9]*"):
        try:
            if (
                proc.stat().st_uid == os.getuid()
                and (proc / "comm").read_bytes() == b"steam\n"
            ):
                return True
        except (FileNotFoundError, ProcessLookupError):
            continue
    return False


def replay(root: Path, gate: int) -> None:
    sentinel = root / ".install-complete"
    sentinel.unlink(missing_ok=True)
    with opened(root) as fd:
        os.fsync(fd)
    for name in DIRS.read_text().splitlines():
        if (root / name).is_symlink():
            raise ValueError("archive directory redirected")
    print("Frico: unpacking Steam repair", flush=True)
    # If prepare alone is killed, keep writers serialized until tar exits.
    subprocess.run(
        ["/usr/bin/tar", "xf", ARCHIVE, "--no-overwrite-dir", "-C", root],
        check=True,
        env={"PATH": "/usr/bin"},
        pass_fds=(gate,),
    )
    for name in ("steamrtarm64/steam", "steamrtarm64/steamwebhelper", "RUNSTEAM.sh"):
        path = root / name
        if not stat.S_ISREG(path.lstat().st_mode) or not os.access(path, os.X_OK):
            raise ValueError(f"invalid bootstrap: {name}")
    status = subprocess.run([VR, "is-sideloaded"], check=False).returncode
    if status == 1:
        subprocess.run([VR, "setpathdefault"], check=True)
    elif status != 0:
        raise ValueError("cannot determine SteamVR selection")


class Installation:
    def __init__(self, home: Path, runtime: Path) -> None:
        self.home = home
        self.share = home / ".local/share"
        self.state = self.share / ".frico-steam-repair"
        self.runtime = runtime / "frico-steam-repair"
        self.root = self.share / "Steam"
        self.pending = self.state / "pending"
        self.sentinel = self.root / ".install-complete"
        self.devkit = home / "devkit-game"
        for path in (home / ".local", self.share, self.state, self.runtime):
            directory(path)

    def request(self) -> None:
        # This short lock never spans extraction or client execution.
        with opened(self.state, lock=True):
            marker(self.pending)
            for path in (self.share, self.home / ".local", self.home):
                with opened(path) as fd:
                    os.fsync(fd)
        print("Frico: Steam repair requested", flush=True)

    def needed(self) -> bool:
        return (
            os.path.lexists(self.pending)
            or self.root.is_symlink()
            or self.sentinel.is_symlink()
            or not self.sentinel.is_file()
        )

    def sideload(self) -> bool:
        if not (self.devkit / "devkit-steam").is_file():
            return False
        selected = subprocess.run(
            [SELECT, "--print"], capture_output=True, text=True, check=False
        )
        return selected.returncode == 0 and selected.stdout.strip() == str(
            self.devkit / "steam"
        )

    def prepare(self) -> None:
        with opened(self.runtime, lock=True) as gate:
            if self.sideload():
                return
            repairing = self.needed()
            if repairing:
                if (self.devkit / "devkit-steam").is_file():
                    raise ValueError("cannot repair with devkit trampoline")
                self.request()
                if active(self.runtime):
                    raise ValueError("Steam still running; repair deferred")
                directory(self.root)
                replay(self.root, gate)
            elif active(self.runtime):
                return
            target = self.root / RUN.name
            if target.is_symlink() or (target.exists() and target.stat().st_nlink != 1):
                raise ValueError("unsafe launcher destination")
            subprocess.run(
                ["/usr/bin/cp", "-u", RUN, self.root], check=True, pass_fds=(gate,)
            )
            if repairing:
                subprocess.run(["/usr/bin/sync", "-f", self.root], check=True)
                marker(self.sentinel)
                with opened(self.state, lock=True) as fd:
                    self.pending.unlink()
                    os.fsync(fd)
                print("Frico: Steam repair complete", flush=True)

    def launch(self, command: list[str], desktop: bool) -> None:
        with opened(self.runtime, lock=True), opened(self.state, lock=True):
            if self.needed() and (desktop or not self.sideload()):
                raise ValueError("Steam repair required before launch")
            pid = os.getpid()
            (self.runtime / f"pid-{pid}-{birth(Path('/proc/self'))}").touch()
            # Python closes both directory descriptors on exec. Neither Steam
            # nor any game it starts can keep a lock alive.
            os.execv(command[0], command)


def main(args: list[str]) -> None:
    if os.getuid() != 1000 or os.geteuid() != 1000:
        raise ValueError("expected steamos")
    install = Installation(Path.home(), Path("/run/user/1000"))
    match args:
        case ["request"]:
            install.request()
        case ["prepare"]:
            install.prepare()
        case ["launch", SELECT_PATH, "RUNSTEAM.sh"] if SELECT_PATH == SELECT:
            install.launch(args[1:], False)
        case ["desktop", _, *_]:
            install.launch(args[1:], True)
        case _:
            raise ValueError("invalid Steam repair command")


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        sys.exit(f"Frico: Steam repair: {error}")
