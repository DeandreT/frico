# SPDX-License-Identifier: MIT
"""Guest-only transfer of published Mesa multi-file entries between fresh homes."""

import hashlib
import os
from pathlib import Path
import re
import shutil
import stat
import sys

PREVIOUS = {"warm": "cold", "once": "cold", "twice": "once"}
CACHE = "mesa_shader_cache"


def drained(proc: Path) -> None:
    # The session subreaper normally waits for ECHILD. Check independently
    # before reading anything, including descendants outside the VR process list.
    if not (proc / "1/status").is_file():
        raise RuntimeError("Missing process inventory")
    for process in proc.iterdir():
        if not process.name.isdecimal():
            continue
        try:
            fields = (process / "status").read_text().splitlines()
        except FileNotFoundError:
            if not process.exists():
                continue
            raise
        (uids,) = (row.split()[1:] for row in fields if row.startswith("Uid:"))
        if len(uids) != 4 or not all(v.isdecimal() for v in uids) or "1000" in uids:
            raise RuntimeError("Session not drained")


def inventory(root: Path) -> dict[Path, bytes]:
    """Ignore the mutable index and incomplete writes; reject links and devices."""
    if not stat.S_ISDIR(root.lstat().st_mode):
        raise ValueError("Invalid cache root")
    result = {}
    for bucket in sorted(root.iterdir()):
        if bucket.name == "index" and stat.S_ISREG(bucket.lstat().st_mode):
            continue
        if not re.fullmatch("[0-9a-f]{2}", bucket.name) or not stat.S_ISDIR(
            bucket.lstat().st_mode
        ):
            raise ValueError("Invalid cache bucket")
        for item in sorted(bucket.iterdir()):
            info = item.lstat()
            if not stat.S_ISREG(info.st_mode):
                raise ValueError("Unsafe cache entry")
            if re.fullmatch(r"[0-9a-f]{62}\.tmp", item.name):
                continue
            if not re.fullmatch("[0-9a-f]{62}", item.name) or not info.st_size:
                raise ValueError("Invalid published entry")
            result[item.relative_to(root)] = hashlib.sha256(item.read_bytes()).digest()
    if not result:
        raise ValueError("No published cache entries")
    return result


def digest(entries: dict[Path, bytes]) -> str:
    return hashlib.sha256(
        b"".join(bytes(path) + value for path, value in entries.items())
    ).hexdigest()


def transfer(run: Path, proc: Path, action: str, arm: str, expected: str) -> None:
    image = run / "frame-transfer"
    live = run / "frame-cache"
    seed = run / "frame-seed" / CACHE
    if arm not in PREVIOUS and arm != "cold":
        raise ValueError("Unknown cache arm")
    if action == "restore":
        live.mkdir()
        if arm == "cold":
            if expected != "-" or any(p.name != "lost+found" for p in image.iterdir()):
                raise ValueError("Expected a fresh image")
        else:
            source = image / PREVIOUS[arm]
            entries = inventory(source)
            if digest(entries) != expected:
                raise ValueError("Wrong predecessor cache")
            for key in entries:
                dest = live / CACHE / key
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source / key, dest)
                (seed / key).parent.mkdir(parents=True, exist_ok=True)
                os.link(dest, seed / key)
            if inventory(live / CACHE) != entries or inventory(seed) != entries:
                raise ValueError("Cache restore mismatch")
            for path in (seed.parent, seed, *seed.iterdir()):
                path.chmod(0o755)
        for path in (live, *live.rglob("*")):
            os.chown(path, 1000, 1000)
        return
    if action != "finish":
        raise ValueError("Unknown transfer action")
    drained(proc)
    if not stat.S_ISDIR(live.lstat().st_mode):
        raise ValueError("Unsafe live cache")
    prior = inventory(seed) if arm != "cold" else {}
    if prior and digest(prior) != expected:
        raise ValueError("Changed seed")
    print("FRAME-CACHE drained", arm)
    if arm in ("cold", "once"):
        entries = inventory(live / CACHE)
        if not prior.items() < entries.items():
            raise ValueError("No verified cumulative fill")
        for key in entries:
            item = live / CACHE / key
            linked = key in prior and item.samefile(seed / key)
            if item.stat().st_nlink != (2 if linked else 1):
                raise ValueError("Unexpected cache hard link")
        stage = image / "pending"
        stage.mkdir()
        for key in entries:
            (stage / key).parent.mkdir(exist_ok=True)
            shutil.copyfile(live / CACHE / key, stage / key)
        if inventory(stage) != entries or inventory(live / CACHE) != entries:
            raise ValueError("Cache publication mismatch")
        drained(proc)
        stage.rename(image / arm)
        print("FRAME-CACHE published", arm, digest(entries))


if __name__ == "__main__":
    if (
        not Path("/run/frico-display-guest").is_file()
        or not Path("/run/frame-transfer").is_mount()
    ):
        raise SystemExit("Expected the private guest transfer mount")
    transfer(Path("/run"), Path("/proc"), sys.argv[1], sys.argv[2], sys.argv[3])
