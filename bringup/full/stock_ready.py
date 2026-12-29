# SPDX-License-Identifier: MIT
"""User-side PCO4FED7 readiness. Never map or write the group-writable feed."""

import grp
import os
from pathlib import Path
import stat
import struct
import sys
import time

# overpressure/packages a7886717, pico4_slam_feed.h (BSL-1.0).
FEED = Path("/dev/shm/pico4-slam")
SIZE = 11_883_208
HEADER = struct.Struct("<8sI28xQ")
PACING = {
    "XRT_COMPOSITOR_SCALE_PERCENTAGE": "100",
    "PICO4_FRAMES_AHEAD": "1",
    "PICO4_VSYNC_LEAD_US": "5000",
    "PICO4_LAZY_DEPTH_CLEAR": "1",
    "SDL_VIDEO_ALLOW_SCREENSAVER": "1",
}
STOCK = {"PICO4_SLAM": "1", "PICO4_SLAM_BACKEND": "stock", "PICO4_SLAM_CAMS": "0,1,2,3"}
REMOVE = ("VIT_SYSTEM_LIBRARY_PATH", "PICO4_SLAM_VIO_CONFIG")


def sample(path: Path, uid: int, gid: int, device: int) -> tuple[int, int] | None:
    def valid(info: os.stat_result) -> bool:
        return (
            info.st_mode == stat.S_IFREG | 0o660
            and info.st_uid == uid
            and info.st_gid == gid
            and info.st_dev == device
            and info.st_nlink == 1
            and info.st_size == SIZE
        )

    before = path.lstat()
    if not valid(before):
        return None
    # Exercise the same ordinary access the driver needs, without creating a file.
    fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY)
    try:
        opened = os.fstat(fd)
        if not valid(opened) or not os.path.samestat(before, opened):
            return None
        data = os.pread(fd, HEADER.size, 0)
        after = path.lstat()
        if (
            not valid(after)
            or not os.path.samestat(opened, after)
            or len(data) != HEADER.size
        ):
            return None
        magic, version, beat = HEADER.unpack(data)
        if (
            magic == b"PCO4FED7"
            and version == 1
            and beat > 0
            and 0 <= time.monotonic_ns() - beat < 1_000_000_000
        ):
            return opened.st_ino, int(beat)
        return None
    finally:
        os.close(fd)


def wait(path: Path, uid: int, gid: int, device: int) -> bool:
    deadline = time.monotonic() + 35
    previous = None
    while time.monotonic() < deadline:
        try:
            current = sample(path, uid, gid, device)
        except OSError:
            current = None
        if (
            current
            and previous
            and current[0] == previous[0]
            and current[1] > previous[1]
        ):
            return True
        previous = current
        time.sleep(0.1)
    return False


def environment() -> bool:
    return all(os.environ.get(k) == v for k, v in (PACING | STOCK).items()) and all(
        key not in os.environ for key in REMOVE
    )


def main() -> bool:
    if os.geteuid() != 1000:
        return False
    try:
        device = FEED.parent.stat().st_dev
        number = f"{os.major(device)}:{os.minor(device)}"
        with Path("/proc/self/mountinfo").open("rb") as mounts:
            if not any(
                line.split()[2:5] == [number.encode(), b"/", b"/dev/shm"]
                and b" - tmpfs " in line
                for line in mounts
            ):
                return False
        gid = grp.getgrnam("video").gr_gid
        if sys.argv[1:] == ["--environment"]:
            # Recheck in SteamVR's actual namespace after all its other jobs.
            return environment() and sample(FEED, 0, gid, device) is not None
        return wait(FEED, 0, gid, device)
    except (OSError, KeyError):
        return False


if __name__ == "__main__":
    sys.exit(0 if main() else 1)
