# SPDX-License-Identifier: MIT
"""Observe references from the reduced guest, closing every fd before reboot."""

import fcntl
import os
from pathlib import Path
import struct


def binds(info: str, device: int) -> bool:
    number = f"{os.major(device)}:{os.minor(device)}"
    mounts = [line.split() for line in info.splitlines()]
    homes = [m for m in mounts if m[4] in ("/home", "/run/frico-home")]
    return (
        len(homes) == 2
        and len({m[0] for m in homes}) == len({m[4] for m in homes}) == 2
        and all(
            m[2] == number
            and m[3] == "/home"
            and "rw" in m[5].split(",")
            and m[m.index("-") + 1] == "ext4"
            for m in homes
        )
    )


def backing(status: bytes, device: int) -> bool:
    # linux/loop.h: lo_device, lo_inode, lo_offset and lo_flags.
    dev, inode, _, offset, _, _, _, _, flags = struct.unpack_from("=5Q4I", status)
    return dev == device and inode > 0 and offset == 0 and bool(flags & 1)


def main() -> None:
    home = Path("/home")
    device = home.stat().st_dev
    if (
        device != Path("/dev/nvme0n1p1").stat().st_rdev
        or not home.samefile("/run/frico-home")
        or not binds(Path("/proc/self/mountinfo").read_text(), device)
    ):
        raise SystemExit("state binds")
    print("FRICO_STATE_BINDS")
    loops = []
    for link in Path("/sys/block").glob("loop*/loop/backing_file"):
        if Path(link.read_text().strip()).name == "frame.btrfs":
            with (Path("/dev") / link.parents[1].name).open("rb") as loop:
                loops.append(backing(fcntl.ioctl(loop, 0x4C05, bytes(232)), device))
    if loops != [True]:
        raise SystemExit("state loop")
    print("FRICO_STATE_LOOP")


if __name__ == "__main__":
    main()
