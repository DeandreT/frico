# SPDX-License-Identifier: MIT
"""Fixed QEMU command for the composed boot and its opt-in graphics mode."""

import json
from pathlib import Path
import stat

from .curated_boot_fixture import FixtureError
from .guest_compose import qemu_command

KERNEL_CMDLINE = "console=ttyAMA0,115200 rdinit=/init panic=-1 loglevel=4"
QEMU_BIN = Path("/usr/bin/qemu-system-aarch64")


def _check_qemu_binary(qemu_bin: Path) -> str:
    try:
        st = qemu_bin.lstat()
    except OSError:
        raise FixtureError("fixture_tool_failed") from None
    if (
        not stat.S_ISREG(st.st_mode)
        or st.st_uid != 0
        or st.st_mode & 0o6022
        or not st.st_mode & 0o111
    ):
        raise FixtureError("fixture_invalid")
    return str(qemu_bin)


def build_curated_boot_qemu_command(
    *,
    kernel_image: Path,
    initramfs: Path,
    volume_fd: int,
    qemu_bin: Path = QEMU_BIN,
    user_graphics: bool = False,
    user_xr: bool = False,
) -> list[str]:
    """Build the fixed ARM64 virt command with one read-only NVMe and no NIC."""
    if (
        type(volume_fd) is not int
        or volume_fd < 3
        or type(user_graphics) is not bool
        or type(user_xr) is not bool
        or (user_xr and not user_graphics)
    ):
        raise FixtureError("fixture_invalid")
    qemu_path = _check_qemu_binary(qemu_bin)
    raw_command = qemu_command(qemu_path, kernel_image, initramfs, volume_fd)
    if not isinstance(raw_command, list) or not all(
        isinstance(arg, str) for arg in raw_command
    ):
        raise FixtureError("fixture_invalid")
    command: list[str] = [str(arg) for arg in raw_command]
    command[1:1] = ["-accel", "tcg,thread=single"]
    if (
        command[command.index("-machine") + 1] != "virt,gic-version=3"
        or command.count("-m") != 1
        or command[command.index("-m") + 1] != "768M"
        or "-nodefaults" not in command
        or "-no-reboot" not in command
        or command[command.index("-nic") + 1] != "none"
        or command[command.index("-append") + 1] != KERNEL_CMDLINE
        or command.count("-blockdev") != 2
        or command.count("-add-fd") != 1
        or command[command.index("-add-fd") + 1] != f"fd={volume_fd},set=1"
    ):
        raise FixtureError("fixture_invalid")
    if user_xr:
        command[command.index("-m") + 1] = "2816M"
    elif user_graphics:
        command[command.index("-m") + 1] = "2304M"
    blockdevs = [
        json.loads(command[i + 1])
        for i, arg in enumerate(command)
        if arg == "-blockdev"
    ]
    if (
        len(blockdevs) != 2
        or blockdevs[0].get("driver") != "file"
        or blockdevs[0].get("filename") != "/dev/fdset/1"
        or blockdevs[0].get("read-only") is not True
        or blockdevs[1].get("driver") != "raw"
        or blockdevs[1].get("read-only") is not True
    ):
        raise FixtureError("fixture_invalid")
    return command
