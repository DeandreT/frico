# SPDX-License-Identifier: MIT
"""Offline target selection and passive guest-only descriptor observations."""

import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

RELEASE = "6.12.117+deb13-arm64"
DEB = "73805585385c78e048e63fdfba66da36bab724c2cdebd96a3055a8a4f1ae287a"
FRAME = "6ca72688f631c21f63b39cb554416575a873001228cf30cb13ece5c181e34cd3"
ELF = "45a4057095103258d0e673f1c7297265d323c8d102bddbe4ccca53e792ad2e87"
ARGS = ("/usr/bin/gamescope", "--backend", "drm", "--steam", "--xwayland-count", "2")


def require(ok: bool) -> None:
    if not ok:
        raise ValueError("volume route prerequisite missing")


def verified(data: bytes, digest: str) -> bytes:
    require(hashlib.sha256(data).hexdigest() == digest)
    return data


def extract(package: bytes, member: str) -> bytes:
    return subprocess.run(
        ["bsdtar", "-xOf", "-", member], input=package, capture_output=True, check=True
    ).stdout


def target(deb: bytes, frame: bytes) -> None:
    archive = extract(verified(deb, DEB), "data.tar.xz")
    config = extract(archive, f"./boot/config-{RELEASE}").splitlines()
    for flag in (
        b"VIRTIO_PCI=y",
        b"DRM_VIRTIO_GPU=m",
        b"DRM_VIRTIO_GPU_KMS=y",
        b"UDMABUF=y",
        b"INPUT_EVDEV=m",
        b"INPUT_UINPUT=m",
        b"NET_SCH_TEQL=m",
    ):
        require(b"CONFIG_" + flag in config)
    modules = f"./usr/lib/modules/{RELEASE}/kernel/drivers"
    for module in ("gpu/drm/virtio/virtio-gpu", "input/evdev", "input/misc/uinput"):
        require(bool(extract(archive, f"{modules}/{module}.ko.xz")))
    binary = verified(extract(verified(frame, FRAME), "usr/bin/gamescope"), ELF)
    require(binary[:6] == b"\x7fELF\x02\x01" and binary[18:20] == b"\xb7\0")
    for symbol in (
        b"drmModeAtomicCommit",
        b"libseat_open_device",
        b"libinput_udev_assign_seat",
    ):
        require(symbol + b"\0" in binary)


def device(path: Path) -> int:
    info = path.stat()
    require(stat.S_ISCHR(info.st_mode))
    return info.st_rdev


def check_holders(card: int, up: int, down: int, held: list[int]) -> None:
    require(len({card, up, down}) == 3)
    require(held.count(card) >= 1 and held.count(up) == held.count(down) == 1)


def check_gpu(card: Path) -> None:
    # virtgpu allocates the DRM device on the virtio function's PCI parent.
    pci = (card / "device").resolve(strict=True)
    require((pci / "driver").resolve(strict=True).name == "virtio-pci")
    functions = [p for p in pci.iterdir() if re.fullmatch(r"virtio\d+", p.name)]
    require(len(functions) == 1)
    require((functions[0] / "driver").resolve(strict=True).name == "virtio_gpu")
    require((functions[0] / "device").read_text().strip() == "0x0010")


def snapshot(pid: int, start: int, up: str, down: str) -> tuple[int, int, int]:
    """Inside the isolated guest only. Supervisor supplies start ticks and UI_GET_SYSNAMEs."""
    require(os.getuid() == os.geteuid() == 1000 and pid > 1 and start > 0)
    require(
        Path("/sys/firmware/devicetree/base/compatible").read_bytes()
        == b"linux,dummy-virt\0"
    )
    require(os.uname().release == RELEASE and os.uname().machine == "aarch64")
    require(set(os.listdir("/sys/class/net")) == {"lo"})
    proc = Path("/proc") / str(pid)

    def identity() -> None:
        require(proc.stat().st_uid == 1000)
        require(
            int((proc / "stat").read_bytes().rsplit(b") ", 1)[1].split()[19]) == start
        )
        require(
            (proc / "cmdline").read_bytes()
            == b"\0".join(os.fsencode(s) for s in ARGS) + b"\0"
        )
        require((proc / "exe").samefile(Path(ARGS[0])))
        verified((proc / "exe").read_bytes(), ELF)

    identity()
    cards = [
        p for p in Path("/sys/class/drm").iterdir() if re.fullmatch(r"card\d+", p.name)
    ]
    require(len(cards) == 1)
    card = cards[0]
    check_gpu(card)
    require(up != down and all(re.fullmatch(r"input\d+", n) for n in (up, down)))
    events = list(Path("/sys/class/input").glob("event*"))
    require(len(events) == 2)
    keys = {(e / "device").resolve(strict=True).name: e for e in events}
    require(set(keys) == {up, down})
    nodes = (card, keys[up], keys[down])
    ids = []
    for node in nodes:
        dev = device(Path("/dev/dri" if node == card else "/dev/input") / node.name)
        require(
            (node / "dev").read_text().strip() == f"{os.major(dev)}:{os.minor(dev)}"
        )
        ids.append(dev)
    held = []
    for fd in (proc / "fd").iterdir():
        info = fd.stat()
        if stat.S_ISCHR(info.st_mode) and info.st_rdev in ids:
            flags = (
                (proc / "fdinfo" / fd.name).read_text().split("flags:", 1)[1].split()[0]
            )
            mode = int(flags, 8)
            require(not mode & os.O_PATH and mode & os.O_ACCMODE != os.O_WRONLY)
            held.append(info.st_rdev)
    check_holders(*ids, held)
    identity()
    return ids[0], ids[1], ids[2]


if __name__ == "__main__":
    try:
        require(len(sys.argv) == 3)
        target(*(Path(p).read_bytes() for p in sys.argv[1:]))
    except (OSError, ValueError, subprocess.CalledProcessError):
        sys.exit("VOLUME target=incomplete")
    print("VOLUME target=verified runtime=unmeasured")
