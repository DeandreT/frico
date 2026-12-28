# SPDX-License-Identifier: MIT
"""Exercise an ordinary fresh 106 GiB state through the isolated wire fixture."""

import argparse
import gzip
import hashlib
from itertools import pairwise
import lzma
import os
from pathlib import Path
import select
import stat
import subprocess
import tempfile
import time
import tty
from unittest.mock import patch
import uuid

from frico_vm.initramfs import CpioEntry, encode_cpio_newc
from installed_guest import USERDATA, prefill, require
import installer
from lun_guest import MIB, VERSION

SIZE = 106 << 30
START = 97 * MIB
CAPACITY = USERDATA[SIZE]
GEOMETRY = f"sda 1 2048 196608 boot\nsda 2 198656 {CAPACITY // 512} userdata\n".encode()


def placement(raw: bytes) -> tuple[int, int, int, int]:
    chunks = (len(raw) - installer.HEADER.size) // 32
    data = [
        i
        for i in range(chunks)
        if raw[installer.HEADER.size + i * 32 : installer.HEADER.size + (i + 1) * 32]
        != bytes(32)
    ]
    require(bool(data) and data[0] == 0, "expected fresh ext4 header")
    gaps = [b - a - 1 for a, b in pairwise(data)]
    longest = max(gaps, default=0)
    return len(data), longest, gaps.count(longest), chunks - data[-1] - 1


def disk_image(disk: Path) -> None:
    with disk.open("xb") as f:
        f.truncate(START + CAPACITY + MIB)
    subprocess.run(
        ["sfdisk", "--no-reread", "--no-tell-kernel", disk],
        input=f"label: gpt\nstart=2048,size=196608,name=boot\nstart=198656,size={CAPACITY // 512},name=userdata\n",
        text=True,
        check=True,
        stdout=subprocess.DEVNULL,
    )
    prefill(disk, 96 * MIB + CAPACITY)


def guards(disk: Path) -> bytes:
    with disk.open("rb") as f:
        digest = hashlib.sha256(f.read(START))
        f.seek(START + SIZE)
        tail = f.read(CAPACITY - SIZE)
        require(len(tail) == CAPACITY - SIZE and 0 not in tail, "invalid userdata tail")
        digest.update(tail)
        digest.update(f.read())
        return digest.digest()


def archive(kernel: Path, init: Path, raw: bytes, key: bytes) -> bytes:
    files = [CpioEntry(name, stat.S_IFDIR | 0o755) for name in ("dev", "sys", "proc")]
    files.extend(
        [
            CpioEntry("dev/console", stat.S_IFCHR | 0o600, b"", 5, 1),
            CpioEntry(
                "busybox",
                stat.S_IFREG | 0o755,
                (kernel / "usr/bin/busybox").read_bytes(),
            ),
            CpioEntry("receiver", stat.S_IFREG | 0o755, init.read_bytes()),
            CpioEntry("bulk-wire", stat.S_IFREG | 0o400, b""),
            CpioEntry("install.plan", stat.S_IFREG | 0o400, raw),
            CpioEntry("install.key", stat.S_IFREG | 0o400, key),
        ]
    )
    script = ["#!/busybox sh", "set -eu"]
    for name in ("nvme-auth", "nvme-core", "nvme"):
        (module,) = (kernel / "usr/lib/modules" / VERSION).rglob(name + ".ko.xz")
        files.append(
            CpioEntry(
                name + ".ko", stat.S_IFREG | 0o400, lzma.decompress(module.read_bytes())
            )
        )
        script.append(f"/busybox insmod /{name}.ko")
    script.append("exec /receiver\n")
    files.append(CpioEntry("init", stat.S_IFREG | 0o755, "\n".join(script).encode()))
    return gzip.compress(encode_cpio_newc(files), compresslevel=1, mtime=0)


class Waits:
    """Time the feeder's real select calls without altering readiness or limits."""

    def __init__(self) -> None:
        self.longest = 0.0
        self.receipt = 0.0
        self.started = time.monotonic()

    def select(
        self, reads: list[int], writes: list[int], errors: list[int], timeout: int
    ) -> tuple[list[int], list[int], list[int]]:
        start = time.monotonic()
        if timeout == 7200 and not self.receipt:
            print(
                f"Feeder reached receipt after {start - self.started:.3f}s", flush=True
            )
        ready = select.select(reads, writes, errors, timeout)
        elapsed = time.monotonic() - start
        if writes:
            self.longest = max(self.longest, elapsed)
        elif timeout == 7200:
            self.receipt += elapsed
        return ready


def exchange(work: Path, kernel: Path, image: Path) -> None:
    command = [
        "qemu-system-aarch64",
        "-no-user-config",
        "-nodefaults",
        "-machine",
        "virt,gic-version=3",
        "-accel",
        "tcg,thread=multi",
        "-cpu",
        "max",
        "-smp",
        "2",
        "-m",
        "1024",
        "-display",
        "none",
        "-nic",
        "none",
        "-no-reboot",
        "-serial",
        "file:console.log",
        "-chardev",
        "stdio,id=wire,signal=off",
        "-device",
        "virtio-serial-pci",
        "-device",
        "virtconsole,chardev=wire",
        "-kernel",
        str(kernel / "boot" / f"vmlinuz-{VERSION}"),
        "-initrd",
        "init.gz",
        "-append",
        "console=ttyAMA0 rdinit=/init panic=-1",
        "-drive",
        "if=none,id=state,file=disk.raw,format=raw,discard=unmap,detect-zeroes=unmap",
        "-device",
        "nvme,drive=state,serial=FRICO-WIRE",
    ]
    master, slave = os.openpty()
    started = time.monotonic()
    waits = Waits()
    try:
        tty.setraw(slave)
        with subprocess.Popen(command, cwd=work, stdin=master, stdout=master) as guest:
            try:
                require(
                    installer.read(slave, 6, 60) == b"READY\n", "receiver unavailable"
                )
                waits.started = time.monotonic()
                with patch.object(installer, "select", waits):
                    installer.transfer(Path(os.ttyname(slave)), work, image, False)
                require(
                    installer.read(slave, 6, 15) == b"ACKED\n",
                    "receipt not acknowledged",
                )
                require(guest.wait(timeout=30) == 0, "guest exit")
                require(
                    b"Power down" in (work / "console.log").read_bytes(), "no poweroff"
                )
            finally:
                if guest.poll() is None:
                    guest.kill()
    finally:
        os.close(master)
        os.close(slave)
        print(
            f"max writable wait={waits.longest:.3f}s receipt wait={waits.receipt:.3f}s elapsed={time.monotonic() - started:.1f}s",
            flush=True,
        )


def exercise(work: Path, kernel: Path, init: Path, image: Path, raw: bytes) -> None:
    require(image.is_file() and image.stat().st_size == SIZE, "expected 106 GiB state")
    print(
        "4 MiB blocks: data, longest interior gap, occurrences, trailing zeros",
        placement(raw),
        flush=True,
    )
    key = os.urandom(32)
    (work / "install.key").write_bytes(key)
    (work / "install.plan").write_bytes(raw)
    (work / "init.gz").write_bytes(archive(kernel, init, raw, key))
    disk = work / "disk.raw"
    disk_image(disk)
    before = guards(disk)
    try:
        exchange(work, kernel, image)
    finally:
        require(guards(disk) == before, "changed GPT, boot or userdata tail")
    print("Full receipt, acknowledgment, poweroff and guards passed")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("work", "kernel", "init", "media"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    image = args.media / "state.ext4"
    identity = uuid.UUID((args.media / "state.spec").read_text().splitlines()[0])
    raw = installer.plan(image, False, GEOMETRY, identity.bytes)
    with tempfile.TemporaryDirectory(dir=args.work) as tmp:
        exercise(Path(tmp), args.kernel.resolve(), args.init, image, raw)


if __name__ == "__main__":
    main()
