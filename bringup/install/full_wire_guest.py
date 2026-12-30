# SPDX-License-Identifier: MIT
"""Exercise fresh state through the isolated wire fixture."""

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


def placement(raw: bytes) -> tuple[int, int, int, int]:
    length = int(installer.HEADER.unpack_from(raw)[2])
    chunks = (length + installer.BLOCK - 1) // installer.BLOCK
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


def disk_image(disk: Path, capacity: int) -> None:
    with disk.open("xb") as f:
        f.truncate(START + capacity + MIB)
    subprocess.run(
        ["sfdisk", "--no-reread", "--no-tell-kernel", disk],
        input=f"label: gpt\nstart=2048,size=196608,name=boot\nstart=198656,size={capacity // 512},name=userdata\n",
        text=True,
        check=True,
        stdout=subprocess.DEVNULL,
    )
    prefill(disk, 96 * MIB + capacity)


def guards(disk: Path, size: int) -> bytes:
    with disk.open("rb") as f:
        digest = hashlib.sha256(f.read(START))
        f.seek(START + size)
        length = USERDATA[size] - size
        tail = f.read(length)
        require(len(tail) == length and 0 not in tail, "invalid userdata tail")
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
        self.last_block = 0.0
        self.in_block = False
        self.forward = installer.send
        self.receipt = 0.0
        self.started = time.monotonic()

    def send(self, fd: int, data: bytes) -> None:
        # The feeder submits one complete data chunk per call. Handshake
        # and ACK writes must not reset the last chunk's observed maximum.
        self.in_block = len(data) == installer.BLOCK
        if self.in_block:
            self.last_block = 0.0
        try:
            self.forward(fd, data)
        finally:
            self.in_block = False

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
            if self.in_block:
                self.last_block = max(self.last_block, elapsed)
        elif timeout == 7200:
            self.receipt += elapsed
        return ready


def bulk_command(kernel: Path) -> list[str]:
    """Common offline ARM64 virtconsole guest, before attaching a generated disk."""
    return [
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
    ]


def exchange(
    work: Path,
    kernel: Path,
    image: Path,
    pin: str | None,
    *,
    boot: bool = False,
    restore_plan: bytes | None = None,
) -> str:
    raw = (work / "install.plan").read_bytes()
    console = work / "console.log"
    console.unlink(missing_ok=True)
    command = bulk_command(kernel) + [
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
                with (
                    patch.object(installer, "select", waits),
                    patch.object(installer, "send", waits.send),
                ):
                    installer.transfer(
                        Path(os.ttyname(slave)),
                        work,
                        image,
                        boot,
                        restore_plan=restore_plan,
                        state_spec_sha256=pin,
                    )
                require(
                    installer.read(slave, 6, 15) == b"ACKED\n",
                    "receipt not acknowledged",
                )
                require(guest.wait(timeout=30) == 0, "guest exit")
                log = console.read_bytes()
                role = "boot" if boot else "userdata"
                verified = (
                    f"phoenix-install: verified {role} {image.stat().st_size}".encode()
                )
                require(
                    verified in log and b"Power down" in log,
                    "missing readback or poweroff",
                )
                # transfer authenticated this exact plan and its verified tag.
                # Only hand the digest to the next operation after guest ACK and exit.
                require((work / "install.plan").read_bytes() == raw, "plan changed")
                return installer.sha(raw).hex()
            finally:
                if guest.poll() is None:
                    guest.kill()
    finally:
        os.close(master)
        os.close(slave)
        if not boot and pin is not None:
            print(
                f"Last attempted state chunk max writable wait={waits.last_block:.3f}s"
            )
        print(
            f"max writable wait={waits.longest:.3f}s receipt wait={waits.receipt:.3f}s elapsed={time.monotonic() - started:.1f}s",
            flush=True,
        )


def exercise(
    work: Path, kernel: Path, init: Path, image: Path, raw: bytes, pin: str | None
) -> None:
    size = image.stat().st_size
    require(image.is_file() and size in USERDATA, "expected fresh 16 or 106 GiB state")
    if pin is not None:
        require(
            b"FRICO_GUARDED_INSTALL_V2" in init.read_bytes(), "incompatible installer"
        )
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
    disk_image(disk, USERDATA[size])
    before = guards(disk, size)
    try:
        exchange(work, kernel, image, pin)
    finally:
        require(guards(disk, size) == before, "changed GPT, boot or userdata tail")
    print("Full receipt, acknowledgment, poweroff and guards passed")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path)
    parser.add_argument("--state-spec-sha256")
    for name in ("work", "kernel", "init", "media"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    image = args.media / "state.ext4"
    with tempfile.TemporaryDirectory(dir=args.work) as tmp:
        work = Path(tmp)
        size = image.stat().st_size
        require(size in USERDATA, "expected fresh 16 or 106 GiB state")
        geometry = work / "geometry.txt"
        geometry.write_text(
            f"sda 1 2048 196608 boot\nsda 2 198656 {USERDATA[size] // 512} userdata\n"
        )
        if args.root is not None:
            raw = installer.inspected_plan(
                args.media,
                args.root,
                geometry,
                False,
                state_spec_sha256=args.state_spec_sha256,
            )
        else:
            require(
                args.state_spec_sha256 is None and size == SIZE,
                "supply --root for guarded or 16 GiB state",
            )
            identity = uuid.UUID(
                (args.media / "state.spec").read_text().splitlines()[0]
            )
            raw = installer.plan(image, False, geometry.read_bytes(), identity.bytes)
        exercise(
            work, args.kernel.resolve(), args.init, image, raw, args.state_spec_sha256
        )


if __name__ == "__main__":
    main()
