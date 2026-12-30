# SPDX-License-Identifier: MIT
"""Dense generated Frame file over a private QEMU virtconsole, without USB."""

import argparse
import gzip
import hashlib
import lzma
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import time
import tty
from typing import BinaryIO
from unittest.mock import patch

from frame_wire import LARGE, TEST_KEY, generated
from frico_vm.initramfs import CpioEntry, encode_cpio_newc
from full_wire_guest import VERSION, Waits, bulk_command, require
import installer

COUNT = LARGE // installer.BLOCK
END = installer.HEADER.size + 32 * COUNT


def archive(kernel: Path, helper: Path, raw: bytes) -> bytes:
    entries = [
        CpioEntry(name, stat.S_IFDIR | 0o755)
        for name in ("dev", "sys", "proc", "scratch")
    ]
    entries.extend(
        [
            CpioEntry("dev/console", stat.S_IFCHR | 0o600, b"", 5, 1),
            CpioEntry(
                "busybox",
                stat.S_IFREG | 0o755,
                (kernel / "usr/bin/busybox").read_bytes(),
            ),
            CpioEntry("frame", stat.S_IFREG | 0o755, helper.read_bytes()),
            CpioEntry("frame.plan", stat.S_IFREG | 0o400, raw),
        ]
    )
    script = [
        "#!/busybox sh",
        "set -eu",
        "/busybox mount -t proc proc /proc",
        "/busybox mount -t sysfs sysfs /sys",
        "/busybox mount -t devtmpfs devtmpfs /dev",
    ]
    for name in ("crc32c_generic", "crc16", "mbcache", "jbd2", "ext4", "virtio_blk"):
        (module,) = (kernel / "usr/lib/modules" / VERSION).rglob(name + ".ko.xz")
        entries.append(
            CpioEntry(
                name + ".ko", stat.S_IFREG | 0o400, lzma.decompress(module.read_bytes())
            )
        )
        script.append(f"/busybox insmod /{name}.ko")
    script.extend(
        [
            "/busybox mount -t ext4 -o nodev,nosuid,noexec /dev/vda /scratch",
            "/frame bulk-guest",
            "/busybox umount /scratch",
            "echo FRAME_BULK_UNMOUNTED",
            "/busybox poweroff -f\n",
        ]
    )
    entries.append(CpioEntry("init", stat.S_IFREG | 0o755, "\n".join(script).encode()))
    return gzip.compress(encode_cpio_newc(entries), compresslevel=1, mtime=0)


class Payload(Waits):
    count = 0

    def send(self, fd: int, data: bytes) -> None:
        super().send(fd, data)
        if len(data) == installer.BLOCK:
            self.count += len(data)


def session(fd: int, source: BinaryIO, raw: bytes) -> None:
    require(installer.read(fd, 6, 60) == b"READY\n", "guest not ready")
    waits = Payload()

    def check() -> None:
        require(source.seek(0, 2) == LARGE, "generated length")

    with (
        patch.object(installer, "select", waits),
        patch.object(installer, "send", waits.send),
    ):
        _, receipt = installer.authenticate(fd, TEST_KEY, raw, check)
        start = time.monotonic()
        installer.send_chunks(fd, source, raw, LARGE)
        elapsed = time.monotonic() - start
        require(waits.count == LARGE, "short host payload")
        print(
            f"payload={waits.count} send={elapsed:.3f}s max-writable-wait={waits.longest:.3f}s",
            flush=True,
        )
        installer.finish(fd, receipt)
    require(installer.read(fd, 6, 15) == b"ACKED\n", "guest missed ACK")
    print(
        f"authenticated receipt wait={waits.receipt:.3f}s guest ACK confirmed",
        flush=True,
    )


def detached(disk: Path, pin: bytes) -> None:
    subprocess.run(["e2fsck", "-fn", disk], check=True)
    with subprocess.Popen(
        ["debugfs", "-R", "cat /generated", disk], stdout=subprocess.PIPE
    ) as proc:
        assert proc.stdout is not None
        size = 0
        digest = hashlib.sha256()
        while data := proc.stdout.read(installer.BLOCK):
            digest.update(data)
            size += len(data)
        require(
            proc.wait() == 0 and size == LARGE and digest.digest() == pin,
            "detached readback",
        )
    print(f"detached bytes={size} sha256={digest.hexdigest()}", flush=True)


def exercise(work: Path, kernel: Path, helper: Path) -> None:
    disk = work / "scratch.raw"
    with disk.open("xb") as f:
        f.truncate(12 << 30)
    subprocess.run(["mkfs.ext4", "-q", "-F", "-b", "4096", "-m", "0", disk], check=True)
    with generated(LARGE, dense=True, directory=work) as (source, raw):
        pins = {raw[i : i + 32] for i in range(installer.HEADER.size, END, 32)}
        require(
            len(pins) == COUNT and bytes(32) not in pins,
            "expected unique nonzero chunks",
        )
        pin = raw[END : END + 32]
        (work / "init.gz").write_bytes(archive(kernel, helper, raw))
        command = bulk_command(kernel) + [
            "-drive",
            "if=none,id=scratch,file=scratch.raw,format=raw",
            "-device",
            "virtio-blk-pci,drive=scratch,serial=FRICO-FRAME-BULK",
        ]
        started = time.monotonic()
        master, slave = os.openpty()
        try:
            tty.setraw(slave)
            os.set_blocking(slave, False)
            with subprocess.Popen(
                command, cwd=work, stdin=master, stdout=master
            ) as guest:
                try:
                    os.close(master)
                    master = -1
                    session(slave, source, raw)
                    require(guest.wait(timeout=30) == 0, "guest exit")
                finally:
                    if guest.poll() is None:
                        guest.kill()
        finally:
            if master >= 0:
                os.close(master)
            os.close(slave)
        log = (work / "console.log").read_bytes()
        result = f"FRAME_BULK chunks={COUNT} payload={LARGE} readback={LARGE} sha256={pin.hex()}"
        require(
            result.encode() in log
            and b"FRAME_BULK_UNMOUNTED" in log
            and b"Power down" in log,
            "missing guest proof",
        )
        print(f"{result} guest={time.monotonic() - started:.3f}s", flush=True)
    detached(disk, pin)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("work", "kernel", "helper"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir=args.work, prefix="frame-bulk-") as tmp:
        work = Path(tmp)
        try:
            exercise(work, args.kernel.resolve(), args.helper)
        except Exception:
            log = work / "console.log"
            if log.is_file():
                print(log.read_bytes()[-2048:].decode("ascii", "replace"), flush=True)
            raise


if __name__ == "__main__":
    main()
