# SPDX-License-Identifier: MIT
"""Run the real feeder against a private QEMU PL011 and a synthetic GPT disk."""

import argparse
import gzip
import os
from pathlib import Path
import select
import stat
import subprocess
import sys
import tempfile
import time
import tty

from frico_vm.initramfs import CpioEntry, encode_cpio_newc
from installer import BLOCK, plan, sha
from pack import entries

START = 2 << 20
GEOMETRY = b"sda 1 2048 2048 boot\nsda 2 4096 32768 userdata\n"
HELLO = b"FRICO_INSTALL_V1\n"
REPLY = len(HELLO) + 96
# Host greeting and authenticator, one whole block, then a partial block.
CUTOFF = 33 + 32 + BLOCK + 12345
FAN = ("wrong", "late", "wake", "hot")


def prepare(work: Path, init: Path, phase: str = "") -> None:
    # Include every byte value, a hole between data blocks and a short tail.
    pattern = bytes(range(256)) * (BLOCK // 256)
    data = pattern + bytes(BLOCK) + pattern[::-1] + pattern[:4096]
    if phase:
        data = bytes(BLOCK) + b"x" * 4096
    image = work / "state.ext4"
    image.write_bytes(data)
    raw = plan(image, False, GEOMETRY, bytes(16))
    archive = entries(None, [])
    if phase in FAN:
        archive.append(CpioEntry("fan-case", stat.S_IFREG | 0o444, phase.encode()))
    elif phase:
        field, value = {
            "battery": ("temp", b"590"),
            "greeting": ("temp", b"591"),
            "zero": ("capacity", b"0"),
            "write": ("temp", b"591"),
            "verify": ("capacity", b"0"),
            "ack": ("temp", b"591"),
        }[phase]
        archive.append(CpioEntry(phase, stat.S_IFDIR | 0o755))
        archive.append(CpioEntry(f"{phase}/{field}", stat.S_IFREG | 0o444, value))
    archive.append(CpioEntry("init", stat.S_IFREG | 0o755, init.read_bytes()))
    for name, value in (("install.key", os.urandom(32)), ("install.plan", raw)):
        (work / name).write_bytes(value)
        archive.append(CpioEntry(name, stat.S_IFREG | 0o400, value))
    (work / "init.gz").write_bytes(gzip.compress(encode_cpio_newc(archive)))
    disk = work / "disk.raw"
    with disk.open("xb") as f:
        f.truncate(20 << 20)
    subprocess.run(
        [
            "sgdisk",
            "-n",
            "1:2048:+1M",
            "-c",
            "1:boot",
            "-n",
            "2:4096:+16M",
            "-c",
            "2:userdata",
            disk,
        ],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    with disk.open("r+b") as f:
        f.seek(1 << 20)
        f.write(b"\x5a" * (17 << 20))


def relay(
    master: int,
    guest: subprocess.Popen[bytes],
    cut: bool,
    reject: bool = False,
    phase: str = "",
) -> tuple[int, bytes]:
    """Fragment replies and interrupt the second transmitted data block on demand."""
    assert guest.stdin and guest.stdout
    tx = guest.stdin.fileno()
    rx = guest.stdout.fileno()
    sent = 0
    reply = bytearray()
    deadline = time.monotonic() + 180
    while True:
        # For preflight rejection, supply authentication but no payload.
        limit = {"greeting": 0, "ack": 65 + 4096}.get(phase, 65 if reject else CUTOFF)
        if phase == "late":
            limit = 65
            if sent == limit:
                # Leave the receiver waiting for data across the 10 s fan refresh.
                time.sleep(14)
                phase = ""
        pause = cut or reject or phase in ("greeting", "ack", "late")
        interrupted = pause and sent == limit
        fds = [rx] if interrupted else [rx, master]
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not (ready := select.select(fds, [], [], remaining)[0]):
            raise TimeoutError(
                f"stalled after {sent} host and {len(reply)} guest bytes"
            )
        if rx in ready:
            part = os.read(rx, 7)
            if not part:
                break
            reply.extend(part)
            if (not interrupted or phase == "ack") and os.write(master, part) != len(
                part
            ):
                raise OSError("short PTY reply")
        if master in ready:
            part = os.read(master, min(4096, limit - sent) if pause else 4096)
            # Linux reports a writable pipe when at least PIPE_BUF is free.
            if not select.select([], [tx], [], max(0, deadline - time.monotonic()))[1]:
                raise TimeoutError("guest stopped consuming serial input")
            if not part or os.write(tx, part) != len(part):
                raise OSError("short PL011 request")
            sent += len(part)
    return sent, bytes(reply)


def exchange(
    work: Path,
    kernel: Path,
    command: list[str],
    cut: bool = False,
    reject: bool = False,
    phase: str = "",
) -> tuple[int, bytes, int, bytes, bytes]:
    disk = work / "disk.raw"
    vm = [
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
        "-serial",
        "stdio",
        "-kernel",
        str(kernel),
        "-initrd",
        str(work / "init.gz"),
        "-append",
        "rdinit=/init rootfstype=tmpfs console=tty0 loglevel=0 panic=0",
        "-drive",
        f"if=none,id=state,file={disk},format=raw",
        "-device",
        "nvme,drive=state,serial=FRICO-WIRE",
    ]
    master, slave = os.openpty()
    tty.setraw(slave)
    try:
        with subprocess.Popen(
            vm, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0
        ) as guest:
            try:
                assert guest.stdout
                # The PL011 exists before PID 1 configures raw mode. Only
                # expose the PTY to the CLI once the guest is listening.
                for byte in b"READY\n":
                    ready = select.select([guest.stdout], [], [], 45)[0]
                    if not ready or guest.stdout.read(1) != bytes([byte]):
                        raise RuntimeError("PL011 did not become ready")
                cli = [
                    sys.executable,
                    "-B",
                    *command,
                    "--acm",
                    os.ttyname(slave),
                ]
                with subprocess.Popen(
                    cli, stdout=subprocess.PIPE, stderr=subprocess.PIPE
                ) as host:
                    try:
                        sent, reply = relay(master, guest, cut, reject, phase)
                        if guest.wait(timeout=10):
                            raise RuntimeError("guest did not power off normally")
                        os.close(master)
                        master = -1
                        out, err = host.communicate(timeout=10)
                    finally:
                        if host.poll() is None:
                            host.kill()
            finally:
                if guest.poll() is None:
                    guest.kill()
    finally:
        if master >= 0:
            os.close(master)
        os.close(slave)
    assert isinstance(host.returncode, int)
    return sent, reply, host.returncode, out, err


def run(work: Path, kernel: Path, cut: bool, phase: str = "") -> None:
    disk = work / "disk.raw"
    before = disk.read_bytes()
    data = (work / "state.ext4").read_bytes()
    start = time.monotonic()
    command = [
        str(Path(__file__).with_name("installer.py")),
        "feed",
        "--installer",
        str(work),
        "--media",
        str(work),
        "--erase-userdata",
    ]
    sent, reply, code, out, err = exchange(work, kernel, command, cut, phase=phase)
    pin = sha((work / "install.plan").read_bytes())
    if phase in FAN:
        elapsed = time.monotonic() - start
        if not reply.startswith(HELLO + pin):
            raise RuntimeError("missing installer identity")
        if phase in ("hot", "wake"):
            marker = phase.upper().encode() + b"\n"
            if not code or out or reply[REPLY:] != marker:
                raise RuntimeError(f"{phase}: expected emergency without receipt")
            if not (120 <= elapsed < 145 if phase == "hot" else elapsed < 15):
                raise RuntimeError(f"unexpected emergency timing: {elapsed}")
            after = disk.read_bytes()
            if (
                after[:START] != before[:START]
                or after[START + BLOCK :] != before[START + BLOCK :]
            ):
                raise RuntimeError("changed bytes outside interrupted zero write")
        else:
            marker = b"BOOST JOIN\n" if phase == "late" else b"UNAVAILABLE JOIN\n"
            if (
                code
                or out != b"Verified on target: userdata " + pin.hex().encode() + b"\n"
                or reply[REPLY + 32 :] != b"ACKED\n" + marker
            ):
                raise RuntimeError(
                    f"{phase}: missing receipt, acknowledgment or retirement"
                )
            if disk.read_bytes() != before[:START] + data + before[START + len(data) :]:
                raise RuntimeError("unexpected disk contents")
        print(f"{phase}: {marker.decode().strip()} poweroff={elapsed:.3f}s", flush=True)
        return
    if phase and phase != "battery":
        prefix = 0 if phase == "greeting" else REPLY
        if prefix and not reply.startswith(HELLO + pin):
            raise RuntimeError("missing installer identity")
        if phase == "ack":
            prefix += 32
            if (
                code
                or out != b"Verified on target: userdata " + pin.hex().encode() + b"\n"
            ):
                raise RuntimeError("missing valid receipt before emergency")
        elif not code or out:
            raise RuntimeError("accepted interrupted transfer")
        if reply[prefix:] != b"EMERGENCY\n":
            raise RuntimeError(f"unexpected receipt or missed emergency during {phase}")
        after = disk.read_bytes()
        end = START + len(data)
        if after[:START] != before[:START] or after[end:] != before[end:]:
            raise RuntimeError("changed guard bytes")
        if phase == "greeting" and after != before:
            raise RuntimeError("write before authentication")
        if phase in ("verify", "ack") and after[START:end] != data:
            raise RuntimeError("wrong synchronized extent")
        print(f"{phase}: emergency poweroff, receipt={phase == 'ack'}", flush=True)
        return
    if not reply.startswith(HELLO + pin):
        raise RuntimeError("missing installer identity")
    if cut:
        if (
            sent != CUTOFF
            or not code
            or out
            or not reply[REPLY:].startswith(b"FAILED: UnexpectedEof")
        ):
            raise RuntimeError("missing interrupted-session failure")
        written = 2 * BLOCK
    else:
        if code or out != b"Verified on target: userdata " + pin.hex().encode() + b"\n":
            raise RuntimeError(f"missing authenticated receipt: {err!r}")
        if reply[REPLY + 32 :] != b"ACKED\n" or sent != 65 + len(data) - BLOCK + 1:
            raise RuntimeError("guest did not receive acknowledgment")
        written = len(data)
    if disk.read_bytes() != before[:START] + data[:written] + before[START + written :]:
        raise RuntimeError("unexpected disk contents or changed guard bytes")
    print(
        f"{'interrupted' if cut else 'verified'}: sent={sent} written={written} "
        f"poweroff={time.monotonic() - start:.1f}s",
        flush=True,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--init", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    suite = parser.add_mutually_exclusive_group()
    suite.add_argument("--battery", action="store_true")
    suite.add_argument("--cooling", action="store_true")
    args = parser.parse_args()
    if args.battery or args.cooling:
        phases = (
            FAN
            if args.cooling
            else ("battery", "greeting", "zero", "write", "verify", "ack")
        )
        for phase in phases:
            with tempfile.TemporaryDirectory(dir=args.work) as directory:
                work = Path(directory)
                prepare(work, args.init, phase)
                run(work, args.kernel, False, phase)
        return
    for cut in (False, True):
        with tempfile.TemporaryDirectory(dir=args.work) as directory:
            work = Path(directory)
            prepare(work, args.init)
            run(work, args.kernel, cut)


if __name__ == "__main__":
    main()
