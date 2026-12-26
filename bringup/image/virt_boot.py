# SPDX-License-Identifier: MIT
"""Opt-in, diskless whole-image qualification. Linux host, QEMU virt only."""

from __future__ import annotations

import argparse
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass, field
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import socket
import stat
import subprocess
import time
from typing import Final

LOADER: Final = (
    1588592,
    "f349b0c977d4aa683d260ad5a875be2971293e6a5642d4a3a8d64082db920e14",
)
IMAGE: Final = (
    81403904,
    "a41306c37dee96adde4e0e84064eef18e0bf427314380d2a1aad3814844d7004",
)
ARGS = "rdinit=/init debugfs=off loglevel=7"
LIMIT = 2 << 20
TIMEOUT = 90
MON_WARNING: Final = (
    b"qemu-system-aarch64: -mon chardev=control,mode=control: warning: "
    b"'-mon' is deprecated, use '-object' with 'monitor-hmp' or 'monitor-qmp' types instead\n"
)
SETUP = (
    b"bdinfo",
    b"fdt addr 40000000",
    b"fdt print /chosen stdout-path",
    b"fdt print /psci method",
    b"bootm 60000000 60000000 40000000",
)


class Failure(Exception):
    pass


@contextmanager
def snapshot(path: Path, pin: tuple[int, str]) -> Generator[int, None, None]:
    size, digest = pin
    fd = os.memfd_create("frico", os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
    try:
        src = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        try:
            info = os.fstat(src)
            if not stat.S_ISREG(info.st_mode) or info.st_size != size:
                raise Failure("expected a regular file of the pinned size")
            with os.fdopen(fd, "w+b", closefd=False) as out:
                left = size
                while left:
                    data = os.read(src, min(left, 1 << 20))
                    if not data:
                        raise Failure("short input")
                    left -= out.write(data)
                if os.read(src, 1):
                    raise Failure("input grew")
                out.seek(0)
                # Linux fcntl UAPI: F_ADD_SEALS, write/grow/shrink/seal.
                fcntl.fcntl(fd, 1033, 0x0F)
                if hashlib.file_digest(out, "sha256").hexdigest() != digest:
                    raise Failure("snapshot SHA-256 mismatch")
                out.seek(0)
        finally:
            os.close(src)
        yield fd
    finally:
        os.close(fd)


def command(loader: int, image: int, monitor: int) -> list[str]:
    return [
        "/usr/bin/qemu-system-aarch64",
        "-no-user-config",
        "-nodefaults",
        "-machine",
        "virt,gic-version=3,secure=off,virtualization=off,dtb-randomness=off",
        "-accel",
        "tcg,thread=single",
        "-cpu",
        "cortex-a76",
        "-smp",
        "2",
        "-m",
        "1G",
        "-display",
        "none",
        "-nic",
        "none",
        "-serial",
        "stdio",
        "-chardev",
        f"socket,id=control,fd={monitor}",
        "-mon",
        "chardev=control,mode=control",
        "-action",
        "reboot=shutdown,shutdown=poweroff,panic=exit-failure",
        "-bios",
        f"/proc/self/fd/{loader}",
        "-device",
        f"loader,file=/proc/self/fd/{image},addr=0x60000000,force-raw=on",
    ]


def unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise Failure("duplicate QMP field")
    return result


def shutdown(qmp: bytes, stderr: bytes = b"") -> None:
    events = [json.loads(line, object_pairs_hook=unique) for line in qmp.splitlines()]
    if (
        len(events) != 3
        or not all(isinstance(e, dict) for e in events)
        or set(events[0]) != {"QMP"}
        or not isinstance(events[0]["QMP"], dict)
        or set(events[0]["QMP"]) != {"version", "capabilities"}
        or not isinstance(events[0]["QMP"]["version"], dict)
        or not isinstance(events[0]["QMP"]["capabilities"], list)
        or events[1] != {"return": {}}
        or set(events[2]) != {"event", "data", "timestamp"}
        or events[2].get("event") != "SHUTDOWN"
        or events[2].get("data") != {"guest": True, "reason": "guest-shutdown"}
        or events[2]["data"]["guest"] is not True
    ):
        raise Failure("expected QMP greeting, capabilities and one guest shutdown")
    version = events[0]["QMP"]["version"].get("qemu")
    if (
        version != {"major": 11, "minor": 1, "micro": 4}
        or any(type(value) is not int for value in version.values())
        or stderr not in (b"", MON_WARNING)
    ):
        raise Failure("unexpected QEMU version or diagnostic")
    stamp = events[2]["timestamp"]
    if (
        not isinstance(stamp, dict)
        or set(stamp) != {"seconds", "microseconds"}
        or any(type(value) is not int for value in stamp.values())
        or stamp["seconds"] < 0
        or not 0 <= stamp["microseconds"] < 1_000_000
    ):
        raise Failure("invalid QMP shutdown timestamp")


def evidence(console: bytes) -> str:
    lines = [line.rstrip("\r") for line in console.decode("ascii").split("\n")]
    if (
        "Starting kernel ..." not in lines
        or sum("Starting kernel" in line for line in lines) != 1
        or any(
            token in console
            for token in (
                b"Kernel panic",
                b"Kernel extra command line",
                b"Moving Image",
                b"XIP Kernel Image",
                b"Uncompressing Kernel Image",
                b"FRICO_USB",
            )
        )
    ):
        raise Failure("unexpected kernel handoff")
    start = lines.index("Starting kernel ...")
    if any("FRICO_" in line for line in lines[:start]) or any(
        label in line
        for line in lines[start + 1 :]
        for label in (
            "## Booting Android",
            "Kernel load addr",
            "RAM disk load addr",
            "Loading Kernel Image",
            "Loading Ramdisk to",
            "Loading Device Tree to",
        )
    ):
        raise Failure("premature diagnostic")
    lines, linux = lines[:start], lines[start + 1 :]
    cursor = -1

    def expect(label: str, pattern: str) -> tuple[str, ...]:
        nonlocal cursor
        hits = [i for i, line in enumerate(lines) if label in line]
        if len(hits) != 1 or hits[0] <= cursor:
            raise Failure(f"missing, repeated or out of order: {label}")
        cursor = hits[0]
        match = re.fullmatch(pattern, lines[cursor])
        if not match:
            raise Failure(f"unexpected {label}")
        return match.groups("")

    expect("U-Boot 2026.", re.escape("U-Boot 2026.10 (Oct 05 2026 - 21:37:34 +0000)"))
    loader = int(expect("relocaddr", r"relocaddr   = 0x([0-9a-f]{16})")[0], 16)
    expect("stdout-path =", r'stdout-path = "/pl011@9000000"')
    expect("method =", r'method = "hvc"')
    expect("## Booting Android", r"## Booting Android Image at 0x60000000 \.\.\.")
    expect("Kernel load addr", r"Kernel load addr 0x42000000 size 79071 KiB")
    expect("Kernel command line:", re.escape("Kernel command line: " + ARGS))
    expect("RAM disk load addr", r"RAM disk load addr 0x54000000 size 268 KiB")
    expect("Booting using the fdt blob", r"   Booting using the fdt blob at 0x40000000")
    expect("Loading Kernel Image", "   Loading Kernel Image to 42000000")

    def relocated(kind: str, width: int) -> tuple[int, int]:
        label = f"Loading {kind} to"
        addr = rf"([0-9a-f]{{{width}}})"
        start, end = expect(label, rf"   {label} {addr}, end {addr} \.\.\. OK")
        return int(start, 16), int(end, 16)

    rd, end = relocated("Ramdisk", 8)
    dt, last = relocated("Device Tree", 16)
    # U-Boot prints the DT's last byte but the initrd's exclusive end.
    limit = last + 1
    if not (
        0x65000000 <= dt < limit <= rd < end <= loader <= 0x80000000 - LOADER[0]
        and end - rd == 274246
        and limit - dt <= 2 << 20
        and dt % 4096 == rd % 4096 == 0
    ):
        raise Failure("unexpected high RAM placement")
    lines, cursor = linux, -1
    stamp = r"(?:\[ *\d+\.\d{6}\] )?"
    expect("Machine model:", stamp + r"Machine model: linux,dummy-virt")
    expect("psci: PSCIv", stamp + r"psci: PSCIv1\.1 detected in firmware\.")
    expect("Kernel command line:", stamp + re.escape("Kernel command line: " + ARGS))
    expect("printk: console [", stamp + r"printk: console \[ttyAMA0\] enabled")
    markers = [
        "FRICO_DIAG IMAGE=FRICO_PHOENIX_DIAG_INIT_PHYSICAL_V1",
        "FRICO_DIAG STOP=incompatible_board",
    ]
    if [line for line in lines if "FRICO_" in line] != markers:
        raise Failure("unexpected production, USB or telemetry evidence")
    for marker in markers:
        expect(marker, marker)
    return f"loader={loader:#x} kernel=0x42000000..0x47de0000 initrd={rd:#x}..{end:#x} dt={dt:#x}..{limit:#x}"


@dataclass
class Capture:
    """Bounded in-memory evidence, including when validation fails."""

    console: bytearray = field(default_factory=bytearray)
    qmp: bytearray = field(default_factory=bytearray)
    stderr: bytearray = field(default_factory=bytearray)
    pid: int | None = None
    launched_ns: int | None = None
    completed_ns: int | None = None
    exit_code: int | None = None


def validate(capture: Capture) -> str:
    """Apply the same completion and evidence checks to live and saved captures."""
    start, end = capture.launched_ns, capture.completed_ns
    if (
        type(capture.exit_code) is not int
        or capture.exit_code != 0
        or type(start) is not int
        or type(end) is not int
        or not 0 < end - start <= TIMEOUT * 1_000_000_000
        or max(len(capture.console), len(capture.qmp), len(capture.stderr)) > LIMIT
    ):
        raise Failure("invalid guest completion or capture bounds")
    console = bytes(capture.console)
    prompts = [line for line in console.splitlines() if line.startswith(b"=> ")]
    if prompts != [b"=> " + cmd for cmd in SETUP] or not (
        0
        <= console.find(b"Hit any key to stop autoboot:")
        < console.find(prompts[0])
        < console.find(prompts[-1])
        < console.find(b"## Booting Android Image")
    ):
        raise Failure("incomplete or unexpected U-Boot dialogue")
    shutdown(bytes(capture.qmp), bytes(capture.stderr))
    return evidence(console)


def collect(
    guest: subprocess.Popen[bytes],
    control: socket.socket,
    deadline: float,
    capture: Capture,
) -> tuple[bytes, bytes]:
    assert guest.stdin and guest.stdout and guest.stderr
    control.settimeout(1)
    control.sendall(b'{"execute":"qmp_capabilities"}\n')
    console, qmp, errors = capture.console, capture.qmp, capture.stderr
    pending = iter((b" ", *SETUP))
    offset = 0
    prompt = b"Hit any key to stop autoboot:"
    with selectors.DefaultSelector() as ready:
        ready.register(guest.stdout, selectors.EVENT_READ, console)
        ready.register(control, selectors.EVENT_READ, qmp)
        ready.register(guest.stderr, selectors.EVENT_READ, errors)
        while ready.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise Failure("guest timeout")
            for key, _ in ready.select(remaining):
                data = os.read(key.fd, 8192)
                if not data:
                    ready.unregister(key.fd)
                    continue
                buf: bytearray = key.data
                room = LIMIT - len(buf)
                buf.extend(data[:room])
                if len(data) > room:
                    raise Failure("output overflow")
                if buf is console and prompt in console[offset:]:
                    cmd = next(pending, None)
                    if cmd is None:
                        raise Failure("returned to U-Boot")
                    guest.stdin.write(cmd if cmd == b" " else cmd + b"\r")
                    guest.stdin.flush()
                    offset, prompt = len(console), b"=> "
    if (
        guest.wait(timeout=max(0, deadline - time.monotonic()))
        or next(pending, None) is not None
    ):
        raise Failure("incomplete boot or QEMU error")
    return bytes(console), bytes(qmp)


def run(loader: Path, image: Path, *, capture: Capture | None = None) -> str:
    if capture is None:
        capture = Capture()
    with snapshot(loader, LOADER) as bios, snapshot(image, IMAGE) as payload:
        control, peer = socket.socketpair()
        with control, peer:
            fd = peer.fileno()
            guest = subprocess.Popen(
                command(bios, payload, fd),
                pass_fds=(bios, payload, fd),
                env={"LC_ALL": "C"},
                cwd="/",
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            try:
                capture.pid = guest.pid
                capture.launched_ns = time.time_ns()
                peer.close()
                collect(guest, control, time.monotonic() + TIMEOUT, capture)
            finally:
                if guest.poll() is None:
                    guest.kill()
                capture.exit_code = guest.wait(timeout=5)
                capture.completed_ns = time.time_ns()
                for pipe in (guest.stdin, guest.stdout, guest.stderr):
                    if pipe:
                        pipe.close()
    return validate(capture)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--loader", required=True, type=Path)
    parser.add_argument("--image", required=True, type=Path)
    args = parser.parse_args()
    try:
        print(
            "PASS Android v2: production incompatible_board, guest shutdown;",
            run(args.loader, args.image),
        )
    except (Failure, OSError, ValueError, subprocess.TimeoutExpired) as exc:
        parser.exit(1, f"FAIL: {exc}\n")
