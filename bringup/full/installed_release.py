# SPDX-License-Identifier: MIT
"""One offline storage-only boot from a fresh private installed pair."""

from collections.abc import Callable
import fcntl
from io import BufferedIOBase
import json
import os
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import threading
import time
from typing import Any
from uuid import UUID

import installed_witness as witness

SIZE = 16 << 30
OFFSET = 1 << 20
DEVICE = "nvme0n1p1"
MARKS = {
    b"building first-boot verity tree": "tree",
    b"persistent Frame root measured": "measure",
    b"FRICO_STATE_BINDS": "binds",
    b"FRICO_STATE_LOOP": "loop",
    b"FRICO_STATE_WRITTEN": "written",
    b"Failed to start installed-release.service": "service-failed",
    b"Unmounted /home.": "home",
    b"Unmounted /run/frico-home.": "bind",
    b"Not all loop devices detached": "left",
    b"All loop devices detached.": "detach",
    b"Restarting system": "reboot",
    b"Power down": "poweroff",
    b"Kernel panic": "panic",
    b"Out of memory: Killed process": "oom",
    b"over core_pipe_limit": "overflow",
}
FAILURES = {
    text: tag
    for text, tag in MARKS.items()
    if tag in {"service-failed", "poweroff", "panic", "oom", "overflow", "left"}
}


def command(fd: int) -> list[str]:
    return [
        "qemu-system-aarch64",
        "-S",
        "-no-user-config",
        "-nodefaults",
        "-machine",
        "virt,gic-version=3",
        "-accel",
        "tcg,thread=single",
        "-icount",
        "shift=1,sleep=off",
        "-cpu",
        "max",
        "-smp",
        "4",
        "-m",
        "7680",
        "-display",
        "none",
        "-nic",
        "none",
        "-serial",
        "stdio",
        "-no-reboot",
        "-kernel",
        "Image",
        "-initrd",
        "ram",
        "-append",
        (
            "rdinit=/guest-start rootfstype=tmpfs fstab=no systemd.gpt_auto=no "
            "console=ttyAMA0 loglevel=7 systemd.log_target=console systemd.show_status=yes "
            "systemd.mask=sddm.service systemd.mask=user@1000.service "
            "systemd.log_color=no panic=-1 systemd.unit=installed-release.service frico.fixture=seed"
        ),
        "-drive",
        "if=none,id=state,file=one.raw,format=raw",
        "-device",
        "nvme,drive=state,serial=STATE892",
        "-device",
        "qemu-xhci",
        "-device",
        "virtio-gpu-pci,xres=1280,yres=800",
        "-device",
        "virtio-keyboard-pci",
        "-device",
        "virtio-tablet-pci",
        "-chardev",
        f"socket,id=control,fd={fd}",
        "-mon",
        "chardev=control,mode=control",
    ]


def marker(line: bytes, identity: UUID) -> str | None:
    if witness.unmount_started(line, DEVICE, identity):
        return "state-unmount-start"
    return next((tag for text, tag in MARKS.items() if text in line), None)


def reference_fragment(line: bytes) -> bool:
    row = line.removesuffix(b"\n").removesuffix(b"\r")
    return any(
        text in row and text != row
        for text in MARKS
        if text.startswith(b"FRICO_STATE_")
    )


def reference_errors(marks: list[str]) -> list[str]:
    refs = ["tree", "measure", "binds", "loop", "written", "binds", "loop"]
    errors = []
    if [m for m in marks if m in refs] != refs or "service-failed" in marks:
        errors.append("reference-sequence")
    if marks.count("state-unmount-start") != 1:
        errors.append("target-unmount-unobserved-or-ambiguous")
    elif not (
        "home" in marks
        and "bind" in marks
        and "reboot" in marks
        and max(marks.index("home"), marks.index("bind"))
        < marks.index("state-unmount-start")
        < marks.index("reboot")
    ):
        errors.append("target-unmount-order")
    return errors


def request(
    stream: BufferedIOBase, events: list[dict[str, object]], name: str
) -> dict[str, Any] | list[dict[str, Any]]:
    stream.write(json.dumps({"execute": name, "id": name}).encode() + b"\n")
    stream.flush()
    while True:
        message = json.loads(stream.readline(65536))
        if "event" in message:
            events.append(message)
            continue
        if message.get("id") != name or "return" not in message:
            raise ValueError("QMP response")
        return message["return"]


def prelaunch(stream: BufferedIOBase, events: list[dict[str, object]]) -> bool:
    if "QMP" not in json.loads(stream.readline(65536)):
        return False
    if request(stream, events, "qmp_capabilities") != {}:
        return False
    status = request(stream, events, "query-status")
    return bool(
        isinstance(status, dict)
        and status["status"] == "prelaunch"
        and status["running"] is False
    )


def monitor(
    stream: BufferedIOBase,
    cpus: set[int],
    events: list[dict[str, object]],
    verify: Callable[[], bool],
) -> bool:
    """Resume only after a complete observation; retain events through EOF."""
    if not prelaunch(stream, events) or not verify():
        return False
    if request(stream, events, "cont") != {}:
        return False
    status = request(stream, events, "query-status")
    vcpus = request(stream, events, "query-cpus-fast")
    if not isinstance(vcpus, list):
        return False
    tids = {c["thread-id"] for c in vcpus}
    memory = request(stream, events, "query-memory-size-summary")
    valid = (
        isinstance(status, dict)
        and isinstance(memory, dict)
        and status["running"] is True
        and len(vcpus) == 4
        and {c["cpu-index"] for c in vcpus} == set(range(4))
        and len(tids) == 1
        and all(
            type(t) is int and t > 0 and os.sched_getaffinity(t) == cpus for t in tids
        )
        and memory["base-memory"] == 7680 << 20
        and memory.get("plugged-memory", 0) == 0
    )
    for line in stream:
        events.append(json.loads(line))
    return bool(valid)


def boot(identity: UUID) -> list[str]:
    cpus = os.sched_getaffinity(0)
    marks: list[str] = []
    events: list[dict[str, object]] = []
    ready = None
    executable = shutil.which("qemu-system-aarch64")
    if executable is None:
        raise RuntimeError("emulator unavailable")
    image = os.stat(executable)
    control, peer = socket.socketpair()
    argv = command(peer.fileno())
    first = None
    with (
        control,
        peer,
        subprocess.Popen(
            argv,
            executable=executable,
            pass_fds=(peer.fileno(),),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        ) as vm,
    ):
        peer.close()

        def verify() -> bool:
            nonlocal first
            first = witness.observe(vm.pid, argv, cpus, image)
            print("prelaunch", first, flush=True)
            return first.valid()

        def expire() -> None:
            marks.append("reserve")
            vm.kill()

        start = time.monotonic()
        console = witness.Console(lambda: round(time.monotonic() - start, 6))

        def consume(line: bytes) -> None:
            nonlocal ready
            tag = marker(line, identity)
            if reference_fragment(line):
                console.uncertain()
                if tag in ("binds", "loop", "written"):
                    return
            if tag and tag not in FAILURES.values():
                marks.append(tag)
                if tag == "tree" and ready is None:
                    ready = witness.observe(vm.pid, argv, cpus, image)
                    print("ready", ready, flush=True)
                print(tag, flush=True)

        timer = threading.Timer(7500, expire)
        reader = threading.Thread(
            target=console.read, args=(vm.stdout, consume, FAILURES, marks.append)
        )
        timer.start()
        reader.start()
        profile = False
        try:
            with control.makefile("rwb") as stream:
                profile = monitor(stream, cpus, events, verify)
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            profile = False
        finally:
            if not profile:
                vm.kill()
            status = vm.wait()
            timer.cancel()
            reader.join()
            console.report()
    errors = witness.boundary_errors(first, ready)
    print("launch", errors, flush=True)
    if not profile:
        errors.append("qmp-profile-or-stream")
    errors += reference_errors(marks)
    lifecycle = witness.handback_errors(marks, events, status)
    print(
        "QMP guest reset",
        "shutdown-reason" not in lifecycle,
        "exit",
        status,
        "handback",
        lifecycle,
        flush=True,
    )
    return errors + lifecycle


def copy_range(source: Path, dest: Path, start: int, offset: int) -> None:
    with source.open("rb") as src, dest.open("r+b") as dst:
        fcntl.ioctl(
            dst, 0x4020940D, struct.pack("qQQQ", src.fileno(), start, SIZE, offset)
        )
        src.seek(start)
        dst.seek(offset)
        for _ in range(SIZE >> 24):
            data = src.read(1 << 24)
            if len(data) != 1 << 24 or dst.read(len(data)) != data:
                raise ValueError("partition copy")


def main() -> None:
    os.umask(0o077)
    identity = UUID(Path("local/state.spec").read_text().splitlines()[0])
    raw = Path("one.raw")
    seed = Path("local/state.ext4")
    if seed.stat().st_size != SIZE:
        raise ValueError("state size")
    with raw.open("xb") as disk:
        disk.truncate(SIZE + (8 << 20))
    subprocess.run(
        ["sgdisk", "-n", "1:2048:+16G", "-c", "1:frico-state", raw],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    copy_range(seed, raw, 0, OFFSET)
    initial = witness.detached_errors(raw, seed, identity, SIZE)
    if initial:
        raise SystemExit(f"preboot: {initial}")
    errors = boot(identity)
    part = Path("detached.ext4")
    part.touch(exist_ok=False)
    copy_range(raw, part, OFFSET, 0)
    storage = witness.detached_errors(raw, part, identity, SIZE)
    print("guest", errors, "detached", storage)
    if errors or storage:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
