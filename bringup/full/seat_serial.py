# SPDX-License-Identifier: MIT
"""Host-side serial control for the isolated, offline virtual seat."""

from collections.abc import Callable, Sequence
import os
import re
import subprocess
import threading
import time
from typing import BinaryIO, Protocol, TypedDict


class Query[T](Protocol):
    def __call__(self, fd: int, /, *, timeout: float) -> T: ...


class Client(TypedDict):
    status: Query[str]
    login: Query[dict[str, object]]
    reboot: Query[str]


def reserve_console(argv: Sequence[str]) -> list[str]:
    """Use QEMU stdin=PIPE, stdout=PIPE. Keep the separate root-status PTY."""
    args = list(argv)
    serials = [args[i + 1] for i, arg in enumerate(args) if arg == "-serial"]
    index = args.index("-append") + 1
    if serials != ["stdio", "pty"] or "console=ttyAMA0" not in args[index].split():
        raise ValueError("expected guest console on stdio and root-status on serial1")
    if (
        args.count("-nic") != 1
        or args[args.index("-nic") + 1] != "none"
        or "-netdev" in args
    ):
        raise ValueError("offline guest required")
    args[index] += " systemd.mask=serial-getty@ttyAMA0.service"
    if (
        "-no-reboot" in args
        and "-no-shutdown" not in args
        and "-action" not in args
        and "rdinit=/guest-start" in args[index].split()
        and "systemd.wants=seat-journal.service" in args[index].split()
    ):
        args[index] += " frico.seat_gate=once"
    return args


def observe(
    vm: subprocess.Popen[bytes],
    output: BinaryIO,
    client: Client,
    *,
    delay: Callable[[float], None] = time.sleep,
    open_port: Callable[[str, int], int] = os.open,
    observe_until: float | None = None,
) -> None:
    """Drain serial0 concurrently with the two login queries on serial1.

    The caller owns the outer host deadline and QEMU process cleanup.
    """
    writer, reader = vm.stdin, vm.stdout
    if writer is None or reader is None:
        raise ValueError("guest stdin and stdout pipes required")
    finish = threading.Event()
    control_done = threading.Event()
    passed = threading.Event()
    gate_failed = threading.Event()
    failures: list[str] = []
    worker = None
    port = None
    rebooted = False

    def control(path: str) -> None:
        try:
            fd = open_port(path, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
            try:
                print("status", client["status"](fd, timeout=30), flush=True)
                if gate_failed.is_set():
                    return
                print("login", client["login"](fd, timeout=40), flush=True)
                if gate_failed.is_set():
                    return
                delay(30)
                if gate_failed.is_set():
                    return
                print("login", client["login"](fd, timeout=40), flush=True)
                if not finish.is_set():
                    writer.write(b"SEAT_LOGIN_OK\n")
                    writer.flush()
                remaining = (
                    1490
                    if observe_until is None
                    else max(0, observe_until - time.monotonic())
                )
                if not finish.wait(remaining):
                    failures.append("guest observer deadline")
                if gate_failed.is_set():
                    return
                print("final", client["login"](fd, timeout=30), flush=True)
                print("reboot", client["reboot"](fd, timeout=30), flush=True)
                control_done.set()
            finally:
                os.close(fd)
        except (OSError, RuntimeError, ValueError) as exc:
            failures.append(type(exc).__name__)

    for line in reader:
        output.write(line)
        output.flush()
        match = re.search(
            rb"char device redirected to (/dev/pts/[0-9]+) \(label serial1\)", line
        )
        if match and port is None:
            port = os.fsdecode(match[1])
        if b"SEAT_OBSERVE" in line and worker is None:
            if port is None:
                raise RuntimeError("serial1 PTY missing")
            worker = threading.Thread(target=control, args=(port,), daemon=True)
            worker.start()
        if b"LOGIN_GATE_PASSED" in line:
            passed.set()
        if b"LOGIN_GATE_FAILED" in line:
            failures.append("login gate failed")
            gate_failed.set()
            finish.set()
        if b"SEAT_FINISH" in line:
            finish.set()
        if b"reboot: Restarting system" in line:
            rebooted = True
    completed = finish.is_set()
    finish.set()
    if worker is not None:
        worker.join(timeout=5)
    if failures or not (
        worker
        and not worker.is_alive()
        and control_done.is_set()
        and passed.is_set()
        and completed
        and rebooted
    ):
        raise RuntimeError(f"incomplete guest serial sequence: {failures}")


def run(argv: Sequence[str], output: BinaryIO, client: Client) -> None:
    with subprocess.Popen(
        reserve_console(argv),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    ) as vm:
        timer = threading.Timer(1800, vm.terminate)
        timer.start()
        try:
            observe(vm, output, client)
            if vm.wait() != 0:
                raise RuntimeError("QEMU exited unsuccessfully")
        finally:
            timer.cancel()
            if vm.poll() is None:
                vm.terminate()
