# SPDX-License-Identifier: MIT
"""Host-side serial control for the isolated, offline virtual seat."""

import os
import re
import subprocess
import threading
import time


def reserve_console(argv):
    """Use QEMU stdin=PIPE, stdout=PIPE. Keep the separate root-status PTY."""
    args = list(argv)
    serials = [args[i + 1] for i, arg in enumerate(args) if arg == "-serial"]
    index = args.index("-append") + 1
    if serials != ["stdio", "pty"] or "console=ttyAMA0" not in args[index].split():
        raise ValueError("expected guest console on stdio and root-status on serial1")
    if args.count("-nic") != 1 or args[args.index("-nic") + 1] != "none" or "-netdev" in args:
        raise ValueError("offline guest required")
    args[index] += " systemd.mask=serial-getty@ttyAMA0.service"
    return args


def observe(vm, output, client, *, delay=time.sleep, open_port=os.open):
    """Drain serial0 concurrently with the two login queries on serial1.

    The caller owns the outer host deadline and QEMU process cleanup.
    """
    finish = threading.Event()
    passed = threading.Event()
    failures = []
    worker = None
    port = None
    rebooted = False

    def control(path):
        try:
            fd = open_port(path, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
            try:
                print("status", client["status"](fd, timeout=30), flush=True)
                print("login", client["login"](fd, timeout=40), flush=True)
                delay(30)
                print("login", client["login"](fd, timeout=40), flush=True)
                if not finish.is_set():
                    vm.stdin.write(b"SEAT_LOGIN_OK\n")
                    vm.stdin.flush()
                if not finish.wait(1490):
                    failures.append("guest observer deadline")
                print("final", client["login"](fd, timeout=30), flush=True)
                print("reboot", client["reboot"](fd, timeout=30), flush=True)
            finally:
                os.close(fd)
        except Exception as exc:
            failures.append(type(exc).__name__)

    for line in vm.stdout:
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
        worker and not worker.is_alive() and passed.is_set() and completed and rebooted
    ):
        raise RuntimeError(f"incomplete guest serial sequence: {failures}")


def run(argv, output, client):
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
