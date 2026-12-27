# SPDX-License-Identifier: MIT
"""Guest only. Both ends of the link must belong to dummy_hcd."""

import fcntl
from fnmatch import fnmatchcase
import os
from pathlib import Path
import signal
import struct
import termios
import time


def deadline(_signum: int, _frame: object) -> None:
    raise TimeoutError("guest deadline")


def guest_mode() -> str:
    if (
        not Path("/sys/firmware/devicetree/base/compatible")
        .read_bytes()
        .startswith(b"linux,dummy-virt\0")
    ):
        raise RuntimeError("guest only")
    return Path("/proc/cmdline").read_text().split("acm.case=")[1].split()[0]


def start_receiver() -> tuple[int, int, float]:
    signal.signal(signal.SIGALRM, deadline)
    signal.alarm(90)
    monitor = os.open("/sys/kernel/debug/usb/usbmon/0u", os.O_RDONLY | os.O_NONBLOCK)
    start = time.monotonic()
    pid = os.fork()
    if not pid:
        os.execv("/receiver", ["receiver"])
    return pid, monitor, start


def configured(*, wait_for_tty: bool = True) -> tuple[int, int, float]:
    """The separate installer and export fixtures use their own products."""
    pid, monitor, start = start_receiver()
    state = Path("/sys/class/udc/dummy_udc.0/state")
    while (
        wait_for_tty and not Path("/dev/ttyACM0").exists()
    ) or state.read_text().strip() != "configured":
        if os.waitpid(pid, os.WNOHANG)[0]:
            raise RuntimeError("receiver exited before configuration")
        time.sleep(0.02)
    if wait_for_tty and not Path("/sys/class/tty/ttyACM0").resolve().is_relative_to(
        "/sys/devices/platform/dummy_hcd.0"
    ):
        raise RuntimeError("unexpected tty")
    print("configured", time.monotonic() - start)
    return pid, monitor, start


def check_rule(fd: int, port: str) -> None:
    dev = os.fstat(fd).st_rdev
    tty = Path(f"/sys/dev/char/{os.major(dev)}:{os.minor(dev)}").resolve(strict=True)
    usb = tty.parents[2]
    assert usb.name == port and usb.parent.parent == Path(
        "/sys/devices/platform/dummy_hcd.0"
    )
    fields = {
        "ACTION": "add",
        "KERNEL": tty.name,
        "SUBSYSTEM": (tty / "subsystem").resolve(strict=True).name,
        "DEVPATH": str(tty).removeprefix("/sys"),
        "KERNELS": usb.name,
        "SUBSYSTEMS": (usb / "subsystem").resolve(strict=True).name,
    }
    for name in ("idVendor", "idProduct", "product"):
        fields[f"ATTRS{{{name}}}"] = (usb / name).read_text().rstrip("\n")
    rule = Path("/root.rules").read_text().replace("1-3", port)
    for clause in rule.split(", "):
        if ":=" in clause:
            continue
        key, pattern = clause.split("==")
        value = fields.pop(key)
        assert any(fnmatchcase(value, p) for p in pattern.strip('"').split("|")), clause
    assert not fields
    print("full-root tty match", tty)


def main() -> None:
    from client import services
    from feed import feed
    from root_acm import open_root

    mode = guest_mode()
    (hub,) = Path("/sys/devices/platform/dummy_hcd.0").glob("usb[0-9]*")
    assert (hub / "maxchild").read_text().strip() == "1"
    port = (hub / "busnum").read_text().strip() + "-1"
    pid, monitor, start = (
        configured(wait_for_tty=False)
        if mode in ("idle", "nonblocking")
        else start_receiver()
    )
    if mode == "idle":
        _, code = os.waitpid(pid, 0)
        elapsed = time.monotonic() - start
        print("no host:", elapsed, code)
        assert code == 256 and 24 <= elapsed <= 36
        return
    if mode == "nonblocking":
        # Leave the configured function unopened for most of the initial window.
        time.sleep(19)
    with open_root(port) as fd:
        print("opened", port, time.monotonic() - start)
        assert (
            Path("/sys/class/udc/dummy_udc.0/state").read_text().strip() == "configured"
        )
        check_rule(fd, port)
        lines = struct.unpack("i", fcntl.ioctl(fd, termios.TIOCMGET, bytes(4)))[0]
        assert lines & termios.TIOCM_DTR
        trace = bytearray()
        while b" s 21 22 0003 " not in trace:
            try:
                trace.extend(os.read(monitor, 4096))
            except BlockingIOError:
                if time.monotonic() - start > 24:
                    raise RuntimeError("missing CDC SET_CONTROL_LINE_STATE")
                time.sleep(0.01)
        os.close(monitor)
        print("DTR and RTS observed")
        if mode == "bad":
            signal.alarm(20)
        if mode == "nonblocking":
            os.set_blocking(fd, False)
        before = termios.tcgetattr(fd)
        stream = Path("/good.gz" if mode == "nonblocking" else f"/{mode}.gz")
        try:
            feed(fd, stream, Path("/pin").read_text())
        except TimeoutError as exc:
            if mode == "broken":
                assert str(exc) == "Phoenix stopped accepting root bytes"
            elif mode == "bad":
                assert str(exc) == "guest deadline"
            else:
                raise
            assert os.waitpid(pid, os.WNOHANG) == (pid, 256)
            print("no receipt:", exc, time.monotonic() - start)
            return
        finally:
            assert os.get_blocking(fd) == (mode != "nonblocking")
            assert termios.tcgetattr(fd) == before
        assert mode in ("good", "nonblocking")
        print("root accepted after", time.monotonic() - start)
        assert "steam" in services(fd, 26)
        print("same ACM services response verified")


if __name__ == "__main__":
    main()
