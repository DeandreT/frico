# SPDX-License-Identifier: MIT
"""Observe the running Phoenix bootloader trial on a direct Linux USB port."""

import argparse
import fcntl
import os
from pathlib import Path
import re
import select
import stat
import sys
import termios
import time
import tty

_SYS = Path("/sys")
_BEACON = b"FRICO_TRIAL PID1 board=phoenix pid=1 udc=configured return=bootloader\n"
_RETURN = b"FRICO_PID1_REBOOT_BOOTLOADER\n"


def _node(name: str) -> Path:
    return Path("/dev") / name


def _endpoint(port: str) -> tuple[Path, int, int]:
    if not re.fullmatch(r"[1-9][0-9]*-[1-9][0-9]*", port):
        raise ValueError("expected a direct USB port such as 1-3")
    devices = _SYS / "bus/usb/devices"
    device = (devices / port).resolve(strict=True)
    hub = (devices / ("usb" + port.split("-")[0])).resolve(strict=True)
    if device != hub / port:
        raise ValueError("not the selected direct USB port")
    generation = device.stat().st_ino
    for name, expected in (
        ("idVendor", "1d6b"),
        ("idProduct", "0104"),
        ("manufacturer", "Frico"),
        ("product", "Frico Phoenix bootloader trial"),
        ("bConfigurationValue", "1"),
        ("bNumInterfaces", "4"),
    ):
        value = (device / name).read_bytes().removesuffix(b"\n").decode("ascii")
        if (value.strip() if name.startswith("b") else value) != expected:
            raise ValueError(f"unexpected trial gadget {name}")

    # ConfigFS links ACM first, then NCM. Only interface 0 owns the tty.
    for index, (kind, subclass) in enumerate(
        (("02", "02"), ("0a", "00"), ("02", "0d"), ("0a", "00"))
    ):
        interface = device / f"{port}:1.{index}"
        if (
            interface.resolve(strict=True) != interface
            or (interface / "bInterfaceClass").read_text("ascii").strip() != kind
            or (interface / "bInterfaceSubClass").read_text("ascii").strip() != subclass
        ):
            raise ValueError(f"unexpected trial USB interface {index}")
    control = device / f"{port}:1.0/tty"
    ports = [p for p in control.iterdir() if re.fullmatch(r"ttyACM[0-9]+", p.name)]
    if len(ports) != 1:
        raise ValueError("expected one trial ACM tty")
    port_tty = ports[0]
    if (_SYS / "class/tty" / port_tty.name).resolve(strict=True) != port_tty:
        raise ValueError("trial tty does not belong to ACM control")
    dev = os.makedev(*map(int, (port_tty / "dev").read_text("ascii").split(":")))
    node = _node(port_tty.name)
    meta = node.lstat()
    if not stat.S_ISCHR(meta.st_mode) or meta.st_rdev != dev:
        raise ValueError("trial tty device number mismatch")
    return node, dev, generation


def _observe(fd: int, deadline: float) -> None:
    line = bytearray()
    while (left := deadline - time.monotonic()) > 0:
        if not select.select([fd], [], [], left)[0]:
            break
        data = os.read(fd, 512)
        if not data:
            raise OSError("trial disconnected before PID 1 beacon")
        for byte in data:
            # Keep an overlong line invalid through its LF, including any suffix.
            if len(line) <= len(_BEACON):
                line.append(byte)
            if byte == 10:
                if line == _BEACON:
                    return
                line.clear()
    raise TimeoutError("no complete trial PID 1 beacon")


def _request(fd: int) -> None:
    deadline = time.monotonic() + 2
    pending = _RETURN
    while pending:
        left = deadline - time.monotonic()
        if left <= 0 or not select.select([], [fd], [], left)[1]:
            raise TimeoutError("trial return write timed out")
        written = os.write(fd, pending)
        if not written:
            raise OSError("trial disconnected during return write")
        pending = pending[written:]


def observe(port: str, *, request_return: bool = False, timeout: float = 10) -> None:
    endpoint = _endpoint(port)
    node, dev, _ = endpoint
    fd = os.open(node, os.O_RDWR | os.O_NONBLOCK | os.O_NOCTTY | os.O_NOFOLLOW)
    try:
        if os.fstat(fd).st_rdev != dev or _endpoint(port) != endpoint:
            raise ValueError("trial connection changed during open")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.ioctl(fd, termios.TIOCEXCL)
        original = termios.tcgetattr(fd)
        try:
            tty.setraw(fd, termios.TCSANOW)
            termios.tcflush(fd, termios.TCIFLUSH)
            _observe(fd, time.monotonic() + timeout)
            print(_BEACON.decode("ascii"), end="", flush=True)
            if request_return:
                if _endpoint(port) != endpoint:
                    raise ValueError("trial connection changed before request")
                _request(fd)
                print("Return request sent; next boot unconfirmed.", flush=True)
        finally:
            # A hung-up tty cannot be restored; keep the disconnect diagnostic.
            if os.isatty(fd):
                termios.tcsetattr(fd, termios.TCSANOW, original)
    finally:
        os.close(fd)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("port", help="trusted direct USB port, e.g. 1-3")
    parser.add_argument(
        "--reboot-bootloader",
        action="store_true",
        help="request return only after receiving the exact trial beacon",
    )
    args = parser.parse_args(argv)
    try:
        observe(args.port, request_return=args.reboot_bootloader)
    except (OSError, ValueError, termios.error) as exc:
        print(f"Trial ACM: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
