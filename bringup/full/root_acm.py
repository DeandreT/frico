# SPDX-License-Identifier: MIT
"""Open one direct Phoenix full-root ACM connection on Linux."""

from collections.abc import Generator
from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import re
import stat
import termios
import time

_SYS = Path("/sys")


def _node(name: str) -> Path:
    return Path("/dev") / name


def _endpoint(port: str) -> tuple[Path, int, int]:
    devices = _SYS / "bus/usb/devices"
    device = (devices / port).resolve(strict=True)
    hub = (devices / ("usb" + port.split("-")[0])).resolve(strict=True)
    if device != hub / port:
        raise ValueError("not the requested direct USB port")
    generation = device.stat().st_ino
    control = device / f"{port}:1.0"
    data = device / f"{port}:1.1"
    for path, expected in (
        (device / "idVendor", "1d6b"),
        (device / "idProduct", "0104"),
        (device / "product", "Frico Phoenix root"),
        (device / "bConfigurationValue", "1"),
        (device / "bNumInterfaces", "2"),
        (control / "bInterfaceClass", "02"),
        (control / "bInterfaceSubClass", "02"),
        (data / "bInterfaceClass", "0a"),
    ):
        value = path.read_text("ascii").rstrip("\n")
        if path.name == "bConfigurationValue" and value.strip() in ("", "0"):
            raise FileNotFoundError("waiting for USB configuration")
        if (value if path.name == "product" else value.strip()) != expected:
            raise ValueError("expected the single-function Frico Phoenix root gadget")
    ports = [
        p for p in (control / "tty").iterdir() if re.fullmatch(r"ttyACM[0-9]+", p.name)
    ]
    if not ports:
        raise FileNotFoundError("waiting for cdc_acm")
    if len(ports) != 1:
        raise ValueError("ambiguous Phoenix root tty")
    tty = ports[0]
    if (_SYS / "class/tty" / tty.name).resolve(strict=True) != tty:
        raise ValueError("tty is not on the selected control interface")
    dev = os.makedev(*map(int, (tty / "dev").read_text("ascii").split(":")))
    node = _node(tty.name)
    meta = node.lstat()
    if not stat.S_ISCHR(meta.st_mode) or meta.st_rdev != dev:
        raise ValueError("tty device number mismatch")
    return node, dev, generation


@contextmanager
def open_root(port: str, timeout: float = 10) -> Generator[int, None, None]:
    """Call on transition to the root gadget. Never reopen after a successful open."""
    if not re.fullmatch(r"[1-9][0-9]*-[1-9][0-9]*", port) or not 0 < timeout <= 20:
        raise ValueError("expected a direct USB port and a timeout in (0, 20] seconds")
    deadline = time.monotonic() + timeout
    selected = None
    while True:
        try:
            endpoint = _endpoint(port)
            if selected is not None and selected != endpoint:
                raise ValueError(
                    "Phoenix root connection changed while waiting for access"
                )
            selected = endpoint
            node, dev, _ = endpoint
            fd = os.open(node, os.O_RDWR | os.O_NONBLOCK | os.O_NOCTTY | os.O_NOFOLLOW)
            break
        except (FileNotFoundError, PermissionError) as exc:
            # Node creation and the permission grant can follow USB enumeration.
            left = deadline - time.monotonic()
            if left <= 0:
                if isinstance(exc, PermissionError):
                    raise PermissionError(
                        "no read/write access to Phoenix root ACM; check the scoped tty rule"
                    ) from None
                raise TimeoutError(
                    "Phoenix root ACM did not enumerate; check the direct port and cdc_acm"
                ) from None
            time.sleep(min(0.05, left))
    try:
        if time.monotonic() >= deadline:
            raise TimeoutError("Phoenix root ACM open deadline expired")
        if os.fstat(fd).st_rdev != dev or _endpoint(port) != endpoint:
            raise ValueError("Phoenix root connection changed during open")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.ioctl(fd, termios.TIOCEXCL)
        os.set_blocking(fd, True)
        yield fd
    finally:
        os.close(fd)
