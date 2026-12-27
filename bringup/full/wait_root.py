# SPDX-License-Identifier: MIT
"""Observe one direct connector before handing it to the normal ACM opener."""

from collections.abc import Generator
from contextlib import contextmanager
import errno
from pathlib import Path
import time

import root_acm


def _attribute(path: Path) -> str:
    value = path.read_text("ascii").strip()
    if not value:
        raise FileNotFoundError("USB attribute pending")
    return value


def _fastboot(device: Path) -> bool:
    config = _attribute(device / "bConfigurationValue")
    if config == "0":
        raise FileNotFoundError("USB configuration pending")
    count = _attribute(device / "bNumInterfaces")
    if config == "1" and count == "2":
        root_acm.root_control(device)
        return False
    interface = device / f"{device.name}:{config}.0"
    if count == "1" and all(
        _attribute(interface / name) == expected
        for name, expected in (
            ("bInterfaceClass", "ff"),
            ("bInterfaceSubClass", "42"),
            ("bInterfaceProtocol", "03"),
        )
    ):
        return True
    raise ValueError("unexpected USB device while waiting for Phoenix root")


@contextmanager
def wait_root(port: str, seconds: int) -> Generator[int, None, None]:
    deadline = time.monotonic() + seconds
    previous = None
    candidate = None
    departed = False
    while (left := deadline - time.monotonic()) > 0:
        try:
            device = root_acm.direct_device(port)
        except FileNotFoundError:
            departed = previous is not None
        else:
            try:
                current = root_acm.connection(device)
                if current != previous:
                    if candidate is not None and candidate != current:
                        raise ValueError("USB connection changed before identification")
                    candidate = current
                fastboot = _fastboot(device)
                if root_acm.connection(device) != current:
                    raise ValueError("USB connection changed during identification")
                if not fastboot:
                    if current == previous:
                        raise ValueError("expected a new Phoenix root connection")
                    break
                if departed or (previous is not None and current != previous):
                    raise ValueError("unexpected Fastboot replacement")
                previous = current
                candidate = None
            except OSError as exc:
                # Attributes can appear late or disappear during Fastboot detach.
                if exc.errno != errno.ENODEV and not isinstance(exc, FileNotFoundError):
                    raise
        time.sleep(min(0.05, left))
    else:
        raise TimeoutError("timed out waiting for Phoenix root transition")

    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("Phoenix root transition deadline expired")
    with root_acm.open_root(
        port, min(10, remaining), expected_connection=current
    ) as fd:
        yield fd
