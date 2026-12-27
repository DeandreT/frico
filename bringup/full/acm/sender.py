# SPDX-License-Identifier: MIT
"""Guest only. Both ends of the link must belong to dummy_hcd."""

from collections.abc import Generator
from contextlib import contextmanager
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


@contextmanager
def source(mode: str, fd: int) -> Generator[Path, None, None]:
    if mode != "full":
        yield Path("/good.gz" if mode == "nonblocking" else f"/{mode}.gz")
        return
    # The virtual disk is sector aligned. Give the unmodified feeder exact EOF.
    size = int(Path("/stream-size").read_text())
    assert Path("/sys/block/vda/ro").read_text().strip() == "1"
    assert int(Path("/sys/block/vda/size").read_text()) == (size + 511) // 512
    reader, writer = os.pipe()
    child = os.fork()
    if not child:
        os.close(fd)
        os.close(reader)
        started = time.monotonic()
        with open("/dev/vda", "rb") as disk, os.fdopen(writer, "wb") as pipe:
            sent = 0
            while sent < size:
                data = disk.read(min(size - sent, 256 * 1024))
                if not data:
                    raise EOFError("short source disk")
                sent += pipe.write(data)
                if sent % (512 << 20) == 0 or sent == size:
                    print("source bytes", sent, "seconds", time.monotonic() - started)
            assert disk.read(512) == bytes(-size % 512)
        os._exit(0)
    os.close(writer)
    try:
        yield Path(f"/proc/self/fd/{reader}")
    finally:
        os.close(reader)
        _, status = os.waitpid(child, 0)
    assert status == 0


def observe_mount() -> None:
    (mount,) = (
        line.split()
        for line in Path("/proc/mounts").read_text().splitlines()
        if line.split()[1] == "/system"
    )
    assert mount[2] == "btrfs" and {"ro", "subvolid=5"} <= set(mount[3].split(","))
    disk = Path(mount[0])
    assert disk in Path("/dev").glob("zram[0-9]*")
    block = Path("/sys/block") / disk.name
    assert (block / "ro").read_text().strip() == "1"
    assert int((block / "disksize").read_text()) == 5 << 30
    assert os.statvfs("/system").f_flag & os.ST_RDONLY
    binary_path = Path("/system/usr/lib/systemd/systemd").resolve(strict=True)
    assert binary_path.is_relative_to("/system") and binary_path.is_file()
    with binary_path.open("rb") as binary:
        assert binary.read(4) == b"\x7fELF"
    print(
        "read-only Btrfs ELF verified; zram mm_stat",
        (block / "mm_stat").read_text().strip(),
    )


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
        if mode == "full":
            signal.alarm(5600)
        try:
            with source(mode, fd) as stream:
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
        assert mode in ("good", "nonblocking", "full")
        print("root accepted after", time.monotonic() - start)
        assert "steam" in services(fd, 26)
        if mode == "full":
            print("services after", time.monotonic() - start)
            observe_mount()
        print("same ACM services response verified")


if __name__ == "__main__":
    main()
