# SPDX-License-Identifier: MIT
"""Fixed Linux-only Android transport for the native stock user proof."""

from __future__ import annotations

from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass
import fcntl
import json
import os
from pathlib import Path
import re
import selectors
import socket
import stat
import subprocess
import time
from typing import BinaryIO

from bringup.image import virt_boot

from ._board_layer import F_ADD_SEALS, REQUIRED_SEALS
from ._native_boot_contract import NativeBootError
from ._native_disk_image import digest_span, sealed_snapshot
from ._native_user import require_user_image
from .guest_compose import regular_at
from .native_boot import _NativeSerialRun
from .runner import MAX_CONSOLE_BYTES

_QEMU = "/usr/bin/qemu-system-aarch64"
_MACHINE = "virt,gic-version=3,secure=off,virtualization=off,dtb-randomness=off"
_VERIFY = "/inputs/android-verify"
_USB_VERIFY = (
    540016,
    "26bb84fd868ee8dc1aaa807c6ba16837ed2eae9c49e69f755098be1aabd8429a",
)
_PACK = "/usr/bin/mkbootimg"
_TOOLS = {
    _VERIFY: "b7e42a32b16093987e2e924162cb13c4e7a04a3115ad30560e168206db6af73b",
    _QEMU: "17fb64491f9d032d77bce2a475e35f536e0ca3a33a9be32cc8584f6def2a2e68",
    _PACK: "37d84b3d162e0bc62e36c1f4e1c63c85ea0caa9f29be023eb2f8efe006ad948c",
    "/usr/share/android-tools/mkbootimg/gki/generate_gki_certificate.py": "1bb1feec68a13da18d581aa2c631798f86f6bc10b55d587b2dd31446a0f8a203",
}
_ENV = {
    "LC_ALL": "C",
    "PATH": "/usr/bin",
    "PYTHONDONTWRITEBYTECODE": "1",
    "PYTHONNOUSERSITE": "1",
}
_ARGS = (
    (Path(__file__).resolve().parents[1] / "android-verify/args.txt")
    .read_bytes()
    .removesuffix(b"\n")
    .decode("ascii")
)
_RAW = (142133256, "0a8024d8bec4719f307618d3ea1e2e97e5c6ff01734499c12abc1b87320175dc")
_DT = "450755e6e03c93ddf3fa037d8363335887da25ea33aacb328815caaa6841e01d"
_SETUP = (
    *virt_boot.SETUP[:-1],
    b"env set bootargs",
    b"bootm 43fff000 43fff000 40000000",
)
_TIMEOUT = 120
_PROMPT = re.compile(rb"(?:\A|(?<=[\r\n]))=> ")
_READY = re.compile(rb"(?m)^FRICO_VM_HANDSHAKE_READY\r?\n")


@dataclass
class AndroidCapture(virt_boot.Capture):
    """Owned by the caller, including on timeout or validation failure."""

    nonce: str = ""
    initrd_bytes: int = 0
    initrd_sha256: str = ""
    image_sha256: str = ""
    image_bytes: int = 0
    verifier_sha256: str = ""
    layout: str = ""
    sent: bool = False


def _path(fd: int) -> str:
    return f"/proc/self/fd/{fd}"


def _sha(stream: BinaryIO) -> str:
    result = digest_span(stream, 0, os.fstat(stream.fileno()).st_size)
    stream.seek(0)
    return result


def _isolated(args: list[str]) -> list[str]:
    """No source tree, bundle, private disk, firmware or parent procfs in helpers."""
    base = [
        "/usr/bin/bwrap",
        "--unshare-all",
        "--die-with-parent",
        "--ro-bind",
        "/usr",
        "/usr",
        "--symlink",
        "usr/bin",
        "/bin",
        "--symlink",
        "usr/lib",
        "/lib64",
        "--symlink",
        "usr/lib",
        "/lib",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
    ]
    if args[0] == _VERIFY:
        base.extend(["--ro-bind", _VERIFY, _VERIFY])
    return [*base, "--", *args]


@contextmanager
def _snapshot(path: Path, size: int, pin: str) -> Generator[int, None, None]:
    with (
        regular_at(
            -100, str(path.absolute()), failure="expected a regular input"
        ) as source,
        sealed_snapshot(source, size=size, sha256=pin) as held,
    ):
        yield held.fileno()


@contextmanager
def _generated(
    args: list[str], fds: tuple[int, ...], limit: int
) -> Generator[BinaryIO, None, None]:
    fd = os.memfd_create("native-android", os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
    with os.fdopen(fd, "wb"):
        subprocess.run(
            _isolated([arg.replace("{out}", _path(fd)) for arg in args]),
            pass_fds=(*fds, fd),
            env=_ENV,
            cwd="/",
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            check=True,
            timeout=30,
        )
        if not 0 < os.fstat(fd).st_size <= limit:
            raise NativeBootError("Invalid generated length")
        fcntl.fcntl(fd, F_ADD_SEALS, REQUIRED_SEALS)
        readonly = os.open(_path(fd), os.O_RDONLY | os.O_CLOEXEC)
    with os.fdopen(readonly, "rb") as result:
        yield result


def _platform(machine: str) -> list[str]:
    return [
        _QEMU,
        "-no-user-config",
        "-nodefaults",
        "-machine",
        machine,
        "-accel",
        "tcg,thread=single",
        "-cpu",
        "cortex-a76",
        "-smp",
        "2",
        "-m",
        "768M",
        "-display",
        "none",
        "-nic",
        "none",
    ]


def _dump() -> list[str]:
    # QEMU atomically renames a sibling file. Only the helper's private tmpfs
    # can provide that; forward the finished DT into the anonymous output.
    return [
        "/bin/sh",
        "-ec",
        '"$@" && cat /tmp/virt.dtb > {out}',
        "dumpdtb",
        *_platform(_MACHINE + ",dumpdtb=/tmp/virt.dtb"),
        "-S",
        "-serial",
        "null",
        "-monitor",
        "none",
    ]


def _pack(kernel: int, rd: int, dt: int) -> list[str]:
    return [
        _PACK,
        "--header_version",
        "2",
        "--pagesize",
        "4096",
        "--base",
        "0",
        "--tags_offset",
        "0",
        "--kernel_offset",
        "0x44000000",
        "--ramdisk_offset",
        "0x55000000",
        "--dtb_offset",
        "0x57000000",
        "--board",
        "native-virt",
        "--cmdline",
        _ARGS,
        "--kernel",
        _path(kernel),
        "--ramdisk",
        _path(rd),
        "--dtb",
        _path(dt),
        "--output",
        "{out}",
    ]


@contextmanager
def _image(
    c: AndroidCapture, kernel: Path, initrd: Path, *, usb_root: bool = False
) -> Generator[int, None, None]:
    c.verifier_sha256 = check_tools(usb_root=usb_root)
    if not 0 < c.initrd_bytes <= 16 << 20:
        raise NativeBootError("Bootstrap outside XIP layout")
    with _generated(_dump(), (), 1 << 20) as tree:
        if _sha(tree) != _DT:
            raise NativeBootError("Unexpected QEMU DT")
        dt = tree.fileno()
        with (
            _snapshot(kernel, *_RAW) as raw,
            _snapshot(initrd, c.initrd_bytes, c.initrd_sha256) as rd,
            _generated(_pack(raw, rd, dt), (raw, rd, dt), 160 << 20) as image,
        ):
            c.image_sha256 = _sha(image)
            c.image_bytes = os.fstat(image.fileno()).st_size
            _require_pair(c, usb_root=usb_root)
            result = subprocess.run(
                _isolated([_VERIFY, c.initrd_sha256]),
                stdin=image,
                stdout=subprocess.PIPE,
                env=_ENV,
                cwd="/",
                timeout=30,
                check=True,
            )
            if result.stdout != (c.image_sha256 + "\n").encode():
                raise NativeBootError("Android validator digest mismatch")
            image.seek(0)
            yield image.fileno()


def _tool_identity(path: str) -> tuple[int, str]:
    try:
        with Path(path).open("rb") as tool:
            info = os.fstat(tool.fileno())
            if not stat.S_ISREG(info.st_mode) or (
                path == _VERIFY and not info.st_mode & 0o111
            ):
                raise NativeBootError("Invalid Android tool")
            return info.st_size, _sha(tool)
    except OSError as exc:
        raise NativeBootError("Missing or unreadable Android tool") from exc


def _verifier(*, usb_root: bool) -> str:
    if type(usb_root) is not bool:
        raise NativeBootError("Invalid Android storage profile")
    identity = _tool_identity(_VERIFY)
    if identity == (540184, _TOOLS[_VERIFY]) or (usb_root and identity == _USB_VERIFY):
        return identity[1]
    raise NativeBootError("Unqualified Android verifier")


def _require_pair(c: AndroidCapture, *, usb_root: bool) -> None:
    # Standalone NVMe transcript fixtures use the original build only.
    actual = _verifier(usb_root=usb_root)
    if (usb_root or c.verifier_sha256) and actual != c.verifier_sha256:
        raise NativeBootError("Android verifier changed since preflight")


def check_tools(*, usb_root: bool = False) -> str:
    verifier = _verifier(usb_root=usb_root)
    for path, pin in _TOOLS.items():
        if path != _VERIFY and _tool_identity(path)[1] != pin:
            raise NativeBootError("Unqualified Android tool")
    return verifier


def _command(
    loader: int, image: int, root: int, peer: int, *, usb_root: bool = False
) -> list[str]:
    controller, storage = (
        (
            "qemu-xhci,id=xhci",
            "usb-storage,bus=xhci.0,port=1,drive=frico-native-raw,removable=on,serial=FRICO-USB-ROOT-1",
        )
        if usb_root
        else (
            "nvme,id=nvme0,serial=frico-native-rootfs",
            "nvme-ns,drive=frico-native-raw,bus=nvme0,nsid=1",
        )
    )
    return [
        *_platform(_MACHINE),
        "-serial",
        "stdio",
        "-chardev",
        f"socket,id=control,fd={peer}",
        "-mon",
        "chardev=control,mode=control",
        "-action",
        "reboot=shutdown,shutdown=poweroff,panic=exit-failure",
        "-bios",
        _path(loader),
        "-device",
        f"loader,file={_path(image)},addr=0x43fff000,force-raw=on",
        "-blockdev",
        json.dumps(
            {
                "driver": "file",
                "node-name": "frico-native-file",
                "filename": _path(root),
                "read-only": True,
            }
        ),
        "-blockdev",
        json.dumps(
            {
                "driver": "raw",
                "node-name": "frico-native-raw",
                "file": "frico-native-file",
                "read-only": True,
            }
        ),
        "-device",
        controller,
        "-device",
        storage,
    ]


def _collect(
    guest: subprocess.Popen[bytes],
    control: socket.socket,
    c: AndroidCapture,
    deadline: float,
) -> None:
    assert guest.stdin and guest.stdout and guest.stderr
    control.settimeout(1)
    control.sendall(b'{"execute":"qmp_capabilities"}\n')
    issued = 0
    offset = 0
    with selectors.DefaultSelector() as ready:
        for stream, buf in (
            (guest.stdout, c.console),
            (guest.stderr, c.stderr),
            (control, c.qmp),
        ):
            ready.register(stream, selectors.EVENT_READ, buf)
        while ready.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise NativeBootError("Android guest timed out")
            for key, _ in ready.select(remaining):
                data = os.read(key.fd, 8192)
                if not data:
                    ready.unregister(key.fd)
                    continue
                buf = key.data
                room = MAX_CONSOLE_BYTES - len(buf)
                buf.extend(data[:room])
                if len(data) > room:
                    raise NativeBootError("Android evidence overflow")
                if buf is not c.console:
                    continue
                if not offset:
                    if b"Hit any key to stop autoboot:" in c.console:
                        guest.stdin.write(b" ")
                        guest.stdin.flush()
                        offset = len(c.console)
                    continue

                # Keep the preceding byte visible across reads. A read
                # boundary alone cannot turn a linker arrow into a prompt.
                previous = len(c.console) - len(data)
                if _PROMPT.search(c.console, max(offset, previous - 2)):
                    if issued == len(_SETUP):
                        raise NativeBootError("Returned to U-Boot")
                    guest.stdin.write(_SETUP[issued] + b"\r")
                    guest.stdin.flush()
                    issued += 1
                    offset = len(c.console)
                if issued != len(_SETUP):
                    continue
                start = max(offset, previous - len(b"FRICO_VM_HANDSHAKE_READY\r"))
                for marker in _READY.finditer(c.console, start):
                    if marker.end() <= previous:
                        continue
                    if c.sent:
                        raise NativeBootError("Repeated handshake request")
                    guest.stdin.write(f"FRICO_PING {c.nonce}\n".encode("ascii"))
                    guest.stdin.flush()
                    c.sent = True
    guest.wait(timeout=max(0, deadline - time.monotonic()))


def validate(c: AndroidCapture, *, usb_root: bool = False) -> _NativeSerialRun:
    start, end = c.launched_ns, c.completed_ns
    if (
        type(start) is not int
        or type(end) is not int
        or not 0 < end - start <= _TIMEOUT * 10**9
        or type(c.exit_code) is not int
        or c.exit_code != 0
        or not c.sent
        or max(len(c.console), len(c.stderr), len(c.qmp)) > MAX_CONSOLE_BYTES
    ):
        raise NativeBootError("Invalid guest completion")
    virt_boot.shutdown(bytes(c.qmp), bytes(c.stderr))
    stamp = json.loads(c.qmp.splitlines()[-1])["timestamp"]
    if not start <= stamp["seconds"] * 10**9 + stamp["microseconds"] * 1000 <= end:
        raise NativeBootError("Shutdown outside guest interval")
    prompts = [line for line in c.console.splitlines() if line.startswith(b"=> ")]
    if prompts != [b"=> " + cmd for cmd in _SETUP] or not 0 <= c.console.find(
        b"Hit any key to stop autoboot:"
    ) < c.console.find(prompts[0]):
        raise NativeBootError("Unexpected serial commands")
    _require_pair(c, usb_root=usb_root)
    c.layout = (
        subprocess.run(
            _isolated([_VERIFY, "serial", str(c.initrd_bytes), c.nonce]),
            input=bytes(c.console),
            stdout=subprocess.PIPE,
            check=True,
            env=_ENV,
            cwd="/",
            timeout=10,
        )
        .stdout.decode("ascii")
        .strip()
    )
    return _NativeSerialRun(
        c.console.decode(), False, True, c.exit_code, False, (end - start) / 1e9
    )


def run_android(
    c: AndroidCapture,
    kernel: Path,
    initrd: Path,
    size: int,
    pin: str,
    disk: Path,
    disk_bytes: int,
    disk_pin: str,
    nonce: str,
    *,
    usb_root: bool = False,
) -> list[str]:
    require_user_image(disk_bytes, disk_pin)
    c.nonce, c.initrd_bytes, c.initrd_sha256 = nonce, size, pin
    with (
        _image(c, kernel, initrd, usb_root=usb_root) as image,
        _snapshot(Path("/inputs/u-boot.bin"), *virt_boot.LOADER) as loader,
        _snapshot(disk, disk_bytes, disk_pin) as root,
    ):
        control, peer = socket.socketpair()
        with control, peer:
            cmd = _command(loader, image, root, peer.fileno(), usb_root=usb_root)
            c.launched_ns = time.time_ns()
            deadline = time.monotonic() + _TIMEOUT
            with subprocess.Popen(
                cmd,
                pass_fds=(loader, image, root, peer.fileno()),
                cwd="/",
                env=_ENV,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            ) as guest:
                try:
                    c.pid = guest.pid
                    peer.close()
                    _collect(guest, control, c, deadline)
                finally:
                    if guest.poll() is None:
                        guest.kill()
                    c.exit_code = guest.wait(timeout=5)
                    c.completed_ns = time.time_ns()
    return cmd
