# SPDX-License-Identifier: MIT
"""Build and feed a dedicated single-partition Phoenix installer."""

import argparse
import gzip
import hashlib
import hmac
import os
from pathlib import Path
import select
import stat
import struct
import termios
import tty
import uuid

BLOCK = 4 << 20
HEADER = struct.Struct("<8sBQ32s16s")


def sha(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def payload(media: Path, boot: bool) -> Path:
    return media / ("boot.img" if boot else "state.ext4")


def plan(path: Path, boot: bool, geometry: bytes, identity: bytes) -> bytes:
    size = path.stat().st_size
    if (
        not path.is_file()
        or not 0 < size <= (128 << 20 if boot else 1 << 40)
        or size % 4096
    ):
        raise ValueError("invalid installation extent")
    result = bytearray(HEADER.pack(b"FRICOI01", boot, size, sha(geometry), identity))
    zero = bytes(BLOCK)
    with path.open("rb") as source:
        for offset in range(0, size, BLOCK):
            data = source.read(BLOCK)
            if len(data) != min(size - offset, BLOCK):
                raise ValueError("media length changed")
            result.extend(bytes(32) if data == zero else sha(data))
    return bytes(result)


def prepare(
    media: Path,
    root: Path,
    geometry: Path,
    bundle: Path,
    init: Path,
    output: Path,
    boot: bool,
) -> None:
    package(bundle, init, output, inspected_plan(media, root, geometry, boot))


def inspected_plan(media: Path, root: Path, geometry: Path, boot: bool) -> bytes:
    from provision import inspect, layout

    files = [
        root,
        geometry,
        media / "state.ext4",
        media / "boot.img",
        media / "state.spec",
        media / "initramfs.gz",
    ]

    def snapshot() -> list[tuple[int, int, int, int]]:
        return [
            (s.st_dev, s.st_ino, s.st_size, s.st_ctime_ns)
            for s in map(Path.stat, files)
        ]

    before = snapshot()
    target = layout(geometry, None)
    rows = geometry.read_bytes()
    if not rows.endswith(b"\n"):
        raise ValueError("use the original geometry.txt")
    inspect(media, root, target, 0)
    identity = uuid.UUID(
        (media / "state.spec").read_text("ascii").splitlines()[0]
    ).bytes
    raw = plan(payload(media, boot), boot, rows, identity)
    if snapshot() != before:
        raise ValueError("inputs changed during preparation")
    return raw


def package(bundle: Path, init: Path, output: Path, raw: bytes) -> None:
    from frico_vm.initramfs import CpioEntry, encode_cpio_newc
    from pack import entries, kernel_inputs, wrap_boot

    from frico_system.native_boundary import verify_static_aarch64_elf

    binary = init.read_bytes()
    verify_static_aarch64_elf("exec_4m", binary)
    if (
        b"FRICO_INSTALL_V1\n" not in binary
        and b"fixture input must be read-only" not in binary
    ):
        raise ValueError("expected installer init")
    kernel, dtb = kernel_inputs(bundle / "board", False)
    key = os.urandom(32)
    output.mkdir(mode=0o700)
    archive = entries(None, [])
    archive.append(CpioEntry("init", stat.S_IFREG | 0o755, binary))
    for name, value in (("install.key", key), ("install.plan", raw)):
        (output / name).write_bytes(value)
        archive.append(CpioEntry(name, stat.S_IFREG | 0o400, value))
    ramdisk = gzip.compress(encode_cpio_newc(archive), compresslevel=6, mtime=0)
    (output / "initramfs.gz").write_bytes(ramdisk)
    wrap_boot(output, kernel, dtb, ramdisk)


def send(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        if not select.select([], [fd], [], 180)[1]:
            raise TimeoutError("installer stopped receiving")
        count = os.write(fd, view[:262144])
        if not count:
            raise OSError("short transfer")
        view = view[count:]


def read(fd: int, size: int, timeout: int = 90) -> bytes:
    result = bytearray()
    while len(result) < size:
        if not select.select([fd], [], [], timeout)[0]:
            raise TimeoutError("no installer response")
        data = os.read(fd, size - len(result))
        if not data:
            raise EOFError("installer disconnected")
        result.extend(data)
    return bytes(result)


def feed(
    fd: int, path: Path, raw: bytes, key: bytes, boot: bool, *, restore: bool = False
) -> None:
    magic, role, length, _, _ = HEADER.unpack_from(raw)
    if (
        magic != (b"FRICOR01" if restore else b"FRICOI01")
        or (restore and not boot)
        or role != int(boot)
        or len(key) != 32
        or len(raw)
        != HEADER.size + 32 * ((length + BLOCK - 1) // BLOCK) + (128 if restore else 0)
        or not path.is_file()
        or path.stat().st_size != length
    ):
        raise ValueError("installer operation or payload mismatch")
    host = os.urandom(32)
    send(fd, b"!" + host)
    expected = b"FRICO_INSTALL_V1\n" + sha(raw)
    if read(fd, len(expected)) != expected:
        raise ValueError("wrong installer plan")
    challenge = read(fd, 32)

    def tag(label: bytes) -> bytes:
        return hmac.digest(key, label + sha(raw) + host + challenge, "sha256")

    if not hmac.compare_digest(read(fd, 32), tag(b"hello")):
        raise ValueError("unauthenticated installer")
    with path.open("rb") as source:
        send(fd, tag(b"write"))
        for index, offset in enumerate(range(0, length, BLOCK)):
            pos = HEADER.size + index * 32
            digest = raw[pos : pos + 32]
            if digest != bytes(32):
                source.seek(offset)
                data = source.read(BLOCK)
                if sha(data) != digest:
                    raise ValueError(f"payload changed at {offset}")
                send(fd, data)
    if not hmac.compare_digest(read(fd, 32, 7200), tag(b"verified")):
        raise ValueError("invalid readback receipt")
    send(fd, b".")


def main() -> None:
    os.umask(0o077)
    cli = argparse.ArgumentParser(description=__doc__)
    actions = cli.add_subparsers(dest="command", required=True)
    build = actions.add_parser("prepare")
    deliver = actions.add_parser("feed")
    for cmd in (build, deliver):
        cmd.add_argument("--media", type=Path, required=True)
        cmd.add_argument("--installer", type=Path, required=True)
        role = cmd.add_mutually_exclusive_group(required=True)
        role.add_argument("--replace-boot", action="store_true")
        role.add_argument("--erase-userdata", action="store_true")
    for name in ("geometry", "root", "bundle", "init"):
        build.add_argument("--" + name, type=Path, required=True)
    deliver.add_argument("--acm", type=Path, required=True)
    a = cli.parse_args()
    if a.command == "prepare":
        prepare(
            a.media, a.root, a.geometry, a.bundle, a.init, a.installer, a.replace_boot
        )
        return
    transfer(a.acm, a.installer, payload(a.media, a.replace_boot), a.replace_boot)


def transfer(
    acm: Path,
    directory: Path,
    path: Path,
    boot: bool,
    *,
    restore_plan: bytes | None = None,
) -> None:
    raw = (directory / "install.plan").read_bytes()
    if restore_plan is not None and raw != restore_plan:
        raise ValueError("wrong restore installer")
    key = (directory / "install.key").read_bytes()
    with acm.open("r+b", buffering=0) as port:
        fd = port.fileno()
        old = termios.tcgetattr(fd)
        try:
            tty.setraw(fd)
            os.set_blocking(fd, False)
            feed(fd, path, raw, key, boot, restore=restore_plan is not None)
        finally:
            termios.tcsetattr(fd, termios.TCSANOW, old)
    print("Verified on target:", "boot" if boot else "userdata", sha(raw).hex())


if __name__ == "__main__":
    main()
