# SPDX-License-Identifier: MIT
"""Build and feed a dedicated single-partition Phoenix installer."""

import argparse
from collections.abc import Callable
from contextlib import ExitStack
import gzip
import hashlib
import hmac
import os
from pathlib import Path
import select
import stat
import struct
import sys
import termios
import tty
from typing import BinaryIO

BLOCK = 4 << 20
HEADER = struct.Struct("<8sBQ32s16s")


def sha(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def payload(media: Path, boot: bool) -> Path:
    return media / ("boot.img" if boot else "state.ext4")


def plan(
    path: Path, boot: bool, geometry: bytes, identity: bytes, *, spec: bytes = b""
) -> bytes:
    size = path.stat().st_size
    if (
        not path.is_file()
        or not 0 < size <= (128 << 20 if boot else 1 << 40)
        or size % 4096
    ):
        raise ValueError("invalid installation extent")
    if spec:
        check_spec(spec, identity, None if boot else size)
    result = bytearray(
        HEADER.pack(
            b"FRICOI02" if spec else b"FRICOI01", boot, size, sha(geometry), identity
        )
    )
    zero = bytes(BLOCK)
    with path.open("rb") as source:
        for offset in range(0, size, BLOCK):
            data = source.read(BLOCK)
            if len(data) != min(size - offset, BLOCK):
                raise ValueError("media length changed")
            result.extend(bytes(32) if data == zero else sha(data))
    return bytes(result) + spec


def check_spec(spec: bytes, identity: bytes, size: int | None) -> None:
    from state_spec import parse

    state = parse(spec)
    if (
        state.prefix is None
        or bytes.fromhex(state.identity) != identity
        or (size is not None and state.prefix != size)
    ):
        raise ValueError("guarded state identity or extent mismatch")


def prepare(
    media: Path,
    root: Path,
    geometry: Path,
    bundle: Path,
    init: Path,
    output: Path,
    boot: bool,
    *,
    state_spec_sha256: str | None = None,
) -> None:
    package(
        bundle,
        init,
        output,
        inspected_plan(
            media, root, geometry, boot, state_spec_sha256=state_spec_sha256
        ),
    )


def inspected_plan(
    media: Path,
    root: Path,
    geometry: Path,
    boot: bool,
    *,
    state_spec_sha256: str | None = None,
    root_sha256: str | None = None,
) -> bytes:
    from provision import inspect, layout
    from state_spec import parse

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
    spec = (media / "state.spec").read_bytes()
    state = parse(spec)
    expected = sha(spec).hex() if state.prefix is not None else None
    if state_spec_sha256 != expected:
        raise ValueError("expected independent guarded state specification pin")
    report = inspect(media, root, target, 0)
    if report.get("state_spec_sha256") != expected:
        raise ValueError("incompatible media inspector")
    if root_sha256 is not None and report.get("root_sha256") != root_sha256:
        raise ValueError("wrong Frame root")
    raw = plan(
        payload(media, boot),
        boot,
        rows,
        bytes.fromhex(state.identity),
        spec=spec if expected else b"",
    )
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
        raw[:8] in (b"FRICOI02", b"FRICOR02")
        and b"FRICO_GUARDED_INSTALL_V2" not in binary
    ):
        raise ValueError("guarded plan requires a compatible installer")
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
    fd: int,
    path: Path,
    raw: bytes,
    key: bytes,
    boot: bool,
    *,
    restore: bool = False,
    state_spec_sha256: str | None = None,
    before_write: Callable[[], None] | None = None,
) -> None:
    magic, role, length, _, identity = HEADER.unpack_from(raw)
    end = HEADER.size + 32 * ((length + BLOCK - 1) // BLOCK) + (128 if restore else 0)
    guarded = state_spec_sha256 is not None
    spec = raw[end:]
    if (
        magic != (b"FRICOR0" if restore else b"FRICOI0") + (b"2" if guarded else b"1")
        or (restore and not boot)
        or role != int(boot)
        or len(key) != 32
        or len(raw) < end
        or (sha(spec).hex() if spec else None) != state_spec_sha256
        or not path.is_file()
        or path.stat().st_size != length
    ):
        raise ValueError("installer operation or payload mismatch")
    if guarded:
        check_spec(spec, identity, None if boot else length)
    with path.open("rb") as source:

        def check() -> None:
            if before_write is not None:
                before_write()
                if not os.path.samestat(os.fstat(source.fileno()), path.stat()):
                    raise ValueError("staging source replaced")

        _, receipt = authenticate(fd, key, raw, check)
        send_chunks(fd, source, raw, length)
    finish(fd, receipt)


def authenticate(
    fd: int, key: bytes, raw: bytes, check: Callable[[], None], timeout: int = 90
) -> tuple[bytes, bytes]:
    host = os.urandom(32)
    send(fd, b"!" + host)
    expected = b"FRICO_INSTALL_V1\n" + sha(raw)
    if read(fd, len(expected), timeout) != expected:
        raise ValueError("wrong installer plan")
    challenge = read(fd, 32)

    def tag(label: bytes) -> bytes:
        return hmac.digest(key, label + sha(raw) + host + challenge, "sha256")

    if not hmac.compare_digest(read(fd, 32), tag(b"hello")):
        raise ValueError("unauthenticated installer")
    check()
    send(fd, tag(b"write"))
    return challenge, tag(b"verified")


def send_chunks(fd: int, source: BinaryIO, raw: bytes, length: int) -> None:
    for index, offset in enumerate(range(0, length, BLOCK)):
        pos = HEADER.size + index * 32
        digest = raw[pos : pos + 32]
        if digest != bytes(32):
            source.seek(offset)
            data = source.read(BLOCK)
            if sha(data) != digest:
                raise ValueError(f"payload changed at {offset}")
            send(fd, data)


def verify_receipt(fd: int, receipt: bytes) -> None:
    if not hmac.compare_digest(read(fd, 32, 7200), receipt):
        raise ValueError("invalid readback receipt")


def finish(fd: int, receipt: bytes) -> None:
    verify_receipt(fd, receipt)
    send(fd, b".")


def checked_stage(
    args: argparse.Namespace,
) -> tuple[bytes, bytes, Callable[[], None]]:
    """Check the saved backup, inspected pair and exact prepared kit offline."""
    from provision import embedded
    from receive import LIMITS
    import verify_backup

    images, saved, media = args.images, args.preserved, args.media
    kit: Path = args.installer
    geometry = images / "geometry.txt"
    path = payload(media, False)
    files: list[Path] = [
        geometry,
        images / "installed.json",
        *(images / f"{role}.img" for role in LIMITS),
        saved / "geometry.txt",
        saved / "manifest.json",
        saved / "userdata.img",
        args.root,
        path,
        media / "state.spec",
        media / "boot.img",
        media / "initramfs.gz",
        kit / "install.plan",
        kit / "install.key",
        kit / "boot.img",
        kit / "initramfs.gz",
    ]

    def snapshot() -> list[tuple[int, int, int, int]]:
        result = []
        for file in files:
            info = file.lstat()
            if not stat.S_ISREG(info.st_mode):
                raise ValueError("expected regular staging inputs")
            result.append((info.st_dev, info.st_ino, info.st_size, info.st_ctime_ns))
        return result

    initial = snapshot()

    def unchanged() -> None:
        if snapshot() != initial:
            raise ValueError("verified staging inputs changed")

    verify_backup.verify(
        images,
        saved,
        installed_sha256=args.installed_sha256,
        geometry_sha256=args.geometry_sha256,
        manifest_sha256=args.manifest_sha256,
    )
    raw = inspected_plan(
        media,
        args.root,
        geometry,
        False,
        state_spec_sha256=args.state_spec_sha256,
        root_sha256=args.root_sha256,
    )
    # Bind the reconstructed bytes to both the host sidecars and the ramdisk
    # in the prepared temporary boot image. Never derive a pin from the kit.
    with (kit / "install.key").open("rb") as source:
        key = source.read(33)
    with (kit / "install.plan").open("rb") as source:
        if len(key) != 32 or source.read(len(raw) + 1) != raw:
            raise ValueError("wrong prepared staging plan or key")
    if embedded(kit, "install.plan") != raw or embedded(kit, "install.key") != key:
        raise ValueError("staging ramdisk mismatch")
    unchanged()
    return raw, key, unchanged


def verified_stage(args: argparse.Namespace) -> None:
    raw, key, unchanged = checked_stage(args)
    path = payload(args.media, False)
    print("Backup: verified five saved images, both manifests and geometry.")
    print(
        "Planned userdata stage:",
        HEADER.unpack_from(raw)[2],
        "bytes; plan SHA-256:",
        sha(raw).hex(),
    )
    print(
        "Device identity and transfer completion have not been established.", flush=True
    )
    if args.command == "check-stage":
        return

    endpoint = args.acm
    if endpoint == "-":
        print("Ready for userdata staging: enter the new ACM path", flush=True)
        line = sys.stdin.readline()
        if not line.endswith("\n"):
            raise ValueError("expected a newline-terminated ACM path")
        endpoint = line.removesuffix("\n").removesuffix("\r")
    if not endpoint.strip() or endpoint == "-" or any(c in endpoint for c in "\r\n\0"):
        raise ValueError("expected one ACM path")
    acm = Path(endpoint)
    unchanged()
    if not stat.S_ISCHR(acm.stat().st_mode):
        raise ValueError("expected an ACM character device")
    _deliver(
        acm,
        path,
        raw,
        key,
        boot=False,
        restore=False,
        state_spec_sha256=args.state_spec_sha256,
        before_write=unchanged,
    )


def stage_inputs(cmd: argparse.ArgumentParser) -> None:
    for name in ("images", "preserved", "media", "installer", "root"):
        cmd.add_argument("--" + name, type=Path, required=True)
    for name in ("installed", "manifest", "geometry", "state-spec", "root"):
        cmd.add_argument("--" + name + "-sha256", required=True)


def main() -> None:
    os.umask(0o077)
    cli = argparse.ArgumentParser(description=__doc__)
    actions = cli.add_subparsers(dest="command", required=True)
    build = actions.add_parser("prepare")
    deliver = actions.add_parser("feed")
    for cmd in (build, deliver):
        cmd.add_argument("--state-spec-sha256")
        cmd.add_argument("--media", type=Path, required=True)
        cmd.add_argument("--installer", type=Path, required=True)
        role = cmd.add_mutually_exclusive_group(required=True)
        role.add_argument("--replace-boot", action="store_true")
        role.add_argument("--erase-userdata", action="store_true")
    for name in ("geometry", "root", "bundle", "init"):
        build.add_argument("--" + name, type=Path, required=True)
    deliver.add_argument("--acm", type=Path, required=True)
    check = actions.add_parser(
        "check-stage", allow_abbrev=False, help="verify guarded staging offline"
    )
    verified = actions.add_parser(
        "feed-verified", allow_abbrev=False, help="verify then stage guarded userdata"
    )
    for cmd in (check, verified):
        stage_inputs(cmd)
    verified.add_argument("--erase-userdata", action="store_true", required=True)
    verified.add_argument(
        "--acm", required=True, help="selected path or - to prompt after verification"
    )
    a = cli.parse_args()
    if a.command in ("check-stage", "feed-verified"):
        verified_stage(a)
        return
    if a.command == "prepare":
        prepare(
            a.media,
            a.root,
            a.geometry,
            a.bundle,
            a.init,
            a.installer,
            a.replace_boot,
            state_spec_sha256=a.state_spec_sha256,
        )
        return
    transfer(
        a.acm,
        a.installer,
        payload(a.media, a.replace_boot),
        a.replace_boot,
        state_spec_sha256=a.state_spec_sha256,
    )


def transfer(
    acm: Path,
    directory: Path,
    path: Path,
    boot: bool,
    *,
    restore_plan: bytes | None = None,
    state_spec_sha256: str | None = None,
) -> None:
    raw = (directory / "install.plan").read_bytes()
    if restore_plan is not None and raw != restore_plan:
        raise ValueError("wrong restore installer")
    if restore_plan is None:
        spec_path = path.parent / "state.spec"
        if state_spec_sha256 is not None or spec_path.exists():
            from state_spec import MARKER

            spec = spec_path.read_bytes()
            if state_spec_sha256 is not None or spec.startswith(MARKER):
                from provision import embedded

                if (
                    sha(spec).hex() != state_spec_sha256
                    or embedded(path.parent, "state.spec") != spec
                ):
                    raise ValueError("guarded feed needs matching pinned media")
    key = (directory / "install.key").read_bytes()
    _deliver(
        acm,
        path,
        raw,
        key,
        boot=boot,
        restore=restore_plan is not None,
        state_spec_sha256=state_spec_sha256,
    )


def _deliver(
    acm: Path,
    path: Path,
    raw: bytes,
    key: bytes,
    *,
    boot: bool,
    restore: bool,
    state_spec_sha256: str | None,
    before_write: Callable[[], None] | None = None,
) -> None:
    cleanup = ExitStack()
    try:
        port = cleanup.enter_context(acm.open("r+b", buffering=0))
        fd = port.fileno()
        old = termios.tcgetattr(fd)
        cleanup.callback(termios.tcsetattr, fd, termios.TCSANOW, old)
        tty.setraw(fd)
        os.set_blocking(fd, False)
        feed(
            fd,
            path,
            raw,
            key,
            boot,
            restore=restore,
            state_spec_sha256=state_spec_sha256,
            before_write=before_write,
        )
    except BaseException as primary:
        try:
            cleanup.close()
        except (termios.error, OSError) as error:
            primary.add_note(f"Terminal cleanup also failed: {error}")
        raise

    # feed returns only after validating the receipt and sending the ACK.
    role = "boot" if boot else "userdata"
    try:
        cleanup.close()
    except (termios.error, OSError) as error:
        raise OSError(
            f"Terminal cleanup failed after verified readback and ACK: {role} "
            f"{sha(raw).hex()}; do not retry automatically"
        ) from error
    print("Verified on target:", role, sha(raw).hex())


if __name__ == "__main__":
    main()
