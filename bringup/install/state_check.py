# SPDX-License-Identifier: MIT
"""Prepare or observe a separate read-only Phoenix state check."""

import argparse
from collections.abc import Callable
import gzip
import os
from pathlib import Path
import select
import stat
import time
import tty

from installer import inspected_plan
from provision import layout
from wait_root import wait_root


def prepare(
    media: Path,
    root: Path,
    geometry: Path,
    bundle: Path,
    init: Path,
    output: Path,
    *,
    state_spec_sha256: str | None = None,
) -> None:
    from frico_vm.initramfs import CpioEntry, encode_cpio_newc
    from pack import entries, kernel_inputs, wrap_boot

    from frico_system.native_boundary import verify_static_aarch64_elf

    binary = init.read_bytes()
    verify_static_aarch64_elf("exec_4m", binary)
    if (
        b"Phoenix verifier only" not in binary
        or b"FRICO_STATE_V1\n" not in binary
        or b"FRICO_INSTALL_V1" in binary
    ):
        raise ValueError("expected the physical state verifier")
    kernel, dtb = kernel_inputs(bundle / "board", False)
    limit = layout(geometry, None).boot_bytes
    plan = inspected_plan(
        media, root, geometry, False, state_spec_sha256=state_spec_sha256
    )
    if state_spec_sha256 is not None and b"FRICO_GUARDED_CHECK_V2" not in binary:
        raise ValueError("expected guarded state verifier")
    ticket = os.urandom(16)
    archive = entries(None, [])
    archive.extend(
        [
            CpioEntry("init", stat.S_IFREG | 0o755, binary),
            CpioEntry("state.plan", stat.S_IFREG | 0o400, plan),
            CpioEntry("state.ticket", stat.S_IFREG | 0o400, ticket),
        ]
    )
    ramdisk = gzip.compress(encode_cpio_newc(archive), mtime=0)
    output.mkdir(mode=0o700)
    (output / "initramfs.gz").write_bytes(ramdisk)
    wrap_boot(output, kernel, dtb, ramdisk)
    if (output / "boot.img").stat().st_size > limit:
        raise ValueError("verifier exceeds boot partition")
    (output / "state.ticket").write_bytes(ticket)


def observe(
    reader: int,
    writer: int,
    ticket: bytes,
    reboot: bool,
    verdict: Callable[[bool], None],
    timeout: float = 10,
) -> bool:
    """One observation on the same raw connection, with an absolute deadline."""
    if len(ticket) != 16:
        raise ValueError("invalid package ticket")
    deadline = time.monotonic() + timeout
    for fd in {reader, writer}:
        os.set_blocking(fd, False)

    def exchange(request: bytes, size: int) -> bytes:
        data = bytearray()
        while len(data) < size:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("state observation timed out")
            readable, writable, _ = select.select(
                [] if request else [reader], [writer] if request else [], [], left
            )
            if writable:
                n = os.write(writer, request)
                if not n:
                    raise EOFError("state observer disconnected")
                request = request[n:]
            if readable:
                part = os.read(reader, size - len(data))
                if not part:
                    raise EOFError("state observer disconnected")
                data.extend(part)
        return bytes(data)

    banner = b"FRICO_STATE_V1\n"
    if exchange(b"V", len(banner)) != banner:
        raise ValueError("unexpected verifier greeting")
    nonce = os.urandom(16)
    reply = exchange(ticket + nonce, 18)
    if reply[:16] != nonce or max(reply[16:]) > 1:
        raise ValueError("invalid state verdict")
    passed, supported = map(bool, reply[16:])
    verdict(passed)
    action = (b"R" if reboot and supported else b"Q") + nonce
    if exchange(action, len(action)) != action:
        raise ValueError("unconfirmed verifier exit request")
    if reboot and not supported:
        raise ValueError("loader return unsupported; requested poweroff")
    return passed


def main() -> None:
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    prepare_cmd = commands.add_parser("prepare")
    prepare_cmd.add_argument("--state-spec-sha256")
    for name in ("media", "root", "geometry", "bundle", "init", "output"):
        prepare_cmd.add_argument("--" + name, type=Path, required=True)
    watch = commands.add_parser("observe")
    watch.add_argument("port")
    watch.add_argument("--ticket", type=Path, required=True)
    watch.add_argument("--reboot-bootloader", action="store_true")
    args = parser.parse_args()
    if args.command == "prepare":
        prepare(
            args.media,
            args.root,
            args.geometry,
            args.bundle,
            args.init,
            args.output,
            state_spec_sha256=args.state_spec_sha256,
        )
        return
    ticket = args.ticket.read_bytes()

    def show(ok: bool) -> None:
        print("STATE PREFIX PASS" if ok else "STATE PREFIX FAIL", flush=True)

    try:
        with wait_root(args.port, 7200) as fd:
            tty.setraw(fd)
            passed = observe(fd, fd, ticket, args.reboot_bootloader, show)
    except (EOFError, OSError, ValueError) as error:
        raise SystemExit(f"Observation or exit incomplete: {error}") from None
    print(
        "Loader return requested; confirm separately."
        if args.reboot_bootloader
        else "Poweroff requested."
    )
    raise SystemExit(0 if passed else 1)


if __name__ == "__main__":
    main()
