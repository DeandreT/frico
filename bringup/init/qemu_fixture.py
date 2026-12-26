# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Pack the fixture-only ramdisk or qualify PID 1 in a diskless ARM64 guest."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
from dataclasses import dataclass
import gzip
import json
import lzma
import os
from pathlib import Path
import selectors
import socket
import stat
import struct
import subprocess
import tempfile
import time
from typing import BinaryIO, Final, Literal, Protocol

FIXTURE: Final = b"FRICO_ARM64_DIAG_INIT_QEMU_FIXTURE_V1"
PRODUCTION: Final = b"FRICO_PHOENIX_DIAG_INIT_PHYSICAL_V1"
USB_FIXTURE: Final = b"FRICO_ARM64_DIAG_INIT_USB_LOOPBACK_V1"
RETURN_FIXTURE: Final = b"FRICO_ARM64_ACM_RETURN_V1"
TRIAL_FIXTURE: Final = b"FRICO_ARM64_ACM_BOOTLOADER_V1"
TRIAL_INIT: Final = b"FRICO_PHOENIX_BOOTLOADER_TRIAL_V1"
TRIAL_PASS: Final = (
    b"FRICO_ACM_TRIAL beacon=exact normal=ignored request=fragmented detach=confirmed"
)
RETURN_PASS: Final = (
    b"FRICO_ACM_RETURN beacon=exact invalid=ignored echo=none request=fragmented "
    b"signal=SIGINT detach=confirmed"
)
USB_MODULES: Final = (
    "fs/configfs/configfs",
    "drivers/usb/common/usb-common",
    "drivers/usb/core/usbcore",
    "drivers/usb/gadget/udc/udc-core",
    "drivers/usb/gadget/libcomposite",
    "drivers/usb/gadget/function/u_serial",
    "drivers/usb/gadget/function/u_ether",
    "drivers/usb/gadget/function/usb_f_acm",
    "drivers/usb/gadget/function/usb_f_ncm",
    "drivers/usb/class/cdc-acm",
    "drivers/net/mii",
    "drivers/net/usb/usbnet",
    "drivers/net/usb/cdc_ether",
    "drivers/net/usb/cdc_ncm",
    "drivers/usb/gadget/udc/dummy_hcd",
)
USB_PASS: Final = (
    b"FRICO_USB_LOOPBACK ACM=received NCM_HOST=present NCM_GADGET=present "
    b"NCM_ADMIN=down IP=disabled DETACH=confirmed"
)
USB_FAILURES: Final[tuple[str, ...]] = (
    "acm_byte_limit",
    "acm_host_missing",
    "acm_open",
    "acm_payload_missing",
    "acm_read",
    "detach_binding_set",
    "detach_ncm_present",
    "detach_read",
    "detach_timeout",
    "detach_tty_present",
    "ip_or_block",
    "ncm_admin_up",
    "ncm_ifname",
    "ncm_pair_missing",
    "net_class",
    "net_count",
    "net_flags",
    "pass_output",
    "shared_gadget",
    "udc_configuration_missing",
    "unexpected_net_driver",
)
CASE: Final[dict[str, tuple[str, bool]]] = {
    "deadline": ("deadline", True),
    "incompatible": ("incompatible_board", False),
    "stalled": ("sample_stalled", True),
    "slow-sweep": ("sample_stalled", False),
    "missing-thermal": ("missing_thermal", False),
    "duplicate-thermal": ("duplicate_thermal", False),
    "oversized-thermal": ("invalid_thermal", False),
    "tsens-hot": ("tsens_hot", False),
    "pmic-hot": ("pmic_hot", False),
    "missing-battery": ("missing_battery", False),
    "battery-hot": ("battery_hot", False),
    "battery-low": ("battery_low", False),
}
MAX_ELF: Final = 4 * 1024 * 1024
MAX_OUTPUT: Final = 256 * 1024


class FixtureError(Exception):
    pass


class _HostInputs(Protocol):
    @property
    def kernel(self) -> Path: ...
    @property
    def work_dir(self) -> Path: ...


class _UsbRunArgs(_HostInputs, Protocol):
    @property
    def fixture(self) -> Path: ...
    @property
    def qemu(self) -> str: ...
    @property
    def timeout(self) -> int: ...


class _RunArgs(_UsbRunArgs, Protocol):
    @property
    def case(self) -> Sequence[str] | None: ...
    @property
    def production_initrd(self) -> Path | None: ...


@dataclass
class _Parsed(argparse.Namespace):
    command: Literal["pack", "pack-usb", "run", "run-usb", "run-return"] = "run"
    debian_modules: Path | None = None
    bootloader_trial: bool = False
    fixture: Path = Path()
    pack_case: str = ""
    case: list[str] | None = None
    output: Path = Path()
    kernel: Path = Path()
    work_dir: Path = Path()
    qemu: str = "qemu-system-aarch64"
    timeout: int = 35
    production_initrd: Path | None = None


def input_file(path: Path) -> BinaryIO:
    if not stat.S_ISREG(path.lstat().st_mode):
        raise FixtureError("input must be a regular, non-symlink file")
    return path.open("rb")


def fixture_elf(path: Path, marker: bytes = FIXTURE) -> bytes:
    with input_file(path) as stream:
        elf = stream.read(MAX_ELF + 1)
    if len(elf) > MAX_ELF or len(elf) < 64 or elf[:6] != b"\x7fELF\x02\x01":
        raise FixtureError("fixture must be bounded ELF64 LE")
    kind, machine = struct.unpack_from("<HH", elf, 16)
    header = struct.unpack_from("<Q", elf, 32)[0]
    entry_len, entries = struct.unpack_from("<HH", elf, 54)
    if (
        kind not in (2, 3)
        or machine != 183
        or entry_len != 56
        or not 0 < entries <= 128
    ):
        raise FixtureError("fixture must be an ARM64 executable")
    if header < 64 or header + entry_len * entries > len(elf):
        raise FixtureError("fixture program headers are out of bounds")
    load = False
    for index in range(entries):
        tag, _flags, offset, _address, _, size, _, _ = struct.unpack_from(
            "<IIQQQQQQ", elf, header + index * entry_len
        )
        if offset + size > len(elf):
            raise FixtureError("fixture program segment is out of bounds")
        if tag == 1:
            load = True
        if tag == 3:
            raise FixtureError("fixture has an ELF interpreter")
        if tag == 2:
            if size % 16:
                raise FixtureError("fixture dynamic segment is malformed")
            for item in range(offset, offset + size, 16):
                dynamic_tag = struct.unpack_from("<Q", elf, item)[0]
                if dynamic_tag == 0:
                    break
                if dynamic_tag == 1:
                    raise FixtureError("fixture has a dynamic dependency")
    other_markers = {
        FIXTURE,
        USB_FIXTURE,
        RETURN_FIXTURE,
        PRODUCTION,
        TRIAL_FIXTURE,
        TRIAL_INIT,
    } - {marker}
    if not load or marker not in elf or any(other in elf for other in other_markers):
        raise FixtureError("input is not the fixture executable")
    return elf


def archive(elf: bytes, case: str | None, *, modules: Path | None = None) -> bytes:
    output = bytearray()

    def add(
        name: str,
        mode: int,
        content: bytes = b"",
        major: int = 0,
        minor: int = 0,
        inode: int = 0,
    ) -> None:
        encoded = name.encode("ascii") + b"\0"
        fields = (
            inode,
            mode,
            0,
            0,
            1,
            0,
            len(content),
            0,
            0,
            major,
            minor,
            len(encoded),
            0,
        )
        output.extend(
            b"070701" + "".join(f"{value:08x}" for value in fields).encode("ascii")
        )
        output.extend(encoded)
        output.extend(b"\0" * (-len(output) % 4))
        output.extend(content)
        output.extend(b"\0" * (-len(output) % 4))

    add("dev", stat.S_IFDIR | 0o755, inode=1)
    add("proc", stat.S_IFDIR | 0o755, inode=2)
    add("sys", stat.S_IFDIR | 0o755, inode=3)
    add("dev/console", stat.S_IFCHR | 0o600, major=5, minor=1, inode=4)
    add("init", stat.S_IFREG | 0o755, elf, inode=5)
    if case is not None:
        add(
            "frico-fixture-case",
            stat.S_IFREG | 0o400,
            (case + "\n").encode("ascii"),
            inode=6,
        )
    if modules is not None:
        for index, name in enumerate(USB_MODULES):
            with (
                input_file(modules / f"{name}.ko.xz") as stream,
                lzma.LZMAFile(stream) as compressed,
            ):
                module = compressed.read(MAX_ELF + 1)
            if len(module) > MAX_ELF or not module.startswith(b"\x7fELF"):
                raise FixtureError(f"invalid guest module: {name}")
            add(f"usb-{index}.ko", stat.S_IFREG | 0o400, module, inode=7 + index)
    add("TRAILER!!!", 0)
    return gzip.compress(output, mtime=0)


def pack(elf: bytes, case: str | None, output: Path) -> None:
    payload = archive(elf, case)
    with output.open("xb") as stream:
        stream.write(payload)


def qemu_command(qemu: str, kernel: Path, initrd: Path, fd: int) -> list[str]:
    return [
        qemu,
        "-machine",
        "virt,gic-version=3",
        "-accel",
        "tcg",
        "-cpu",
        "cortex-a76",
        "-smp",
        "2",
        "-m",
        "256M",
        "-nodefaults",
        "-display",
        "none",
        "-nic",
        "none",
        "-serial",
        "stdio",
        "-chardev",
        f"socket,id=control,fd={fd}",
        "-mon",
        "chardev=control,mode=control",
        "-action",
        "reboot=shutdown,shutdown=poweroff,panic=exit-failure",
        "-kernel",
        str(kernel),
        "-initrd",
        str(initrd),
        "-append",
        "console=ttyAMA0,115200 rdinit=/init debugfs=off quiet loglevel=3 panic=1",
    ]


def read_guest(
    guest: subprocess.Popen[bytes], control: socket.socket, timeout: float
) -> tuple[bytes, bytes]:
    if guest.stdout is None:
        raise FixtureError("QEMU console pipe is unavailable")
    control.sendall(b'{"execute":"qmp_capabilities"}\n')
    deadline = time.monotonic() + timeout
    console = bytearray()
    qmp = bytearray()
    buffers: dict[int, bytearray] = {
        guest.stdout.fileno(): console,
        control.fileno(): qmp,
    }
    with selectors.DefaultSelector() as ready:
        ready.register(guest.stdout, selectors.EVENT_READ)
        ready.register(control, selectors.EVENT_READ)
        while ready.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise FixtureError("guest exceeded wall-time limit")
            for key, _ in ready.select(remaining):
                chunk = os.read(key.fd, 8192)
                if not chunk:
                    ready.unregister(key.fileobj)
                    continue
                buffer = buffers[key.fd]
                buffer.extend(chunk)
                if len(buffer) > MAX_OUTPUT:
                    raise FixtureError("guest output exceeded byte limit")
    if guest.wait(timeout=max(0.01, deadline - time.monotonic())) != 0:
        raise FixtureError("QEMU did not exit successfully")
    return bytes(console), bytes(qmp)


def check_result(
    console: bytes, qmp: bytes, image: bytes, stop: str, sample: bool
) -> None:
    shutdowns: list[object] = []
    for line in qmp.splitlines():
        event: object = json.loads(line)
        if not isinstance(event, dict):
            raise FixtureError("QMP emitted a non-object event")
        if event.get("event") == "SHUTDOWN":
            shutdowns.append(event.get("data"))
        if event.get("event") in ("GUEST_PANICKED", "RESET"):
            raise FixtureError("guest panicked or reset")
    if image in (RETURN_FIXTURE, TRIAL_FIXTURE):
        lines = console.splitlines()
        records = [line for line in lines if line.startswith(b"FRICO_")]
        expected = TRIAL_PASS if image == TRIAL_FIXTURE else RETURN_PASS
        if records != [b"FRICO_DIAG IMAGE=" + image, expected]:
            raise FixtureError("missing or unexpected ACM return evidence")
        if image == TRIAL_FIXTURE:
            restart = b"reboot: Restarting system with command 'bootloader'"
            if not any(
                line.endswith(restart) for line in lines[lines.index(expected) + 1 :]
            ):
                raise FixtureError("kernel did not confirm bootloader restart argument")
        if shutdowns != [{"guest": True, "reason": "guest-reset"}]:
            raise FixtureError("QMP did not confirm guest-requested reboot")
        return
    if shutdowns != [{"guest": True, "reason": "guest-shutdown"}]:
        raise FixtureError("QMP did not confirm guest-requested power-off")

    lines = console.splitlines()
    messages = [line for line in lines if line.startswith(b"FRICO_DIAG ")]
    if messages.count(b"FRICO_DIAG IMAGE=" + image) != 1:
        raise FixtureError("unexpected PID 1 image marker")
    stops = [line for line in messages if line.startswith(b"FRICO_DIAG STOP=")]
    if stops != [b"FRICO_DIAG STOP=" + stop.encode("ascii")]:
        allowed = {value for value, _ in CASE.values()} | {
            "clock",
            "mount",
            "block_device",
            "sampler_lost",
            "thermal_scan",
            "invalid_battery",
            "no_udc",
            "gadget",
            "fixture_invalid",
        }
        reasons = [
            reason
            for reason in allowed
            if stops == [b"FRICO_DIAG STOP=" + reason.encode("ascii")]
        ]
        usb_observed = any(line.startswith(b"FRICO_DIAG USB ") for line in messages)
        hint = ", USB records observed" if usb_observed else ", no USB records"
        if image == USB_FIXTURE:
            reported = [
                code
                for code in USB_FAILURES
                if b"FRICO_USB_FAILURE=" + code.encode("ascii") in lines
            ]
            if reported:
                hint += f", fixture phase: {', '.join(reported)}"
        raise FixtureError(
            f"unexpected PID 1 stop reason: {reasons[0] if reasons else 'unknown'}{hint}"
        )
    if messages.count(b"FRICO_DIAG FIXTURE_SAMPLE=valid") != int(sample):
        raise FixtureError("unexpected fixture sample status")
    usb = [line for line in messages if line.startswith(b"FRICO_DIAG USB ")]
    if image == USB_FIXTURE:
        if lines.count(USB_PASS) != 1:
            raise FixtureError(
                "USB fixture did not demonstrate ACM receipt and isolated NCM"
            )
        if (
            b"FRICO_DIAG USB udc=configured ncm=registered_down carrier=unmeasured"
            not in usb
        ):
            raise FixtureError("USB fixture did not observe gadget configuration")
    elif usb or USB_PASS in lines:
        raise FixtureError("USB diagnostics activated in a non-USB guest")
    if any(line.startswith(b"FRICO_DIAG TELEMETRY ") for line in messages):
        raise FixtureError("physical diagnostics activated in the diskless guest")


def boot(
    qemu: str,
    kernel: Path,
    initrd: Path,
    image: bytes,
    stop: str,
    sample: bool,
    timeout: float,
) -> None:
    control, remote = socket.socketpair(socket.AF_UNIX)
    with control, remote:
        command = qemu_command(qemu, kernel, initrd, remote.fileno())
        if image in (RETURN_FIXTURE, TRIAL_FIXTURE):
            # A kernel panic must never produce the expected reboot event.
            command[-1] = command[-1].replace("panic=1", "panic=0")
        with subprocess.Popen(
            command,
            pass_fds=(remote.fileno(),),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        ) as guest:
            remote.close()
            try:
                console, qmp = read_guest(guest, control, timeout)
            finally:
                if guest.poll() is None:
                    guest.kill()
                    guest.wait()
    check_result(console, qmp, image, stop, sample)


def check_inputs(args: _HostInputs) -> None:
    with input_file(args.kernel) as stream:
        if stream.read(64)[56:60] != b"ARM\x64":
            raise FixtureError("use an unpacked ARM64 Linux Image")
    mode = args.work_dir.lstat()
    if (
        not stat.S_ISDIR(mode.st_mode)
        or mode.st_uid != os.geteuid()
        or mode.st_mode & 0o077
    ):
        raise FixtureError("scratch must be an owned, private directory")


def runner(args: _RunArgs) -> None:
    check_inputs(args)
    elf = fixture_elf(args.fixture)
    with tempfile.TemporaryDirectory(prefix="frico-virt-", dir=args.work_dir) as folder:
        for case in args.case or CASE:
            initrd = Path(folder) / f"{case}.cpio.gz"
            pack(elf, case, initrd)
            stop, sample = CASE[case]
            boot(args.qemu, args.kernel, initrd, FIXTURE, stop, sample, args.timeout)
            initrd.unlink()
            print(f"PASS {case}: {stop}, guest power-off", flush=True)
        if args.production_initrd is not None:
            with input_file(args.production_initrd) as stream:
                if stream.read(2) != b"\x1f\x8b":
                    raise FixtureError("production ramdisk must be gzip")
            boot(
                args.qemu,
                args.kernel,
                args.production_initrd,
                PRODUCTION,
                "incompatible_board",
                False,
                args.timeout,
            )
            print(
                "PASS production-foreign-dt: incompatible_board, guest power-off",
                flush=True,
            )


def usb_runner(args: _UsbRunArgs) -> None:
    check_inputs(args)
    elf = fixture_elf(args.fixture, USB_FIXTURE)
    with tempfile.TemporaryDirectory(
        prefix="frico-usb-virt-", dir=args.work_dir
    ) as folder:
        initrd = Path(folder) / "usb-loopback.cpio.gz"
        pack(elf, None, initrd)
        boot(
            args.qemu, args.kernel, initrd, USB_FIXTURE, "deadline", False, args.timeout
        )
    print(
        "PASS USB loopback: ACM received, isolated NCM enumerated, detached, guest power-off",
        flush=True,
    )


def return_runner(args: _Parsed) -> None:
    check_inputs(args)
    image = TRIAL_FIXTURE if args.bootloader_trial else RETURN_FIXTURE
    elf = fixture_elf(args.fixture, image)
    with tempfile.TemporaryDirectory(
        prefix="frico-return-", dir=args.work_dir
    ) as folder:
        initrd = Path(folder) / "return.cpio.gz"
        initrd.write_bytes(archive(elf, None, modules=args.debian_modules))
        boot(args.qemu, args.kernel, initrd, image, "", False, args.timeout)
    if args.bootloader_trial:
        print(
            "PASS virtual ACM trial: normal request ignored, detached, Linux reboot reason bootloader, guest reset"
        )
        return
    print(
        "PASS virtual ACM: exact beacon, CRLF ignored, no echo, fragmented LF request, detach, guest reboot"
    )


def main(argv: Sequence[str] | None = None) -> None:
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    plan = commands.add_parser(
        "pack", help="write one fixture-only ramdisk to a fresh path"
    )
    plan.add_argument("--fixture", type=Path, required=True)
    plan.add_argument("--case", dest="pack_case", choices=CASE, required=True)
    plan.add_argument("--output", type=Path, required=True)
    usb_plan = commands.add_parser(
        "pack-usb", help="write the USB loopback fixture ramdisk"
    )
    usb_plan.add_argument("--fixture", type=Path, required=True)
    usb_plan.add_argument("--output", type=Path, required=True)
    launch = commands.add_parser("run", help="qualify cases in diskless, isolated QEMU")
    usb = commands.add_parser(
        "run-usb", help="qualify guest-local USB with a dedicated dummy_hcd kernel"
    )
    exchange = commands.add_parser(
        "run-return", help="exercise the guest ACM reboot request"
    )
    exchange.add_argument(
        "--bootloader-trial",
        action="store_true",
        help="require the separate bootloader guest and kernel restart argument",
    )
    exchange.add_argument(
        "--debian-modules",
        type=Path,
        help="matching Debian arm64 modules/<release>/kernel directory",
    )
    for command in (launch, usb, exchange):
        command.add_argument("--kernel", type=Path, required=True)
        command.add_argument("--fixture", type=Path, required=True)
        command.add_argument("--work-dir", type=Path, required=True)
        command.add_argument("--qemu", default="qemu-system-aarch64")
        command.add_argument(
            "--timeout", type=int, default=35, choices=range(20, 61), metavar="20..60"
        )
    launch.add_argument("--production-initrd", type=Path)
    launch.add_argument("--case", choices=CASE, action="append")
    args = parser.parse_args(argv, namespace=_Parsed())
    try:
        if args.command == "pack":
            pack(fixture_elf(args.fixture), args.pack_case, args.output)
        elif args.command == "pack-usb":
            pack(fixture_elf(args.fixture, USB_FIXTURE), None, args.output)
        elif args.command == "run-usb":
            usb_runner(args)
        elif args.command == "run-return":
            return_runner(args)
        else:
            runner(args)
    except FixtureError as error:
        parser.exit(1, f"FAIL: {error}\n")
    except (OSError, EOFError, ValueError, lzma.LZMAError, subprocess.SubprocessError):
        parser.exit(1, "FAIL: fixture I/O or QEMU protocol error\n")


if __name__ == "__main__":
    main()
