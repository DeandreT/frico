#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Pack the fixture-only ramdisk or qualify PID 1 in a diskless ARM64 guest."""

import argparse
import gzip
import json
import os
from pathlib import Path
import selectors
import socket
import stat
import struct
import subprocess
import tempfile
import time

FIXTURE = b"FRICO_ARM64_DIAG_INIT_QEMU_FIXTURE_V1"
PRODUCTION = b"FRICO_PHOENIX_DIAG_INIT_PHYSICAL_V1"
USB_FIXTURE = b"FRICO_ARM64_DIAG_INIT_USB_LOOPBACK_V1"
USB_PASS = (
    b"FRICO_USB_LOOPBACK ACM=received NCM_HOST=present NCM_GADGET=present "
    b"NCM_ADMIN=down IP=disabled DETACH=confirmed"
)
USB_FAILURES = (
    "acm_byte_limit", "acm_host_missing", "acm_open", "acm_payload_missing", "acm_read",
    "detach_binding_set", "detach_ncm_present", "detach_read", "detach_timeout",
    "detach_tty_present", "ip_or_block", "ncm_admin_up", "ncm_ifname",
    "ncm_pair_missing", "net_class", "net_count", "net_flags", "pass_output", "shared_gadget",
    "udc_configuration_missing", "unexpected_net_driver",
)
CASE = {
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
MAX_ELF = 4 * 1024 * 1024
MAX_OUTPUT = 256 * 1024


class FixtureError(Exception):
    pass


def input_file(path):
    if not stat.S_ISREG(path.lstat().st_mode):
        raise FixtureError("input must be a regular, non-symlink file")
    return path.open("rb")


def fixture_elf(path, marker=FIXTURE):
    with input_file(path) as stream:
        elf = stream.read(MAX_ELF + 1)
    if len(elf) > MAX_ELF or len(elf) < 64 or elf[:6] != b"\x7fELF\x02\x01":
        raise FixtureError("fixture must be bounded ELF64 LE")
    kind, machine = struct.unpack_from("<HH", elf, 16)
    header = struct.unpack_from("<Q", elf, 32)[0]
    entry_len, entries = struct.unpack_from("<HH", elf, 54)
    if kind not in (2, 3) or machine != 183 or entry_len != 56 or not 0 < entries <= 128:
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
    other_markers = {FIXTURE, USB_FIXTURE, PRODUCTION} - {marker}
    if not load or marker not in elf or any(other in elf for other in other_markers):
        raise FixtureError("input is not the fixture executable")
    return elf


def archive(elf, case):
    output = bytearray()

    def add(name, mode, content=b"", major=0, minor=0, inode=0):
        encoded = name.encode("ascii") + b"\0"
        fields = (inode, mode, 0, 0, 1, 0, len(content), 0, 0, major, minor, len(encoded), 0)
        output.extend(b"070701" + "".join(f"{value:08x}" for value in fields).encode("ascii"))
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
        add("frico-fixture-case", stat.S_IFREG | 0o400, (case + "\n").encode("ascii"), inode=6)
    add("TRAILER!!!", 0)
    return gzip.compress(output, mtime=0)


def pack(elf, case, output):
    payload = archive(elf, case)
    with output.open("xb") as stream:
        stream.write(payload)


def qemu_command(qemu, kernel, initrd, fd):
    return [
        qemu, "-machine", "virt,gic-version=3", "-accel", "tcg", "-cpu", "cortex-a76",
        "-smp", "2", "-m", "256M", "-nodefaults", "-display", "none", "-nic", "none",
        "-serial", "stdio", "-chardev", f"socket,id=control,fd={fd}",
        "-mon", "chardev=control,mode=control",
        "-action", "reboot=shutdown,shutdown=poweroff,panic=exit-failure",
        "-kernel", str(kernel), "-initrd", str(initrd),
        "-append", "console=ttyAMA0,115200 rdinit=/init debugfs=off quiet loglevel=3 panic=1",
    ]


def read_guest(guest, control, timeout):
    control.sendall(b'{"execute":"qmp_capabilities"}\n')
    deadline = time.monotonic() + timeout
    console = bytearray()
    qmp = bytearray()
    with selectors.DefaultSelector() as ready:
        ready.register(guest.stdout, selectors.EVENT_READ, console)
        ready.register(control, selectors.EVENT_READ, qmp)
        while ready.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise FixtureError("guest exceeded wall-time limit")
            for key, _ in ready.select(remaining):
                chunk = os.read(key.fd, 8192)
                if not chunk:
                    ready.unregister(key.fileobj)
                    continue
                key.data.extend(chunk)
                if len(key.data) > MAX_OUTPUT:
                    raise FixtureError("guest output exceeded byte limit")
    if guest.wait(timeout=max(0.01, deadline - time.monotonic())) != 0:
        raise FixtureError("QEMU did not exit successfully")
    return bytes(console), bytes(qmp)


def check_result(console, qmp, image, stop, sample):
    shutdowns = []
    for line in qmp.splitlines():
        event = json.loads(line)
        if event.get("event") == "SHUTDOWN":
            shutdowns.append(event.get("data"))
        if event.get("event") in ("GUEST_PANICKED", "RESET"):
            raise FixtureError("guest panicked or reset")
    if shutdowns != [{"guest": True, "reason": "guest-shutdown"}]:
        raise FixtureError("QMP did not confirm guest-requested power-off")

    lines = console.splitlines()
    messages = [line for line in lines if line.startswith(b"FRICO_DIAG ")]
    if messages.count(b"FRICO_DIAG IMAGE=" + image) != 1:
        raise FixtureError("unexpected PID 1 image marker")
    stops = [line for line in messages if line.startswith(b"FRICO_DIAG STOP=")]
    if stops != [b"FRICO_DIAG STOP=" + stop.encode("ascii")]:
        allowed = {value for value, _ in CASE.values()} | {
            "clock", "mount", "block_device", "sampler_lost", "thermal_scan",
            "invalid_battery", "no_udc", "gadget", "fixture_invalid",
        }
        reasons = [reason for reason in allowed if stops == [b"FRICO_DIAG STOP=" + reason.encode("ascii")]]
        usb_observed = any(line.startswith(b"FRICO_DIAG USB ") for line in messages)
        hint = ", USB records observed" if usb_observed else ", no USB records"
        if image == USB_FIXTURE:
            reported = [code for code in USB_FAILURES if b"FRICO_USB_FAILURE=" + code.encode("ascii") in lines]
            if reported:
                hint += f", fixture phase: {', '.join(reported)}"
        raise FixtureError(f"unexpected PID 1 stop reason: {reasons[0] if reasons else 'unknown'}{hint}")
    if messages.count(b"FRICO_DIAG FIXTURE_SAMPLE=valid") != int(sample):
        raise FixtureError("unexpected fixture sample status")
    usb = [line for line in messages if line.startswith(b"FRICO_DIAG USB ")]
    if image == USB_FIXTURE:
        if lines.count(USB_PASS) != 1:
            raise FixtureError("USB fixture did not demonstrate ACM receipt and isolated NCM")
        if b"FRICO_DIAG USB udc=configured ncm=registered_down carrier=unmeasured" not in usb:
            raise FixtureError("USB fixture did not observe gadget configuration")
    elif usb or USB_PASS in lines:
        raise FixtureError("USB diagnostics activated in a non-USB guest")
    if any(line.startswith(b"FRICO_DIAG TELEMETRY ") for line in messages):
        raise FixtureError("physical diagnostics activated in the diskless guest")


def boot(qemu, kernel, initrd, image, stop, sample, timeout):
    control, remote = socket.socketpair(socket.AF_UNIX)
    with control, remote:
        command = qemu_command(qemu, kernel, initrd, remote.fileno())
        with subprocess.Popen(
            command, pass_fds=(remote.fileno(),), stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        ) as guest:
            remote.close()
            try:
                console, qmp = read_guest(guest, control, timeout)
            finally:
                if guest.poll() is None:
                    guest.kill()
                    guest.wait()
    check_result(console, qmp, image, stop, sample)


def check_inputs(args):
    with input_file(args.kernel) as stream:
        if stream.read(64)[56:60] != b"ARM\x64":
            raise FixtureError("use an unpacked ARM64 Linux Image")
    mode = args.work_dir.lstat()
    if not stat.S_ISDIR(mode.st_mode) or mode.st_uid != os.geteuid() or mode.st_mode & 0o077:
        raise FixtureError("scratch must be an owned, private directory")


def runner(args):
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
                args.qemu, args.kernel, args.production_initrd,
                PRODUCTION, "incompatible_board", False, args.timeout,
            )
            print("PASS production-foreign-dt: incompatible_board, guest power-off", flush=True)


def usb_runner(args):
    check_inputs(args)
    elf = fixture_elf(args.fixture, USB_FIXTURE)
    with tempfile.TemporaryDirectory(prefix="frico-usb-virt-", dir=args.work_dir) as folder:
        initrd = Path(folder) / "usb-loopback.cpio.gz"
        pack(elf, None, initrd)
        boot(args.qemu, args.kernel, initrd, USB_FIXTURE, "deadline", False, args.timeout)
    print("PASS USB loopback: ACM received, isolated NCM enumerated, detached, guest power-off", flush=True)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    plan = commands.add_parser("pack", help="write one fixture-only ramdisk to a fresh path")
    plan.add_argument("--fixture", type=Path, required=True)
    plan.add_argument("--case", choices=CASE, required=True)
    plan.add_argument("--output", type=Path, required=True)
    usb_plan = commands.add_parser("pack-usb", help="write the USB loopback fixture ramdisk")
    usb_plan.add_argument("--fixture", type=Path, required=True)
    usb_plan.add_argument("--output", type=Path, required=True)
    launch = commands.add_parser("run", help="qualify cases in diskless, isolated QEMU")
    usb = commands.add_parser("run-usb", help="qualify guest-local USB with a dedicated dummy_hcd kernel")
    for command in (launch, usb):
        command.add_argument("--kernel", type=Path, required=True)
        command.add_argument("--fixture", type=Path, required=True)
        command.add_argument("--work-dir", type=Path, required=True)
        command.add_argument("--qemu", default="qemu-system-aarch64")
        command.add_argument("--timeout", type=int, default=35, choices=range(20, 61), metavar="20..60")
    launch.add_argument("--production-initrd", type=Path)
    launch.add_argument("--case", choices=CASE, action="append")
    args = parser.parse_args()
    try:
        if args.command == "pack":
            pack(fixture_elf(args.fixture), args.case, args.output)
        elif args.command == "pack-usb":
            pack(fixture_elf(args.fixture, USB_FIXTURE), None, args.output)
        elif args.command == "run-usb":
            usb_runner(args)
        else:
            runner(args)
    except FixtureError as error:
        parser.exit(1, f"FAIL: {error}\n")
    except (OSError, ValueError, subprocess.SubprocessError):
        parser.exit(1, "FAIL: fixture I/O or QEMU protocol error\n")


if __name__ == "__main__":
    main()
