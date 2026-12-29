# SPDX-License-Identifier: MIT
"""Diskless virt only: compare kernel terminal timestamps with independent QMP events."""

import argparse
import gzip
import json
from pathlib import Path
import re
import socket
import subprocess
import tempfile

import qemu_fixture as vm

MARKER = b"FRICO_UNATTENDED_V1"
CASES = ("unattended", "stalled", "discovery", "ordinary", "failed", "return")


def check(case: str, console: bytes, qmp: bytes) -> None:
    restart = case == "return"
    expected = "guest-reset" if restart else "guest-shutdown"
    events = [json.loads(line) for line in qmp.splitlines()]
    terminal = [
        event
        for event in events
        if event.get("event") in ("SHUTDOWN", "RESET", "GUEST_PANICKED")
    ]
    if (
        len(terminal) != 1
        or terminal[0]["event"] != "SHUTDOWN"
        or terminal[0].get("data") != {"guest": True, "reason": expected}
    ):
        raise vm.FixtureError(f"{case}: unexpected terminal events {terminal}")
    lines = console.decode(errors="replace").splitlines()
    records = [line for line in lines if line.startswith(("FRICO_", "WORK "))]
    start = re.fullmatch(f"FRICO_UNATTENDED_V1 {case} start_us=([0-9]+)", records[0])
    phases = ["WORK discovery"] + ([] if case == "discovery" else ["WORK reporting"])
    if not start or records[1 : 1 + len(phases)] != phases:
        raise vm.FixtureError(f"{case}: missing worker evidence")
    reports = records[1 + len(phases) :]
    if case == "unattended":
        ticks = [int(line.removeprefix("WORK report_us=")) for line in reports]
        if (
            len(ticks) < 10
            or ticks[0] > 500_000
            or ticks[-1] < 1_500_000
            or ticks != sorted(set(ticks))
        ):
            raise vm.FixtureError("reporting did not persist")
    elif reports:
        raise vm.FixtureError("unexpected progress")
    reason = "Restarting system with command 'bootloader'" if restart else "Power down"
    stamps = re.findall(
        r"^\[\s*(\d+\.\d+)\] reboot: (Power down|Restarting system.*)$",
        "\n".join(lines),
        re.MULTILINE,
    )
    if len(stamps) != 1 or stamps[0][1] != reason:
        raise vm.FixtureError(f"{case}: unexpected kernel outcome {stamps}")
    seconds = float(stamps[0][0]) - int(start[1]) / 1_000_000
    low, high = (0, 1.5) if case in ("return", "failed") else (2, 3)
    if not low <= seconds <= high:
        raise vm.FixtureError(
            f"{case}: kernel terminal message outside bound: {seconds}"
        )
    print(
        f"{case}: {len(reports)} reports, kernel {reason} +{seconds:.6f}s, QMP {expected}",
        flush=True,
    )


def run(kernel: Path, initrd: Path, case: str) -> None:
    control, remote = socket.socketpair()
    with control, remote:
        args = vm.qemu_command("qemu-system-aarch64", kernel, initrd, remote.fileno())
        args[-1] = (
            "console=ttyAMA0,115200 rdinit=/init debugfs=off loglevel=7 printk.time=1 panic=0"
        )
        with subprocess.Popen(
            args,
            pass_fds=(remote.fileno(),),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        ) as guest:
            remote.close()
            try:
                console, qmp = vm.read_guest(guest, control, 45)
            finally:
                if guest.poll() is None:
                    guest.kill()
                    guest.wait()
    check(case, console, qmp)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("kernel", "fixture", "work-dir"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    args = parser.parse_args()
    vm.check_inputs(args)
    image = args.kernel.read_bytes()
    config = gzip.decompress(image.split(b"IKCFG_ST", 1)[1].split(b"IKCFG_ED", 1)[0])
    for option in (b"BLOCK", b"MODULES", b"INET", b"BRIDGE"):
        if b"# CONFIG_" + option + b" is not set" not in config.splitlines():
            raise vm.FixtureError(f"unexpected kernel config: {option!r}")
    elf = vm.fixture_elf(args.fixture, MARKER)
    with tempfile.TemporaryDirectory(dir=args.work_dir) as work:
        initrd = Path(work) / "generated.cpio.gz"
        for case in CASES:
            initrd.write_bytes(vm.archive(elf, case))
            run(args.kernel, initrd, case)


if __name__ == "__main__":
    main()
