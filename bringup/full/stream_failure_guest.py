# SPDX-License-Identifier: MIT
"""Exercise failed temporary root transfers with two ends of a guest-only ACM link."""

import argparse
import gzip
import json
import lzma
from pathlib import Path
import socket
import subprocess
import tempfile

from acm_guest import VERSION
from bringup.init.qemu_fixture import qemu_command, read_guest
from frico_vm.initramfs import CpioEntry, encode_cpio_newc

MODULES = (
    "usb-common",
    "usbcore",
    "udc-core",
    "configfs",
    "libcomposite",
    "u_serial",
    "usb_f_acm",
    "cdc-acm",
    "dummy_hcd",
    "lz4_compress",
    "lz4hc_compress",
    "zram",
)


def common(kernel: Path) -> list[CpioEntry]:
    modules = kernel / "usr/lib/modules" / VERSION
    entries = [CpioEntry(name, 0o40755) for name in ("dev", "sys", "proc")]
    entries.append(CpioEntry("dev/console", 0o20600, b"", 5, 1))
    entries.append(
        CpioEntry("busybox", 0o100755, (kernel / "usr/bin/busybox").read_bytes())
    )
    init = [
        "#!/busybox sh",
        "set -eu",
        "/busybox mount -t devtmpfs devtmpfs /dev",
        "/busybox mount -t sysfs sysfs /sys",
        "/busybox mount -t proc proc /proc",
    ]
    for name in MODULES:
        (path,) = modules.rglob(name + ".ko.xz")
        entries.append(
            CpioEntry(name + ".ko", 0o100400, lzma.decompress(path.read_bytes()))
        )
        init.append(f"/busybox insmod /{name}.ko")
    init.append("exec /receiver\n")
    entries.append(CpioEntry("init", 0o100755, "\n".join(init).encode()))
    return entries


def run(kernel: Path, initrd: Path, case: str) -> None:
    control, remote = socket.socketpair()
    with control, remote:
        command = qemu_command("qemu-system-aarch64", kernel, initrd, remote.fileno())
        command[-1] = "console=ttyAMA0 rdinit=/init loglevel=5 panic=0"
        with subprocess.Popen(
            command,
            pass_fds=(remote.fileno(),),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        ) as guest:
            remote.close()
            try:
                console, qmp = read_guest(guest, control, 90)
            finally:
                if guest.poll() is None:
                    guest.kill()
                    guest.wait()
    events = [json.loads(line) for line in qmp.splitlines()]
    shutdown = [event["data"] for event in events if event.get("event") == "SHUTDOWN"]
    restart = case == "trial"
    reason = "guest-reset" if restart else "guest-shutdown"
    marker = {
        "good": b"ACM verified ACK and zram readback",
        "boundary": b"ACM verified ACK and zram readback",
        "hot": b"phoenix-root: stopped: battery above 59 C",
        "empty": b"phoenix-root: stopped: empty battery",
        "collision": b"phoenix-root: stopped: battery above 59 C",
        "handoff": b"phoenix-root: stopped: empty battery",
        "trial": b"phoenix-root: transfer failed: root digest; requesting bootloader",
    }.get(case, b"phoenix-root: stopped: root digest")
    lines = console.splitlines()
    before = {
        "hot": b"ACM withholding stream",
        "empty": b"ACM withholding stream",
        "collision": b"ACM failure: root digest",
        "handoff": b"ACM verified ACK and zram readback",
    }.get(case)
    reboot = b"reboot: Restarting system with command 'bootloader'"
    restarts = [i for i, line in enumerate(lines) if b"Restarting system" in line]
    if (
        lines.count(marker) != 1
        or (before is not None and before not in lines[: lines.index(marker)])
        or b"ACM missed emergency" in console
        or (not restart and b"requesting bootloader" in console)
        or (case in ("good", "boundary") and b"phoenix-root: stopped:" in console)
        or len(restarts) != int(restart)
        or (
            restart
            and (
                restarts[0] <= lines.index(marker)
                or not lines[restarts[0]].endswith(reboot)
            )
        )
        or shutdown != [{"guest": True, "reason": reason}]
        or any(e.get("event") in ("GUEST_PANICKED", "RESET") for e in events)
    ):
        raise RuntimeError(f"{case}: {shutdown!r}, {console[-1200:]!r}")
    print(case, marker.decode(), reboot.decode() if restart else "", reason, flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("kernel", "default", "trial", "work"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    entries = common(args.kernel)
    with tempfile.TemporaryDirectory(dir=args.work) as tmp:
        for case in (
            "default",
            "unsupported",
            "virt",
            "trial",
            "good",
            "boundary",
            "hot",
            "empty",
            "collision",
            "handoff",
        ):
            receiver = args.default if case == "default" else args.trial
            archive = encode_cpio_newc(
                entries
                + [
                    CpioEntry("case", 0o100400, case.encode()),
                    CpioEntry("receiver", 0o100755, receiver.read_bytes()),
                ]
            )
            initrd = Path(tmp) / "initrd.gz"
            initrd.write_bytes(gzip.compress(archive, compresslevel=1, mtime=0))
            run(args.kernel / "boot" / ("vmlinuz-" + VERSION), initrd, case)


if __name__ == "__main__":
    main()
