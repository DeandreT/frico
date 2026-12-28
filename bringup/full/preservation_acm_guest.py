# SPDX-License-Identifier: MIT
"""Diskless QEMU. The host verifier sees only a private virtio socket."""

import argparse
from collections.abc import Generator
from contextlib import contextmanager
import gzip
import hashlib
import json
import lzma
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
from unittest.mock import patch

from acm_guest import VERSION
from cryptography.exceptions import InvalidTag  # ty: ignore[import-not-found]
from frico_vm.initramfs import CpioEntry, encode_cpio_newc
import preservation_transport as transport
import preserve
import receive

DATA = b"q" * (2 * receive.WINDOW) + b"\x93" * 4096
GEOMETRY = b"sda 1 2048 264 userdata\n"
WIRE = 13 + 384 + len(GEOMETRY) + 8 + len(DATA) + 32 + 8 + 5 * 20
CASES = {
    "success": "ACM confirmed",
    "malformed": "ACM failed Greeting InvalidData",
    "unopened": "ACM unopened",
    "withheld": "ACM withheld 1",
    "bad": "ACM failed Receipt InvalidData",
    "absent": "ACM relay receipt",
    "disconnect": "ACM failed Receipt",
    "corrupt": "ACM emitted",
    "emergency": "ACM battery emergency",
}


def archive(kernel: Path, helper: Path, public: bytes, case: str) -> bytes:
    entries = [CpioEntry(p, 0o40755) for p in ("dev", "sys", "proc", "battery")]
    entries.extend(
        [
            CpioEntry("dev/console", 0o20600, b"", 5, 1),
            CpioEntry("busybox", 0o100755, (kernel / "usr/bin/busybox").read_bytes()),
            CpioEntry("helper", 0o100755, helper.read_bytes()),
            CpioEntry("recipient.der", 0o100400, public),
            CpioEntry("case", 0o100400, case.encode()),
            CpioEntry("battery/temp", 0o100400, b"590"),
            CpioEntry("hot", 0o100400, b"591"),
        ]
    )
    script = [
        "#!/busybox sh",
        "set -eu",
        "/busybox mount -t devtmpfs devtmpfs /dev",
        "/busybox mount -t sysfs sysfs /sys",
        "/busybox mount -t proc proc /proc",
    ]
    for name in (
        "usb-common",
        "usbcore",
        "udc-core",
        "configfs",
        "libcomposite",
        "u_serial",
        "usb_f_acm",
        "cdc-acm",
        "dummy_hcd",
    ):
        (path,) = (kernel / "usr/lib/modules" / VERSION).rglob(name + ".ko.xz")
        entries.append(
            CpioEntry(name + ".ko", 0o100400, lzma.decompress(path.read_bytes()))
        )
        script.append(f"/busybox insmod /{name}.ko")
    script.append("exec /helper\n")
    entries.append(CpioEntry("init", 0o100755, "\n".join(script).encode()))
    return gzip.compress(encode_cpio_newc(entries), compresslevel=1, mtime=0)


def exchange(
    root: Path, peer: socket.socket, guest: subprocess.Popen[bytes], case: str
) -> None:
    original = set(root.iterdir())
    controls = []
    send = transport.send
    sync = os.fsync

    @contextmanager
    def acquire() -> Generator[int, None, None]:
        with peer:
            yield peer.fileno()
        # Fixture barrier: even guest poweroff precedes local verification.
        assert guest.wait(timeout=20) == 0

    def control(fd: int, data: bytes, end: float) -> None:
        controls.append(data)
        if case == "disconnect" and data == b".":
            send(fd, b"x", end)  # Relay-only stimulus, never sent to the gadget.
            peer.shutdown(socket.SHUT_WR)
        send(fd, data, end)

    def local(fd: int) -> None:
        assert peer.fileno() == -1 and guest.returncode == 0
        sync(fd)

    with (
        patch.object(preserve, "CAPACITY", len(DATA)),
        patch.object(transport, "send", control),
        patch.object(os, "fsync", local),
    ):
        try:
            pin, queued = transport.capture(
                root, GEOMETRY, acquire, total=55, idle=25, greeting=10, receipt=3
            )
        except (EOFError, ConnectionResetError, InvalidTag) as error:
            assert case in ("unopened", "malformed", "withheld", "corrupt")
            assert isinstance(error, InvalidTag) == (case == "corrupt")
            assert set(root.iterdir()) == original and controls == [transport.START]
            return
    assert case in ("success", "bad", "absent", "disconnect", "emergency")
    assert controls == [transport.START, b"."] and queued == (case != "disconnect")
    dest = root / "preserved"
    assert (dest / "userdata.img").read_bytes() == DATA
    assert (dest / "geometry.txt").read_bytes() == GEOMETRY
    manifest = (dest / "manifest.json").read_bytes()
    assert hashlib.sha256(manifest).hexdigest() == pin
    assert json.loads(manifest) == {
        "role": "userdata",
        "bytes": len(DATA),
        "sha256": hashlib.sha256(DATA).hexdigest(),
        "geometry_sha256": hashlib.sha256(GEOMETRY).hexdigest(),
    }
    print(f"{case}: verified after exit, receipt queued={queued}", flush=True)


def run(work: Path, kernel: Path, helper: Path, case: str) -> None:
    root = work / "host"
    root.mkdir(mode=0o700)
    receive.prepare(root)
    public = (root / "overlay/usr/lib/frico/ufs-recipient.der").read_bytes()
    (work / "init.gz").write_bytes(archive(kernel, helper, public, case))
    command = [
        "qemu-system-aarch64",
        "-no-user-config",
        "-nodefaults",
        "-machine",
        "virt,gic-version=3",
        "-cpu",
        "max",
        "-accel",
        "tcg,thread=multi",
        "-smp",
        "2",
        "-m",
        "384",
        "-display",
        "none",
        "-nic",
        "none",
        "-serial",
        "stdio",
        "-no-reboot",
        "-kernel",
        str(kernel / "boot" / f"vmlinuz-{VERSION}"),
        "-initrd",
        "init.gz",
        "-append",
        "rdinit=/init console=ttyAMA0 loglevel=7 panic=-1",
        "-chardev",
        "socket,id=wire,path=wire",
        "-device",
        "virtio-serial-pci",
        "-device",
        "virtserialport,nr=1,chardev=wire,name=preservation",
    ]
    log = work / "console"
    start = time.monotonic()
    with socket.socket(socket.AF_UNIX) as listener, log.open("xb") as console:
        listener.bind(str(work / "wire"))
        listener.listen(1)
        listener.settimeout(12)
        with subprocess.Popen(
            command, cwd=work, stdin=subprocess.DEVNULL, stdout=console
        ) as guest:
            try:
                peer, _ = listener.accept()
                with peer:
                    exchange(root, peer, guest, case)
                assert guest.wait(timeout=20) == 0
            finally:
                if guest.poll() is None:
                    guest.kill()
                lines = log.read_bytes().splitlines()
                markers = [line for line in lines if b"ACM " in line]
                print(
                    case,
                    round(time.monotonic() - start, 3),
                    markers or lines[-8:],
                    flush=True,
                )
    text = log.read_bytes()
    assert b"Power down" in text and b"ACM relay failed" not in text
    assert CASES[case].encode() in text
    assert (b"ACM confirmed" in text) == (case == "success")
    assert (b"ACM battery emergency" in text) == (case == "emergency")
    if case in ("unopened", "malformed", "withheld"):
        assert b"ACM emitted" not in text
    else:
        assert f"ACM forwarded {WIRE} credits=2".encode() in text
    if case in ("absent", "corrupt", "unopened", "withheld"):
        phase = {"unopened": "Greeting", "withheld": "Stream"}.get(case, "Receipt")
        assert (
            f"ACM timeout {phase}".encode() in text
            or f"ACM failed {phase} TimedOut".encode() in text
        )


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for option in ("kernel", "helper", "work"):
        cli.add_argument("--" + option, type=Path, required=True)
    cli.add_argument("--case", choices=CASES, action="append")
    args = cli.parse_args()
    for case in args.case or CASES:
        with tempfile.TemporaryDirectory(dir=args.work) as tmp:
            run(Path(tmp), args.kernel.resolve(), args.helper.resolve(), case)
