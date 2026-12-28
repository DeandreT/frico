# SPDX-License-Identifier: MIT
"""Only fresh synthetic PCI UFS images and one disposable recipient per guest."""

import argparse
from collections.abc import Generator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
from io import BufferedReader
import json
import os
from pathlib import Path
import re
import select
import socket
import subprocess
import tempfile
import time
from typing import IO
from unittest.mock import patch

# The launcher adds bringup/install to PYTHONPATH for this fixture only.
import lun_guest  # ty: ignore[import-not-found]
import preserve
import receive

MIB = 1 << 20
WINDOW = 65536
PAYLOAD = b"\x01" * MIB + b"\x11" * MIB
ROLES = ("userdata", "recovery", "dtbo", "vbmeta", "boot", "other")


def geometry(order: str) -> bytes:
    if sorted(order) != list("012345"):
        raise ValueError("invalid SCSI permutation")
    return "".join(
        f"sd{letter} 1 2048 4096 {ROLES[int(lun)]}\n"
        for letter, lun in zip("abcdef", order, strict=True)
    ).encode()


def startup(console: IO[bytes], log: bytearray) -> bytes:
    # Only the letter assignment comes from PL011, never the record stream.
    end = time.monotonic() + 45
    while len(log) < 256 * 1024:
        if not select.select([console], [], [], max(0, end - time.monotonic()))[0]:
            break
        part = os.read(console.fileno(), 4096)
        if not part:
            break
        log.extend(part)
        match = re.search(rb"PRESERVE luns ([0-5]{6})\r?\n", log)
        if match:
            return geometry(match[1].decode())
    raise RuntimeError("missing SCSI assignment")


# Magic + wrapped key + length and authentication tag on every record.
RECORDS = (len(geometry("012345")), 8, MIB, MIB, 32, 8)
FULL = len(b"FRICO_UFS_V1\n") + 384 + sum(n + 4 + 16 for n in RECORDS)


def check(ok: bool, what: str) -> None:
    if not ok:
        raise RuntimeError(what)


def heat(guest: subprocess.Popen[bytes]) -> None:
    # Synthetic supply stimulus over the console, never a preservation ACK.
    assert guest.stdin
    guest.stdin.write(b"hot\n")
    guest.stdin.flush()


def relay(
    wire: socket.socket, peer: socket.socket, guest: subprocess.Popen[bytes], case: str
) -> tuple[int, int]:
    """Forward fragments, checking the byte boundary of each reverse credit."""
    delivered = credits = 0
    withheld = case in ("blocked", "cut")
    end = time.monotonic() + 75
    while True:
        wire.settimeout(max(0, end - time.monotonic()))
        data = wire.recv(min(4093, WINDOW - delivered % WINDOW))
        if not data:
            break
        check(delivered + len(data) <= (WINDOW if withheld else FULL), "excess traffic")
        peer.sendall(data)
        delivered += len(data)
        if delivered % WINDOW == 0:
            check(peer.recv(1) == b"\x06", "missing credit")
            credits += 1
            if not withheld:
                wire.sendall(b"\x06")
            elif case == "blocked":
                heat(guest)
    peer.shutdown(socket.SHUT_WR)
    check(peer.recv(1) == b"", "unexpected reverse traffic")
    return delivered, credits


def receive_case(
    root: Path,
    host: socket.socket,
    guest: subprocess.Popen[bytes],
    case: str,
    layout: bytes,
) -> None:
    expected = case in ("success", "late")
    before = set(root.iterdir())
    events: list[str] = []

    @contextmanager
    def stream() -> Generator[int, None, None]:
        try:
            yield host.fileno()
        except BaseException:
            host.close()
            events.append("abort")
            raise
        else:
            host.close()
            events.append("complete")
            if case == "late":
                heat(guest)
                check(guest.wait(timeout=12) == 0, "late shutdown")

    sync, digest = os.fsync, hashlib.file_digest

    def observe_sync(fd: int) -> None:
        check(host.fileno() == -1 and events[0] == "complete", "sync before release")
        sync(fd)
        events.append("sync")

    def observe_digest(file: BufferedReader, name: str) -> object:
        check(events == ["complete", "sync"], "readback ordering")
        result = digest(file, name)
        events.append("readback")
        return result

    # Same scoped substitution as test_preservation_host.py. No change to
    # geometry validation, available-space margin, deadlines or real I/O.
    with (
        patch.object(preserve, "CAPACITY", len(PAYLOAD)),
        patch.object(os, "fsync", observe_sync),
        patch.object(hashlib, "file_digest", observe_digest),
    ):
        try:
            pin = preserve.receive_preservation(root, layout, stream, total=70, idle=30)
        except EOFError:
            check(
                not expected and events == ["abort"] and set(root.iterdir()) == before,
                "partial result",
            )
            return
    check(
        expected and events == ["complete", "sync", "readback"] + ["sync"] * 4,
        "publication order",
    )
    dest = root / "preserved"
    raw = (dest / "manifest.json").read_bytes()
    check((dest / "userdata.img").read_bytes() == PAYLOAD, "wrong image")
    check((dest / "geometry.txt").read_bytes() == layout, "wrong geometry")
    check(
        hashlib.sha256(raw).hexdigest() == pin
        and json.loads(raw)
        == {
            "role": "userdata",
            "bytes": len(PAYLOAD),
            "sha256": hashlib.sha256(PAYLOAD).hexdigest(),
            "geometry_sha256": hashlib.sha256(layout).hexdigest(),
        },
        "wrong manifest",
    )


def exercise(work: Path, kernel: Path, helper: Path, case: str) -> None:
    root = work / "host"
    root.mkdir(mode=0o700)
    receive.prepare(root)
    public = (root / "overlay/usr/lib/frico/ufs-recipient.der").read_bytes()
    init = work / "init.gz"
    init.write_bytes(lun_guest.archive(kernel, helper, preservation=public))
    command, disks = lun_guest.machine(work, kernel, init, source_only=True)
    command[command.index("-append") + 1] += f" preserve={case} loglevel=7"
    diagnostics = bytearray()
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(work / "wire"))
        listener.listen(1)
        listener.settimeout(15)
        command.extend(
            [
                "-chardev",
                "socket,id=wire,path=wire",
                "-device",
                "virtio-serial-pci",
                "-device",
                "virtserialport,nr=1,chardev=wire,name=preservation",
            ]
        )
        try:
            with subprocess.Popen(
                command, cwd=work, stdin=subprocess.PIPE, stdout=subprocess.PIPE
            ) as guest:
                assert guest.stdout
                try:
                    wire, _ = listener.accept()
                    host, peer = socket.socketpair()
                    with wire, host, peer, ThreadPoolExecutor(max_workers=1) as pool:
                        peer.settimeout(35)
                        layout = startup(guest.stdout, diagnostics)
                        task = pool.submit(
                            receive_case, root, host, guest, case, layout
                        )
                        try:
                            delivered, credits = relay(wire, peer, guest, case)
                        finally:
                            peer.close()
                        task.result()
                    check(guest.wait(timeout=12) == 0, "guest exit")
                finally:
                    if guest.poll() is None:
                        guest.kill()
                    diagnostics.extend(guest.stdout.read())
        finally:
            changed = [
                p.name for p, original in disks.items() if p.read_bytes() != original
            ]
            lines = bytes(diagnostics).splitlines()
            markers = [line for line in lines if b"PRESERVE" in line]
            print(case, markers or lines[-8:], flush=True)
            check(len(disks) == 6 and not changed, f"disk change: {changed}")
    check(
        b"PRESERVE quiet" in diagnostics
        and b"PRESERVE failed" not in diagnostics
        and b"Power down" in diagnostics,
        "guest lifecycle",
    )
    check(
        (b"PRESERVE emergency battery above 59 C" in diagnostics)
        == (case in ("blocked", "late"))
        and (b"PRESERVE returned" in diagnostics) == (case not in ("blocked", "late")),
        "emergency",
    )
    check(
        (f"PRESERVE reclaimed {case}".encode() in diagnostics) == (case != "blocked"),
        "source release",
    )
    withheld = case in ("blocked", "cut")
    size = WINDOW if withheld else FULL - (28 if case == "changed" else 0)
    check(
        delivered == size and credits == (1 if withheld else (size - 1) // WINDOW),
        "wire totals",
    )
    print(
        f"{case}: {delivered} bytes, {credits} credits ({int(withheld)} withheld), six disks unchanged",
        flush=True,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("kernel", "helper", "work"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    for case in ("success", "cut", "changed", "blocked", "late"):
        with tempfile.TemporaryDirectory(dir=args.work) as tmp:
            exercise(
                Path(tmp).resolve(), args.kernel.resolve(), args.helper.resolve(), case
            )


if __name__ == "__main__":
    main()
