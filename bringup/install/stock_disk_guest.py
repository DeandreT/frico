# SPDX-License-Identifier: MIT
"""One generated stock-selected return. Accept no media or device paths."""

import argparse
from contextlib import chdir
import gzip
import os
from pathlib import Path
import socket
import stat
import subprocess
import tempfile
from unittest.mock import patch
import uuid

from frico_vm.initramfs import CpioEntry, encode_cpio_newc
from installed_guest import require
import installer
import measure
import pack
import preserve
from provision import file_hash
import receive
import return_disk_guest as guest
from same_disk_guest import DATA, DRIVES, FRAME, GEOMETRY, IMAGES, SIZE, part
from state_spec import GUARD
import stock_measure
import stock_recovery


def stage() -> argparse.Namespace:
    root = Path.cwd()
    kit = root / "stage"
    kit.mkdir()
    args = argparse.Namespace(
        root=FRAME.resolve(),
        installer=kit,
        images=IMAGES.resolve(),
        preserved=DATA.resolve().parent,
        media=root,
        root_sha256=file_hash(FRAME),
        installed_sha256=file_hash(IMAGES / "installed.json"),
        geometry_sha256=file_hash(GEOMETRY),
        state_spec_sha256=file_hash(Path("state.spec")),
        manifest_sha256=file_hash(DATA.parent / "manifest.json"),
    )
    plan = installer.inspected_plan(
        root,
        FRAME,
        GEOMETRY,
        False,
        state_spec_sha256=args.state_spec_sha256,
        root_sha256=args.root_sha256,
    )
    entries = []
    for name, value in (("install.plan", plan), ("install.key", os.urandom(32))):
        (kit / name).write_bytes(value)
        entries.append(CpioEntry(name, stat.S_IFREG | 0o400, value))
    archive = gzip.compress(encode_cpio_newc(entries), mtime=0)
    (kit / "initramfs.gz").write_bytes(archive)
    pack.wrap_boot(kit, b"generated", b"dt", archive)
    return args


def checkpoint(args: argparse.Namespace, geometry: bytes) -> None:
    used = Path("used")
    used.write_bytes(Path("state.ext4").read_bytes())
    witness = os.urandom(65536)
    Path("witness").write_bytes(witness)
    subprocess.run(["debugfs", "-w", "-R", "write witness /used", used], check=True)
    subprocess.run(["e2fsck", "-fn", used], check=True, stdout=subprocess.DEVNULL)
    require(
        subprocess.check_output(["debugfs", "-R", "cat /used", used]) == witness,
        "used ext4 witness",
    )
    prefix = used.read_bytes()
    require(len(prefix) == SIZE and prefix.endswith(GUARD), "guarded prefix")
    # Select and close the reference before attaching any disk to QEMU.
    data = prefix + DATA.read_bytes()[SIZE:]
    folder = Path.cwd() / "checkpoint"
    folder.mkdir()
    chunks = (data[i : i + receive.CHUNK] for i in range(0, len(data), receive.CHUNK))
    records = iter((geometry, b"userdata", *chunks, installer.sha(data), b"complete"))
    args.capture_manifest_sha256 = preserve.preserve(folder, geometry, records.__next__)
    args.capture = folder / "preserved"
    DRIVES[0].chmod(0o600)
    with DRIVES[0].open("r+b") as disk:
        disk.seek(guest.MIB)
        disk.write(prefix)
        os.fsync(disk.fileno())
    DRIVES[0].chmod(0o400)
    require(part(0) == data and data != DATA.read_bytes(), "checkpoint placement")


def compare(kernel: Path, helper: Path) -> None:
    guest.disk.create()
    original = [file_hash(path) for path in DRIVES]
    args = stage()
    geometry, context, prefix, stable = stock_measure.reference(args)
    require(prefix == SIZE, "stage length")
    checkpoint(args, geometry)
    ids: set[uuid.UUID] = set()
    recipient = Path.cwd() / "recipient"
    recipient.mkdir()
    receive.prepare(recipient)
    public = (recipient / "overlay/usr/lib/frico/ufs-recipient.der").read_bytes()
    request = os.urandom(16) + context
    args.report = Path.cwd() / "observation"

    def observe(peer: socket.socket) -> None:
        report = measure.exchange(peer.fileno(), recipient, request, geometry)
        args.report.write_bytes(request + report)

    guest.boot(
        kernel, helper, "measure", {"measure.plan": request}, ids, observe, public
    )
    stable()
    args.report_sha256 = file_hash(args.report)
    args.links = guest.LINKS.hex()
    operation, layout, plan = stock_recovery.operation(args)
    require(operation.end == SIZE and layout == geometry, "stock write selection")
    key = os.urandom(32)

    def transfer(peer: socket.socket) -> None:
        require(operation.send(peer, key) is not None, "missing return receipt")

    files = {"geometry.txt": geometry, "stock.plan": plan, "stock.key": key}
    log = guest.boot(kernel, helper, "stock", files, ids, transfer)
    for event in ("exclusive claim", "BLKFLSBUF complete", "verified and acknowledged"):
        require(log.count("STOCK " + event) == 1, event)
    require([file_hash(path) for path in DRIVES] == original, "detached disk mismatch")
    require(part(0) == DATA.read_bytes(), "original userdata")
    print("Stock return: six complete detached disks match the originals")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--helper", type=Path, required=True)
    args = parser.parse_args()
    kernel = args.kernel.resolve(strict=True)
    helper = args.helper.resolve(strict=True)
    os.umask(0o077)
    with (
        tempfile.TemporaryDirectory() as root,
        chdir(root),
        patch.object(guest.reader, "TOTAL", guest.TOTAL),
        patch.object(guest.disk, "TOTAL", guest.TOTAL),
        patch.object(preserve, "CAPACITY", guest.TOTAL),
    ):
        compare(kernel, helper)


if __name__ == "__main__":
    main()
