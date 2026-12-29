# SPDX-License-Identifier: MIT
"""Full generated recovery only. No input media, device or saved-image arguments."""

import argparse
from collections.abc import Callable, Generator
from contextlib import chdir, contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import select
import socket
import subprocess
import tempfile
import time
from typing import BinaryIO
from unittest.mock import patch
import uuid

import final_boot
from full_wire_guest import placement
from installed_guest import require
import installer
from installer import BLOCK, sha
from lun_guest import MIB, ROLES
import measure
import preserve
from provision import file_hash
import receive
import return_disk_guest as guest
from return_reader_guest import SAVED
import same_disk_guest as disk
from same_disk_guest import (
    CUT,
    DATA,
    DRIVES,
    FRAME,
    GEOMETRY,
    IMAGES,
    NAMES,
    load,
    save,
)
from state_spec import GUARD
import storage
from test_prefix import wrap_fixture
import whole_return

PREFIX = 106 << 30
TOTAL = 113_885_650_944
BOOT = 96 * MIB
LENGTHS = (TOTAL, 2 * MIB, 2 * MIB, 2 * MIB, BOOT, 2 * MIB)
STATE = Path("state.ext4")
STOCK = IMAGES / "boot.img"


class Timings:
    def __init__(self) -> None:
        self.longest = 0.0
        self.scans: list[float] = []
        self.forward = installer.send
        self.chunks = self.payload = 0

    def send(self, fd: int, data: bytes) -> None:
        self.forward(fd, data)
        # Only page-aligned payloads reach this size. Exclude contact and ACK
        # messages, and never count an interrupted send as a completed chunk.
        if len(data) >= 4096:
            self.chunks += 1
            self.payload += len(data)

    @contextmanager
    def phase(self, name: str) -> Generator[None, None, None]:
        start = time.monotonic()
        print("starting", name, flush=True)
        outcome = "failed"
        try:
            with (
                patch.object(installer, "select", self),
                patch.object(installer, "send", self.send),
            ):
                yield
            outcome = "completed"
        finally:
            print(
                "phase",
                name,
                outcome,
                "elapsed",
                time.monotonic() - start,
                "max writable wait",
                self.longest,
                "7200s reads",
                self.scans,
                "completed installer chunks/bytes",
                self.chunks,
                self.payload,
                flush=True,
            )

    def select(
        self, reads: list[int], writes: list[int], errors: list[int], timeout: int
    ) -> tuple[list[int], list[int], list[int]]:
        started = time.monotonic()
        try:
            return select.select(reads, writes, errors, timeout)
        finally:
            elapsed = time.monotonic() - started
            if writes:
                self.longest = max(self.longest, elapsed)
            if reads and timeout == 7200:
                self.scans.append(round(elapsed, 3))


def span(path: Path, offset: int, length: int) -> bytes:
    h = sha256()
    with path.open("rb") as f:
        f.seek(offset)
        while length:
            size = min(BLOCK, length)
            chunk = f.read(size)
            require(len(chunk) == size, "short comparison")
            h.update(chunk)
            length -= size
    return h.digest()


def fields(path: Path, offset: int, prefix: int, total: int) -> bytes:
    """Independent reads with explicit boundaries, including the fractional tail."""
    end = prefix - len(GUARD)
    require(CUT < end < prefix < total, "measurement boundaries")
    with path.open("rb") as f:
        f.seek(offset + 1024)
        sb = f.read(1024)
    layout = sb[56:58] + sb[104:120] + sb[24:28] + sb[4:8] + sb[336:340]
    return b"".join(
        (
            span(path, offset, total),
            sha(layout),
            sha(sb),
            span(path, offset, prefix),
            span(path, offset, CUT),
            span(path, offset + CUT, end - CUT),
            span(path, offset + end, len(GUARD)),
            span(path, offset + prefix, total - prefix),
        )
    )


def original(f: BinaryIO, base: int, prefix: int, total: int) -> None:
    # The file is new. Sparse holes represent actual zero bytes. Keep traffic
    # between zero runs and displace the reserved page with nonzero stock.
    for at in range(0, prefix, 1 << 30):
        f.seek(base + at)
        f.write(at.to_bytes(8, "little") + b"A" * 4088)
    f.seek(base + prefix - len(GUARD))
    f.write(b"P" * len(GUARD))
    for at in range(prefix, total, MIB):
        f.write(b"T" * min(MIB, total - at))


def backing(index: int, length: int, marker: bytes) -> None:
    path = DRIVES[index]
    with path.open("xb") as f:
        f.truncate(length + 2 * MIB)
        f.seek(MIB)
        if index == 0:
            original(f, MIB, PREFIX, length)
        elif index == 5:
            f.write(marker)
        else:
            with (IMAGES / f"{NAMES[index]}.img").open("rb") as src:
                while data := src.read(BLOCK):
                    f.write(data)
    subprocess.run(
        ["sfdisk", "--sector-size", "4096", "--no-reread", "--no-tell-kernel", path],
        input=f"label: gpt\nstart=256,size={length // 4096},name={ROLES[index]}\n",
        text=True,
        stdout=subprocess.DEVNULL,
        check=True,
    )
    path.chmod(0o400)
    with path.open("rb") as f:
        os.fsync(f.fileno())
    require(path.stat().st_size == length + 2 * MIB, "wrong backing extent")


def create() -> None:
    require(
        preserve.CAPACITY == TOTAL and TOTAL - PREFIX == 69_017_600, "standard capacity"
    )
    IMAGES.mkdir(mode=0o700)
    SAVED.mkdir(mode=0o700)
    geometry = "".join(
        f"sd{chr(97 + i)} 1 2048 {LENGTHS[i] // 512} {name}\n"
        for i, name in enumerate(NAMES)
    ).encode()
    GEOMETRY.write_bytes(geometry)
    (SAVED / "geometry.txt").write_bytes(geometry)
    # Construct synthetic offline inputs. Both real planners independently
    # verify their manifests. This is not a preservation transport receipt.
    refs = {}
    for role in receive.LIMITS:
        i = NAMES.index(role)
        path = IMAGES / f"{role}.img"
        with path.open("xb") as f:
            for _ in range(LENGTHS[i] // MIB):
                f.write(bytes([160 + i]) * MIB)
            if role == "boot":
                f.seek(0)
                f.write(b"ANDROID!")
        refs[role] = {"bytes": LENGTHS[i], "sha256": file_hash(path)}
    installed = IMAGES / "installed.json"
    installed.write_text(json.dumps(refs, indent=2))
    with DATA.open("xb") as f:
        original(f, 0, PREFIX, TOTAL)
    require(DATA.stat().st_size == TOTAL, "saved length")
    stock = file_hash(DATA)
    manifest = SAVED / "manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "role": "userdata",
                "bytes": TOTAL,
                "sha256": stock,
                "geometry_sha256": file_hash(GEOMETRY),
            },
            sort_keys=True,
        )
    )
    save(
        "capture",
        {
            "installed": file_hash(installed),
            "manifest": file_hash(manifest),
            "geometry": file_hash(GEOMETRY),
        },
    )
    marker = os.urandom(LENGTHS[5])
    for i, length in enumerate(LENGTHS):
        backing(i, length, marker)
        expected = (
            stock
            if i == 0
            else sha(marker).hex()
            if i == 5
            else refs[NAMES[i]]["sha256"]
        )
        require(
            span(DRIVES[i], MIB, length).hex() == expected, "initial partition mismatch"
        )
    FRAME.parent.mkdir()
    with FRAME.open("xb") as f:
        f.truncate(128 * MIB)
    subprocess.run(["mkfs.btrfs", "-q", "-f", FRAME], check=True)
    spec = storage.prepare(FRAME, Path.cwd(), 106, file_hash(FRAME), guarded=True)
    Path("state.spec").write_bytes(spec)
    wrap_fixture(Path.cwd(), spec)
    save(
        "target",
        {"geometry": file_hash(GEOMETRY), "other": sha(marker).hex(), "stock": stock},
    )
    save(
        "initial",
        {
            "spec": sha(spec).hex(),
            "target": file_hash(Path("target")),
            "capture": file_hash(Path("capture")),
            "disks": sha(str(disk.protected()).encode()).hex(),
        },
    )
    disk.retain()


def boot_equal(paired: bool) -> None:
    require(STOCK.stat().st_size == BOOT, "stock boot length")
    image = Path("boot.img") if paired else STOCK
    length = image.stat().st_size
    require(
        0 < length <= BOOT
        and span(DRIVES[4], MIB, length).hex() == file_hash(image)
        and span(DRIVES[4], MIB + length, BOOT - length)
        == span(STOCK, length, BOOT - length),
        "boot or padding",
    )


def series(kernel: Path, helper: Path) -> None:
    ids: set[uuid.UUID] = set()
    create()

    def run(
        phase: str,
        files: dict[str, bytes],
        exchange: Callable[[socket.socket], None] | None = None,
        public: bytes = b"",
    ) -> str:
        with Timings().phase(phase):
            return guest.boot(
                kernel, helper, phase, files, ids, exchange, public, full=True
            )

    tail = span(DATA, PREFIX, TOTAL - PREFIX)
    for phase in ("stage", "boot"):
        image, files = disk.inputs(phase, kernel)
        raw = files["wire.plan"]
        if phase == "stage":
            print("stage placement", placement(raw), flush=True)
            require(
                image.stat().st_size == PREFIX and placement(raw)[3] == 0, "guard chunk"
            )
        run(
            phase,
            files,
            lambda peer, image=image, raw=raw, phase=phase, files=files: installer.feed(
                peer.fileno(),
                image,
                raw,
                files["key"],
                phase == "boot",
                state_spec_sha256=load("initial")["spec"],
            ),
        )
        require(
            span(DRIVES[0], MIB, PREFIX).hex() == file_hash(STATE)
            and span(DRIVES[0], MIB + PREFIX, TOTAL - PREFIX) == tail,
            "stage or tail",
        )
        boot_equal(phase == "boot")
        if phase == "boot":
            save("install", {"spec": load("initial")["spec"], "final": sha(raw).hex()})
            disk.retain()
    _, files = disk.inputs("use", kernel)
    require("RETURN unmounted" in run("use", files), "clean unmount")
    pins = guest.evidence()
    request = guest.request_for(pins)
    root = Path("recipient").resolve()
    root.mkdir(mode=0o700)
    receive.prepare(root)
    reports = []

    def observe(peer: socket.socket) -> None:
        geometry = GEOMETRY.read_bytes()
        start = time.monotonic()
        try:
            reports.append(measure.exchange(peer.fileno(), root, request, geometry))
        finally:
            print("protected exchange elapsed", time.monotonic() - start, flush=True)

    run(
        "measure",
        {"measure.plan": request},
        observe,
        (root / "overlay/usr/lib/frico/ufs-recipient.der").read_bytes(),
    )
    (report,) = reports
    actual = fields(DRIVES[0], MIB, PREFIX, TOTAL)
    require(
        report
        == measure.HEADER.pack(
            b"MSR1", sha(request), sha(GEOMETRY.read_bytes()), guest.LINKS, TOTAL
        )
        + actual
        and actual[128:160] != span(STATE, 0, CUT)
        and actual[160:192] != span(STATE, CUT, PREFIX - len(GUARD) - CUT)
        and actual[-64:] == sha(GUARD) + tail,
        "independent used-state MSR1",
    )
    boot_equal(True)
    guest.BASELINE.write_bytes(request + report)
    print("verified detached MSR1", flush=True)
    baseline = sha(request + report)
    disk.retain()
    op = whole_return.Operation(
        pins.geometry,
        pins.installed,
        pins.manifest,
        pins.spec,
        pins.final,
        baseline.hex(),
        guest.LINKS,
        CUT,
    )
    data = whole_return.prepare(
        IMAGES.resolve(), SAVED.resolve(), Path.cwd(), FRAME, guest.BASELINE, op
    )
    print("return placement", placement(data.wire), flush=True)
    require(
        data.original.hex() == load("target")["stock"]
        and data.wire[-32:] == span(DATA, TOTAL - 1_908_736, 1_908_736),
        "original pins",
    )
    key = os.urandom(32)
    run(
        "data",
        {
            "key": key,
            "table": data.wire,
            "table.pin": sha(data.wire),
            "context": data.context,
            "context.pin": sha(data.context),
            "baseline": data.measurement,
            "baseline.pin": baseline,
            "original": data.original,
        },
        lambda peer: data.send(peer, key),
    )
    require(span(DRIVES[0], MIB, TOTAL) == data.original, "detached userdata")
    boot_equal(True)
    print("verified detached userdata", flush=True)
    final = final_boot.prepare(
        IMAGES.resolve(), SAVED.resolve(), Path.cwd(), FRAME, pins
    )
    require(final.operation.endswith(request[192:] + data.context), "changed pair")
    approved = sha(final.operation)
    inputs = {"operation": final.operation, "approved": approved}

    def cold(state: str) -> None:
        log = run("cold", inputs.copy())
        rows = re.findall(r"^RETURN hash (\w+) ([a-f0-9]{64})$", log, re.MULTILINE)
        expected = {
            name: span(DRIVES[i], MIB, LENGTHS[i]).hex() for i, name in enumerate(NAMES)
        }
        require(
            f"RETURN cold {state}" in log
            and len(rows) == 6
            and dict(rows) == expected
            and expected["userdata"] == load("target")["stock"],
            "cold partition comparison",
        )
        boot_equal(state == "Paired")
        print("verified cold", state, flush=True)

    cold("Paired")
    fresh = os.urandom(32)
    require(fresh != key, "key reuse")
    receipts = []

    def commit(peer: socket.socket) -> None:
        receipts.append(final.transfer(peer, fresh))

    run("final", {**inputs, "key": fresh}, commit)
    require(receipts == [approved], "missing final receipt")
    boot_equal(False)
    require(span(DRIVES[0], MIB, TOTAL) == data.original, "final detached userdata")
    cold("Original")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--helper", type=Path, required=True)
    args = parser.parse_args()
    kernel = args.kernel.resolve(strict=True)
    helper = args.helper.resolve(strict=True)
    os.umask(0o077)
    scratch = Path(os.environ["TMPDIR"])
    receive._private(scratch)
    with (
        tempfile.TemporaryDirectory(dir=scratch.resolve(strict=True)) as private,
        chdir(private),
    ):
        series(kernel, helper)
