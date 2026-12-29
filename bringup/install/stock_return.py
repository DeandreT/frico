# SPDX-License-Identifier: MIT
"""Stock-prefix host session. No installer dispatch or port selection."""

from argparse import Namespace
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import socket
import struct
from typing import BinaryIO

from backup_pack import bounded
from continuity import _regular
import installer
import measure
import preserve
import stock_measure

PURPOSE = b"FRICOS01"
BLOCK = installer.BLOCK


def matches(
    report: dict[str, bytes], saved: Path, fresh: Path, prefix: int, end: int
) -> bool:
    """The only mixtures are fresh through end and original thereafter."""
    if end in (0, prefix):
        return stock_measure.matches(
            report,
            fresh if end else saved,
            prefix if end else preserve.CAPACITY,
            saved,
            prefix,
        )
    # Both partial cases have a fresh first chunk and an original page.
    whole, body, survivor, tail = (sha256() for _ in range(4))
    with (
        _regular(saved, preserve.CAPACITY) as original,
        _regular(fresh, prefix) as stage,
    ):
        first = stage.read(BLOCK)
        measure.check(len(first) == BLOCK)
        whole.update(first)
        body.update(first)
        sb = first[1024:2048]
        layout = sb[56:58] + sb[104:120] + sb[24:28] + sb[4:8] + sb[336:340]
        source = stage if end > BLOCK else original
        source.seek(BLOCK)
        for at in range(BLOCK, prefix - measure.PAGE, BLOCK):
            n = min(BLOCK, prefix - measure.PAGE - at)
            data = source.read(n)
            measure.check(len(data) == n)
            whole.update(data)
            body.update(data)
            survivor.update(data)
        original.seek(prefix - measure.PAGE)
        page = original.read(measure.PAGE)
        measure.check(len(page) == measure.PAGE)
        whole.update(page)
        body.update(page)
        while data := original.read(BLOCK):
            whole.update(data)
            tail.update(data)
        measure.check(original.tell() == preserve.CAPACITY)
    return all(
        report[key] == value
        for key, value in zip(
            measure.FIELDS,
            (
                whole.digest(),
                installer.sha(layout),
                installer.sha(sb),
                body.digest(),
                installer.sha(first),
                survivor.digest(),
                installer.sha(page),
                tail.digest(),
            ),
            strict=True,
        )
    )


def chunks(source: BinaryIO, end: int) -> Iterator[tuple[bytes, bytes]]:
    # Unlike ordinary staging, the source continues beyond the last chunk.
    for at in range(0, end, BLOCK):
        size = min(end - at, BLOCK)
        data = source.read(size)
        measure.check(len(data) == size)
        yield (bytes(32) if data == bytes(size) else installer.sha(data)), data


@dataclass(frozen=True)
class Prepared:
    table: bytes
    evidence: bytes
    original: bytes
    end: int
    source: Path
    unchanged: Callable[[], None]

    def send(self, peer: socket.socket, key: bytes) -> bytes | None:
        measure.check(peer.family == socket.AF_UNIX and len(key) == 32)
        peer.setblocking(False)
        return self.transfer(peer.fileno(), key)

    def transfer(self, fd: int, key: bytes) -> bytes | None:
        measure.check(len(key) == 32 and self.table.startswith(PURPOSE + b"\0"))
        operation = (
            PURPOSE
            + installer.sha(self.table)
            + installer.sha(self.evidence)
            + self.original
            + self.evidence[292:298]
            + struct.pack("<QQ", preserve.CAPACITY, self.end)
        )
        self.unchanged()
        with _regular(self.source, preserve.CAPACITY) as source:

            def check() -> None:
                self.unchanged()
                measure.check(
                    os.path.samestat(os.fstat(source.fileno()), self.source.lstat())
                )

            nonce, _ = installer.authenticate(fd, key, operation, check)

            def contact(phase: bytes) -> bytes:
                return installer.authenticate(
                    fd, key, operation + nonce + phase, check, 7200
                )[1]

            if self.end:
                contact(b"claim")
                contact(b"body")
                for i, (digest, data) in enumerate(chunks(source, self.end)):
                    pos = installer.HEADER.size + i * 32
                    measure.check(self.table[pos : pos + 32] == digest)
                    if digest != bytes(32):
                        installer.send(fd, data)
            receipt = contact(b"verify")
            installer.finish(fd, receipt)
            return installer.sha(operation) if self.end else None


def prepare(args: Namespace, report: Path, pin: str, links: bytes) -> Prepared:
    geometry, expected, prefix, unchanged = stock_measure.reference(args)
    evidence = bounded(report, 562)
    fields = measure.retained(report, pin, geometry, expected)
    measure.check(installer.sha(evidence).hex() == pin and fields["links"] == links)
    saved = args.preserved / "userdata.img"
    fresh = args.media / "state.ext4"
    ends = [
        k
        for k in (0, BLOCK, prefix - measure.PAGE, prefix)
        if matches(fields, saved, fresh, prefix, k)
    ]
    if len(ends) != 1:
        raise ValueError("unknown or ambiguous stock observation")
    end = ends[0]
    manifest = bounded(args.preserved / "manifest.json", 4096)
    measure.check(installer.sha(manifest).hex() == args.manifest_sha256)
    original = bytes.fromhex(json.loads(manifest)["sha256"])
    measure.check((fields["whole"] == original) == (end == 0))
    table = installer.HEADER.pack(PURPOSE, 0, end, installer.sha(geometry), bytes(16))
    with _regular(saved, preserve.CAPACITY) as source:
        table += b"".join(digest for digest, _ in chunks(source, end))
    unchanged()
    return Prepared(table, evidence, original, end, saved, unchanged)
