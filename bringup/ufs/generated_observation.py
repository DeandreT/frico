# SPDX-License-Identifier: MIT
"""Fixture-only companion for the quiet six-LUN PID 1. No device input."""

from collections.abc import Callable
from hashlib import sha256
import json
import os
from pathlib import Path
import struct

import continuity as c

START = b"FRICO_TEST_OBS_1\n"
HEADER = struct.Struct("<4s16s32s32s32s6B")
REFERENCE = struct.Struct("<Q32s")
SIZE = HEADER.size + 4 * REFERENCE.size + 8
MIB = 1 << 20
ROLES = ("boot", "recovery", "dtbo", "vbmeta")


def decode(raw: bytes, digest: bytes) -> c.Observation:
    if len(raw) != SIZE or len(digest) != 32:
        raise ValueError("observation size")
    magic, tag, board, storage, geometry, *luns = HEADER.unpack_from(raw)
    if magic != b"OBS1" or sorted(luns) != list(range(6)):
        raise ValueError("observation header")
    links = tuple((f"sd{letter}", n) for letter, n in zip("abcdef", luns, strict=True))
    refs = [
        c.Extent(n, pin.hex())
        for n, pin in REFERENCE.iter_unpack(raw[HEADER.size : -8])
    ]
    length = int.from_bytes(raw[-8:], "little")
    if length != 2 * MIB or any(r.bytes != 2 * MIB for r in refs):
        raise ValueError("observation extent")
    return c.Observation(
        c.Correlation(tag, board, storage, links),
        geometry.hex(),
        c.Measurements(
            refs[0], refs[1], refs[2], refs[3], c.Extent(length, digest.hex())
        ),
    )


class Trial:
    def __init__(self, root: Path) -> None:
        self.tag = os.urandom(16)
        self.images = root / "images"
        self.images.mkdir(mode=0o700)
        manifest = {}
        plan = bytearray(self.tag)
        for role, lun in zip(ROLES, (4, 1, 2, 3), strict=True):
            data = bytes([lun + 1]) * MIB + bytes([lun + 17]) * MIB
            (self.images / f"{role}.img").write_bytes(data)
            digest = sha256(data).digest()
            plan.extend(REFERENCE.pack(len(data), digest))
            manifest[role] = {"bytes": len(data), "sha256": digest.hex()}
        installed = json.dumps(manifest, indent=2).encode()
        self.installed_pin = sha256(installed).hexdigest()
        (self.images / "installed.json").write_bytes(installed)
        self.plan = bytes(plan)
        self.observed: c.Observation | None = None

    def reader(self, record: Callable[[], bytes]) -> Callable[[], bytes]:
        # Preserve consumes geometry, role, two chunks, digest and complete.
        # Require the extra authenticated record at exactly one position.
        position = 0
        digest = b""

        def read() -> bytes:
            nonlocal position, digest
            position += 1
            part = record()
            if position == 5:
                digest = part
            if position == 6:
                observation = decode(part, digest)
                part = record()
                if part != b"complete":
                    raise ValueError("missing observation completion")
                self.observed = observation
            return part

        return read

    def finish(
        self, root: Path, layout: bytes, pin: str, receipt: c.Receipt, mismatch: bool
    ) -> None:
        # The preserved directory has already been published and verified.
        observed = self.observed
        assert observed is not None
        roles = ("userdata", "recovery", "dtbo", "vbmeta", "boot", "other")
        links = tuple(
            (row.split()[0], roles.index(row.split()[-1]))
            for row in layout.decode("ascii").splitlines()
        )
        expected = c.Expected(
            self.installed_pin,
            pin,
            layout,
            c.Correlation(self.tag, b"B" * 32, b"S" * 32, links),
        )
        dest = root / "preserved"

        def contents() -> dict[Path, bytes]:
            return {p: p.read_bytes() for d in (self.images, dest) for p in d.iterdir()}

        before = contents()
        try:
            record = c.publish(root, self.images, dest, expected, observed, receipt)
        except ValueError as e:
            if (
                not mismatch
                or str(e) != "missing or different storage"
                or (root / "continuity").exists()
            ):
                raise
            print("storage mismatch: continuity refused")
        else:
            raw = record.read_bytes()
            result = json.loads(raw)
            if (
                mismatch
                or result["stream_receipt"] != receipt.value
                or result["preserved_pin"] != pin
            ):
                raise RuntimeError("unexpected continuity result")
            print(f"continuity published: {receipt.value}")
            if receipt == c.Receipt.CONFIRMED:
                try:
                    c.publish(root, self.images, dest, expected, observed, receipt)
                except FileExistsError:
                    if record.read_bytes() != raw:
                        raise RuntimeError("replaced continuity") from None
                else:
                    raise RuntimeError("accepted publication conflict")
                print("continuity collision refused")
        if before != contents():
            raise RuntimeError("capture changed after continuity")
