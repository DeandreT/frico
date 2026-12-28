# SPDX-License-Identifier: MIT
"""Independent bounded verification of the generated capacity fixture."""

import hashlib
import json
import os
from pathlib import Path
import struct
import sys
from time import monotonic

from preserve import CAPACITY, preserve
from receive import CHUNK, _records, load_recipient


def run(root: Path, size: int) -> None:
    assert size in (CHUNK + 860160, CAPACITY)
    geometry = f"sda 1 2048 {size // 512} userdata\n".encode()
    os.set_blocking(0, False)
    start = monotonic()
    read = _records(0, load_recipient(root), start + 2400, paced=True)
    records = 0
    completed = start

    def record() -> bytes:
        nonlocal records, completed
        data = read()
        records += 1
        if data == b"complete":
            completed = monotonic()
        return data

    pin = preserve(root, geometry, record)
    published = monotonic()
    assert completed > start and records == size // CHUNK + 5
    dest = root / "preserved"
    assert (dest / "geometry.txt").read_bytes() == geometry
    raw = (dest / "manifest.json").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == pin
    expected = hashlib.sha256()
    tile = bytearray().join(
        hashlib.sha256(struct.pack("<Q", i)).digest() for i in range(CHUNK // 32)
    )
    tail = 0
    with (dest / "userdata.img").open("rb") as image:
        for offset in range(0, size, CHUNK):
            length = min(CHUNK, size - offset)
            for pos in range(0, length, 4096):
                struct.pack_into("<Q", tile, pos, (offset + pos) // 4096 + 1)
            block = tile[:length]
            assert image.read(length) == block, offset
            expected.update(block)
            if offset + length == size:
                assert length == 860160 and block[-1] != 0
            if offset >= 106 << 30:
                tail += length
        assert not image.read(1)
    assert tail == (69_017_600 if size == CAPACITY else 0)
    assert json.loads(raw) == {
        "role": "userdata",
        "bytes": size,
        "sha256": expected.hexdigest(),
        "geometry_sha256": hashlib.sha256(geometry).hexdigest(),
    }
    print(
        f"records={records} tail={tail} complete={completed - start:.3f}s "
        f"sync_readback_publish={published - completed:.3f}s "
        f"independent={monotonic() - published:.3f}s"
    )


if __name__ == "__main__":
    run(Path(sys.argv[1]), int(sys.argv[2]))
