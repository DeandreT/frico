# SPDX-License-Identifier: MIT
"""Socket-only peer for the Rust generated-file test."""

import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import time
from unittest.mock import patch

from preserve import CAPACITY, extent, preserve
from receive import CHUNK, _records, load_recipient

GEOMETRY = b"sda 1 2048 3728 userdata\n"


def bounds() -> None:
    size = extent(b"sda 1 2048 222432912 userdata\n")
    assert size == CAPACITY == 113_885_650_944
    assert size - (106 << 30) == 69_017_600
    assert divmod(size, CHUNK) == (108609, 860160)
    for bad in (
        GEOMETRY * 2,
        GEOMETRY + b"sda 2 2056 8 other\n",
        b"sda 1 2048 222432920 userdata\n",
        b"sda 1 2048 3727 userdata\n",
    ):
        try:
            extent(bad)
        except ValueError:
            continue
        raise AssertionError("accepted invalid geometry")


def run(case: str, root: Path, recipient: Path) -> None:
    bounds()
    os.set_blocking(0, False)
    record = _records(0, load_recipient(recipient), time.monotonic() + 15, paced=True)
    sync = os.fsync

    def fault(fd: int) -> None:
        # Alter the final nonzero byte on the open staging descriptor.
        if os.fstat(fd).st_size == CHUNK + 860160:
            os.pwrite(fd, b"\0", CHUNK + 860159)
        sync(fd)

    try:
        with patch.object(os, "fsync", fault if case == "readback" else sync):
            pin = preserve(root, GEOMETRY, record)
    except (BrokenPipeError, ConnectionResetError):
        assert case == "ack-cut"
    except EOFError:
        assert case in ("ack-cut", "interrupt", "truncated", "recheck")
    except FileExistsError:
        assert case in ("empty", "existing")
    except ValueError as error:
        assert (
            str(error)
            == {
                "geometry": "unexpected geometry or role",
                "length": "wrong userdata record length",
                "readback": "userdata readback mismatch",
            }[case]
        )
    else:
        assert case == "success"
        dest = root / "preserved"
        raw = (dest / "manifest.json").read_bytes()
        image = (dest / "userdata.img").read_bytes()
        assert hashlib.sha256(raw).hexdigest() == pin
        assert (dest / "geometry.txt").read_bytes() == GEOMETRY
        assert json.loads(raw) == {
            "role": "userdata",
            "bytes": CHUNK + 860160,
            "geometry_sha256": hashlib.sha256(GEOMETRY).hexdigest(),
            "sha256": hashlib.sha256(image).hexdigest(),
        }
        assert stat.S_IMODE(dest.stat().st_mode) == 0o700
        assert all(stat.S_IMODE(p.stat().st_mode) == 0o400 for p in dest.iterdir())


if __name__ == "__main__":
    run(sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3]))
