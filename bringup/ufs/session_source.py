# SPDX-License-Identifier: MIT
"""Run with the six-LUN guest kernel, PYTHONPATH=vm:bringup/install and a
static ARM64 session_source example. Use --kernel, --helper and --work as
for lun_guest.py. Native controls: cargo nextest run --example session_source.
"""

import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile

import lun_guest  # ty: ignore[import-not-found]


def exercise(work: Path, kernel: Path, helper: Path) -> None:
    # Independent expectations from the fixture recipe, never from disk reads.
    # The second half of boot represents untouched nonzero partition padding.
    pins = bytearray()
    for lun in (4, 1, 2, 3):  # boot, recovery, dtbo, vbmeta
        data = bytes([lun + 1]) * (1 << 20) + bytes([lun + 17]) * (1 << 20)
        pins.extend(len(data).to_bytes(8, "little"))
        pins.extend(hashlib.sha256(data).digest())
    init = work / "init.gz"
    init.write_bytes(lun_guest.archive(kernel, helper, bytes(pins)))
    command, disks = lun_guest.machine(work, kernel, init, source_only=True)
    try:
        guest = subprocess.run(
            command,
            check=False,
            cwd=work,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=90,
        )
    finally:
        unchanged = [path.read_bytes() == original for path, original in disks.items()]
        if len(unchanged) != 6 or not all(unchanged):
            raise RuntimeError("changed backing")
    lines = guest.stdout.splitlines()
    if (
        guest.returncode
        or lines.count(b"SESSION_SOURCE_PASS") != 1
        or b"MULTILUN_PASS" not in lines
    ):
        raise RuntimeError("source comparison incomplete")
    print("Source matched; interruption and final drift rejected; six disks unchanged")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("kernel", "work", "helper"):
        parser.add_argument("--" + field, type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir=args.work) as tmp:
        exercise(Path(tmp).resolve(), args.kernel.resolve(), args.helper.resolve())
