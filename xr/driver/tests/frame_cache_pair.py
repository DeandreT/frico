# SPDX-License-Identifier: MIT
"""One private cold/warm pair. Never accept a pre-populated cache image."""

import argparse
from contextlib import redirect_stdout
import hashlib
from io import StringIO
import os
from pathlib import Path
import subprocess
import tempfile

from frame_first import TrialFailure, explain
from frame_kms_guest import boot
from frame_trace import decode


def objects(lines: list[bytes], arm: str) -> list[int]:
    """Attribute whole-worker totals, independent of the rolling draw prefix."""
    markers = [s for s in lines if s.startswith(b"FRAME-CACHE ")]
    if markers != [
        f"FRAME-CACHE {edge} {arm}".encode() for edge in ("begin", "end")
    ] or [s for s in lines if s.startswith(b"FRAME finish ")] != [b"FRAME finish 0"]:
        raise ValueError("Incomplete cache handoff")
    events = decode(lines, first=True)
    try:
        with redirect_stdout(StringIO()):
            explain(events)
    except TrialFailure:
        pass  # Scored independently by boot; structural errors still propagate.
    reaps = [s.split() for s in lines if s.startswith(b"BOOT-REAP vrcompositor ")]
    snapshot = next(s for s in lines if s.startswith(b"TRACE-SLOTS "))
    if (
        len(reaps) != 1
        or len(reaps[0]) != 3
        or not max(e.ns for e in events) <= int(reaps[0][2]) <= int(snapshot.split()[2])
    ):
        raise ValueError("Missing compositor exit boundary")
    cursor, header, sample = (e for e in events if e.kind in (51, 56, 58))
    job = (cursor.call, cursor.x, cursor.y)
    (execute,) = (e for e in events if e.kind == 44 and (e.call, e.x, e.y) == job)
    counts = [(sample.result >> shift) & 1023 for shift in range(0, 60, 10)]
    if (
        (cursor.kind, header.kind, sample.kind) != (51, 56, 58)
        or execute.result != 1
        or execute.slot >= cursor.slot
        or not execute.ns <= cursor.ns <= header.ns <= sample.ns
        or any(
            (e.chain, e.call, e.x, e.y) != (1, *job) for e in (cursor, header, sample)
        )
        or not 0 < sample.result < 1 << 60
        or not 5 * sum(counts) <= header.result <= 16383
        or (arm == "cold" and (counts[0] or counts[3]))
    ):
        raise ValueError("Inconsistent worker cache counts")
    return counts


def compare(inputs: Path, output: Path) -> None:
    output.mkdir(mode=0o700)
    libs = [inputs / "extra" / name for name in ("libvulkan_lvp.so", "libLLVM.so.21.1")]

    def pins() -> list[bytes]:
        return [hashlib.sha256(p.read_bytes()).digest() for p in libs]

    expected = pins()
    failed = []
    with tempfile.TemporaryDirectory(dir=output) as tmp:
        root = Path(tmp)
        image = root / "cache.ext4"
        with image.open("xb") as f:
            f.truncate(256 * 1024 * 1024)
        subprocess.run(["mkfs.ext4", "-q", image], check=True)
        for arm in ("cold", "warm"):
            if pins() != expected:
                raise ValueError("Changed Mesa or LLVM")
            work = root / arm
            work.mkdir()
            log = output / arm
            print("Cache arm:", arm, flush=True)
            try:
                boot(inputs, work, False, log, "pico-trace", cache_arm=arm)
            except (ValueError, RuntimeError) as exc:
                if not (work / "transport-complete").is_file():
                    raise
                print(arm, "strict failure:", exc)
                failed.append(arm)
            else:
                print(arm, "strict pass")
            counts = objects(log.read_bytes().splitlines(), arm)
            print(
                arm,
                "MCJIT (carried, other delivery, compiled): fragment",
                counts[:3],
                "vertex",
                counts[3:],
            )
    if failed:
        raise RuntimeError("Strict failure: " + ", ".join(failed))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    compare(args.inputs.resolve(), args.output.resolve())
