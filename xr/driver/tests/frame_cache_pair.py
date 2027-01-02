# SPDX-License-Identifier: MIT
"""One private cold/warm pair. Never accept a pre-populated cache image."""

import argparse
from collections import Counter
from contextlib import redirect_stdout
import hashlib
from io import StringIO
import os
from pathlib import Path
import subprocess
import tempfile

from frame_draw import describe, window
from frame_first import TrialFailure, explain
from frame_kms_guest import boot
from frame_trace import decode

OUTCOMES = ("no object", "other", "carried", "compiled", "unknown origin", "multiple")
STAGES = {1: "fragment", 2: "vertex"}


def objects(lines: list[bytes], arm: str) -> Counter[str]:
    """Cross-check stage-tagged samples against every retained LLVM completion."""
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
    cursor, header = (e for e in events if e.kind in (51, 56))
    job = (cursor.call, cursor.x, cursor.y)
    (execute,) = (e for e in events if e.kind == 44 and (e.call, e.x, e.y) == job)
    if (
        (cursor.kind, header.kind) != (51, 56)
        or execute.result != 1
        or execute.slot >= cursor.slot
        or execute.ns > cursor.ns
        or cursor.chain != 1
    ):
        raise ValueError("Inconsistent cache worker")
    marks = window(events, lines)
    if not marks or describe(events, lines) == "unknown":
        raise ValueError("Unverified cache timing window")
    samples: dict[int, int] = {}
    counts: Counter[str] = Counter()
    words = [e for e in events if e.kind == 58]
    timings = [e for e in events if e.kind == 57]
    previous = 0
    for index, word in enumerate(words):
        if (
            index >= 12
            or not 0 < word.result < 1 << 60
            or (word.chain, word.call, word.x, word.y) != (1, *job)
            or word.ns < header.ns
        ):
            raise ValueError("Invalid cache word")
        for shift in (0, 20, 40):
            item = (word.result >> shift) & 0xFFFFF
            if not item and index == len(words) - 1 and not word.result >> shift:
                break
            seq, stage, result = item >> 6, (item >> 4) & 3, item & 15
            if (
                not previous + 5 <= seq <= header.result
                or stage not in STAGES
                or result >= len(OUTCOMES)
                or (arm == "cold" and result == 2)
            ):
                raise ValueError("Invalid cache sample")
            # The first sample in a word reserves its slot immediately after
            # LLVM_DONE. Timing slots stop being allocated once the ring fills.
            if not shift and sum(t.slot < word.slot for t in timings) != min(32, seq):
                raise ValueError("Misplaced cache reservation")
            samples[seq] = stage
            counts[f"{STAGES[stage]}: {OUTCOMES[result]}"] += 1
            previous = seq

    # Overwritten entries retain their explicit stage and sequence only.
    # For a clipped variant check as much of the suffix as still exists.
    for i, (seq, ordinal, phase, _) in enumerate(marks):
        if phase != 17:
            if seq in samples:
                raise ValueError("Cache sample outside LLVM completion")
            continue
        for offset, allowed in enumerate(((16,), (15,), (12, 13, 14)), 1):
            if i >= offset and (
                marks[i - offset][1] != ordinal or marks[i - offset][2] not in allowed
            ):
                raise ValueError("Invalid LLVM callback prefix")
        if i < 3:
            continue
        entry = marks[i - 3][2]
        expected = {12: 1, 13: 0, 14: 2}[entry]
        if expected and seq == header.result and seq not in samples:
            # Writer stopped after recording LLVM_DONE but before sampling.
            counts[f"{STAGES[expected]}: unsampled"] += 1
        elif samples.get(seq, 0) != expected:
            raise ValueError("Missing or contradictory shader stage")
    if not counts:
        raise ValueError("No supported shader samples")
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
            print(arm, "MCJIT samples:", dict(counts))
    if failed:
        raise RuntimeError("Strict failure: " + ", ".join(failed))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    compare(args.inputs.resolve(), args.output.resolve())
