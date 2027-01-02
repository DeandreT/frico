# SPDX-License-Identifier: MIT
"""One private pair or cumulative three-boot comparison, always starting empty."""

import argparse
from collections import Counter
from contextlib import redirect_stdout
import hashlib
from io import StringIO
import os
from pathlib import Path
import re
import subprocess
import tempfile

from frame_draw import describe, window
from frame_first import TrialFailure, explain
from frame_kms_guest import CacheTrialFailure, boot
from frame_trace import decode

OUTCOMES = ("no object", "other", "carried", "compiled", "unknown origin", "multiple")
STAGES = {1: "fragment", 2: "vertex"}


def handoff(lines: list[bytes], arm: str, expected: str) -> tuple[int, str]:
    """A failed trial may publish only after the original children have exited."""

    def one(prefix: bytes) -> bytes:
        (line,) = (s for s in lines if s.startswith(prefix))
        return line

    session = one(b"FRAME-CACHE session ")
    rc = int(session.split()[-1])
    saved = "-"
    markers = [
        f"FRAME-CACHE begin {arm} {expected}",
        f"FRAME-CACHE session {arm} {rc}",
        f"FRAME-CACHE drained {arm}",
    ]
    if arm in ("cold", "once"):
        saved = one(b"FRAME-CACHE published ").split()[-1].decode("ascii")
        if not re.fullmatch("[0-9a-f]{64}", saved) or saved == expected:
            raise ValueError("Missing or unchanged published cache")
        markers.append(f"FRAME-CACHE published {arm} {saved}")
    markers.extend(
        (
            f"FRAME-CACHE cleanup {arm} 0 0",
            f"FRAME-CACHE end {arm}",
            f"FRAME finish {rc}",
        )
    )
    if rc not in (0, 1) or [
        s for s in lines if s.startswith((b"FRAME-CACHE", b"FRAME finish"))
    ] != [s.encode() for s in markers]:
        raise ValueError("Incomplete cache handoff")
    begin, end = lines.index(markers[0].encode()), lines.index(session)
    if (
        not begin
        < lines.index(one(b"TRACE-START "))
        < lines.index(one(b"TRACE-END "))
        < end
    ):
        raise ValueError("Misordered cache session")
    for record in (
        b"FRAME-PACKAGE selected tools executable; cv absent or empty; settings false",
        b"MOTION-VALUE before false",
        b"MOTION-VALUE after false",
        b"BOOT-END",
    ):
        if lines.count(record) != 1 or not begin < lines.index(record) < end:
            raise ValueError("Incomplete workload evidence")
    if not rc and lines.count(b"FRAME-SELECTION-END") != 1:
        raise ValueError("Missing selector completion")
    stops = [s for s in lines if s.startswith(b"FRAME-SHUTDOWN")]
    if any(s.startswith(b"BOOT-CLOCK shutdown ") for s in lines):
        if (
            len(stops) != 1
            or not re.fullmatch(rb"FRAME-SHUTDOWN -?\d+", stops[0])
            or not begin < lines.index(stops[0]) < end
        ):
            raise ValueError("Missing shutdown outcome")
    elif stops:
        raise ValueError("Unattributed shutdown")
    for name in (b"vrserver", b"vrcompositor"):
        before = one(b"FRAME-LIVE begin " + name + b" ").split()[3:]
        after = one(b"FRAME-LIVE end " + name + b" ").split()[3:]
        child = one(b"FRAME-CHILD " + name + b" ")
        reap = one(b"FRAME-REAP " + name + b" ")
        clock = one(b"BOOT-REAP " + name + b" ")
        if (
            len(before) != 3
            or before[0] != b"live"
            or not all(v.isdigit() and int(v) > 0 for v in before[1:])
            or after[1:] != before[1:]
            or after[0] not in (b"gone", b"live")
            or child.split()[2:] != [b"pid=" + before[1]]
            or not re.fullmatch(rb"code=[123] status=\d+", b" ".join(reap.split()[2:]))
            or len(clock.split()) != 3
            or not clock.split()[-1].isdigit()
            or int(clock.split()[-1]) <= 0
            or not begin
            < lines.index(clock)
            < lines.index(child)
            < lines.index(reap)
            < end
        ):
            raise ValueError("Missing or ambiguous original child exit")
    return rc, saved


def objects(lines: list[bytes], arm: str) -> Counter[str]:
    """Cross-check stage-tagged samples; handoff is verified separately."""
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


def compare(inputs: Path, output: Path, *, cumulative: bool = False) -> None:
    output.mkdir(mode=0o700)
    libs = [inputs / "extra" / name for name in ("libvulkan_lvp.so", "libLLVM.so.21.1")]

    def pins() -> list[bytes]:
        return [hashlib.sha256(p.read_bytes()).digest() for p in libs]

    expected = pins()
    failed = []
    predecessor = "-"
    with tempfile.TemporaryDirectory(dir=output) as tmp:
        root = Path(tmp)
        image = root / "cache.ext4"
        with image.open("xb") as f:
            f.truncate((512 if cumulative else 256) * 1024 * 1024)
        subprocess.run(["mkfs.ext4", "-q", image], check=True)
        for arm in ("cold", "once", "twice") if cumulative else ("cold", "warm"):
            if pins() != expected:
                raise ValueError("Changed Mesa or LLVM")
            work = root / arm
            work.mkdir()
            (work / "expected").write_text(predecessor)
            log = output / arm
            print("Cache arm:", arm, flush=True)
            try:
                boot(inputs, work, False, log, "pico-trace", cache_arm=arm)
            except CacheTrialFailure as exc:
                print(arm, "strict failure:", exc)
                failed.append(arm)
            except (ValueError, RuntimeError, SystemExit) as exc:
                print(arm, "transport or evidence failure:", exc)
                raise
            if not (work / "transport-complete").is_file():
                raise RuntimeError(f"{arm}: incomplete transport")
            lines = log.read_bytes().splitlines()
            for line in lines:
                if line.startswith(
                    (
                        b"FRAME-CACHE session ",
                        b"FRAME-CACHE cleanup ",
                        b"FRAME-SHUTDOWN ",
                        b"FRAME finish ",
                    )
                ):
                    print(arm, line.decode("ascii", "replace"))
            rc, predecessor = handoff(lines, arm, predecessor)
            if rc and arm not in failed:
                print(arm, "strict failure: session", rc)
                failed.append(arm)
            counts = objects(lines, arm)
            if arm not in failed:
                print(arm, "strict pass")
            print(arm, "MCJIT samples:", dict(counts))
            print(
                "Only sampled outcomes counted; unfinished LLVM calls remain unknown."
            )
    if failed:
        raise RuntimeError("Strict failure: " + ", ".join(failed))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument(
        "--cumulative",
        action="store_true",
        help="cold, one prior fill, two prior fills",
    )
    args = parser.parse_args()
    os.umask(0o077)
    compare(args.inputs.resolve(), args.output.resolve(), cumulative=args.cumulative)
