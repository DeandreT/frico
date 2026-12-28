"""Guest only: compare simultaneous markers on Frame's virtual sink monitor."""

# SPDX-License-Identifier: MIT
from __future__ import annotations

from array import array
from contextlib import ExitStack
import os
from pathlib import Path
import select
import subprocess as sp
import time


def marker(left: int, right: int) -> bytes:
    return bytes(
        (left >> bit & 1) + 2 * (right >> bit & 1)
        for bit in range(64)
        for _ in range(8)
    )


def observe(stream: sp.Popen[bytes], wrapper: sp.Popen[bytes]) -> None:
    assert stream.stdout is not None
    left, right = 0x536DE20B943AC791, 0xB451AC970F36DE82
    expected, swapped = marker(left, right), marker(right, left)
    tail = b""
    matches = 0
    while wrapper.poll() is None:
        if not select.select([stream.stdout], [], [], 1)[0]:
            continue
        chunk = os.read(stream.stdout.fileno(), 16384)
        if not chunk or len(chunk) % 4:
            raise RuntimeError("monitor stopped or returned partial frame")
        samples = array("h", chunk)
        if not any(samples):
            tail = b""
            continue
        # Require both channels above the noise floor. Keep only sign pairs.
        codes = tail + bytes(
            (l > 0) + 2 * (r > 0) if min(abs(l), abs(r)) >= 256 else 4
            for l, r in zip(samples[::2], samples[1::2])
        )
        if swapped in codes:
            raise RuntimeError("reversed channels")
        matches += codes.count(expected)
        tail = codes[1 - len(expected) :]
    if matches < 4:
        raise RuntimeError(f"only {matches} complete stereo periods")
    print(f"MONITOR periods={matches} frames/period=512 swapped=0")


def main() -> None:
    if (
        os.getuid() != 1000
        or not Path("/run/frico-proton-guest").is_file()
        or any(Path("/dev/snd").glob("pcm*"))
        or "PULSE_SERVER" in os.environ
        or "PULSE_SINK" in os.environ
        or "PIPEWIRE_REMOTE" in os.environ
    ):
        raise SystemExit("requires isolated guest with no audio hardware or overrides")
    with ExitStack() as stack:

        def start(*args: str, pipe: bool = False) -> sp.Popen[bytes]:
            proc = stack.enter_context(
                sp.Popen(args, stdout=sp.PIPE if pipe else sp.DEVNULL)
            )
            stack.callback(proc.terminate)
            return proc

        servers = [
            start(name) for name in ("pipewire", "wireplumber", "pipewire-pulse")
        ]
        for _ in range(60):
            result = sp.run(
                ["pactl", "get-default-sink"], check=False, capture_output=True
            )
            if result.returncode == 0 and result.stdout.strip() == b"auto_null":
                break
            time.sleep(0.5)
        else:
            raise RuntimeError("no default virtual sink")
        for kind, name in (("sinks", "auto_null"), ("sources", "auto_null.monitor")):
            listing = sp.check_output(["pactl", "list", "short", kind], text=True)
            print(listing.strip())
            if [line.split()[1] for line in listing.splitlines()] != [name]:
                raise RuntimeError("unexpected audio endpoint")
        monitor = start(
            "parec",
            "--device=auto_null.monitor",
            "--raw",
            "--format=s16le",
            "--rate=48000",
            "--channels=2",
            "--channel-map=front-left,front-right",
            pipe=True,
        )
        with sp.Popen(["/run/check", "stereo"]) as wrapper:
            observe(monitor, wrapper)
            if wrapper.wait() or any(p.poll() is not None for p in [*servers, monitor]):
                raise RuntimeError("launch or audio process failed")
    print("STEREO-PASS")


if __name__ == "__main__":
    main()
