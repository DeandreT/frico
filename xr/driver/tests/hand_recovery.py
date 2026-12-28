# SPDX-License-Identifier: MIT
"""Diagnostic only, after the timed session has returned unsuccessfully."""

import os
from pathlib import Path
import runpy


def receipt(path: Path, fields: int) -> list[int]:
    data = path.read_bytes()
    numbers = [int(x) for x in data.split()]
    if len(numbers) != fields or data != (" ".join(map(str, numbers)) + "\n").encode():
        raise ValueError
    return numbers


def complete(path: Path, size: int) -> None:
    with path.open("rb") as stream:
        if size <= 0 or os.fstat(stream.fileno()).st_size != size:
            raise ValueError
        stream.seek(-1, os.SEEK_END)
        if stream.read() != b"\n":
            raise ValueError


def recover(run: Path, home: Path) -> int:
    scorer = runpy.run_path(str(Path(__file__).with_name("hand_score.py")))
    stage = "client"
    try:
        (size,) = receipt(home / "client.closed", 1)
        complete(home / "hands.txt", size)
        stage = "start.tick"
        (start,) = receipt(run / stage, 1)
        for stage in ("radio", "transport"):
            origin, end, size = receipt(run / (stage + ".closed"), 3)
            if origin != start or end < start + 18 * scorer["HZ"]:
                raise ValueError
            complete(run / stage, size)
    except (OSError, ValueError) as exc:
        reason = (
            "missing" if isinstance(exc, FileNotFoundError) else "truncated or invalid"
        )
        print("HANDS provisional unavailable", stage, reason)
        return 2
    # Only closed files from this fresh guest. No polling or stable-size inference.
    print("HANDS provisional begin; lifecycle unqualified")
    try:
        scorer["score"](run, home)
    except Exception as exc:  # noqa: BLE001 - never emit private record contents
        print("HANDS provisional rejected", type(exc).__name__)
        return 1
    print("HANDS provisional scoring complete; lifecycle unqualified")
    return 0


if __name__ == "__main__":
    if os.getuid() != 1000 or not Path("/run/pico-test").is_file():
        raise SystemExit(2)
    raise SystemExit(recover(Path("/run/user/1000"), Path.home()))
