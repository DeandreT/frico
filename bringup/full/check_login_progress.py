# SPDX-License-Identifier: MIT
"""Compare disposable guest client copies on generated LOGIN exchanges."""

from contextlib import nullcontext
from pathlib import Path
import runpy
import sys
from types import SimpleNamespace


def exercise(path: Path, case: str) -> tuple[object, list[bytes], list[str]]:
    client = runpy.run_path(str(path))
    clock = 0.0
    sent: list[bytes] = []
    token = "a" * 16
    reply = b"FRICO_LOGIN_V1 " + token.encode() + b" "
    records = b"unknown/unknown/unknown/? " * 4 + b"??????\n"
    incoming = {
        "success": [b"stale\n" + reply[:12], reply[12:] + records],
        "parse": [reply + b"invalid\n"],
        "partial": [reply],
        "disconnect": [b""],
    }.get(case, [])

    def ready(
        reads: list[int], writes: list[int], errors: list[int], wait: float
    ) -> tuple[list[int], list[int], list[int]]:
        nonlocal clock
        if (writes and case != "blocked") or (reads and incoming):
            return reads, writes, errors
        clock += wait
        return [], [], []

    def write(fd: int, data: bytes) -> int:
        sent.append(data[:9])
        return len(sent[-1])

    login = client["login"]
    login.__globals__.update(
        _raw=lambda fd: nullcontext(),
        secrets=SimpleNamespace(token_hex=lambda size: token),
        select=SimpleNamespace(select=ready),
        os=SimpleNamespace(write=write, read=lambda fd, size: incoming.pop(0)),
        time=SimpleNamespace(
            monotonic=lambda: clock, monotonic_ns=lambda: int(clock * 10**9)
        ),
    )
    try:
        result = login(3, timeout=40)
    except (OSError, ValueError) as exc:
        result = (type(exc), exc.args)
    stages: list[str] = []
    if "progress" in client:
        (events,) = client["progress"]
        for elapsed, stage, count in events:
            assert isinstance(elapsed, int) and isinstance(count, int)
            assert stage in {
                "query",
                "request",
                "retry",
                "write-wait",
                "write",
                "written",
                "sent",
                "read-wait",
                "read",
                "received",
                "reject",
                "match",
                "parse",
                "parsed",
                "write-timeout",
                "reply-timeout",
            }
            stages.append(stage)
        if case in ("partial", "blocked"):
            assert clock == 40
        if case == "partial":
            assert stages.count("retry") == 3 and events[-1][2] == len(reply)
        if case == "success":
            assert stages.count("reject") == stages.count("match") == 1
            assert sum(n for _, k, n in events if k == "written") == len(b"".join(sent))
    return result, sent, stages


def main(work: Path) -> None:
    for case, last in {
        "success": "parsed",
        "blocked": "write-timeout",
        "partial": "reply-timeout",
        "disconnect": "received",
        "parse": "parse",
    }.items():
        original = exercise(work / "baseline/client.py", case)
        observed = exercise(work / "observed/client.py", case)
        assert original[:2] == observed[:2] and not original[2]
        assert observed[2][-1] == last
        print(case, last)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
