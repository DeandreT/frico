# SPDX-License-Identifier: MIT
"""Offline order check for the single reviewed FEX Vulkan host header."""

import sys

if __name__ == "__main__" and not (
    sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
):
    raise SystemExit("invoke with python3 -IBS")

import argparse
from collections.abc import Generator
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import stat

SIZE = 2_120_383
PREFIX = 652_620
COUNT = 620
PIN = "21f3c744e1426d9fad4762e8963ecd31941798bcacd9116c176d8eb185927034"
BLOCKS = "68523dc553f17e20d71c17c11fbcb8b154cc128a0812ded0a75e4a5723f03399"
# Consecutive, byte-exact regions after the wrappers, through EOF.
TAIL = (
    (860050, "2d023981ac727c3e7c0ce4bb03970b65f75802ff4f07536925e00b7da6285f7a"),
    (1394152, "8ab8fdf47687b68f8365de1aa12bc7ae346c867af46327d7fac9fd3f610130e4"),
    (2014724, "1d4ebed6e8034c83f4e17653292290f524af5aecfd661974e1f2cdd95905da77"),
    (SIZE, "938685caa7b1466eb75b6dac51bfeab5ee8c7048caa9f18cff4bd751bad997ec"),
)
TAG = re.compile(
    rb"\b(?:guest_layout|host_layout|has_compatible_data_layout)\s*<([^>]+)>"
)


def require(ok: bool, reason: str) -> None:
    if not ok:
        raise ValueError(reason)


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def partition(prefix: bytes) -> tuple[dict[str, bytes], int]:
    """Recognize the emitted LF declarations only. The ledger binds every raw byte."""
    require(
        prefix.endswith(b"\n") and b"\r" not in prefix and b"\0" not in prefix,
        "invalid text",
    )
    blocks: dict[str, bytes] = {}
    start = end = depth = declarations = 0
    previous = ""
    for line in prefix.split(b"\n")[:-1]:
        end += len(line) + 1
        depth += line.count(b"{") - line.count(b"}")
        require(depth >= 0, "unbalanced declaration")
        if depth or not line.rstrip().endswith((b";", b"}")):
            continue
        raw = prefix[start:end]
        head = raw.partition(b"{")[0]
        match = TAG.search(head)
        if match is None:
            raise ValueError("unclassified declaration")
        name = re.sub(rb"^(?:const |struct |union )+", b"", match[1].strip()).rstrip(
            b" *"
        )
        require(re.fullmatch(rb"[A-Za-z_]\w*", name) is not None, "unsupported type")
        key = name.decode("ascii")
        if previous != key:
            require(key not in blocks, "split or repeated type")
            blocks[key] = b""
        blocks[key] += raw
        previous = key
        declarations += 1
        start = end
    require(depth == 0 and start == len(prefix), "incomplete region")
    return blocks, declarations


def ledger(groups: dict[str, bytes]) -> str:
    rows = sorted((k, len(v), digest(v)) for k, v in groups.items())
    return digest(json.dumps(rows, separators=(",", ":")).encode("ascii"))


def checked_blocks(data: bytes) -> list[bytes]:
    require(len(data) == SIZE, "wrong header size")
    start = PREFIX
    for end, pin in TAIL:
        require(digest(data[start:end]) == pin, "changed suffix")
        start = end
    groups, declarations = partition(data[:PREFIX])
    require(len(groups) == COUNT and declarations == 3570, "unexpected wrapper counts")
    require(ledger(groups) == BLOCKS, "changed wrapper content or grouping")
    return list(groups.values())


def encode(blocks: list[bytes]) -> bytes:
    ranks = {raw: i for i, raw in enumerate(sorted(blocks))}
    require(len(ranks) == len(blocks) <= 1000, "ambiguous blocks")
    return "".join(f"{ranks[raw]:03d}\n" for raw in blocks).encode("ascii")


def decode(lock: bytes, count: int) -> list[int]:
    require(
        len(lock) == count * 4 and re.fullmatch(rb"(?:[0-9]{3}\n)+", lock) is not None,
        "lock encoding",
    )
    ranks = [int(x) for x in lock.splitlines()]
    require(sorted(ranks) == list(range(count)), "lock is not a permutation")
    return ranks


def reorder(blocks: list[bytes], lock: bytes) -> bytes:
    ordered = sorted(blocks)
    require(len(set(ordered)) == len(ordered), "duplicate block")
    return b"".join(ordered[i] for i in decode(lock, len(ordered)))


def restore(data: bytes, lock: bytes) -> bytes:
    result = reorder(checked_blocks(data), lock) + data[PREFIX:]
    require(len(result) == SIZE and digest(result) == PIN, "final header identity")
    return result


def verify_reference(data: bytes, lock: bytes) -> None:
    require(digest(data) == PIN, "reference identity")
    raw = checked_blocks(data)
    # Independent rank calculation by pairwise comparison, without a sort index.
    expected = [sum(other < block for other in raw) for block in raw]
    require(decode(lock, COUNT) == expected, "reference rank mismatch")
    require(restore(data, lock) == data, "reference round trip")


@contextmanager
def parent(path: Path) -> Generator[int, None, None]:
    require(
        path.is_absolute() and ".." not in path.parts and bool(path.name),
        "use direct absolute paths",
    )
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY
    fd = os.open("/", flags)
    try:
        for component in path.parts[1:-1]:
            child = os.open(component, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def identity(s: os.stat_result) -> tuple[int, ...]:
    return (
        s.st_dev,
        s.st_ino,
        s.st_mode,
        s.st_uid,
        s.st_gid,
        s.st_nlink,
        s.st_size,
        s.st_mtime_ns,
        s.st_ctime_ns,
    )


def read(path: Path, length: int) -> bytes:
    with parent(path) as d:
        before = os.stat(path.name, dir_fd=d, follow_symlinks=False)
        require(
            stat.S_ISREG(before.st_mode)
            and before.st_nlink == 1
            and not before.st_mode & 0o111
            and before.st_size == length,
            "invalid input",
        )
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=d)
        with os.fdopen(fd, "rb") as stream:
            require(identity(os.fstat(fd)) == identity(before), "input replaced")
            data = stream.read(length + 1)
            require(
                len(data) == length
                and identity(os.fstat(fd))
                == identity(before)
                == identity(path.lstat()),
                "input changed",
            )
            return data


def publish(path: Path, data: bytes) -> None:
    with parent(path) as d:
        s = os.fstat(d)
        require(
            s.st_uid == os.getuid() and not s.st_mode & 0o022, "unsafe output directory"
        )
        fd = os.open(
            path.name,
            os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_RDWR,
            0o400,
            dir_fd=d,
        )
        with os.fdopen(fd, "w+b") as stream:
            try:
                stream.write(data)
                stream.flush()
                os.fsync(fd)
                stream.seek(0)
                require(
                    stream.read(len(data) + 1) == data
                    and os.fstat(fd).st_nlink == 1
                    and identity(os.fstat(fd)) == identity(path.lstat()),
                    "output readback",
                )
            except BaseException:
                if os.path.samestat(
                    os.fstat(fd), os.stat(path.name, dir_fd=d, follow_symlinks=False)
                ):
                    os.unlink(path.name, dir_fd=d)
                raise


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    sub = parser.add_subparsers(required=True, dest="action")
    for action in ("derive", "verify", "order"):
        cmd = sub.add_parser(action, allow_abbrev=False)
        cmd.add_argument("header", type=Path)
        cmd.add_argument("lock", type=Path)
        if action == "order":
            cmd.add_argument("output", type=Path)
    args = parser.parse_args()
    data = read(args.header, SIZE)
    if args.action == "derive":
        require(digest(data) == PIN, "reference identity")
        lock = encode(checked_blocks(data))
        verify_reference(data, lock)
        publish(args.lock, lock)
    else:
        lock = read(args.lock, COUNT * 4)
        if args.action == "verify":
            verify_reference(data, lock)
        else:
            publish(args.output, restore(data, lock))
    print(f"header {PIN}\nlock {digest(lock)}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as exc:
        sys.exit(str(exc))
