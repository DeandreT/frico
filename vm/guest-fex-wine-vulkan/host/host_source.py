"""Portable source-only transformation for an operator-authenticated FEX source tree."""

import hashlib
import os
from pathlib import Path
import stat
import sys

BEFORE = "0fd2a8704708c82b7562ad166bd549c734ac29d79e69d3ed25979b494813c009"
AFTER = "d411968d5744cd7c757df8e908a72613c3fe3593e8be4dac0507ec42237733db"


def identity(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def transform(data: bytes) -> bytes:
    if len(data) != 179115 or identity(data) != BEFORE:
        raise ValueError("wrong original Host.cpp")
    lines = data.splitlines(keepends=True)
    lines[153] = lines[153][:-2] + b" = VK_NULL_HANDLE;\n"
    lines[155] = b"  if (ret == VK_SUCCESS) {\n  " + lines[155] + b"  }\n"
    result = b"".join(lines)
    if identity(result) != AFTER:
        raise ValueError("wrong transformed Host.cpp")
    return result


def source(p: Path) -> bytes:
    if p.name != "Host.cpp" or p.resolve() != p.absolute():
        raise ValueError("expected direct Host.cpp")
    with os.fdopen(os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        s = os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_size > 180000:
            raise ValueError("source type or size")
        return f.read(180001)


def main(args: list[str]) -> None:
    if len(args) != 3 or args[0] not in ("apply", "verify"):
        raise SystemExit(
            "host_source.py apply|verify ORIGINAL/Host.cpp DERIVED/Host.cpp"
        )
    original, dest = map(Path, args[1:])
    result = transform(source(original))
    if dest.name != "Host.cpp" or dest.parent.resolve() != dest.absolute().parent:
        raise ValueError("expected separate direct output path")
    if args[0] == "apply":
        with dest.open("xb") as out:
            out.write(result)
    if source(dest) != result:
        raise ValueError("derived source differs")
    print(AFTER)


if __name__ == "__main__":
    main(sys.argv[1:])
