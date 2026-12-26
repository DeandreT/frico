# SPDX-License-Identifier: MIT
"""Split raw Phoenix files for transport; check or reconstruct them offline."""

import argparse
from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
import tempfile


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def split(source: Path, directory: Path, limit: int) -> str:
    if not 4096 <= limit <= 64 << 20 or limit % 4096 or not source.is_file():
        raise ValueError(
            "expected a regular image and 4K-aligned part size up to 64 MiB"
        )
    directory.mkdir(mode=0o700)
    with source.open("rb") as stream:
        size = os.fstat(stream.fileno()).st_size
        if not 0 < size <= 1 << 40 or size > 1048576 * limit:
            raise ValueError("invalid image size or too many parts")
        rows = [f"FRICO1 {size} {limit}"]
        zero = bytes(limit)
        for offset in range(0, size, limit):
            data = stream.read(min(limit, size - offset))
            if len(data) != min(limit, size - offset):
                raise ValueError("short source")
            if data == zero:
                rows.append("zero")
            else:
                rows.append(sha(data))
                with (directory / f"{offset:012x}.part").open("xb") as part:
                    part.write(data)
        if stream.read(1):
            raise ValueError("source grew")
    catalog = ("\n".join(rows) + "\n").encode("ascii")
    (directory / "index").write_bytes(catalog)
    return sha(catalog)


def transfer(
    directory: Path, pin: str, output: Path | None = None, readback: Path | None = None
) -> None:
    catalog = (directory / "index").read_bytes()
    if sha(catalog) != pin:
        raise ValueError("index digest mismatch")
    header, *rows = catalog.decode("ascii").splitlines()
    magic, length, block = header.split()
    size, limit = int(length), int(block)
    if (
        magic != "FRICO1"
        or not 4096 <= limit <= 64 << 20
        or not 0 < size <= 1 << 40
        or len(rows) != (size + limit - 1) // limit
    ):
        raise ValueError("invalid index")
    if output is not None and readback is not None:
        raise ValueError("choose reconstruction or readback")
    if readback is not None and not readback.is_file():
        raise ValueError("expected regular readback file")
    with ExitStack() as stack:
        check = stack.enter_context(readback.open("rb")) if readback else None
        dest = None
        staging: Path | None = None
        if output:
            if os.path.lexists(output):
                raise FileExistsError(output)
            tmp = stack.enter_context(tempfile.TemporaryDirectory(dir=output.parent))
            staging = Path(tmp) / "image"
            dest = stack.enter_context(staging.open("xb"))
        for i, digest in enumerate(rows):
            offset = i * limit
            n = min(limit, size - offset)
            name = f"{offset:012x}.part"
            if check:
                data = check.read(n)
            elif digest == "zero":
                if dest:
                    dest.seek(n, os.SEEK_CUR)
                continue
            else:
                with (directory / name).open("rb") as part:
                    data = part.read(n + 1)
            if len(data) != n or (
                data != bytes(n) if digest == "zero" else sha(data) != digest
            ):
                raise ValueError(f"mismatch at {name}")
            if dest:
                dest.write(data)
        if dest and output and staging:
            dest.truncate(size)
            dest.flush()
            os.fsync(dest.fileno())
            output.hardlink_to(staging)


def main() -> None:
    os.umask(0o077)
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("directory", type=Path)
    mode = cli.add_mutually_exclusive_group(required=True)
    mode.add_argument("--split", type=Path)
    mode.add_argument("--index-sha256")
    cli.add_argument("--part-mib", type=int, default=32)
    action = cli.add_mutually_exclusive_group()
    action.add_argument("--output", type=Path)
    action.add_argument("--readback", type=Path)
    args = cli.parse_args()
    if args.split:
        if args.output or args.readback:
            cli.error("readback and reconstruction use --index-sha256")
        print(split(args.split, args.directory, args.part_mib << 20))
    else:
        transfer(args.directory, args.index_sha256, args.output, args.readback)
        print("verified")


if __name__ == "__main__":
    main()
