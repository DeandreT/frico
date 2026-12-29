# SPDX-License-Identifier: MIT
"""Make a separate, private b10102 stock tracker tree for offline comparison."""

from __future__ import annotations

import argparse
from collections.abc import Iterable, Iterator
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile
from typing import TypedDict
import zipfile

import stock_tracker

# Phoenix 16945033 tooling/stock/{assets.stock_slam,stockfiles.PROGRAMS}.
BASE = Path("usr/lib/pico4-stock-slam")
PROGRAMS = {BASE / "system/bin/bootstrap/linker64", BASE / "vendor/bin/cdsprpcd"}


def destination(partition: str, name: str) -> Path:
    if partition == "modem":
        if "/" in name or not (name.startswith("cdsp.") or name == "cdspr.jsn"):
            raise ValueError("unexpected modem entry")
        return Path("usr/lib/firmware") / name
    if not name.startswith("/") or any(
        p in ("", ".", "..") for p in name[1:].split("/")
    ):
        raise ValueError("invalid image path")
    if (
        partition == "system"
        and name.startswith("/system/")
        and name != "/system/lib64/libandroid.so"
    ):
        return BASE / name[1:]
    if partition == "vendor" and name.startswith(("/bin/", "/lib/", "/lib64/")):
        return BASE / "vendor" / name[1:]
    if partition == "dsp" and name.startswith("/cdsp/"):
        return BASE / "vendor/dsp" / name[1:]
    raise ValueError("unexpected tracker path")


class Record(TypedDict):
    path: str
    mode: int
    size: int
    sha256: str


class Stage:
    """The two inventory passes write once, then compare against image bytes."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.records: dict[str, Record] = {}
        root.mkdir()
        root.chmod(0o755)

    def write(
        self, partition: str, name: str, chunks: Iterable[bytes]
    ) -> Iterator[bytes]:
        path = self.root / destination(partition, name)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as stream:
            for chunk in chunks:
                stream.write(chunk)
                yield chunk
        path.chmod(0o755 if path.relative_to(self.root) in PROGRAMS else 0o644)

    def compare(
        self, partition: str, name: str, chunks: Iterable[bytes]
    ) -> Iterator[bytes]:
        relative = destination(partition, name)
        path = self.root / relative
        mode = 0o755 if relative in PROGRAMS else 0o644
        info = path.lstat()
        if info.st_mode != stat.S_IFREG | mode or info.st_nlink != 1:
            raise ValueError("unexpected staged file identity or mode")
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for chunk in chunks:
                data = stream.read(len(chunk))
                if data != chunk:
                    raise ValueError("staged bytes differ")
                digest.update(data)
                yield chunk
            if stream.read(1):
                raise ValueError("trailing staged bytes")
        self.records[str(relative)] = {
            "path": str(relative),
            "mode": mode,
            "size": info.st_size,
            "sha256": digest.hexdigest(),
        }

    def seal(self) -> None:
        expected = set(self.records)
        for path in self.root.rglob("*"):
            if stat.S_ISDIR(path.lstat().st_mode):
                path.chmod(0o755)
            elif str(path.relative_to(self.root)) in expected:
                expected.remove(str(path.relative_to(self.root)))
            else:
                raise ValueError("unexpected staged entry")
        if expected or not self.records:
            raise ValueError("incomplete stage")
        manifest = {
            "schema": "frico.stock_tracker.v1",
            "build": "b10102",
            "files": [self.records[key] for key in sorted(self.records)],
        }
        with (self.root.parent / "manifest.json").open("x", encoding="ascii") as stream:
            os.fchmod(stream.fileno(), 0o600)
            json.dump(manifest, stream, sort_keys=True)
            stream.write("\n")


def assemble(ota: Path, phoenix: Path, upstream: Path, output: Path) -> int:
    parent = output.parent.resolve(strict=True)
    info = parent.stat()
    if (
        not output.is_absolute()
        or output.name in ("", "..")
        or info.st_uid != os.geteuid()
        or info.st_mode & 0o077
        or parent.is_relative_to(stock_tracker.HERE.parents[1])
    ):
        raise ValueError(
            "use a new absolute destination under a private external directory"
        )
    output = parent / output.name
    output.mkdir(mode=0o700)
    try:
        stage = Stage(output / "root")
        with tempfile.TemporaryDirectory(dir=parent) as tmp:
            counts = stock_tracker.check(
                ota,
                phoenix,
                upstream,
                Path(tmp),
                capture=stage.write,
                readback=stage.compare,
            )
        if len(stage.records) != sum(counts.values()):
            raise ValueError("incomplete readback")
        stage.seal()
        return len(stage.records)
    except BaseException:
        shutil.rmtree(output)
        raise


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("ota", "phoenix", "overpressure", "output"):
        parser.add_argument("--" + option, type=Path, required=True)
    args = parser.parse_args()
    try:
        count = assemble(args.ota, args.phoenix, args.overpressure, args.output)
    except (OSError, ValueError, KeyError, zipfile.BadZipFile) as exc:
        print("Private assembly refused:", type(exc).__name__, file=sys.stderr)
        return 1
    print(json.dumps({"build": "b10102", "verified_files": count}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
