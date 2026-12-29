# SPDX-License-Identifier: MIT
"""Prepare a private, inactive stock tracking overlay for the physical packer."""

import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tarfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import stock_join as join
import stock_support as public


def prepare(
    inputs: Path, root: Path, baseline: Path, output: Path, pin: str, names: list[str]
) -> None:
    for directory in (inputs, root, baseline, output.parent):
        join.require(
            directory != Path("/")
            and directory.resolve(strict=True) == directory
            and directory.is_dir(),
            "physical offline directories",
        )
    join.require(
        output.name not in ("", "..")
        and not output.exists()
        and not output.is_symlink()
        and not any(output.is_relative_to(p) for p in (inputs, root.parent, baseline)),
        "fresh output outside supplied stages",
    )
    parent = output.parent.stat()
    join.require(
        parent.st_uid == os.geteuid() and not parent.st_mode & 0o077,
        "private output parent",
    )
    join.regular(root.parent / "manifest.json", 0o600)
    private = join.inventory(root, pin)
    join.overlaps(baseline, private, names, root=root)
    join.require(
        {"system/lib64/libcdsprpc.so", "vendor/lib64/libcdsprpc.so"} <= private.keys(),
        "missing RPC library",
    )
    files, modes = public.projection(inputs)
    results = join.dependencies(root, private, files)
    join.require(
        not any(n for key, n in results.items() if key.endswith("_unresolved")),
        "unresolved dependency",
    )
    alias = join.ROOT + join.ANDROID
    join.require(alias not in files, "shim conflict")
    files[alias] = files[public.HOST + "libandroid.so"]
    modes[alias] = 0o644
    shared = {join.FW + name for name in names}
    for key, digest in private.items():
        if key in shared:
            continue
        name = key if key.startswith(join.FW) else join.ROOT + key
        join.require(name not in files, "overlay conflict")
        data = (root / name).read_bytes()
        join.require(hashlib.sha256(data).hexdigest() == digest, "changed input")
        files[name] = data
        modes[name] = 0o755 if key in (join.LINKER, join.LISTENER) else 0o644
    public._publish(output, files, modes)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("inputs", "root", "baseline", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    try:
        prepare(
            args.inputs,
            args.root,
            args.baseline,
            args.output,
            sys.stdin.readline(66).strip(),
            sys.stdin.readline(256).split(),
        )
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        tarfile.TarError,
        subprocess.SubprocessError,
    ):
        print(
            "Offline overlay refused: check inputs, join and destination.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
