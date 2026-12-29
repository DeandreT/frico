# SPDX-License-Identifier: MIT
"""Read-only, aggregate verification of the two isolated stock tracking layers."""

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import stock_support as public

FW = "usr/lib/firmware/"
ROOT = public.ROOT
LINKER = "system/bin/bootstrap/linker64"
LISTENER = "vendor/bin/cdsprpcd"
ANDROID = "system/lib64/libandroid.so"
GROUPS = {FW: 12, "vendor/dsp/cdsp/": 30, "vendor/": 11, "system/": 49}
SYSTEM = ("system/lib64/bootstrap/", "system/lib64/")
PRELOAD = ("pico4/libpico4-slam-stubs.so", "pico4/libpico4-fastrpc-bridge.so")


def require(ok: bool, reason: str) -> None:
    if not ok:
        raise ValueError(reason)


def regular(path: Path, mode: int) -> os.stat_result:
    info = path.lstat()
    require(
        stat.S_ISREG(info.st_mode)
        and info.st_nlink == 1
        and stat.S_IMODE(info.st_mode) == mode,
        "file type or mode",
    )
    return info


def inventory(root: Path, pin: str) -> dict[str, str]:
    manifest = root.parent / "manifest.json"
    info = manifest.lstat()
    require(
        stat.S_ISREG(info.st_mode) and info.st_size <= 1 << 20, "manifest type or size"
    )
    data = manifest.read_bytes()
    require(hashlib.sha256(data).hexdigest() == pin, "manifest pin")
    doc = json.loads(data)
    require(
        doc["schema"] == "frico.stock_tracker.v1" and doc["build"] == "b10102",
        "inventory schema",
    )
    rows = {row["path"]: row for row in doc["files"]}
    require(
        len(rows) == len(doc["files"]) == sum(GROUPS.values()), "inventory cardinality"
    )
    # Only walk physical entries. Manifest strings never become filesystem paths.
    counts: Counter[str] = Counter()
    result = {}
    pending = [root]
    dirs = set()
    while pending:
        directory = pending.pop()
        require(directory.lstat().st_mode == stat.S_IFDIR | 0o755, "directory mode")
        for path in directory.iterdir():
            name = path.relative_to(root).as_posix()
            if stat.S_ISDIR(path.lstat().st_mode):
                dirs.add(name)
                pending.append(path)
                continue
            require(name in rows, "unexpected private entry")
            row = rows[name]
            key = name.removeprefix(ROOT)
            group = next((p for p in GROUPS if key.startswith(p)), "")
            require(
                bool(group)
                and name == (key if group == FW else ROOT + key)
                and key != ANDROID,
                "private layout conflict",
            )
            counts[group] += 1
            mode = 0o755 if key in (LINKER, LISTENER) else 0o644
            info = regular(path, mode)
            require(
                row["mode"] == mode and info.st_size == row["size"],
                "inventory metadata",
            )
            with path.open("rb") as stream:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
            require(digest == row["sha256"], "inventory content")
            result[key] = digest
    require(
        counts == GROUPS
        and dirs
        == {str(d) for name in rows for d in Path(name).parents if d != Path(".")},
        "private tree shape",
    )
    require(
        {
            FW + "cdsp.mdt",
            FW + "cdspr.jsn",
            LINKER,
            LISTENER,
            "vendor/dsp/cdsp/fastrpc_shell_3",
            "system/etc/pvr/config/config_lscLH.txt",
            "vendor/lib/rfsa/adsp/libslamDSP_skel.so",
        }
        <= result.keys(),
        "runtime prerequisites",
    )
    return result


def overlaps(
    base: Path, files: dict[str, str], names: list[str], *, root: Path | None = None
) -> int:
    require(
        len(set(names)) == len(names) == 9
        and "cdsp.mdt" in names
        and all(
            re.fullmatch(r"cdsp\.(mdt|b[0-9]{2})", n) and FW + n in files for n in names
        ),
        "baseline selection",
    )
    directory = base / FW
    require(
        directory.resolve(strict=True) == directory and directory.is_dir(),
        "firmware directory",
    )
    for name in names:
        path = directory / name
        # The firmware stage is private (0600); pack.entries installs it as 0644.
        regular(path, 0o600)
        with path.open("rb") as stream:
            if root is not None:
                # Compare directly in one baseline pass without staging its bytes.
                with (root / FW / name).open("rb") as source:
                    digest = hashlib.sha256()
                    while chunk := source.read(65536):
                        require(stream.read(len(chunk)) == chunk, "firmware conflict")
                        digest.update(chunk)
                    require(not stream.read(1), "firmware conflict")
            else:
                digest = hashlib.file_digest(stream, "sha256")
            require(
                digest.hexdigest() == files.get(FW + path.name),
                "firmware conflict",
            )
    return len(names)


def needed(data: bytes) -> list[str]:
    require(
        data.startswith(b"\x7fELF\x02\x01") and data[16:20] == b"\x03\0\xb7\0",
        "ARM64 ELF type",
    )
    # Static reader only. Never let a target loader or ldd process these bytes.
    with os.fdopen(os.memfd_create("elf"), "w+b") as stream:
        stream.write(data)
        stream.seek(0)
        fd = stream.fileno()
        report = subprocess.run(
            ["/usr/bin/readelf", "-Wd", f"/proc/self/fd/{fd}"],
            pass_fds=(fd,),
            env={"LC_ALL": "C"},
            capture_output=True,
            check=True,
            timeout=10,
        )
    text = report.stdout.decode("ascii")
    names: list[str] = [
        m.group(1) for m in re.finditer(r"\(NEEDED\).*?\[([^]\n/]+)\]", text)
    ]
    require(
        not report.stderr
        and "Dynamic section" in text
        and len(names) == text.count("(NEEDED)"),
        "dynamic metadata",
    )
    return names


def dependencies(
    root: Path, private: dict[str, str], host: dict[str, bytes]
) -> dict[str, int]:
    # Model Phoenix's read-only libandroid bind without touching either tree.
    island = {
        name.removeprefix(ROOT): data
        for name, data in host.items()
        if name.startswith(ROOT)
    }
    island[ANDROID] = island["pico4/libandroid.so"]
    cache: dict[str, list[str]] = {}

    def inspect(name: str) -> list[str]:
        if name not in cache:
            if name in island:
                data = island[name]
            else:
                require(name in private, "missing runtime entry point")
                data = (root / ROOT / name).read_bytes()
                require(
                    hashlib.sha256(data).hexdigest() == private[name], "changed runtime"
                )
            cache[name] = needed(data)
        return cache[name]

    results = {}
    for role, entry, search, dynamic in (
        (
            "listener",
            LISTENER,
            ("vendor/lib64/", *SYSTEM),
            ("libcdsp_default_listener.so", "libcdsprpc.so"),
        ),
        (
            "tracker",
            "pico4/pico4-slamd",
            SYSTEM,
            ("libSlam.so", "libExposureImageProcess.so", "libion.so", "libcdsprpc.so"),
        ),
        ("passthrough", "system/lib64/libphotoid.so", SYSTEM, ()),
    ):
        seen: set[str] = set()
        todo = [LINKER, entry, *PRELOAD]
        requested = list(dynamic)
        missing = set()
        while todo or requested:
            if todo:
                name = todo.pop()
                if name in seen:
                    continue
                seen.add(name)
                requested.extend(inspect(name))
            else:
                lib = requested.pop()
                match = next(
                    (
                        p + lib
                        for p in search
                        if p + lib in private or p + lib in island
                    ),
                    None,
                )
                if match is None:
                    missing.add(lib)
                else:
                    todo.append(match)
        results[role + "_objects"] = len(seen)
        results[role + "_unresolved"] = len(missing)
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("inputs", "root", "baseline"):
        parser.add_argument("--" + name, type=Path, required=name != "baseline")
    args = parser.parse_args()
    try:
        for path in (args.inputs, args.root, args.baseline):
            if path is not None:
                require(
                    path.is_dir() and path.resolve() == path and path != Path("/"),
                    "physical offline roots",
                )
        host, _ = public.projection(args.inputs)
        private = inventory(args.root, sys.stdin.readline(66).strip())
        compared = (
            overlaps(args.baseline, private, sys.stdin.readline(256).split())
            if args.baseline
            else None
        )
        results = dependencies(args.root, private, host)
        print(
            json.dumps(
                {
                    "public": len(host),
                    "private": len(private),
                    "baseline_equal": compared,
                    **results,
                }
            )
        )
        return int(
            compared is None
            or any(n for k, n in results.items() if k.endswith("_unresolved"))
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
            "Offline join refused: check pinned inputs, tree, overlaps and ARM64 metadata.",
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    sys.exit(main())
