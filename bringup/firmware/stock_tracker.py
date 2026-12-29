# SPDX-License-Identifier: MIT
"""Offline Phoenix stock tracker inventory. Never mount or run target files."""

from __future__ import annotations

import argparse
import ast
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import runpy
import shutil
import stat
import subprocess
import sys
import tempfile
from typing import Protocol, TypedDict
import zipfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "src"))
from frico._firmware_image import TARGET, VERSION, encode_path, firmware

# overpressure/phoenix 169450331e82f1b1ace576a5bbea493fa1e5df18
CATALOG = "ec9218dc048563cac7ec6ae8c1f5a4f232434709306e51426bb0d38c5044dcb3"
ASSETS = "de41ba15d63777859eb73ba7cf4d03ae27c4131b7d1eba0ce31497357da76033"
# Standalone, standard-library-only readers from overpressure/overpressure
# a02545a41a1c06eed9cf39d11200d30c3414ed14.
READERS = {
    "fat": "00bf0ec0b28885c273d903ff0009c824b96f35f49c8ec494a1f998cecf59d5a7",
    "ext4": "2539a372de68ebb5c6586643eff2e918c5ea14dce3030269fed7f853e13dca73",
}
RAW = {"modem": "firmware-update/NON-HLOS.bin", "dsp": "firmware-update/dspso.bin"}
TREES = {
    "dsp": ("/cdsp",),
    "system": ("/system/etc/pvr/config", "/system/etc/pxr/vst"),
    "vendor": (),
}


def pinned(path: Path, digest: str) -> bytes:
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"unexpected public source: {path.name}")
    return data


def requirements(source: bytes) -> dict[str, list[str]]:
    # Read the exact upstream lists without importing the plugin or its extractors.
    groups = {
        node.targets[0].id: ast.literal_eval(node.value)
        for node in ast.parse(source).body
        if isinstance(node, ast.Assign)
        and isinstance(node.targets[0], ast.Name)
        and isinstance(node.value, ast.Tuple)
    }
    return {
        "modem": list(groups["CDSP_FIRMWARE"]),
        "dsp": [],
        "system": [
            "/system/bin/bootstrap/linker64",
            *("/system/lib64/bootstrap/" + n for n in groups["SLAM_BOOTSTRAP"]),
            *(
                "/system/lib64/" + n
                for key in ("SLAM_LIBRARIES", "DEPTH_MESH_LIBRARIES", "SNPE_DSP")
                for n in groups[key]
            ),
            *("/system/etc/pxr/" + n for n in groups["DEPTH_MESH_CONFIG"]),
        ],
        "vendor": [
            "/bin/cdsprpcd",
            *("/lib/rfsa/adsp/" + n for n in groups["SLAM_DSP_MODULES"]),
            *("/lib64/" + n for n in groups["DSP_LISTENER_LIBRARIES"]),
        ],
    }


def fingerprint(chunks: Iterable[bytes], size: int) -> str:
    digest = hashlib.sha256()
    total = 0
    for chunk in chunks:
        total += len(chunk)
        digest.update(chunk)
    if total != size:
        raise ValueError("short or oversized file")
    return digest.hexdigest()


def verify_image(path: Path, size: int, digest: str) -> None:
    with path.open("rb") as stream:
        if (
            path.stat().st_size != size
            or fingerprint(iter(lambda: stream.read(1 << 20), b""), size) != digest
        ):
            raise ValueError(f"{path.name} partition mismatch")


class Pin(TypedDict):
    size: int
    sha256: str


def images(ota: Path, work: Path, pins: dict[str, Pin]) -> dict[str, Path]:
    reconstruct = runpy.run_path(str(HERE.parent / "controller-models/stage.py"))[
        "reconstruct"
    ]
    result = {}
    with zipfile.ZipFile(ota) as archive:
        for name in ("modem", "dsp", "vendor", "system"):
            path = work / name
            size = pins[name]["size"]
            with path.open("xb") as out:
                if name in RAW:
                    if archive.getinfo(RAW[name]).file_size != size:
                        raise ValueError(f"{name} size mismatch")
                    with archive.open(RAW[name]) as src:
                        shutil.copyfileobj(src, out)
                else:
                    plan = archive.getinfo(name + ".transfer.list")
                    if plan.file_size > 1 << 20:
                        raise ValueError("oversized transfer plan")
                    with tempfile.TemporaryFile(dir=work) as compressed:
                        with archive.open(name + ".new.dat.br") as src:
                            shutil.copyfileobj(src, compressed)
                        compressed.seek(0)
                        with subprocess.Popen(
                            ["/usr/bin/brotli", "-dc"],
                            stdin=compressed,
                            stdout=subprocess.PIPE,
                        ) as decoder:
                            assert decoder.stdout
                            reconstruct(archive.read(plan), decoder.stdout, out, size)
                        if decoder.returncode:
                            raise ValueError(f"{name} decompression failed")
            verify_image(path, size, pins[name]["sha256"])
            result[name] = path
    return result


@dataclass(frozen=True)
class File:
    identity: int
    size: int
    sha256: str


class Inode(Protocol):
    number: int
    size: int
    is_file: bool
    is_dir: bool


class Ext4(Protocol):
    def walk(self, path: str) -> Iterator[tuple[str, Inode]]: ...
    def lookup(self, path: str) -> Inode: ...
    def chunks(self, inode: Inode) -> Iterable[bytes]: ...


class Entry(Protocol):
    name: str
    cluster: int
    size: int


class Fat(Protocol):
    def glob(self, path: str, pattern: str) -> Iterable[Entry]: ...
    def chunks(self, entry: Entry) -> Iterable[bytes]: ...


Capture = Callable[[str, str, Iterable[bytes]], Iterable[bytes]]


def ext_files(
    fs: Ext4, name: str, paths: list[str], capture: Capture | None
) -> Iterator[tuple[str, File]]:
    for path in paths + list(TREES[name]):
        for child, inode in fs.walk(path):
            if child == path and path in TREES[name]:
                if not inode.is_dir:
                    raise ValueError(f"expected directory: {path}")
            elif not inode.is_file:
                if child != path and inode.is_dir:
                    continue
                raise ValueError(f"unexpected file type: {child}")
            else:
                chunks = fs.chunks(inode)
                if capture:
                    chunks = capture(name, child, chunks)
                yield (
                    child,
                    File(
                        inode.number,
                        inode.size,
                        fingerprint(chunks, inode.size),
                    ),
                )


def require_files(files: dict[str, File], required: list[str]) -> None:
    for path in required:
        if path not in files or not files[path].size:
            raise ValueError(f"missing or empty: {path}")


def modem_files(
    fs: Fat, patterns: list[str], capture: Capture | None = None
) -> dict[str, File]:
    files = {}
    for pattern in patterns:
        for entry in fs.glob("/image", pattern):
            key = entry.name.lower()
            chunks = fs.chunks(entry)
            if capture:
                chunks = capture("modem", key, chunks)
            files[key] = File(
                entry.cluster, entry.size, fingerprint(chunks, entry.size)
            )
    require_files(files, ["cdsp.mdt", "cdspr.jsn"])
    return files


def inventory(
    fs: Ext4, name: str, paths: list[str], capture: Capture | None = None
) -> dict[str, File]:
    files = dict(ext_files(fs, name, paths, capture))
    required = paths.copy()
    if name == "dsp":
        required.append("/cdsp/fastrpc_shell_3")
    if name == "system":
        required.append("/system/etc/pvr/config/config_lscLH.txt")
        network = "/system/etc/pxr/vst/FLNet_lite_v2"
        if not fs.lookup(network).is_dir or not any(
            p.startswith(network + "/") for p in files
        ):
            raise ValueError("missing depth network")
    require_files(files, required)
    return files


def compare(first: dict[str, File], second: dict[str, File]) -> int:
    if not first or first != second:
        raise ValueError("file inventory changed on readback")
    return len(first)


def check(
    source: Path,
    phoenix: Path,
    upstream: Path,
    work: Path,
    *,
    capture: Capture | None = None,
    readback: Capture | None = None,
) -> dict[str, int]:
    stock = phoenix / "tooling/stock"
    build = json.loads(pinned(stock / "firmware.json", CATALOG))["builds"][
        "5.13.8-global-seko"
    ]
    paths = requirements(pinned(stock / "assets.py", ASSETS))
    if (
        not stat.S_ISREG(source.lstat().st_mode)
        or source.stat().st_size != build["zip_size"]
    ):
        raise ValueError("expected a regular b10102 OTA")
    ota = work / "input.zip"
    shutil.copyfile(source, ota)
    ota.chmod(0o400)
    firmware(
        {
            "operation": "inventory",
            "input": {
                "ota_hex": encode_path(str(ota)),
                "target": TARGET,
                "version": VERSION,
                "bluetooth": False,
                "verification": {"kind": "component-set", "set": "b10102"},
            },
        }
    )
    partitions = images(ota, work, build["check"])
    readers = {}
    for module, digest in READERS.items():
        # Load only the reviewed source bytes, never a checkout's import graph.
        reader = work / (module + ".py")
        reader.write_bytes(pinned(upstream / "overpressure" / reader.name, digest))
        readers[module] = runpy.run_path(str(reader))[module.capitalize()]

    def scan(name: str, sink: Capture | None) -> dict[str, File]:
        cls = readers["fat" if name == "modem" else "ext4"]
        with cls.open(partitions[name]) as fs:
            if name == "modem":
                return modem_files(fs, paths[name], sink)
            return inventory(fs, name, paths[name], sink)

    return {
        name: compare(scan(name, capture), scan(name, readback)) for name in partitions
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("ota", "phoenix", "overpressure", "scratch"):
        parser.add_argument("--" + option, type=Path, required=True)
    args = parser.parse_args()
    try:
        with tempfile.TemporaryDirectory(dir=args.scratch.resolve()) as tmp:
            counts = check(args.ota, args.phoenix, args.overpressure, Path(tmp))
        print(
            json.dumps(
                {"build": "b10102", "verified_images": 4, "files": counts},
                sort_keys=True,
            )
        )
        return 0
    except (OSError, ValueError, zipfile.BadZipFile, KeyError) as exc:
        print(
            "Stock inventory refused:",
            exc if isinstance(exc, ValueError) else type(exc).__name__,
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    sys.exit(main())
