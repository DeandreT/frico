# SPDX-License-Identifier: MIT
"""Stage only the pinned public PICO 4 tracking support, without activation."""

import argparse
import ctypes
from dataclasses import dataclass
import hashlib
import io
import os
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "system/src"))
from frico_system.contract import validate_package_license_policy
from frico_system.vfs import parse_elf_header, parse_pkginfo

ROOT = "usr/lib/pico4-stock-slam/"
HOST = ROOT + "pico4/"
UNITS = "usr/lib/systemd/system/"
LIB = "usr/libexec/overpressure/lib.sh"
LIB_SHA = "e7a83a153a5555df519d237281973115bc042f11b2f4ca80d86c410c63374054"
MOUNTS = tuple(
    ROOT + name
    for name in (
        "dev",
        "proc",
        "sys",
        "data",
        "tmp",
        "system",
        "vendor",
        "mnt/vendor/persist/pvr",
        "mnt/vendor/pvr",
    )
)


@dataclass(frozen=True)
class Package:
    name: str
    version: str
    arch: str
    size: int
    sha256: str
    files: dict[str, int]
    directories: tuple[str, ...] = ()

    @property
    def filename(self) -> str:
        return f"{self.name}-{self.version}-{self.arch}.pkg.tar.zst"


# overpressure/packages 2026.12.6, a7886717. Never accept pins from inputs.
PACKAGES = (
    Package(
        "pico4-slamd",
        "2026.12.4-1",
        "aarch64",
        27801,
        "b8c6590ab546b9caab8d4a207db183b634965fb8fdd797dd6d4aa9b0846ae1ce",
        {
            HOST + "pico4-slamd": 0o755,
            HOST + "libandroid.so": 0o644,
            HOST + "libpico4-slam-stubs.so": 0o644,
            HOST + "libpico4-fastrpc-bridge.so": 0o644,
        },
        MOUNTS,
    ),
    Package(
        "pico4-xr",
        "2026.11.25-2",
        "any",
        36517,
        "ccd323f7ef4eaf80772ac1fa408d146385915846c65ab149d73b8c8393f618b6",
        {
            UNITS + "pico4-cdsp.service": 0o644,
            UNITS + "pico4-cdsprpcd.service": 0o644,
            UNITS + "pico4-slamd.service": 0o644,
            "usr/libexec/pico4/stock-slam": 0o755,
        },
    ),
    Package(
        "sm8250-base",
        "2026.11.25-1",
        "any",
        8340,
        "f467067cac82e293e897177f89d11111b6789bf0ec009b164ad7af998694fb08",
        {"usr/libexec/sm8250/remoteproc-boot": 0o755},
    ),
)


def pinned(path: Path, size: int, digest: str) -> bytes:
    # All inputs are smaller than 40 KiB. Consume precisely the bytes hashed.
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError(f"expected regular input: {path.name}")
    with path.open("rb") as stream:
        data = stream.read(size + 1)
    if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"unrecognized input: {path.name}")
    return data


def select(package: Package, payload: bytes) -> dict[str, bytes]:
    wanted = {**package.files, ".PKGINFO": 0o644}
    directories = set(package.directories)
    files: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:") as archive:
        for member in archive:
            name = member.name.removeprefix("./")
            if name in package.directories:
                if (
                    name not in directories
                    or not member.isdir()
                    or member.mode != 0o755
                    or member.uid
                    or member.gid
                ):
                    raise ValueError(f"invalid mount point: {name}")
                directories.remove(name)
            if name not in wanted:
                continue
            if (
                name in files
                or not member.isfile()
                or member.mode != wanted[name]
                or member.uid
                or member.gid
                or not member.size
            ):
                raise ValueError(f"invalid selected member: {name}")
            stream = archive.extractfile(member)
            if stream is None:
                raise ValueError(f"missing content: {name}")
            with stream:
                files[name] = stream.read()
    missing = (wanted.keys() - files.keys()) | directories
    if missing:
        raise ValueError("missing support paths: " + ", ".join(sorted(missing)))
    meta = parse_pkginfo(files.pop(".PKGINFO"))
    if (
        (meta["pkgname"], meta["pkgver"], meta["arch"])
        != (package.name, package.version, package.arch)
        or meta["licenses"] != ["Unlicense"]
        or validate_package_license_policy(package.name, meta["licenses"])
    ):
        raise ValueError(f"unexpected metadata or license: {package.name}")
    for name, data in files.items():
        if name.startswith(HOST):
            elf = parse_elf_header(data[:64])
            if not elf or (
                elf.get("bits"),
                elf.get("endian"),
                elf.get("e_type"),
                elf.get("e_machine"),
            ) != (64, "little", 3, 183):
                raise ValueError(f"expected ARM64 ET_DYN: {name}")
    return files


def check_overlap(layer: Path, names: set[str]) -> None:
    for name in sorted(names):
        path = layer
        for part in Path(name).parts:
            path /= part
            try:
                mode = path.lstat().st_mode
            except FileNotFoundError:
                break
            if not stat.S_ISDIR(mode):
                raise ValueError(f"layer conflict: {path.relative_to(layer)}")
        else:
            if name not in MOUNTS or any(path.iterdir()):
                raise ValueError(f"layer conflict: {name}")


def projection(inputs: Path) -> tuple[dict[str, bytes], dict[str, int]]:
    """Return the same verified public files for staging or offline inspection."""
    files = {LIB: pinned(inputs / "lib.sh", 5351, LIB_SHA)}
    modes = {LIB: 0o644}
    for package in PACKAGES:
        data = pinned(inputs / package.filename, package.size, package.sha256)
        # Only pinned archives reach the decoder. No package scripts or tar extraction.
        decoded = subprocess.run(
            ["/usr/bin/zstd", "-dcq", "-M16MB"],
            input=data,
            stdout=subprocess.PIPE,
            check=True,
            timeout=10,
            env={"LC_ALL": "C"},
        ).stdout
        if files.keys() & package.files.keys():
            raise ValueError("duplicate support destination")
        files.update(select(package, decoded))
        modes.update(package.files)
    return files, modes


def stage(inputs: Path, output: Path, layers: tuple[Path, ...] = ()) -> None:
    for directory in (inputs, output.parent, *layers):
        if (
            not directory.is_dir()
            or directory.resolve() != directory
            or directory == Path("/")
        ):
            raise ValueError("use physical absolute offline directories")
    if (
        output.exists()
        or output.is_symlink()
        or any(output.is_relative_to(root) for root in (inputs, *layers))
    ):
        raise ValueError("use a fresh output outside supplied roots")
    files, modes = projection(inputs)
    for layer in layers:
        check_overlap(layer, set(files) | set(MOUNTS))
    _publish(output, files, modes)


def _publish(output: Path, files: dict[str, bytes], modes: dict[str, int]) -> None:
    """Publish an already verified projection without replacing an existing tree."""
    with TemporaryDirectory(dir=output.parent) as tmp:
        tree = Path(tmp) / "overlay"
        for name in MOUNTS:
            (tree / name).mkdir(parents=True)
        for name, data in files.items():
            dest = tree / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
            dest.chmod(modes[name])
        for directory in [tree, *tree.rglob("*")]:
            if directory.is_dir():
                directory.chmod(0o755)
        # Linux RENAME_NOREPLACE, including an empty directory created mid-stage.
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.renameat2(-100, os.fsencode(tree), -100, os.fsencode(output), 1):
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--against", type=Path, action="append", default=[])
    args = parser.parse_args()
    try:
        stage(args.inputs, args.output, tuple(args.against))
    except (OSError, ValueError, tarfile.TarError, subprocess.SubprocessError) as exc:
        parser.error(str(exc))
    print(
        f"Inactive public support only; checked {len(args.against)} supplied layers. "
        "Private runtime absent; system dependencies and activation unverified."
    )


if __name__ == "__main__":
    main()
