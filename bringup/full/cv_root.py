# SPDX-License-Identifier: MIT
"""Prepare or verify a private Frame filesystem without mounting it on the host."""

import argparse
import hashlib
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile

from cv_guest import DEFAULT, PROFILES, Profile
from frico_vm.initramfs import CpioEntry, encode_cpio_newc


def appliance() -> bytes:
    """Minimal Arch x86_64 initramfs. Only trusted host tools, no target binaries."""
    version = subprocess.check_output(
        ["/usr/bin/python3", "-IS", "-c", "import sys; print(sys.version_info.minor)"],
        text=True,
    ).strip()
    lib = Path("/usr/lib/python3." + version)
    tools = [
        Path("/usr/bin") / name for name in ("python3", "mount", "umount", "btrfs")
    ]
    for module in (
        "_ctypes",
        "_struct",
        "_posixsubprocess",
        "fcntl",
        "select",
        "math",
        "zlib",
        "_hashlib",
        "_blake2",
        "grp",
        "_json",
        "binascii",
    ):
        tools.extend((lib / "lib-dynload").glob(module + ".*.so"))
    libs = subprocess.check_output(["ldd", *tools], text=True)
    files = set(tools)
    for line in libs.splitlines():
        if not line.endswith(":"):
            files.update(Path(word) for word in line.split() if word.startswith("/"))
    files.update(lib.glob("*.py"))
    for package in (
        "collections",
        "encodings",
        "json",
        "ctypes",
        "re",
        "pathlib",
        "compression",
        "importlib",
        "sysconfig",
    ):
        files.update((lib / package).rglob("*.py"))
    dirs = {"dev", "mnt", "proc", "sys", "run", "etc", "tmp"}
    dirs.update(str(p)[1:] for f in files for p in f.parents if p != Path("/"))
    entries = [CpioEntry(p, stat.S_IFDIR | 0o755) for p in sorted(dirs)]
    entries.append(
        CpioEntry("dev/console", stat.S_IFCHR | 0o600, rdev_major=5, rdev_minor=1)
    )
    entries.extend(
        CpioEntry(str(f)[1:], stat.S_IFREG | 0o755, f.read_bytes())
        for f in sorted(files)
    )
    entries.append(
        CpioEntry(
            "init",
            stat.S_IFREG | 0o755,
            b"#!/usr/bin/python3 -ISBu\n"
            + Path(__file__).with_name("cv_guest.py").read_bytes(),
        )
    )
    return encode_cpio_newc(entries)


def check_geometry(image: Path, profile: Profile = DEFAULT) -> None:
    report = subprocess.check_output(
        ["btrfs", "inspect-internal", "dump-super", image], text=True
    )
    fields = {
        parts[0]: parts[1]
        for line in report.splitlines()
        if len(parts := line.split()) >= 2
    }
    for name, expected in {
        "total_bytes": str(profile.size),
        "num_devices": "1",
        "nodesize": "4096",
        "sectorsize": "4096",
        "log_root": "0",
        "csum_type": "0",
        "fsid": profile.fsid,
    }.items():
        if fields.get(name) != expected:
            raise ValueError(f"unexpected Frame {name}")


def guest(image: Path, kernel: Path, *, create: bool, profile: Profile) -> str:
    check_geometry(image, profile)
    with tempfile.TemporaryDirectory(dir=image.parent) as scratch:
        initrd = Path(scratch) / "initramfs"
        initrd.write_bytes(appliance())
        with image.open("r+b") if create else image.open("rb") as disk:
            fd = disk.fileno()
            result = subprocess.run(
                [
                    "qemu-system-x86_64",
                    "-enable-kvm",
                    "-cpu",
                    "host",
                    "-m",
                    "1536",
                    "-nodefaults",
                    "-no-reboot",
                    "-display",
                    "none",
                    "-nic",
                    "none",
                    "-serial",
                    "stdio",
                    "-kernel",
                    kernel,
                    "-initrd",
                    initrd,
                    "-append",
                    f"console=ttyS0 quiet panic=-1 cv.profile={profile.version}"
                    + (" cv.create" if create else ""),
                    "-drive",
                    f"file=/proc/self/fd/{fd},if=virtio,format=raw,readonly={'off' if create else 'on'}",
                ],
                pass_fds=(fd,),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                check=True,
                timeout=600,
            )
            # Measure the same open file passed to QEMU, even if its name changed.
            disk.seek(0)
            pin = hashlib.file_digest(disk, "sha256").hexdigest()
    if ("FRICO_CV_TREE " + profile.retained).encode() not in result.stdout.splitlines():
        raise ValueError(f"CV selection verification failed for {profile.version}")
    return pin


def verify(image: Path, kernel: Path, pin: str, *, profile: Profile = DEFAULT) -> None:
    if (
        image.lstat().st_size != profile.size
        or not image.is_file()
        or image.is_symlink()
        or pin == profile.parent
    ):
        raise ValueError("expected selected Frame image")
    if guest(image, kernel, create=False, profile=profile) != pin:
        raise ValueError("selected root changed")


def create(
    parent: Path, output: Path, kernel: Path, *, profile: Profile = DEFAULT
) -> str:
    if (
        not stat.S_ISREG(parent.lstat().st_mode)
        or parent.stat().st_size != profile.size
    ):
        raise ValueError("expected regular Frame parent")
    with tempfile.TemporaryDirectory(dir=output.parent) as scratch:
        copy = Path(scratch) / "frame.btrfs"
        shutil.copyfile(parent, copy)
        with copy.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != profile.parent:
                raise ValueError("unexpected Frame parent")
        pin = guest(copy, kernel, create=True, profile=profile)
        check_geometry(copy, profile)
        copy.chmod(0o400)
        os.link(copy, output)
        return pin


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=PROFILES, default=DEFAULT.version)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument(
        "--parent", type=Path, help="create a new selection from this original"
    )
    parser.add_argument(
        "image", type=Path, help="new output, or existing selection to verify"
    )
    args = parser.parse_args()
    selected = PROFILES[args.profile]
    if args.parent:
        digest = create(args.parent, args.image, args.kernel, profile=selected)
    else:
        with args.image.open("rb") as source:
            digest = hashlib.file_digest(source, "sha256").hexdigest()
        verify(args.image, args.kernel, digest, profile=selected)
    print(digest, args.image)
