# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Run the unmodified installed ELF in an offline synthetic ARM64 guest."""

from __future__ import annotations

import argparse
from collections.abc import Iterator
from contextlib import contextmanager
import gzip
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
from typing import BinaryIO

from _standalone_fixture import DRM_NODES, _build_complete_pico4_sandbox
from frico_target.standalone_session import _static_aarch64_exec

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "vm"))
try:
    from frico_vm.initramfs import CpioEntry, encode_cpio_newc
finally:
    sys.path.pop(0)


@contextmanager
def _regular_input(path: Path) -> Iterator[BinaryIO]:
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError(f"Expected a regular supplied file: {path}")
    fd = os.open(path, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError(f"Supplied file changed type: {path}")
        with open(f"/proc/self/fd/{fd}", "rb") as stream:
            yield stream
    finally:
        os.close(fd)


def _decode_kernel(source: Path, output: Path) -> None:
    manifest = REPO / "vm/manifests/holo_core_aarch64_preview.json"
    pin = json.loads(manifest.read_bytes())["alternate_kernels"]["phoenix-7.2-15"]
    with _regular_input(source) as stream:
        if (
            os.fstat(stream.fileno()).st_size != pin["size"]
            or hashlib.file_digest(stream, "sha256").hexdigest() != pin["sha256"]
        ):
            raise ValueError("Supplied compressed kernel does not match the manifest")
        stream.seek(0)
        with gzip.GzipFile(fileobj=stream) as compressed, output.open("xb") as decoded:
            digest = hashlib.sha256()
            size = 0
            while block := compressed.read(1024 * 1024):
                size += len(block)
                if size > pin["decompressed_size"]:
                    raise ValueError("Decoded kernel exceeds the manifest length")
                digest.update(block)
                decoded.write(block)
    if (size, digest.hexdigest()) != (
        pin["decompressed_size"],
        pin["decompressed_sha256"],
    ):
        raise ValueError("Decoded kernel does not match the manifest")
    print(
        f"Verified decoded Phoenix ARM64 kernel: {size} bytes, SHA-256 {digest.hexdigest()}",
        flush=True,
    )


def _fixture_binary(name: str, destination: Path) -> bytes:
    subprocess.run(
        [
            "rustc",
            "--edition=2024",
            "--target=aarch64-unknown-linux-musl",
            "-Zthreads=4",
            "-Clinker=rust-lld",
            "-Clinker-flavor=ld.lld",
            "-Ctarget-feature=+crt-static",
            "-Cpanic=abort",
            "-Copt-level=s",
            "-Cstrip=symbols",
            str(REPO / "rust/tests/fixtures" / name),
            "-o",
            str(destination),
        ],
        check=True,
        timeout=45,
    )
    return destination.read_bytes()


def _initramfs(directory: Path, elf: bytes) -> bytes:
    root = directory / "root"
    _build_complete_pico4_sandbox(root, installed_elf=elf)
    for name in ("kernel-proc", "sys/class/drm/card3-DSI-1"):
        (root / name).mkdir(parents=True)
    other = root / "sys/class/drm/card3-DSI-1"
    (other / "status").write_bytes(b"connected\n")
    (other / "modes").write_bytes(b"4320x2160\n")
    (root / "proc/self").symlink_to("/kernel-proc/self")

    stub = _fixture_binary("standalone_session_stub.rs", directory / "stub")
    for name in ("usr/bin/systemctl", "usr/libexec/pico4/monado-service"):
        path = root / name
        path.write_bytes(stub)
        path.chmod(0o755)
    init = _fixture_binary("standalone_guest_init.rs", directory / "guest-init")
    entries = [
        CpioEntry("init", stat.S_IFREG | 0o755, init),
        CpioEntry("frico-standalone-guest", stat.S_IFREG | 0o400),
    ]
    for path in sorted(root.rglob("*")):
        name = path.relative_to(root).as_posix()
        if path.is_symlink():
            entries.append(
                CpioEntry(name, stat.S_IFLNK | 0o777, os.fsencode(os.readlink(path)))
            )
        elif path.is_dir():
            mode = 0o700 if name == "run/user/1000" else 0o755
            entries.append(CpioEntry(name, stat.S_IFDIR | mode))
        elif path.is_file():
            if name == "dev/ttyHS1":
                entries.append(CpioEntry(name, stat.S_IFIFO | 0o660))
            elif "/" + name not in DRM_NODES:
                mode = 0o755 if path.stat().st_mode & stat.S_IXUSR else 0o644
                if name.startswith("dev/"):
                    mode = 0o660
                entries.append(CpioEntry(name, stat.S_IFREG | mode, path.read_bytes()))
        else:
            raise ValueError(f"Unsafe host fixture entry: {name}")
    # These headers are unpacked by the guest kernel. No host device node is created.
    entries.extend(
        CpioEntry(path[1:], stat.S_IFCHR | 0o660, rdev_major=major, rdev_minor=minor)
        for path, (major, minor) in DRM_NODES.items()
    )
    entries.extend(
        [
            CpioEntry(
                "fixture-wrong-render",
                stat.S_IFCHR | 0o660,
                rdev_major=226,
                rdev_minor=129,
            ),
            CpioEntry("dev/console", stat.S_IFCHR | 0o600, rdev_major=5, rdev_minor=1),
            CpioEntry("dev/null", stat.S_IFCHR | 0o666, rdev_major=1, rdev_minor=3),
        ]
    )
    return gzip.compress(encode_cpio_newc(entries), mtime=0)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--kernel", type=Path, required=True, help="pinned Phoenix 7.2-15 Image.gz"
    )
    parser.add_argument(
        "--standalone",
        type=Path,
        required=True,
        help="offline-built static ARM64 standalone ELF",
    )
    args = parser.parse_args()
    with _regular_input(args.standalone) as stream:
        elf = stream.read(2 * 1024 * 1024 + 1)
    if len(elf) > 2 * 1024 * 1024 or not _static_aarch64_exec(elf):
        parser.error("--standalone is not a bounded static AArch64 executable")
    print(f"Testing standalone SHA-256 {hashlib.sha256(elf).hexdigest()}", flush=True)

    with tempfile.TemporaryDirectory(prefix="frico-standalone-guest-") as temporary:
        directory = Path(temporary)
        _decode_kernel(args.kernel, directory / "Image")
        (directory / "initramfs.gz").write_bytes(_initramfs(directory, elf))
        proc = subprocess.run(
            [
                "bwrap",
                "--unshare-all",
                "--die-with-parent",
                "--clearenv",
                "--ro-bind",
                "/usr",
                "/usr",
                "--symlink",
                "usr/lib",
                "/lib",
                "--symlink",
                "usr/lib",
                "/lib64",
                "--symlink",
                "usr/bin",
                "/bin",
                "--dev",
                "/dev",
                "--proc",
                "/proc",
                "--tmpfs",
                "/tmp",
                "--tmpfs",
                "/usr/lib/firmware",
                "--ro-bind",
                str(directory),
                "/proof",
                "--chdir",
                "/proof",
                "--setenv",
                "PATH",
                "/usr/bin",
                "--setenv",
                "HOME",
                "/tmp",
                "/usr/bin/qemu-system-aarch64",
                "-no-user-config",
                "-nodefaults",
                "-machine",
                "virt,gic-version=3,accel=tcg",
                "-cpu",
                "cortex-a76",
                "-m",
                "768",
                "-smp",
                "2",
                "-display",
                "none",
                "-serial",
                "stdio",
                "-monitor",
                "none",
                "-nic",
                "none",
                "-no-reboot",
                "-kernel",
                "/proof/Image",
                "-initrd",
                "/proof/initramfs.gz",
                "-append",
                "console=ttyAMA0 rdinit=/init quiet panic=-1",
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=90,
            check=False,
        )
    output = proc.stdout.decode("utf-8", errors="replace")
    print(output, end="" if output.endswith("\n") else "\n")
    if (
        proc.returncode != 0
        or output.splitlines().count("FRICO_STANDALONE_GUEST_PASS") != 1
    ):
        raise SystemExit("Installed standalone guest proof failed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
