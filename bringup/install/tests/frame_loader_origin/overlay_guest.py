# SPDX-License-Identifier: MIT
"""Build and run a disposable ARM64 filesystem-only guest."""

from contextlib import chdir
import gzip
import lzma
import os
from pathlib import Path
import stat
import subprocess as sp
import sys
import tempfile

from frico_vm.initramfs import CpioEntry, encode_cpio_newc
from lun_guest import VERSION
from overlay_records import PREFIXES, validate
from storage import verity_digest

HERE = Path(__file__).resolve().parent
LEAF = "libvulkan.so.1.4.309"


def images(work: Path) -> None:
    lib = work / "lower/usr/lib"
    lib.mkdir(parents=True)
    for directory in (lib.parent.parent, lib.parent, lib):
        directory.chmod(0o755)
    (lib / LEAF).write_bytes(b"A")
    # Allow a deliberate copy-up by the guest's unprivileged test account.
    (lib / LEAF).chmod(0o666)
    (lib / "libvulkan.so.1").symlink_to(LEAF)
    Path("seed").mkdir()
    frame = Path("seed/frame.btrfs")
    with frame.open("xb") as stream:
        stream.truncate(128 << 20)
    sp.run(["mkfs.btrfs", "-q", "-r", "lower", frame], check=True)
    Path("pin").write_bytes(bytes.fromhex(verity_digest(frame)))
    Path("board/overlay/usr/lib").mkdir(parents=True)
    for directory in (
        "board",
        "board/overlay",
        "board/overlay/usr",
        "board/overlay/usr/lib",
    ):
        Path(directory).chmod(0o755)
    mkfs = [
        "mkfs.ext4",
        "-q",
        "-b",
        "4096",
        "-E",
        "lazy_itable_init=0,lazy_journal_init=0",
    ]
    sp.run([*mkfs, "-d", "board", "board.ext4", "16M"], check=True)
    sp.run([*mkfs, "-O", "verity", "-d", "seed", "state.ext4", "192M"], check=True)


def archive(kernel: Path) -> None:
    sp.run(
        [
            "zig",
            "cc",
            "-target",
            "aarch64-linux-musl",
            "-static",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            HERE / "overlay.c",
            "-o",
            "init",
        ],
        check=True,
    )
    dirs = "dev sys proc system ram board sysroot private private/usr private/usr/lib run run/host run/host/usr"
    entries = [CpioEntry(d, stat.S_IFDIR | 0o755) for d in dirs.split()]
    entries.append(CpioEntry("dev/console", stat.S_IFCHR | 0o600, b"", 5, 1))
    entries.append(CpioEntry("generated-origin-init", stat.S_IFREG | 0o400))
    for name in ("init", "pin", "board.ext4"):
        entries.append(CpioEntry(name, stat.S_IFREG | 0o755, Path(name).read_bytes()))
    ordered: dict[Path, None] = {}
    for name in (
        "crc32c_generic",
        "virtio_pci",
        "virtio_blk",
        "ext4",
        "loop",
        "btrfs",
        "overlay",
    ):
        deps = sp.check_output(
            [
                "modprobe",
                "-C",
                "/dev/null",
                "-d",
                kernel / "usr",
                "-S",
                VERSION,
                "--show-depends",
                name,
            ],
            text=True,
        )
        for line in deps.splitlines():
            if line.startswith("insmod "):
                ordered[Path(line.split()[1])] = None
    for index, path in enumerate(ordered):
        entries.append(
            CpioEntry(
                f"{index}.ko", stat.S_IFREG | 0o400, lzma.decompress(path.read_bytes())
            )
        )
    Path("init.gz").write_bytes(
        gzip.compress(encode_cpio_newc(entries), compresslevel=1, mtime=0)
    )


def boot(kernel: Path) -> None:
    command = [
        "qemu-system-aarch64",
        "-no-user-config",
        "-nodefaults",
        "-machine",
        "virt,gic-version=3",
        "-accel",
        "tcg,thread=single",
        "-cpu",
        "max",
        "-smp",
        "1",
        "-m",
        "768",
        "-display",
        "none",
        "-nic",
        "none",
        "-serial",
        "stdio",
        "-no-reboot",
        "-kernel",
        kernel / "boot" / f"vmlinuz-{VERSION}",
        "-initrd",
        "init.gz",
        "-append",
        "rdinit=/init console=ttyAMA0 loglevel=4 panic=-1",
        "-drive",
        "if=none,id=state,file=state.ext4,format=raw",
        "-device",
        "virtio-blk-pci,drive=state",
    ]
    result = sp.run(command, check=False, stdin=sp.DEVNULL, stdout=sp.PIPE, timeout=240)
    lines = result.stdout.decode(errors="replace").splitlines()
    for line in lines:
        if line.startswith(PREFIXES):
            print(line)
    if result.returncode:
        raise RuntimeError("\n".join(lines[-32:]))
    validate(lines)
    for upper, expected in (("old-upper", b"A"), ("upper", b"B")):
        data = sp.check_output(
            ["debugfs", "-R", f"cat /{upper}/usr/lib/{LEAF}", "state.ext4"]
        )
        if data != expected:
            raise ValueError("detached upper mismatch")
    print("Detached ext4: shadow=A, copied-up file=B")


if __name__ == "__main__":
    kernel = Path(sys.argv[1]).resolve(strict=True)
    with tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"]) as tmp, chdir(tmp):
        images(Path(tmp))
        archive(kernel)
        boot(kernel)
