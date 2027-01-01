# SPDX-License-Identifier: MIT
"""Stage only on fresh synthetic state. No host mounts or existing disk inputs."""

import argparse
import gzip
import hashlib
import lzma
from pathlib import Path
import stat
import subprocess
import tempfile

from frico_vm.initramfs import CpioEntry, encode_cpio_newc
from installed_guest import USERDATA, require
from lun_guest import MIB, VERSION
from state_spec import GUARD
from storage import verity_digest

PREFIX = 106 << 30
END = PREFIX - len(GUARD)
ROOT_SIZE = 128 * MIB


def root_image(path: Path, label: str) -> None:
    with path.open("xb") as f:
        f.truncate(ROOT_SIZE)
    subprocess.run(["mkfs.btrfs", "-q", "-L", label, path], check=True)


def pin(path: Path) -> bytes:
    with path.open("rb") as f:
        digest = hashlib.file_digest(f, "sha256").digest()
    return (
        path.stat().st_size.to_bytes(8, "little")
        + digest
        + bytes.fromhex(verity_digest(path))
    )


def initramfs(
    kernel: Path,
    helper: Path,
    phase: str,
    expected: bytes,
    candidate: Path,
    small: Path,
) -> bytes:
    entries = [
        CpioEntry(p, stat.S_IFDIR | 0o755) for p in ("dev", "sys", "proc", "state")
    ]
    entries.append(CpioEntry("dev/console", stat.S_IFCHR | 0o600, b"", 5, 1))
    files = {
        "busybox": (kernel / "usr/bin/busybox").read_bytes(),
        "check": helper.read_bytes(),
        "phase": phase.encode(),
        "candidate.pin": expected,
    }
    if phase == "stage":
        files["small.pin"] = pin(small)
        files["candidate"] = candidate.read_bytes()
    mode = "rw" if phase == "stage" else "ro,noload"
    script = [
        "#!/busybox sh",
        "set -eu",
        "/busybox mount -t proc proc /proc",
        "/busybox mount -t sysfs sysfs /sys",
        "/busybox mount -t devtmpfs devtmpfs /dev",
    ]
    modules = kernel / "usr/lib/modules" / VERSION
    for name in ("crc32c_generic", "crc16", "mbcache", "jbd2", "ext4", "virtio_blk"):
        (module,) = modules.rglob(name + ".ko.xz")
        files[name + ".ko"] = lzma.decompress(module.read_bytes())
        script.append(f"/busybox insmod /{name}.ko")
    script.extend(
        [
            'test "$(/busybox cat /sys/block/vda/serial)" = FRICO-STAGE',
            f'test "$(/busybox cat /sys/block/vda/size)" = {USERDATA[PREFIX] // 512}',
            f"/busybox mount -t ext4 -o {mode},nodev,nosuid,noexec /dev/vda /state",
            "if /check; then echo FRAME_CHECK_OK; fi",
            "/busybox umount /state",
            "echo FRAME_UNMOUNTED",
            "/busybox poweroff -f",
            "",
        ]
    )
    files["init"] = "\n".join(script).encode()
    entries.extend(
        CpioEntry(n, stat.S_IFREG | 0o755, data) for n, data in files.items()
    )
    return gzip.compress(encode_cpio_newc(entries), compresslevel=1, mtime=0)


def exercise(work: Path, kernel: Path, helper: Path) -> None:
    seed = work / "seed"
    seed.mkdir()
    original = seed / "frame.btrfs"
    candidate = work / "candidate"
    root_image(original, "original")
    root_image(candidate, "candidate")
    small = work / "small"
    with candidate.open("rb") as src:
        small.write_bytes(src.read(256 * 1024))
    witnesses = ["frame.btrfs", "upper/witness", "home/witness", "work/witness"]
    for name in witnesses[1:]:
        (seed / name).parent.mkdir()
        (seed / name).write_bytes(name.encode() * 4096)
    disk = work / "generated.raw"
    with disk.open("xb") as f:
        f.truncate(END)
    subprocess.run(
        [
            "mkfs.ext4",
            "-q",
            "-b",
            "4096",
            "-O",
            "verity",
            "-N",
            "32768",
            "-J",
            "size=32",
            "-E",
            "lazy_itable_init=0,lazy_journal_init=0",
            "-d",
            seed,
            disk,
        ],
        check=True,
    )
    tail = GUARD + b"T" * (USERDATA[PREFIX] - PREFIX)
    with disk.open("ab") as f:
        require(f.tell() == END, "fixture extent")
        f.write(tail)
    expected = pin(candidate)
    name = f"frame-{expected[40:].hex()}.btrfs"
    subprocess.run(["e2fsck", "-fn", disk], check=True)
    for phase in ("stage", "reopen"):
        init = work / "init.gz"
        init.write_bytes(initramfs(kernel, helper, phase, expected, candidate, small))
        with disk.open("rb") as f:
            f.seek(1024)
            sb = f.read(1024)
            require(
                sb[56:58] == b"\x53\xef"
                and int.from_bytes(sb[24:28], "little") == 2
                and int.from_bytes(sb[4:8], "little") * 4096 == END
                and not any(sb[336:340])
                and bool(int.from_bytes(sb[100:104], "little") & 0x8000),
                "expected exact ext4 extent with verity",
            )
            f.seek(END)
            require(f.read() == tail, "guard or tail before mount")
        drive = "if=none,id=fixture,file=generated.raw,format=raw"
        if phase == "reopen":
            drive += ",readonly=on"
        result = subprocess.run(
            [
                "qemu-system-aarch64",
                "-no-user-config",
                "-nodefaults",
                "-machine",
                "virt,gic-version=3",
                "-accel",
                "tcg",
                "-cpu",
                "max",
                "-smp",
                "2",
                "-m",
                "1536",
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
                init,
                "-append",
                "console=ttyAMA0 panic=1",
                "-drive",
                drive,
                "-device",
                "virtio-blk-pci,drive=fixture,serial=FRICO-STAGE",
            ],
            cwd=work,
            check=True,
            timeout=180,
            stdout=subprocess.PIPE,
        )
        log = result.stdout.decode(errors="replace")
        print(
            phase,
            *[line for line in log.splitlines() if line.startswith("FRAME_")],
            sep="\n",
        )
        require(
            f"FRAME_STAGE measured {name}" in log
            and "FRAME_STAGE direct verify rejected invalid bounds, measurement, SHA and size"
            in log
            and (
                phase != "stage"
                or (
                    "FRAME_STAGE rejected pre-existing symlink, dangling symlink and file before reading"
                    in log
                    and "FRAME_STAGE linkat preserved concurrent regular file and dangling symlink"
                    in log
                )
            )
            and "FRAME_CHECK_OK" in log
            and "FRAME_UNMOUNTED" in log
            and "Power down" in log,
            log[-2000:],
        )
        with disk.open("rb") as f:
            f.seek(END)
            require(f.read() == tail, "guard or tail after unmount")
        subprocess.run(["e2fsck", "-fn", disk], check=True)
        for item in [*witnesses, name]:
            output = work / "readback"
            subprocess.run(
                ["debugfs", "-R", f"dump /{item} readback", disk], cwd=work, check=True
            )
            require(
                output.read_bytes()
                == (candidate if item == name else seed / item).read_bytes(),
                item,
            )
            output.unlink()
        print("Detached files, guard and tail match", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("work", "kernel", "helper"):
        parser.add_argument("--" + arg, required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=args.work) as tmp:
        exercise(Path(tmp).resolve(), args.kernel.resolve(), args.helper.resolve())
