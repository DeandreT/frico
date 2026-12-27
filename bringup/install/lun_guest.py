# SPDX-License-Identifier: MIT
"""Run the optional six-LUN PCI UFS check using only fresh regular files."""

import argparse
import gzip
import lzma
import os
from pathlib import Path
import stat
import subprocess
import tempfile

from frico_vm.initramfs import CpioEntry, encode_cpio_newc

VERSION = "6.12.117+deb13-arm64"
MIB = 1 << 20
ROLES = ("userdata", "recovery", "dtbo", "vbmeta", "boot", "bootbak")


def archive(kernel: Path, helper: Path) -> bytes:
    modules = kernel / "usr/lib/modules" / VERSION
    entries = [CpioEntry(p, stat.S_IFDIR | 0o755) for p in ("sys", "dev", "proc")]
    entries.append(CpioEntry("dev/console", stat.S_IFCHR | 0o600, b"", 5, 1))
    files = {
        "busybox": (kernel / "usr/bin/busybox").read_bytes(),
        "check": helper.read_bytes(),
    }
    script = [
        "#!/busybox sh",
        "set -eu",
        "/busybox mount -t devtmpfs devtmpfs /dev",
        "/busybox mount -t proc proc /proc",
        "/busybox mount -t sysfs sysfs /sys",
    ]
    for name in ("scsi_common", "scsi_mod", "sd_mod", "ufshcd-core", "ufshcd-pci"):
        (path,) = modules.rglob(name + ".ko.xz")
        files[name + ".ko"] = lzma.decompress(path.read_bytes())
        script.append(f"/busybox insmod /{name}.ko")
    script.extend(
        [
            "if /check; then echo MULTILUN_PASS; else echo MULTILUN_FAIL; fi",
            "/busybox poweroff -f",
            "",
        ]
    )
    files["init"] = "\n".join(script).encode()
    entries.extend(
        CpioEntry(name, stat.S_IFREG | 0o755, data) for name, data in files.items()
    )
    return gzip.compress(encode_cpio_newc(entries), compresslevel=1, mtime=0)


def exercise(work: Path, kernel: Path, helper: Path) -> None:
    init = work / "init.gz"
    init.write_bytes(archive(kernel, helper))
    command = [
        "qemu-system-aarch64",
        "-no-user-config",
        "-nodefaults",
        "-machine",
        "virt,gic-version=3",
        "-accel",
        "tcg,thread=multi",
        "-cpu",
        "max",
        "-smp",
        "2",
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
        str(kernel / "boot" / f"vmlinuz-{VERSION}"),
        "-initrd",
        str(init),
        "-append",
        "rdinit=/init console=ttyAMA0 loglevel=5 panic=-1",
        "-device",
        "ufs,id=ufs0,serial=FRICO-FIXTURE",
    ]
    expected = {}
    for lun, role in enumerate(ROLES):
        disk = work / f"lun{lun}.raw"
        with disk.open("xb") as f:
            f.truncate(4 * MIB)
        # LBAs here are 4096 bytes. Every disk has the same partition
        # number and range so a lookup that ignores the LUN cannot pass.
        subprocess.run(
            [
                "sfdisk",
                "--sector-size",
                "4096",
                "--no-reread",
                "--no-tell-kernel",
                disk,
            ],
            input=f"label: gpt\nstart=256,size=512,name={role}\n",
            text=True,
            check=True,
            stdout=subprocess.DEVNULL,
        )
        with disk.open("r+b") as f:
            f.seek(MIB)
            f.write(bytes([lun + 1]) * (2 * MIB))
        image = bytearray(disk.read_bytes())
        if role == "userdata":
            image[MIB : MIB + 4096] = b"\x33" * 4096
            image[MIB + 1080 : MIB + 1082] = b"\x53\xef"
            image[MIB + 1128 : MIB + 1144] = b"\x42" * 16
        expected[disk] = image
        command.extend(
            [
                "-drive",
                f"if=none,id=d{lun},file={disk.name},format=raw",
                "-device",
                f"ufs-lu,bus=ufs0,drive=d{lun},lun={lun}",
            ]
        )
    result = subprocess.run(
        command,
        check=False,
        cwd=work,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=90,
    )
    if result.returncode or b"MULTILUN_PASS" not in result.stdout:
        raise RuntimeError(result.stdout[-2400:].decode(errors="replace"))
    for disk, image in expected.items():
        if disk.read_bytes() != image:
            raise RuntimeError(f"unexpected change to {disk.name}")
    for line in result.stdout.splitlines():
        if line.startswith(b"PCI UFS:"):
            print(line.decode())
    print("Verified all six backing files including GPT, guards and unchanged bootbak")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("kernel", "helper", "work"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir=args.work) as tmp:
        exercise(Path(tmp).resolve(), args.kernel.resolve(), args.helper.resolve())


if __name__ == "__main__":
    main()
