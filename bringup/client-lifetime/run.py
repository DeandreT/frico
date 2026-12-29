# SPDX-License-Identifier: MIT
"""Run generated controls in the stock read-only Frame guest."""

import hashlib
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess as sp
import sys
import tempfile

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "steam-repair/tests"


def main(root: str, kernel: str) -> None:
    spec = importlib.util.spec_from_file_location("boot", BASE / "run.py")
    if spec is None or spec.loader is None:
        raise ImportError("Cannot load the repair fixture")
    boot = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(boot)
    kernel_dir = Path(kernel).resolve()
    root_image = Path(root).resolve()
    for path, digest in (
        (
            root_image,
            "668da2b1d32e9b779a1ee27ed570961ceaaf83a5dfeadd8129b62603223c319d",
        ),
        (
            kernel_dir / "usr/bin/busybox",
            "7d93682be37cf6ed46699f6fff546b80bf133cf8ec342c2d04bc23387f78bc34",
        ),
        (
            kernel_dir / f"boot/vmlinuz-{boot.KVER}",
            "0c57da85c644612106cba32d3528151c73b752ad72eb0f20b898f677406e5e65",
        ),
    ):
        with path.open("rb") as f:
            if hashlib.file_digest(f, "sha256").hexdigest() != digest:
                raise ValueError(path.name)
    with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
        os.chdir(tmp)
        Path("kernel").symlink_to(kernel_dir)
        Path("busybox").symlink_to(kernel_dir / "usr/bin/busybox")
        Path("rootfs-A").symlink_to(root_image)
        for name in ("init", "repair-test.service"):
            shutil.copy(BASE / name, name)
        actors = (HERE / "actors.sh").read_text()
        Path("guest.py").write_text(
            (HERE / "guest.py")
            .read_text()
            .replace('ACTORS = ""', f"ACTORS = {actors!r}")
        )
        vars(boot)["HERE"] = Path.cwd()
        sp.run(["mkfs.ext4", "-q", "-m", "0", "blank.img", "128M"], check=True)
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as d:
            boot.ramdisk(Path(d), "lifetime", [], 0)
            cmd = [
                "timeout",
                "-k",
                "5",
                "600",
                "qemu-system-aarch64",
                "-machine",
                "virt,gic-version=3",
                "-cpu",
                "max,cntfrq=19200000",
                "-accel",
                "tcg,thread=multi",
                "-smp",
                "3",
                "-m",
                "2048",
                "-no-user-config",
                "-nodefaults",
                "-no-reboot",
                "-monitor",
                "none",
                "-display",
                "none",
                "-serial",
                "stdio",
                "-nic",
                "none",
                "-kernel",
                f"kernel/boot/vmlinuz-{boot.KVER}",
                "-initrd",
                Path(d) / "boot.cpio",
                "-append",
                (
                    "console=ttyAMA0 panic=-1 fstab=no systemd.gpt_auto=no "
                    "systemd.unit=repair-test.service systemd.mask=serial-getty@ttyAMA0.service"
                ),
                "-drive",
                "if=none,id=os,file=rootfs-A,format=raw,readonly=on",
                "-device",
                "virtio-blk-pci,drive=os",
                "-drive",
                "if=none,id=home,file=blank.img,format=raw",
                "-device",
                "virtio-blk-pci,drive=home",
            ]
            with sp.Popen(
                cmd, stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.STDOUT
            ) as vm:
                assert vm.stdout is not None
                done = False
                for raw in vm.stdout:
                    line = raw.decode(errors="replace").strip()
                    if "LIFE " in line or "guest.py" in line or "Error:" in line:
                        print(line, flush=True)
                    done |= line.endswith("LIFE PASS")
                if vm.wait() or not done:
                    raise RuntimeError("incomplete lifecycle control")
        sp.run(["e2fsck", "-fn", "blank.img"], check=True)
        os.chdir("..")


if __name__ == "__main__":
    main(*sys.argv[1:])
