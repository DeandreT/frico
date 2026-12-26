# SPDX-License-Identifier: MIT
"""Offline guest transport. Supply only trusted, private, pre-staged inputs."""

import argparse
import hashlib
import json
import lzma
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time

HERE = Path(__file__).resolve().parent
RELEASE = "6.12.117+deb13-arm64"
FIXTURE = "238192365ff172041fca1edee75612438bef648947ed47a9e55fa816215532e8"


def modules(kernel: Path, dest: Path) -> None:
    ordered: dict[Path, None] = {}
    for name in ("nvme", "btrfs", "overlay", "virtio_pci", "virtio_gpu"):
        deps = subprocess.check_output(
            [
                "modprobe",
                "-C",
                "/dev/null",
                "-d",
                str(kernel / "usr"),
                "-S",
                RELEASE,
                "--show-depends",
                name,
            ],
            text=True,
        )
        for line in deps.splitlines():
            if line.startswith("insmod "):
                ordered[Path(line.split()[1])] = None
    for index, path in enumerate(ordered):
        data = path.read_bytes()
        if path.suffix == ".xz":
            data = lzma.decompress(data)
        (dest / f"{index:03d}.ko").write_bytes(data)


def initramfs(inputs: Path, temp: Path, server: bool) -> Path:
    tree = temp / "tree"
    tree.mkdir()
    for path in ("dev", "proc", "sys", "base", "guest", "modules", "bin"):
        (tree / path).mkdir()
    modules(inputs / "kernel", tree / "modules")
    for source, target in (
        (inputs / "busybox", "bin/busybox"),
        (inputs / "reap", "reap"),
        (inputs / "probe", "probe"),
        (HERE / "frame_kms_init.sh", "init"),
        (HERE / "frame_kms_session.sh", "session"),
    ):
        shutil.copyfile(source, tree / target)
        (tree / target).chmod(0o755)
    shutil.copyfile(inputs / "lvp.json", tree / "lvp.json")
    (tree / "lvp.json").chmod(0o644)
    for name in ("extra", "board"):
        shutil.copytree(inputs / name, tree / name, symlinks=True)
    plugin = tree / "board/usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so"
    if (
        plugin.resolve() != plugin
        or hashlib.sha256(plugin.read_bytes()).hexdigest() != FIXTURE
    ):
        raise ValueError("Expected the private guest's pinned WinMR fixture")
    (tree / "epoch").write_text(str(int(time.time())))
    (tree / "frico-virt-initrd").touch()
    if server:
        (tree / "server-only").touch()
    archive = temp / "initrd"
    paths = b"".join(os.fsencode(p.relative_to(tree)) + b"\0" for p in tree.rglob("*"))
    with archive.open("xb") as out:
        subprocess.run(
            ["cpio", "-0", "-o", "-H", "newc", "--owner=0:0"],
            input=paths,
            cwd=tree,
            stdout=out,
            check=True,
        )
    return archive


def scanout(temp: Path, color: str) -> None:
    image = temp / "solid.ppm"
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(5)
        sock.connect(str(temp / "qmp"))
        with sock.makefile("rb") as stream:
            if "QMP" not in json.loads(stream.readline()):
                raise ValueError("Missing QMP greeting")
            for request in (
                {"execute": "qmp_capabilities"},
                {"execute": "screendump", "arguments": {"filename": str(image)}},
            ):
                sock.sendall(json.dumps(request).encode() + b"\n")
                reply = json.loads(stream.readline())
                while "event" in reply:
                    reply = json.loads(stream.readline())
                if "return" not in reply:
                    raise ValueError("QMP capture failed")
    with image.open("rb") as stream:
        if (
            stream.readline() != b"P6\n"
            or stream.readline().split() != [b"1280", b"800"]
            or stream.readline() != b"255\n"
        ):
            raise ValueError("Unexpected scanout dimensions or format")
        data = stream.read()
    image.unlink()
    rgb = {"red": b"\xff\0\0", "blue": b"\0\0\xff"}[color]
    if data != rgb * (1280 * 800):
        raise ValueError(f"Expected a solid {color} scanout")
    print(f"Virtual-1: 1280x800 {color} confirmed", flush=True)


def boot(inputs: Path, temp: Path, server: bool, log: Path) -> None:
    disk = inputs / "rootfs-A"
    if not disk.is_file() or "," in str(inputs):
        raise ValueError("Use a regular Frame Btrfs image and simple private path")
    archive = initramfs(inputs, temp, server)
    cmd = [
        "qemu-system-aarch64",
        "-machine",
        "virt,gic-version=3",
        "-cpu",
        "max",
        "-accel",
        "tcg,thread=multi",
        "-smp",
        "4",
        "-m",
        "6144",
        "-nodefaults",
        "-no-user-config",
        "-no-reboot",
        "-display",
        "none",
        "-monitor",
        "none",
        "-serial",
        "stdio",
        "-nic",
        "none",
        "-device",
        "virtio-gpu-pci,xres=1280,yres=800",
        "-kernel",
        str(inputs / "kernel/boot" / f"vmlinuz-{RELEASE}"),
        "-initrd",
        str(archive),
        "-append",
        "console=ttyAMA0 loglevel=4 panic=1 rdinit=/init",
        "-drive",
        f"file={disk},if=none,format=raw,id=stock,readonly=on",
        "-device",
        "nvme,drive=stock,serial=stock",
        "-qmp",
        "unix:qmp,server=on,wait=off",
    ]
    colors = [] if server else ["red", "blue"]
    with (
        log.open("xb") as out,
        subprocess.Popen(
            ["timeout", "-k", "5", "380", *cmd],
            cwd=temp,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env={"PATH": "/usr/bin", "HOME": str(temp)},
        ) as child,
    ):
        assert child.stdout
        try:
            for raw in child.stdout:
                out.write(raw)
                if colors and raw.strip() == f"FRAME-SCANOUT {colors[0]}".encode():
                    scanout(temp, colors.pop(0))
            if child.wait() or colors:
                raise RuntimeError("Incomplete guest boot or scanout")
        finally:
            if child.poll() is None:
                child.terminate()
    lines = log.read_bytes().splitlines()
    expected = b"FRAME-SERVER-CONTROL-PASS" if server else b"FRAME-LAUNCH-RETURNED"
    if expected not in lines or b"FRAME finish 0" not in lines:
        raise SystemExit("Guest check failed; inspect private serial log")
    print(
        "Server-only control passed"
        if server
        else "Check compositor connection and presentation separately"
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", type=Path)
    parser.add_argument("log", type=Path)
    parser.add_argument("--server-only", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir=args.log.resolve().parent) as work:
        boot(args.inputs.resolve(), Path(work), args.server_only, args.log)
