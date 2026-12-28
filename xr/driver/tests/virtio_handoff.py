# SPDX-License-Identifier: MIT
"""One diskless ARM64 guest. Supply the indexed Debian kernel from FRAME_KMS.md."""

import argparse
import json
import lzma
import os
from pathlib import Path
import select
import socket
import subprocess
import tempfile
import time

from frame_kms_guest import RELEASE, archive_tree


def initrd(kernel: Path, work: Path) -> Path:
    tree = work / "tree"
    (tree / "dev").mkdir(parents=True)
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
            "virtio_gpu",
        ],
        text=True,
    )
    for line in deps.splitlines():
        if line.startswith("insmod "):
            path = Path(line.split()[1])
            (tree / path.name.removesuffix(".ko.xz")).write_bytes(
                lzma.decompress(path.read_bytes())
            )
    subprocess.run(
        [
            "zig",
            "cc",
            "-target",
            "aarch64-linux-musl",
            "-static",
            "-O2",
            "-Wall",
            "-Werror",
            "-I/usr/include/libdrm",
            str(Path(__file__).with_suffix(".c")),
            "-o",
            str(tree / "init"),
        ],
        env={
            **os.environ,
            "ZIG_GLOBAL_CACHE_DIR": str(work / "global"),
            "ZIG_LOCAL_CACHE_DIR": str(work / "local"),
        },
        timeout=180,
        check=True,
    )
    return archive_tree(work, tree)


def capture(work: Path, phase: str) -> None:
    image = work / "frame.ppm"
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(8)
        sock.connect(str(work / "qmp"))
        with sock.makefile("rb") as stream:
            if "QMP" not in json.loads(stream.readline()):
                raise ValueError("No QMP greeting")
            for request in (
                {"execute": "qmp_capabilities"},
                {"execute": "screendump", "arguments": {"filename": str(image)}},
            ):
                sock.sendall(json.dumps(request).encode() + b"\n")
                reply = json.loads(stream.readline())
                while "event" in reply:
                    reply = json.loads(stream.readline())
                if "return" not in reply:
                    raise ValueError(reply)
    magic, size, depth, data = image.read_bytes().split(b"\n", 3)
    image.unlink()
    w, h = map(int, size.split())
    if magic != b"P6" or depth != b"255" or len(data) != 3 * w * h:
        raise ValueError("Invalid QMP frame")
    a, b = bytes.fromhex("224466"), bytes.fromhex("cc8844")
    if phase == "early":
        print(
            "Control QMP",
            w,
            h,
            "A",
            data == a * (w * h),
            "black",
            not any(data),
            "uniform",
            data == data[:3] * (w * h),
            "first RGB",
            data[:3].hex(),
            "B",
            data == b * (w * h),
        )
        return
    expected = b if phase in ("replaced", "exited") else a
    if (w, h) != (1280, 720) or data != expected * (1280 * 720):
        raise ValueError(
            f"{phase}: unexpected {w}x{h} scanout, first RGB {data[:3].hex()}"
        )
    print("QMP", phase, len(data), expected.hex(), flush=True)


def run(kernel: Path, work: Path) -> None:
    archive = initrd(kernel, work)
    cmd = [
        "qemu-system-aarch64",
        "-machine",
        "virt,gic-version=3",
        "-cpu",
        "max",
        "-accel",
        "tcg",
        "-smp",
        "2",
        "-m",
        "768",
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
        "-kernel",
        str(kernel / "boot" / f"vmlinuz-{RELEASE}"),
        "-initrd",
        str(archive),
        "-append",
        "console=ttyAMA0 quiet loglevel=3 panic=1 rdinit=/init",
        "-device",
        "virtio-gpu-pci,xres=1280,yres=720",
        "-qmp",
        "unix:qmp,server=on,wait=off",
    ]
    start = ["initial", "retained", "acquired"]
    expected = iter(
        [*start, "replaced", "exited", "clean", *start, "early", "clean", "done"]
    )
    deadline = time.monotonic() + 120
    with subprocess.Popen(
        cmd, cwd=work, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0
    ) as guest:
        assert guest.stdout and guest.stdin
        try:
            pending = b""
            while True:
                if not select.select(
                    [guest.stdout], [], [], max(0, deadline - time.monotonic())
                )[0]:
                    raise TimeoutError("guest deadline")
                chunk = os.read(guest.stdout.fileno(), 4096)
                if not chunk:
                    break
                pending += chunk
                while b"\n" in pending:
                    raw, pending = pending.split(b"\n", 1)
                    line = raw.decode(errors="replace").strip()
                    print(line, flush=True)
                    if line.startswith("FAIL"):
                        raise ValueError(line)
                    if line.startswith("CAPTURE "):
                        phase = line.split()[1]
                        if phase != next(expected, None):
                            raise ValueError("unexpected boundary")
                        capture(work, phase)
                        guest.stdin.write(b"!")
                    elif (
                        line in ("CLEAN fresh-master", "DONE")
                        and next(expected, None) != line.split()[0].lower()
                    ):
                        raise ValueError("unexpected cleanup")
            if guest.wait(timeout=5) or next(expected, None) is not None:
                raise ValueError("incomplete guest")
        finally:
            if guest.poll() is None:
                guest.kill()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kernel", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"]) as directory:
        run(args.kernel.resolve(), Path(directory).resolve())
