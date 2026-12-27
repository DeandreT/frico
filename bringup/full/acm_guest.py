# SPDX-License-Identifier: MIT
"""Assemble a diskless ARM64 ACM fixture from existing offline inputs."""

import argparse
import gzip
import hashlib
import lzma
from pathlib import Path
import random
import re
import stat
import subprocess
import tempfile
import time

from frico_vm.initramfs import CpioEntry, encode_cpio_newc

HERE = Path(__file__).resolve().parent
VERSION = "6.12.117+deb13-arm64"


def export_files(files: dict[str, bytes], runtime: Path, release: Path) -> None:
    """Add only the offline receipt dependencies and synthetic export helper."""
    lib = runtime / "usr/lib"
    std = lib / "python3.12"
    for name in ("libcrypto.so.3", "libssl.so.3", "libgcc_s.so.1", "libffi.so.8"):
        files["lib/" + name] = (lib / name).read_bytes()
    for directory in ("email", "importlib", "logging"):
        for path in (std / directory).glob("*.py"):
            files[str(path.relative_to(runtime))] = path.read_bytes()
    for name in (
        "_datetime",
        "_socket",
        "array",
        "_hashlib",
        "_heapq",
        "_contextvars",
        "_posixsubprocess",
        "zlib",
        "_csv",
        "_pickle",
        "unicodedata",
    ):
        (path,) = (std / "lib-dynload").glob(name + ".*.so")
        files[str(path.relative_to(runtime))] = path.read_bytes()
    packages = std / "site-packages"
    for name in ("cryptography", "cffi", "pycparser"):
        for path in (packages / name).rglob("*.py"):
            files[str(path.relative_to(packages))] = path.read_bytes()
    for pattern in ("cryptography/hazmat/bindings/_rust*.so", "_cffi_backend*.so"):
        (path,) = packages.glob(pattern)
        files[str(path.relative_to(packages))] = path.read_bytes()
    files["usr/lib/frico/ufs-export"] = (release / "examples/ufs_acm").read_bytes()
    files["usr/lib/frico/ufs-export-v2"] = files["usr/lib/frico/ufs-export"]
    files["acm/sender.py"] = files["sender.py"]
    files["sender.py"] = (HERE.parent / "ufs/acm_capture.py").read_bytes()
    files["receive.py"] = (HERE.parent / "ufs/receive.py").read_bytes()


def combined_files(files: dict[str, bytes]) -> None:
    for name in ("transfer.py", "wait_root.py", "feed.py", "root_acm.py"):
        files["repo/bringup/full/" + name] = (HERE / name).read_bytes()
    files["repo/bringup/root-status/client.py"] = files.pop("client.py")
    files["repo/bringup/ufs/receive.py"] = files.pop("receive.py")
    files["acm_capture.py"] = files["sender.py"]
    files["sender.py"] = (HERE / "acm/combined.py").read_bytes()
    files["status"] = files["frico-root-status"]
    files["frico-root-status"] = b"""#!/busybox sh
exec /status --allow-bootloader --guest-tty /dev/ttyGS0
"""
    # The state check compares PID 1's executable inode. Only this initramfs
    # aliases BusyBox and records the reboot argument instead of resetting.
    files["init"] = files["init"].replace(
        b"export LD_LIBRARY_PATH",
        b"/busybox mkdir -p /usr/lib/systemd\n"
        b"/busybox ln -s /busybox /usr/lib/systemd/systemd\n"
        b"export LD_LIBRARY_PATH",
    )
    files["usr/bin/systemctl"] = b"""#!/busybox sh
set -eu
echo "$*" >> /requests
case "$*" in
  'show --property=SystemState --value') echo degraded ;;
  '--no-block --reboot-argument=bootloader reboot')
    echo '' > /sys/kernel/config/usb_gadget/frico-root/UDC ;;
  *) exit 1 ;;
esac
"""


def archive(
    kernel: Path,
    runtime: Path,
    release: Path,
    installer: bool,
    ufs: bool = False,
    full: tuple[int, str] | None = None,
    combined: bool = False,
) -> bytes:
    ufs = ufs or combined
    files: dict[str, bytes] = {}
    modules = kernel / "usr/lib/modules" / VERSION
    paths = {p.name: p for p in modules.rglob("*.ko.xz")}
    load = []
    extra = (
        (
            "virtio_blk",
            "crc32c_generic",
            "libcrc32c",
            "raid6_pq",
            "xor-neon",
            "xor",
            "blake2b_generic",
            "xxhash_generic",
            "btrfs",
        )
        if full
        else ()
    )
    for name in (
        "usb-common",
        "usbcore",
        "udc-core",
        "configfs",
        "libcomposite",
        "u_serial",
        "usb_f_acm",
        "cdc-acm",
        "usbmon",
        "dummy_hcd",
        "lz4_compress",
        "lz4hc_compress",
        "zram",
        *extra,
    ):
        files[name + ".ko"] = lzma.decompress(paths[name + ".ko.xz"].read_bytes())
        load.append(f"/busybox insmod /{name}.ko")
    files["busybox"] = (kernel / "usr/bin/busybox").read_bytes()
    files["init"] = (
        "\n".join(
            [
                "#!/busybox sh",
                "set -eu",
                "/busybox mount -t devtmpfs devtmpfs /dev",
                "/busybox mount -t sysfs sysfs /sys",
                "/busybox mount -t proc proc /proc",
                "/busybox mount -t debugfs debugfs /sys/kernel/debug",
                *load,
                "export LD_LIBRARY_PATH=/lib",
                *(["export CRYPTOGRAPHY_OPENSSL_NO_LEGACY=1"] if ufs else []),
                "if /usr/bin/python3.12 -B -S -u /sender.py; then echo ACM_PASS; else echo ACM_FAIL; fi",
                "/busybox poweroff -f",
                "",
            ]
        )
    ).encode()
    files["usr/bin/python3.12"] = (runtime / "usr/bin/python3.12").read_bytes()
    lib = runtime / "usr/lib"
    for name in (
        "ld-linux-aarch64.so.1",
        "libpython3.12.so.1.0",
        "libc.so.6",
        "libm.so.6",
        "libz.so.1",
    ):
        files["lib/" + name] = (lib / name).read_bytes()
    std = lib / "python3.12"
    for directory in ("", "encodings", "collections", "re", "json", "urllib"):
        for path in (std / directory).glob("*.py"):
            files[str(path.relative_to(runtime))] = path.read_bytes()
    for name in (
        "termios",
        "select",
        "fcntl",
        "_sha2",
        "_sha3",
        "_md5",
        "_sha1",
        "_blake2",
        "_random",
        "math",
        "_bisect",
        "binascii",
        "_struct",
        "_json",
        "_opcode",
    ):
        (path,) = (std / "lib-dynload").glob(name + ".*.so")
        files[str(path.relative_to(runtime))] = path.read_bytes()
    if installer:
        (zlib,) = (std / "lib-dynload").glob("zlib.*.so")
        files[str(zlib.relative_to(runtime))] = zlib.read_bytes()
        files["receiver"] = (release / "examples/installer_acm").read_bytes()
        files["installer.py"] = (HERE.parent / "install/installer.py").read_bytes()
        files["sender.py"] = (HERE.parent / "install/acm_sender.py").read_bytes()
        files["acm/sender.py"] = (HERE / "acm/sender.py").read_bytes()
    else:
        files["receiver"] = (release / "examples/acm").read_bytes()
        files["frico-root-status"] = (release / "frico-root-status").read_bytes()
        files["feed.py"] = (HERE / "feed.py").read_bytes()
        files["root_acm.py"] = (HERE / "root_acm.py").read_bytes()
        rule = (HERE / "README.md").read_text().split("```udev\n")[1].split("\n```")[0]
        files["root.rules"] = rule.encode()
        files["client.py"] = (HERE.parent / "root-status/client.py").read_bytes()
        files["sender.py"] = (HERE / "acm/sender.py").read_bytes()
        if full:
            size, pin = full
            files["stream-size"] = str(size).encode()
            files["pin"] = pin.encode()
        else:
            data = random.Random(413).randbytes(2 << 20)
            files["pin"] = hashlib.sha256(data).hexdigest().encode()
            files["good.gz"] = gzip.compress(data, mtime=0)
            files["broken.gz"] = b"!!" + files["good.gz"][2:]
            files["bad.gz"] = gzip.compress(data[:-1] + bytes([data[-1] ^ 1]), mtime=0)
        if ufs:
            export_files(files, runtime, release)
        if combined:
            combined_files(files)
    dirs = {"sys", "proc", "dev"}
    for name in files:
        dirs.update(str(p) for p in Path(name).parents if str(p) != ".")
    entries = [CpioEntry(d, stat.S_IFDIR | 0o755) for d in sorted(dirs)]
    entries.append(CpioEntry("dev/console", stat.S_IFCHR | 0o600, b"", 5, 1))
    for name, content in files.items():
        entries.append(CpioEntry(name, stat.S_IFREG | 0o755, content))
    return gzip.compress(encode_cpio_newc(entries), compresslevel=1, mtime=0)


def main() -> None:
    cli = argparse.ArgumentParser(description=__doc__)
    mode_group = cli.add_mutually_exclusive_group()
    mode_group.add_argument("--installer", action="store_true")
    mode_group.add_argument("--ufs", action="store_true")
    mode_group.add_argument("--combined", action="store_true")
    mode_group.add_argument(
        "--full", nargs=2, type=Path, metavar=("ROOT_GZ", "ROOT_SHA256")
    )
    mode_group.add_argument(
        "--handoff", action="store_true", help="only the full-root happy path"
    )
    for option in ("kernel", "runtime", "release", "work"):
        cli.add_argument("--" + option, type=Path, required=True)
    args = cli.parse_args()
    with tempfile.TemporaryDirectory(dir=args.work) as tmp:
        full = None
        drive: list[str] = []
        if args.full:
            stream, pinfile = args.full
            pin = pinfile.read_text("ascii").strip()
            if not stream.is_file() or not re.fullmatch("[0-9a-f]{64}", pin):
                cli.error("expected a frozen gzip file and decompressed root SHA-256")
            disk = Path(tmp) / "source.raw"
            subprocess.run(["cp", "--reflink=always", "--", stream, disk], check=True)
            size = disk.stat().st_size
            full = size, pin
            with disk.open("ab") as output:
                output.write(bytes(-size % 512))
            drive = [
                "-drive",
                "if=none,id=source,format=raw,readonly=on,file="
                + str(disk).replace(",", ",,"),
                "-device",
                "virtio-blk-pci,drive=source",
            ]
        init = Path(tmp) / "init.gz"
        init.write_bytes(
            archive(
                args.kernel,
                args.runtime,
                args.release,
                args.installer,
                args.ufs,
                full,
                args.combined,
            )
        )
        cases = (
            (
                ("install", b"ACM verified RAM sink and received ACK"),
                ("cut", b"ACM stopped at verified prefix"),
                ("receipt", b"ACM injected invalid receipt after readback"),
            )
            if args.installer
            else (
                ("broken", b"invalid gzip header"),
                ("nonblocking", b"ACM verified zram readback"),
                ("good", b"ACM verified zram readback"),
                ("bad", b"root digest"),
                ("idle", b"UnexpectedEof"),
            )
        )
        if args.ufs:
            cases = (("ufs", b"ACM export and status verified"),)
        if args.combined:
            cases = (("combined", b"ACM verified zram readback"),)
        if args.handoff:
            cases = (("good", b"ACM verified zram readback"),)
        if full:
            cases = (("full", b"same ACM services response verified"),)
        for mode, evidence in cases:
            started = time.monotonic()
            result = subprocess.run(
                [
                    "qemu-system-aarch64",
                    "-no-user-config",
                    "-nodefaults",
                    "-machine",
                    "virt,gic-version=3",
                    "-cpu",
                    "max",
                    "-accel",
                    "tcg,thread=multi",
                    "-smp",
                    "2",
                    "-m",
                    "7680" if full else "768",
                    *drive,
                    "-nic",
                    "none",
                    "-display",
                    "none",
                    "-serial",
                    "stdio",
                    "-no-reboot",
                    "-kernel",
                    args.kernel / "boot" / ("vmlinuz-" + VERSION),
                    "-initrd",
                    init,
                    "-append",
                    f"console=ttyAMA0 rdinit=/init loglevel=4 panic=-1 acm.case={mode}",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=5700 if full else 120,
                check=True,
            )
            print(mode, result.stdout.decode(errors="replace"), flush=True)
            print("guest wall seconds", time.monotonic() - started)
            if (
                b"ACM_PASS" not in result.stdout.splitlines()
                or evidence not in result.stdout
            ):
                raise RuntimeError(f"guest failed: {mode}")


if __name__ == "__main__":
    main()
