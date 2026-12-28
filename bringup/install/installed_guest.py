# SPDX-License-Identifier: MIT
"""Carry one fresh installed pair through loopback, verification and two cold boots."""

import argparse
import fcntl
import gzip
import hashlib
import lzma
import os
from pathlib import Path
import random
import re
import stat
import struct
import subprocess
import tempfile
import time

from frico_vm.initramfs import CpioEntry, encode_cpio_newc
from installer import inspected_plan
from lun_guest import MIB, ROLES, VERSION, archive, check_guest

HERE = Path(__file__).resolve().parent
USERDATA = {16 << 30: (16 << 30) + MIB, 106 << 30: 113_885_650_944}
DRIVER = "77a401432c8a0f2d176b2259b3d65113593f24ff140abc0dc825d53cf3716f1a"
BASALT = "499e8baebf3540b2c938c4d52c60ef1e91523b9e337306d25b8a8d84dd4c24bd"


def require(ok: bool, why: str) -> None:
    if not ok:
        raise RuntimeError(why)


def clone(source: int, dest: int, length: int, offset: int = 0) -> None:
    # Linux FICLONERANGE. Both files are private regular fixture files.
    fcntl.ioctl(dest, 0x4020940D, struct.pack("qQQQ", source, MIB, length, offset))


def prefill(path: Path, length: int) -> None:
    # Share a single incompressible seed rather than writing a full LUN.
    # Every byte is nonzero, including the final fractional MiB.
    block = random.Random(680).randbytes(MIB).replace(b"\0", b"\xa0")
    span = min(128 * MIB, length)
    with path.open("r+b") as disk:
        disk.seek(MIB)
        for pos in range(0, span, MIB):
            disk.write(block[: span - pos])
        disk.flush()
        for pos in range(span, length, span):
            clone(disk.fileno(), disk.fileno(), min(span, length - pos), MIB + pos)


def disks(work: Path, size: int) -> list[Path]:
    paths = []
    rows = []
    for i, role in enumerate(ROLES):
        length = {"userdata": USERDATA[size], "boot": 96 * MIB}.get(role, 2 * MIB)
        disk = work / f"lun{i}.raw"
        with disk.open("xb") as f:
            f.truncate(length + 2 * MIB)
        subprocess.run(
            [
                "sfdisk",
                "--sector-size",
                "4096",
                "--no-reread",
                "--no-tell-kernel",
                disk,
            ],
            input=f"label: gpt\nstart=256,size={length // 4096},name={role}\n",
            text=True,
            check=True,
            stdout=subprocess.DEVNULL,
        )
        if role == "userdata":
            prefill(disk, length)
        else:
            with disk.open("r+b") as f:
                f.seek(MIB)
                f.write(bytes([0xA0 + i]) * length)
        paths.append(disk)
        label = "other" if role == "bootbak" else role
        rows.append(f"sd{chr(97 + i)} 1 2048 {length // 512} {label}\n")
    (work / "geometry.txt").write_text("".join(rows))
    return paths


def guards(paths: list[Path], size: int, boot: int) -> list[bytes]:
    result = []
    for path, skip in zip(paths, [size, 0, 0, 0, boot, 0], strict=True):
        with path.open("rb") as f:
            h = hashlib.sha256(f.read(MIB))
            f.seek(MIB + skip)
            while chunk := f.read(MIB):
                h.update(chunk)
            result.append(h.digest())
    return result


def transfer(work: Path, media: Path, client: Path) -> None:
    subprocess.run(
        [
            "bwrap",
            "--unshare-all",
            "--die-with-parent",
            "--clearenv",
            "--setenv",
            "PATH",
            "/usr/bin",
            "--ro-bind",
            "/usr",
            "/usr",
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib",
            "/lib64",
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "--dir",
            "/sys",
            "--tmpfs",
            "/tmp",
            "--ro-bind",
            client,
            "/fastboot",
            "--ro-bind",
            HERE / "sparse_peer.py",
            "/peer.py",
            "--ro-bind",
            media / "state.ext4",
            "/userdata.img",
            "--ro-bind",
            media / "boot.img",
            "/boot.img",
            "--bind",
            work / "lun0.raw",
            "/userdata.raw",
            "--bind",
            work / "lun4.raw",
            "/boot.raw",
            "--chdir",
            "/",
            "/usr/bin/python3",
            "-IB",
            "/peer.py",
        ],
        check=True,
        timeout=600,
    )


def read_boot(path: Path, media: Path) -> bytes:
    expected = (media / "boot.img").read_bytes()
    with path.open("rb") as disk:
        disk.seek(MIB)
        boot = disk.read(len(expected))
    require(boot == expected, "paired boot readback")
    kernel, _, length = struct.unpack_from("<III", boot, 8)
    offset = 4096 + ((kernel + 4095) & ~4095)
    ramdisk = boot[offset : offset + length]
    require(ramdisk == (media / "initramfs.gz").read_bytes(), "installed ramdisk")
    return ramdisk


def prelude(kernel: Path) -> bytes:
    """Append guest-only modules and a test job without replacing installed /init."""
    entries = [
        CpioEntry(
            "busybox", stat.S_IFREG | 0o755, (kernel / "usr/bin/busybox").read_bytes()
        )
    ]
    script = [
        "#!/busybox sh",
        "set -eu",
        "/busybox mount -t proc proc /proc",
        "/busybox mount -t sysfs sysfs /sys",
        "/busybox mount -t devtmpfs devtmpfs /dev",
    ]
    modules = kernel / "usr/lib/modules" / VERSION
    for name in (
        "crc32c_generic",
        "scsi_common",
        "scsi_mod",
        "sd_mod",
        "ufshcd-core",
        "ufshcd-pci",
        "crc16",
        "mbcache",
        "jbd2",
        "ext4",
        "libcrc32c",
        "raid6_pq",
        "xor-neon",
        "xor",
        "btrfs",
        "overlay",
        "loop",
        "lz4_compress",
        "lz4hc_compress",
        "lz4",
        "zram",
        "uinput",
        "dm-mod",
    ):
        (module,) = modules.rglob(name + ".ko.xz")
        entries.append(
            CpioEntry(
                name + ".ko", stat.S_IFREG | 0o400, lzma.decompress(module.read_bytes())
            )
        )
        script.append(f"/busybox insmod /{name}.ko")
    script.extend(
        [
            "/busybox ip link set lo up",
            "/busybox umount /sys",
            "/busybox umount /proc",
            "/busybox umount -l /dev",
            "exec /init",
            "",
        ]
    )
    entries.append(
        CpioEntry("guest-start", stat.S_IFREG | 0o755, "\n".join(script).encode())
    )
    service = """[Unit]
DefaultDependencies=no
After=graphical.target home.mount
Requires=home.mount
FailureAction=poweroff
[Service]
Type=oneshot
StandardOutput=tty
TTYPath=/dev/console
ExecStart=/usr/bin/bash -eu /usr/lib/frico/check-storage
ExecStart=/usr/bin/systemctl --no-block reboot
"""
    check = (
        HERE.parent / "full/storage-fixture/usr/lib/frico/check-storage"
    ).read_bytes()
    pins = f"{DRIVER}  /usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so\n{BASALT}  /usr/lib/libbasalt.so"
    check += (
        f"\nsha256sum -c --status <<'EOF'\n{pins}\nEOF\necho FRICO_LAYER_OK\n".encode()
    )
    entries.extend(
        [
            CpioEntry(
                "private/etc/systemd/system/frico-check.service",
                stat.S_IFREG | 0o644,
                service.encode(),
            ),
            CpioEntry("private/usr/lib/frico", stat.S_IFDIR | 0o755),
            CpioEntry(
                "private/usr/lib/frico/check-storage", stat.S_IFREG | 0o644, check
            ),
        ]
    )
    return gzip.compress(encode_cpio_newc(entries), compresslevel=1, mtime=0)


def vm(kernel: Path, paths: list[Path], init: Path, phase: str) -> list[str]:
    args = [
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
        "7680" if phase else "768",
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
        "-device",
        "ufs,id=ufs0,addr=1,serial=FRICO-FIXTURE",
    ]
    for i, path in enumerate(paths):
        args.extend(
            [
                "-drive",
                f"if=none,id=d{i},file={path.name},format=raw",
                "-device",
                f"ufs-lu,bus=ufs0,drive=d{i},lun={i}",
            ]
        )
    cmd = "console=ttyAMA0 panic=-1 "
    if phase:
        cmd += f"rdinit=/guest-start rootfstype=tmpfs fstab=no systemd.gpt_auto=no loglevel=6 systemd.log_target=console systemd.show_status=yes systemd.log_color=no systemd.wants=frico-check.service frico.fixture={phase}"
    else:
        cmd += "rdinit=/init loglevel=5"
    return [*args, "-append", cmd]


def journal(work: Path, size: int) -> None:
    part = work / "detached.ext4"
    with (work / "lun0.raw").open("rb") as source, part.open("xb") as dest:
        clone(source.fileno(), dest.fileno(), size)
    require(part.stat().st_size == size, "short detached partition")
    header = subprocess.check_output(["dumpe2fs", "-h", part], text=True)
    require(
        bool(re.search(r"^Filesystem state:\s+clean$", header, re.MULTILINE))
        and "needs_recovery" not in header,
        "unclean journal",
    )
    subprocess.run(["e2fsck", "-fn", part], stdout=subprocess.DEVNULL, check=True)
    part.unlink()


def exercise(
    work: Path,
    media: Path,
    root: Path,
    kernel: Path,
    helper: Path,
    client: Path,
    *,
    state_spec_sha256: str | None = None,
) -> None:
    size = (media / "state.ext4").stat().st_size
    boot = (media / "boot.img").stat().st_size
    require(
        size in USERDATA and 0 < boot <= 96 * MIB, "expected fresh 16 or 106 GiB pair"
    )
    paths = disks(work, size)
    raw = inspected_plan(
        media, root, work / "geometry.txt", False, state_spec_sha256=state_spec_sha256
    )
    if (
        state_spec_sha256 is not None
        and b"FRICO_GUARDED_CHECK_V2" not in helper.read_bytes()
    ):
        raise ValueError("incompatible state verifier")
    handoff(work, media, kernel, helper, client, paths, raw)


def handoff(
    work: Path,
    media: Path,
    kernel: Path,
    helper: Path,
    client: Path,
    paths: list[Path],
    raw: bytes,
) -> None:
    size = (media / "state.ext4").stat().st_size
    boot = (media / "boot.img").stat().st_size
    guarded = raw.startswith(b"FRICOI02")
    before = guards(paths, size, boot)
    transfer(work, media, client)
    ramdisk = read_boot(paths[4], media)
    require(guards(paths, size, boot) == before, "loopback changed guards")
    init = work / "check.gz"
    init.write_bytes(archive(kernel, helper, raw))
    # Scale only the guest harness's scan budget at the same minimum rate.
    started = time.monotonic()
    check_guest(
        vm(kernel, paths, init, ""), work, "complete", timeout=900 * (size >> 30) // 16
    )
    print(f"Pre-mount verifier passed in {time.monotonic() - started:.1f}s", flush=True)
    require(
        guards(paths, size, boot) == before and read_boot(paths[4], media) == ramdisk,
        "verifier changed guards or boot",
    )
    init = work / "installed.gz"
    init.write_bytes(ramdisk + prelude(kernel))
    for phase, marker in [
        ("seed", b"FRICO_STATE_WRITTEN"),
        ("readback", b"FRICO_STATE_RESTORED"),
    ]:
        log = work / (phase + ".log")
        with log.open("xb") as out:
            subprocess.run(
                vm(kernel, paths, init, phase),
                cwd=work,
                stdin=subprocess.DEVNULL,
                stdout=out,
                stderr=subprocess.STDOUT,
                check=True,
                timeout=900,
            )
        if guarded:
            from state_spec import GUARD

            with paths[0].open("rb") as state:
                state.seek(MIB + size - len(GUARD))
                require(state.read(len(GUARD)) == GUARD, "changed state guard")
            require(
                b"FRICO_STATE_V2 guard verified" in log.read_bytes(),
                "missing guard admission",
            )
        journal(work, size - 4096 if guarded else size)
        require(
            guards(paths, size, boot) == before
            and read_boot(paths[4], media) == ramdisk,
            "guest changed guards or boot",
        )
        check_log(log.read_bytes(), phase, marker)
        print(
            phase,
            "persistence, layers, verity, reboot, detached journal and guards passed",
            flush=True,
        )


def check_log(data: bytes, phase: str, marker: bytes) -> None:
    for message in (marker, b"FRICO_LAYER_OK", b"persistent Frame root measured"):
        require(message in data, "missing " + message.decode())
    require(
        bool(re.search(rb"Reached target .*Graphical Interface", data)),
        "graphical target",
    )
    require(
        data.count(b"building first-boot verity tree") == int(phase == "seed"),
        "unexpected verity setup",
    )
    # The root loop can still be busy before systemd's shutdown pivot.
    require(
        data.rfind(b"Not all loop devices detached")
        < data.rfind(b"All loop devices detached.")
        < data.rfind(b"Restarting system"),
        "final loop release before reboot",
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-spec-sha256")
    for name in ("work", "media", "root", "kernel", "helper", "client"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    os.environ["LC_ALL"] = "C"
    with tempfile.TemporaryDirectory(dir=args.work) as tmp:
        exercise(
            Path(tmp).resolve(),
            args.media,
            args.root,
            args.kernel,
            args.helper,
            args.client,
            state_spec_sha256=args.state_spec_sha256,
        )


if __name__ == "__main__":
    main()
