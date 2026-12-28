# SPDX-License-Identifier: MIT
"""Run the optional six-LUN PCI UFS check using only fresh regular files."""

import argparse
import gzip
import lzma
import os
from pathlib import Path
import select
import stat
import subprocess
import tempfile
import time

from frico_vm.initramfs import CpioEntry, encode_cpio_newc

VERSION = "6.12.117+deb13-arm64"
MIB = 1 << 20
ROLES = ("userdata", "recovery", "dtbo", "vbmeta", "boot", "bootbak")
READINGS = {
    "safe": ("battery", "temp", b"590"),
    "blocked": ("late", "temp", b"591"),
    "hot-return": ("final", "temp", b"591"),
    "empty-return": ("final", "capacity", b"0"),
}


def archive(
    kernel: Path,
    helper: Path,
    plan: bytes | None = None,
    case: str | None = None,
    *,
    preservation: bytes | None = None,
) -> bytes:
    modules = kernel / "usr/lib/modules" / VERSION
    entries = [CpioEntry(p, stat.S_IFDIR | 0o755) for p in ("sys", "dev", "proc")]
    entries.append(CpioEntry("dev/console", stat.S_IFCHR | 0o600, b"", 5, 1))
    files = {
        "busybox": (kernel / "usr/bin/busybox").read_bytes(),
        "check": helper.read_bytes(),
    }
    if plan is not None:
        files["state.plan"] = plan
        files["state.ticket"] = b"T" * 16
        if case is not None and case in READINGS:
            directory, field, value = READINGS[case]
            entries.append(CpioEntry(directory, stat.S_IFDIR | 0o755))
            entries.append(
                CpioEntry(f"{directory}/{field}", stat.S_IFREG | 0o444, value)
            )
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
    if preservation is not None:
        entries.append(CpioEntry("battery", stat.S_IFDIR | 0o755))
        files.update(
            {"recipient.der": preservation, "battery/temp": b"590", "hot": b"591"}
        )
        script.extend(["exec /check", ""])
    else:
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


def check_guest(
    command: list[str], work: Path, case: str, *, timeout: int = 90
) -> None:
    from state_check import observe

    deadline = time.monotonic() + timeout
    with subprocess.Popen(
        command, cwd=work, stdin=subprocess.PIPE, stdout=subprocess.PIPE
    ) as guest:
        try:
            assert guest.stdout and guest.stdin
            reader = guest.stdout.fileno()
            log = bytearray()
            while not log.endswith(b"CHECK_READY\n"):
                left = deadline - time.monotonic()
                if left <= 0 or not select.select([reader], [], [], left)[0]:
                    raise TimeoutError("guest verifier did not start")
                chunk = os.read(reader, 4096)
                if not chunk:
                    raise RuntimeError(log[-512:].decode(errors="replace"))
                log.extend(chunk)
            if case == "blocked":
                # Hold the greeting open past a poll, before the tty timeout.
                guest.wait(timeout=min(15, deadline - time.monotonic()))
            else:
                seen: list[bool] = []
                result = observe(
                    reader,
                    guest.stdin.fileno(),
                    b"T" * 16,
                    True,
                    seen.append,
                    min(10, deadline - time.monotonic()),
                )
                success = case == "complete" or case in READINGS
                if seen != [success] or result != success:
                    raise RuntimeError("wrong guest verdict")
            os.set_blocking(reader, True)
            out, _ = guest.communicate(timeout=deadline - time.monotonic())
            emergency = case in READINGS and case != "safe"
            if (
                guest.returncode
                or (b"CHECK_EMERGENCY" in out) != emergency
                or (b"MULTILUN_PASS" in out) == emergency
                or b"MULTILUN_FAIL" in out
            ):
                raise RuntimeError("wrong emergency shutdown or return request")
        finally:
            if guest.poll() is None:
                guest.kill()


def machine(
    work: Path,
    kernel: Path,
    init: Path,
    *,
    source_only: bool,
    case: str | None = None,
    state: bytes | bytearray = b"",
) -> tuple[list[str], dict[Path, bytearray]]:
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
        "ufs,id=ufs0,addr=1,serial=FRICO-FIXTURE",
    ]
    expected = {}
    for lun, role in enumerate(ROLES):
        disk = work / f"lun{lun}.raw"
        length = 10 if case is not None and lun == 0 else 2
        with disk.open("xb") as f:
            f.truncate((length + 2) * MIB)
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
            input=f"label: gpt\nstart=256,size={length * 256},name={role}\n",
            text=True,
            check=True,
            stdout=subprocess.DEVNULL,
        )
        with disk.open("r+b") as f:
            f.seek(MIB)
            f.write(bytes([lun + 1]) * (length * MIB))
            if source_only:
                f.seek(2 * MIB)
                f.write(bytes([lun + 17]) * MIB)
            if case is not None and lun == 0:
                f.seek(MIB)
                f.write(state)
        image = bytearray(disk.read_bytes())
        if role == "userdata" and case is None and not source_only:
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
    return command, expected


def exercise(
    work: Path,
    kernel: Path,
    helper: Path,
    case: str | None = None,
    *,
    source_only: bool = False,
) -> None:
    init = work / "init.gz"
    raw = None
    state = bytearray()
    if case is not None:
        from installer import plan

        # Same ext4 identity in every case. Only a full prefix check can
        # distinguish the interrupted transfer and the two corruptions.
        state = bytearray(b"A" * (4 * MIB) + bytes(4 * MIB) + b"B" * 4096)
        state[1080:1082] = b"\x53\xef"
        state[1128:1144] = b"U" * 16
        source = work / "state.ext4"
        source.write_bytes(state)
        rows = "".join(
            f"sd{chr(97 + i)} 1 2048 {20480 if i == 0 else 4096} {'other' if role == 'bootbak' else role}\n"
            for i, role in enumerate(ROLES)
        )
        raw = plan(source, False, rows.encode(), b"U" * 16)
        if case == "partial":
            state[2 * MIB :] = b"P" * (len(state) - 2 * MIB)
        elif case == "zero":
            state[5 * MIB] = 1
        elif case == "data":
            state[-1] ^= 1
    init.write_bytes(archive(kernel, helper, raw, case))
    command, expected = machine(
        work, kernel, init, source_only=source_only, case=case, state=state
    )
    if case is not None:
        check_guest(command, work, case)
        for disk, image in expected.items():
            if disk.read_bytes() != image:
                raise RuntimeError("verifier changed backing file")
        print(f"{case}: expected verdict and unchanged disks")
        return
    result = subprocess.run(
        command,
        check=False,
        cwd=work,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=90,
    )
    for disk, image in expected.items():
        if disk.read_bytes() != image:
            raise RuntimeError(f"unexpected change to {disk.name}")
    if (
        result.returncode
        or b"MULTILUN_PASS" not in result.stdout
        or (source_only and b"PCI UFS: userdata lifetime passed" not in result.stdout)
    ):
        raise RuntimeError(result.stdout[-2400:].decode(errors="replace"))
    for line in result.stdout.splitlines():
        if line.startswith(b"PCI UFS:"):
            print(line.decode())
    print("Verified all six backing files including GPT, guards and unchanged bootbak")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--source-only", action="store_true", help="use the source_guest helper"
    )
    mode.add_argument(
        "--state-battery", action="store_true", help="check verifier emergency poweroff"
    )
    mode.add_argument(
        "--state-check",
        action="store_true",
        help="use the guest-fixture state_check helper",
    )
    for name in ("kernel", "helper", "work"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    cases: list[str | None] = (
        ["complete", "partial", "zero", "data"] if args.state_check else [None]
    )
    if args.state_battery:
        cases = ["complete", *READINGS]
    for case in cases:
        with tempfile.TemporaryDirectory(dir=args.work) as tmp:
            exercise(
                Path(tmp).resolve(),
                args.kernel.resolve(),
                args.helper.resolve(),
                case,
                source_only=args.source_only,
            )


if __name__ == "__main__":
    main()
