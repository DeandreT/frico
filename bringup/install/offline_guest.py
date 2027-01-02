# SPDX-License-Identifier: MIT
"""Exercise generated guarded ext4 handoff in the six-LUN ARM64 guest."""

import argparse
import gzip
import lzma
import os
from pathlib import Path
import select
import stat
import struct
import subprocess
import tempfile
import time
import uuid

from frico_vm.initramfs import CpioEntry, encode_cpio_newc
from lun_guest import MIB, VERSION, machine
from state_spec import GUARD, StateSpec
from storage import verity_digest

PREFIX = 9 * MIB
END = MIB + PREFIX - len(GUARD)


def initramfs(
    kernel: Path,
    helper: Path,
    spec: StateSpec,
    *,
    sync_scan: bool = False,
    installer: bool = False,
) -> bytes:
    entries = [CpioEntry(name, stat.S_IFDIR | 0o755) for name in ("dev", "proc", "sys")]
    entries.append(CpioEntry("dev/console", stat.S_IFCHR | 0o600, b"", 5, 1))
    files = {
        "busybox": (kernel / "usr/bin/busybox").read_bytes(),
        "check": helper.read_bytes(),
        "state.plan": spec.encode(),
    }
    script = [
        "#!/busybox sh",
        "set -eu",
        "/busybox mount -t devtmpfs devtmpfs /dev",
        "/busybox mount -t proc proc /proc",
        "/busybox mount -t sysfs sysfs /sys",
    ]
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
    ):
        (module,) = (kernel / "usr/lib/modules" / VERSION).rglob(name + ".ko.xz")
        files[name + ".ko"] = lzma.decompress(module.read_bytes())
        options = " scan=sync" if sync_scan and name == "scsi_mod" else ""
        script.append(f"/busybox insmod /{name}.ko{options}")
    if installer:
        # Only load QEMU modules here. The real PID 1 owns its mounts.
        del files["state.plan"]
        script.extend(f"/busybox umount /{name}" for name in ("sys", "proc", "dev"))
    files["init"] = "\n".join([*script, "exec /check", ""]).encode()
    entries.extend(CpioEntry(k, stat.S_IFREG | 0o755, v) for k, v in files.items())
    return gzip.compress(encode_cpio_newc(entries), compresslevel=1, mtime=0)


def boot(work: Path, command: list[str], base: bytes, case: str) -> None:
    entry = CpioEntry("case", stat.S_IFREG | 0o400, case.encode())
    (work / "init.gz").write_bytes(base + gzip.compress(encode_cpio_newc([entry])))
    deadline = time.monotonic() + 90
    log = bytearray()
    with subprocess.Popen(
        command, cwd=work, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE
    ) as vm:
        try:
            assert vm.stdout
            while True:
                left = deadline - time.monotonic()
                if left <= 0 or not select.select([vm.stdout], [], [], left)[0]:
                    raise TimeoutError(log[-1024:])
                data = os.read(vm.stdout.fileno(), 4096)
                if not data:
                    break
                log.extend(data)
                if case == "interrupt" and b"OFFLINE_CUT" in log:
                    vm.kill()
                    vm.wait(timeout=10)
                    return
            if vm.wait(timeout=10) or f"OFFLINE_PASS {case}".encode() not in log:
                raise RuntimeError(log[-2048:])
        finally:
            if vm.poll() is None:
                vm.kill()


def candidate(content: Path, files: dict[str, bytes]) -> tuple[bytes, str]:
    # Populate the filesystem before the guest sees it. No transfer or staging.
    payload = b"test" * 2048
    sample = content.parent / "sample"
    sample.write_bytes(payload)
    digest = verity_digest(sample)
    files[f"frame-{digest}.btrfs"] = payload
    files[f"frame-{'11' * 32}.btrfs"] = b"x" * len(payload)
    (content / f"frame-{'33' * 32}.btrfs").symlink_to(f"frame-{digest}.btrfs")
    alias = content / f"frame-{'44' * 32}.btrfs"
    alias.write_bytes(payload)
    (content / "linked").hardlink_to(alias)
    files["work/keep"] = b"work"
    files["home/frico-recovery"] = b"home:generated"
    files["upper/var/lib/frico-recovery"] = b"var:generated"
    files["upper/etc/NetworkManager/system-connections/test.nmconnection"] = (
        b"[connection]\nid=test\n"
    )
    files["home/steamos/.local/share/pico4/paired-controllers"] = b"paired"
    steam = "home/steamos/.local/share/Steam"
    files[f"{steam}/user"] = b"initial"
    links = content / "home/steamos/.steam"
    links.mkdir(parents=True)
    for name, target in (("sdkarm64", "linuxarm64"), ("binarm64", "steamrtarm64")):
        (links / name).symlink_to(f"/{steam}/{target}")
        files[f"{steam}/{target}/marker"] = target.encode()
    os.mkfifo(links / "steam.pipe")
    (links / "steam.pipe").chmod(0o640)
    cache = content / steam / "config/htmlcache"
    cache.mkdir(parents=True)
    (cache / "SingletonSocket").symlink_to("/tmp/generated/SingletonSocket")
    (cache / "SingletonLock").symlink_to("generated-123")
    (cache / "SingletonCookie").symlink_to("12345")
    runtime = content / "home/steamos/.config/openxr/1/active_runtime.json"
    runtime.parent.mkdir(parents=True)
    runtime.symlink_to("/opt/steamvr/steamxr_linuxarm64.json")
    return struct.pack("<Q32s", len(payload), bytes.fromhex(digest)), digest


def exercise(
    work: Path,
    kernel: Path,
    helper: Path,
    *,
    generation: bool = False,
    admission: bool = False,
    receive: bool = False,
    maintenance: Path | None = None,
    inspect: Path | None = None,
) -> None:
    generation = generation or inspect is not None
    receive = receive or maintenance is not None
    content = work / "content"
    content.mkdir()
    files = {"frame.btrfs": bytes(range(256)) * 256}
    if receive:
        files["work/old"] = b"old"
        files["upper/var/lib/frico-recovery"] = b"var:generated"
        files["upper/etc/NetworkManager/system-connections/test.nmconnection"] = (
            b"id=test\n"
        )
    for name in ("home", "upper", "work"):
        (content / name).mkdir()
        if name != "work":
            files[name + "/keep"] = name.encode()
    plan, digest = candidate(content, files) if generation else (b"", "")
    for name, data in files.items():
        path = content / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        if generation or receive:
            path.chmod(0o600)
    identity = uuid.uuid4()
    spec = StateSpec(identity.hex, verity_digest(content / "frame.btrfs"), PREFIX)
    base = initramfs(
        kernel, helper, spec, sync_scan=admission or receive or inspect is not None
    )
    if inspect is not None:
        (content / f"frame-{digest}.btrfs").chmod(0o400)
        os.setxattr(content / "home/keep", "user.fixture", b"one\0two")
    if generation:
        # Keep the generated home traversable regardless of the host umask.
        for path in [content / "home", *(content / "home").rglob("*")]:
            if not path.is_symlink() and path.is_dir():
                path.chmod(0o755)
        entry = CpioEntry("candidate.plan", stat.S_IFREG | 0o400, plan)
        base += gzip.compress(encode_cpio_newc([entry]))
    image = work / "state.ext4"
    subprocess.run(
        [
            *(["unshare", "-Ur", "--"] if generation or receive else []),
            "mkfs.ext4",
            "-q",
            "-b",
            "4096",
            "-O",
            "verity,has_journal",
            "-U",
            str(identity),
            "-d",
            content,
            image,
            str(PREFIX // 4096 - 1),
        ],
        check=True,
    )
    command, expected = machine(
        work,
        kernel,
        work / "init.gz",
        source_only=False,
        case="offline",
        state=image.read_bytes() + GUARD,
    )
    disk = work / "lun0.raw"
    other = work / "lun1.raw"

    def run(case: str, *, readonly: bool = False) -> None:
        before = disk.read_bytes()
        boot(work, command, base, case)
        after = disk.read_bytes()
        if readonly and before != after:
            raise RuntimeError(f"{case}: changed refused disk")
        if before[:MIB] != after[:MIB] or before[END:] != after[END:]:
            raise RuntimeError(f"{case}: changed GPT, guard or tail")
        for path, data in expected.items():
            if path != disk and path.read_bytes() != data:
                raise RuntimeError(f"{case}: changed sibling LUN")
        print(case, "passed", flush=True)

    def compare(snapshot: Path) -> None:
        for name, data in files.items():
            actual = subprocess.check_output(
                ["debugfs", "-R", f"cat /{name}", snapshot]
            )
            if actual != data:
                raise RuntimeError(f"{snapshot.name}: /{name} mismatch")
        print(snapshot.name, "files match", flush=True)

    if inspect is not None:
        from frame_inspect_guest import exercise_inspection

        for phase in ("seed", "enable", "migrate"):
            run("generation-" + phase)
        exercise_inspection(
            work,
            command,
            initramfs(kernel, inspect, spec, sync_scan=True, installer=True),
            spec,
            digest,
        )
        return

    if generation:
        for phase in (
            "seed",
            "refuse",
            "enable",
            "migrate",
            "change",
            "conflict",
            "readback",
        ):
            run(
                "generation-" + phase,
                readonly=phase in ("refuse", "conflict", "readback"),
            )
        image.write_bytes(disk.read_bytes()[MIB:END])
        subprocess.run(["e2fsck", "-fn", image], check=True)
        files[f"state-{digest}/home/steamos/.local/share/Steam/user"] = b"changed"
        compare(image)
        return

    run("seed")
    if receive:
        from frame_receive_guest import exercise_receiver

        if maintenance is not None:
            from frame_init_guest import check_inputs

            base = initramfs(kernel, maintenance, spec, sync_scan=True, installer=True)
            raw = initramfs(
                kernel,
                maintenance.with_name("phoenix-install"),
                spec,
                sync_scan=True,
                installer=True,
            )
            check_inputs(work, command, spec, base, raw)
        exercise_receiver(
            work,
            command,
            base,
            spec,
            files,
            expected,
            installer_entry=maintenance is not None,
        )
        return
    if admission:
        from frame_admission_guest import exercise_target

        exercise_target(work, command, base, spec, boot)
        return
    with disk.open("r+b") as f:
        f.seek(END + 4095)
        f.write(b"X")
    run("guard", readonly=True)
    with disk.open("r+b") as f:
        f.seek(END + 4095)
        f.write(GUARD[-1:])
    original = expected[other].copy()
    expected[other][MIB + 1128 : MIB + 1144] = identity.bytes
    other.write_bytes(expected[other])
    run("duplicate", readonly=True)
    other.write_bytes(original)
    expected[other] = original
    run("reject", readonly=True)
    run("exercise")
    image.write_bytes(disk.read_bytes()[MIB:END])
    subprocess.run(["e2fsck", "-fn", image], check=True)
    files["probe"] = b"guest witness"

    compare(image)
    run("interrupt")
    interrupted = disk.read_bytes()[MIB:END]
    if not interrupted[1024 + 96] & 4:
        raise RuntimeError("missing ext4 recovery flag")
    dirty = work / "before-replay.ext4"
    dirty.write_bytes(interrupted)
    compare(dirty)
    run("dirty", readonly=True)

    # Only the replayed view must expose the new, synchronized directory entry.
    recovered = work / "after-replay.ext4"
    recovered.write_bytes(interrupted)
    subprocess.run(["e2fsck", "-p", "-E", "journal_only", recovered], check=True)
    subprocess.run(["e2fsck", "-fn", recovered], check=True)
    files["interrupted"] = b"guest witness"
    compare(recovered)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--generation", action="store_true")
    mode.add_argument("--admission", action="store_true")
    mode.add_argument("--receive", action="store_true")
    mode.add_argument("--inspect", type=Path, help="guest frame_inspect PID 1")
    mode.add_argument(
        "--maintenance",
        type=Path,
        help="guest phoenix-frame-receive beside guest phoenix-install",
    )
    for arg in ("kernel", "helper", "work"):
        parser.add_argument("--" + arg, type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=args.work.resolve()) as tmp:
        exercise(
            Path(tmp),
            args.kernel.resolve(),
            args.helper.resolve(),
            generation=args.generation,
            admission=args.admission,
            receive=args.receive,
            maintenance=args.maintenance,
            inspect=args.inspect,
        )
