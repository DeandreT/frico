# SPDX-License-Identifier: MIT
"""Interrupt a mounted installed guest; recover an exact detached copy once."""

import argparse
import gzip
import os
from pathlib import Path
import re
import select
import signal
import stat
import struct
import subprocess
import time
from uuid import UUID, uuid4

from frico_vm.initramfs import CpioEntry, encode_cpio_newc
import installed_guest as guest
from installed_guest import MIB, require
import installed_witness as witness
import provision
from state_spec import GUARD, parse

SIZE = 16 << 30
EXTENT = SIZE - len(GUARD)
HERE = Path(__file__).resolve().parent
SERVICE = """[Unit]
DefaultDependencies=no
After=graphical.target home.mount
Requires=home.mount
FailureAction=poweroff
[Service]
Type=oneshot
TimeoutStartSec=infinity
StandardOutput=tty
TTYPath=/dev/console
ExecStart=/usr/bin/sha256sum --check /usr/lib/frico/profile.sha256
ExecStart=/usr/bin/echo FRICO_LAYER_OK
ExecStart=/usr/bin/python3 -B /usr/lib/frico/mounted_witness.py {phase} {token}
ExecStart=/usr/bin/systemctl --no-block reboot
"""


def job(phase: str, token: str) -> bytes:
    files = {
        "etc/systemd/system/frico-mounted.service": SERVICE.format(
            phase=phase, token=token
        ).encode(),
        "usr/lib/frico/profile.sha256": (
            f"{guest.DRIVER}  /usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so\n"
            f"{guest.BASALT}  /usr/lib/libbasalt.so\n"
        ).encode(),
        "usr/lib/frico/mounted_witness.py": (
            HERE / "tests/mounted_witness.py"
        ).read_bytes(),
        "usr/lib/frico/state_refs.py": (
            HERE.parent / "full/release-fixture/usr/lib/frico/state_refs.py"
        ).read_bytes(),
    }
    entries = [
        CpioEntry("private/" + name, stat.S_IFREG | 0o644, data)
        for name, data in files.items()
    ]
    return gzip.compress(encode_cpio_newc(entries), mtime=0)


def committed(dump: str, start: int, sequence: int) -> None:
    """debugfs logdump follows the live journal from s_start (no -O)."""
    require(start != 0, "empty journal")
    lines = dump.splitlines()
    require(
        f"Journal starts at block {start}, transaction {sequence}" in lines,
        "journal head",
    )
    descriptor = data = False
    for line in lines:
        if line.startswith("Found expected sequence "):
            prefix = f"Found expected sequence {sequence}, type "
            require(line.startswith(prefix), "different journal sequence")
            if line.startswith(prefix + "1 (descriptor block)"):
                descriptor = True
            if line.startswith(prefix + "2 (commit block)"):
                require(descriptor and data, "empty transaction")
                return
        if descriptor and line.strip().startswith("FS block "):
            data = True
    raise RuntimeError("missing live journal commit")


def detached(disk: Path, identity: UUID, dirty: bool) -> None:
    part = disk.parent / "detached.ext4"
    with disk.open("rb") as source, part.open("xb") as dest:
        guest.clone(source.fileno(), dest.fileno(), EXTENT)
        source.seek(MIB + 1024)
        sb = source.read(1024)
    require(part.stat().st_size == EXTENT and sb[104:120] == identity.bytes, "volume")
    block = witness.journal_block(disk)
    header = subprocess.check_output(["dumpe2fs", "-h", part], text=True)
    if dirty:
        sequence, start, error = struct.unpack_from(">IIi", block, 24)
        require(
            not error
            and start > 0
            and witness.source_journal_errors(sb, block, identity)
            == ["source-journal-start"]
            and struct.unpack_from("<I", sb, 96)[0] & 4 != 0
            and "needs_recovery" in header,
            "expected recovery-required state",
        )
        dump = subprocess.check_output(["debugfs", "-R", "logdump -a", part], text=True)
        committed(dump, start, sequence)
        print("live journal descriptor, data and commit", sequence, flush=True)
    else:
        result = subprocess.run(
            ["e2fsck", "-fn", part], check=False, stdout=subprocess.DEVNULL
        )
        errors = witness.source_journal_errors(sb, block, identity)
        errors += witness.journal_errors(header, identity, result.returncode)
        require(not errors, f"final filesystem: {errors}")
    part.unlink()


def console(cmd: list[str], work: Path, marker: bytes, seed: bool) -> bytes:
    data = bytearray()
    deadline = time.monotonic() + 2400
    with (
        (work / "console").open("xb") as log,
        subprocess.Popen(
            cmd,
            cwd=work,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        ) as proc,
    ):
        try:
            assert proc.stdout
            while True:
                left = max(0, deadline - time.monotonic())
                require(
                    left > 0 and bool(select.select([proc.stdout], [], [], left)[0]),
                    "guest timeout",
                )
                chunk = os.read(proc.stdout.fileno(), 65536)
                if not chunk:
                    break
                data.extend(chunk)
                log.write(chunk)
                if seed and re.search(
                    rb"FRICO_MOUNTED seed [0-9a-f-]{36} " + marker,
                    data[-len(chunk) - 200 :],
                ):
                    proc.kill()
                    break
            status = proc.wait(timeout=10)
            require(status == (-signal.SIGKILL if seed else 0), f"guest exit {status}")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    return bytes(data)


def verdict(log: bytes, phase: str, token: str, identity: UUID) -> UUID:
    seed = phase == "seed"
    ids = re.findall(
        rb"FRICO_MOUNTED " + phase.encode() + rb" ([0-9a-f-]{36}) " + token.encode(),
        log,
    )
    require(len(ids) == 1, "mounted checkpoint")
    guard = log.find(b"FRICO_STATE_V2 guard verified")
    mount = re.search(
        rb"EXT4-fs \((sd[a-z]1)\): mounted filesystem "
        + str(identity).encode()
        + rb" r/w",
        log,
    )
    measure = log.find(b"persistent Frame root measured")
    target = re.search(rb"Reached target .*Graphical Interface", log)
    require(
        mount is not None
        and target is not None
        and 0
        <= guard
        < mount.start()
        < measure
        < target.start()
        < log.index(b"FRICO_MOUNTED")
        and log.count(b"building first-boot verity tree") == int(seed)
        and b"FRICO_LAYER_OK" in log
        and b"Kernel panic" not in log
        and b"I/O error" not in log,
        "installed startup",
    )
    assert mount
    replay = log.find(b"EXT4-fs (" + mount[1] + b"): recovery complete")
    if seed:
        require(
            replay < 0
            and b"Restarting system" not in log
            and b"unmounting filesystem" not in log,
            "unexpected seed recovery or reboot",
        )
    else:
        require(guard < replay < mount.start(), "missing selected ext4 replay")
        require(b"FRICO_USER_SERVICE_OK" in log, "missing user service")
        require(
            log.index(b"FRICO_MOUNTED")
            < log.find(
                b"EXT4-fs ("
                + mount[1]
                + b"): unmounting filesystem "
                + str(identity).encode()
            )
            < log.rfind(b"Restarting system"),
            "selected filesystem teardown",
        )
        guest.check_log(log, phase, b"FRICO_MOUNTED readback")
    return UUID(ids[0].decode())


def exercise(work: Path, media: Path, root: Path, kernel: Path, pin: str) -> None:
    work.mkdir(mode=0o700)
    seed = work / "seed"
    seed.mkdir()
    paths = guest.disks(seed, SIZE)
    checked = provision.inspect(
        media, root, provision.layout(seed / "geometry.txt", None), 0
    )
    state = parse((media / "state.spec").read_bytes())
    require(state.prefix == SIZE and checked.get("state_spec_sha256") == pin, "pair")
    identity = UUID(state.identity)
    boot = (media / "boot.img").stat().st_size
    before = guest.guards(paths, SIZE, boot)
    for index, name in [(0, "state.ext4"), (4, "boot.img")]:
        image = media / name
        with paths[index].open("r+b") as out, image.open("rb") as source:
            out.seek(MIB)
            while chunk := source.read(4 * MIB):
                out.write(chunk)
        subprocess.run(
            [
                "cmp",
                "-n",
                str(image.stat().st_size),
                paths[index],
                image,
                str(MIB),
                "0",
            ],
            check=True,
        )
    ram = guest.read_boot(paths[4], media) + guest.prelude(kernel)
    token = uuid4().hex
    ids = set()
    for phase in ("seed", "readback"):
        first = phase == "seed"
        folder = work / phase
        if not first:
            folder.mkdir()
            for path in paths:
                dest = folder / path.name
                subprocess.run(["cp", "--reflink=always", path, dest], check=True)
                subprocess.run(["cmp", path, dest], check=True)
            paths = [folder / p.name for p in paths]
        init = folder / "guest.gz"
        init.write_bytes(ram + job(phase, token))
        cmd = guest.vm(kernel, paths, init, phase)
        cmd[-1] = (
            cmd[-1]
            .replace("frico-check.service", "frico-mounted.service")
            .replace("loglevel=6", "loglevel=7")
        )
        log = console(cmd, folder, token.encode(), first)
        require(guest.guards(paths, SIZE, boot) == before, "peripheral bytes")
        guest.read_boot(paths[4], media)
        with paths[0].open("rb") as disk:
            disk.seek(MIB + EXTENT)
            require(disk.read(len(GUARD)) == GUARD, "guard changed")
        detached(paths[0], identity, first)
        ids.add(verdict(log, phase, token, identity))
        print(phase, "console, detached state and media boundaries passed", flush=True)
    require(len(ids) == 2, "repeated boot ID")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("work", "media", "root", "kernel"):
        parser.add_argument("--" + arg, type=Path, required=True)
    parser.add_argument("--state-spec-sha256", required=True)
    args = parser.parse_args()
    os.environ["LC_ALL"] = "C"
    exercise(
        args.work.absolute(),
        args.media,
        args.root,
        args.kernel.absolute(),
        args.state_spec_sha256,
    )
