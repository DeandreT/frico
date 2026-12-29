# SPDX-License-Identifier: MIT
"""One private six-disk QEMU series. Never accept a disk or backup path."""

import argparse
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, chdir
import gzip
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import tempfile
import threading
from unittest.mock import patch
import uuid

import final_boot
from frico_vm.initramfs import CpioEntry, encode_cpio_newc
from installed_guest import require, vm
import installer
from installer import sha
from lun_guest import MIB, archive
import measure
import preservation_guest
import preserve
from provision import file_hash
import receive
import return_reader_guest as reader
import same_disk_guest as disk
from same_disk_guest import (
    CUT,
    DATA,
    DRIVES,
    END,
    FRAME,
    GEOMETRY,
    IMAGES,
    NAMES,
    SIZE,
    digest,
    load,
    part,
    save,
)
from state_spec import GUARD
import whole_return

TOTAL = SIZE + 69_017_600
LINKS = bytes(range(6))
BASELINE = Path("measurement.bin")
CASES = ("success", "cut", "tail", "data-loss", "boot-loss", "battery")
WRITABLE = {
    "paired-data": 0,
    "paired-boot": 4,
    "stock": 0,
    "stage": 0,
    "boot": 4,
    "use": 0,
    "data": 0,
    "cut": 0,
    "data-loss": 0,
    "final": 4,
    "boot-loss": 4,
    "refuse": 4,
}


def observation(data: bytes) -> bytes:
    require(len(data) == TOTAL, "measurement length")
    sb = data[1024:2048]
    layout = sb[56:58] + sb[104:120] + sb[24:28] + sb[4:8] + sb[336:340]
    return b"".join(
        map(
            sha,
            (
                data,
                layout,
                sb,
                data[:SIZE],
                data[:CUT],
                data[CUT:END],
                data[END:SIZE],
                data[SIZE:],
            ),
        )
    )


def verify_used(data: bytes, report: bytes, request: bytes) -> None:
    header = measure.HEADER.pack(
        b"MSR1", sha(request), sha(GEOMETRY.read_bytes()), LINKS, TOTAL
    )
    staged = Path("state.ext4").read_bytes()
    require(
        len(request) == 224
        and report == header + observation(data)
        and data[:CUT] != staged[:CUT]
        and data[CUT:END] != staged[CUT:END]
        and data[END:SIZE] == GUARD
        and data[SIZE:] == DATA.read_bytes()[SIZE:]
        and part(4) == reader.paired(),
        "independent MSR1 comparison",
    )


def evidence() -> final_boot.Evidence:
    pins = load("capture")
    install = load("install")
    return final_boot.Evidence(
        pins["geometry"],
        pins["installed"],
        pins["manifest"],
        install["spec"],
        install["final"],
        LINKS,
    )


def request_for(p: final_boot.Evidence) -> bytes:
    args = argparse.Namespace(
        images=IMAGES.resolve(),
        media=Path.cwd(),
        frame=FRAME,
        geometry_sha256=p.geometry,
        installed_sha256=p.installed,
        manifest_sha256=p.manifest,
        spec_sha256=p.spec,
        final_sha256=p.final,
        cut=CUT,
    )
    geometry, expected, _ = measure.reference(args)
    require(geometry == GEOMETRY.read_bytes(), "reference geometry")
    return os.urandom(16) + expected


def command_for(
    kernel: Path, init: Path, phase: str, stack: ExitStack
) -> tuple[list[str], list[int]]:
    command = vm(kernel, DRIVES, init, "")
    fds = []
    for i, path in enumerate(DRIVES):
        writable = i == WRITABLE.get(phase)
        if writable:
            path.chmod(0o600)
            stack.callback(path.chmod, 0o400)
        fd = os.open(path, os.O_NOFOLLOW | (os.O_RDWR if writable else os.O_RDONLY))
        stack.callback(os.close, fd)
        m = os.fstat(fd)
        require(
            stat.S_ISREG(m.st_mode)
            and m.st_nlink == 1
            and m.st_uid == os.getuid()
            and not m.st_mode & 0o077
            and os.path.samestat(m, path.lstat())
            and load("initial")["disks"] == digest(str(disk.protected()).encode()),
            "private disk identity",
        )
        fds.append(fd)
        idx = command.index(f"if=none,id=d{i},file={path.name},format=raw")
        command[idx] = f"if=none,id=d{i},file=/proc/self/fd/{fd},format=raw" + (
            "" if writable else ",readonly=on"
        )
    command[-1] = command[-1].replace("loglevel=5", "loglevel=7")
    command[command.index("-serial") + 1] = "file:console"
    return command, fds


def boot(
    kernel: Path,
    helper: Path,
    phase: str,
    files: dict[str, bytes],
    ids: set[uuid.UUID],
    exchange: Callable[[socket.socket], None] | None = None,
    public: bytes = b"",
    *,
    full: bool = False,
) -> str:
    disk.stable()
    before = [file_hash(p) for p in DRIVES]
    init = Path("return.gz")
    files.update(
        {"phase": phase.encode(), "witness": bytes.fromhex(load("target")["other"])}
    )
    entries = [
        CpioEntry(name, stat.S_IFREG | 0o400, value) for name, value in files.items()
    ]
    with init.open("xb") as out:
        out.write(archive(kernel, helper, preservation=public))
        out.write(gzip.compress(encode_cpio_newc(entries), mtime=0))
    console = Path("console")
    require(not console.exists(), "stale console")
    disconnected = False
    with ExitStack() as stack:
        command, fds = command_for(kernel, init, phase, stack)
        fan, uart = socket.socketpair()
        stack.enter_context(fan)
        stack.enter_context(uart)
        server = stack.enter_context(socket.socket(socket.AF_UNIX))
        server.bind("port")
        server.listen(1)
        server.settimeout(30)
        command.extend(
            [
                "-chardev",
                "socket,id=wire,path=port",
                "-device",
                "virtio-serial-pci",
                "-device",
                "virtserialport,nr=1,chardev=wire,name=preservation",
                "-chardev",
                f"socket,id=fan,fd={uart.fileno()}",
                "-device",
                "pci-serial,chardev=fan",
            ]
        )
        with (
            ThreadPoolExecutor(max_workers=1) as pool,
            subprocess.Popen(
                command, stdin=subprocess.DEVNULL, pass_fds=(*fds, uart.fileno())
            ) as guest,
        ):
            uart.close()
            windows = (
                {"stage": 2, "data": 6, "cold": 2, "final": 2}.get(phase, 1)
                if full
                else 1
            )
            limit = windows * 7200 + 150
            timer = threading.Timer(limit, guest.kill)
            timer.start()
            try:
                cooling = pool.submit(
                    preservation_guest.fan_peer, fan, threading.Event(), "success"
                )
                peer, _ = server.accept()
                with peer:
                    if exchange is not None:
                        peer.setblocking(False)
                        require(
                            installer.read(peer.fileno(), 6, 60) == b"READY\n",
                            "guest readiness",
                        )
                        try:
                            exchange(peer)
                        except (BrokenPipeError, ConnectionResetError, EOFError):
                            disconnected = True
                    exit_limit = limit if full and phase == "cold" else 180
                    require(guest.wait(timeout=exit_limit) == 0, "guest exit")
                frames = cooling.result()
                require(
                    [v[:2] for v in frames[:2]] == [(14, 30), (16, 0)], "fan frames"
                )
            finally:
                timer.cancel()
                if guest.poll() is None:
                    guest.kill()
                guest.wait()
    disk.stable()
    require(
        all(
            file_hash(p) == before[i]
            for i, p in enumerate(DRIVES)
            if i != WRITABLE.get(phase)
        ),
        "protected disk changed",
    )
    log = console.read_text(errors="replace")
    require(
        "RETURN fan ready" in log
        and "Power down" in log
        and "RETURN failed" not in log
        and ("RETURN battery emergency" in log) == (phase == "battery")
        and ("RETURN completed " + phase in log) == (phase != "battery"),
        log[-1600:],
    )
    require(
        disconnected
        == (
            phase
            in ("cut", "data-loss", "boot-loss", "refuse", "battery", "paired-refuse")
        ),
        "host result",
    )
    (identity,) = re.findall(r"^RETURN boot ([a-f0-9-]+)$", log, re.MULTILINE)
    new = uuid.UUID(identity)
    require(new not in ids, "repeated boot")
    ids.add(new)
    (placement,) = re.findall(r"^RETURN raw (.+)$", log, re.MULTILINE)
    print(
        phase,
        new,
        placement,
        "disconnected" if disconnected else "completed",
        flush=True,
    )
    for path in (init, console, Path("port")):
        path.unlink()
    return log


def series(kernel: Path, helper: Path, case: str) -> None:
    ids: set[uuid.UUID] = set()
    disk.create()
    original = DATA.read_bytes()
    stock = (IMAGES / "boot.img").read_bytes()
    for phase in ("stage", "boot"):
        image, files = disk.inputs(phase, kernel)
        raw = files["wire.plan"]
        boot(
            kernel,
            helper,
            phase,
            files,
            ids,
            lambda peer, image=image, raw=raw, files=files, phase=phase: installer.feed(
                peer.fileno(),
                image,
                raw,
                files["key"],
                phase == "boot",
                state_spec_sha256=load("initial")["spec"],
            ),
        )
        require(
            part(0) == Path("state.ext4").read_bytes() + original[SIZE:],
            "installed state",
        )
        if phase == "boot":
            require(part(4) == reader.paired(), "padded boot")
            save("install", {"spec": load("initial")["spec"], "final": digest(raw)})
            disk.retain()
    _, files = disk.inputs("use", kernel)
    require(
        "RETURN unmounted" in boot(kernel, helper, "use", files, ids), "mounted use"
    )
    pins = evidence()
    request = request_for(pins)
    recipient = Path("recipient").resolve()
    recipient.mkdir(mode=0o700)
    receive.prepare(recipient)
    public = (recipient / "overlay/usr/lib/frico/ufs-recipient.der").read_bytes()
    reports = []

    def observe(peer: socket.socket) -> None:
        reports.append(
            measure.exchange(peer.fileno(), recipient, request, GEOMETRY.read_bytes())
        )

    boot(kernel, helper, "measure", {"measure.plan": request}, ids, observe, public)
    (report,) = reports
    used = part(0)
    verify_used(used, report, request)
    BASELINE.write_bytes(request + report)
    baseline = sha(request + report)
    disk.retain()
    op = whole_return.Operation(
        pins.geometry,
        pins.installed,
        pins.manifest,
        pins.spec,
        pins.final,
        baseline.hex(),
        LINKS,
        CUT,
    )
    prepared = whole_return.prepare(
        IMAGES.resolve(), reader.SAVED, Path.cwd(), FRAME, BASELINE, op
    )
    require(
        prepared.wire[-32:] == sha(original[-1_908_736:])
        and prepared.wire[installer.HEADER.size + 32 : installer.HEADER.size + 64]
        == bytes(32),
        "return chunks",
    )
    key = os.urandom(32)
    phase = case if case in ("cut", "data-loss", "battery") else "data"

    def transfer(peer: socket.socket) -> None:
        if phase == "battery":
            installer.read(peer.fileno(), 1, 15)
        else:
            prepared.send(peer, key)

    boot(
        kernel,
        helper,
        phase,
        {
            "key": key,
            "table": prepared.wire,
            "table.pin": sha(prepared.wire),
            "context": prepared.context,
            "context.pin": sha(prepared.context),
            "baseline": prepared.measurement,
            "baseline.pin": baseline,
            "original": prepared.original,
        },
        ids,
        transfer,
    )
    expected = original
    if case == "cut":
        expected = original[:CUT] + used[CUT:END] + b"X" * 4096 + original[SIZE:]
    if case == "battery":
        expected = used
    require(part(0) == expected and part(4) == reader.paired(), "detached first return")
    if case == "tail":
        disk.stable()
        DRIVES[0].chmod(0o600)
        with DRIVES[0].open("r+b") as out:
            out.seek(MIB + TOTAL - 1)
            out.write(b"?")
            os.fsync(out.fileno())
        DRIVES[0].chmod(0o400)
        expected = original[:-1] + b"?"

    def final_inputs() -> final_boot.Prepared:
        result = final_boot.prepare(
            IMAGES.resolve(), reader.SAVED, Path.cwd(), FRAME, pins
        )
        require(
            result.operation.endswith(request[192:] + prepared.context),
            "same guarded pair",
        )
        return result

    approved = sha(final_inputs().operation)

    def cold(state: str) -> None:
        raw = final_inputs().operation
        log = boot(
            kernel, helper, "cold", {"operation": raw, "approved": approved}, ids
        )
        observed = dict(
            re.findall(r"^RETURN hash (\w+) ([a-f0-9]{64})$", log, re.MULTILINE)
        )
        require(
            f"RETURN cold {state}" in log
            and part(0) == expected
            and observed == {name: digest(part(i)) for i, name in enumerate(NAMES)},
            "cold reads",
        )

    refused = case in ("cut", "tail")
    cold("Different" if refused or case == "battery" else "Paired")
    if case in ("battery", "data-loss"):
        return
    final = final_inputs()
    fresh = os.urandom(32)
    require(fresh != key, "reused key")
    phase = "refuse" if refused else "boot-loss" if case == "boot-loss" else "final"
    receipts = []

    def commit(peer: socket.socket) -> None:
        receipts.append(final.transfer(peer, fresh))

    boot(
        kernel,
        helper,
        phase,
        {"operation": final.operation, "approved": approved, "key": fresh},
        ids,
        commit,
    )
    require(receipts == ([approved] if phase == "final" else []), "final receipt")
    require(part(4) == (reader.paired() if refused else stock), "detached boot")
    cold("Different" if refused else "Original")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--helper", type=Path, required=True)
    parser.add_argument("--case", choices=CASES, required=True)
    args = parser.parse_args()
    kernel = args.kernel.resolve(strict=True)
    helper = args.helper.resolve(strict=True)
    require(helper.is_file() and kernel.is_dir(), "guest build inputs")
    os.umask(0o077)
    with (
        tempfile.TemporaryDirectory() as root,
        chdir(root),
        patch.object(reader, "TOTAL", TOTAL),
        patch.object(disk, "TOTAL", TOTAL),
        patch.object(preserve, "CAPACITY", TOTAL),
    ):
        series(kernel, helper, args.case)


if __name__ == "__main__":
    main()
