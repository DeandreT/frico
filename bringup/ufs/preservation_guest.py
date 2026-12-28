# SPDX-License-Identifier: MIT
"""Only fresh synthetic PCI UFS images and one disposable recipient per guest."""

import argparse
from collections.abc import Generator
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import hashlib
from io import BufferedReader
from itertools import pairwise
import json
import os
from pathlib import Path
import re
import select
import socket
import subprocess
import tempfile
import threading
import time
from typing import IO
from unittest.mock import patch

import backup_receive
from continuity import Receipt
import generated_observation as observation

# The launcher adds bringup/install to PYTHONPATH for this fixture only.
import lun_guest  # ty: ignore[import-not-found]
import preservation_transport as transport
import preserve
import receive

MIB = 1 << 20
WINDOW = 65536
PAYLOAD = b"\x01" * MIB + b"\x11" * MIB
ROLES = ("userdata", "recovery", "dtbo", "vbmeta", "boot", "other")
THERMAL = ("capture-boost", "capture-battery", "capture-stall")
BOOST = b"PRESERVE late zone acknowledged 100"


def geometry(order: str) -> bytes:
    if sorted(order) != list("012345"):
        raise ValueError("invalid SCSI permutation")
    return "".join(
        f"sd{letter} 1 2048 4096 {ROLES[int(lun)]}\n"
        for letter, lun in zip("abcdef", order, strict=True)
    ).encode()


def startup(console: IO[bytes], log: bytearray) -> bytes:
    # Only the letter assignment comes from PL011, never the record stream.
    end = time.monotonic() + 45
    while len(log) < 256 * 1024:
        if not select.select([console], [], [], max(0, end - time.monotonic()))[0]:
            break
        part = os.read(console.fileno(), 4096)
        if not part:
            break
        log.extend(part)
        match = re.search(rb"PRESERVE luns ([0-5]{6})\r?\n", log)
        if match:
            return geometry(match[1].decode())
    raise RuntimeError("missing SCSI assignment")


# Magic + wrapped key + length and authentication tag on every record.
RECORDS = (len(geometry("012345")), 8, MIB, MIB, 32, 8)
FULL = len(b"FRICO_UFS_V1\n") + 384 + sum(n + 4 + 16 for n in RECORDS)


def full_size(case: str) -> int:
    if case.startswith("capture-"):
        return FULL + 226 + 20
    return FULL + (observation.SIZE + 20 if case.startswith("observe-") else 0)


def check(ok: bool, what: str) -> None:
    if not ok:
        raise RuntimeError(what)


def stimulus(guest: subprocess.Popen[bytes], data: bytes) -> None:
    # Synthetic supply stimulus over the console, never a preservation ACK.
    assert guest.stdin
    guest.stdin.write(data)
    guest.stdin.flush()


def fan_peer(
    fan: socket.socket, retry: threading.Event, case: str
) -> list[tuple[int, int, float]]:
    frames = []
    boosted = False
    fan.settimeout(50)
    while True:
        raw = fan.recv(6)
        if not raw:
            return frames
        while len(raw) < 6:
            part = fan.recv(6 - len(raw))
            check(bool(part), "short UART frame")
            raw += part
        start, cmd, a, value, b, xor = raw
        check((start, a, b, xor) == (160, 0, 0, 160 ^ cmd ^ value), "fan frame")
        frames.append((cmd, value, time.monotonic()))
        if (cmd, value) == (14, 30):
            fan.sendall(b"\x79")
        elif (cmd, value) == (16, 0):
            if boosted and case == "capture-stall":
                fan.sendall(bytes([121, 0, 0, 121]))
            else:
                fan.sendall(bytes([121, 13, 9, 121 ^ 13 ^ 9]))
        elif (cmd, value) == (14, 100):
            boosted = True
            fan.sendall(
                b"\x79" if case in ("capture-boost", "capture-stall") else b"\xf1"
            )
        else:
            check(
                (cmd, value) == (5, 63) and frames[-2][:2] in ((14, 100), (5, 63)),
                "unexpected wake",
            )
            fan.sendall(b"\xf1")
            if frames[-2][:2] == (5, 63):
                retry.set()


def relay(
    wire: socket.socket,
    peer: socket.socket,
    guest: subprocess.Popen[bytes],
    case: str,
    retry: threading.Event,
    waits: list[float],
    diagnostics: bytearray,
) -> tuple[int, int]:
    """Forward fragments, checking the byte boundary of each reverse credit."""
    delivered = credits = 0
    withheld = case in ("blocked", "cut", "capture-blocked", "capture-battery")
    end = time.monotonic() + (180 if case == "capture-stall" else 75)
    full = full_size(case)
    greeting = observation.START if case.startswith("observe-") else transport.START
    if case.startswith("capture-"):
        greeting = b"FRICO_CAPTURE_V1\n"
    for byte in greeting:
        check(peer.recv(1) == bytes([byte]), "greeting")
    wire.sendall(greeting)
    while True:
        wire.settimeout(max(0, end - time.monotonic()))
        data = wire.recv(min(4093, WINDOW - delivered % WINDOW))
        if not data:
            break
        check(delivered + len(data) <= (WINDOW if withheld else full), "excess traffic")
        if case.endswith("disconnect") and delivered + len(data) == full:
            peer.shutdown(socket.SHUT_RD)
        peer.sendall(data)
        delivered += len(data)
        if delivered % WINDOW == 0:
            check(peer.recv(1) == b"\x06", "missing credit")
            credits += 1
            if case in THERMAL and credits == 1:
                stimulus(guest, b"add\n")
                if case != "capture-battery":
                    # Require worker acknowledgement before releasing credit.
                    assert guest.stdout
                    deadline = time.monotonic() + 8
                    while BOOST not in diagnostics:
                        check(
                            bool(
                                select.select(
                                    [guest.stdout],
                                    [],
                                    [],
                                    max(0, deadline - time.monotonic()),
                                )[0]
                            ),
                            "late sensor timeout",
                        )
                        part = os.read(guest.stdout.fileno(), 4096)
                        check(
                            bool(part) and len(diagnostics) < 256 * 1024,
                            "missing boost",
                        )
                        diagnostics.extend(part)
            if case == "capture-stall":
                # Stretch 32 windows beyond the worker's real 120 s threshold.
                # A shutdown closes the wire during the pending credit.
                waits.append(time.monotonic())
                if select.select([wire], [], [], 6)[0]:
                    check(wire.recv(1) == b"", "traffic before credit")
                    break
            if withheld:
                waits.append(time.monotonic())
            if not withheld:
                wire.sendall(b"\x06")
            elif case in ("blocked", "capture-blocked", "capture-battery"):
                if case != "capture-battery":
                    stimulus(guest, b"fan\n")
                check(retry.wait(4), "missing F1 retries")
                waits.append(time.monotonic())
                stimulus(guest, b"hot\n")
        if delivered == full:
            if case.endswith("disconnect"):
                wire.close()
                return delivered, credits
            check(peer.recv(1) == b".", "terminal receipt")
            if case == "late":
                waits.append(time.monotonic())
                stimulus(guest, b"hot\n")
            else:
                wire.sendall(b".")
    peer.shutdown(socket.SHUT_WR)
    check(peer.recv(1) == b"", "unexpected reverse traffic")
    return delivered, credits


def capture_case(
    root: Path, host: socket.socket, case: str, layout: bytes, plan: bytes
) -> None:
    links = bytes(
        ROLES.index(row.split()[-1]) for row in layout.decode("ascii").splitlines()
    )
    expected = (
        b"CAP1"
        + plan[:16]
        + hashlib.sha256(layout).digest()
        + links
        + plan[16:]
        + len(PAYLOAD).to_bytes(8, "little")
    )
    if case == "capture-interop" or case in THERMAL:

        @contextmanager
        def acquire() -> Generator[int, None, None]:
            with host:
                yield host.fileno()

        with patch.object(preserve, "CAPACITY", len(PAYLOAD)):
            try:
                result = backup_receive.capture(root, layout, plan, acquire)
            except EOFError:
                check(
                    case in ("capture-battery", "capture-stall")
                    and host.fileno() == -1
                    and not (root / "preserved").exists(),
                    "unexpected interrupted capture",
                )
                return
        check(
            case not in ("capture-battery", "capture-stall"),
            "unexpected completed capture",
        )
        check(
            host.fileno() == -1
            and result.receipt_queued
            and result.observation == expected,
            "host receipt or observation",
        )
        dest = root / "preserved"
        check(
            hashlib.sha256((dest / "manifest.json").read_bytes()).hexdigest()
            == result.manifest_pin
            and json.loads((dest / "manifest.json").read_bytes())
            == {
                "role": "userdata",
                "bytes": len(PAYLOAD),
                "sha256": hashlib.sha256(PAYLOAD).hexdigest(),
                "geometry_sha256": hashlib.sha256(layout).hexdigest(),
            }
            and (dest / "userdata.img").read_bytes() == PAYLOAD
            and (dest / "geometry.txt").read_bytes() == layout,
            "host publication",
        )
        print("capture: host verified manifest, geometry, payload and CAP1", flush=True)
        return
    # Target component oracle only. No persistence or alternative host command.
    with host:
        host.sendall(b"FRICO_CAPTURE_V1\n")
        host.setblocking(False)
        position = 0
        try:
            record = receive._records(
                host.fileno(),
                receive.load_recipient(root),
                time.monotonic() + 60,
                paced=True,
                idle=30,
            )
            for part in (
                layout,
                b"userdata",
                PAYLOAD[:MIB],
                PAYLOAD[MIB:],
                hashlib.sha256(PAYLOAD).digest(),
                expected,
                b"complete",
            ):
                check(record() == part, "unexpected protected capture record")
                position += 1
        except EOFError:
            check(
                (case, position) in (("capture-wrong", 0), ("capture-blocked", 2)),
                "premature capture end",
            )
            return
        check(case == "capture-success", "unexpected completion")
        host.sendall(b".")


def receive_case(
    root: Path,
    host: socket.socket,
    guest: subprocess.Popen[bytes],
    case: str,
    layout: bytes,
    trial: observation.Trial | None,
) -> tuple[str, bool] | None:
    if case.startswith("capture-"):
        assert trial
        capture_case(root, host, case, layout, trial.plan)
        return None
    expected = case in (
        "success",
        "late",
        "disconnect",
        "observe-success",
        "observe-disconnect",
        "observe-mismatch",
    )
    before = set(root.iterdir())
    events: list[str] = []

    @contextmanager
    def stream() -> Generator[int, None, None]:
        try:
            yield host.fileno()
        except BaseException:
            host.close()
            events.append("abort")
            raise
        else:
            host.close()
            events.append("complete")
            if case == "late":
                check(guest.wait(timeout=12) == 0, "late shutdown")

    sync, digest = os.fsync, hashlib.file_digest

    def observe_sync(fd: int) -> None:
        check(host.fileno() == -1 and events[0] == "complete", "sync before release")
        sync(fd)
        events.append("sync")

    def observe_digest(file: BufferedReader, name: str) -> object:
        check(events == ["complete", "sync"], "readback ordering")
        result = digest(file, name)
        events.append("readback")
        return result

    # Same scoped substitution as test_preservation_host.py. No change to
    # geometry validation, available-space margin, deadlines or real I/O.
    with (
        ExitStack() as fixture,
        patch.object(preserve, "CAPACITY", len(PAYLOAD)),
        patch.object(os, "fsync", observe_sync),
        patch.object(hashlib, "file_digest", observe_digest),
    ):
        if trial is not None:
            fixture.enter_context(patch.object(transport, "START", observation.START))
            fixture.enter_context(
                patch.object(
                    preserve,
                    "_records",
                    side_effect=lambda *a, **kw: trial.reader(
                        receive._records(*a, **kw)
                    ),
                )
            )
        try:
            pin, queued = transport.capture(
                root, layout, stream, total=70, idle=30, greeting=10, receipt=8
            )
            check(queued == (not case.endswith("disconnect")), "local receipt queue")
        except EOFError:
            check(
                not expected and events == ["abort"] and set(root.iterdir()) == before,
                "partial result",
            )
            return
    check(
        expected and events == ["complete", "sync", "readback"] + ["sync"] * 4,
        "publication order",
    )
    dest = root / "preserved"
    raw = (dest / "manifest.json").read_bytes()
    check((dest / "userdata.img").read_bytes() == PAYLOAD, "wrong image")
    check((dest / "geometry.txt").read_bytes() == layout, "wrong geometry")
    check(
        hashlib.sha256(raw).hexdigest() == pin
        and json.loads(raw)
        == {
            "role": "userdata",
            "bytes": len(PAYLOAD),
            "sha256": hashlib.sha256(PAYLOAD).hexdigest(),
            "geometry_sha256": hashlib.sha256(layout).hexdigest(),
        },
        "wrong manifest",
    )
    print(f"{case}: verified readback, receipt queued={queued}", flush=True)
    return pin, queued


def exercise(work: Path, kernel: Path, helper: Path, case: str) -> None:
    root = work / "host"
    root.mkdir(mode=0o700)
    receive.prepare(root)
    public = (root / "overlay/usr/lib/frico/ufs-recipient.der").read_bytes()
    init = work / "init.gz"
    trial = (
        observation.Trial(root) if case.startswith(("observe-", "capture-")) else None
    )
    plan = trial.plan if trial else None
    if case == "capture-wrong" and plan:
        plan = plan[:-1] + bytes([plan[-1] ^ 1])
    init.write_bytes(lun_guest.archive(kernel, helper, plan, preservation=public))
    command, disks = lun_guest.machine(work, kernel, init, source_only=True)
    command[command.index("-append") + 1] += f" preserve={case} loglevel=7"
    diagnostics = bytearray()
    fan, uart = socket.socketpair()
    retry = threading.Event()
    waits: list[float] = []
    with (
        fan,
        uart,
        socket.socket(socket.AF_UNIX) as listener,
        ThreadPoolExecutor(max_workers=2) as pool,
    ):
        listener.bind(str(work / "wire"))
        listener.listen(1)
        listener.settimeout(15)
        command.extend(
            [
                "-chardev",
                "socket,id=wire,path=wire",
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
        try:
            with subprocess.Popen(
                command,
                cwd=work,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                pass_fds=(uart.fileno(),),
            ) as guest:
                uart.close()
                assert guest.stdout
                try:
                    wire, _ = listener.accept()
                    host, peer = socket.socketpair()
                    with wire, host, peer:
                        cooling = pool.submit(fan_peer, fan, retry, case)
                        peer.settimeout(35)
                        layout = startup(guest.stdout, diagnostics)
                        if trial:
                            (trial.images / "geometry.txt").write_bytes(layout)
                        task = pool.submit(
                            receive_case, root, host, guest, case, layout, trial
                        )
                        try:
                            delivered, credits = relay(
                                wire, peer, guest, case, retry, waits, diagnostics
                            )
                        finally:
                            peer.close()
                        backup = task.result()
                    check(guest.wait(timeout=12) == 0, "guest exit")
                    exited = time.monotonic()
                    frames = cooling.result()
                finally:
                    if guest.poll() is None:
                        guest.kill()
                    diagnostics.extend(guest.stdout.read())
        finally:
            changed = [
                p.name for p, original in disks.items() if p.read_bytes() != original
            ]
            lines = bytes(diagnostics).splitlines()
            markers = [line for line in lines if b"PRESERVE" in line]
            print(case, markers or lines[-8:], flush=True)
            check(len(disks) == 6 and not changed, f"disk change: {changed}")
    check(
        b"PRESERVE quiet" in diagnostics
        and b"PRESERVE failed" not in diagnostics
        and b"Power down" in diagnostics,
        "guest lifecycle",
    )
    ordinary = case not in (
        "blocked",
        "late",
        "capture-blocked",
        "capture-battery",
        "capture-stall",
    )
    check(
        (b"PRESERVE joined" in diagnostics) == ordinary
        and (b"PRESERVE returned" in diagnostics) == ordinary
        and b"battery polling unavailable" not in diagnostics,
        "emergency",
    )
    check(
        b"PRESERVE fan 30 2317" in diagnostics
        and [f[:2] for f in frames[:2]] == [(14, 30), (16, 0)],
        "initial fan",
    )
    if case in THERMAL:
        check(
            b"PRESERVE watchdog timeout" not in diagnostics
            and (b"PRESERVE battery shutdown" in diagnostics)
            == (case == "capture-battery")
            and (b"PRESERVE sustained hot stall shutdown" in diagnostics)
            == (case == "capture-stall")
            and (BOOST in diagnostics) == (case != "capture-battery")
            and frames[2][:2] == (14, 100),
            "thermal action",
        )
    if case in ("blocked", "capture-blocked", "capture-battery"):
        check(retry.is_set() and frames[-1][:2] == (5, 63), "battery during wake retry")
    if case == "cut":
        check(
            [f[:2] for f in frames if f[2] > waits[0]][:2] == [(14, 30), (16, 0)],
            "no refresh during credit stall",
        )
    if case == "capture-stall":
        gaps = [b - a for a, b in pairwise(waits)]
        check(
            len(gaps) >= 3
            and max(gaps) < 15
            and delivered == credits * WINDOW
            and delivered < full_size(case),
            "stalled delivery progress",
        )
        print(
            f"stall: {credits - 1} credits forwarded; longest window {max(gaps):.3f}s; boost confirmation to exit {exited - waits[0]:.3f}s",
            flush=True,
        )
    elif waits:
        print(
            f"{case}: last stimulus or stall to observed exit {exited - waits[-1]:.3f}s",
            flush=True,
        )
    confirmed = b"PRESERVE receipt confirmed" in diagnostics
    check(
        (b"PRESERVE emitted" in diagnostics)
        == (delivered == full_size(case) and not case.startswith("capture-"))
        and confirmed
        == (
            case
            in (
                "success",
                "observe-success",
                "observe-mismatch",
                "capture-success",
                "capture-interop",
                "capture-boost",
            )
        )
        and (b"PRESERVE bad pin rejected" in diagnostics) == (case == "capture-wrong")
        and (b"PRESERVE drift rejected" in diagnostics) == (case == "observe-drift")
        and (b"PRESERVE receipt disconnected" in diagnostics)
        == case.endswith("disconnect"),
        "terminal state",
    )
    check(
        (f"PRESERVE reclaimed {case}".encode() in diagnostics)
        == (
            case
            not in ("blocked", "capture-blocked", "capture-battery", "capture-stall")
        ),
        "source release",
    )
    withheld = case in (
        "blocked",
        "cut",
        "capture-blocked",
        "capture-battery",
        "capture-stall",
    )
    size = WINDOW if withheld else full_size(case)
    if case in ("changed", "observe-drift"):
        size = FULL - 28
    if case == "capture-wrong":
        size = 0
    if case != "capture-stall":
        check(
            delivered == size
            and credits == (1 if withheld else max(0, size - 1) // WINDOW),
            "wire totals",
        )
    if trial is not None and backup is not None:
        pin, queued = backup
        receipt = (
            Receipt.CONFIRMED
            if confirmed
            else Receipt.QUEUED
            if queued
            else Receipt.FAILED
        )
        trial.finish(root, layout, pin, receipt, case == "observe-mismatch")
    print(
        f"{case}: {delivered} bytes, {credits} credits ({int(withheld)} withheld), {len(frames)} fan frames, six disks unchanged",
        flush=True,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--generated-observation", action="store_true")
    mode.add_argument("--backup-target", action="store_true")
    mode.add_argument("--backup-interop", action="store_true")
    mode.add_argument("--backup-thermal", action="store_true")
    for name in ("kernel", "helper", "work"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    cases = (
        ("observe-success", "observe-drift", "observe-disconnect", "observe-mismatch")
        if args.generated_observation
        else ("success", "cut", "changed", "blocked", "late", "disconnect")
    )
    if args.backup_target:
        cases = ("capture-success", "capture-wrong", "capture-blocked")
    if args.backup_interop:
        cases = ("capture-interop",)
    if args.backup_thermal:
        cases = THERMAL
    for case in cases:
        with tempfile.TemporaryDirectory(dir=args.work) as tmp:
            exercise(
                Path(tmp).resolve(), args.kernel.resolve(), args.helper.resolve(), case
            )


if __name__ == "__main__":
    main()
