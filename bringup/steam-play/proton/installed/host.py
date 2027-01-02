# SPDX-License-Identifier: MIT
"""Single installed comparison. Only aggregate milestones leave private scratch."""

from collections.abc import Callable
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import subprocess as sp
import sys
import tempfile
import threading
from time import monotonic, sleep
from typing import ClassVar
from uuid import UUID

import early
from evidence import (
    GATES,
    PROGRESS_PATTERN,
    RETURNS,
    STAGE_LABELS,
    STAGE_PATTERN,
    STOP_GATES,
    STOP_INFO_PATTERN,
    VERIFY_LABELS,
    VERIFY_PATTERN,
    receipts,
    stage_fields,
)

# sources.export generates this diagnostic module only in the fixture's deps.
import installed_client as client  # ty: ignore[import-not-found]
import installed_release as release
import installed_witness as witness
from placement import require
import seat_serial
import wsi


def graphical_command(fd: int) -> list[str]:
    # Explicit #1142 proposal: inherit its paused, single-thread, offline machine.
    args = release.command(fd)
    ix = args.index("-append") + 1
    tokens = args[ix].split()
    for item in (
        "systemd.mask=sddm.service",
        "systemd.mask=user@1000.service",
        "systemd.unit=installed-release.service",
        "frico.fixture=seed",
    ):
        tokens.remove(item)
    args[ix] = " ".join(
        tokens + ["systemd.wants=seat-journal.service", "frico.swap=once"]
    )
    args[ix + 1 : ix + 1] = ["-serial", "pty"]
    args = seat_serial.reserve_console(args)
    # Earlier seat_serial versions reserve the console without adding the gate.
    if (
        "-no-reboot" in args
        and "-no-shutdown" not in args
        and "-action" not in args
        and "rdinit=/guest-start" in tokens
        and "frico.seat_gate=once" not in args[ix].split()
    ):
        args[ix] += " frico.seat_gate=once"
    return args


class Exchange:
    def __init__(self, marks: list[str]) -> None:
        self.marks = marks
        self.received = "no-data"
        self.failure = "-"

    def write(self, fd: int, data: bytes) -> int:
        if "gate-failed" in self.marks:
            raise RuntimeError("login gate rejected")
        try:
            return os.write(fd, data)
        except OSError:
            self.failure = "write-error"
            raise


def handshake(fd: int, phase: str, query: Callable[..., str], marks: list[str]) -> str:
    evidence = Exchange(marks)
    try:
        return query(fd, timeout=30, evidence=evidence)
    except client.WriteTimeout:
        evidence.failure = "write-timeout"
        raise
    finally:
        print("handshake", phase, evidence.received, evidence.failure, flush=True)


def serial(
    vm: sp.Popen[bytes],
    path: str,
    observe: threading.Event,
    finish: threading.Event,
    reserve: float,
    marks: list[str],
) -> None:
    with os.fdopen(
        os.open(path, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK), "r+b", buffering=0
    ) as port:
        fd = port.fileno()
        phase = "gate"
        failed = False
        try:
            if not observe.wait(max(0, reserve - monotonic())):
                marks.append("reserve")
                return
            if finish.is_set():
                return
            phase = "status"
            handshake(fd, phase, client.status, marks)
            if "gate-failed" in marks:
                return
            phase = "login-1"
            client.login(fd, timeout=40, evidence=Exchange(marks))
            if "gate-failed" in marks:
                return
            sleep(30)
            if "gate-failed" in marks:
                return
            phase = "login-2"
            client.login(fd, timeout=40, evidence=Exchange(marks))
            phase = "console"
            if not finish.is_set() and monotonic() < reserve:
                assert vm.stdin is not None
                vm.stdin.write(b"SEAT_LOGIN_OK\n")
                vm.stdin.flush()
                marks.append("login")
            if not finish.wait(max(0, reserve - monotonic())):
                marks.append("reserve")
            if "gate-failed" in marks:
                return
            phase = "final-login"
            client.login(fd, timeout=30, evidence=Exchange(marks))
            marks.append("final-login")
        except Exception as exc:
            failed = True
            early.failure(phase, exc)
            raise
        finally:
            if "gate-failed" not in marks:
                try:
                    handshake(fd, "reboot", client.reboot, marks)
                except Exception as exc:
                    early.failure("reboot", exc)
                    if not failed:
                        raise
                else:
                    marks.append("requested")


def verifier_detail(value: str) -> str:
    """Decode only schema-checked fields; never print a damaged serial row."""
    if " " not in value:
        return value
    collection, start, end, term, kill = value.split()
    paired = start.isdigit() and end.isdigit()
    if ("N" in (term, kill) and (not paired or collection != "C")) or (
        paired and int(end) < int(start)
    ):
        return "ambiguous"
    elapsed = str(int(end) - int(start)) if paired else "?"
    state = "complete" if collection == "C" else "truncated"
    return (
        f"{state} start-ms {VERIFY_LABELS.get(start, start)} "
        f"return-ms {VERIFY_LABELS.get(end, end)} elapsed-ms {VERIFY_LABELS.get(elapsed, elapsed)} "
        f"TERM {VERIFY_LABELS[term]} KILL {VERIFY_LABELS[kill]}"
    )


def stop_detail(value: str) -> str:
    if value == "unknown":
        return "unknown"
    step, cmd, helper, post, bits = value.split()
    failed = [name for name, bit in zip(STOP_GATES, bits, strict=True) if bit == "0"]
    unreached = [name for name, bit in zip(STOP_GATES, bits, strict=True) if bit == "?"]
    parts = [f"step {step}", f"command {cmd}", f"helper {helper}", f"post {post}"]
    if failed:
        parts.append("failed " + ", ".join(failed))
    if unreached:
        parts.append("unreached " + ", ".join(unreached))
    if not failed and not unreached:
        parts.append("gates passed")
    return " ".join(parts)


def wsi_insert_detail(value: str) -> str:
    if value == "unknown":
        return "unknown"
    context, kind, counts = value.split()
    gamescope, other, syntax, late, instances, devices = counts
    return (
        f"context {context} kind {kind} "
        f"gamescope {gamescope} other {other} syntax {syntax} late {late} "
        f"instances {instances} devices {devices}"
    )


class Details:
    """Keep only unique, complete diagnostics. These never qualify the run."""

    schema: ClassVar[dict[bytes, bytes]] = {
        b"stages": STAGE_PATTERN,
        b"verifier": VERIFY_PATTERN,
        b"samples": rb"[MDU?]{18}",
        b"wine": rb"(?:zero|nonzero|unknown) (?:zero|nonzero|unknown)",
        b"steamvr": rb"active|failed|inactive|unknown",
        b"stop": rb"passed|unverified",
        b"stop-info": STOP_INFO_PATTERN,
        b"startup420": rb"within|over",
        b"primary": PROGRESS_PATTERN,
        b"agreement": rb"llvmpipe|lavapipe",
        b"wsi": wsi.ROUTE_PATTERN,
        b"wsi-insert": wsi.INSERT_DETAIL_PATTERN,
        b"validation": rb"passed|failed|skipped",
        b"vrquery": rb"passed|failed",
        b"gates": rb"[01]{%d}" % len(GATES),
    }

    def __init__(self) -> None:
        self.values: dict[bytes, bytes] = {}
        self.adapter: str | None = None

    def read(self, line: bytes) -> None:
        if b"SWAP_ADAPTER" in line:
            match = re.fullmatch(rb"SWAP_ADAPTER (llvmpipe|lavapipe)\r?\n", line)
            self.adapter = match[1].decode() if match and self.adapter is None else ""
        if b"SWAP_DETAIL" not in line:
            return
        for key, pattern in self.schema.items():
            prefix = b"SWAP_DETAIL " + key
            if not re.search(re.escape(prefix) + rb"(?![A-Za-z0-9_-])", line):
                continue
            value = b"unknown"
            if key == b"verifier":
                if key in self.values:
                    value = b"ambiguous"
                elif not line.endswith(b"\n"):
                    value = b"truncated"
                else:
                    value = b"malformed"
            if key not in self.values and len(line) <= 80 and line.endswith(b"\n"):
                match = re.fullmatch(prefix + rb" (" + pattern + rb")\r?\n", line)
                if match:
                    value = match[1]
            self.values[key] = value

    def report(self) -> None:
        for key in self.schema:
            if key == b"wsi-insert":
                continue
            if key == b"wsi":
                if key in self.values:
                    route, _, reason = self.values[key].decode().partition(" ")
                    print("detail wsi", route, flush=True)
                    if reason:
                        print("detail wsi-rejection", reason, flush=True)
                    if route == "unknown" and reason.startswith("insertion-"):
                        print(
                            "detail wsi-insert",
                            wsi_insert_detail(
                                self.values.get(b"wsi-insert", b"unknown").decode()
                            ),
                            flush=True,
                        )
                continue
            if key == b"stop-info":
                value = self.values.get(key, b"unknown").decode()
                print("detail stop-info", stop_detail(value), flush=True)
                continue
            if key == b"gates":
                bits = self.values.get(key, b"unknown")
                if bits != b"unknown":
                    failed = [
                        name
                        for name, bit in zip(GATES, bits, strict=True)
                        if bit == ord("0")
                    ]
                    print(
                        "detail gates",
                        "failed " + ", ".join(failed) if failed else "passed",
                        flush=True,
                    )
                    continue
            if key == b"verifier":
                value = self.values.get(key, b"unknown").decode()
                print("detail verifier", verifier_detail(value), flush=True)
                continue
            if key == b"stages":
                tokens = self.values.get(key, b"").decode().split()
                if len(tokens) != len(RETURNS):
                    tokens = ["!" if key in self.values else "?"] * len(RETURNS)
                for name, token in stage_fields(tokens).items():
                    print("stage", name, STAGE_LABELS.get(token, token), flush=True)
                continue
            print(
                "detail",
                key.decode(),
                self.values.get(key, b"unknown").decode(),
                flush=True,
            )
        print("detail validated-adapter", self.adapter or "unknown", flush=True)


class Outcome:
    """Consume the observer summary, seat_identity receipt and shell exit in order."""

    def __init__(self) -> None:
        self.pair: tuple[bytes, ...] | None = None
        self.combined: int | None = None
        self.shell: int | None = None
        self.invalid = False

    def read(self, line: bytes) -> None:
        row = line.rstrip(b"\r\n")
        if not any(
            tag in row
            for tag in (
                b"application-status",
                b"observer-status",
                b"APP_EXIT",
                b"OBSERVER_EXIT",
                b"OBSERVE_RC",
                b"SWAP_RESULT",
            )
        ):
            return
        code = rb"(?:0|-?[1-9]\d{0,2})"
        summary = re.fullmatch(
            rb"OBS \d+\.\d{3} application-status (None|"
            + code
            + rb") observer-status ([01])",
            row,
        )
        receipt = re.fullmatch(
            rb"\d{1,12}\.\d{1,3} APP_EXIT (None|"
            + code
            + rb") OBSERVER_EXIT ([01]) OBSERVE_RC ("
            + code
            + rb")",
            row,
        )
        shell = re.fullmatch(rb"SWAP_RESULT (0|[1-9]\d{0,2})", row)
        if summary and self.pair is None:
            self.pair = summary.groups()
        elif receipt and self.pair == receipt.groups()[:2] and self.combined is None:
            app, observer = self.pair
            self.combined = int(receipt[3])
            self.invalid |= self.combined != (
                (1 if app == b"None" else int(app)) or int(observer)
            )
            print(row.decode("ascii"), flush=True)
        elif shell and self.combined is not None and self.shell is None:
            self.shell = int(shell[1])
            self.invalid |= self.shell != self.combined % 256
        else:
            self.invalid = True

    def passed(self) -> bool:
        return (
            not self.invalid
            and self.pair == (b"0", b"0")
            and self.combined == self.shell == 0
        )


def boot(identity: UUID) -> tuple[list[str], list[str]]:
    cpu = os.sched_getaffinity(0)
    executable = shutil.which("qemu-system-aarch64")
    if executable is None:
        raise FileNotFoundError("qemu-system-aarch64")
    image = os.stat(executable)
    marks: list[str] = []
    events: list[dict[str, object]] = []
    outcome = Outcome()
    details = Details()
    trace = early.Trace()
    observe, finish = threading.Event(), threading.Event()
    first = ready = None
    start = monotonic()
    control, peer = socket.socketpair()
    argv = graphical_command(peer.fileno())
    with (
        control,
        peer,
        sp.Popen(
            argv,
            executable=executable,
            pass_fds=(peer.fileno(),),
            stdin=sp.PIPE,
            stdout=sp.PIPE,
            stderr=sp.STDOUT,
        ) as vm,
    ):
        peer.close()

        def verify() -> bool:
            nonlocal first
            first = witness.observe(vm.pid, argv, cpu, image)
            print("paused", first, flush=True)
            return first.valid()

        def manage(path: str) -> None:
            try:
                serial(vm, path, observe, finish, start + 13500, marks)
            except Exception as exc:  # noqa: BLE001 - retain worker failure for handback
                early.failure("serial", exc)
                marks.append("serial-failed")

        def console() -> None:
            nonlocal ready
            path = worker = None
            assert vm.stdout is not None
            for line in vm.stdout:
                port = re.search(
                    rb"char device redirected to (/dev/pts/\d+) \(label serial1\)", line
                )
                if port and worker is None:
                    path = os.fsdecode(port[1])
                    worker = threading.Thread(target=manage, args=(path,), daemon=True)
                    worker.start()
                tag = release.marker(line, identity)
                if tag:
                    marks.append(tag)
                    if tag == "tree" and ready is None:
                        ready = witness.observe(vm.pid, argv, cpu, image)
                        print("verity", ready, flush=True)
                    print(tag, round(monotonic() - start, 3), flush=True)
                trace.read(line, tag, monotonic() - start)
                if b"SEAT_OBSERVE" in line:
                    observe.set()
                if b"LOGIN_GATE_PASSED" in line:
                    marks.append("gate")
                if b"LOGIN_GATE_FAILED" in line:
                    marks.append("gate-failed")
                    finish.set()
                if b"SEAT_FINISH" in line:
                    marks.append("finish")
                    finish.set()
                outcome.read(line)
                details.read(line)
            finish.set()
            observe.set()
            if worker:
                worker.join(5)

        def expire() -> None:
            marks.append("reserve")
            vm.kill()

        timer = threading.Timer(max(0, start + 14400 - monotonic()), expire)
        reader = threading.Thread(target=console)
        timer.start()
        reader.start()
        profile = False
        try:
            with control.makefile("rwb") as stream:
                profile = release.monitor(stream, cpu, events, verify)
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            early.failure("qmp", exc)
            profile = False
        finally:
            if not profile:
                vm.kill()
            status = vm.wait()
            timer.cancel()
            reader.join()
    details.report()
    adapters = [details.adapter] if details.adapter else []
    errors = witness.boundary_errors(first, ready) + witness.handback_errors(
        marks, events, status
    )
    if "gate-failed" in marks:
        errors.append("gate-failed")
    if not trace.report():
        errors.append("early-evidence")
    if not profile:
        errors.append("qmp")
    if not outcome.passed() or len(adapters) != 1 or "serial-failed" in marks:
        errors.append("observer")
    for key in (
        "tree",
        "measure",
        "login",
        "gate",
        "finish",
        "final-login",
        "requested",
    ):
        if marks.count(key) != 1:
            errors.append(key)
    if marks.count("binds") != 2 or marks.count("loop") != 2:
        errors.append("state-references")
    print(
        "guest",
        outcome.pair,
        outcome.combined,
        outcome.shell,
        status,
        errors,
        flush=True,
    )
    return errors, adapters


def detached_receipts(part: Path, adapter: str) -> None:
    prefix = "/home/steamos/compat/pfx/drive_c/"
    with tempfile.TemporaryDirectory(dir=".") as temp:
        dest = Path(temp)
        inodes = set()
        for name in ("seat.run", "first.present", "second.present", "seen", "checked"):
            path = prefix + name
            data = sp.check_output(
                ["debugfs", "-R", "stat " + path, part], stderr=sp.DEVNULL, text=True
            )
            match = re.search(r"Inode:\s+(\d+)\s+Type:\s+regular\b", data)
            if not match or not re.search(r"Links:\s+1\b", data):
                raise ValueError("detached receipt type")
            inodes.add(match[1])
            sp.run(
                ["debugfs", "-R", f"dump {path} {dest / name}", part],
                stderr=sp.DEVNULL,
                check=True,
            )
        require(len(inodes) == 5, "detached receipt alias")
        receipts(dest, adapter)


def prepare_disk() -> None:
    identity = UUID(Path("state.spec").read_text().splitlines()[0])
    seed, raw = map(Path, ("state.ext4", "one.raw"))
    require(seed.stat().st_size == release.SIZE, "state size")
    with raw.open("xb") as disk:
        disk.truncate(release.SIZE + (8 << 20))
    sp.run(
        ["sgdisk", "-n", "1:2048:+16G", "-c", "1:frico-state", raw],
        check=True,
        stdout=sp.DEVNULL,
    )
    release.copy_range(seed, raw, 0, release.OFFSET)
    require(
        not witness.detached_errors(raw, seed, identity, release.SIZE),
        "preboot integrity",
    )


def main() -> int:
    os.umask(0o077)
    if sys.argv[1:] == ["prepare-disk"]:
        prepare_disk()
        return 0
    require(sys.argv[1:] == ["compare"], "explicit phase required")
    identity = UUID(Path("state.spec").read_text().splitlines()[0])
    raw, copy = Path("one.raw"), Path("detached.ext4")
    require(
        raw.is_file()
        and not raw.is_symlink()
        and raw.stat().st_size == release.SIZE + (8 << 20),
        "prepared disk",
    )
    Path("attempted").touch(exist_ok=False)
    errors, adapters = boot(identity)
    signal.alarm(900)
    try:
        copy.touch(exist_ok=False)
        release.copy_range(raw, copy, release.OFFSET, 0)
        storage = witness.detached_errors(raw, copy, identity, release.SIZE)
    except Exception:
        print("detached-receipts unknown", flush=True)
        raise
    print("detached", storage, flush=True)
    if not storage and len(adapters) == 1:
        print("detached-receipts checking", flush=True)
        try:
            detached_receipts(copy, adapters[0])
        except Exception:
            print("detached-receipts failed", flush=True)
            raise
        print("detached-receipts passed", flush=True)
    else:
        print(
            "detached-receipts skipped", "storage" if storage else "adapter", flush=True
        )
    return int(bool(storage or errors))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001 - suppress private exception details
        sys.exit("comparison failed: " + type(exc).__name__)
