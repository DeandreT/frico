# SPDX-License-Identifier: MIT
"""Optional evidence for the offline settled trial. Never feeds a verdict."""

from contextlib import ExitStack
import json
import math
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess as sp
import time
from typing import Any

from seat_welcome import optional_log as log
from welcome_observer import USER, Trial, run

FIELDS = (
    "request",
    "entered",
    "validated",
    "bound",
    "linked",
    "submitted",
    "synced",
    "completion",
    "retiring",
    "retired",
)
LIMIT = 64
LATE = ("sampled", "cutoff", "late_first", "teardown", "exit", "size_at", "cleanup")


def record(path: Path, info: dict[str, Any]) -> None:
    # Private datagrams only. No journal work or waiting in the visual bracket.
    values = [str(path), *(info[k] for k in FIELDS)]
    if "cutoff" in info:
        values.extend(info.get(k) for k in LATE)
        values.extend((info["bytes"], info["returncode"], info["forced"]))
    payload = json.dumps(values, separators=(",", ":")).encode()
    if len(payload) > 512 or os.write(
        int(os.environ["SEAT_PROGRESS_FD"]), payload
    ) != len(payload):
        raise OSError("incomplete progress")


def receipts(reader: socket.socket) -> list[tuple[str, dict[str, Any]]]:
    records = []
    for _ in range(LIMIT + 1):
        try:
            data = reader.recv(513, socket.MSG_DONTWAIT)
        except BlockingIOError:
            return records
        if len(records) == LIMIT:
            log("progress-coverage", "incomplete", "clipped")
            break
        try:
            path, *values = json.loads(data)
            if (
                len(data) > 512
                or not isinstance(path, str)
                or not re.fullmatch(
                    r"/run/user/1000/(?:late-[0-9a-f]{16}/)?tmp[a-z0-9_]{8}/live/frame\.png",
                    path,
                )
            ):
                raise ValueError
            extra = {}
            fields = FIELDS
            if len(values) == len(FIELDS) + len(LATE) + 3:
                size, rc, forced = values[-3:]
                if (
                    type(size) is not int
                    or not 0 <= size <= 2**63 - 1
                    or type(rc) is not int
                    or not -64 <= rc <= 255
                    or type(forced) is not bool
                ):
                    raise ValueError
                extra = {"bytes": size, "returncode": rc, "forced": forced}
                fields += LATE
                values = values[:-3]
            if any(
                v is not None
                and (type(v) is not float or not math.isfinite(v) or v < 0)
                for v in values
            ):
                raise ValueError
            info = dict(zip(fields, values, strict=True))
            info.update(extra)
            if info["request"] is None:
                raise ValueError
        except (ValueError, TypeError, RecursionError):
            log("progress-coverage", "incomplete", "malformed")
            continue
        log("client-progress", *(f"{k}={v}" for k, v in info.items()))
        records.append((path, info))
    return records


def snapshot(invocation: str, pid: int, fd: int) -> sp.Popen[bytes]:
    if not re.fullmatch("[0-9a-f]{32}", invocation) or pid <= 0:
        raise ValueError
    # JSON without --all caps each field at 4096 bytes. Never follow the journal.
    return sp.Popen(
        [
            *USER,
            "journalctl",
            "-b",
            "--no-pager",
            "-q",
            "-n",
            str(LIMIT),
            "-o",
            "json",
            "--output-fields=MESSAGE",
            "_SYSTEMD_USER_UNIT=gamescope-session.service",
            f"_SYSTEMD_INVOCATION_ID={invocation}",
            f"_PID={pid}",
            "_UID=1000",
        ],
        stdin=sp.DEVNULL,
        stdout=fd,
        stderr=sp.DEVNULL,
    )


class Journal:
    """One direct child alongside packaged stop. Never wait for journal output."""

    def __init__(self, reader: socket.socket, late: bool = False) -> None:
        self.reader = reader
        self.late = late
        self.interrupted = False
        self.expected = 0
        self.deferred = None
        self.folder = None
        self.fd: int | None = None
        self.child: sp.Popen[bytes] | None = None

    def prepare(
        self, runtime: Path = Path("/run/user/1000"), uid: int = 1000
    ) -> list[str]:
        # The observer chooses and pins the private parent before the visual
        # worker starts. Never perform cleanup using a path from a datagram.
        try:
            parent = runtime / ("late-" + secrets.token_hex(8))
            parent.mkdir(mode=0o700)
            fd = os.open(parent, os.O_DIRECTORY | os.O_NOFOLLOW)
            if os.fstat(fd).st_uid != os.geteuid():
                os.close(fd)
                raise OSError
            self.folder = parent, fd
            os.fchown(fd, uid, -1)
            return [f"SEAT_LATE_ROOT={parent}"]
        except OSError:
            self.interrupted = True
            log("progress-coverage", "incomplete", "setup")
            return []

    def expect(self, row: str) -> None:
        if " progress-coverage " in row:
            self.interrupted = True
        if " typed-transfer " in row:
            self.expected += 1
            if " deferred True" in row:
                self.deferred = row.partition(" request ")[2].split(" ", 1)[0]

    def retire(self) -> None:
        if self.folder is None:
            return
        parent, fd = self.folder
        self.folder = None
        try:
            # Only one outstanding request. Retire its parent before unlink,
            # even if the worker died in the middle of its own rename.
            flags = os.O_DIRECTORY | os.O_NOFOLLOW
            # Btrfs can bound readdir at the last index present at open.
            # Open a fresh description relative to the pin after worker exit;
            # dup(fd) would retain the original enumeration boundary.
            with ExitStack() as stack:
                scan = os.open(".", flags, dir_fd=fd)
                stack.callback(os.close, scan)
                entries = stack.enter_context(os.scandir(scan))
                for index, entry in enumerate(entries):
                    self.interrupted = True
                    if index or not re.fullmatch("tmp[a-z0-9_]{8}", entry.name):
                        raise OSError
                    sub = os.open(entry.name, flags, dir_fd=fd)
                    try:
                        try:
                            os.rename("live", "retired", src_dir_fd=sub, dst_dir_fd=sub)
                        except FileNotFoundError:
                            pass
                        try:
                            retired = os.open("retired", flags, dir_fd=sub)
                        except FileNotFoundError:
                            retired = None
                        if retired is not None:
                            try:
                                try:
                                    os.unlink("frame.png", dir_fd=retired)
                                except FileNotFoundError:
                                    pass
                            finally:
                                os.close(retired)
                            os.rmdir("retired", dir_fd=sub)
                    finally:
                        os.close(sub)
                    os.rmdir(entry.name, dir_fd=fd)
            if not os.path.samestat(parent.lstat(), os.fstat(fd)):
                raise OSError
            parent.rmdir()
            log("progress-directory", "removed")
        except OSError:
            self.interrupted = True
            log("progress-directory", "incomplete")
        finally:
            os.close(fd)

    def coverage(self, records: list[tuple[str, dict[str, Any]]]) -> None:
        if not self.late:
            return
        if self.interrupted or len(records) != self.expected:
            log("progress-coverage", "incomplete")
        if self.deferred is not None:
            matches = [
                r
                for _, r in records
                if str(r["request"]) == self.deferred and "cutoff" in r
            ]
            if len(matches) != 1 or any(
                matches[0].get(k) is None
                for k in ("cutoff", "retiring", "retired", "exit", "cleanup")
            ):
                log("progress-coverage", "incomplete", "deferred-cleanup")
            else:
                log("deferred-cleanup", "observed")

    def start(self, invocation: str, pid: int) -> None:
        try:
            self.retire()  # Packaged stop is already running.
            self.fd = os.memfd_create("journal", os.MFD_CLOEXEC)
            self.child = snapshot(invocation, pid, self.fd)
        except (OSError, ValueError, sp.SubprocessError):
            return

    def finish(self) -> None:
        try:
            child = self.child
            incomplete = child is not None and child.poll() is None
            if incomplete:
                child.kill()
                child.wait()  # Reap only the killed direct child, before handback.
            self.retire()
            records = receipts(self.reader)
            self.coverage(records)
            if incomplete:
                log("journal-coverage", "incomplete")
                return
            if (
                child is not None
                and child.returncode == 0
                and records
                and self.fd is not None
            ):
                end = time.monotonic()
                raw = os.pread(self.fd, 1048577, 0)
                if len(raw) <= 1048576:
                    classify(raw, records, end)
                    return
            log("journal-coverage", "unavailable")
        finally:
            self.retire()
            if self.fd is not None:
                os.close(self.fd)


def classify(raw: bytes, records: list[tuple[str, dict[str, Any]]], end: float) -> None:
    paths = [path for path, _ in records]
    unique = [(path, info) for path, info in records if paths.count(path) == 1]
    if len(unique) != len(records):
        log("journal-coverage", "ambiguous-path")
    rows = raw.splitlines()
    coverage = "partial" if rows else "unavailable"
    if len(rows) >= LIMIT:
        coverage = "clipped"
    for row in rows[-LIMIT:]:
        try:
            item = json.loads(row)
            stamp = item["__MONOTONIC_TIMESTAMP"]
            if not re.fullmatch("[0-9]{1,18}", stamp):
                raise ValueError
            us = int(stamp)
            if us > end * 1e6:
                raise ValueError
            text = item["MESSAGE"]
            if isinstance(text, list) and all(type(n) is int for n in text):
                text = bytes(text).decode()
            # ea3579ed log.cpp: colored severity and scope, or no prefix.
            text = re.sub(
                r"^\[gamescope\] \[(?:\x1b\[0;3[14]m)?(?:Info|Error)(?:\x1b\[0m)?\] +"
                r"(?:\x1b\[0;37m)?(?:xwm|vulkan):(?:\x1b\[0m)? ",
                "",
                text,
            )
        except (KeyError, TypeError, ValueError, RecursionError):
            coverage = "malformed"
            continue
        context = {
            "vulkan_screenshot failed": "vulkan",
            "Oh no, we ran out of screenshot images. Not actually writing a screenshot.": "images",
            "Unable to acquire screenshot texture. Out of textures.": "textures",
        }
        if text in context and us + 1 > records[0][1]["request"] * 1e6:
            log("journal-context", us / 1e6, context[text])
        for path, info in unique:
            if us + 1 <= info["request"] * 1e6:
                continue
            if text == "Screenshot saved to " + path:
                label = "saved"
            elif text == "Failed to save screenshot to " + path:
                label = "save-failed"
            else:
                continue
            # Receipt precision is microseconds; rename is bracketed, not atomic
            # with either clock read. A late receipt need not mean a late write.
            before, after = info["retiring"], info["retired"]
            phase = "uncertain"
            if before is not None and us + 1 <= before * 1e6:
                phase = "before"
            elif after is not None and us > after * 1e6:
                phase = "after"
            if (
                phase == "before"
                and info.get("cutoff") is not None
                and us > info["cutoff"] * 1e6
            ):
                phase = "after-cutoff-before-retirement"
            log("journal-received", us / 1e6, label, phase, "request", info["request"])
    log("journal-coverage", coverage, "snapshot-end", end)


def observe(trial: Trial, marker: str, *, late: bool = False) -> int:
    try:
        reader, writer = socket.socketpair(
            type=socket.SOCK_DGRAM | socket.SOCK_NONBLOCK
        )
    except OSError:
        log("progress-coverage", "unavailable")
        return run(trial, marker)
    with reader, writer:
        trial.evidence_fd = writer.fileno()
        trial.journal = Journal(reader, late)
        return run(trial, marker)
