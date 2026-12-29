# SPDX-License-Identifier: MIT
"""One offline post-paint hotplug. Keep device identifiers and log text private."""

import hashlib
import os
from pathlib import Path
import re
import select
import signal
import stat
import subprocess as sp
import sys
import time

from neutral_peer import MARKER, adapters, isolated
import welcome_observer as seat
from welcome_observer import check, log

SERVICE = "seat-h4.service"
LOG_UID = 1000
LIMIT = 2 * 1024 * 1024


def joysticks() -> set[str]:
    found = set()
    for path in Path("/sys/class/input").glob("event*"):
        props = seat.command("udevadm", "info", "-q", "property", str(path))
        if "ID_INPUT_JOYSTICK=1" in props.splitlines():
            found.add(path.name)
    return found


def held(pid: int, target: os.stat_result) -> bool:
    for fd in (seat.process(pid) / "fd").iterdir():
        try:
            if os.path.samestat(fd.stat(), target):
                flags = (seat.process(pid) / "fdinfo" / fd.name).read_text()
                match = re.search(r"^flags:\s+([0-7]+)$", flags, re.MULTILINE)
                if not match:
                    continue
                mode = int(match[1], 8)
                if not mode & os.O_PATH and os.path.samestat(fd.stat(), target):
                    return True
        except (FileNotFoundError, ProcessLookupError):
            continue
    return False


class Counter:
    """Count only complete, append-only, client-held device mentions."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.original = None
        self.offset = 0
        self.prefix = hashlib.sha256(b"").digest()
        self.skip_partial = False
        self.count = 0
        self.candidates = 0
        self.unknown = False

    def sample(self, pid: int, node: Path | None = None) -> None:
        if self.unknown:
            return
        if self.path.parent.resolve(strict=True) != self.path.parent:
            self.unknown = True
            return
        try:
            info = self.path.lstat()
        except FileNotFoundError:
            self.unknown = self.original is not None
            return
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or info.st_uid != LOG_UID
            or not self.offset <= info.st_size <= LIMIT
            or self.original is not None
            and not os.path.samestat(self.original, info)
        ):
            self.unknown = True
            return
        fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            if not os.path.samestat(os.fstat(fd), info) or not stat.S_ISREG(
                os.fstat(fd).st_mode
            ):
                self.unknown = True
                return
            data = os.read(fd, info.st_size)
            if (
                not os.path.samestat(self.path.lstat(), info)
                or len(data) != info.st_size
                or hashlib.sha256(data[: self.offset]).digest() != self.prefix
            ):
                self.unknown = True
                return
        finally:
            os.close(fd)
        self.original = info
        end = len(data)
        if node is None:
            self.skip_partial = bool(data and not data.endswith(b"\n"))
        else:
            end = max(self.offset, data.rfind(b"\n") + 1)
            if end > self.offset:
                lines = data[self.offset : end].splitlines()
                if self.skip_partial:
                    lines = lines[1:]
                    self.skip_partial = False
                if held(pid, info):
                    pattern = re.compile(
                        rb"(?<![\w/])" + re.escape(os.fsencode(node)) + rb"(?![\w/])"
                    )
                    for line in lines:
                        if pattern.search(line):
                            self.count += 1
                            # No approved Steam record schema: even a positive
                            # word beside the device is only a candidate.
                            self.candidates += int(
                                b"TestPad" in line
                                and bool(
                                    re.search(
                                        rb"\b(added|connected|recognized)\b",
                                        line,
                                        re.IGNORECASE,
                                    )
                                )
                            )
        self.offset = end
        self.prefix = hashlib.sha256(data[:end]).digest()


def transport(action: str) -> None:
    sp.run(
        ["systemctl", action, SERVICE],
        check=True,
        timeout=165 if action == "start" else 45,
        stdout=sp.DEVNULL,
        stderr=sp.DEVNULL,
    )


def release(child: sp.Popen[bytes]) -> None:
    try:
        output, _ = child.communicate(b"x", timeout=75)
    except sp.TimeoutExpired:
        child.kill()
        child.wait()
        raise
    removed = b"HUP ENODEV REMOVED" in output.splitlines()
    log("peer-exit", child.returncode, "HUP-ENODEV-removed", removed)
    check(
        child.returncode == 0
        and output.splitlines() == [b"HUP ENODEV REMOVED", b"DISCONNECTED"],
        "peer-cleanup",
    )


class Hotplug(seat.Trial):
    def stable(self) -> None:
        seat.seat(self.original)
        check(self.live(), "baseline-lost")
        for name in ("steam", "steamvr"):
            check(
                seat.command(
                    *seat.USER,
                    "systemctl",
                    "--user",
                    "show",
                    name + ".service",
                    "-p",
                    "Restart",
                    "--value",
                )
                == "no"
                and seat.unit(name)["NRestarts"] == "0",
                "retry-policy",
            )

    def observe(self) -> None:
        isolated()
        check(not adapters() and not joysticks(), "initial-inventory")
        log("no-adapters-or-joysticks")
        super().observe()
        visual = self.visual
        if visual is None or visual.stdin is None:
            raise RuntimeError("missing-visual")
        visual.stdin.close()
        check(visual.wait(5) == 0, "visual-exit")
        self.visual = None
        self.stable()
        check(not adapters() and not joysticks(), "pre-attach-inventory")
        check(
            signal.getitimer(signal.ITIMER_REAL)[0] >= 540,
            "insufficient-hotplug-budget",
        )
        if self.main is None:
            raise RuntimeError("missing-main")
        generation = self.main[0]
        pid = generation[0]
        logs = seat.STEAM / "logs"
        check(logs.resolve(strict=True) == logs, "log-directory")
        counter = Counter(logs / "controller.txt")
        counter.sample(pid)
        log("visual-complete", "pre-attach-absent")
        try:
            transport("start")
            self.stable()
            check(adapters() == {"hci0", "hci1"} and not joysticks(), "adapter-set")
            counter.sample(pid)
            log("two-adapters-before-advertising")
            child = sp.Popen(
                [*seat.USER, "python3", "-Bu", "/usr/libexec/neutral_peer.py", "user"],
                stdin=sp.PIPE,
                stdout=sp.PIPE,
                stderr=sp.DEVNULL,
                bufsize=0,
            )
            try:
                assert child.stdout
                check(
                    bool(select.select([child.stdout], [], [], 140)[0]), "pair-timeout"
                )
                ready = re.fullmatch(
                    rb"NEUTRAL (event[0-9]+)\n", child.stdout.readline(64)
                )
                if ready is None:
                    raise RuntimeError("peer-not-ready")
                node = Path("/dev/input") / ready[1].decode()
                check(joysticks() == {node.name}, "ambiguous-joystick")
                original = node.lstat()
                check(stat.S_ISCHR(original.st_mode), "node-type")
                log("paired-bonded-subscribed", "neutral-seat-joystick")
                self.stable()
                opened = False
                end = seat.clock() + 30
                while seat.clock() < end:
                    check(child.poll() is None, "lost-peer")
                    check(seat.identity(pid) == generation, "main-changed")
                    check(os.path.samestat(original, node.lstat()), "node-changed")
                    opened |= held(pid, original)
                    counter.sample(pid, node)
                    time.sleep(1)
                self.stable()
                check(joysticks() == {node.name}, "device-set-changed")
                counts = not counter.unknown and counter.original is not None
                log(
                    "main-event-fd",
                    "observed" if opened else "unknown",
                    "controller-path-mentions",
                    counter.count if counts else "unknown",
                    "controller-candidates",
                    counter.candidates if counts else "unknown",
                    "native-recognition",
                    "unknown",
                )
            finally:
                release(child)
        finally:
            transport("stop")
            seat.command("udevadm", "settle", "--timeout=10")
            check(not adapters() and not joysticks(), "transport-removal")
            log("transport-removed")
        self.stable()
        seat.screens()
        log("neutral-observation-complete")


if __name__ == "__main__":
    sys.exit(seat.run(Hotplug(), MARKER))
