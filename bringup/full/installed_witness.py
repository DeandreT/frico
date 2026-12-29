# SPDX-License-Identifier: MIT
"""Host-only checks for a disposable installed seat. Never emit argv or headers."""

from collections.abc import Callable, Iterator
import ctypes as c
from dataclasses import dataclass
import os
from pathlib import Path
import re
import struct
import subprocess
from typing import BinaryIO
from uuid import UUID


class Console:
    """First host receipt per category. A quiet interval is not a guest clock."""

    def __init__(self, elapsed: Callable[[], float], *, ingress: bool = False) -> None:
        self.elapsed = elapsed
        self.ingress: tuple[int, int] | None = (0, 0) if ingress else None
        self.progress: tuple[str, ...] = ()
        self.first: dict[str, float] = {}
        self.last_line: float | None = None
        self.end = "pending"
        self.ended: float | None = None

    def uncertain(self) -> None:
        self.first.setdefault("uncertain", self.elapsed())

    def _observe(self, row: bytes, stamp: float) -> None:
        if row == b"phoenix-root: exec systemd":
            self.first.setdefault("exec-attempt", stamp)
        elif (
            re.fullmatch(rb"phoenix-root: stopped: [^\r\n]+", row)
            and row.count(b"phoenix-root:") == 1
        ):
            self.first.setdefault("init-stopped", stamp)
        elif b"phoenix-root: exec systemd" in row or b"phoenix-root: stopped:" in row:
            self.uncertain()
        elif match := re.fullmatch(
            rb"(?:\[FAILED\] |systemd\[1\]: )?Failed to (?:start|mount) "
            rb"(home\.mount|steamos-create-homedir\.service|systemd-sysctl\.service|installed-release\.service)"
            rb"(?:\.| - [^\r\n]+)?",
            row,
        ):
            self.first.setdefault(match[1].decode("ascii") + "-failed", stamp)

    def _chunks(self, stream: BinaryIO) -> Iterator[bytes]:
        if self.ingress is None:
            yield from iter(lambda: stream.readline(4097), b"")
            return
        # Observe even an unterminated short write while the pipe is open.
        # Keep the same readline(4097) boundaries for the existing scanner.
        read = getattr(stream, "read1", stream.read)
        pending = b""
        while True:
            try:
                data = read(4096)
            except (OSError, ValueError):
                if pending:
                    yield pending  # Still scan the discarded tail for failures.
                raise
            if not data:
                break
            self.ingress = (self.ingress[0] + len(data), self.ingress[1])
            pending += data
            while pending:
                end = pending.find(b"\n", 0, 4097) + 1
                if not end and len(pending) < 4097:
                    break
                size = end or 4097
                yield pending[:size]
                pending = pending[size:]
        if pending:
            yield pending

    def read(
        self,
        stream: BinaryIO,
        consume: Callable[[bytes], None],
        failures: dict[bytes, str],
        reject: Callable[[str], None],
    ) -> None:
        """Scan every chunk for failures. Only deliver complete bounded records."""
        pending = failures.copy()
        overlap = max(map(len, pending), default=1) - 1
        tail = b""
        draining = False
        try:
            for line in self._chunks(stream):
                stamp = self.elapsed()
                window = tail + line
                for text, tag in list(pending.items()):
                    if text in window[max(0, len(tail) - len(text) + 1) :]:
                        # A busy loop before detach is allowed. A later one is not.
                        if tag != "left":
                            del pending[text]
                        self.first.setdefault(tag, stamp)
                        reject(tag)
                complete = line.endswith(b"\n")
                tail = window[-overlap:] if overlap and not complete else b""
                if draining or len(line) > 4096:
                    self.first.setdefault("oversize", stamp)
                    draining = not complete
                    continue
                if not complete:
                    draining = True
                    continue
                self.last_line = stamp
                if self.ingress is not None:
                    self.ingress = (self.ingress[0], self.ingress[1] + 1)
                row = line[:-1].removesuffix(b"\r")
                self._observe(row, stamp)
                try:
                    consume(line)
                except Exception:  # noqa: BLE001 - never export a parser exception or its input
                    self.first.setdefault("handler-error", stamp)
            self.end = "partial" if draining else "eof"
        except (OSError, ValueError):
            self.end = "read-error"
        finally:
            self.ended = self.elapsed()

    def report(self) -> None:
        try:
            print(
                "console",
                self.first,
                "last-line",
                self.last_line,
                self.end,
                self.ended,
                flush=True,
            )
            if self.ingress is not None:
                print("serial-end", self.ended, "bytes/lines", self.ingress, flush=True)
            for row in self.progress:
                print(row, flush=True)
        except (OSError, ValueError):
            return


@dataclass(frozen=True)
class Sample:
    argv: str
    affinity: str
    expected: int = 0
    argc: int | None = None
    octets: int | None = None
    prefix: bool | None = None


def arguments(data: bytes, expected: list[str]) -> str:
    if not data:
        return "empty"
    if not data.endswith(b"\0"):
        return "unterminated"
    actual = data[:-1].split(b"\0")
    if len(actual) != len(expected):
        return "argc"
    for i, (got, want) in enumerate(zip(actual, expected, strict=True)):
        if got != os.fsencode(want):
            return f"argument-{i}"
    return "match"


def sample(pid: int, expected: list[str], cpus: set[int]) -> Sample:
    """Use the unreaped child PID. Check affinity even if cmdline failed."""
    argc = octets = prefix = None
    try:
        data = (Path("/proc") / str(pid) / "cmdline").read_bytes()
        argv = arguments(data, expected)
        octets = len(data)
        if not data or data.endswith(b"\0"):
            argc = data.count(b"\0")
        wanted = b"".join(os.fsencode(arg) + b"\0" for arg in expected)
        prefix = 0 < octets < len(wanted) and wanted.startswith(data)
    except OSError as exc:
        argv = f"read-errno-{exc.errno}"
    try:
        affinity = "match" if os.sched_getaffinity(pid) == cpus else "mismatch"
    except OSError as exc:
        affinity = f"read-errno-{exc.errno}"
    return Sample(argv, affinity, len(expected), argc, octets, prefix)


@dataclass(frozen=True)
class Observation:
    sample: Sample
    pid: int
    start_ticks: int | None
    child: str
    image: str

    def valid(self) -> bool:
        return (
            self.child
            == self.image
            == self.sample.argv
            == self.sample.affinity
            == "match"
            and self.start_ticks is not None
        )


def observe(
    pid: int, argv: list[str], cpus: set[int], image: os.stat_result
) -> Observation:
    """Keep the direct child unreaped through both samples. Never log proc data."""
    result = sample(pid, argv, cpus)
    proc = Path("/proc") / str(pid)
    ticks = None
    try:
        # stat fields 4 and 22; comm may itself contain spaces and parentheses.
        fields = (proc / "stat").read_bytes().rsplit(b") ", 1)[1].split()
        ticks = int(fields[19])
        child = "match" if int(fields[1]) == os.getpid() else "wrong-parent"
    except OSError as exc:
        child = f"read-errno-{exc.errno}"
    except (IndexError, ValueError):
        child = "invalid-stat"
    try:
        same = os.path.samestat(image, (proc / "exe").stat())
        binary = "match" if same else "mismatch"
    except OSError as exc:
        binary = f"read-errno-{exc.errno}"
    return Observation(result, pid, ticks, child, binary)


def boundary_errors(first: Observation | None, ready: Observation | None) -> list[str]:
    errors = []
    for phase, point in (("prelaunch", first), ("ready", ready)):
        if point is None:
            errors.append(f"{phase}-missing")
        elif not point.valid():
            errors.append(f"{phase}-invalid")
    if (
        first
        and ready
        and (first.pid, first.start_ticks) != (ready.pid, ready.start_ticks)
    ):
        errors.append("child-changed")
    return errors


def launch_errors(spawn: Sample, ready: Sample | None) -> list[str]:
    """Keep spawn evidence; require full argv and affinity at the first boot marker.

    An empty pre-initialization read contains no arguments to compare. Never
    override a mismatch, malformed nonempty argv, read error or affinity failure.
    """
    errors = []
    for phase, observation in (("spawn", spawn), ("ready", ready)):
        if observation is None:
            errors.append(f"{phase}-missing")
            continue
        if observation.argv != "match" and not (
            phase == "spawn" and observation.argv == "empty"
        ):
            errors.append(f"{phase}-argv-{observation.argv}")
        if observation.affinity != "match":
            errors.append(f"{phase}-affinity-{observation.affinity}")
    return errors


def unmount_started(line: bytes, device: str, expected: UUID) -> bool:
    """Match the kernel's ext4 teardown entry, never its completion.

    Supply the partition name resolved from the verified home device number.
    A bind disappearing or another ext4 volume unmounting cannot satisfy this.
    """
    message = f"EXT4-fs ({device}): unmounting filesystem {expected}."
    return line.rstrip(b"\r\n").endswith(message.encode("ascii"))


def handback_errors(
    markers: list[str], events: list[dict[str, object]] | None, status: int | None
) -> list[str]:
    """Console milestones are aggregate evidence. Require a separate reset witness."""
    errors = []
    for tag in ("home", "bind", "detach", "reboot"):
        if markers.count(tag) != 1:
            errors.append(f"{tag}-count")
    if not errors:
        detach = markers.index("detach")
        if any(markers.index(k) > detach for k in ("home", "bind")):
            errors.append("home-order")
        if "left" in markers[detach:] or markers.index("reboot") < detach:
            errors.append("loop-order")
    for tag in ("panic", "poweroff", "reserve", "oom", "overflow"):
        if tag in markers:
            errors.append(tag)
    if events is None:
        errors.append("reset-unobserved")
    else:
        shutdowns = [e.get("data") for e in events if e.get("event") == "SHUTDOWN"]
        if (
            len(shutdowns) != 1
            or not isinstance(shutdowns[0], dict)
            or shutdowns[0].get("guest") is not True
            or shutdowns[0] != {"guest": True, "reason": "guest-reset"}
        ):
            errors.append("shutdown-reason")
        if any(e.get("event") in ("STOP", "RESET", "GUEST_PANICKED") for e in events):
            errors.append("unexpected-event")
    if status != 0:
        errors.append("exit-status")
    return errors


def journal_errors(header: str, expected: UUID, fsck: int | None) -> list[str]:
    """Classify independent checks of one detached partition, in the C locale."""
    errors = []
    for key, value, label in (
        ("Filesystem UUID", str(expected), "uuid"),
        ("Filesystem state", "clean", "filesystem-state"),
        ("Journal start", "0", "journal-start"),
    ):
        if re.findall(rf"^{key}:[ \t]*(.*)$", header, re.MULTILINE) != [value]:
            errors.append(label)
    features = re.findall(r"^Filesystem features:[ \t]*(.*)$", header, re.MULTILINE)
    if len(features) != 1 or "has_journal" not in features[0].split():
        errors.append("journal-features")
    if "needs_recovery" in header:
        errors.append("needs-recovery")
    if fsck is None:
        errors.append("fsck-unobserved")
    elif fsck != 0:
        errors.append(f"fsck-status-{fsck}")
    if errors:
        for key in ("Journal start", "Journal errno"):
            for value in re.findall(
                rf"^{key}:[ \t]*(-?[0-9]{{1,10}})$", header, re.MULTILINE
            ):
                print("detached", key, int(value), flush=True)
    return errors


def primary_errors(source: bytes, copy: bytes, expected: UUID) -> list[str]:
    """Check the original ext4 superblock independently of the detached copy."""
    if len(source) != 1024 or source[0x38:0x3A] != b"\x53\xef":
        return ["source-superblock"]
    errors = []
    if source != copy:
        errors.append("copy-superblock")
    if source[0x68:0x78] != expected.bytes:
        errors.append("source-uuid")
    if source[0x3A:0x3C] != b"\x01\x00":
        errors.append("source-filesystem-state")
    if source[0x60] & 4:  # EXT4_FEATURE_INCOMPAT_RECOVER
        errors.append("source-needs-recovery")
    return errors


def journal_block(raw: Path) -> bytes:
    """Read inode 8 directly from the offset partition via e2fsprogs, read-only."""
    lib = c.CDLL("libext2fs.so.2")
    fs, file = c.c_void_p(), c.c_void_p()
    manager = c.c_void_p.in_dll(lib, "unix_io_manager")
    # EXT2_FLAG_64BITS, without EXT2_FLAG_RW or any journal replay.
    if lib.ext2fs_open2(
        os.fsencode(raw), b"offset=1048576", 0x20000, 0, 0, manager, c.byref(fs)
    ):
        raise OSError("partition open")
    try:
        if lib.ext2fs_file_open(fs, 8, 0, c.byref(file)):
            raise OSError("journal open")
        try:
            block = c.create_string_buffer(64)
            count = c.c_uint()
            if lib.ext2fs_file_read(file, block, len(block), c.byref(count)):
                raise OSError("journal read")
            return block.raw[: count.value]
        finally:
            lib.ext2fs_file_close(file)
    finally:
        lib.ext2fs_close(fs)


def source_journal_errors(sb: bytes, block: bytes, expected: UUID) -> list[str]:
    # The generated 4 KiB ext4 uses an internal JBD2 v2 journal.
    if (
        len(sb) != 1024
        or struct.unpack_from("<II", sb, 224) != (8, 0)
        or len(block) != 64
        or struct.unpack_from(">II", block) != (0xC03B3998, 4)
        or struct.unpack_from(">I", block, 12)[0] != 4096
        or block[48:64] != expected.bytes
    ):
        return ["source-journal-identity"]
    start, error = struct.unpack_from(">Ii", block, 28)
    print("original journal start", start, "errno", error, flush=True)
    errors = ["source-journal-start"] if start else []
    if error:
        errors.append("source-journal-error")
    return errors


def detached_errors(raw: Path, part: Path, expected: UUID, size: int) -> list[str]:
    """Caller supplies a fresh private partition copy only after QEMU exits."""
    if (
        raw.is_symlink()
        or not raw.is_file()
        or raw.stat().st_size != size + (8 << 20)
        or part.is_symlink()
        or not part.is_file()
        or part.stat().st_size != size
    ):
        return ["partition-copy"]
    with raw.open("rb") as disk, part.open("rb") as view:
        disk.seek((1 << 20) + 1024)
        view.seek(1024)
        sb = disk.read(1024)
        errors = primary_errors(sb, view.read(1024), expected)
    try:
        errors += source_journal_errors(sb, journal_block(raw), expected)
    except (OSError, AttributeError, ValueError):
        errors.append("source-journal-unavailable")
    env = {**os.environ, "LC_ALL": "C"}
    try:
        header = subprocess.check_output(
            ["dumpe2fs", "-h", part.absolute()], env=env, stderr=subprocess.DEVNULL
        )
    except (OSError, subprocess.CalledProcessError):
        return [*errors, "header-unavailable"]
    try:
        status = subprocess.run(
            ["e2fsck", "-fn", part.absolute()],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        ).returncode
    except OSError:
        status = None
    return errors + journal_errors(header.decode("ascii", "replace"), expected, status)
