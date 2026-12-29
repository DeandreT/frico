# SPDX-License-Identifier: MIT
"""Cold starts and simulated detached return on six private generated files."""

import argparse
from collections.abc import Callable
from dataclasses import dataclass, replace
import gzip
from hashlib import sha256
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import uuid

from frico_vm.initramfs import CpioEntry, encode_cpio_newc
from guard_guest import ADMITTED, ARMED, REPLAY, pending
from installed_guest import prelude, require
from interrupted_guest import MIB, PAGE, boot, disks
from lun_guest import ROLES
from state_spec import GUARD, StateSpec
from storage import verity_digest

SIZE = 160 * MIB
END = SIZE - PAGE
BOOT = ROLES.index("boot")
BUILD = "building first-boot verity tree"
MEASURE = "persistent Frame root measured"

# The real installed init switches root and binds persistent home. Only the
# final userspace job is synthetic. Leave the journal witness alone on reuse.
JOB = b"""#!/busybox sh
set -eu
if [ -f /home/witness ]; then
    echo USED_REOPEN
else
    /busybox head -c 4096 /dev/zero | /busybox tr '\\000' F >/home/witness
    /busybox sync
    echo USED_CREATED
fi
/busybox sync
/busybox poweroff -f
"""


def pair(root: Path, kernel: Path, original: Path) -> tuple[Path, bytes]:
    seed = root / "seed"
    seed.mkdir()
    frame = seed / "frame.btrfs"
    with frame.open("xb") as f:
        f.truncate(128 * MIB)
    subprocess.run(["mkfs.btrfs", "-q", "-f", frame], check=True)
    identity = uuid.uuid4()
    spec = StateSpec(identity.hex, verity_digest(frame), SIZE)
    state = root / "generated.ext4"
    subprocess.run(
        [
            "mkfs.ext4",
            "-q",
            "-b",
            "4096",
            "-O",
            "verity",
            "-U",
            str(identity),
            "-E",
            "lazy_itable_init=0,lazy_journal_init=0",
            "-d",
            seed,
            state,
            str(END // PAGE),
        ],
        check=True,
    )
    layer = root / "layer"
    (layer / "overlay").mkdir(parents=True)
    board = root / "board.ext4"
    subprocess.run(
        ["mkfs.ext4", "-q", "-b", "4096", "-d", layer, board, "8M"], check=True
    )
    entries = [
        CpioEntry(p, stat.S_IFDIR | 0o755)
        for p in (
            "dev",
            "sys",
            "proc",
            "run",
            "ram",
            "system",
            "board",
            "sysroot",
            "private",
            "private/home",
            "private/etc",
            "private/etc/systemd",
            "private/etc/systemd/system",
            "private/usr",
            "private/usr/lib",
            "private/usr/lib/systemd",
        )
    ]
    entries.append(CpioEntry("dev/console", stat.S_IFCHR | 0o600, b"", 5, 1))
    for name, data in {
        "init": original.read_bytes(),
        "state.spec": spec.encode(),
        "root.spec": f"btrfs\n{frame.stat().st_size}\n{'0' * 64}\n5\n".encode(),
        "board.ext4": board.read_bytes(),
        "private/busybox": (kernel / "usr/bin/busybox").read_bytes(),
        "private/usr/lib/systemd/systemd": JOB,
    }.items():
        entries.append(CpioEntry(name, stat.S_IFREG | 0o755, data))
    archive = root / "installed.gz"
    archive.write_bytes(
        gzip.compress(encode_cpio_newc(entries), mtime=0) + prelude(kernel)
    )
    return archive, state.read_bytes() + GUARD


def cold(root: Path, kernel: Path, paths: list[Path], archive: Path, case: str) -> None:
    print(case, flush=True)
    require(boot(root, kernel, paths, archive), "guest shutdown")
    (root / "events").rename(root / f"{case}.events")
    log = (root / "console").read_text(errors="replace")
    for line in log.splitlines():
        if any(
            k in line for k in ("phoenix-root:", ADMITTED, "USED_", "EXT4-fs", "panic")
        ):
            print(line)
    if case in ("partial", "protected", "displaced"):
        reason = (
            "state partition unavailable"
            if case == "displaced"
            else "state guard mismatch"
        )
        require(
            "phoenix-root: stopped: " + reason in log
            and ADMITTED not in log
            and "mounted filesystem" not in log
            and "recovery complete" not in log,
            "expected pre-mount exclusion",
        )
    else:
        first = case == "first"
        require(
            0
            <= log.find(ADMITTED)
            < log.find("mounted filesystem")
            < log.find(MEASURE)
            < log.find("USED_CREATED" if first else "USED_REOPEN")
            and (BUILD in log) == first,
            "installed startup",
        )


def dirty_state(root: Path, used: bytes) -> tuple[bytes, int]:
    # BusyBox syncs but does not unmount. Replay on a detached copy before
    # adding exactly one pending transaction to the used filesystem.
    state = root / "generated.ext4"
    state.write_bytes(used[:END])
    subprocess.run(["e2fsck", "-E", "journal_only", "-y", state], check=True)

    def blocks(name: str) -> set[int]:
        return set(
            map(
                int,
                subprocess.check_output(
                    ["debugfs", "-R", "blocks " + name, state]
                ).split(),
            )
        )

    (target,) = blocks("/home/witness")
    journal = blocks("<8>")
    require(target not in journal and 0 < target < END // PAGE, "witness location")
    return pending(root, state.read_bytes(), target, journal) + used[
        END:
    ], target * PAGE


@dataclass(frozen=True)
class Entry:
    operation: bytes
    capture: tuple[bytes, ...]
    used: bytes
    companions: tuple[bytes, ...]

    def binding(self) -> bytes:
        # Fixed generated fields. The retained digest lives outside the LUNs.
        h = sha256(self.operation)
        for data in (*self.capture, self.used, *self.companions):
            h.update(sha256(data).digest())
        return h.digest()


def refused(action: Callable[[], object], why: str) -> None:
    try:
        action()
    except RuntimeError as error:
        if str(error) == why:
            return
        raise
    raise RuntimeError("accepted " + why)


def exercise(root: Path, kernel: Path, original: Path) -> None:
    archive, pristine = pair(root, kernel, original)
    paths = disks(root, b"A" * SIZE)
    capture = tuple(p.read_bytes() for p in paths)
    installed = sha256(archive.read_bytes()).digest() * (2 * MIB // 32)
    with paths[BOOT].open("r+b") as f:
        f.seek(MIB)
        f.write(installed)
    with paths[0].open("r+b") as f:
        f.seek(MIB)
        f.write(pristine)
    companions = tuple(p.read_bytes() for p in paths[1:])

    def observe() -> bytes:
        disk = paths[0].read_bytes()
        require(
            tuple(p.read_bytes() for p in paths[1:]) == companions
            and len(disk) == len(capture[0])
            and disk[:MIB] == capture[0][:MIB]
            and disk[-MIB:] == capture[0][-MIB:],
            "inventory or companion drift",
        )
        return disk[MIB:-MIB]

    for case in ("first", "reuse"):
        cold(root, kernel, paths, archive, case)
        used = observe()
        require(
            used[:END] != pristine[:END] and used[END:] == GUARD + b"T" * MIB,
            "used state",
        )
    dirty, offset = dirty_state(root, used)
    print("witness offset", offset, flush=True)
    entry = Entry(uuid.uuid4().bytes, capture, dirty, companions)
    retained = entry.binding()
    saved = capture[0][MIB:-MIB]
    require(
        saved[1080:1082] != b"\x53\xef"
        and saved[END:SIZE] == b"A" * PAGE
        and saved[SIZE:] == dirty[SIZE:] == b"T" * MIB,
        "capture layout",
    )

    def detached(record: Entry) -> bytes:
        require(record.binding() == retained, "different operation or capture")
        return observe()

    def cut(index: int, start: int, data: bytes) -> None:
        # Inject only the surviving bytes of a simulated write.
        with paths[index].open("r+b") as f:
            f.seek(MIB + start)
            f.write(data)
            os.fsync(f.fileno())

    def finish(record: Entry) -> None:
        require(detached(record) == saved, "incomplete userdata")
        cut(BOOT, 0, record.capture[BOOT][MIB:-MIB])

    def resume() -> None:
        # Match the entire surviving state to a generated cut. Never consult
        # a progress counter, the pristine prefix or a post-displacement UUID.
        data = detached(entry)
        unit = data[END:SIZE]
        require(data[SIZE:] == saved[SIZE:], "changed tail")
        if unit == ARMED[:512] + GUARD[512:] and data[:END] == entry.used[:END]:
            cut(0, END, ARMED)
        elif unit == ARMED:
            for n, stop in ((0, 512), (512, PAGE), (PAGE, MIB), (MIB, END)):
                if data[:n] == saved[:n] and data[n:END] == entry.used[n:END]:
                    cut(0, n, saved[n:stop])
                    return
            require(data[:END] == saved[:END], "unknown armed state")
            cut(0, END, saved[END : END + 512])
        elif unit == saved[END : END + 512] + ARMED[512:] and data[:END] == saved[:END]:
            cut(0, END, saved[END:SIZE])
        else:
            raise RuntimeError("unknown surviving state")

    for case, header, unit in (
        ("lost", 0, GUARD),
        ("unprotected", 512, GUARD),
        ("partial", 0, ARMED[:512] + GUARD[512:]),
        ("protected", 512, ARMED),
    ):
        before = (
            capture[0][MIB : MIB + header] + dirty[header:END] + unit + dirty[SIZE:]
        )
        if case != "protected":
            cut(0, 0, before)
        require(detached(entry) == before, "cut readback")
        cold(root, kernel, paths, archive, case)
        after = detached(entry)
        if unit == GUARD:
            require(
                after[offset : offset + PAGE] == REPLAY
                and after[END:] == before[END:]
                and after[:header] == before[:header],
                "missing journal replay",
            )
            refused(resume, "unknown surviving state")
        else:
            require(after == before, "excluded bytes changed")
            if case == "partial":
                resume()
                require(detached(entry) == dirty[:END] + ARMED + saved[SIZE:], "arm")
                resume()
                require(
                    detached(entry)
                    == saved[:512] + dirty[512:END] + ARMED + saved[SIZE:],
                    "torn header",
                )

    # The last guest left the protected torn header. Reopen after every cut.
    for n in (PAGE, MIB, END):
        resume()
        require(
            detached(entry) == saved[:n] + dirty[n:END] + ARMED + saved[SIZE:],
            "body progress",
        )
        refused(lambda: finish(entry), "incomplete userdata")
        if n == PAGE:
            cold(root, kernel, paths, archive, "displaced")
            require(
                detached(entry) == saved[:n] + dirty[n:END] + ARMED + saved[SIZE:],
                "displaced bytes changed",
            )
        if n == MIB:
            cut(0, n, b"?")
            refused(resume, "unknown armed state")
            cut(0, n, dirty[n : n + 1])
    resume()
    require(
        detached(entry) == saved[: END + 512] + ARMED[512:] + saved[SIZE:],
        "torn release",
    )
    resume()
    require(detached(entry) == saved, "complete readback")
    cut(0, len(saved) - 1, b"?")
    refused(lambda: finish(entry), "incomplete userdata")
    cut(0, len(saved) - 1, saved[-1:])
    refused(
        lambda: finish(replace(entry, operation=uuid.uuid4().bytes)),
        "different operation or capture",
    )
    swapped = (capture[0], capture[2], capture[1], *capture[3:])
    refused(
        lambda: finish(replace(entry, capture=swapped)),
        "different operation or capture",
    )
    paths[1], paths[2] = paths[2], paths[1]
    refused(lambda: finish(entry), "inventory or companion drift")
    paths[1], paths[2] = paths[2], paths[1]
    cut(BOOT, 0, capture[BOOT][MIB : MIB + 512])
    refused(lambda: finish(entry), "inventory or companion drift")
    require(
        paths[BOOT].read_bytes()[MIB:-MIB]
        == capture[BOOT][MIB : MIB + 512] + installed[512:],
        "torn boot changed",
    )
    # Reset only the negative control to simulate the separate intact branch.
    cut(BOOT, 0, installed[:512])
    finish(entry)
    require(tuple(p.read_bytes() for p in paths) == capture, "final six-LUN comparison")
    print("full generated capture matched", len(saved), "guard offset", END)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("work", "kernel", "original"):
        parser.add_argument("--" + option, type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=args.work.resolve()) as tmp:
        exercise(Path(tmp), args.kernel.resolve(), args.original.resolve())
