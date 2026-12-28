# SPDX-License-Identifier: MIT
"""Two detached comparisons around ordinary installed /init on generated UFS."""

import argparse
import gzip
import json
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import uuid

from frico_vm.initramfs import CpioEntry, encode_cpio_newc
from installed_guest import prelude, require, vm
from installer import BLOCK
from lun_guest import MIB, ROLES
from storage import verity_digest

PAGE = 4096
SIZE = 64 * MIB
SHORT = 8 * MIB


def image(
    work: Path, kernel: Path, init: Path, *, fs_bytes: int = SIZE
) -> tuple[bytes, set[int], set[int], set[int]]:
    identity = uuid.uuid4()
    seed = work / "seed"
    seed.mkdir()
    frame = seed / "frame.btrfs"
    frame.write_bytes(b"F" * (SHORT + PAGE))
    spec = f"{identity.hex}\n{verity_digest(frame)}\n"
    require(fs_bytes in (SIZE, SIZE - PAGE), "unexpected fixture size")
    (work / "fixture.spec").write_text(spec)
    with frame.open("r+b") as f:
        f.truncate(SHORT)
    state = work / "generated.ext4"
    subprocess.run(
        [
            "mkfs.ext4",
            "-q",
            "-b",
            str(PAGE),
            "-O",
            "verity",
            "-U",
            str(identity),
            "-E",
            "lazy_itable_init=0,lazy_journal_init=0",
            "-d",
            seed,
            state,
            str(fs_bytes // PAGE),
        ],
        check=True,
    )
    data = state.read_bytes()
    require(len(data) == fs_bytes and data[1128:1144] == identity.bytes, "wrong state")

    def blocks(name: str) -> set[int]:
        listing = subprocess.check_output(["debugfs", "-R", "blocks " + name, state])
        return set(map(int, listing.split()))

    journal, body = blocks("<8>"), blocks("/frame.btrfs")
    # One group, 4 KiB blocks. Keep the original map even when the first
    # extent (including the allocation bitmap) is replaced before boot.
    groups = subprocess.check_output(["dumpe2fs", "-g", state], text=True)
    (group,) = [line for line in groups.splitlines() if line[:1].isdigit()]
    bitmap = int(group.split(":")[4]) * PAGE
    allocated = {
        i for i in range(fs_bytes // PAGE) if data[bitmap + i // 8] & (1 << (i % 8))
    }
    require(
        bool(journal)
        and journal | body | {0} <= allocated
        and len(body) == SHORT // PAGE
        and journal.isdisjoint(body)
        and min(journal | body) > 0
        and max(journal | body) < fs_bytes // PAGE
        and all(data[i * PAGE : (i + 1) * PAGE] == b"F" * PAGE for i in body),
        "invalid extent map",
    )
    entries = [
        CpioEntry(p, stat.S_IFDIR | 0o755)
        for p in (
            "dev",
            "sys",
            "proc",
            "run",
            "ram",
            "private",
            "private/etc",
            "private/etc/systemd",
            "private/etc/systemd/system",
            "private/usr",
            "private/usr/lib",
        )
    ]
    entries.extend(
        [
            CpioEntry("dev/console", stat.S_IFCHR | 0o600, b"", 5, 1),
            CpioEntry("init", stat.S_IFREG | 0o755, init.read_bytes()),
            CpioEntry(
                "root.spec",
                stat.S_IFREG | 0o400,
                f"btrfs\n{SHORT + PAGE}\n{'0' * 64}\n5\n".encode(),
            ),
            CpioEntry("state.spec", stat.S_IFREG | 0o400, spec.encode()),
        ]
    )
    (work / "init.gz").write_bytes(
        gzip.compress(encode_cpio_newc(entries), mtime=0) + prelude(kernel)
    )
    return data, journal, body, allocated


def disks(work: Path, data: bytes) -> list[Path]:
    paths = []
    for i, role in enumerate(ROLES):
        payload = (
            data + b"T" * MIB if role == "userdata" else bytes([160 + i]) * (2 * MIB)
        )
        path = work / f"lun{i}.raw"
        with path.open("xb") as f:
            f.seek(MIB)
            f.write(payload)
            f.truncate(len(payload) + 2 * MIB)
        subprocess.run(
            [
                "sfdisk",
                "--sector-size",
                "4096",
                "--no-reread",
                "--no-tell-kernel",
                path,
            ],
            input=f"label: gpt\nstart=256,size={len(payload) // PAGE},name={role}\n",
            text=True,
            check=True,
            stdout=subprocess.DEVNULL,
        )
        paths.append(path)
    return paths


def changes(
    before: bytes, after: bytes, journal: set[int], body: set[int], allocated: set[int]
) -> dict[str, list[int]]:
    require(len(before) == len(after) == SIZE + 3 * MIB, "userdata backing resized")
    result: dict[str, list[int]] = {
        k: []
        for k in ("guard", "header", "journal", "body", "allocated", "free", "tail")
    }
    for pos in range(0, len(before), PAGE):
        if before[pos : pos + PAGE] == after[pos : pos + PAGE]:
            continue
        i = (pos - MIB) // PAGE
        if pos < MIB or pos >= SIZE + 2 * MIB:
            key = "guard"
        elif i == 0:
            key = "header"
        elif i in journal:
            key = "journal"
        elif i in body:
            key = "body"
        elif pos >= MIB + SIZE:
            key = "tail"
        else:
            key = "allocated" if i in allocated else "free"
        result[key].append(i)
    return result


def boot(work: Path, kernel: Path, paths: list[Path], initrd: Path) -> bool:
    args = vm(kernel, paths, initrd, "interrupted")
    args[args.index("-m") + 1] = "768"
    args[args.index("-serial") + 1] = "file:console"
    args[-1] = args[-1].replace("loglevel=6", "loglevel=7")
    with (
        (work / "events").open("xb") as events,
        subprocess.Popen(
            [*args, "-qmp", "stdio"], cwd=work, stdin=subprocess.PIPE, stdout=events
        ) as guest,
    ):
        assert guest.stdin is not None
        guest.stdin.write(b'{"execute":"qmp_capabilities"}\n')
        guest.stdin.flush()
        try:
            status = guest.wait(timeout=150)
        except subprocess.TimeoutExpired:
            guest.kill()
            guest.wait()
            print("external timeout; killed guest")
            return False
    stops = [
        e["data"]
        for line in (work / "events").read_bytes().splitlines()
        if (e := json.loads(line)).get("event") == "SHUTDOWN"
    ]
    print("QEMU exit", status, "SHUTDOWN", stops)
    return status == 0 and stops == [{"guest": True, "reason": "guest-shutdown"}]


def verdict(console: str, missing: bool, identity: str) -> bool:
    error = "state partition unavailable" if missing else "Frame image length"
    marker = "phoenix-root: stopped: " + error
    mounts = [
        line
        for line in console.splitlines()
        if "EXT4-fs (" in line and "mounted filesystem" in line
    ]
    return (
        "Run /guest-start as init process" in console
        and len(set(re.findall(r"\b(sd[a-z]): \1[1]\b", console.partition(marker)[0])))
        == len(ROLES)
        and console.count("phoenix-root:") == 1
        and marker in console
        and console.find("Power down") > console.index(marker)
        and (
            not mounts
            if missing
            else len(mounts) == 1
            and f"mounted filesystem {identity} r/w " in mounts[0]
            and console.index(mounts[0]) < console.index(marker)
        )
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("work", "kernel", "init"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()
    kernel = args.kernel.resolve()
    with tempfile.TemporaryDirectory(dir=args.work) as tmp:
        root = Path(tmp).resolve()
        data, journal, body, allocated = image(root, kernel, args.init)
        identity = str(uuid.UUID(bytes=data[1128:1144]))
        print(
            "allocated, journal and short file blocks",
            len(allocated),
            len(journal),
            len(body),
        )
        passed = []
        for missing in (True, False):
            work = root / ("missing" if missing else "surviving")
            work.mkdir()
            print(work.name, flush=True)
            state = b"A" * BLOCK + data[BLOCK:] if missing else data
            paths = disks(work, state)
            before = [p.read_bytes() for p in paths]
            require(before[0][MIB:-MIB] == state + b"T" * MIB, "bad initial layout")
            shutdown = boot(work, kernel, paths, root / "init.gz")
            after = [p.read_bytes() for p in paths]
            diff = changes(before[0], after[0], journal, body, allocated)
            for disk in (before[0], after[0]):
                sb = disk[MIB + 1024 : MIB + 2048]
                if sb[56:58] != b"\x53\xef":
                    print("no ext4 magic")
                    continue
                print(
                    "paired",
                    sb[104:120] == data[1128:1144],
                    "mount count",
                    int.from_bytes(sb[52:54], "little"),
                    "needs recovery",
                    bool(sb[96] & 4),
                )
            companions = [
                role
                for role, a, b in zip(ROLES, before, after, strict=True)
                if role != "userdata" and a != b
            ]
            print(
                "changed companions",
                companions,
                "changed 4K blocks relative to userdata",
                {k: (len(v), v[:16]) for k, v in diff.items()},
            )
            console = (work / "console").read_text(errors="replace")
            for line in console.splitlines():
                if any(
                    key in line
                    for key in (
                        "guest-start",
                        ": sd",
                        "EXT4-fs",
                        "phoenix-root:",
                        "Power down",
                        "panic",
                    )
                ):
                    print(line)
            passed.append(
                shutdown
                and verdict(console, missing, identity)
                and not companions
                and not diff["guard"]
                and not diff["tail"]
                and not diff["body"]
                and not diff["free"]
                and (not missing or not any(diff.values()))
            )
        require(all(passed), f"interruption controls: {passed}")


if __name__ == "__main__":
    main()
