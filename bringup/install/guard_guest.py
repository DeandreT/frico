# SPDX-License-Identifier: MIT
"""Exercise a guest-only reserved unit against a committed, pending journal."""

import argparse
import gzip
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import uuid

from frico_vm.initramfs import CpioEntry, encode_cpio_newc
from installed_guest import require
from interrupted_guest import MIB, PAGE, SIZE, boot, changes, disks, image, verdict
from lun_guest import ROLES

NORMAL = b"G" * PAGE
ARMED = b"X" * PAGE
REPLAY = b"J" * PAGE
STOP = "phoenix-root: stopped: generated return excluded"
PREFIX_LAYOUT = b"generated-prefix-v1 67108864 67104768 4096\n"


def pending(root: Path, clean: bytes, target: int, journal: set[int]) -> bytes:
    # Commit one known block without checkpointing it. The short generated
    # Frame file is just a witness; no filesystem in that file is needed.
    (root / "witness").write_bytes(REPLAY)
    subprocess.run(
        ["debugfs", "-w", "-f", "-", "generated.ext4"],
        cwd=root,
        input=f"journal_open\njournal_write -b {target} witness\njournal_close\n",
        text=True,
        check=True,
    )
    dirty = (root / "generated.ext4").read_bytes()
    require(
        len(dirty) == len(clean)
        and dirty[1120] & 4 != 0
        and dirty[target * PAGE : (target + 1) * PAGE] == b"F" * PAGE
        and any(dirty[i * PAGE : (i + 1) * PAGE] == REPLAY for i in journal)
        and dirty[1080:1082] == b"\x53\xef"
        and dirty[1128:1144] == clean[1128:1144],
        "missing pending committed transaction",
    )
    return dirty


def excluded(console: str) -> bool:
    early, _, late = console.partition(STOP)
    return (
        "Run /guest-start as init process" in early
        and len(set(re.findall(r"\b(sd[a-z]): \1[1]\b", early))) == len(ROLES)
        and console.count("phoenix-root:") == 1
        and "Power down" in late
        and "EXT4-fs (" not in console
        and "generated guard admitted" not in console
    )


def exercise(
    root: Path, kernel: Path, original: Path, variant: Path, *, prefix: bool = False
) -> None:
    offset = SIZE - PAGE if prefix else SIZE
    clean, journal, body, allocated = image(root, kernel, original, fs_bytes=offset)
    require(
        int.from_bytes(clean[1028:1032], "little") * PAGE == offset
        and int.from_bytes(clean[1048:1052], "little") == 2,
        "wrong ext4 extent",
    )
    identity = str(uuid.UUID(bytes=clean[1128:1144]))
    target = min(body)
    dirty = pending(root, clean, target, journal)
    base = root / "init.gz"
    guarded = root / "guarded.gz"
    # The baseline keeps the legacy spec. Only the prefix variant gets
    # the mandatory third line; both use the same UUID and measurement.
    entries = [CpioEntry("init", stat.S_IFREG | 0o755, variant.read_bytes())]
    if prefix:
        entries.append(
            CpioEntry(
                "state.spec",
                stat.S_IFREG | 0o400,
                (root / "fixture.spec").read_bytes() + PREFIX_LAYOUT,
            )
        )
    guarded.write_bytes(
        base.read_bytes() + gzip.compress(encode_cpio_newc(entries), mtime=0)
    )
    print(
        "allocated/journal/body/witness",
        len(allocated),
        len(journal),
        len(body),
        target,
    )
    # The generated original explicitly includes the reserved slot. Its
    # bytes differ from both installed and armed values.
    captured = b"A" * SIZE + b"T" * MIB
    torn = captured[:512] + dirty[512:]
    displaced = captured[: 2 * PAGE] + dirty[2 * PAGE :]
    outcomes = []
    for name, initrd, state, unit, expected in (
        ("ordinary-dirty", guarded, dirty, NORMAL, "replay"),
        ("partial-arm", guarded, dirty, ARMED[:512] + NORMAL[512:], "exclude"),
        ("torn-baseline", base, torn, ARMED, "replay"),
        ("torn-guarded", guarded, torn, ARMED, "exclude"),
        ("displaced", guarded, displaced, ARMED, "missing"),
    ):
        print(name, flush=True)
        work = root / name
        work.mkdir()
        paths = disks(work, state + captured[offset:SIZE])
        with paths[0].open("r+b") as f:
            f.seek(MIB + offset)
            require(
                f.read(PAGE) == captured[offset : offset + PAGE],
                "wrong original reservation",
            )
            f.seek(MIB + offset)
            f.write(unit)
        before = [p.read_bytes() for p in paths]
        require(
            before[0][MIB:-MIB] == state + unit + captured[offset + PAGE :], "layout"
        )
        shutdown = boot(work, kernel, paths, initrd)
        after = [p.read_bytes() for p in paths]
        diff = changes(before[0], after[0], journal, body, allocated)
        console = (work / "console").read_text(errors="replace")
        for line in console.splitlines():
            if any(
                k in line
                for k in (
                    "EXT4-fs",
                    "phoenix-root:",
                    "generated guard",
                    "Power down",
                    "panic",
                )
            ):
                print(line)
        print(
            "changed blocks",
            {k: (len(v), v[:8]) for k, v in diff.items()},
            "companions equal",
            before[1:] == after[1:],
        )
        intact = (
            before[1:] == after[1:]
            and not diff["guard"]
            and not diff["tail"]
            and after[0][MIB + offset : MIB + offset + PAGE] == unit
        )
        if expected == "replay":
            start = MIB + target * PAGE
            ok = (
                verdict(console, False, identity)
                and ("generated guard admitted" in console) == (initrd == guarded)
                and 0
                <= console.find("recovery complete")
                < console.find("mounted filesystem")
                and diff["header"] == [0]
                and diff["body"] == [target]
                and not diff["free"]
                and not diff["allocated"]
                and after[0][start : start + PAGE] == REPLAY
            )
        elif expected == "exclude":
            ok = excluded(console) and before == after
        else:
            ok = (
                verdict(console, True, identity)
                and "EXT4-fs (" not in console
                and before == after
            )
        outcomes.append((name, shutdown and intact and ok))
    require(all(ok for _, ok in outcomes), str(outcomes))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prefix", action="store_true")
    for flag in ("work", "kernel", "original", "variant"):
        parser.add_argument("--" + flag, type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=args.work) as tmp:
        exercise(
            Path(tmp).resolve(),
            args.kernel.resolve(),
            args.original,
            args.variant,
            prefix=args.prefix,
        )
