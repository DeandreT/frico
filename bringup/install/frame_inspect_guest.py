# SPDX-License-Identifier: MIT
"""Inspect generated six-LUN disks in a fresh ARM64 guest for each observation."""

import gzip
from pathlib import Path
import stat
import struct
import subprocess

from frame_admission_guest import GEOMETRY, inputs
from frame_wire import Expected, encode
from frico_vm.initramfs import CpioEntry, encode_cpio_newc
from installer import sha
from lun_guest import MIB
from state_spec import StateSpec


def records(case: str, state: StateSpec, digest: str) -> bytes:
    binding = inputs(case, state)["frame.binding"]
    if case == "original-sha":
        binding = binding[:32] + sha(b"other original") + binding[64:]
    data = b"test" * 2048
    expected = Expected(
        len(data),
        sha(b"other file") if case == "file-sha" else sha(data),
        bytes.fromhex(digest),
    )
    geometry = sha(GEOMETRY)
    plan = encode(
        expected, [sha(data)], geometry, bytes.fromhex(state.identity), binding
    )
    if case == "binding":
        binding = sha(b"another source") + binding[32:]
    trust = (
        struct.pack(
            "<8sQQ32s32s32s32s",
            b"FRICOT01",
            65536,
            expected.size,
            sha(plan),
            expected.sha256,
            expected.measurement,
            geometry,
        )
        + binding
    )
    return gzip.compress(
        encode_cpio_newc(
            [
                CpioEntry("frame.plan", stat.S_IFREG | 0o400, plan),
                CpioEntry("frame.trust", stat.S_IFREG | 0o400, trust),
            ]
        )
    )


def exercise_inspection(
    work: Path, command: list[str], base: bytes, state: StateSpec, digest: str
) -> None:
    from offline_guest import END

    disks = [work / f"lun{i}.raw" for i in range(6)]
    original = [disk.read_bytes() for disk in disks]
    image = work / "edit.ext4"
    generation = f"/state-{digest}"
    home = generation + "/home"
    upper = generation + "/upper"
    frame = f"/frame-{digest}.btrfs"

    def run(case: str, reason: str = "", *edits: str) -> None:
        before = original.copy()
        if edits:
            image.write_bytes(original[0][MIB:END])
            for edit in edits:
                subprocess.run(
                    ["debugfs", "-w", "-R", edit, image],
                    check=True,
                    capture_output=True,
                )
            before[0] = original[0][:MIB] + image.read_bytes() + original[0][END:]
            if before[0] == original[0]:
                raise RuntimeError(f"{case}: fixture unchanged")
        if case in ("dirty", "guard", "companion"):
            index, offset = {
                "dirty": (0, MIB + 1024 + 96),
                "guard": (0, END),
                "companion": (1, MIB),
            }[case]
            changed = bytearray(before[index])
            changed[offset] ^= 4
            before[index] = bytes(changed)
        for disk, data in zip(disks, before, strict=True):
            disk.write_bytes(data)
        (work / "init.gz").write_bytes(base + records(case, state, digest))
        result = subprocess.run(
            command,
            cwd=work,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=90,
            check=True,
        )
        for disk, data in zip(disks, before, strict=True):
            if disk.read_bytes() != data:
                raise RuntimeError(f"{case}: changed {disk.name}")
        log = result.stdout
        if (
            (b"Frame inspection: current match" in log) != (not reason)
            or b"installer services retired" not in log
            or (reason and f"stopped: {reason}".encode() not in log)
        ):
            raise RuntimeError(case, log[-2048:])
        print("inspect", case, "passed", flush=True)

    run("prefix")
    run("suffix")
    run("binding", "Frame binding")
    run("placement", "Frame placement")
    run("original-sha", "original Frame readback")
    run("file-sha", "Frame readback")
    run("dirty", "unclean ext4")
    run("guard", "state guard mismatch")
    run("companion", "installed context mismatch")
    run("partial", "partial generation", f"symlink /.state-{digest}.partial /absent")
    run("missing", "No such file", f"rm {upper}/var/lib/frico-recovery")
    run("file-only", "unsupported offline state", f"unlink {generation}")
    run("state-only", "No such file", f"rm {frame}")
    run("extra", "generation membership", f"mkdir {upper}/systemd")
    run("work", "unsupported offline state", f"mkdir {generation}/work/dirty")
    run("xattr", "copied metadata", f"ea_set {home}/keep user.fixture changed")
    run(
        "mode", "unsupported offline state", f"set_inode_field {home}/keep mode 0100644"
    )
    run(
        "alias",
        "unsupported offline state",
        f"rm {home}/steamos/.steam/sdkarm64",
        f"symlink {home}/steamos/.steam/sdkarm64 ../wrong",
    )
    run(
        "hardlink",
        "copied metadata",
        f"ln {home}/keep /alias",
        f"set_inode_field {home}/keep links_count 2",
    )
    run("content", "unsupported offline state", f"set_inode_field {home}/keep size 1")
