# SPDX-License-Identifier: MIT
"""Generated input records for the separate ARM64 maintenance PID 1."""

import gzip
from pathlib import Path
import stat
import struct
import subprocess

from frame_admission_guest import GEOMETRY, inputs
from frame_wire import TEST_KEY
from frico_vm.initramfs import CpioEntry, encode_cpio_newc
from installer import sha
from state_spec import StateSpec


def records(state: StateSpec, case: str) -> bytes:
    local = inputs(case, state)
    plan = local["frame.plan"]
    pin = local["frame.pin"]
    if case in ("boot", "userdata"):
        plan = b"FRICOI02" + bytes([int(case == "boot")]) + plan[9:]
        pin = sha(plan)
    trust = (
        struct.pack(
            "<8sQQ32s32s32s32s",
            b"FRICOT01",
            61440 if case == "length" else 65536,
            4096,
            pin,
            sha(b"C" * 4096),
            local["candidate.measurement"],
            sha(GEOMETRY),
        )
        + local["frame.binding"]
    )
    files = {"frame.plan": plan, "frame.key": TEST_KEY, "frame.trust": trust}
    if case == "mixed":
        files["install.plan"] = plan
    elif case == "mixed-raw":
        files = {"install.plan": plan, "install.key": TEST_KEY, "frame.trust": trust}
    elif case == "raw":
        files = {"install.plan": plan, "install.key": TEST_KEY}
    elif case == "short":
        files["frame.trust"] = trust[:151]
    elif case == "trailing":
        files["frame.trust"] += b"\0"
    elif case == "zero":
        files["frame.key"] = bytes(32)
    elif case == "wrong-size":
        files["frame.key"] += b"x"
    elif case == "measurement":
        files["frame.trust"] = trust[:88] + sha(b"different") + trust[120:]
    entries = [
        CpioEntry(name, stat.S_IFREG | 0o400, data) for name, data in files.items()
    ]
    return gzip.compress(encode_cpio_newc(entries))


def check_inputs(
    work: Path, command: list[str], state: StateSpec, base: bytes, raw: bytes
) -> None:
    disks = {path: path.read_bytes() for path in work.glob("lun*.raw")}
    for case, reason in {
        "mixed": b"mixed installer inputs",
        "mixed-raw": b"mixed installer inputs",
        "raw": b"plan version",
        "boot": b"Frame Admission: Frame operation",
        "userdata": b"Frame Admission: Frame operation",
        "short": b"Frame trust header",
        "zero": b"invalid Frame key",
        "wrong-size": b"invalid Frame input attributes",
        "table": b"Frame Admission: unapproved Frame operation",
        "trailing": b"Frame Admission: Frame binding",
        "measurement": b"Frame Admission: Frame binding",
        "placement": b"Frame Admission: Frame placement",
        "length": b"Frame Admission: root attributes",
    }.items():
        init = raw if case in ("raw", "mixed-raw") else base
        (work / "init.gz").write_bytes(init + records(state, case))
        log = subprocess.check_output(
            command, cwd=work, stdin=subprocess.DEVNULL, timeout=90
        )
        if (
            b"installer services retired" not in log
            or b"stopped: " + reason not in log
            or b"receipt acknowledged" in log
            or any(p.read_bytes() != old for p, old in disks.items())
        ):
            raise RuntimeError(case, log[-2048:])
        print("maintenance refused", case, flush=True)
