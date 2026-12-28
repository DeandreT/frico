# SPDX-License-Identifier: MIT
"""Only the generated, private directory created by whole_return.rs."""

from dataclasses import replace
import os
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
from unittest.mock import patch

import installer
from installer import sha
import preserve
from provision import file_hash
import return_reader_guest as f
from state_spec import parse
from whole_return import Operation, Prepared, prepare

HERE = Path.cwd()
GEOMETRY = f.IMAGES / "geometry.txt"
REPORT = Path("measurement.bin")
LINKS = bytes((2, 0, 3, 1, 5, 4))


def setup() -> None:
    spec = f.prepare_pair()
    for role in f.NAMES[1:5]:
        shutil.copyfile(f.IMAGES / f"{role}.img", role)
    Path("other").write_bytes(os.urandom(2 << 20))
    shutil.copyfile(f.DATA, "userdata")
    for role in ("userdata", "boot"):
        raw = installer.inspected_plan(
            HERE, f.FRAME, GEOMETRY, role == "boot", state_spec_sha256=sha(spec).hex()
        )
        Path(role + ".plan").write_bytes(raw)


def install(role: str) -> None:
    boot = role == "boot"
    raw = Path(role + ".plan").read_bytes()
    installer.feed(
        0,
        installer.payload(HERE, boot),
        raw,
        Path(role + ".key").read_bytes(),
        boot,
        state_spec_sha256=file_hash(Path("state.spec")),
    )
    Path(role + ".receipt").write_text(sha(raw).hex())


def baseline() -> None:
    assert Path("boot").read_bytes() == f.paired()
    data = Path("userdata")
    pristine = Path("state.ext4").read_bytes()
    assert data.read_bytes() == pristine + f.DATA.read_bytes()[f.SIZE :]
    # Use the installed ext4 in place. No loop device or mount.
    Path("witness").write_bytes(os.urandom(12 << 20))
    subprocess.run(["debugfs", "-w", "-R", "write witness /used", data], check=True)
    assert (
        subprocess.check_output(["debugfs", "-R", "cat /used", data])
        == Path("witness").read_bytes()
    )
    used = data.read_bytes()
    assert (
        used[: f.CUT] != pristine[: f.CUT]
        and used[f.CUT : f.END] != pristine[f.CUT : f.END]
    )
    shutil.copyfile(data, "baseline")
    pins = f.load("capture")
    values = [
        pins["geometry"],
        pins["installed"],
        pins["manifest"],
        file_hash(Path("state.spec")),
        Path("boot.receipt").read_text(),
    ]
    # Encode the observer candidate's exact plan + MSR1, from independent
    # closed-file reads. The tag identifies this measurement, not the unit.
    refs = b"".join(
        struct.pack(
            "<Q32s", Path(role).stat().st_size, bytes.fromhex(file_hash(Path(role)))
        )
        for role in ("boot", "recovery", "dtbo", "vbmeta")
    )
    request = (
        os.urandom(16)
        + refs
        + struct.pack("<QQ", f.SIZE, f.CUT)
        + sha(bytes.fromhex("".join(values)))
    )
    sb = used[1024:2048]
    layout = sb[56:58] + sb[104:120] + sb[24:28] + sb[4:8] + sb[336:340]
    fields = [
        used,
        layout,
        sb,
        used[: f.SIZE],
        used[: f.CUT],
        used[f.CUT : f.END],
        used[f.END : f.SIZE],
        used[f.SIZE :],
    ]
    report = struct.pack(
        "<4s32s32s6sQ",
        b"MSR1",
        sha(request),
        sha(GEOMETRY.read_bytes()),
        LINKS,
        f.TOTAL,
    )
    REPORT.write_bytes(request + report + b"".join(map(sha, fields)))
    f.save(
        "retained",
        dict(
            zip(
                ("geometry", "installed", "manifest", "spec", "final", "measurement"),
                [*values, file_hash(REPORT)],
                strict=True,
            )
        ),
    )
    proof = operation()
    for field in (
        "measurement",
        "manifest",
        "spec",
        "final",
        "installed",
        "geometry",
        "links",
        "cut",
    ):
        bad = replace(
            proof,
            **{
                field: (
                    bytes(range(6))
                    if field == "links"
                    else installer.BLOCK
                    if field == "cut"
                    else "0" * 64
                )
            },
        )
        try:
            checked(bad)
        except ValueError:
            continue
        raise AssertionError(field)
    prepared = checked(proof)
    Path("context").write_bytes(prepared.context)
    Path("wire").write_bytes(prepared.wire)
    Path("original").write_bytes(prepared.original)
    assert prepared.wire[
        installer.HEADER.size + 32 : installer.HEADER.size + 64
    ] == bytes(32)
    assert prepared.wire[-32:] == sha(used[f.SIZE :])
    assert parse(Path("state.spec").read_bytes()).prefix == f.SIZE


def operation() -> Operation:
    p = f.load("retained")
    return Operation(
        p["geometry"],
        p["installed"],
        p["manifest"],
        p["spec"],
        p["final"],
        p["measurement"],
        LINKS,
        f.CUT,
    )


def checked(op: Operation) -> Prepared:
    return prepare((HERE / "images"), f.SAVED, HERE, f.FRAME, REPORT, op)


def stream(case: str) -> None:
    prepared = checked(operation())
    assert prepared.wire == Path("wire").read_bytes()
    with socket.socket(fileno=0) as peer:
        try:
            prepared.send(peer, Path("return.key").read_bytes())
        except (BrokenPipeError, ConnectionResetError, EOFError):
            assert case != "success"
            return
        assert case == "success"
        Path("data.receipt").write_text(sha(prepared.wire).hex())


if __name__ == "__main__":
    os.umask(0o077)
    assert Path("generated-only").is_file() and not HERE.stat().st_mode & 0o077
    with patch.object(preserve, "CAPACITY", f.TOTAL):
        match sys.argv[1]:
            case "setup":
                setup()
            case "userdata" | "boot":
                install(sys.argv[1])
            case "baseline":
                baseline()
            case case:
                stream(case)
