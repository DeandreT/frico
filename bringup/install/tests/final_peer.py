# SPDX-License-Identifier: MIT
"""Private generated files only. Model the end of a separate data return."""

from dataclasses import replace
import os
from pathlib import Path
import shutil
import socket
import sys
from unittest.mock import patch

import final_boot as fb
import installer
import preserve
import return_reader_guest as f

ROOT = Path.cwd()
LINKS = bytes([2, 0, 3, 1, 5, 4])


def evidence() -> fb.Evidence:
    pins = f.load("capture")
    return fb.Evidence(
        pins["geometry"],
        pins["installed"],
        pins["manifest"],
        Path("spec.pin").read_text(),
        Path("install.receipt").read_text(),
        LINKS,
    )


def prepared(pins: fb.Evidence) -> fb.Prepared:
    return fb.prepare(f.IMAGES.resolve(), f.SAVED, ROOT, f.FRAME, pins)


def setup() -> None:
    spec = f.prepare_pair()
    Path("spec.pin").write_text(f.digest(spec))
    for role in f.NAMES[1:5]:
        shutil.copyfile(f.IMAGES / f"{role}.img", role)
    Path("other").write_bytes(b"Z" * (2 << 20))
    shutil.copyfile("state.ext4", "userdata")
    with Path("userdata").open("ab") as out:
        out.write(f.DATA.read_bytes()[f.SIZE :])
    raw = installer.inspected_plan(
        ROOT, f.FRAME, f.IMAGES / "geometry.txt", True, state_spec_sha256=f.digest(spec)
    )
    Path("install.plan").write_bytes(raw)


def install() -> None:
    raw = Path("install.plan").read_bytes()
    installer.feed(
        0,
        Path("boot.img"),
        raw,
        Path("key").read_bytes(),
        True,
        state_spec_sha256=Path("spec.pin").read_text(),
    )
    Path("install.receipt").write_text(f.digest(raw))


def returned() -> None:
    assert Path("boot").read_bytes() == f.paired()
    # No data-return protocol here. Supply its completed output as a fixture.
    shutil.copyfile(f.DATA, "userdata")
    pins = evidence()
    for field in ("installed", "geometry", "manifest", "spec", "final"):
        try:
            prepared(replace(pins, **{field: "0" * 64}))
        except ValueError:
            continue
        raise AssertionError(field)
    op = prepared(pins)
    Path("operation").write_bytes(op.operation)
    Path("approved").write_bytes(installer.sha(op.operation))


def transfer(case: str) -> None:
    op = prepared(evidence())
    assert installer.sha(op.operation) == Path("approved").read_bytes()
    key = Path("key").read_bytes()
    if case == "purpose":
        op = replace(op, operation=Path("install.plan").read_bytes())
    if case == "payload":
        op = replace(op, boot=op.boot[:-1] + b"?")
    real = fb.send
    receive = fb.read
    calls = 0

    def read(fd: int, size: int, timeout: int = 90) -> bytes:
        data = receive(fd, size, timeout)
        if case == "late-host" and timeout == 7200:
            # Same bytes, new file after the live scan. Restore it after refusal.
            path = ROOT / "state.spec"
            path.rename(ROOT / "held.spec")
            shutil.copyfile(ROOT / "held.spec", path)
        return data

    def send(fd: int, data: bytes) -> None:
        nonlocal calls
        calls += 1
        # The generated boot fits in one transmitted chunk.
        if calls == 4:
            if case == "disconnect":
                raise BrokenPipeError
            if case == "wrong-contact":
                data = bytes(32)
        if data == b"." and case == "lost-ack":
            raise BrokenPipeError
        real(fd, data)

    with (
        socket.socket(fileno=0) as peer,
        patch.object(fb, "send", send),
        patch.object(fb, "read", read),
    ):
        try:
            receipt = op.transfer(peer, key)
        except (OSError, EOFError, ValueError) as error:
            assert case != "success"
            if case == "late-host":
                assert calls == 3 and str(error) == "changed final boot evidence"
                (ROOT / "held.spec").replace(ROOT / "state.spec")
            if case == "purpose":
                assert (
                    calls == 1 and str(error) == "wrong final boot purpose or operation"
                )
            if case in ("disconnect", "wrong-contact"):
                assert calls == 4
            if case == "lost-ack":
                assert calls == 5
            return
        assert case == "success"
        Path("receipt").write_bytes(receipt)


if __name__ == "__main__":
    os.umask(0o077)
    assert (
        __debug__
        and (ROOT / "generated-final").is_file()
        and not ROOT.stat().st_mode & 0o077
    )
    with patch.object(preserve, "CAPACITY", f.TOTAL):
        match sys.argv[1]:
            case "setup":
                setup()
            case "install":
                install()
            case "returned":
                returned()
            case case:
                transfer(case)
