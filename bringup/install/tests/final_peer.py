# SPDX-License-Identifier: MIT
"""Prepare final boot from the same generated installation and retained MSR1."""

from dataclasses import replace
import os
from pathlib import Path
import shutil
import sys
from unittest.mock import patch

import final_boot as fb
import installer
import preserve
import return_reader_guest as f
import whole_peer as whole

ROOT = Path.cwd()


def evidence() -> fb.Evidence:
    pins = whole.operation()
    assert pins.final == Path("boot.receipt").read_text()
    assert pins.measurement == f.digest(whole.REPORT.read_bytes())
    return fb.Evidence(
        pins.geometry, pins.installed, pins.manifest, pins.spec, pins.final, pins.links
    )


def prepared(pins: fb.Evidence) -> fb.Prepared:
    return fb.prepare(f.IMAGES.resolve(), f.SAVED, ROOT, f.FRAME, pins)


def approve(controls: bool) -> None:
    assert Path("boot").read_bytes() == f.paired()
    pins = evidence()
    if controls:
        refuse_changed(pins)
    op = prepared(pins)
    assert op.operation.endswith(
        whole.REPORT.read_bytes()[192:224] + Path("context").read_bytes()
    )
    Path("operation").write_bytes(op.operation)
    Path("approved").write_bytes(installer.sha(op.operation))


def refuse_changed(pins: fb.Evidence) -> None:
    for field in ("installed", "geometry", "manifest", "spec", "final"):
        try:
            prepared(replace(pins, **{field: "0" * 64}))
        except ValueError:
            continue
        raise AssertionError(field)


def transfer(case: str) -> None:
    op = prepared(evidence())
    assert installer.sha(op.operation) == Path("approved").read_bytes()
    key = Path("key").read_bytes()
    if case == "purpose":
        op = replace(op, operation=Path("boot.plan").read_bytes())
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
        if data == b"." and case == "ack-send-failed":
            raise BrokenPipeError
        real(fd, data)

    with (
        whole.ready() as peer,
        patch.object(fb, "send", send),
        patch.object(fb, "read", read),
    ):
        try:
            receipt = op.transfer(peer, key)
        except (OSError, EOFError, ValueError) as error:
            assert case not in ("success", "ack-discarded")
            if case == "late-host":
                assert calls == 3 and str(error) == "changed final boot evidence"
                (ROOT / "held.spec").replace(ROOT / "state.spec")
            if case == "purpose":
                assert (
                    calls == 1 and str(error) == "wrong final boot purpose or operation"
                )
            if case in ("disconnect", "wrong-contact"):
                assert calls == 4
            if case == "ack-send-failed":
                assert calls == 5 and isinstance(error, BrokenPipeError)
            return
        assert case in ("success", "ack-discarded")
        Path("receipt").write_bytes(receipt)


if __name__ == "__main__":
    os.umask(0o077)
    assert (
        __debug__
        and (ROOT / "generated-only").is_file()
        and not ROOT.stat().st_mode & 0o077
    )
    with patch.object(preserve, "CAPACITY", f.SIZE + 69_017_600):
        match sys.argv[1]:
            case "approve" | "controls":
                approve(sys.argv[1] == "controls")
            case case:
                transfer(case)
