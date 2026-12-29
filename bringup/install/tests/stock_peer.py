# SPDX-License-Identifier: MIT
"""Private generated MSR1 acquisition followed by a separate stock socket."""

from argparse import Namespace
from dataclasses import replace
import os
from pathlib import Path
import shutil
import sys
from unittest.mock import patch

import installer
import measure
import measure_peer as p
import preserve
import receive
import stock_measure
import stock_measure_peer as fixture
import stock_return
from whole_peer import ready

LINKS = bytes([2, 5, 3, 0, 1, 4])


def run(case: str) -> None:
    fixture.setup()
    saved = p.SAVED
    shutil.copyfile(saved / "userdata.img", p.CURRENT)
    if case in ("zero-short", "zero"):
        # Independently preserve an original with a zero final fragment or
        # a full zero chunk. The following guard location stays nonzero.
        with p.CURRENT.open("r+b") as disk:
            disk.seek(p.CUT if case == "zero-short" else measure.BLOCK)
            disk.write(bytes(p.END - p.CUT if case == "zero-short" else measure.BLOCK))
        saved = fixture.identical_backup()
    end = {
        "original": 0,
        "first": measure.BLOCK,
        "pre": p.END,
        "zero-short": p.END,
        "unknown": p.CUT,
    }.get(case, p.PREFIX)
    with p.CURRENT.open("r+b") as disk, fixture.DISK.open("rb") as stage:
        disk.write(stage.read(end))
        if case == "sector":
            disk.seek(measure.BLOCK)
            with (saved / "userdata.img").open("rb") as original:
                original.seek(measure.BLOCK)
                disk.write(original.read(512))
    if case == "ambiguous":
        saved = fixture.identical_backup()
    shutil.copyfile(saved / "userdata.img", "original")
    shutil.copyfile(p.IMAGES / "boot.img", "paired")
    if case == "boot":
        Path("bad-padding").write_bytes(Path("paired").read_bytes()[:-1] + b"?")
    args = Namespace(
        root=p.FRAME,
        installer=fixture.STAGE,
        images=p.IMAGES,
        preserved=saved,
        media=p.MEDIA,
        root_sha256=p.pin(p.FRAME),
        installed_sha256=p.pin(p.IMAGES / "installed.json"),
        geometry_sha256=p.pin(p.IMAGES / "geometry.txt"),
        state_spec_sha256=p.pin(p.MEDIA / "state.spec"),
        manifest_sha256=p.pin(saved / "manifest.json"),
    )
    geometry, expected, _, unchanged = stock_measure.reference(args)
    plan = os.urandom(16) + expected
    receive.prepare(p.ROOT)
    Path(measure.PLAN).write_bytes(plan)
    os.write(1, b"SCAN!")
    report = measure.exchange(0, p.ROOT, plan, geometry)
    os.close(0)
    unchanged()
    path = Path("observation").absolute()
    path.write_bytes(plan + report)
    pin = p.pin(path)
    try:
        prepared = stock_return.prepare(args, path, pin, LINKS)
    except ValueError as exc:
        assert case in ("ambiguous", "unknown", "sector") and "ambiguous" in str(exc)
        os.write(1, b"STOP!")
        return
    assert prepared.end == end
    Path("table").write_bytes(prepared.table)
    if case == "mismatch":
        prepared = replace(prepared, original=bytes(32))
    send = installer.send
    payload = []

    def fault(fd: int, data: bytes) -> None:
        if len(data) > 4096:
            payload.append(len(data))
            if case == "contact" and len(payload) == 1:
                # Competing edit after authenticated body contact, before
                # the receiver can displace the first chunk.
                with p.CURRENT.open("r+b") as disk:
                    disk.seek(p.TOTAL - 1)
                    disk.write(b"?")
            if case == "interrupt" and len(payload) == 2:
                send(fd, data[:512])
                raise ConnectionAbortedError
        if data == b".":
            if case == "ack-lost":
                return
            if case == "ack-failed":
                raise BrokenPipeError
        send(fd, data)

    with ready() as peer, patch.object(installer, "send", fault):
        try:
            result = prepared.send(peer, Path("key").read_bytes())
        except ValueError as exc:
            assert case == "mismatch" and str(exc) == "wrong installer plan"
            return
        except (EOFError, ConnectionError):
            assert case in (
                "stale",
                "claim",
                "contact",
                "drop",
                "sync",
                "invalidate",
                "late",
                "interrupt",
                "reply",
                "ack-failed",
                "purpose",
                "endpoint",
                "links",
                "boot",
            )
            return
        assert case in (
            "original",
            "first",
            "pre",
            "zero-short",
            "zero",
            "full",
            "ack-lost",
        )
        if case == "pre":
            assert payload == [measure.BLOCK, measure.BLOCK, 4_190_208]
        if case in ("zero-short", "zero"):
            assert payload == [measure.BLOCK, measure.BLOCK]
        if result is not None:
            Path("receipt").write_bytes(result)
        else:
            assert case == "original" and not payload


if __name__ == "__main__":
    assert __debug__ and Path("generated-only").is_file()
    os.umask(0o077)
    with patch.object(preserve, "CAPACITY", p.TOTAL):
        run(sys.argv[1])
