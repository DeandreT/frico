# SPDX-License-Identifier: MIT
"""Known trial snapshots only, inside the generated stock socket test."""

from argparse import Namespace
from collections.abc import Callable
from dataclasses import dataclass
import os
from pathlib import Path
import shutil
import subprocess
import sys
from unittest.mock import patch

import installer
import measure
import measure_peer as p
import preserve
import receive
from state_spec import GUARD
import stock_measure
import stock_measure_peer as fixture
from stock_peer import LINKS
import stock_return
from whole_peer import ready

SAVED = p.SAVED / "userdata.img"
FIRST = Path("trial-one")
SECOND = Path("trial-two")


def edit(source: Path, dest: Path, name: str, payload: bytes) -> None:
    shutil.copyfile(source, dest)
    Path(name).write_bytes(payload)
    subprocess.run(
        ["debugfs", "-w", "-R", f"write {name} /{name}", dest],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    subprocess.run(["e2fsck", "-fn", dest], check=True, stdout=subprocess.DEVNULL)
    assert read_file(dest, name) == payload
    assert dest.read_bytes()[p.END :] == GUARD
    dest.chmod(0o400)


def read_file(image: Path, name: str) -> bytes:
    return subprocess.check_output(["debugfs", "-R", f"cat /{name}", image])


@dataclass(frozen=True)
class Trial:
    # Created from the detached generator output, never from an MSR1 report.
    capture: Path
    manifest: str
    prefix: bytes
    context: bytes
    original: bytes
    links: bytes


def checkpoint(image: Path, context: bytes, original: bytes) -> Trial:
    # Compose the closed fixture before the working file exists. Retain the
    # writer's manifest pin separately, never recompute it from a candidate.
    source = Path("closed")
    shutil.copyfile(SAVED, source)
    with source.open("r+b") as disk, image.open("rb") as body:
        shutil.copyfileobj(body, disk)
    directory, pin = fixture.capture(source, p.ROOT / (image.name + "-backup"))
    source.unlink()
    return Trial(directory, pin, bytes.fromhex(p.pin(image)), context, original, LINKS)


def prepare(
    args: Namespace, trial: Trial, path: Path, pin: str
) -> stock_return.Prepared:
    geometry, context, prefix, unchanged = stock_measure.reference(args)
    evidence = path.read_bytes()
    fields = measure.retained(path, pin, geometry, context)
    measure.check(installer.sha(evidence).hex() == pin)
    measure.check(context == trial.context and fields["links"] == trial.links)
    measure.check(bytes.fromhex(p.pin(SAVED)) == trial.original)
    if fields["whole"] == trial.original:
        # Preserve the original operation's ambiguity checks and verify-only path.
        return stock_return.prepare(args, path, pin, trial.links)
    comparison = Namespace(
        **vars(args),
        report=path,
        report_sha256=pin,
        capture=trial.capture,
        capture_manifest_sha256=trial.manifest,
    )
    assert stock_measure.compare(comparison, geometry, context, prefix) == "unknown"
    try:
        stock_measure.compare_capture(comparison, geometry, context, prefix)
    except ValueError as exc:
        raise ValueError("not the selected trial") from exc
    measure.check(
        fields["prefix"] == trial.prefix and fields["page"] == installer.sha(GUARD)
    )
    return prefix_transfer(geometry, evidence, trial.original, prefix, unchanged)


def prefix_transfer(
    geometry: bytes,
    evidence: bytes,
    original: bytes,
    prefix: int,
    unchanged: Callable[[], None],
) -> stock_return.Prepared:
    table = installer.HEADER.pack(
        stock_return.PURPOSE, 0, prefix, installer.sha(geometry), bytes(16)
    )
    with SAVED.open("rb") as source:
        table += b"".join(digest for digest, _ in stock_return.chunks(source, prefix))
    unchanged()
    return stock_return.Prepared(table, evidence, original, prefix, SAVED, unchanged)


def inputs() -> Namespace:
    return Namespace(
        root=p.FRAME,
        installer=fixture.STAGE,
        images=p.IMAGES,
        preserved=p.SAVED,
        media=p.MEDIA,
        root_sha256=p.pin(p.FRAME),
        installed_sha256=p.pin(p.IMAGES / "installed.json"),
        geometry_sha256=p.pin(p.IMAGES / "geometry.txt"),
        state_spec_sha256=p.pin(p.MEDIA / "state.spec"),
        manifest_sha256=p.pin(p.SAVED / "manifest.json"),
    )


def run(case: str) -> None:
    fixture.setup()
    p.CURRENT.unlink()
    args = inputs()
    geometry, context, prefix, unchanged = stock_measure.reference(args)
    assert prefix == p.PREFIX
    shutil.copyfile(SAVED, "original")
    shutil.copyfile(p.IMAGES / "boot.img", "paired")
    first_data = b"first trial\n" + os.urandom(5 << 20)
    edit(fixture.DISK, FIRST, "first-data", first_data)
    edit(FIRST, SECOND, "second-data", os.urandom(65536))
    assert read_file(SECOND, "first-data") == first_data
    original = bytes.fromhex(p.pin(SAVED))
    first, second = (checkpoint(image, context, original) for image in (FIRST, SECOND))
    assert first.prefix != second.prefix and first.manifest != second.manifest
    selected = first if case in ("used-one", "expired") else second
    candidate = first if case == "used-one" else second
    if case == "foreign":
        image = Path("unrelated")
        edit(fixture.DISK, image, "unrelated-data", os.urandom(65536))
        candidate = checkpoint(image, context, original)
    receive.prepare(p.ROOT)
    plan = os.urandom(16) + context
    Path(measure.PLAN).write_bytes(plan)
    # The Rust owner retains both checkpoints before the candidate exists.
    os.write(1, b"SEAL!")
    assert os.read(0, 1) == b"+"
    shutil.copyfile(
        SAVED if case == "original" else candidate.capture / "userdata.img", p.CURRENT
    )
    if case == "tail":
        with p.CURRENT.open("r+b") as target:
            target.seek(p.TOTAL - 1)
            target.write(b"?")
    if case == "boot":
        Path("bad-padding").write_bytes(Path("paired").read_bytes()[:-1] + b"?")
    os.write(1, b"SCAN!")
    report = measure.exchange(0, p.ROOT, plan, geometry)
    os.close(0)
    unchanged()

    def admit(request: bytes, result: bytes, name: str) -> stock_return.Prepared:
        path = p.ROOT / name
        path.write_bytes(request + result)
        if name == "observation" and case in ("expired", "foreign"):
            # Even genuine agreement with a different full capture cannot
            # substitute that capture for the earlier selection.
            stock_measure.compare_capture(
                Namespace(
                    **vars(args),
                    report=path,
                    report_sha256=p.pin(path),
                    capture=candidate.capture,
                    capture_manifest_sha256=candidate.manifest,
                ),
                geometry,
                context,
                prefix,
            )
        return prepare(args, selected, path, p.pin(path))

    try:
        prepared = admit(plan, report, "observation")
    except ValueError as exc:
        assert (
            case in ("expired", "foreign", "tail")
            and str(exc) == "not the selected trial"
        )
        os.write(1, b"STOP!")
        return
    Path("table").write_bytes(prepared.table)
    send = installer.send
    blocks = 0

    def transmit(fd: int, data: bytes) -> None:
        nonlocal blocks
        if len(data) == measure.BLOCK:
            blocks += 1
            if case == "interrupt" and blocks == 2:
                send(fd, data[:512])
                raise ConnectionAbortedError
        send(fd, data)

    with ready() as peer, patch.object(installer, "send", transmit):
        try:
            receipt = prepared.send(peer, Path("key").read_bytes())
        except (EOFError, ConnectionError):
            assert case in ("boot", "revert", "interrupt", "reply")
        else:
            assert case in ("used-one", "used-two", "original")
            if receipt is not None:
                Path("receipt").write_bytes(receipt)
            else:
                assert case == "original" and blocks == 0

    if case in ("interrupt", "reply"):
        # New protected read only. Neither outcome retries the transfer.
        fresh = os.urandom(16) + context
        Path("rescan").write_bytes(fresh)
        with ready() as reader:
            report = measure.exchange(reader.fileno(), p.ROOT, fresh, geometry)
        try:
            result = admit(fresh, report, "after")
        except ValueError as exc:
            assert case == "interrupt" and str(exc) == "not the selected trial"
        else:
            assert case == "reply" and result.end == 0


if __name__ == "__main__":
    assert __debug__ and Path("generated-only").is_file()
    os.umask(0o077)
    with patch.object(preserve, "CAPACITY", p.TOTAL):
        run(sys.argv[1])
