# SPDX-License-Identifier: MIT
"""Generated local peers for the native paired boot and return comparison."""

from argparse import Namespace
from contextlib import ExitStack, nullcontext
from dataclasses import replace
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
from unittest import TestCase
from unittest.mock import patch

import backup
import boot_update
import final_boot
import frame_plan
import frame_sender
from frame_wire import Expected
from installer import sha
import measure
from pack import wrap_boot
import paired_suffix as suffix
import preserve
from provision import file_hash
import receive
import return_reader_guest as f
from storage import verity_digest
import whole_peer as w
import whole_return

SOURCE = sha(b"generated Frame selection")
CANDIDATE = Path("candidate")
LINKS = tuple((f"sd{chr(97 + i)}", lun) for i, lun in enumerate(w.LINKS))
check = TestCase()


def send_file(old: whole_return.Operation) -> None:
    CANDIDATE.write_bytes(b"B" * 8192)
    expected = Expected(8192, sha(b"B" * 8192), bytes.fromhex(verity_digest(CANDIDATE)))
    candidate = frame_plan.Candidate(SOURCE, expected)
    pins = frame_plan.Predecessor(
        old.geometry,
        old.installed,
        old.spec,
        old.final,
        file_hash(f.FRAME),
        LINKS,
        old.stock_suffix,
    )
    images = f.IMAGES.resolve()
    raw = frame_plan.prepare(
        CANDIDATE, candidate, images=images, media=w.HERE, frame=f.FRAME, pins=pins
    )
    send = frame_sender.prepare(
        CANDIDATE,
        candidate,
        reviewed=raw,
        images=images,
        media=w.HERE,
        frame=f.FRAME,
        pins=pins,
    )
    previous = suffix.args(old)
    previous.stock_suffix = old.stock_suffix
    _, _, installed = frame_plan._binding(pins, *measure.paired_references(previous))
    Path("binding").write_bytes(SOURCE + installed)
    Path("verity").write_bytes(expected.measurement)
    Path("file.plan").write_bytes(raw)
    with w.ready() as peer:
        peer.setblocking(False)
        outcome = send(
            peer.fileno(),
            Path("file.key").read_bytes(),
            before_write=lambda: Path("attempt").touch(exist_ok=False),
        )
    assert Path("attempt").is_file()
    Path("file.receipt").write_bytes(outcome.plan_sha256)


def prepare(media: Path, measured: bool, old: whole_return.Operation) -> None:
    if measured and media.name == "B":
        from measured_root import MeasuredRoot, bind
        from test_measured_pack import GeneratedPack

        selected = MeasuredRoot(8192, file_hash(CANDIDATE), verity_digest(CANDIDATE))
        state = Path("state.spec")
        bound = bind(state.read_bytes(), old.spec, selected)
        with ExitStack() as stack:
            GeneratedPack(
                stack,
                CANDIDATE,
                selected,
                state,
                old.spec,
                kernel=b"K" * 16384,
                dtb=b"dt",
            ).write(media)
        assert file_hash(state) == old.spec
        assert (media / "state.spec").read_bytes() == bound.state_spec
        assert (media / "state.spec.sha256").read_text() == sha(
            bound.state_spec
        ).hex() + "\n"
        assert (media / "root.sha256").read_text() == selected.sha256 + "\n"
        assert not (media / "state.ext4").exists()
        return
    media.mkdir()
    if media.name == "A":
        for name in ("boot.img", "initramfs.gz", "state.spec"):
            shutil.copyfile(name, media / name)
        Path("ordinary-recipient").rename("first-recipient")
        suffix.FULL.rename("B.measurement")
        Path("full.receipt").rename("B.receipt")
    else:
        for name in ("state.spec", "initramfs.gz"):
            shutil.copyfile(name, media / name)
    if not measured:
        shutil.copyfile("state.ext4", media / "state.ext4")
    if media.name == "B":
        wrap_boot(media, b"K" * 16384, b"dt", (media / "initramfs.gz").read_bytes())


def update(a: Namespace, measured: bool, old: whole_return.Operation) -> None:
    a.root = a.frame
    a.capture_sha256 = old.installed
    a.state_spec_sha256 = a.spec_sha256
    a.boot_sha256 = file_hash(a.media / "boot.img")
    if measured:
        a.original_mode = "stock-suffix"
        a.original_receipt = old.final
        a.selection = "original"
        assert not (a.media / "state.ext4").exists()
        if a.media.name == "B":
            a.selection = "delivered"
            a.original_media = w.HERE
            a.original_root = f.FRAME
            a.original_spec_sha256 = old.spec
            a.original_root_sha256 = file_hash(f.FRAME)
            a.placement = [f"{disk}:{lun}" for disk, lun in LINKS]
            a.provenance_sha256 = SOURCE.hex()
            a.root_bytes = 8192
            a.root_sha256 = file_hash(CANDIDATE)
            a.root_verity = verity_digest(CANDIDATE)
            a.published_plan_sha256 = Path("file.receipt").read_bytes().hex()
            # The generated file peer models the publication boundary only.
            a.confirmed_publication = True
            for field, wrong in (
                ("published_plan_sha256", old.final),
                ("state_spec_sha256", old.spec),
                ("root_verity", a.root_sha256),
                ("confirmed_publication", False),
            ):
                with patch.object(a, field, wrong), check.assertRaises(ValueError):
                    boot_update.delivery(a)
        with (
            patch.object(a, "original_mode", "canonical"),
            check.assertRaises(ValueError),
        ):
            boot_update.delivery(a)
        with (
            patch.object(
                a, "original_receipt", Path("file.receipt").read_bytes().hex()
            ),
            check.assertRaises(ValueError),
        ):
            boot_update.delivery(a)
    payload, plan = boot_update.delivery(a)
    suffix.send_update(payload, plan, a.spec_sha256)


def capture_linux(root: Path, geometry: bytes, pins: bytes) -> None:
    root.mkdir(mode=0o700)
    receive.prepare(root)
    plan = os.urandom(16) + pins
    (root / "backup.plan").write_bytes(plan)
    local, remote = socket.socketpair()
    with (
        local,
        remote,
        subprocess.Popen(
            [os.environ["RETURN_OBSERVER"], root.name], stdin=remote.fileno()
        ) as child,
    ):
        remote.close()
        result = backup.capture(
            root, geometry, plan, lambda: nullcontext(local.fileno())
        )
        assert result.receipt_queued and child.wait(timeout=10) == 0
    saved = root / "preserved"
    assert file_hash(saved / "manifest.json") == result.manifest_pin
    assert file_hash(saved / "userdata.img") == file_hash(Path("baseline"))
    assert file_hash(f.DATA) != file_hash(saved / "userdata.img")


def compare(
    a: Namespace, old: whole_return.Operation, op: whole_return.Operation
) -> None:
    suffix.observe(a)
    geometry, pins, state = measure.paired_references(a)
    assert state.encode() == (a.media / "state.spec").read_bytes()
    assert pins[8:40] == sha(Path("boot").read_bytes())
    linux = Namespace(
        **vars(a), paired_linux=True, root=w.HERE / f"linux-{a.media.name}"
    )
    saved_geometry, saved_pins, binding = backup._references(linux)
    assert (saved_geometry, saved_pins) == (geometry, pins)
    assert binding == sha(
        b"\x01" + bytes.fromhex(op.geometry + op.installed + op.spec + op.final)
    )
    stale = [w.operation().final, Path("file.receipt").read_bytes().hex()]
    if old.stock_suffix:
        if a.media.name == "B":
            stale.append(old.final)
        else:
            # Reinstalling identical A bytes in the same mode repeats the plan ID.
            assert old.final == op.final
    reports = [w.REPORT]
    if a.media.name == "A":
        stale.append(Path("B.receipt").read_text())
        reports.append(Path("B.measurement"))
    assert op.final not in stale
    invalid = [(receipt, True) for receipt in stale]
    invalid.append((op.final, False))
    for wrong, mode in invalid:
        bad = Namespace(**vars(linux))
        bad.final_sha256 = wrong
        bad.stock_suffix = mode
        for verify in (measure.paired_references, backup._references):
            with check.assertRaises(ValueError):
                verify(bad)
    _, expected, _ = measure.reference(a)
    for path in reports:
        pin = file_hash(path)
        with check.assertRaises(ValueError):
            measure.retained(path.resolve(), pin, geometry, expected)
        with check.assertRaisesRegex(ValueError, "measurement context mismatch"):
            whole_return.prepare(
                a.images, f.SAVED, a.media, a.frame, path, replace(op, measurement=pin)
            )
    capture_linux(linux.root, geometry, saved_pins)
    with check.assertRaises(ValueError):
        final_boot.prepare(
            a.images,
            linux.root / "preserved",
            a.media,
            a.frame,
            final_boot.Evidence(
                op.geometry,
                op.installed,
                op.manifest,
                op.spec,
                op.final,
                op.links,
                True,
            ),
        )


def run(mode: str, generation: str, action: str) -> None:
    old = w.operation()
    measured = mode == "measured"
    if measured:
        old = replace(old, final=Path("initial.receipt").read_text(), stock_suffix=True)
    media = w.HERE / generation
    if action == "file":
        return send_file(old)
    if action == "prepare":
        return prepare(media, measured, old)
    a = suffix.args(old)
    a.media = media
    a.frame = Path("delivered") if measured and generation == "B" else f.FRAME
    a.spec_sha256 = file_hash(media / "state.spec")
    if measured and generation == "B":
        assert a.spec_sha256 == (media / "state.spec.sha256").read_text().strip()
    assert (a.spec_sha256 != old.spec) == (measured and generation == "B")
    if action == "update":
        return update(a, measured, old)
    a.final_sha256 = Path("full.receipt").read_text()
    op = replace(old, spec=a.spec_sha256, final=a.final_sha256, stock_suffix=True)
    if action == "compare":
        compare(a, old, op)
    op = replace(op, measurement=file_hash(suffix.FULL))
    if action in ("compare", "data"):
        data = whole_return.prepare(a.images, f.SAVED, media, a.frame, suffix.FULL, op)
        if action == "data":
            return suffix.transfer(action, data)
        assert data.wire == Path("wire").read_bytes()
        Path("context").write_bytes(data.context)
    evidence = final_boot.Evidence(
        op.geometry, op.installed, op.manifest, op.spec, op.final, op.links, True
    )
    boot = final_boot.prepare(a.images, f.SAVED, media, a.frame, evidence)
    if action == "boot":
        return suffix.transfer(action, boot)
    assert action == "compare" and boot.operation.endswith(Path("context").read_bytes())
    Path("operation").write_bytes(boot.operation)


if __name__ == "__main__":
    os.umask(0o077)
    assert (
        __debug__
        and Path("generated-only").is_file()
        and not w.HERE.stat().st_mode & 0o077
    )
    mode, generation, action = sys.argv[1:]
    assert mode in ("measured", "repack") and generation in ("A", "B")
    with (
        patch.object(f, "TOTAL", f.SIZE + 69_017_600),
        patch.object(preserve, "CAPACITY", f.TOTAL),
        patch.object(frame_plan, "CAPACITY", f.TOTAL),
    ):
        run(mode, generation, action)
