# SPDX-License-Identifier: MIT
"""Same boot bytes, two authenticated installations and distinct MSR1 bindings."""

from argparse import Namespace
from dataclasses import replace
from functools import partial
import os
from pathlib import Path
import socket
import subprocess
import sys
from unittest import TestCase
from unittest.mock import patch

import boot_update
import final_boot
import installer
import measure
import preserve
from provision import file_hash
import receive
import return_reader_guest as f
import whole_peer as w
import whole_return

FULL = Path("full.measurement")
check = TestCase()


def args(op: whole_return.Operation) -> Namespace:
    return Namespace(
        images=f.IMAGES.resolve(),
        media=w.HERE,
        frame=f.FRAME,
        geometry_sha256=op.geometry,
        installed_sha256=op.installed,
        manifest_sha256=op.manifest,
        spec_sha256=op.spec,
        final_sha256=op.final,
        cut=op.cut,
    )


def final(op: whole_return.Operation) -> final_boot.Prepared:
    pins = final_boot.Evidence(
        op.geometry,
        op.installed,
        op.manifest,
        op.spec,
        op.final,
        op.links,
        stock_suffix=op.stock_suffix,
    )
    return final_boot.prepare(f.IMAGES.resolve(), f.SAVED, w.HERE, f.FRAME, pins)


def whole(op: whole_return.Operation, path: Path) -> whole_return.Prepared:
    return whole_return.prepare(f.IMAGES.resolve(), f.SAVED, w.HERE, f.FRAME, path, op)


def update(old: whole_return.Operation) -> None:
    a = args(old)
    a.root = f.FRAME
    a.capture_sha256 = old.installed
    a.state_spec_sha256 = old.spec
    a.boot_sha256 = file_hash(Path("boot.img"))
    payload, plan = boot_update.delivery(a)
    assert len(payload) > Path("boot.img").stat().st_size
    assert payload == Path("boot").read_bytes()
    send_update(payload, plan, old.spec)


def send_update(payload: bytes, plan: bytes, spec: str) -> None:
    Path("full.payload").write_bytes(payload)
    Path("full.plan").write_bytes(plan)
    with w.ready() as peer:
        peer.setblocking(False)
        installer.feed(
            peer.fileno(),
            Path("full.payload"),
            plan,
            Path("full.key").read_bytes(),
            True,
            state_spec_sha256=spec,
        )
    Path("full.receipt").write_text(installer.sha(plan).hex())


def observe(a: Namespace) -> None:
    a.stock_suffix = True
    geometry, expected, _ = measure.reference(a)
    request = os.urandom(16) + expected
    Path("measure.plan").write_bytes(request)
    recipient = Path("recipient")
    recipient.rename("ordinary-recipient")
    recipient.mkdir()
    receive.prepare(recipient)
    local, remote = socket.socketpair()
    with (
        local,
        remote,
        subprocess.Popen(
            [os.environ["RETURN_OBSERVER"]], stdin=remote.fileno()
        ) as child,
    ):
        remote.close()
        observed = measure.exchange(local.fileno(), recipient, request, geometry)
        assert child.wait(timeout=10) == 0
    FULL.write_bytes(request + observed)
    flags = [
        "measure.py",
        "compare",
        "--stock-suffix",
        "--preserved",
        str(f.SAVED.resolve()),
        "--report",
        str(FULL.resolve()),
        "--report-sha256",
        file_hash(FULL),
    ]
    for name, value in vars(a).items():
        if name != "stock_suffix":
            flags.extend(["--" + name.replace("_", "-"), str(value)])
    with patch.object(sys, "argv", flags):
        assert measure.main() == 0


def compare(old: whole_return.Operation, new: whole_return.Operation) -> None:
    geometry, ordinary, _ = measure.reference(args(old))
    assert ordinary == w.REPORT.read_bytes()[16:224]
    original = final(old)
    assert new.final != old.final
    for wrong in (replace(new, stock_suffix=False), replace(old, stock_suffix=True)):
        a = args(wrong)
        a.stock_suffix = wrong.stock_suffix
        for call in (
            partial(measure.reference, a),
            partial(w.checked, wrong),
            partial(final, wrong),
        ):
            with check.assertRaisesRegex(
                ValueError, "wrong final boot installation receipt"
            ):
                call()
    observe(args(new))
    expected = FULL.read_bytes()[16:224]
    assert expected[:-32] == ordinary[:-32] and expected[-32:] != ordinary[-32:]
    assert FULL.read_bytes()[306:] == w.REPORT.read_bytes()[306:]
    with check.assertRaises(ValueError):
        measure.retained(w.REPORT.resolve(), old.measurement, geometry, expected)
    with check.assertRaisesRegex(ValueError, "measurement context mismatch"):
        w.checked(new)
    op = replace(new, measurement=file_hash(FULL))
    data = whole(op, FULL)
    boot = final(op)
    assert data.context == Path("context").read_bytes()
    assert boot.operation.endswith(expected[-32:] + data.context)
    assert original.operation != boot.operation
    Path("operation").write_bytes(boot.operation)
    for name in ("boot", "recovery", "dtbo", "vbmeta"):
        path = f.IMAGES / f"{name}.img"
        held = path.rename("held.img")
        saved = held.read_bytes()
        path.write_bytes(saved[:-1] + bytes([saved[-1] ^ 1]))
        a = args(op)
        a.stock_suffix = True
        for call in (
            partial(measure.reference, a),
            partial(whole, op, FULL),
            partial(final, op),
        ):
            with check.assertRaises(ValueError):
                call()
        held.replace(path)
    with check.assertRaisesRegex(ValueError, "changed final boot evidence"):
        boot.unchanged()


def run(action: str) -> None:
    old = w.operation()
    if action == "update":
        update(old)
        return
    op = replace(old, final=Path("full.receipt").read_text(), stock_suffix=True)
    if action == "compare":
        compare(old, op)
        return
    op = replace(op, measurement=file_hash(FULL))
    prepared = whole(op, FULL) if action == "data" else final(op)
    transfer(action, prepared)


def transfer(
    action: str, prepared: whole_return.Prepared | final_boot.Prepared
) -> None:
    key = Path("return.key").read_bytes()
    with w.ready() as peer:
        peer.setblocking(False)
        result = prepared.transfer_fd(peer.fileno(), key)
        assert not peer.getblocking()
        os.fstat(peer.fileno())
    if action == "boot":
        assert result == installer.sha(Path("operation").read_bytes())
    else:
        assert action == "data" and result is None


if __name__ == "__main__":
    os.umask(0o077)
    assert (
        __debug__
        and Path("generated-only").is_file()
        and not w.HERE.stat().st_mode & 0o077
    )
    with (
        patch.object(f, "TOTAL", f.SIZE + 69_017_600),
        patch.object(preserve, "CAPACITY", f.TOTAL),
    ):
        run(sys.argv[1])
