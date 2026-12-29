# SPDX-License-Identifier: MIT
"""Generated board, private sockets and disposable closed ext4 edits only."""

from collections.abc import Generator
from contextlib import contextmanager, redirect_stdout
from io import StringIO
import os
from pathlib import Path
import shutil
import sys
from unittest.mock import patch

import backup
import installer
import measure
import measure_peer as p
import pack
import preserve
from provision import embedded
import receive
import stock_measure
import stock_measure_peer as fixture
from stock_peer import LINKS
import stock_recovery as host
from used_stock_peer import FIRST, SAVED, SECOND, checkpoint, edit, inputs
from whole_peer import ready


def run(case: str) -> None:
    fixture.setup()
    p.CURRENT.unlink()
    args = inputs()
    geometry, context, _, unchanged = stock_measure.reference(args)
    shutil.copyfile(p.IMAGES / "boot.img", "paired")
    edit(fixture.DISK, FIRST, "first", os.urandom(5 << 20))
    edit(FIRST, SECOND, "second", os.urandom(65536))
    original = bytes.fromhex(p.pin(SAVED))
    first, second = (checkpoint(image, context, original) for image in (FIRST, SECOND))
    chosen = first if case == "expired" else second
    receive.prepare(p.ROOT)
    plan = os.urandom(16) + context
    Path(measure.PLAN).write_bytes(plan)
    os.write(1, b"SEAL!")
    assert os.read(0, 1) == b"+"
    shutil.copyfile(
        SAVED if case == "original" else second.capture / "userdata.img", p.CURRENT
    )
    if case in ("tail", "hole"):
        with p.CURRENT.open("r+b") as disk:
            disk.seek(p.TOTAL - 1 if case == "tail" else measure.BLOCK)
            disk.write(b"?" if case == "tail" else b"E" * 512)
    if case == "boot":
        Path("bad-padding").write_bytes(Path("paired").read_bytes()[:-1] + b"?")
    os.write(1, b"SCAN!")
    report = p.ROOT / "observation"
    report.write_bytes(plan + measure.exchange(0, p.ROOT, plan, geometry))
    os.close(0)
    unchanged()
    kit = p.ROOT / "kit"
    init = p.ROOT / "init"
    init.write_bytes(b"\x7fELF" + host.MARKER)
    args.capture = chosen.capture
    args.capture_manifest_sha256 = chosen.manifest
    args.report = report
    args.report_sha256 = p.pin(report)
    args.links = LINKS.hex()
    args.init = init
    args.init_sha256 = p.pin(init)
    args.kit = kit

    def cli(action: str, *extra: str) -> tuple[int, str]:
        argv = ["stock_recovery.py", action, *extra]
        for name, value in vars(args).items():
            argv.extend(["--" + name.replace("_", "-"), str(value)])
        log = StringIO()
        with patch.object(sys, "argv", argv), redirect_stdout(log):
            status = host.main()
        return status, log.getvalue()

    status, _ = cli("prepare", "--board", str(p.ROOT))
    if case in ("expired", "tail", "hole"):
        assert status == 1 and not kit.exists()
        os.write(1, b"STOP!")
        return
    assert status == 0
    Path("unpacked.plan").write_bytes(embedded(kit, "stock.plan"))
    assert embedded(kit, "stock.key") == (kit / "stock.key").read_bytes()
    feed = [
        "feed",
        "--boot-sha256",
        p.pin(kit / "boot.img"),
        "--port",
        "generated",
        "--restore-original-userdata",
    ]
    send = installer.send
    blocks = 0
    injected = False

    def transmit(fd: int, data: bytes) -> None:
        nonlocal injected, blocks
        if len(data) == measure.BLOCK:
            blocks += 1
            if case == "interrupt" and blocks == 2:
                send(fd, data[:512])
                injected = True
                raise ConnectionAbortedError
        send(fd, data)

    finish = installer.finish

    def terminal(fd: int, receipt: bytes) -> None:
        nonlocal injected
        if case == "reply":
            assert installer.read(fd, 32) == receipt
            injected = True
            raise EOFError
        finish(fd, receipt)

    @contextmanager
    def transition(port: str, *, recovery: bool) -> Generator[int, None, None]:
        assert recovery and port == "generated"
        with redirect_stdout(sys.__stdout__):
            peer = ready()
        with peer:
            yield peer.fileno()

    with (
        patch.object(backup, "transition", transition),
        patch.object(installer, "send", transmit),
        patch.object(installer, "finish", terminal),
    ):
        status, message = cli(*feed)
    assert injected == (case in ("interrupt", "reply"))
    assert status == (0 if case in ("used-two", "original") else 1)
    assert ("Verified userdata return and host ACK:" in message) == (case == "used-two")
    assert ("Verified original equality" in message) == (case == "original")
    if case == "used-two":
        with patch.object(backup, "transition", side_effect=AssertionError):
            assert cli(*feed)[0] == 1  # one attempt, even with intact inputs


if __name__ == "__main__":
    assert __debug__ and Path("generated-only").is_file()
    os.umask(0o077)
    with (
        patch.object(preserve, "CAPACITY", p.TOTAL),
        patch.object(pack, "verify_static_aarch64_elf"),
        patch.object(pack, "kernel_inputs", return_value=(b"generated", b"dt")),
    ):
        run(sys.argv[1])
