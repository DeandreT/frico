# SPDX-License-Identifier: MIT
"""Scaled paired recovery on six disposable QEMU UFS LUNs."""

import argparse
from collections.abc import Generator
from contextlib import chdir, contextmanager, redirect_stdout
from io import StringIO
import os
from pathlib import Path
import socket
import subprocess
import tempfile
from unittest.mock import patch
import uuid

import backup
import boot_update
from installed_guest import require
import installer
import measure
import pack
import paired_recovery as host
import preserve
from provision import embedded, file_hash
import receive
import return_disk_guest as guest
from same_disk_guest import CUT, DATA, DRIVES, FRAME, IMAGES, SIZE, load, part


def use() -> None:
    # Edit a detached copy of the installed prefix. Never mount host storage.
    used = Path("used")
    used.write_bytes(part(0)[:SIZE])
    witness = os.urandom(12 << 20)
    Path("witness").write_bytes(witness)
    subprocess.run(["debugfs", "-w", "-R", "write witness /used", used], check=True)
    subprocess.run(["e2fsck", "-fn", used], check=True, stdout=subprocess.DEVNULL)
    require(
        subprocess.check_output(["debugfs", "-R", "cat /used", used]) == witness,
        "used ext4 witness",
    )
    prefix = used.read_bytes()
    require(len(prefix) == SIZE and prefix.endswith(guest.GUARD), "guard")
    DRIVES[0].chmod(0o600)
    with DRIVES[0].open("r+b") as out:
        out.seek(guest.MIB)
        out.write(prefix)
        os.fsync(out.fileno())
    DRIVES[0].chmod(0o400)
    require(part(0) == prefix + DATA.read_bytes()[SIZE:], "used placement")


def series(kernel: Path, helper: Path, init: Path, kits: Path) -> None:
    ids: set[uuid.UUID] = set()
    guest.disk.create()
    original = [file_hash(path) for path in DRIVES]
    pins = load("capture")
    args = argparse.Namespace(
        images=IMAGES.resolve(),
        media=Path.cwd(),
        frame=FRAME.resolve(),
        preserved=DATA.resolve().parent,
        geometry_sha256=pins["geometry"],
        installed_sha256=pins["installed"],
        manifest_sha256=pins["manifest"],
        spec_sha256=load("initial")["spec"],
        links=guest.LINKS.hex(),
        stock_suffix=True,
        cut=CUT,
        init=init,
        init_sha256=file_hash(init),
        board=Path.cwd(),
        port="generated",
    )
    payload, plan = boot_update.delivery(
        argparse.Namespace(
            **vars(args),
            root=args.frame,
            capture_sha256=args.installed_sha256,
            state_spec_sha256=args.spec_sha256,
            boot_sha256=file_hash(Path("boot.img")),
        )
    )
    require(
        len(payload) > Path("boot.img").stat().st_size
        and payload == guest.reader.paired(),
        "expected captured suffix",
    )
    full = Path("full.payload")
    full.write_bytes(payload)
    for phase in ("stage", "boot"):
        if phase == "stage":
            image, files = guest.disk.inputs(phase, kernel)
        else:
            image, files = full, {"wire.plan": plan, "key": os.urandom(32)}
        guest.boot(
            kernel,
            helper,
            phase,
            files,
            ids,
            lambda peer, image=image, files=files, phase=phase: installer.feed(
                peer.fileno(),
                image,
                files["wire.plan"],
                files["key"],
                phase == "boot",
                state_spec_sha256=args.spec_sha256,
            ),
        )
        require(
            part(0) == Path("state.ext4").read_bytes() + DATA.read_bytes()[SIZE:],
            "staged userdata",
        )
    require(part(4) == payload, "full boot readback")
    args.final_sha256 = installer.sha(plan).hex()
    paired = file_hash(DRIVES[4])
    use()
    geometry, expected, _ = measure.reference(args)
    request = os.urandom(16) + expected
    recipient = Path.cwd() / "recipient"
    recipient.mkdir()
    receive.prepare(recipient)
    public = (recipient / "overlay/usr/lib/frico/ufs-recipient.der").read_bytes()
    args.report = guest.BASELINE.resolve()

    def observe(peer: socket.socket) -> None:
        report = measure.exchange(peer.fileno(), recipient, request, geometry)
        args.report.write_bytes(request + report)

    guest.boot(
        kernel, helper, "measure", {"measure.plan": request}, ids, observe, public
    )
    guest.verify_used(part(0), args.report.read_bytes()[224:], request)
    args.report_sha256 = file_hash(args.report)
    guest.disk.retain()
    keys: set[bytes] = set()

    def action(name: str, phase: str, result: str) -> None:
        kit = kits / str(len(ids))
        a = argparse.Namespace(**vars(args), operation=name, kit=kit, action="prepare")
        with patch.object(pack, "kernel_inputs", return_value=(b"generated", b"dt")):
            host.run(a)
        a.boot_sha256 = file_hash(kit / "boot.img")
        a.action = "feed"
        files = {
            n: embedded(kit, n) for n in ("geometry.txt", "paired.plan", "paired.key")
        }
        key = files["paired.key"]
        require(key not in keys and files["geometry.txt"] == geometry, "kit identity")
        keys.add(key)
        output = StringIO()

        def exchange(peer: socket.socket) -> None:
            @contextmanager
            def transition(port: str, *, paired: bool) -> Generator[int, None, None]:
                require(paired and port == "generated", "paired transport")
                yield peer.fileno()

            with (
                patch.object(backup, "transition", transition),
                redirect_stdout(output),
            ):
                host.run(a)

        log = guest.boot(kernel, helper, phase, files, ids, exchange)
        require((kit / "attempted").is_file(), "missing contact")
        events = [line for line in log.splitlines() if line.startswith("PAIRED ")]
        expected_events = []
        if name == "userdata":
            for armed in ("true", "true", "false"):
                expected_events.extend(
                    [
                        "PAIRED exclusive userdata",
                        "PAIRED exclusion " + armed,
                        "PAIRED BLKFLSBUF complete",
                    ]
                )
        elif name == "boot":
            expected_events.extend(
                ["PAIRED exclusive boot", "PAIRED BLKFLSBUF complete"]
            )
        expected_events.append(
            "PAIRED verified and acknowledged"
            if result
            else "PAIRED refused: userdata differs"
        )
        require(events == expected_events, str(events))
        require(
            output.getvalue().startswith(result) if result else not output.getvalue(),
            "unexpected host outcome",
        )
        print(output.getvalue().strip() or events[-1], flush=True)

    action("classify", "paired-refuse", "")
    action("userdata", "paired-data", "Verified whole userdata and host ACK")
    intermediate = original.copy()
    intermediate[4] = paired
    require(
        [file_hash(p) for p in DRIVES] == intermediate
        and part(0) == DATA.read_bytes()
        and part(4) == payload,
        "detached paired return",
    )
    action("classify", "paired-classify", "Read-only classification: Paired")
    action("boot", "paired-boot", "Verified final boot and host ACK")
    action("classify", "paired-classify", "Read-only classification: Original")
    require(
        [file_hash(p) for p in DRIVES] == original
        and file_hash(args.report) == args.report_sha256,
        "detached original disks or evidence",
    )
    print("All six detached disks match the originals")


def main() -> None:
    parser = argparse.ArgumentParser()
    for name in ("kernel", "helper", "init"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    kernel, helper, init = (
        p.resolve(strict=True) for p in (args.kernel, args.helper, args.init)
    )
    os.umask(0o077)
    with (
        tempfile.TemporaryDirectory() as kits,
        tempfile.TemporaryDirectory() as root,
        chdir(root),
        patch.object(guest.reader, "TOTAL", guest.TOTAL),
        patch.object(guest.disk, "TOTAL", guest.TOTAL),
        patch.object(preserve, "CAPACITY", guest.TOTAL),
    ):
        series(kernel, helper, init, Path(kits))


if __name__ == "__main__":
    main()
