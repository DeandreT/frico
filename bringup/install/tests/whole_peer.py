# SPDX-License-Identifier: MIT
"""Only the generated, private directory created by whole_return.rs."""

from collections.abc import Callable
from dataclasses import replace
import os
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
import time
from unittest.mock import patch

import installer
from installer import sha
import measure
import preserve
from provision import file_hash
import receive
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


def baseline(*, controls: bool) -> None:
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
    # Compare the actual observer output against independent closed-file reads.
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
    Path("measure.plan").write_bytes(request)
    recipient = Path("recipient")
    recipient.mkdir(mode=0o700)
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
        observed = measure.exchange(
            local.fileno(), recipient, request, GEOMETRY.read_bytes()
        )
        assert child.wait(timeout=10) == 0
    assert observed == report + b"".join(map(sha, fields))
    REPORT.write_bytes(request + observed)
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
    if controls:
        refuse_changed(proof)
    prepared = checked(proof)
    Path("context").write_bytes(prepared.context)
    Path("wire").write_bytes(prepared.wire)
    Path("original").write_bytes(prepared.original)
    assert prepared.wire[
        installer.HEADER.size + 32 : installer.HEADER.size + 64
    ] == bytes(32)
    assert prepared.wire[-32:] == sha(used[-1_908_736:])
    assert parse(Path("state.spec").read_bytes()).prefix == f.SIZE
    if controls:
        refuse_ordinary(prepared)


def refuse_changed(proof: Operation) -> None:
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


def refuse_ordinary(prepared: Prepared) -> None:
    for boot, restore in ((False, False), (True, False), (True, True)):
        try:
            installer.feed(
                -1, prepared.source, prepared.wire, bytes(32), boot, restore=restore
            )
        except ValueError as error:
            assert str(error) == "installer operation or payload mismatch"
        else:
            raise AssertionError("return accepted for ordinary role")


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


def ready() -> socket.socket:
    path = Path("prepared.sock")
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(path))
        listener.listen(1)
        listener.settimeout(30)
        sys.stdout.buffer.write(b"READY")
        sys.stdout.buffer.flush()
        peer, _ = listener.accept()
        path.unlink()
        return peer


def stream(case: str) -> None:
    prepared = checked(operation())
    assert prepared.wire == Path("wire").read_bytes()
    authenticate = installer.authenticate
    if case == "mismatch":
        prepared = replace(
            prepared,
            measurement=prepared.measurement[:-1]
            + bytes([prepared.measurement[-1] ^ 1]),
        )
    release = None

    def contact(
        fd: int, key: bytes, raw: bytes, check: Callable[[], None], timeout: int = 90
    ) -> tuple[bytes, bytes]:
        nonlocal release

        def respond() -> None:
            check()
            if case.startswith("drop-") and raw.endswith(case[5:].encode()):
                raise ConnectionAbortedError
            if case == "late" and raw.endswith(b"exclude"):
                time.sleep(31)

        assert timeout == (90 if len(raw) == 150 else 7200)
        if raw.endswith(b"release"):
            release = sha(raw)
        if case == "expired" and raw.endswith(b"exclude"):
            timeout = 0
        return authenticate(fd, key, raw, respond, timeout)

    with (
        ready() as peer,
        patch.object(installer, "authenticate", contact),
    ):
        try:
            prepared.send(peer, Path("return.key").read_bytes())
        except TimeoutError:
            assert case == "expired"
            return
        except ValueError as error:
            assert case == "mismatch" and str(error) == "wrong installer plan"
            return
        except ConnectionAbortedError:
            assert case.startswith("drop-")
            return
        except (BrokenPipeError, ConnectionResetError, EOFError):
            assert case not in (
                "success",
                "expired",
                "mismatch",
            ) and not case.startswith("drop-")
            return
        assert case == "success" and release is not None
        Path("data.receipt").write_text(release.hex())


if __name__ == "__main__":
    os.umask(0o077)
    assert Path("generated-only").is_file() and not HERE.stat().st_mode & 0o077
    with (
        patch.object(f, "TOTAL", f.SIZE + 69_017_600),
        patch.object(preserve, "CAPACITY", f.TOTAL),
    ):
        match sys.argv[1]:
            case "setup":
                setup()
            case "userdata" | "boot":
                install(sys.argv[1])
            case "baseline" | "used":
                baseline(controls=sys.argv[1] == "baseline")
            case case:
                stream(case)
