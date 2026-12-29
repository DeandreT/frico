# SPDX-License-Identifier: MIT
"""Generated socket peer for the ignored Rust interop test only."""

from argparse import Namespace
from collections.abc import Callable, Iterator
from contextlib import nullcontext, redirect_stdout
from hashlib import file_digest, sha256
from io import StringIO
import json
import os
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
from unittest.mock import patch

from installer import plan  # ty: ignore[import-not-found]
import measure as m
import preserve
import receive
from state_spec import GUARD, StateSpec
from storage import verity_digest
from test_prefix import wrap_fixture  # ty: ignore[import-not-found]

PREFIX = 12 << 20
END = PREFIX - 4096
CUT = 8 << 20
TOTAL = PREFIX + 1_908_736
ROOT = Path.cwd()
IMAGES = ROOT / "images"
MEDIA = ROOT / "media"
FRAME = MEDIA / "seed/frame.btrfs"
SAVED = ROOT / "preserved"
CURRENT = ROOT / "current"
GEOMETRY = "".join(
    f"sd{chr(97 + i)} 1 2048 {(TOTAL if role == 'userdata' else 1 << 20) // 512} {role}\n"
    for i, role in enumerate((*receive.LIMITS, "userdata", "other"))
).encode()


def pin(path: Path) -> str:
    with path.open("rb") as f:
        return file_digest(f, "sha256").hexdigest()


def setup(*, zero_chunk: bool = True) -> None:
    IMAGES.mkdir()
    (IMAGES / "geometry.txt").write_bytes(GEOMETRY)
    records = {}
    for i, role in enumerate(receive.LIMITS):
        data = bytes([160 + i]) * receive.CHUNK
        if role == "boot":
            data = b"ANDROID!" + data[8:]
        (IMAGES / f"{role}.img").write_bytes(data)
        records[role] = {"bytes": len(data), "sha256": sha256(data).hexdigest()}
    (IMAGES / "installed.json").write_text(json.dumps(records, indent=2))
    FRAME.parent.mkdir(parents=True)
    FRAME.write_bytes(b"F" * 4096)
    spec = StateSpec("12" * 16, verity_digest(FRAME), PREFIX).encode()
    (MEDIA / "state.spec").write_bytes(spec)
    with m.quiet_tools():
        wrap_fixture(MEDIA, spec)

    def source() -> Iterator[bytes]:
        yield GEOMETRY
        yield b"userdata"
        whole = sha256()
        for at in range(0, TOTAL, receive.CHUNK):
            data = bytes(
                [0 if zero_chunk and 4 << 20 <= at < CUT else 65 + at // receive.CHUNK]
            ) * min(receive.CHUNK, TOTAL - at)
            whole.update(data)
            yield data
        yield whole.digest()
        yield b"complete"

    preserve.preserve(ROOT, GEOMETRY, source().__next__)
    shutil.copyfile(SAVED / "userdata.img", CURRENT)
    with CURRENT.open("r+b") as f:
        for at, data in [
            (1024 + 56, b"\x53\xef"),
            (1024 + 104, b"\x12" * 16),
            (1024 + 24, struct.pack("<I", 2)),
            (1024 + 4, struct.pack("<I", END // 4096)),
            (1024 + 336, bytes(4)),
            (CUT + 1, b"used"),
            (END, GUARD),
        ]:
            f.seek(at)
            f.write(data)


def oracle() -> dict[str, bytes]:
    # Independent, deliberately different read size; reopen every range.
    result = {}
    for name, start, end in [
        ("whole", 0, TOTAL),
        ("header", 1024, 2048),
        ("prefix", 0, PREFIX),
        ("restored", 0, CUT),
        ("survivor", CUT, END),
        ("page", END, PREFIX),
        ("tail", PREFIX, TOTAL),
    ]:
        h = sha256()
        with CURRENT.open("rb") as f:
            f.seek(start)
            while f.tell() < end:
                data = f.read(min(end - f.tell(), 65537))
                assert data
                h.update(data)
        result[name] = h.digest()
    return result


def disconnected(args: Namespace, geometry: bytes, expected: bytes) -> None:
    from test_backup import frames

    plan_bytes = (args.root / m.PLAN).read_bytes()
    report = m.HEADER.pack(
        b"MSR1",
        sha256(plan_bytes).digest(),
        sha256(geometry).digest(),
        bytes(range(6)),
        TOTAL,
    ) + bytes(32 * len(m.FIELDS))
    host, peer = socket.socketpair()
    with (
        host,
        peer,
        patch.object(m.backup, "transition", return_value=nullcontext(host.fileno())),
    ):
        peer.sendall(frames(args.root, report))
        peer.shutdown(socket.SHUT_WR)
        with patch.object(m, "decode", wraps=m.decode) as decoded:
            try:
                m.observe(args, geometry, expected)
            except EOFError:
                pass
            else:
                raise AssertionError("published without complete")
            decoded.assert_called_once_with(report, plan_bytes, geometry)
        assert peer.recv(128) == m.START
        assert (args.root / "attempted").is_file() and not (
            args.root / "observation"
        ).exists()


def peer(case: str) -> None:
    if case == "used":
        setup()
    elif case == "cut":
        with CURRENT.open("r+b") as dest, (SAVED / "userdata.img").open("rb") as src:
            for _ in range(8):
                dest.write(src.read(receive.CHUNK))
            dest.seek(END)
            dest.write(b"X" * 4096)
    else:
        shutil.copyfile(SAVED / "userdata.img", CURRENT)
    init = Path(os.environ["MEASURE_INIT"])
    spec = (MEDIA / "state.spec").read_bytes()
    final = plan(MEDIA / "boot.img", True, GEOMETRY, b"\x12" * 16, spec=spec)
    kit = ROOT / case
    args = Namespace(
        root=kit,
        board=ROOT,
        init=init,
        init_sha256=pin(init),
        images=IMAGES,
        media=MEDIA,
        frame=FRAME,
        geometry_sha256=sha256(GEOMETRY).hexdigest(),
        installed_sha256=pin(IMAGES / "installed.json"),
        manifest_sha256=pin(SAVED / "manifest.json"),
        spec_sha256=sha256(spec).hexdigest(),
        final_sha256=sha256(final).hexdigest(),
        cut=CUT,
        port="fixture",
        preserved=SAVED,
    )
    geometry, expected, layout = m.reference(args)
    stock = (IMAGES / "boot.img").read_bytes()
    boot = (MEDIA / "boot.img").read_bytes()
    assert len(boot) < len(stock)
    padded = boot + stock[len(boot) :]
    assert expected[:40] == struct.pack("<Q32s", len(padded), sha256(padded).digest())
    (ROOT / "paired").write_bytes(padded if case != "padding" else padded[:-1] + b"?")
    (IMAGES / "other.img").write_bytes(bytes(receive.CHUNK))
    if not transport(case, args, geometry, expected):
        return
    compare(case, args, geometry, expected, layout)


def transport(
    case: str,
    args: Namespace,
    geometry: bytes,
    expected: bytes,
    cli: Callable[[str], None] | None = None,
) -> bool:
    kit = args.root
    wrap = m.pack.wrap_boot

    def noisy(directory: Path, kernel: bytes, dtb: bytes, ramdisk: bytes) -> None:
        print("generated-private-marker", flush=True)
        print("generated-private-marker", file=sys.stderr, flush=True)
        subprocess.run(
            [
                sys.executable,
                "-c",
                "import os; os.write(1,b'generated-private-marker'); os.write(2,b'generated-private-marker')",
            ],
            check=True,
        )
        wrap(directory, kernel, dtb, ramdisk)

    with (
        patch.object(
            m.pack,
            "kernel_inputs",
            return_value=(b"generated kernel", b"generated dtb"),
        ),
        patch.object(m.pack, "wrap_boot", noisy),
    ):
        if cli:
            cli("prepare")
        else:
            m.prepare(args, geometry, expected)
        if case in ("used", "original"):
            other = Namespace(**{**vars(args), "root": ROOT / "disconnect"})
            m.prepare(other, geometry, expected)
            other.boot_sha256 = pin(other.root / "boot.img")
            disconnected(other, geometry, expected)
    args.boot_sha256 = pin(kit / "boot.img")
    real_send = m.send

    def terminal(fd: int, data: bytes, end: float) -> None:
        if case == "complete" and data == b".":
            raise BrokenPipeError
        real_send(fd, data, end)

    os.write(1, b"READY")
    with (
        patch.object(m.backup, "transition", return_value=nullcontext(0)),
        patch.object(m, "send", terminal),
    ):
        if case in ("padding", "companion", "late"):
            # No wire preamble, encrypted report or terminal record on a
            # failed first or second verification of the padded reference.
            def empty(fd: int, *_args: object, **_kwargs: object) -> None:
                with socket.fromfd(fd, socket.AF_UNIX, socket.SOCK_STREAM) as link:
                    link.settimeout(30)
                    assert link.recv(1) == b""
                raise EOFError

            with patch.object(receive, "_records", side_effect=empty) as records:
                try:
                    m.observe(args, geometry, expected)
                except EOFError:
                    pass
                else:
                    raise AssertionError("accepted damaged reference")
                records.assert_called_once()
            assert (kit / "attempted").is_file() and not (kit / "observation").exists()
            return False
        if cli:
            cli("observe")
        else:
            m.observe(args, geometry, expected)
    os.close(0)
    args.report = kit / "observation/measurement.bin"
    args.report_sha256 = pin(args.report)
    return True


def compare(
    case: str, args: Namespace, geometry: bytes, expected: bytes, layout: bytes
) -> None:
    args.prior = None if case == "used" else ROOT / "used/observation/measurement.bin"
    args.prior_sha256 = pin(args.prior) if args.prior else None
    now = m.retained(args.report, args.report_sha256, geometry, expected)
    assert oracle().items() <= now.items()
    label = m.compare(args, geometry, expected, layout)
    assert (
        label
        == {
            "used": "guarded layout and original tail",
            "cut": "candidate boundary bytes",
            "complete": "original bytes",
        }[case]
    )
    if case == "cut":
        prior = m.retained(args.prior, args.prior_sha256, geometry, expected)
        saved = m.original(SAVED / "userdata.img", PREFIX, CUT)
        for field in ("restored", "survivor", "tail", "page", "header"):
            assert (
                m.classify({**now, field: bytes(32)}, saved, layout, prior) == "unknown"
            )
        assert m.classify(now, saved, layout, None) == "unknown"
        try:
            m.classify({**now, "links": bytes(range(6))}, saved, layout, prior)
        except ValueError:
            pass
        else:
            raise AssertionError("changed placement")
    if case == "complete":
        raw = args.report.read_bytes()
        for damaged in (raw[224:-1], raw[224:] + b"?", bytes(338)):
            try:
                m.decode(damaged, raw[:224], geometry)
            except ValueError:
                pass
            else:
                raise AssertionError("invalid report")
        # A changed last byte must also invalidate the retained original
        # even when the file still has the required fractional length.
        original = SAVED / "userdata.img"
        original.chmod(0o600)
        with original.open("r+b") as stream:
            stream.seek(TOTAL - 1)
            stream.write(b"?")
        try:
            m.compare(args, geometry, expected, layout)
        except ValueError:
            pass
        else:
            raise AssertionError("changed final byte")
        for field in (
            "installed_sha256",
            "geometry_sha256",
            "final_sha256",
            "spec_sha256",
        ):
            changed = Namespace(**{**vars(args), field: "0" * 64})
            try:
                m.reference(changed)
            except ValueError:
                pass
            else:
                raise AssertionError(field)


def private_errors() -> None:
    for action in ("generated-private-marker", "prepare", "observe", "compare"):
        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                m.__file__,
                action,
                "--cut",
                "generated-private-marker",
            ],
            capture_output=True,
            check=False,
        )
        assert (
            proc.returncode == 2
            and not proc.stdout
            and proc.stderr == b"Invalid measurement arguments\n"
        )
    for measurement, name in ((False, "backup"), (True, "measurement")):
        output = StringIO()
        with (
            patch.object(
                m.backup.root_acm, "direct_device", side_effect=FileNotFoundError
            ),
            patch.object(m.backup.wait_root, "wait_root", side_effect=TimeoutError),
            redirect_stdout(output),
        ):
            try:
                with m.backup.transition("fixture", measurement=measurement):
                    raise AssertionError
            except TimeoutError:
                pass
        assert output.getvalue() == f"Waiting for dedicated {name} transition\n"


if __name__ == "__main__":
    assert __debug__ and sys.argv[1] in ("used", "cut", "complete", "padding", "late")
    assert (ROOT / ".generated-measurement").is_file()
    os.umask(0o077)
    with patch.object(preserve, "CAPACITY", TOTAL):
        if sys.argv[1] == "used":
            private_errors()
        peer(sys.argv[1])
