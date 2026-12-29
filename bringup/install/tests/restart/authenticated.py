# SPDX-License-Identifier: MIT
"""Host half of the private regular-file return test. No endpoint arguments."""

import hashlib
import os
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch

from installer import HEADER, feed, inspected_plan, plan, sha
import preserve  # ty: ignore[import-not-found]
import receive  # ty: ignore[import-not-found]
from restore import restore_plan
from state_spec import StateSpec
from storage import verity_digest
from test_prefix import SIZE, pair, wrap_fixture
import verify_backup  # ty: ignore[import-not-found]

HERE = Path.cwd()
IMAGES = HERE / "images"
SAVED = HERE / "preserved"
GEOMETRY = IMAGES / "geometry.txt"
SPEC = HERE / "state.spec"
ROOT = HERE / "seed/frame.btrfs"
DATA = SAVED / "userdata.img"
FULL = SIZE + (1 << 20)


def capture() -> None:
    geometry = Path("original.geometry").read_bytes()
    frames = [geometry, b"images"]
    for role in receive.LIMITS:
        data = Path(role).read_bytes()
        frames.extend((data, sha(data)))
    frames.append(b"complete")
    reader, writer = os.pipe()
    try:
        # Supply decoded records just as in test_verify_backup.py.
        with (
            patch.object(receive, "load_recipient", return_value=None),
            patch.object(receive, "_records", return_value=iter(frames).__next__),
        ):
            receive.receive(writer, HERE)
    finally:
        os.close(reader)
        os.close(writer)
    data = Path("userdata").read_bytes()
    chunks = (data[i : i + receive.CHUNK] for i in range(0, FULL, receive.CHUNK))
    records = iter((geometry, b"userdata", *chunks, sha(data), b"complete"))
    preserve.preserve(HERE, geometry, records.__next__)

    pair(HERE, True)
    identity = SPEC.read_text().splitlines()[0]
    spec = StateSpec(identity, verity_digest(ROOT), SIZE).encode()
    SPEC.write_bytes(spec)
    wrap_fixture(HERE, spec)
    for name, boot in (("stage", False), ("final", True)):
        raw = inspected_plan(
            HERE, ROOT, GEOMETRY, boot, state_spec_sha256=sha(spec).hex()
        )
        Path(name + ".plan").write_bytes(raw)


def use_state() -> None:
    # A real ext4 update, without mounting or executing the synthetic root.
    Path("witness").write_bytes(b"persisted" * 512)
    subprocess.run(
        ["debugfs", "-w", "-R", "write witness /used", "userdata"], check=True
    )
    if (
        subprocess.check_output(["debugfs", "-R", "cat /used", "userdata"])
        != Path("witness").read_bytes()
    ):
        raise ValueError("missing used-state witness")


def preflight(
    installed: str, manifest: str, geometry: str, spec: str, receipt: str
) -> tuple[bytes, bytes]:
    with patch.object(preserve, "CAPACITY", FULL):
        verify_backup.verify(
            IMAGES,
            SAVED,
            installed_sha256=installed,
            manifest_sha256=manifest,
            geometry_sha256=geometry,
        )
    stock = restore_plan(
        IMAGES, installed, HERE, receipt, root=ROOT, state_spec_sha256=spec
    )
    # An ordinary unguarded chunk table is only a test transport for raw
    # captured bytes. No production restore operation accepts userdata.
    raw = plan(DATA, False, GEOMETRY.read_bytes(), bytes(16))
    if raw[HEADER.size + 32 : HEADER.size + 64] != bytes(32) or raw[-32:] != sha(
        b"T" * (FULL - SIZE)
    ):
        raise ValueError("expected local zero and short nonzero final chunk")
    return raw, stock


def oracle(final: bool) -> None:
    for role in (
        "userdata",
        "recovery",
        "dtbo",
        "vbmeta",
        *(("boot",) if final else ()),
    ):
        original = DATA if role == "userdata" else IMAGES / f"{role}.img"
        with Path(role).open("rb") as target, original.open("rb") as source:
            if (
                os.fstat(target.fileno()).st_size != os.fstat(source.fileno()).st_size
                or hashlib.file_digest(target, "sha256").digest()
                != hashlib.file_digest(source, "sha256").digest()
            ):
                raise ValueError("detached extent mismatch")


def main(action: str, pins: list[str]) -> None:
    if action == "capture":
        return capture()
    if action == "use":
        return use_state()
    if action in ("check", "complete"):
        return oracle(action == "complete")
    if action in ("stage", "final"):
        raw = Path(action + ".plan").read_bytes()
        payload = Path("boot.img" if action == "final" else "state.ext4")
    else:
        data, stock = preflight(*pins)
        if action == "entry":
            Path("data.plan").write_bytes(data)
            Path("stock.plan").write_bytes(stock)
            return
        raw = data if action == "data" else stock
        payload = DATA if action == "data" else IMAGES / "boot.img"
    try:
        feed(
            0,
            payload,
            raw,
            bytes([11]) * 32,
            action in ("final", "stock"),
            restore=action == "stock",
            state_spec_sha256=None if action == "data" else pins[3],
        )
    except (EOFError, BrokenPipeError, ConnectionResetError):
        sys.exit(4)
    Path(action + ".receipt").write_bytes(sha(raw))


if __name__ == "__main__" and Path("fixture-only").is_file():
    main(sys.argv[1], sys.argv[2:])
