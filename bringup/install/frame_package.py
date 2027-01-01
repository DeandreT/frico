# SPDX-License-Identifier: MIT
"""Private packing inputs for phoenix-frame-receive. No boot or transport."""

from argparse import Namespace
from collections.abc import Callable
import os
from pathlib import Path
import stat
import struct
import tempfile
from threading import Lock

from continuity import _regular
from final_boot import stamp
import frame_plan
from frico_vm.initramfs import CpioEntry
from installer import sha
import measure
import preserve
from receive import _private

Pack = Callable[[list[CpioEntry]], None]
Claim = Callable[[Pack], None]


def prepare(
    path: Path,
    candidate: frame_plan.Candidate,
    *,
    reviewed: bytes,
    images: Path,
    media: Path,
    frame: Path,
    pins: frame_plan.Predecessor,
    output: Path,
) -> Claim:
    """Publish fresh inputs and return a one-use packing callback to their owner."""
    output = output.absolute()
    _private(output.parent)
    if os.path.lexists(output):
        raise FileExistsError("expected new Frame package directory")
    for directory in (images, media, frame.parent, path.parent):
        _private(directory)
        if output.is_relative_to(directory.absolute()):
            raise ValueError("separate Frame package from evidence")
    inputs = frame_plan._inputs(path, images, media, frame)

    def unchanged() -> None:
        if any(stamp(p) != saved for p, saved in inputs.items()):
            raise ValueError("changed Frame package evidence")

    # Keep the verifier output for the trust record. Use the same planner
    # stages as frame_plan.prepare without reading the paired roots twice.
    paired = measure.paired_references(
        Namespace(
            images=images,
            media=media,
            frame=frame,
            geometry_sha256=pins.geometry,
            installed_sha256=pins.installed,
            spec_sha256=pins.spec,
            final_sha256=pins.final,
            stock_suffix=pins.stock_suffix,
        )
    )
    raw = frame_plan._plan(path, candidate, frame, pins, paired)
    if type(reviewed) is not bytes or reviewed != raw or len(raw) > 83_000:
        raise ValueError("expected exact reviewed Frame file plan")
    geometry, _, installed = frame_plan._binding(pins, *paired)
    # The paired verifier compared this file's length and SHA to root.spec.
    expected = candidate.expected
    trust = (
        struct.pack("<8sQQ", b"FRICOT01", inputs[frame][2], expected.size)
        + sha(reviewed)
        + expected.sha256
        + expected.measurement
        + geometry
        + candidate.provenance
        + installed
    )
    unchanged()
    key = os.urandom(32)
    if len(trust) > 1024 or len(key) != 32 or not any(key):
        raise ValueError("invalid Frame package inputs")
    records = {"frame.plan": raw, "frame.trust": trust, "frame.key": key}
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        stage = Path(tmp)
        for name, data in records.items():
            with (stage / name).open("xb") as f:
                f.write(data)
                f.flush()
                os.fchmod(f.fileno(), 0o400)
                os.fsync(f.fileno())
        unchanged()
        staged = stage.stat()
        preserve._publish(stage, output)

    claimed = Lock()

    def claim(pack: Pack) -> None:
        # A failed handoff also consumes this package. Never archive the marker.
        if not claimed.acquire(blocking=False):
            raise ValueError("Frame package already consumed")
        _private(output)
        if not os.path.samestat(staged, output.stat()):
            raise ValueError("replaced Frame package directory")
        with (output / "claimed").open("xb") as marker:
            os.fsync(marker.fileno())
        preserve._sync(output)
        if set(os.listdir(output)) != {*records, "claimed"}:
            raise ValueError("unexpected Frame package members")
        entries: list[CpioEntry] = []
        for name, data in records.items():
            with _regular(output / name, len(data)) as source:
                info = os.fstat(source.fileno())
                if (
                    info.st_uid != os.getuid()
                    or info.st_nlink != 1
                    or stat.S_IMODE(info.st_mode) != 0o400
                    or source.read(len(data) + 1) != data
                ):
                    raise ValueError("changed Frame package member")
            entries.append(CpioEntry(name, stat.S_IFREG | 0o400, data))
        unchanged()
        pack(entries)

    return claim
