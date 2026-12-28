# SPDX-License-Identifier: MIT
"""Saved file measurements and a separate generated-only continuity comparison."""

from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from enum import Enum
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
import tempfile
from typing import BinaryIO

from preserve import _publish, extent
from receive import CHUNK, LIMITS, _geometry, _private

Links = tuple[tuple[str, int], ...]


@dataclass(frozen=True)
class Extent:
    bytes: int
    sha256: str


@dataclass(frozen=True)
class Measurements:
    boot: Extent
    recovery: Extent
    dtbo: Extent
    vbmeta: Extent
    userdata: Extent


@dataclass(frozen=True)
class Correlation:
    """Independent inputs on each side, never inferred from file equality."""

    session: bytes
    board_comparison: bytes | None
    storage_comparison: bytes | None
    links: Links  # Complete disk -> concrete LUN under one checked controller.


@dataclass(frozen=True)
class Expected:
    installed_pin: str
    preserved_pin: str
    geometry: bytes
    correlation: Correlation


@dataclass(frozen=True)
class Observation:
    correlation: Correlation
    geometry_sha256: str
    measured: Measurements  # Four live references and completed stream result.


class Receipt(Enum):
    FAILED = "send_failed"
    QUEUED = "queued_only"
    CONFIRMED = "sender_confirmed"


@contextmanager
def _regular(path: Path, length: int) -> Generator[BinaryIO, None, None]:
    with os.fdopen(
        os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
    ) as f:
        info = os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size != length:
            raise ValueError("wrong file type or length")
        yield f


def _measure(path: Path, length: int) -> Extent:
    digest = sha256()
    with _regular(path, length) as f:
        remaining = length
        while remaining:
            block = f.read(min(CHUNK, remaining))
            if not block:
                raise ValueError("short capture")
            digest.update(block)
            remaining -= len(block)
        if f.read(1):
            raise ValueError("extended capture")
    return Extent(length, digest.hexdigest())


def _exact(path: Path, data: bytes, pin: str) -> None:
    with _regular(path, len(data)) as f:
        if sha256(data).hexdigest() != pin or f.read(len(data) + 1) != data:
            raise ValueError("capture metadata mismatch")


def _layout(geometry: bytes) -> tuple[dict[str, int], tuple[str, ...]]:
    if len(geometry) > 65536:
        raise ValueError("oversized geometry")
    sizes = _geometry(geometry)
    lengths = {"userdata": extent(geometry)}
    for role, limit in LIMITS.items():
        (length,) = sizes[role]
        if not 0 < length <= limit * CHUNK:
            raise ValueError("invalid reference size")
        lengths[role] = length

    groups: dict[str, list[tuple[int, int]]] = {}
    previous = ("", 0)
    for line in geometry.decode("ascii").splitlines(keepends=True):
        disk, number, start, sectors, role = line.split()
        index, lo, size = int(number), int(start), int(sectors)
        spans = groups.setdefault(disk, [])
        if (
            line != f"{disk} {index} {lo} {size} {role}\n"
            or (disk, index) <= previous
            or not min(index, lo, size)
            or (lo + size) * 512 >= 1 << 64
            or any(lo < end and begin < lo + size for begin, end in spans)
        ):
            raise ValueError("invalid partition grouping")
        spans.append((lo, lo + size))
        previous = disk, index
    return lengths, tuple(groups)


def _compare(
    expected: Correlation, observed: Correlation, disks: tuple[str, ...]
) -> None:
    for label, wanted, actual, length in (
        ("session", expected.session, observed.session, 16),
        ("board", expected.board_comparison, observed.board_comparison, 32),
        ("storage", expected.storage_comparison, observed.storage_comparison, 32),
    ):
        if not isinstance(wanted, bytes) or len(wanted) != length or wanted != actual:
            raise ValueError(f"missing or different {label}")
    for links in (expected.links, observed.links):
        if (
            tuple(disk for disk, _ in links) != disks
            or any(type(lun) is not int or lun < 0 for _, lun in links)
            or len({lun for _, lun in links}) != len(disks)
            or links != expected.links
        ):
            raise ValueError("unproven disk grouping")


def compare(
    images: Path, preserved: Path, expected: Expected, observed: Observation
) -> Measurements:
    """Assume private, quiescent inputs in independent custody."""
    _private(images)
    _private(preserved)
    lengths, disks = _layout(expected.geometry)
    geometry_pin = sha256(expected.geometry).hexdigest()
    for directory in (images, preserved):
        _exact(directory / "geometry.txt", expected.geometry, geometry_pin)
    if observed.geometry_sha256 != geometry_pin:
        raise ValueError("different observed geometry")
    _compare(expected.correlation, observed.correlation, disks)
    saved = _contents(
        images,
        preserved,
        lengths,
        geometry_pin,
        expected.installed_pin,
        expected.preserved_pin,
    )
    if saved != observed.measured:
        raise ValueError("different session measurements")
    return saved


def _contents(
    images: Path,
    preserved: Path,
    lengths: dict[str, int],
    geometry_pin: str,
    installed_pin: str,
    preserved_pin: str,
) -> Measurements:
    """Reconstruct both exact manifest encodings from the complete saved files."""
    refs = {role: _measure(images / f"{role}.img", lengths[role]) for role in LIMITS}
    installed = json.dumps({k: asdict(v) for k, v in refs.items()}, indent=2).encode()
    _exact(images / "installed.json", installed, installed_pin)
    data = _measure(preserved / "userdata.img", lengths["userdata"])
    manifest = json.dumps(
        {"role": "userdata", **asdict(data), "geometry_sha256": geometry_pin},
        sort_keys=True,
    ).encode()
    _exact(preserved / "manifest.json", manifest, preserved_pin)
    return Measurements(
        refs["boot"], refs["recovery"], refs["dtbo"], refs["vbmeta"], data
    )


def publish(
    directory: Path,
    images: Path,
    preserved: Path,
    expected: Expected,
    observed: Observation,
    receipt: Receipt,
) -> Path:
    """Publish separately. Receipt status never upgrades the comparison."""
    _private(directory)
    if any(
        directory.absolute().is_relative_to(p.absolute()) for p in (images, preserved)
    ):
        raise ValueError("keep continuity outside captures")
    saved = compare(images, preserved, expected, observed)
    c = expected.correlation
    assert c.board_comparison is not None and c.storage_comparison is not None
    record = {
        "version": 1,
        "session": c.session.hex(),
        "board_comparison": c.board_comparison.hex(),
        "storage_comparison": c.storage_comparison.hex(),
        "links": c.links,
        "installed_pin": expected.installed_pin,
        "preserved_pin": expected.preserved_pin,
        "geometry": expected.geometry.decode("ascii"),
        "measurements": asdict(saved),
        "stream_receipt": receipt.value,
    }
    dest = directory / "continuity"
    with tempfile.TemporaryDirectory(dir=directory) as temp:
        stage = Path(temp)
        with (stage / "record.json").open("xb") as out:
            out.write(json.dumps(record, sort_keys=True).encode())
            out.flush()
            os.fchmod(out.fileno(), 0o400)
            os.fsync(out.fileno())
        _publish(stage, dest)
    return dest / "record.json"
