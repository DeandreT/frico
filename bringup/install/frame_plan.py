# SPDX-License-Identifier: MIT
"""Offline FRICOF01 planning. No transfer, publication or package authentication."""

from argparse import Namespace
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import struct

from backup_receive import REFERENCE
from continuity import Links, _layout, _regular
from final_boot import stamp
from frame_wire import LARGE, Expected, encode, verity
from installer import BLOCK, sha
import measure
from preserve import CAPACITY
from provision import file_hash
from state_spec import StateSpec


@dataclass(frozen=True)
class Candidate:
    """Independent trusted inputs for one selection, never inferred from the file."""

    provenance: bytes
    expected: Expected


@dataclass(frozen=True)
class Predecessor:
    """Retained SHA-256 pins, actual acknowledged delivery mode and placement."""

    geometry: str
    installed: str
    spec: str
    final: str
    root: str
    links: Links
    stock_suffix: bool


def _pin(value: bytes) -> bytes:
    if not isinstance(value, bytes) or len(value) != 32 or not any(value):
        raise ValueError("missing Frame pin")
    return value


def _hex(value: str) -> bytes:
    raw = _pin(bytes.fromhex(value))
    if raw.hex() != value:
        raise ValueError("noncanonical Frame pin")
    return raw


def _binding(
    pins: Predecessor, geometry: bytes, references: bytes, state: StateSpec
) -> tuple[bytes, bytes, bytes]:
    """Consume measure.paired_references output in its canonical role order."""
    lengths, disks = _layout(geometry)
    spec = state.encode()
    capacity = lengths["userdata"]
    if (
        sha(geometry).hex() != pins.geometry
        or sha(spec).hex() != pins.spec
        or capacity != CAPACITY
        or state.prefix is None
        or not 0 < state.prefix < capacity
        or state.prefix % BLOCK
        or type(pins.stock_suffix) is not bool
        or tuple(name for name, _ in pins.links) != disks
        or any(type(lun) is not int for _, lun in pins.links)
        or sorted(lun for _, lun in pins.links) != list(range(6))
        or len(references) != 4 * REFERENCE.size
    ):
        raise ValueError("inconsistent paired Frame context")
    root = _hex(pins.root)
    if root == _hex(state.measurement):
        raise ValueError("expected root.spec SHA-256, not state.spec measurement")
    recovery = bytearray()
    for role, (length, digest) in zip(
        ("boot", "recovery", "dtbo", "vbmeta"),
        REFERENCE.iter_unpack(references),
        strict=True,
    ):
        if length != lengths[role]:
            raise ValueError("wrong paired reference extent")
        recovery.extend(_pin(digest))
    links = bytes(lun for _, lun in pins.links)
    return (
        sha(geometry),
        bytes.fromhex(state.identity),
        root
        + _hex(pins.final)
        + recovery
        + struct.pack("<Q6sB", capacity, links, pins.stock_suffix)
        + spec,
    )


def _candidate(path: Path, expected: Expected) -> list[bytes]:
    size = expected.size
    if (
        type(size) is not int
        or not 4096 <= size <= LARGE
        or size % 4096
        or _pin(expected.sha256) == _pin(expected.measurement)
    ):
        raise ValueError("invalid Frame expectations")
    before = stamp(path)
    whole = hashlib.sha256()
    pages = bytearray()
    chunks: list[bytes] = []
    zero = bytes(BLOCK)
    with _regular(path, size) as source:
        info = os.fstat(source.fileno())
        if before != (info.st_dev, info.st_ino, info.st_size, info.st_ctime_ns):
            raise ValueError("changed Frame input")
        for at in range(0, size, BLOCK):
            n = min(BLOCK, size - at)
            data = source.read(n)
            if len(data) != n:
                raise ValueError("short Frame input")
            whole.update(data)
            if data == zero[:n]:
                chunks.append(bytes(32))
                pages.extend(sha(zero[:4096]) * (n // 4096))
            else:
                chunks.append(sha(data))
                for offset in range(0, n, 4096):
                    pages.extend(sha(data[offset : offset + 4096]))
        if source.read(1) or stamp(path) != before:
            raise ValueError("changed Frame input")
    if whole.digest() != expected.sha256 or verity(size, pages) != expected.measurement:
        raise ValueError("Frame candidate mismatch")
    return chunks


def _plan(
    path: Path,
    candidate: Candidate,
    frame: Path,
    pins: Predecessor,
    paired: tuple[bytes, bytes, StateSpec],
) -> bytes:
    geometry, identity, installed = _binding(pins, *paired)
    if file_hash(frame) != pins.root:
        raise ValueError("wrong installed root")
    if candidate.expected.sha256 == bytes.fromhex(
        pins.root
    ) or candidate.expected.measurement == bytes.fromhex(paired[2].measurement):
        raise ValueError("Frame matches installed root")
    binding = _pin(candidate.provenance) + installed
    chunks = _candidate(path, candidate.expected)
    return encode(candidate.expected, chunks, geometry, identity, binding)


def _inputs(
    path: Path, images: Path, media: Path, frame: Path
) -> dict[Path, tuple[int, int, int, int]]:
    # The file receiver verifies the predecessor at /state/frame.btrfs.
    # Paired recovery also accepts measured roots, which cannot serve here.
    if os.path.lexists(media / "measured-root.spec"):
        raise ValueError("Frame delivery requires the original legacy root")
    inputs = {
        p: stamp(p)
        for p in (
            frame,
            *(
                images / name
                for name in (
                    "geometry.txt",
                    "installed.json",
                    "boot.img",
                    "recovery.img",
                    "dtbo.img",
                    "vbmeta.img",
                )
            ),
            *(media / name for name in ("state.spec", "boot.img", "initramfs.gz")),
        )
    }
    selected = stamp(path)
    if any(selected[:2] == value[:2] for value in inputs.values()):
        raise ValueError("expected separate Frame candidate")
    inputs[path] = selected
    return inputs


def prepare(
    path: Path,
    candidate: Candidate,
    *,
    images: Path,
    media: Path,
    frame: Path,
    pins: Predecessor,
) -> bytes:
    """Return only plan bytes. `frame` is the existing paired root, `path` the selection."""
    inputs = _inputs(path, images, media, frame)
    # The paired verifier checks the embedded root.spec against this same file,
    # the guarded measurement, complete capture and mode-specific final receipt.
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
    raw = _plan(path, candidate, frame, pins, paired)
    if any(stamp(p) != saved for p, saved in inputs.items()):
        raise ValueError("changed Frame evidence")
    return raw
