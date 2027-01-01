# SPDX-License-Identifier: MIT
"""Generated paired context for the read-only offline_guest admission cases."""

from collections.abc import Callable
from dataclasses import replace
import gzip
from pathlib import Path
import stat
import struct

from frame_wire import Expected, encode, verity
from frico_vm.initramfs import CpioEntry, encode_cpio_newc
from installer import HEADER, sha
from lun_guest import MIB
from state_spec import StateSpec

GEOMETRY = (
    b"sda 1 2048 20480 userdata\nsdb 1 2048 4096 recovery\n"
    b"sdc 1 2048 4096 dtbo\nsdd 1 2048 4096 vbmeta\n"
    b"sde 1 2048 4096 boot\nsdf 1 2048 4096 other\n"
)


def inputs(case: str, state: StateSpec) -> dict[str, bytes]:
    geometry = GEOMETRY
    if case == "geometry":
        geometry = geometry.replace(b"4096 other", b"4088 other")
    if case == "uuid":
        state = replace(state, identity="12" * 16)
    if case == "measurement":
        state = replace(state, measurement=sha(b"different root").hex())
    identity = bytes.fromhex(state.identity)
    spec = state.encode()
    full = b"\x05" * (2 * MIB)
    suffix = case == "suffix"
    delivered = full if suffix else full[:MIB]
    receipt = HEADER.pack(b"FRICOI02", 1, len(delivered), sha(geometry), identity)
    receipt += sha(delivered) + spec
    pins = (
        sha(b"generated candidate source")
        + sha(bytes(range(256)) * 256)
        + sha(receipt)
        + sha(full)
        + b"".join(sha(bytes([n]) * (2 * MIB)) for n in (2, 3, 4))
    )
    capacity = 10 * MIB + (512 if case == "capacity" else 0)
    links = bytes([0, 2, 1, 3, 4, 5]) if case == "placement" else bytes(range(6))
    binding = pins + struct.pack("<Q6sB", capacity, links, suffix) + spec
    chunk = sha(b"C" * 4096)
    expected = Expected(4096, chunk, verity(4096, bytearray(chunk)))
    if case == "same-sha":
        binding = binding[:32] + chunk + binding[64:]
    if case == "same-measurement":
        binding = (
            binding[: -len(spec)]
            + replace(state, measurement=expected.measurement.hex()).encode()
        )
    raw = encode(expected, [chunk], sha(geometry), identity, binding)
    pin = sha(raw)
    if case == "table":
        raw = encode(expected, [bytes(32)], sha(geometry), identity, binding)
    if case == "receipt":
        binding = pins[:64] + sha(b"other receipt") + binding[96:]
    return {
        "frame.plan": raw,
        "frame.pin": pin,
        "frame.binding": binding,
        "geometry": geometry,
        "candidate.measurement": expected.measurement,
    }


def context(case: str, state: StateSpec) -> bytes:
    entries = [
        CpioEntry(k, stat.S_IFREG | 0o400, v) for k, v in inputs(case, state).items()
    ]
    return gzip.compress(encode_cpio_newc(entries))


def exercise_target(
    work: Path,
    command: list[str],
    base: bytes,
    state: StateSpec,
    boot: Callable[[Path, list[str], bytes, str], None],
) -> None:
    disks = [work / f"lun{i}.raw" for i in range(6)]
    original = [p.read_bytes() for p in disks]
    assert state.prefix is not None
    faults = {
        "guard": (0, MIB + state.prefix - 1),
        "tail": (4, 3 * MIB - 1),
        "recovery": (1, MIB),
        "dtbo": (2, MIB),
        "vbmeta": (3, MIB),
    }
    for case in (
        "prefix",
        "suffix",
        "table",
        "receipt",
        "geometry",
        "placement",
        "capacity",
        "uuid",
        "measurement",
        "length",
        *faults,
    ):
        expected = original.copy()
        if case in faults:
            index, offset = faults[case]
            changed = bytearray(original[index])
            changed[offset] ^= 1
            expected[index] = bytes(changed)
            disks[index].write_bytes(changed)
        boot(work, command, base + context(case, state), "admit-" + case)
        if any(p.read_bytes() != data for p, data in zip(disks, expected, strict=True)):
            raise RuntimeError(f"{case}: admission changed storage")
        if case in faults:
            index, _ = faults[case]
            disks[index].write_bytes(original[index])
        print(f"admission {case}: unchanged", flush=True)
