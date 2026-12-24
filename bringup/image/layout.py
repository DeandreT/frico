# SPDX-License-Identifier: MIT
"""Offline checks for Android header ranges and separate ARM64 handoff evidence."""

import json
import re
from dataclasses import dataclass, fields
from itertools import pairwise

from paths import ImageError, read_file
from payload import M2, MAX_DTB, MIB, PHYS_LIMIT

PAGE = 4096
MAX_EVIDENCE = 16 * 1024
MAX_RANGES = 128


def aligned(value, alignment):
    return (value + alignment - 1) & -alignment


@dataclass(frozen=True)
class Layout:
    page_size: int
    kernel_addr: int
    ramdisk_addr: int
    tags_addr: int
    dtb_addr: int
    window_start: int
    window_size: int


def unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ImageError("duplicate JSON field")
    return result


def read_layout(path, text_offset):
    if path is None:
        return Layout(PAGE, 0x02000000 + text_offset, 0x12200000, 0, 0x12600000,
                      0x02000000, 0x11000000)
    raw = read_file(path, PAGE, "layout")
    values = json.loads(raw, object_pairs_hook=unique_object)
    if not isinstance(values, dict) or set(values) != {field.name for field in fields(Layout)}:
        raise ImageError("layout: expected the seven documented numeric fields")
    for key, value in values.items():
        if isinstance(value, str) and re.fullmatch(r"0x[0-9a-fA-F]{1,12}", value):
            value = int(value, 16)
        if type(value) is not int or not 0 <= value < PHYS_LIMIT:
            raise ImageError(f"layout: invalid numeric field {key}")
        values[key] = value
    return Layout(**values)


def covers(container, interval):
    return container[0] <= interval[0] < interval[1] <= container[1]


def overlaps(first, second):
    return max(first[0], second[0]) < min(first[1], second[1])


def check_load_intervals(regions, label):
    for name, region in regions.items():
        if not covers((0, PHYS_LIMIT), region):
            raise ImageError(f"{label}: {name} outside the 48-bit physical address space")
        for other, candidate in regions.items():
            if other != name and overlaps(region, candidate):
                raise ImageError(f"{label}: {name} overlaps {other}")
    kernel, ramdisk = regions["kernel"], regions["ramdisk"]
    initrd_window_start = min(kernel[0], ramdisk[0]) & -(1024 * MIB)
    if max(kernel[1], ramdisk[1]) > initrd_window_start + 32 * 1024 * MIB:
        raise ImageError(f"{label}: kernel and initramfs exceed the ARM64 joint 32 GiB window")


def outside_ram(banks, regions):
    # Adjacent banks can supply continuous coverage. Never bridge a gap.
    continuous = []
    for start, end in sorted(banks):
        if continuous and start <= continuous[-1][1]:
            first, last = continuous[-1]
            continuous[-1] = (first, max(last, end))
        else:
            continuous.append((start, end))
    return [name for name, span in regions.items() if not any(covers(bank, span) for bank in continuous)]


def reserved_overlaps(reserved, regions):
    return [name for name, span in regions.items() if any(overlaps(span, item) for item in reserved)]


def dtb_mapping(span):
    return span[0] & -M2, aligned(span[1], M2)


def check_layout(layout, kernel, stored_kernel_size, ramdisk_size, dtb, dtb_size, reference):
    # Android file alignment and ARM64 memory alignment are independent.
    if layout.page_size != PAGE:
        raise ImageError("layout: boot image pages must be 4096 bytes")
    base = layout.kernel_addr - kernel.text_offset
    if layout.kernel_addr >= 1 << 32 or base < 0 or base % M2:
        raise ImageError("layout: kernel address must equal a 2 MiB base plus ARM64 text_offset")
    if not 0 < layout.ramdisk_addr < 1 << 32 or layout.ramdisk_addr % PAGE:
        raise ImageError("layout: ramdisk address must be a nonzero 32-bit 4 KiB-aligned address")
    if not 0 <= layout.tags_addr < 1 << 32 or layout.tags_addr % 4:
        raise ImageError("layout: tags address must be a 32-bit word-aligned address")
    if not 0 < layout.dtb_addr < PHYS_LIMIT or layout.dtb_addr % 8:
        raise ImageError("layout: DTB address must be a nonzero 8-byte-aligned address")
    window = layout.window_start, layout.window_start + layout.window_size
    if (
        layout.window_start % PAGE or layout.window_size % PAGE
        or not 0 <= window[0] < window[1] <= PHYS_LIMIT or layout.window_size > 32 * 1024 * MIB
    ):
        raise ImageError("layout: invalid declared address window")
    if not window[0] <= base < window[1]:
        raise ImageError("layout: ARM64 kernel base outside the declared address window")

    regions = {
        "kernel": (layout.kernel_addr, layout.kernel_addr + aligned(
            max(kernel.ram_size, stored_kernel_size), PAGE)),
        "ramdisk": (layout.ramdisk_addr, layout.ramdisk_addr + aligned(ramdisk_size, PAGE)),
        "dtb": (layout.dtb_addr, layout.dtb_addr + dtb_size),
    }
    if layout.tags_addr:
        regions["tags"] = layout.tags_addr, layout.tags_addr + PAGE
    for name, region in regions.items():
        if not covers(window, region):
            raise ImageError(f"layout: {name} outside the declared address window")
    check_load_intervals(regions, "layout")

    mapping = dtb_mapping(regions["dtb"])
    mapped_regions = {**regions, "dtb": mapping}
    collisions = reserved_overlaps(dtb.reserved, mapped_regions)
    outside, coverage = [], "unknown"
    if dtb.ram:
        outside = outside_ram(dtb.ram, {**mapped_regions, "kernel-base": (base, base + 1)})
        coverage = "conflicting" if outside else "covered"
    if reference and (collisions or outside):
        raise ImageError("layout: DTB memory contradicts the reference "
                         f"(reserved overlap: {collisions}; outside DT RAM: {outside})")
    return {
        "kind": "caller-numeric-reference" if reference else "synthetic-file-test",
        "fields": vars(layout),
        "load_intervals_end_exclusive": regions,
        "dtb_mapping_interval_end_exclusive": mapping,
        "dtb_ram_banks": len(dtb.ram),
        "dtb_ram_coverage": coverage,
        "outside_described_dtb_ram": outside,
        "dtb_static_reservations": len(dtb.reserved),
        "dtb_reservation_overlaps": collisions,
        "dtb_dynamic_reservations": dtb.dynamic_reservations,
        "physical_handoff_verified": False,
    }


@dataclass(frozen=True)
class HandoffEvidence:
    kernel_addr: int
    ramdisk_span: tuple[int, int]
    dtb_span: tuple[int, int]
    ram_banks: tuple[tuple[int, int], ...]
    reserved_ranges: tuple[tuple[int, int], ...]


def evidence_span(value, label):
    if (
        not isinstance(value, list) or len(value) != 2
        or any(type(bound) is not int for bound in value)
        or not 0 <= value[0] < value[1] <= PHYS_LIMIT
    ):
        raise ImageError(f"handoff evidence: invalid {label} span; expected [start, end)")
    return tuple(value)


def evidence_ranges(values, label, *, required=False):
    if not isinstance(values, list) or len(values) > MAX_RANGES or (required and not values):
        raise ImageError(f"handoff evidence: expected a bounded {label} range list")
    ordered = tuple(sorted(evidence_span(value, label) for value in values))
    if any(left[1] > right[0] for left, right in pairwise(ordered)):
        raise ImageError(f"handoff evidence: overlapping or duplicate {label} ranges")
    return ordered


def read_handoff(path):
    try:
        raw = read_file(path, MAX_EVIDENCE, "handoff evidence")
    except (OSError, ImageError) as exc:
        raise ImageError("handoff evidence: expected a readable bounded regular file") from exc
    try:
        values = json.loads(raw, object_pairs_hook=unique_object)
    except (ValueError, RecursionError) as exc:
        raise ImageError("handoff evidence: invalid JSON or duplicate field") from exc
    if not isinstance(values, dict) or set(values) != {field.name for field in fields(HandoffEvidence)}:
        raise ImageError("handoff evidence: expected exactly the five documented fields")
    kernel_addr = values["kernel_addr"]
    if type(kernel_addr) is not int or not 0 < kernel_addr < PHYS_LIMIT:
        raise ImageError("handoff evidence: invalid kernel address")
    return HandoffEvidence(
        kernel_addr, evidence_span(values["ramdisk_span"], "ramdisk"), evidence_span(values["dtb_span"], "DTB"),
        evidence_ranges(values["ram_banks"], "RAM bank", required=True),
        evidence_ranges(values["reserved_ranges"], "reserved"),
    )


def compare_handoff(evidence, kernel, ramdisk_size, dtb):
    """Compare submitted runtime spans; header addresses are deliberately unavailable here."""
    base = evidence.kernel_addr - kernel.text_offset
    if base < 0 or base % M2:
        raise ImageError("handoff evidence: kernel address must equal a 2 MiB base plus ARM64 text_offset")
    ramdisk_start, ramdisk_end = evidence.ramdisk_span
    if not ramdisk_start or ramdisk_end - ramdisk_start != ramdisk_size:
        raise ImageError("handoff evidence: ramdisk span does not match the verified gzip ramdisk length")
    dtb_start, dtb_end = evidence.dtb_span
    if not dtb_start or dtb_start % 8 or not 40 <= dtb_end - dtb_start <= MAX_DTB:
        raise ImageError("handoff evidence: invalid final DTB alignment or size")
    regions = {
        "kernel": (evidence.kernel_addr, evidence.kernel_addr + aligned(kernel.ram_size, PAGE)),
        "ramdisk": (ramdisk_start & -PAGE, aligned(ramdisk_end, PAGE)),
        "dtb": evidence.dtb_span,
    }
    check_load_intervals(regions, "handoff evidence")
    mapping = dtb_mapping(evidence.dtb_span)
    mapped_regions = {**regions, "dtb": mapping, "kernel-base": (base, base + 1)}
    outside = outside_ram(evidence.ram_banks, mapped_regions)
    if outside:
        raise ImageError(f"handoff evidence: outside supplied RAM: {', '.join(outside)}")
    for name, reserved in (("supplied", evidence.reserved_ranges), ("packaged DT static", dtb.reserved)):
        collisions = reserved_overlaps(reserved, mapped_regions)
        if collisions:
            raise ImageError(f"handoff evidence: overlap with {name} reservations: {', '.join(collisions)}")
    return {
        "kind": "caller-supplied-range-comparison",
        "load_intervals_end_exclusive": {**regions, "ramdisk": evidence.ramdisk_span},
        "ramdisk_page_interval_end_exclusive": regions["ramdisk"],
        "dtb_mapping_interval_end_exclusive": mapping,
        "supplied_ram_banks": len(evidence.ram_banks),
        "supplied_reserved_ranges": len(evidence.reserved_ranges),
        "physical_handoff_verified": False,
    }
