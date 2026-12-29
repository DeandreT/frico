# SPDX-License-Identifier: MIT
"""Ordered console evidence for the two generated OverlayFS trials."""

import re

PREFIXES = ("VIEW", "BEFORE", "VERIFIED", "ORIGIN_", "FAIL", "OVERLAY")
MOUNT = (
    r"OVERLAY overlay /sysroot overlay (?:[^,\s]+,)*"
    r"lowerdir=/private:/board/overlay:/system,upperdir=/ram/upper,workdir=/ram/work"
    r"(?:,[^,\s]+)* 0 0"
)
VIEW = r" legacy=[01]{2} pair=[01]{2} stat=[01] bytes="
EXPECTED = (
    r"VERIFIED xino_auto=[YN?]",
    MOUNT,
    r"BEFORE shadow=1 lower-merged=[01]{2}",
    "VIEW shadow" + VIEW + "AA",
    MOUNT,
    r"BEFORE shadow=0 lower-merged=[01]{2}",
    "VIEW lower" + VIEW + "AA",
    "VIEW copy" + VIEW + "AA",
    "VIEW changed" + VIEW + "AB",
    "ORIGIN_OK",
)


def validate(lines: list[str]) -> None:
    records = [line for line in lines if line.startswith(PREFIXES)]
    if len(records) != len(EXPECTED):
        raise ValueError("incomplete or extra OverlayFS evidence")
    for pattern, line in zip(EXPECTED, records, strict=True):
        if not re.fullmatch(pattern, line):
            raise ValueError(f"unexpected OverlayFS record: {line}")
