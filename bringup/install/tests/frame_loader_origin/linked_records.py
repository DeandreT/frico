# SPDX-License-Identifier: MIT
"""Ordered results for the generated glibc program."""

import re

from overlay_records import MOUNT, PREFIXES

OWNER = "owner=/run/host/usr/lib/demo.so:demo_value"
A = OWNER + " visible=A rx=A return=17"
EXPECTED_LINKED = (
    r"VERIFIED xino_auto=[YN?]",
    MOUNT,
    r"BEFORE shadow=1 lower-merged=[01]{2}",
    re.escape("DSO shadow " + A),
    MOUNT,
    r"BEFORE shadow=0 lower-merged=[01]{2}",
    re.escape("DSO lower " + A),
    re.escape("DSO alias " + A),
    "DSO other owner=/run/host/usr/lib/next:demo_value visible=B rx=B return=29",
    re.escape("DSO copy " + A),
    re.escape(f"DSO replaced {OWNER} visible=B rx=A return=17"),
    re.escape(f"DSO fresh {OWNER} visible=B rx=B return=29"),
    "ORIGIN_OK",
)


def validate_linked(lines: list[str]) -> None:
    records = [line for line in lines if line.startswith((*PREFIXES, "DSO"))]
    for pattern, line in zip(EXPECTED_LINKED, records, strict=True):
        if not re.fullmatch(pattern, line):
            raise ValueError(f"unexpected linked observation: {line}")
