# SPDX-License-Identifier: MIT
"""Optional operation for the existing exclusive port owner."""

from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import client


def query(fd: int) -> str:
    text = client._query(fd, 5, False, b"LATE", strict=True)
    if text == "armed":
        return text
    labels = text.split(" ")
    if len(labels) != 2:
        raise ValueError("invalid late result")
    for label in labels:
        if label != "unknown" and not (
            re.fullmatch(r"(main|stop|post)-[1-9][0-9]{0,2}", label)
            and int(label.split("-")[1]) <= 255
        ):
            raise ValueError("invalid late result")
    return text
