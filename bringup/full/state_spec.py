# SPDX-License-Identifier: MIT
"""Persistent Phoenix state contract shared by packing and installation."""

from dataclasses import dataclass
import hashlib
import re

MARKER = b"FRICO_STATE_V2\n"
GUARD = b"G" * 4096
GUARD_SHA256 = hashlib.sha256(GUARD).hexdigest()
MAX_SPEC = 256


@dataclass(frozen=True)
class StateSpec:
    identity: str
    measurement: str
    prefix: int | None = None

    def encode(self) -> bytes:
        if not re.fullmatch(r"[0-9a-f]{32}", self.identity) or not re.fullmatch(
            r"[0-9a-f]{64}", self.measurement
        ):
            raise ValueError("invalid state identity or measurement")
        pair = f"{self.identity}\n{self.measurement}\n".encode("ascii")
        if self.prefix is None:
            return pair
        if not 4096 < self.prefix <= 1 << 40 or self.prefix % 4096:
            raise ValueError("invalid state prefix")
        return (
            MARKER
            + pair
            + (f"{self.prefix} {self.prefix - 4096} 4096\n{GUARD_SHA256}\n").encode(
                "ascii"
            )
        )


def parse(raw: bytes) -> StateSpec:
    if len(raw) > MAX_SPEC:
        raise ValueError("oversized state specification")
    lines = raw.decode("ascii").splitlines()
    if raw.startswith(MARKER):
        _, identity, measurement, extent, _ = lines
        prefix, _, _ = extent.split(" ")
        state = StateSpec(identity, measurement, int(prefix))
        if state.encode() != raw:
            raise ValueError("noncanonical guarded state specification")
        return state
    identity, measurement = lines
    state = StateSpec(identity, measurement)
    state.encode()  # Keep legacy splitlines semantics.
    return state
