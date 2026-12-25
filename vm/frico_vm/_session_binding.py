# SPDX-License-Identifier: MIT
"""Pinned inputs and nonce-bound receipts for the synthetic composed session."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path

from .guest_compose import SHA256, ComposeError, directory, read_at

POLICY = "synthetic-steam-session-v1"
MARKER = b"FRICO_SESSION_BINDING"
PATHS = (
    "usr/bin/gamescope",
    "opt/steamvr/bin/linuxarm64/vrstartup",
    "usr/lib/steam/steamrtarm64/steam",
    "opt/steamvr/bin/linuxarm64/vrserver",
    "opt/steamvr/bin/linuxarm64/vrcompositor",
)
RESULTS = frozenset(
    {
        "pass",
        "root",
        "unit_path",
        "unit_size",
        "unit_missing",
        "unit_masked",
        "unit_syntax",
        "unsupported_override",
        "target_edge",
        "exec_start",
        "exec_args",
        "wrong_main",
        "wrapper",
        "not_executable",
        "main_digest",
        "budget",
        "translation_required",
        "interpreter",
        "missing_library",
        "shadowed_library",
        "unsupported_search",
        "invalid_elf",
    }
)


@dataclass(frozen=True)
class SessionBinding:
    """Snapshots independently pinned content before the selector starts."""

    pins: bytes
    sha256: str
    target_sha256: str

    @classmethod
    def read(cls, path: Path, sha256: str, target_sha256: str) -> SessionBinding:
        if not SHA256.fullmatch(sha256) or not SHA256.fullmatch(target_sha256):
            raise ComposeError("session_pins")
        try:
            with directory(path.parent) as parent:
                pins, _ = read_at(parent, path.name, 1024)
            text = pins.decode("ascii")
        except (OSError, ValueError, ComposeError) as exc:
            raise ComposeError("session_pins") from exc
        lines = text.removesuffix("\n").split("\n")
        if (
            not text.endswith("\n")
            or hashlib.sha256(pins).hexdigest() != sha256
            or len(lines) != len(PATHS)
            or any(
                len(line) != 65 + len(name)
                or not SHA256.fullmatch(line[:64])
                or line[64:] != f" {name}"
                for line, name in zip(lines, PATHS)
            )
        ):
            raise ComposeError("session_pins")
        return cls(pins, sha256, target_sha256)

    def request(
        self, nonce: str, volume_sha256: str, subvolid: int, index: bytes
    ) -> BindingRequest:
        index_sha256 = hashlib.sha256(index).hexdigest()
        context = (
            f"{POLICY} {nonce} {subvolid} {volume_sha256} {self.target_sha256} "
            f"{index_sha256} {self.sha256}\n"
        ).encode("ascii")
        return BindingRequest(nonce, context, self.pins)


@dataclass(frozen=True)
class BindingRequest:
    nonce: str
    context: bytes
    pins: bytes

    def evidence(
        self, events: list[tuple[int, bytes]], before: int
    ) -> tuple[str, str] | None:
        if len(events) != 1 or events[0][0] >= before:
            return None
        try:
            marker, nonce, status, digest = events[0][1].decode("ascii").split(" ")
        except (UnicodeDecodeError, ValueError):
            return None
        if (
            marker != MARKER.decode("ascii")
            or nonce != self.nonce
            or status not in RESULTS
            or digest
            != hashlib.sha256(self.context + f"{status}\n".encode("ascii")).hexdigest()
        ):
            return None
        return status, digest
