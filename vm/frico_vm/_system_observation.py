# SPDX-License-Identifier: MIT
"""Transport the opt-in system-only profile and validate its redacted receipt."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path

from .guest_compose import SHA256, ComposeError, directory, read_at

POLICY = "steam-frame-system-observation-v1"
MARKER = b"FRICO_SYSTEM_OBSERVATION"
FILE_STATES = frozenset(
    {"missing", "unsafe_path", "unreadable", "changed", "limit", "malformed"}
)
TEXT_STATES = FILE_STATES | {"pin_mismatch", "unsupported_selection"}
ELF_STATES = FILE_STATES | {
    "native_aarch64",
    "wrapper",
    "not_executable",
    "translation_required",
    "wrong_abi",
}
FIELDS = (
    (
        "config",
        TEXT_STATES | {"selected", "unsupported_override", "selection_mismatch"},
    ),
    (
        "desktop",
        TEXT_STATES
        | {"matches_launcher", "not_checked", "ambiguous", "launcher_mismatch"},
    ),
    ("launcher", ELF_STATES | {"not_checked"}),
    ("vrstartup", ELF_STATES),
    ("vrserver", ELF_STATES),
    ("vrcompositor", ELF_STATES),
    (
        "client",
        (ELF_STATES - {"native_aarch64"})
        | {"direct_aarch64", "native_unselected", "bootstrap_only", "unresolved"},
    ),
    ("bootstrap", FILE_STATES | {"header_present"}),
)

ObservationReport = dict[str, str | bool]


@dataclass(frozen=True)
class SystemObservation:
    profile: bytes
    sha256: str
    target_sha256: str

    @classmethod
    def read(cls, path: Path, sha256: str, target_sha256: str) -> SystemObservation:
        if not SHA256.fullmatch(sha256) or not SHA256.fullmatch(target_sha256):
            raise ComposeError("system_observation_profile")
        try:
            with directory(path.parent) as parent:
                profile, _ = read_at(parent, path.name, 1536)
        except (OSError, ComposeError) as exc:
            raise ComposeError("system_observation_profile") from exc
        if hashlib.sha256(profile).hexdigest() != sha256 or not profile.startswith(
            f"{POLICY}\n".encode("ascii")
        ):
            raise ComposeError("system_observation_profile")
        return cls(profile, sha256, target_sha256)

    def request(
        self, nonce: str, volume_sha256: str, subvolid: int, index: bytes
    ) -> ObservationRequest:
        context = (
            f"{POLICY} {nonce} {subvolid} {volume_sha256} {self.target_sha256} "
            f"{hashlib.sha256(index).hexdigest()} {self.sha256}\n"
        ).encode("ascii")
        return ObservationRequest(nonce, context, self.profile)


@dataclass(frozen=True)
class ObservationRequest:
    nonce: str
    context: bytes
    profile: bytes

    def evidence(
        self, events: list[tuple[int, bytes]], before: int
    ) -> ObservationReport | None:
        if len(events) != 1 or events[0][0] >= before:
            return None
        try:
            marker, nonce, *statuses, digest = events[0][1].decode("ascii").split(" ")
        except (UnicodeDecodeError, ValueError):
            return None
        if (
            marker != MARKER.decode("ascii")
            or nonce != self.nonce
            or len(statuses) != len(FIELDS)
            or any(
                value not in choices for value, (_, choices) in zip(statuses, FIELDS)
            )
            or digest
            != hashlib.sha256(
                self.context + (" ".join(statuses) + "\n").encode("ascii")
            ).hexdigest()
        ):
            return None
        report: ObservationReport = {
            name: value for value, (name, _) in zip(statuses, FIELDS)
        }
        report.update(
            policy=POLICY,
            inputs_executed=False,
            installed_system_verified=False,
            runtime_verified=False,
        )
        return report
