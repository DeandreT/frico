# SPDX-License-Identifier: MIT
"""Transport opt-in system-only observation profiles and validate redacted receipts."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path

from .guest_compose import SHA256, ComposeError, directory, read_at

POLICY = "steam-frame-system-observation-v1"
PACKAGED_POLICY = "steam-frame-packaged-session-v1"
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

PACKAGED_SUMMARY_STATES = frozenset({"matched", "partial", "mismatch", "absent"})
PACKAGED_MEMBER_STATES = (FILE_STATES - {"malformed"}) | {
    "matched",
    "pin_mismatch",
    "mode_mismatch",
}
CONFLICT_PRESENCE_STATES = frozenset(
    {"none", "present", "unsafe_path", "limit", "unreadable"}
)
UNIT_OVERRIDE_STATES = frozenset(
    {"none", "override", "masked", "unsafe_path", "limit", "unreadable"}
)
BROAD_DROPIN_STATES = frozenset(
    {"none", "prefix", "type_wide", "both", "unsafe_path", "limit", "unreadable"}
)
PACKAGED_FIELDS = (
    ("packaged_files", PACKAGED_SUMMARY_STATES),
    ("sddm_dropin", PACKAGED_MEMBER_STATES),
    ("wayland_desktop", PACKAGED_MEMBER_STATES),
    ("session_launcher", PACKAGED_MEMBER_STATES),
    ("session_target", PACKAGED_MEMBER_STATES),
    ("session_service", PACKAGED_MEMBER_STATES),
    ("gamescope_session", PACKAGED_MEMBER_STATES),
    ("gamescope_onready", PACKAGED_MEMBER_STATES),
    ("sddm_vendor_configs", CONFLICT_PRESENCE_STATES),
    ("sddm_etc_configs", CONFLICT_PRESENCE_STATES),
    ("desktop_duplicates", CONFLICT_PRESENCE_STATES),
    ("systemd_unit_overrides", UNIT_OVERRIDE_STATES),
    ("systemd_broad_dropins", BROAD_DROPIN_STATES),
)

ObservationReport = dict[str, str | bool]


def _packaged_summary(members: list[str]) -> str:
    matched = sum(1 for item in members if item == "matched")
    missing = sum(1 for item in members if item == "missing")
    if matched == len(members):
        return "matched"
    if missing == len(members):
        return "absent"
    if matched > 0:
        return "partial"
    return "mismatch"


@dataclass(frozen=True)
class SystemObservation:
    profile: bytes
    sha256: str
    target_sha256: str
    policy: str = POLICY

    @classmethod
    def read(cls, path: Path, sha256: str, target_sha256: str) -> SystemObservation:
        if not SHA256.fullmatch(sha256) or not SHA256.fullmatch(target_sha256):
            raise ComposeError("system_observation_profile")
        try:
            with directory(path.parent) as parent:
                profile, _ = read_at(parent, path.name, 1536)
        except (OSError, ComposeError) as exc:
            raise ComposeError("system_observation_profile") from exc
        if hashlib.sha256(profile).hexdigest() != sha256:
            raise ComposeError("system_observation_profile")
        if profile.startswith(f"{POLICY}\n".encode("ascii")):
            policy = POLICY
        elif profile == f"{PACKAGED_POLICY}\n".encode("ascii"):
            policy = PACKAGED_POLICY
        else:
            raise ComposeError("system_observation_profile")
        return cls(profile, sha256, target_sha256, policy)

    def request(
        self, nonce: str, volume_sha256: str, subvolid: int, index: bytes
    ) -> ObservationRequest:
        if self.policy not in (POLICY, PACKAGED_POLICY):
            raise ComposeError("system_observation_profile")
        context = (
            f"{self.policy} {nonce} {subvolid} {volume_sha256} {self.target_sha256} "
            f"{hashlib.sha256(index).hexdigest()} {self.sha256}\n"
        ).encode("ascii")
        return ObservationRequest(nonce, context, self.profile, self.policy)


@dataclass(frozen=True)
class ObservationRequest:
    nonce: str
    context: bytes
    profile: bytes
    policy: str = POLICY

    def evidence(
        self, events: list[tuple[int, bytes]], before: int
    ) -> ObservationReport | None:
        if len(events) != 1 or events[0][0] >= before:
            return None
        try:
            parts = events[0][1].decode("ascii").split(" ")
        except UnicodeDecodeError:
            return None
        if self.policy == POLICY:
            return self._profile_evidence(parts)
        if self.policy == PACKAGED_POLICY:
            return self._packaged_evidence(parts)
        return None

    def _profile_evidence(self, parts: list[str]) -> ObservationReport | None:
        if len(parts) != 2 + len(FIELDS) + 1:
            return None
        marker, nonce, *statuses, digest = parts
        if (
            marker != MARKER.decode("ascii")
            or nonce != self.nonce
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

    def _packaged_evidence(self, parts: list[str]) -> ObservationReport | None:
        if len(parts) != 3 + len(PACKAGED_FIELDS) + 1:
            return None
        marker, nonce, policy, *statuses, digest = parts
        if (
            marker != MARKER.decode("ascii")
            or nonce != self.nonce
            or policy != PACKAGED_POLICY
            or any(
                value not in choices
                for value, (_, choices) in zip(statuses, PACKAGED_FIELDS)
            )
            or statuses[0] != _packaged_summary(statuses[1:8])
            or digest
            != hashlib.sha256(
                self.context + (" ".join(statuses) + "\n").encode("ascii")
            ).hexdigest()
        ):
            return None
        report: ObservationReport = {
            name: value for value, (name, _) in zip(statuses, PACKAGED_FIELDS)
        }
        report.update(
            policy=PACKAGED_POLICY,
            inputs_executed=False,
            installed_system_verified=False,
            runtime_verified=False,
            config_resolution_inferred=False,
            installed_client_verified=False,
        )
        return report
