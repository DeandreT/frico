# SPDX-License-Identifier: MIT
"""Compatibility API for read-only local recovery verification in Rust."""

from pathlib import Path

from ._assessment import RecoveryError, RecoveryReport, recovery_response

__all__ = [
    "ALLOWED_ROLES",
    "MAX_FILES",
    "MAX_MANIFEST_BYTES",
    "MAX_TOTAL_BYTES",
    "PARTITION_ROLES",
    "REFERENCE_ROLES",
    "SCHEMA_VERSION",
    "SCOPED_PARTITION_ROLES",
    "SCOPED_SCHEMA_VERSION",
    "SLOTTABLE_ROLES",
    "RecoveryError",
    "verify_recovery_manifest",
]

SCHEMA_VERSION = "frico.recovery.manifest.v1"
SCOPED_SCHEMA_VERSION = "frico.recovery.manifest.v2"
PARTITION_ROLES = (
    "abl_a",
    "abl_b",
    "boot_a",
    "boot_b",
    "devinfo",
    "dtbo_a",
    "dtbo_b",
    "modemst1",
    "modemst2",
    "persist",
    "vbmeta_a",
    "vbmeta_b",
)
REFERENCE_ROLES = frozenset({"gpt_layout", "stock_archive"})
ALLOWED_ROLES = REFERENCE_ROLES.union(PARTITION_ROLES, ("abl",))
SCOPED_PARTITION_ROLES = frozenset(
    (
        *PARTITION_ROLES,
        "abl",
        "boot",
        "dtbo",
        "vbmeta",
        "recovery",
        "recovery_a",
        "recovery_b",
    )
)
SLOTTABLE_ROLES = ("abl", "boot", "dtbo", "vbmeta", "recovery")
MAX_FILES = 15
MAX_MANIFEST_BYTES = 16 * 1024
MAX_TOTAL_BYTES = 32 * 1024**3


def verify_recovery_manifest(path: Path) -> RecoveryReport:
    """Match the listed bytes and report role coverage only after every entry matches."""
    return recovery_response(path)
