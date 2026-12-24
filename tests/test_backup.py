# SPDX-License-Identifier: MIT
"""Discovery entry point for the synthetic backup regression suite."""

from tests.backup_archive_cases import BackupArchiveTests
from tests.backup_capture_cases import BackupCaptureTests
from tests.backup_snapshot_cases import SharedSnapshotTests
from tests.backup_snapshot_failure_cases import (
    SharedSnapshotFailureTests,
)

__all__ = [
    "BackupArchiveTests",
    "BackupCaptureTests",
    "SharedSnapshotFailureTests",
    "SharedSnapshotTests",
]
