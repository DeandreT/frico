# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Read-only offline ARM64 SteamVR + Gamescope session prerequisite inspector."""

from .inspector import (
    DEFAULT_EVIDENCE_PATH,
    REQUIRED_EGL_GLX_DISPATCH_SONAMES,
    SessionAuditError,
    inspect_session_prerequisites,
    load_session_reference,
    redact_report,
    seed_user_config,
)

__all__ = [
    "DEFAULT_EVIDENCE_PATH",
    "REQUIRED_EGL_GLX_DISPATCH_SONAMES",
    "SessionAuditError",
    "inspect_session_prerequisites",
    "load_session_reference",
    "redact_report",
    "seed_user_config",
]
