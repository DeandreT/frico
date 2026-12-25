# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline clean minimal ARM64 SteamOS userspace base builder for Frico."""

from __future__ import annotations

from .builder import (
    BaseBuildError,
    BaseVerifyError,
    assemble_with_target_ext4,
    build_clean_base,
    check_merged_viability,
    describe_profile_inputs,
    plan_clean_base,
    verify_clean_base,
    verify_sandbox_binaries,
)
from .profiles import (
    DELIBERATE_VERSION_CHOICES,
    PROFILE_MINIMAL,
    PROFILE_PICO4_RUNTIME,
    PROFILE_XR_EXTENDED,
    SUPPORTED_PROFILES,
)
from .safety import BaseSafetyError

__all__ = [
    "DELIBERATE_VERSION_CHOICES",
    "PROFILE_MINIMAL",
    "PROFILE_PICO4_RUNTIME",
    "PROFILE_XR_EXTENDED",
    "SUPPORTED_PROFILES",
    "BaseBuildError",
    "BaseSafetyError",
    "BaseVerifyError",
    "assemble_with_target_ext4",
    "build_clean_base",
    "check_merged_viability",
    "describe_profile_inputs",
    "plan_clean_base",
    "verify_clean_base",
    "verify_sandbox_binaries",
]
__version__ = "0.1.0"
