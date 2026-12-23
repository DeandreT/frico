# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Optional offline ARM64 Gamescope (--backend openvr) and Xwayland session layer for Frico."""

from .builder import (
    COMPOSED_ARTIFACT_KIND,
    COMPOSED_MANIFEST_NAME,
    GamescopeBuildError,
    GamescopeVerifyError,
    build_gamescope_layer,
    check_composed_viability,
    compose_and_verify_ext4,
    compose_base_with_gamescope,
    describe_layer_inputs,
    inspect_composed_session,
    plan_gamescope_layer,
    verify_composed_base,
    verify_gamescope_layer,
    verify_sandbox_execution,
)
from .profile import COMPATIBLE_BASE_PROFILE, DELTA_MANIFEST_RELPATH, LAYER_NAME
from .safety import GamescopeSafetyError

__all__ = [
    "COMPATIBLE_BASE_PROFILE",
    "COMPOSED_ARTIFACT_KIND",
    "COMPOSED_MANIFEST_NAME",
    "DELTA_MANIFEST_RELPATH",
    "LAYER_NAME",
    "GamescopeBuildError",
    "GamescopeSafetyError",
    "GamescopeVerifyError",
    "build_gamescope_layer",
    "check_composed_viability",
    "compose_and_verify_ext4",
    "compose_base_with_gamescope",
    "describe_layer_inputs",
    "inspect_composed_session",
    "plan_gamescope_layer",
    "verify_composed_base",
    "verify_gamescope_layer",
    "verify_sandbox_execution",
]
