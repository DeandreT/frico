# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Isolated ARM64 OpenXR PICO 4 controller action pipeline verification."""

from .verifier import (
    CONTROLLERS_DIR,
    DEFAULT_OPENXR_INCLUDE_DIR,
    DEFAULT_QEMU_CPU,
    DEFAULT_SRC_PATH,
    EXPECTED_PICO4_PROFILE,
    EXPECTED_SIMULATED_FALLBACK_PROFILE,
    REPO_ROOT,
    ControllerActionsError,
    compile_controller_actions_client,
    controller_actions_contract,
    evaluate_controller_actions_outcome,
    main,
    run_controller_actions_diagnostic,
)

__all__ = [
    "CONTROLLERS_DIR",
    "DEFAULT_OPENXR_INCLUDE_DIR",
    "DEFAULT_QEMU_CPU",
    "DEFAULT_SRC_PATH",
    "EXPECTED_PICO4_PROFILE",
    "EXPECTED_SIMULATED_FALLBACK_PROFILE",
    "REPO_ROOT",
    "ControllerActionsError",
    "compile_controller_actions_client",
    "controller_actions_contract",
    "evaluate_controller_actions_outcome",
    "main",
    "run_controller_actions_diagnostic",
]
