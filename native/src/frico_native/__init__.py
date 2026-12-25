# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline end-to-end native PICO 4 (A8110 / phoenix) Linux board bundle builder."""

from __future__ import annotations

from .base_compare import BaseCompareError, compare_base_rootfs
from .board_layer import export_board_layer, verify_board_layer
from .builder import (
    BundleBuildError,
    BundleVerifyError,
    build_native_bundle,
    compare_bundle_to_base,
    plan_native_bundle,
    verify_native_bundle,
)
from .integrations import IntegrationError
from .kernel import KernelVerifyError, verify_kernel_inputs
from .pins import KERNEL_PIN, KERNEL_RELEASE_FILES, KernelFilePin, KernelPinSpec
from .safety import PathSafetyError

__all__ = [
    "KERNEL_PIN",
    "KERNEL_RELEASE_FILES",
    "BaseCompareError",
    "BundleBuildError",
    "BundleVerifyError",
    "IntegrationError",
    "KernelFilePin",
    "KernelPinSpec",
    "KernelVerifyError",
    "PathSafetyError",
    "__version__",
    "build_native_bundle",
    "compare_base_rootfs",
    "compare_bundle_to_base",
    "export_board_layer",
    "plan_native_bundle",
    "verify_board_layer",
    "verify_kernel_inputs",
    "verify_native_bundle",
]
__version__ = "0.1.0"
