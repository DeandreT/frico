# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline end-to-end native PICO 4 (A8110 / phoenix) Linux board bundle builder."""

from __future__ import annotations

from .base_compare import BaseCompareError, compare_base_rootfs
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
    "__version__",
    "KERNEL_PIN",
    "KERNEL_RELEASE_FILES",
    "KernelFilePin",
    "KernelPinSpec",
    "BaseCompareError",
    "BundleBuildError",
    "BundleVerifyError",
    "IntegrationError",
    "KernelVerifyError",
    "PathSafetyError",
    "plan_native_bundle",
    "build_native_bundle",
    "compare_bundle_to_base",
    "verify_native_bundle",
    "verify_kernel_inputs",
    "compare_base_rootfs",
]
__version__ = "0.1.0"
