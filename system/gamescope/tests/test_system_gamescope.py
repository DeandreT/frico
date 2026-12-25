# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Stable discovery entry point for the offline Gamescope cases."""

from __future__ import annotations

from typing import TYPE_CHECKING
import unittest

if TYPE_CHECKING or __package__:
    from . import (
        _gamescope_composed_cases,
        _gamescope_layer_cases,
        _gamescope_sandbox_cases,
    )
else:
    import _gamescope_composed_cases
    import _gamescope_layer_cases
    import _gamescope_sandbox_cases


class TestSystemGamescope(
    _gamescope_layer_cases.LayerCases,
    _gamescope_composed_cases.ComposedCases,
    _gamescope_sandbox_cases.SandboxRefusalCases,
):
    """Collect the original case IDs for both discovery and direct execution."""


if __name__ == "__main__":
    unittest.main()
