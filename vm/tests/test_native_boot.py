# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline native boot suite; keep its established discovery and test IDs."""

import unittest

if __package__:
    from .native_boot_cases import console, dsp, inputs, scripts
else:
    from native_boot_cases import console, dsp, inputs, scripts


class NativeBootTests(
    inputs.NativeBootInputCases,
    scripts.NativeBootScriptCases,
    console.NativeBootConsoleCases,
    dsp.NativeBootDspCases,
):
    """Assemble the offline cases under the original unittest class name."""


if __name__ == "__main__":
    unittest.main()
