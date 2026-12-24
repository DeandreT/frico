# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline clean-base suite; preserve the established discovery and test IDs."""

from pathlib import Path
import sys

# The same helpers are importable for unittest discovery, package imports,
# and direct execution of this test file.
sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    import _system_base_build_cases
    import _system_base_fixture
    import _system_base_runtime_cases
finally:
    sys.path.pop(0)

SYSTEMD_DBUS_POLICIES = _system_base_fixture.SYSTEMD_DBUS_POLICIES
_make_minimal_aarch64_elf = _system_base_fixture._make_minimal_aarch64_elf
_write_pkg_tar_zst = _system_base_fixture._write_pkg_tar_zst
_create_synthetic_fixture = _system_base_fixture._create_synthetic_fixture


class TestSystemBase(
    _system_base_build_cases.SystemBaseBuildCases,
    _system_base_runtime_cases.SystemBaseRuntimeCases,
):
    pass


if __name__ == "__main__":
    import unittest

    unittest.main()
