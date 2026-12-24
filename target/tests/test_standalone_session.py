# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Discover the original standalone Monado tests under their established IDs."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    import _standalone_contract_cases
    import _standalone_fixture
    import _standalone_preflight_cases
    import _standalone_telemetry_cases
finally:
    sys.path.pop(0)

_TURNIP_ICD_JSON = _standalone_fixture._TURNIP_ICD_JSON
_OPENXR_MONADO_JSON = _standalone_fixture._OPENXR_MONADO_JSON
_MAINLINE_FAN_ZONES = _standalone_fixture._MAINLINE_FAN_ZONES
_load_helper_module = _standalone_fixture._load_helper_module
_failed_checks = _standalone_fixture._failed_checks
_write_fan_state = _standalone_fixture._write_fan_state
_build_complete_pico4_sandbox = _standalone_fixture._build_complete_pico4_sandbox


class TestStandaloneOpenMonadoSession(
    _standalone_contract_cases.StandaloneContractCases,
    _standalone_preflight_cases.StandalonePreflightCases,
    _standalone_telemetry_cases.StandaloneTelemetryCases,
):
    pass


if __name__ == "__main__":
    import unittest

    unittest.main()
