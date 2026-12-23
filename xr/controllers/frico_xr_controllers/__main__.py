# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Module CLI entry point: python3 -m frico_xr_controllers."""

from __future__ import annotations

import sys

from .verifier import main

if __name__ == "__main__":
    raise SystemExit(main())
