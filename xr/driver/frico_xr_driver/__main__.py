# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Module entry point for ``python3 -m frico_xr_driver``."""

from __future__ import annotations

import sys

from .smoke import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
