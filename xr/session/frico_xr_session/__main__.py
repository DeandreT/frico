# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""CLI entry point for ``python3 -m frico_xr_session``."""

from __future__ import annotations

import sys

from .inspector import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
