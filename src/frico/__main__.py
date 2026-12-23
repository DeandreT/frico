# SPDX-License-Identifier: MIT
"""Allow `python3 -m frico` invocation."""

from __future__ import annotations

import sys

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
