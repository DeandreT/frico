# SPDX-License-Identifier: MIT
"""Module entrypoint for `python3 -m frico_board`."""

import sys

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
