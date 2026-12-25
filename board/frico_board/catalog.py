# SPDX-License-Identifier: MIT
"""Loader for the verified PICO 4 / SM8250 / Linux 7.2 board enablement catalog."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

DEFAULT_CATALOG_PATH = (
    Path(__file__).resolve().parent.parent / "data" / "pico4_board_catalog.json"
)


def load_board_catalog(path: Path = DEFAULT_CATALOG_PATH) -> dict[str, Any]:
    """Load the verified PICO 4 board enablement JSON catalog."""
    return json.loads(path.read_text(encoding="utf-8"))
