# SPDX-License-Identifier: MIT
"""Compatibility entry point for the offline Rust Basalt VIT diagnostic."""

from collections.abc import Sequence
import os
from pathlib import Path
import sys

MANIFEST = Path(__file__).resolve().parents[3] / "rust" / "Cargo.toml"
CARGO = "/usr/bin/cargo"


def main(argv: Sequence[str] | None = None) -> int:
    arguments = sys.argv[1:] if argv is None else argv
    command = (
        CARGO,
        "+nightly",
        "run",
        "--manifest-path",
        str(MANIFEST),
        "--offline",
        "--locked",
        "--release",
        "--bin",
        "vit-diagnostic",
        "--",
        *arguments,
    )
    try:
        os.execve(CARGO, command, {**os.environ, "RUSTUP_AUTO_INSTALL": "0"})
    except OSError as exc:
        print(f"Basalt VIT diagnostic failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
