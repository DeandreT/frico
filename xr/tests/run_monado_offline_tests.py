# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Run the offline Monado tests with one developer-provisioned host engine."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys

REPO_ROOT = Path(__file__).resolve().parents[2]


def main() -> int:
    sys.path.insert(0, str(REPO_ROOT / "tools"))
    from _frico_dev_parts.policy import DevToolError
    from _frico_dev_parts.rust_engine import offline_engine_env

    commands = (
        ("xr/tools/real_monado_openxr_diag.py", "self-test"),
        ("xr/tools/real_monado_service_diag.py", "self-test"),
        ("xr/tests/test_monado_verified_inputs.py", "-v"),
    )
    try:
        with offline_engine_env(REPO_ROOT, os.environ, needed=True) as environment:
            for command in commands:
                result = subprocess.run(
                    (sys.executable, "-B", *command),
                    cwd=REPO_ROOT,
                    env=environment,
                    check=False,
                )
                if result.returncode:
                    return result.returncode if result.returncode > 0 else 1
    except (DevToolError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
