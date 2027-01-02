# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""The developer suite registry and isolated Python test runner."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import nullcontext
from dataclasses import dataclass
import os
from pathlib import Path
import subprocess
import sys
from typing import Any, TextIO

from .dsp_runtime import (
    FIXTURE_ENV_VARS,
    FixtureNeeds,
    fixtures_needed,
    offline_dsp_env,
)
from .policy import REPO_ROOT, DevToolError
from .rust_engine import (
    BOOT_IMAGE_BIN_ENV,
    FIRMWARE_IMAGE_BIN_ENV,
    FRICO_RS_BIN_ENV,
    offline_engine_env,
)

_LIVE_TEST_ENV_VARS_TO_STRIP: tuple[str, ...] = (
    "FRICO_NETWORK_STAGED_DIR",
    "FRICO_NETWORK_WORK_DIR",
    "FRICO_AUDIO_STAGED_DIR",
    "FRICO_XR_STAGED_DIR",
    "FRICO_STAGED_DIR",
    "FRICO_INPUTS_DIR",
    "FRICO_KERNEL_TEST_BUNDLE",
    "FRICO_VIRT_USB_TEST_BUNDLE",
    "FRICO_COMPAT_INPUT_TEST_BUNDLE",
)


@dataclass(frozen=True)
class PythonTestSuite:
    name: str
    pythonpath_parts: tuple[str, ...]
    test_dir: str
    pattern: str | None = None
    opt_in: bool = False
    needs_engine: bool = False
    needs_boot_image: bool = False
    needs_firmware_image: bool = False


PYTHON_TEST_SUITES: tuple[PythonTestSuite, ...] = (
    PythonTestSuite("root", ("src",), "tests", needs_engine=True),
    PythonTestSuite("board", ("board",), "board/tests"),
    PythonTestSuite(
        "native", ("native/src", "native/tests"), "native/tests", needs_engine=True
    ),
    PythonTestSuite(
        "steamframe",
        ("steamframe/src", "steamframe"),
        "steamframe/tests",
        needs_engine=True,
    ),
    PythonTestSuite(
        "system", ("system/src", "system"), "system/tests", needs_engine=True
    ),
    PythonTestSuite(
        "system-base", ("system/base/src",), "system/base/tests", needs_engine=True
    ),
    PythonTestSuite(
        "system-gamescope",
        ("system/gamescope/src",),
        "system/gamescope/tests",
        needs_engine=True,
    ),
    PythonTestSuite(
        "system-audio",
        ("system/audio",),
        "system/audio",
        pattern="test_*.py",
        needs_engine=True,
    ),
    PythonTestSuite(
        "system-power",
        ("system/power",),
        "system/power",
        pattern="test_*.py",
        needs_engine=True,
    ),
    PythonTestSuite(
        "system-network",
        ("system/network",),
        "system/network",
        pattern="test_*.py",
        needs_engine=True,
    ),
    # Target and VM fixtures exercise sibling native/system assembly paths.
    PythonTestSuite("target", ("target/src",), "target/tests", needs_engine=True),
    PythonTestSuite("vm", ("vm", "steamframe/src"), "vm/tests", needs_engine=True),
    PythonTestSuite("xr-driver", ("xr/driver",), "xr/driver/tests", needs_engine=True),
    PythonTestSuite(
        "xr-session", ("xr/session",), "xr/session/tests", needs_engine=True
    ),
    PythonTestSuite(
        "xr-controllers", ("xr/controllers",), "xr/controllers/tests", needs_engine=True
    ),
    PythonTestSuite("bringup-init", ("bringup/init",), "bringup/init"),
    PythonTestSuite(
        "bringup-image",
        ("bringup/image",),
        "bringup/image",
        opt_in=True,
        needs_boot_image=True,
    ),
    PythonTestSuite(
        "bringup-kernel", ("bringup/kernel",), "bringup/kernel", opt_in=True
    ),
    PythonTestSuite(
        "bringup-firmware",
        ("bringup/firmware",),
        "bringup/firmware",
        opt_in=True,
        needs_engine=True,
        needs_firmware_image=True,
    ),
)


def run_python_suites(
    *,
    repo_root: Path = REPO_ROOT,
    selected: list[str] | None = None,
    verbose: bool = False,
    list_only: bool = False,
    runner: Callable[..., subprocess.CompletedProcess[Any]] = subprocess.run,
    stream: TextIO | None = None,
) -> int:
    """Run existing offline Python unittest suites, each in its own isolated PYTHONPATH."""
    out = stream if stream is not None else sys.stdout
    suite_map = {s.name: s for s in PYTHON_TEST_SUITES}

    if selected:
        suites: list[PythonTestSuite] = []
        seen: set[str] = set()
        for name in selected:
            if name not in suite_map:
                raise DevToolError(
                    f"Unknown Python suite {name!r}; available: {', '.join(suite_map)}"
                )
            if name not in seen:
                suites.append(suite_map[name])
                seen.add(name)
    else:
        suites = [
            suite for suite in PYTHON_TEST_SUITES if list_only or not suite.opt_in
        ]

    if list_only:
        for suite in suites:
            pypath = os.pathsep.join(suite.pythonpath_parts)
            pat = f" -p {suite.pattern}" if suite.pattern else ""
            opt_in = " (opt-in)" if suite.opt_in else ""
            print(
                f"{suite.name:15s} PYTHONPATH={pypath:28s} discover{pat} -s {suite.test_dir}{opt_in}",
                file=out,
            )
        return 0

    failures: list[str] = []
    real_runner = runner is subprocess.run
    suite_fixtures: dict[str, FixtureNeeds] = {}
    invocation_fixtures = FixtureNeeds.NONE
    if real_runner:
        for suite in suites:
            needs = fixtures_needed(suite.name, suite.pattern)
            suite_fixtures[suite.name] = needs
            invocation_fixtures |= needs
    inherited_env = os.environ.copy()
    with (
        offline_engine_env(
            repo_root,
            inherited_env,
            needed=real_runner and any(suite.needs_engine for suite in suites),
            needs_boot_image=real_runner
            and any(suite.needs_boot_image for suite in suites),
            needs_firmware_image=real_runner
            and any(suite.needs_firmware_image for suite in suites),
        ) as engine_env,
        (
            offline_dsp_env(repo_root, engine_env, needed=invocation_fixtures)
            if invocation_fixtures
            else nullcontext(engine_env)
        ) as suite_env,
    ):
        for suite in suites:
            resolved_pypath = os.pathsep.join(
                str((repo_root / p).resolve()) for p in suite.pythonpath_parts
            )
            env = suite_env.copy()
            env.pop("PYTHONPATH", None)
            for live_var in _LIVE_TEST_ENV_VARS_TO_STRIP:
                env.pop(live_var, None)
            if not suite.needs_engine and FRICO_RS_BIN_ENV not in inherited_env:
                env.pop(FRICO_RS_BIN_ENV, None)
            if not suite.needs_boot_image and BOOT_IMAGE_BIN_ENV not in inherited_env:
                env.pop(BOOT_IMAGE_BIN_ENV, None)
            if not suite.needs_firmware_image:
                env.pop(FIRMWARE_IMAGE_BIN_ENV, None)
            needs = suite_fixtures.get(suite.name, FixtureNeeds.NONE)
            for fixture, variables in FIXTURE_ENV_VARS.items():
                if not needs & fixture:
                    for variable in variables:
                        env.pop(variable, None)
            env["PYTHONPATH"] = resolved_pypath
            env["PYTHONDONTWRITEBYTECODE"] = "1"

            cmd = [sys.executable, "-m", "unittest", "discover"]
            if suite.pattern:
                cmd.extend(["-p", suite.pattern])
            cmd.extend(["-s", suite.test_dir])
            if verbose:
                cmd.append("-v")

            print(
                f"==> [{suite.name}] PYTHONPATH={os.pathsep.join(suite.pythonpath_parts)}",
                file=out,
                flush=True,
            )
            res = runner(cmd, cwd=str(repo_root), env=env, check=False)
            if res.returncode != 0:
                failures.append(suite.name)

    if failures:
        print(f"FAILED Python suite(s): {', '.join(failures)}", file=out)
        return 1
    print(f"OK: {len(suites)} isolated offline Python suite(s) passed.", file=out)
    return 0
