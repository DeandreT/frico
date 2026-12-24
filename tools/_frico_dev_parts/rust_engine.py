# SPDX-License-Identifier: MIT
"""Provision one offline host engine for an affected developer test invocation."""

from __future__ import annotations

from collections.abc import Generator, Mapping, Sequence
from contextlib import contextmanager, suppress
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
from tempfile import TemporaryDirectory
from typing import Protocol

from .policy import DevToolError

_ENGINE_VAR = "FRICO_RS_BIN"


class _ToolRunner(Protocol):
    def __call__(
        self,
        command: Sequence[str],
        *,
        cwd: Path,
        env: Mapping[str, str],
        timeout: int,
    ) -> subprocess.CompletedProcess[str]: ...


def _run_tool(
    command: Sequence[str],
    *,
    cwd: Path,
    env: Mapping[str, str],
    timeout: int,
) -> subprocess.CompletedProcess[str]:
    # Keep rustup/compiler diagnostics on stderr, but never leave their process
    # group using the temporary target after a timeout or interrupted build.
    with subprocess.Popen(
        command,
        cwd=cwd,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        encoding="utf-8",
        errors="replace",
        start_new_session=True,
    ) as process:
        try:
            stdout, _ = process.communicate(timeout=timeout)
        except BaseException:
            with suppress(ProcessLookupError):
                os.killpg(process.pid, signal.SIGKILL)
            raise
    return subprocess.CompletedProcess(command, process.wait(), stdout)


@contextmanager
def offline_engine_env(
    repo_root: Path,
    environment: Mapping[str, str],
    *,
    needed: bool,
    run_tool: _ToolRunner = _run_tool,
) -> Generator[dict[str, str], None, None]:
    """Yield a child environment for the whole suite invocation.

    The caller sets ``needed`` only for real runs that select an affected suite.
    An explicit pairing, including an invalid one, is passed through as-is so
    the application trust checks report failures instead of falling back.
    """
    child_env = dict(environment)
    if not needed or _ENGINE_VAR in child_env:
        yield child_env
        return

    try:
        checkout = repo_root.resolve(strict=True)
        temp_root = Path(child_env.get("TMPDIR", "/tmp")).resolve(strict=True)
    except (OSError, ValueError) as exc:
        raise DevToolError(
            "The offline engine needs an existing TMPDIR outside the checkout."
        ) from exc
    if not temp_root.is_dir() or temp_root.is_relative_to(checkout):
        raise DevToolError(
            "The offline engine needs an existing TMPDIR outside the checkout."
        )

    try:
        staging = TemporaryDirectory(prefix="frico-test-rust-", dir=temp_root)
    except OSError as exc:
        raise DevToolError(
            "Could not create the private offline Rust test target."
        ) from exc
    with staging as temporary:
        work = Path(temporary)
        target = work / "target"
        build_env = {
            **child_env,
            "TMPDIR": str(work),
            "RUSTUP_AUTO_INSTALL": "0",
            "CARGO_NET_OFFLINE": "true",
            "CARGO_BUILD_BUILD_DIR": str(work / "build"),
        }
        try:
            toolchain = run_tool(
                ("rustc", "+nightly", "-vV"),
                cwd=work,
                env=build_env,
                timeout=15,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise DevToolError(
                "The offline engine requires an already installed nightly Rust toolchain or FRICO_RS_BIN."
            ) from exc
        hosts = re.findall(
            r"^host: ([a-z0-9_]+(?:-[a-z0-9_]+){2,})$", toolchain.stdout, re.MULTILINE
        )
        if toolchain.returncode != 0 or len(hosts) != 1:
            raise DevToolError(
                "The offline engine requires an already installed nightly Rust toolchain or FRICO_RS_BIN."
            )
        host = hosts[0]

        try:
            build = run_tool(
                (
                    "cargo",
                    "+nightly",
                    "build",
                    "--offline",
                    "--locked",
                    "--bin",
                    "frico-rs",
                    "--manifest-path",
                    str(checkout / "rust/Cargo.toml"),
                    "--target",
                    host,
                    "--target-dir",
                    str(target),
                    "--jobs",
                    "2",
                ),
                cwd=work,
                env=build_env,
                timeout=300,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise DevToolError(
                "The offline host frico-rs build could not run or timed out."
            ) from exc
        if build.returncode != 0:
            raise DevToolError(
                f"The offline host frico-rs build failed (exit {build.returncode})."
            )
        executable = target / host / "debug" / "frico-rs"
        try:
            executable_mode = executable.lstat().st_mode
        except OSError as exc:
            raise DevToolError(
                "Cargo did not produce the offline host frico-rs executable."
            ) from exc
        if not stat.S_ISREG(executable_mode) or not os.access(executable, os.X_OK):
            raise DevToolError(
                "Cargo did not produce the offline host frico-rs executable."
            )
        child_env[_ENGINE_VAR] = str(executable)
        yield child_env
