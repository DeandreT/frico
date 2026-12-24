# SPDX-License-Identifier: MIT
"""Provision the pinned offline DSP executable for one developer test invocation."""

from __future__ import annotations

from collections.abc import Generator, Mapping
from contextlib import contextmanager
from fnmatch import fnmatchcase
import os
from pathlib import Path
import platform
import subprocess
from tempfile import TemporaryDirectory

from .policy import DevToolError, _load_fixed_python_module
from .rust_engine import _run_tool, _ToolRunner

_ASSET = Path("target/src/frico_target/dsp_helper_asset.py")
_TARGET = "aarch64-unknown-linux-musl"
_QEMU = Path("/usr/bin/qemu-aarch64")
_RUSTC_PIN = {
    "commit-hash: 87e5904f5eb6398af6b22eac2802c78934260c48",
    "release: 1.99.0-nightly",
    "LLVM version: 22.1.8",
}
_DSP_TEST_FILES = {
    "target": (
        "test_dsp_runtime.py",
        "test_safety_and_negative.py",
        "test_staging_and_system_handoff.py",
    ),
    "bringup-firmware": ("test_target_handoff.py",),
}


def dsp_runtime_needed(suite: str, pattern: str | None = None) -> bool:
    """Whether selected unittest discovery can reach a real DSP fixture."""
    discovery_pattern = "test*.py" if pattern is None else pattern
    return any(
        fnmatchcase(name, discovery_pattern) for name in _DSP_TEST_FILES.get(suite, ())
    )


def _build_payload(
    checkout: Path, work: Path, environment: Mapping[str, str], run_tool: _ToolRunner
) -> Path:
    # Keep this command and flag ordering in sync with target/docs/pico4-dsp-runtime.md.
    home = Path(environment.get("HOME") or Path.home())
    registry = Path(environment.get("CARGO_HOME") or home / ".cargo")
    target = work / "target"
    build_env = {
        **environment,
        "TMPDIR": str(work),
        "RUSTUP_AUTO_INSTALL": "0",
        "CARGO_NET_OFFLINE": "true",
        "CARGO_BUILD_BUILD_DIR": str(work / "build"),
        "CARGO_BUILD_JOBS": "2",
        "CARGO_ENCODED_RUSTFLAGS": "\x1f".join(
            (
                "-Zthreads=4",
                "-Clinker=rust-lld",
                "-Clinker-flavor=ld.lld",
                "-Ctarget-feature=+crt-static",
                f"--remap-path-prefix={checkout}=/frico",
                f"--remap-path-prefix={registry}/registry/src=/cargo/registry/src",
            )
        ),
    }
    try:
        compiler = run_tool(
            ("rustc", "+nightly", "-vV"), cwd=checkout, env=build_env, timeout=15
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise DevToolError(
            "Could not run the pinned offline DSP Rust compiler."
        ) from exc
    if compiler.returncode != 0 or not _RUSTC_PIN.issubset(
        compiler.stdout.splitlines()
    ):
        raise DevToolError(
            "Offline DSP fixtures require the pinned 1.99.0-nightly compiler "
            "(87e5904f5, LLVM 22.1.8) or a verified FRICO_DSP_RUNTIME_BIN."
        )
    try:
        build = run_tool(
            (
                "cargo",
                "+nightly",
                "build",
                "--manifest-path",
                "rust/Cargo.toml",
                "--package",
                "device-tools",
                "--offline",
                "--locked",
                "--bin",
                "dsp-runtime",
                "--release",
                "--target",
                _TARGET,
                "--target-dir",
                str(target),
                "--config",
                'profile.release.strip="symbols"',
                "--config",
                'profile.release.opt-level="z"',
                "--config",
                'profile.release.lto="fat"',
                "--config",
                "profile.release.codegen-units=1",
                "--config",
                'profile.release.panic="abort"',
            ),
            cwd=checkout,
            env=build_env,
            timeout=300,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise DevToolError(
            "The locked offline DSP helper build could not run or timed out."
        ) from exc
    if build.returncode != 0:
        raise DevToolError(
            f"The locked offline DSP helper build failed (exit {build.returncode}); "
            f"the pinned nightly needs its installed {_TARGET} target, rust-lld, "
            "and cached locked dependencies."
        )
    return target / _TARGET / "release/dsp-runtime"


@contextmanager
def offline_dsp_env(
    repo_root: Path,
    environment: Mapping[str, str],
    *,
    needed: bool,
    run_tool: _ToolRunner = _run_tool,
) -> Generator[dict[str, str], None, None]:
    """Keep one verified staging payload alive for the selected suite invocation."""
    child_env = dict(environment)
    child_env.pop("DSP_RUNTIME_BIN", None)
    child_env.pop("DSP_RUNTIME_RUNNER", None)
    if not needed:
        yield child_env
        return

    machine = platform.machine().lower()
    if machine in {"x86_64", "amd64"}:
        if not _QEMU.is_file() or not os.access(_QEMU, os.X_OK):
            raise DevToolError(f"Offline DSP CLI fixtures require executable {_QEMU}.")
        child_env["DSP_RUNTIME_RUNNER"] = str(_QEMU)
    elif machine not in {"aarch64", "arm64"}:
        raise DevToolError("Offline DSP CLI fixtures require an ARM64 or x86-64 host.")

    try:
        checkout = repo_root.resolve(strict=True)
        temp_root = Path(child_env.get("TMPDIR", "/tmp")).resolve(strict=True)
    except (OSError, ValueError) as exc:
        raise DevToolError(
            "Offline DSP fixtures need an existing TMPDIR outside the checkout."
        ) from exc
    if not temp_root.is_dir() or temp_root.is_relative_to(checkout):
        raise DevToolError(
            "Offline DSP fixtures need an existing TMPDIR outside the checkout."
        )

    asset = _load_fixed_python_module(checkout, _ASSET, "DSP helper asset")
    source_var: str = asset.DSP_RUNTIME_INPUT_ENV
    try:
        staging = TemporaryDirectory(prefix="frico-test-dsp-", dir=temp_root)
    except OSError as exc:
        raise DevToolError(
            "Could not create the private offline DSP fixture directory."
        ) from exc
    with staging as temporary:
        work = Path(temporary)
        if source_var in child_env:
            configured = child_env[source_var]
            if not configured:
                raise DevToolError(
                    f"{source_var} is empty; supply the pinned offline DSP ELF."
                )
            source = checkout / configured
        else:
            source = _build_payload(checkout, work, child_env, run_tool)
        try:
            payload, _ = asset.load_trusted_dsp_runtime_payload(source)
        except (asset.DspHelperAssetError, ValueError) as exc:
            raise DevToolError(
                f"Offline DSP fixture refused the helper: {exc}"
            ) from exc

        executable = work / "dsp-runtime"
        try:
            executable.write_bytes(payload)
            executable.chmod(asset.DSP_RUNTIME_HELPER_MODE)
        except OSError as exc:
            raise DevToolError(
                "Could not write the verified offline DSP fixture executable."
            ) from exc
        child_env[source_var] = str(executable)
        child_env["DSP_RUNTIME_BIN"] = str(executable)
        yield child_env
