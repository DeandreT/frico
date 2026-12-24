# SPDX-License-Identifier: MIT
"""Provision pinned ARM64 fixtures for one offline developer test invocation."""

from __future__ import annotations

from collections.abc import Callable, Generator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from enum import Flag, auto
from fnmatch import fnmatchcase
import json
import os
from pathlib import Path
import platform
import stat
import subprocess
from tempfile import TemporaryDirectory

from .policy import DevToolError, _load_fixed_python_module
from .rust_engine import _run_tool, _ToolRunner

_TARGET_SRC = Path("target/src/frico_target")
_TARGET = "aarch64-unknown-linux-musl"
_QEMU = Path("/usr/bin/qemu-aarch64")
_RUSTC_PIN = {
    "commit-hash: 87e5904f5eb6398af6b22eac2802c78934260c48",
    "release: 1.99.0-nightly",
    "LLVM version: 22.1.8",
}
_TEST_BINARY = "STANDALONE_SESSION_TEST_BIN"
_RELEASE_PROFILE = (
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
)


class FixtureNeeds(Flag):
    NONE = 0
    DSP = auto()
    STANDALONE = auto()
    STANDALONE_TEST = auto()


_PAIR = FixtureNeeds.DSP | FixtureNeeds.STANDALONE
_FIXTURE_TESTS = {
    "target": {
        "test_dsp_runtime.py": FixtureNeeds.DSP,
        "test_safety_and_negative.py": FixtureNeeds.DSP,
        "test_staging_and_system_handoff.py": _PAIR,
        "test_standalone_session.py": _PAIR | FixtureNeeds.STANDALONE_TEST,
    },
    "native": {"test_optin_integrations.py": _PAIR},
    "bringup-firmware": {"test_target_handoff.py": FixtureNeeds.DSP},
}
FIXTURE_ENV_VARS = {
    FixtureNeeds.DSP: (
        "FRICO_DSP_RUNTIME_BIN",
        "DSP_RUNTIME_BIN",
        "DSP_RUNTIME_RUNNER",
    ),
    FixtureNeeds.STANDALONE: ("FRICO_STANDALONE_SESSION_BIN",),
    FixtureNeeds.STANDALONE_TEST: (_TEST_BINARY,),
}


def fixtures_needed(suite: str, pattern: str | None = None) -> FixtureNeeds:
    """Return only the ARM64 inputs reachable by this unittest discovery."""
    discovery_pattern = pattern or "test*.py"
    needs = FixtureNeeds.NONE
    for name, fixture in _FIXTURE_TESTS.get(suite, {}).items():
        if fnmatchcase(name, discovery_pattern):
            needs |= fixture
    return needs


def _build_environment(
    checkout: Path, work: Path, environment: Mapping[str, str], run_tool: _ToolRunner
) -> dict[str, str]:
    # The DSP and standalone offline recipes intentionally use identical flags.
    home = Path(environment.get("HOME") or Path.home())
    registry = Path(environment.get("CARGO_HOME") or home / ".cargo")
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
            "Could not run the pinned offline ARM64 fixture compiler."
        ) from exc
    if compiler.returncode != 0 or not _RUSTC_PIN.issubset(
        compiler.stdout.splitlines()
    ):
        raise DevToolError(
            "Offline ARM64 fixtures require nightly 1.99.0-nightly "
            "(87e5904f5, LLVM 22.1.8) to compile missing helpers or the standalone libtest."
        )
    return build_env


def _cargo(
    checkout: Path,
    work: Path,
    env: Mapping[str, str],
    run_tool: _ToolRunner,
    command: str,
    options: Sequence[str],
) -> str:
    try:
        build = run_tool(
            (
                "cargo",
                "+nightly",
                command,
                "--manifest-path",
                "rust/Cargo.toml",
                "--package",
                "device-tools",
                "--offline",
                "--locked",
                "--target",
                _TARGET,
                "--target-dir",
                str(work / "target"),
                *options,
            ),
            cwd=checkout,
            env=env,
            timeout=300,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise DevToolError(
            f"The locked offline ARM64 fixture cargo {command} could not run or timed out."
        ) from exc
    if build.returncode != 0:
        raise DevToolError(
            f"The locked offline ARM64 fixture cargo {command} failed (exit {build.returncode}); "
            f"the pinned nightly needs its installed {_TARGET} target, rust-lld, "
            "and cached locked dependencies."
        )
    return build.stdout


def _standalone_libtest(
    checkout: Path,
    work: Path,
    env: Mapping[str, str],
    run_tool: _ToolRunner,
    is_static_elf: Callable[[bytes], bool],
) -> Path:
    output = _cargo(
        checkout,
        work,
        env,
        run_tool,
        "test",
        ("--bin", "standalone-session", "--no-run", "--message-format=json"),
    )
    candidates = []
    try:
        for line in output.splitlines():
            message = json.loads(line)
            if (
                not isinstance(message, dict)
                or message.get("reason") != "compiler-artifact"
            ):
                continue
            target, profile = message.get("target"), message.get("profile")
            executable = message.get("executable")
            if (
                isinstance(target, dict)
                and target.get("name") == "standalone-session"
                and target.get("kind") == ["bin"]
                and target.get("src_path")
                == str(checkout / "rust/src/bin/standalone-session.rs")
                and isinstance(profile, dict)
                and profile.get("test") is True
                and isinstance(executable, str)
            ):
                candidates.append(Path(executable))
    except ValueError as exc:
        raise DevToolError(
            "Could not read the Cargo standalone libtest artifact report."
        ) from exc
    if len(candidates) != 1:
        raise DevToolError(
            "Cargo did not report exactly one standalone-session libtest executable."
        )
    executable = candidates[0]
    try:
        # Cargo keeps uninstalled libtest executables in CARGO_BUILD_BUILD_DIR.
        if (
            executable.parent == work / "build" / _TARGET / "debug/deps"
            and executable.name.startswith("standalone_session-")
            and executable.resolve(strict=True) == executable
            and stat.S_ISREG(executable.lstat().st_mode)
            and os.access(executable, os.X_OK)
            and is_static_elf(executable.read_bytes())
        ):
            return executable
    except (OSError, ValueError) as exc:
        raise DevToolError(
            "Could not read the private ARM64 standalone libtest."
        ) from exc
    raise DevToolError(
        "Cargo's standalone libtest was not a private static ARM64 executable."
    )


@dataclass(frozen=True)
class _PinnedAsset:
    binary: str
    variable: str
    mode: int
    loader: Callable[[Path], bytes]
    asset_error: type[Exception]

    def read(self, source: Path) -> bytes:
        try:
            return self.loader(source)
        except (self.asset_error, ValueError) as exc:
            raise DevToolError(
                f"Offline {self.binary} fixture refused the helper: {exc}"
            ) from exc


@contextmanager
def offline_dsp_env(
    repo_root: Path,
    environment: Mapping[str, str],
    *,
    needed: FixtureNeeds,
    run_tool: _ToolRunner = _run_tool,
) -> Generator[dict[str, str], None, None]:
    """Keep the required verified helpers alive for the selected suite invocation."""
    child_env = dict(environment)
    child_env.pop("DSP_RUNTIME_BIN", None)
    child_env.pop("DSP_RUNTIME_RUNNER", None)
    child_env.pop(_TEST_BINARY, None)
    if not needed:
        yield child_env
        return

    machine = platform.machine().lower()
    if machine in {"x86_64", "amd64"}:
        if needed & (FixtureNeeds.DSP | FixtureNeeds.STANDALONE_TEST) and (
            not _QEMU.is_file() or not os.access(_QEMU, os.X_OK)
        ):
            raise DevToolError(
                f"Offline ARM64 CLI fixtures require executable {_QEMU}."
            )
        if needed & FixtureNeeds.DSP:
            child_env["DSP_RUNTIME_RUNNER"] = str(_QEMU)
    elif machine not in {"aarch64", "arm64"}:
        raise DevToolError("Offline ARM64 fixtures require an ARM64 or x86-64 host.")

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

    assets: list[_PinnedAsset] = []
    dsp_asset = (
        _load_fixed_python_module(
            checkout, _TARGET_SRC / "dsp_helper_asset.py", "DSP helper asset"
        )
        if needed & (FixtureNeeds.DSP | FixtureNeeds.STANDALONE_TEST)
        else None
    )
    if dsp_asset is not None and needed & FixtureNeeds.DSP:
        load_dsp: Callable[[Path], tuple[bytes, str]] = (
            dsp_asset.load_trusted_dsp_runtime_payload
        )

        def read_dsp(source: Path) -> bytes:
            payload, _ = load_dsp(source)
            return payload

        assets.append(
            _PinnedAsset(
                "dsp-runtime",
                dsp_asset.DSP_RUNTIME_INPUT_ENV,
                dsp_asset.DSP_RUNTIME_HELPER_MODE,
                read_dsp,
                dsp_asset.DspHelperAssetError,
            )
        )
    if needed & FixtureNeeds.STANDALONE:
        standalone = _load_fixed_python_module(
            checkout, _TARGET_SRC / "standalone_session.py", "standalone helper asset"
        )
        assets.append(
            _PinnedAsset(
                "standalone-session",
                standalone.STANDALONE_INPUT_ENV,
                0o755,
                standalone.load_trusted_standalone_helper,
                standalone.StandaloneAssetError,
            )
        )
    try:
        staging = TemporaryDirectory(prefix="frico-test-dsp-", dir=temp_root)
    except OSError as exc:
        raise DevToolError(
            "Could not create the private offline DSP fixture directory."
        ) from exc
    with staging as temporary:
        work = Path(temporary)
        explicit: dict[str, bytes] = {}
        bins: list[str] = []
        for asset in assets:
            configured = child_env.get(asset.variable)
            if configured is None:
                bins.extend(("--bin", asset.binary))
                continue
            if not configured:
                raise DevToolError(
                    f"{asset.variable} is empty; supply the pinned offline ARM64 ELF."
                )
            explicit[asset.binary] = asset.read(checkout / configured)
        build_env = (
            _build_environment(checkout, work, child_env, run_tool)
            if bins or needed & FixtureNeeds.STANDALONE_TEST
            else {}
        )
        if bins:
            _cargo(
                checkout,
                work,
                build_env,
                run_tool,
                "build",
                (*bins, "--release", *_RELEASE_PROFILE),
            )

        for asset in assets:
            executable = work / asset.binary
            payload = explicit.get(asset.binary)
            if payload is None:
                payload = asset.read(
                    work / "target" / _TARGET / "release" / asset.binary
                )
            try:
                executable.write_bytes(payload)
                executable.chmod(asset.mode)
            except OSError as exc:
                raise DevToolError(
                    f"Could not write the verified offline {asset.binary} fixture."
                ) from exc
            child_env[asset.variable] = str(executable)
            if asset.binary == "dsp-runtime":
                child_env["DSP_RUNTIME_BIN"] = str(executable)
        if dsp_asset is not None and needed & FixtureNeeds.STANDALONE_TEST:
            child_env[_TEST_BINARY] = str(
                _standalone_libtest(
                    checkout,
                    work,
                    build_env,
                    run_tool,
                    dsp_asset.is_static_aarch64_dsp_elf,
                )
            )
        yield child_env
