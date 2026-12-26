# SPDX-License-Identifier: MIT
"""Provision pinned ARM64 fixtures for one offline developer test invocation."""

from __future__ import annotations

from collections.abc import Generator, Mapping, Sequence
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from enum import Flag, auto
from fnmatch import fnmatchcase
import json
import os
from pathlib import Path
import platform
import signal
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory, TemporaryFile
from typing import Literal

from .fixture_verify import _OUTPUT_LIMIT
from .policy import DevToolError, _resolve_fixed_repo_file
from .rust_engine import FRICO_RS_BIN_ENV, _run_tool, _ToolRunner

_TARGET_SRC = Path("target/src/frico_target")
_VERIFIER = Path("tools/_frico_dev_parts/fixture_verify.py")
_VERIFY_TIMEOUT = 30
_Role = Literal[
    "dsp-runtime", "standalone-session", "standalone-test", "identity", "pair"
]
_IDENTITY = "FRICO_XR_IDENTITY_BIN"
_TARGET = "aarch64-unknown-linux-musl"
_QEMU = Path("/usr/bin/qemu-aarch64")
_RUSTC_COMMIT = "87e5904f5eb6398af6b22eac2802c78934260c48"
_RUSTC_PIN = {
    f"commit-hash: {_RUSTC_COMMIT}",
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
    FixtureNeeds.STANDALONE: ("FRICO_STANDALONE_SESSION_BIN", _IDENTITY),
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


def _remap_flags(checkout: Path, registry: Path, sysroot: Path) -> tuple[str, ...]:
    """Order general prefixes before specific ones so rustc applies the last match."""
    registry_src = registry / "registry/src"
    rust_src = sysroot / "lib/rustlib/src/rust"
    mappings = (
        (checkout, "/frico"),
        (checkout.resolve(), "/frico"),
        (registry_src, "/cargo/registry/src"),
        (registry_src.resolve(), "/cargo/registry/src"),
        (sysroot, "/rust"),
        (sysroot.resolve(), "/rust"),
        (rust_src, f"/rustc/{_RUSTC_COMMIT}"),
        (rust_src.resolve(), f"/rustc/{_RUSTC_COMMIT}"),
    )
    flags: list[str] = []
    seen: set[str] = set()
    for source_root, target_prefix in mappings:
        raw = str(source_root)
        if not raw or raw in seen:
            continue
        if "\x1f" in raw or "\x00" in raw:
            raise DevToolError(
                "Offline ARM64 fixture build path contains unsupported control characters."
            )
        seen.add(raw)
        flags.append(f"--remap-path-prefix={raw}={target_prefix}")
    return tuple(flags)


def _build_environment(
    checkout: Path, work: Path, environment: Mapping[str, str], run_tool: _ToolRunner
) -> dict[str, str]:
    # The DSP and standalone offline recipes intentionally use identical flags.
    home = Path(environment.get("HOME") or Path.home())
    registry = Path(environment.get("CARGO_HOME") or home / ".cargo")
    probe_env = {
        **environment,
        "TMPDIR": str(work),
        "RUSTUP_AUTO_INSTALL": "0",
        "CARGO_NET_OFFLINE": "true",
        "CARGO_BUILD_BUILD_DIR": str(work / "build"),
        "CARGO_BUILD_JOBS": "2",
    }
    probe_env.pop("CARGO_ENCODED_RUSTFLAGS", None)
    probe_env.pop("RUSTFLAGS", None)
    try:
        compiler = run_tool(
            ("rustc", "+nightly", "-vV"), cwd=checkout, env=probe_env, timeout=15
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
    try:
        sysroot_run = run_tool(
            ("rustc", "+nightly", "--print", "sysroot"),
            cwd=checkout,
            env=probe_env,
            timeout=15,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise DevToolError(
            "Could not query the pinned offline ARM64 fixture compiler sysroot."
        ) from exc
    sysroot_lines = sysroot_run.stdout.splitlines()
    sysroot_text = sysroot_lines[0].strip() if len(sysroot_lines) == 1 else ""
    if (
        sysroot_run.returncode != 0
        or not sysroot_text
        or not Path(sysroot_text).is_absolute()
    ):
        raise DevToolError(
            "Offline ARM64 fixtures require a valid absolute nightly rustc sysroot."
        )
    return {
        **probe_env,
        "CARGO_ENCODED_RUSTFLAGS": "\x1f".join(
            (
                "-Zthreads=4",
                "-Clinker=rust-lld",
                "-Clinker-flavor=ld.lld",
                "-Ctarget-feature=+crt-static",
                *_remap_flags(checkout, registry, Path(sysroot_text)),
            )
        ),
    }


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
        ):
            _verify_fixture(checkout, work, "", "standalone-test", executable)
            return executable
    except (OSError, ValueError) as exc:
        raise DevToolError(
            "Could not read the private ARM64 standalone libtest."
        ) from exc
    raise DevToolError(
        "Cargo's standalone libtest was not a private static ARM64 executable."
    )


def _verify_fixture(
    checkout: Path, work: Path, pairing: str, role: _Role, source: Path
) -> bytes:
    """Only fixed checkout imports and the selected engine reach the reader."""
    refusal = f"Offline {role} fixture refused the helper"
    if role != "standalone-test" and not pairing:
        raise DevToolError(f"{refusal}: missing paired Rust engine.")
    script = _resolve_fixed_repo_file(checkout, _VERIFIER, "fixture verifier")
    roots = ("src", "system/src", "target/src")
    if os.pathsep in str(checkout):
        raise DevToolError(
            "Offline fixture verifier needs an unambiguous checkout path."
        )
    for root, package in zip(
        roots, ("frico", "frico_system", "frico_target"), strict=True
    ):
        _resolve_fixed_repo_file(
            checkout, Path(root) / package / "__init__.py", "fixture package"
        )
    if role != "pair":
        module = (
            "standalone_session.py"
            if role in {"standalone-session", "identity"}
            else "dsp_helper_asset.py"
        )
        _resolve_fixed_repo_file(checkout, _TARGET_SRC / module, "fixture asset")
    env = {
        FRICO_RS_BIN_ENV: pairing,
        "PYTHONPATH": os.pathsep.join(str(checkout / root) for root in roots),
        "TMPDIR": str(work),
    }
    try:
        with (
            TemporaryFile(dir=work) as reply,
            subprocess.Popen(
                (sys.executable, "-P", "-S", "-B", str(script), role, str(source)),
                cwd=work,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=reply,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            ) as process,
        ):
            try:
                status = process.wait(timeout=_VERIFY_TIMEOUT)
            except BaseException:
                with suppress(ProcessLookupError):
                    os.killpg(process.pid, signal.SIGKILL)
                raise
            reply.seek(0)
            payload = reply.read(_OUTPUT_LIMIT + 1)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        raise DevToolError(f"{refusal}: verifier failed or timed out.") from None
    expects_payload = role in {"dsp-runtime", "standalone-session", "identity"}
    if (
        status == 0
        and len(payload) <= _OUTPUT_LIMIT
        and bool(payload) == expects_payload
    ):
        return payload
    if status == 1 and 0 < len(payload) <= 1024:
        reason = payload.decode("utf-8", errors="replace")
        if reason.isprintable():
            raise DevToolError(f"{refusal}: {reason}")
    raise DevToolError(f"{refusal}: invalid verifier reply.")


@dataclass(frozen=True)
class _PinnedAsset:
    binary: Literal["dsp-runtime", "standalone-session"]
    variable: str


_PINNED_ASSETS = (
    (
        FixtureNeeds.DSP,
        _PinnedAsset("dsp-runtime", FIXTURE_ENV_VARS[FixtureNeeds.DSP][0]),
    ),
    (
        FixtureNeeds.STANDALONE,
        _PinnedAsset(
            "standalone-session", FIXTURE_ENV_VARS[FixtureNeeds.STANDALONE][0]
        ),
    ),
)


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

    assets = [asset for flag, asset in _PINNED_ASSETS if needed & flag]
    pairing = child_env.get(FRICO_RS_BIN_ENV, "")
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
            explicit[asset.binary] = _verify_fixture(
                checkout, work, pairing, asset.binary, checkout / configured
            )
        if bins and not explicit:
            _verify_fixture(checkout, work, pairing, "pair", checkout)
        build_identity = (
            bool(needed & FixtureNeeds.STANDALONE) and _IDENTITY not in child_env
        )
        build_env = (
            _build_environment(checkout, work, child_env, run_tool)
            if bins or build_identity or needed & FixtureNeeds.STANDALONE_TEST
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
                payload = _verify_fixture(
                    checkout,
                    work,
                    pairing,
                    asset.binary,
                    work / "target" / _TARGET / "release" / asset.binary,
                )
            try:
                executable.write_bytes(payload)
                executable.chmod(0o755)
            except OSError as exc:
                raise DevToolError(
                    f"Could not write the verified offline {asset.binary} fixture."
                ) from exc
            child_env[asset.variable] = str(executable)
            if asset.binary == "dsp-runtime":
                child_env["DSP_RUNTIME_BIN"] = str(executable)
        if needed & FixtureNeeds.STANDALONE:
            if build_identity:
                output = work / "identity"
                try:
                    result = run_tool(
                        (
                            "make",
                            "-C",
                            "xr",
                            "standalone-identity",
                            f"OUT_DIR={output}",
                        ),
                        cwd=checkout,
                        env={**build_env, "ZIG_GLOBAL_CACHE_DIR": str(work / "zig")},
                        timeout=300,
                    )
                except (OSError, subprocess.TimeoutExpired) as exc:
                    raise DevToolError("Offline identity client build failed.") from exc
                if result.returncode:
                    raise DevToolError("Offline identity client build failed.")
                source = output / "pico4-xr-identity"
            else:
                if not child_env[_IDENTITY]:
                    raise DevToolError(f"{_IDENTITY} is empty.")
                source = checkout / child_env[_IDENTITY]
            executable = work / "pico4-xr-identity"
            executable.write_bytes(
                _verify_fixture(checkout, work, pairing, "identity", source)
            )
            executable.chmod(0o755)
            child_env[_IDENTITY] = str(executable)
        if needed & FixtureNeeds.STANDALONE_TEST:
            child_env[_TEST_BINARY] = str(
                _standalone_libtest(
                    checkout,
                    work,
                    build_env,
                    run_tool,
                )
            )
        yield child_env
