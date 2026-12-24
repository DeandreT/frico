# SPDX-License-Identifier: MIT
"""Developer DSP provisioning contracts without invoking Cargo or QEMU."""

from __future__ import annotations

from collections.abc import Generator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
import io
import os
from pathlib import Path
import stat
import subprocess
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest import mock

from tools._frico_dev_parts import dsp_runtime, suites
from tools._frico_dev_parts.policy import DevToolError

_REPO = Path(__file__).resolve().parents[1]
_TARGET = "aarch64-unknown-linux-musl"
_INPUT = "FRICO_DSP_RUNTIME_BIN"
_DSP_VARS = (_INPUT, "DSP_RUNTIME_BIN", "DSP_RUNTIME_RUNNER")
_PAYLOAD = b"synthetic loader-approved fixture; never executed"
_VERSION = """\
commit-hash: 87e5904f5eb6398af6b22eac2802c78934260c48
release: 1.99.0-nightly
LLVM version: 22.1.8
"""


class _AssetError(RuntimeError):
    pass


@dataclass
class _Tools:
    version: str = _VERSION
    build_exit: int = 0
    timeout: bool = False
    calls: list[tuple[tuple[str, ...], Path, dict[str, str], int]] = field(
        default_factory=list
    )

    def __call__(
        self,
        command: Sequence[str],
        *,
        cwd: Path,
        env: Mapping[str, str],
        timeout: int,
    ) -> subprocess.CompletedProcess[str]:
        self.calls.append((tuple(command), cwd, dict(env), timeout))
        if command[0] == "rustc":
            return subprocess.CompletedProcess(command, 0, self.version)
        if self.timeout:
            raise subprocess.TimeoutExpired(command, timeout)
        if self.build_exit == 0:
            target = Path(command[command.index("--target-dir") + 1])
            output = target / _TARGET / "release/dsp-runtime"
            output.parent.mkdir(parents=True)
            output.write_bytes(b"build output for the trusted loader")
        return subprocess.CompletedProcess(command, self.build_exit, "")


def _fixture_asset(load: mock.Mock) -> SimpleNamespace:
    return SimpleNamespace(
        DSP_RUNTIME_INPUT_ENV=_INPUT,
        DSP_RUNTIME_HELPER_MODE=0o755,
        DspHelperAssetError=_AssetError,
        load_trusted_dsp_runtime_payload=load,
    )


class OfflineDspTests(unittest.TestCase):
    def test_runner_opens_one_dsp_context_and_only_routes_affected_suites(self) -> None:
        inherited = {key: "/unused/inherited" for key in _DSP_VARS}
        inherited["FRICO_RS_BIN"] = "/test/host-engine"
        verified = dict.fromkeys(_DSP_VARS, "/test/verified")
        verified["DSP_RUNTIME_RUNNER"] = "/usr/bin/qemu-aarch64"
        active = False
        launched: list[str] = []

        @contextmanager
        def provision(
            checkout: Path, env: Mapping[str, str], *, needed: bool
        ) -> Generator[dict[str, str], None, None]:
            nonlocal active
            self.assertEqual(checkout, _REPO)
            self.assertTrue(needed)
            self.assertFalse(active)
            self.assertEqual(env, inherited)
            active = True
            try:
                yield dict(env) | verified
            finally:
                active = False

        def launch(
            argv: list[str], *, cwd: str, env: dict[str, str], check: bool
        ) -> subprocess.CompletedProcess[str]:
            self.assertTrue(active)
            directory = argv[argv.index("-s") + 1]
            launched.append(directory)
            supplied = {key: env[key] for key in _DSP_VARS if key in env}
            self.assertEqual(supplied, verified if directory != "board/tests" else {})
            self.assertEqual(env["FRICO_RS_BIN"], inherited["FRICO_RS_BIN"])
            return subprocess.CompletedProcess(argv, 0)

        with (
            mock.patch.dict(os.environ, inherited, clear=True),
            mock.patch.object(subprocess, "run", launch),
            mock.patch.object(suites, "offline_dsp_env", side_effect=provision) as dsp,
        ):
            self.assertEqual(
                suites.run_python_suites(
                    selected=["target", "board", "bringup-firmware", "target"],
                    runner=launch,
                    stream=io.StringIO(),
                ),
                0,
            )
            dsp.assert_called_once()
        self.assertFalse(active)
        self.assertEqual(launched, ["target/tests", "board/tests", "bringup/firmware"])

    def test_list_mock_and_unrelated_runs_do_not_enter_dsp_context(self) -> None:
        for selected, list_only, real_runner in (
            (["target", "bringup-firmware"], True, True),
            (["target", "bringup-firmware"], False, False),
            (["board"], False, True),
        ):
            inherited = {key: "/unused/inherited" for key in _DSP_VARS}
            launch = mock.Mock(return_value=subprocess.CompletedProcess([], 0))
            with (
                self.subTest(
                    selected=selected, list_only=list_only, real_runner=real_runner
                ),
                mock.patch.dict(os.environ, inherited, clear=True),
                mock.patch.object(
                    subprocess, "run", launch if real_runner else mock.Mock()
                ),
                mock.patch.object(suites, "offline_dsp_env") as dsp,
            ):
                self.assertEqual(
                    suites.run_python_suites(
                        selected=selected,
                        list_only=list_only,
                        runner=launch,
                        stream=io.StringIO(),
                    ),
                    0,
                )
                dsp.assert_not_called()
                self.assertEqual(launch.call_count, 0 if list_only else len(selected))
                for call in launch.call_args_list:
                    self.assertTrue(set(_DSP_VARS).isdisjoint(call.kwargs["env"]))

    def test_selection_and_unneeded_run_without_prerequisites(self) -> None:
        for suite, pattern, expected in (
            ("target", None, True),
            ("target", "test_dsp_*.py", True),
            ("target", "test_safety_and_negative.py", True),
            ("target", "test_staging_and_system_handoff.py", True),
            ("target", "test_standalone_session.py", False),
            ("target", "test_target_handoff.py", False),
            ("bringup-firmware", None, True),
            ("bringup-firmware", "test_target_handoff.py", True),
            ("bringup-firmware", "test_*handoff.py", True),
            ("bringup-firmware", "test_stage.py", False),
            ("bringup-firmware", "test_native_compare.py", False),
            ("bringup-firmware", "test_dsp_runtime.py", False),
            ("native", None, False),
            ("vm", None, False),
            ("root", None, False),
        ):
            with self.subTest(suite=suite, pattern=pattern):
                self.assertEqual(
                    dsp_runtime.dsp_runtime_needed(suite, pattern), expected
                )

        env = {
            _INPUT: "missing",
            "DSP_RUNTIME_BIN": "other",
            "DSP_RUNTIME_RUNNER": "other",
        }
        with (
            mock.patch.object(dsp_runtime, "_load_fixed_python_module") as load,
            dsp_runtime.offline_dsp_env(
                Path("/missing-checkout"), env, needed=False
            ) as child,
        ):
            self.assertEqual(child, {_INPUT: "missing"})
            load.assert_not_called()
        self.assertEqual(env["DSP_RUNTIME_BIN"], "other")

    def test_explicit_verified_bytes_are_copied_and_cleanup_on_failure(self) -> None:
        tools = _Tools()
        with TemporaryDirectory() as scratch:
            root = Path(scratch).resolve()
            checkout = root / "checkout"
            checkout.mkdir()
            supplied = checkout / "supplied"
            supplied.write_bytes(b"fixture source")
            qemu = root / "qemu-aarch64"
            qemu.touch(mode=0o700)
            load = mock.Mock(return_value=(_PAYLOAD, "fixture-pin"))
            env = {
                "TMPDIR": str(root),
                _INPUT: "supplied",
                "DSP_RUNTIME_BIN": "/untrusted/payload",
                "DSP_RUNTIME_RUNNER": "/untrusted/runner",
            }
            with (
                mock.patch.object(
                    dsp_runtime.platform, "machine", return_value="x86_64"
                ),
                mock.patch.object(dsp_runtime, "_QEMU", qemu),
                mock.patch.object(
                    dsp_runtime,
                    "_load_fixed_python_module",
                    return_value=_fixture_asset(load),
                ) as asset,
                self.assertRaisesRegex(RuntimeError, "fixture failed"),
                dsp_runtime.offline_dsp_env(
                    checkout, env, needed=True, run_tool=tools
                ) as child,
            ):
                asset.assert_called_once_with(
                    checkout,
                    Path("target/src/frico_target/dsp_helper_asset.py"),
                    "DSP helper asset",
                )
                load.assert_called_once_with(supplied)
                payload = Path(child[_INPUT])
                self.assertNotEqual(payload, supplied)
                self.assertEqual(payload.read_bytes(), _PAYLOAD)
                self.assertEqual(stat.S_IMODE(payload.stat().st_mode), 0o755)
                self.assertEqual(stat.S_IMODE(payload.parent.stat().st_mode), 0o700)
                self.assertEqual(child["DSP_RUNTIME_RUNNER"], str(qemu))
                self.assertEqual(child["DSP_RUNTIME_BIN"], str(payload))
                raise RuntimeError("fixture failed")
            self.assertEqual(set(root.iterdir()), {checkout, qemu})
            self.assertEqual(supplied.read_bytes(), b"fixture source")
            self.assertEqual(tools.calls, [])

    def test_one_exact_offline_build_shared_by_target_and_firmware(self) -> None:
        tools = _Tools()
        selections = (
            ("target", None),
            ("native", None),
            ("bringup-firmware", "test_target_handoff.py"),
            ("bringup-firmware", "test_stage.py"),
        )
        affected = [
            item for item in selections if dsp_runtime.dsp_runtime_needed(*item)
        ]
        self.assertEqual(affected, [selections[0], selections[2]])
        with TemporaryDirectory() as scratch:
            root = Path(scratch).resolve()
            checkout = root / "checkout with spaces"
            checkout.mkdir()
            load = mock.Mock(return_value=(_PAYLOAD, "fixture-pin"))
            env = {
                "TMPDIR": str(root),
                "CARGO_HOME": str(root / "cargo cache"),
                "CARGO_ENCODED_RUSTFLAGS": "unrelated",
                "DSP_RUNTIME_RUNNER": "/untrusted/runner",
            }
            with (
                mock.patch.object(
                    dsp_runtime.platform, "machine", return_value="aarch64"
                ),
                mock.patch.object(
                    dsp_runtime,
                    "_load_fixed_python_module",
                    return_value=_fixture_asset(load),
                ),
                dsp_runtime.offline_dsp_env(
                    checkout, env, needed=bool(affected), run_tool=tools
                ) as child,
            ):
                self.assertNotIn("DSP_RUNTIME_RUNNER", child)
                executable = Path(child[_INPUT])
                self.assertEqual(child["DSP_RUNTIME_BIN"], str(executable))
                work = executable.parent
                expected_flags = (
                    "-Zthreads=4",
                    "-Clinker=rust-lld",
                    "-Clinker-flavor=ld.lld",
                    "-Ctarget-feature=+crt-static",
                    f"--remap-path-prefix={checkout}=/frico",
                    f"--remap-path-prefix={env['CARGO_HOME']}/registry/src=/cargo/registry/src",
                )
                compiler, build = tools.calls
                self.assertEqual(compiler[0], ("rustc", "+nightly", "-vV"))
                self.assertEqual(
                    build[0],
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
                        str(work / "target"),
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
                )
                for _, cwd, tool_env, timeout in tools.calls:
                    self.assertEqual(cwd, checkout)
                    self.assertEqual(tool_env["TMPDIR"], str(work))
                    self.assertEqual(tool_env["RUSTUP_AUTO_INSTALL"], "0")
                    self.assertEqual(tool_env["CARGO_NET_OFFLINE"], "true")
                    self.assertEqual(
                        tool_env["CARGO_BUILD_BUILD_DIR"], str(work / "build")
                    )
                    self.assertEqual(
                        tool_env["CARGO_ENCODED_RUSTFLAGS"].split("\x1f"),
                        list(expected_flags),
                    )
                    self.assertGreater(timeout, 0)
                load.assert_called_once_with(
                    work / "target" / _TARGET / "release/dsp-runtime"
                )
                for selection in affected:
                    with self.subTest(selection=selection):
                        self.assertEqual(Path(child["DSP_RUNTIME_BIN"]), executable)
                        self.assertEqual(executable.read_bytes(), _PAYLOAD)
                self.assertEqual(len(tools.calls), 2)
            self.assertEqual(list(root.iterdir()), [checkout])

    def test_real_loader_refuses_explicit_unpinned_file_without_fallback(self) -> None:
        tools = _Tools()
        with TemporaryDirectory() as scratch:
            root = Path(scratch)
            source = root / "untrusted"
            source.touch(mode=0o755)
            with (
                mock.patch.object(
                    dsp_runtime.platform, "machine", return_value="aarch64"
                ),
                self.assertRaisesRegex(
                    DevToolError, "not a regular file of the pinned size"
                ),
                dsp_runtime.offline_dsp_env(
                    _REPO,
                    {"TMPDIR": scratch, _INPUT: str(source)},
                    needed=True,
                    run_tool=tools,
                ),
            ):
                self.fail("unverified data was yielded")
            self.assertEqual(list(root.iterdir()), [source])
            self.assertEqual(tools.calls, [])

    def test_missing_runner_and_bad_temp_root_stop_before_build(self) -> None:
        tools = _Tools()
        with TemporaryDirectory() as scratch:
            root = Path(scratch).resolve()
            for machine, message in (
                ("x86_64", "require executable"),
                ("aarch64", "outside the checkout"),
                ("riscv64", "ARM64 or x86-64"),
            ):
                with (
                    self.subTest(machine=machine),
                    mock.patch.object(
                        dsp_runtime.platform, "machine", return_value=machine
                    ),
                    mock.patch.object(dsp_runtime, "_QEMU", root / "missing-qemu"),
                    self.assertRaisesRegex(DevToolError, message),
                    dsp_runtime.offline_dsp_env(
                        root, {"TMPDIR": scratch}, needed=True, run_tool=tools
                    ),
                ):
                    self.fail("fixture ran without prerequisites")
            self.assertEqual(list(root.iterdir()), [])
            self.assertEqual(tools.calls, [])

    def test_compiler_build_and_pin_failures_clean_up(self) -> None:
        with TemporaryDirectory() as scratch:
            root = Path(scratch).resolve()
            checkout = root / "checkout"
            checkout.mkdir()
            load = mock.Mock(side_effect=_AssetError("independent Rust pin mismatch"))
            for run, message, calls in (
                (_Tools(version="other"), "pinned 1.99.0-nightly", 1),
                (_Tools(timeout=True), "timed out", 2),
                (_Tools(build_exit=101), "aarch64-unknown-linux-musl", 2),
                (_Tools(), "independent Rust pin mismatch", 2),
            ):
                with (
                    self.subTest(message=message),
                    mock.patch.object(
                        dsp_runtime.platform, "machine", return_value="aarch64"
                    ),
                    mock.patch.object(
                        dsp_runtime,
                        "_load_fixed_python_module",
                        return_value=_fixture_asset(load),
                    ),
                    self.assertRaisesRegex(DevToolError, message),
                    dsp_runtime.offline_dsp_env(
                        checkout, {"TMPDIR": scratch}, needed=True, run_tool=run
                    ),
                ):
                    self.fail("failed build or invalid output was accepted")
                self.assertEqual(len(run.calls), calls)
                self.assertEqual(list(root.iterdir()), [checkout])
            load.assert_called_once()
