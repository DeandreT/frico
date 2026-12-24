# SPDX-License-Identifier: MIT
"""Offline developer test pairing, without a Cargo build per unit test."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from contextlib import nullcontext
from dataclasses import dataclass, field
from functools import partial
import io
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from tools._frico_dev_parts import suites
from tools._frico_dev_parts.policy import DevToolError
from tools._frico_dev_parts.rust_engine import offline_engine_env

_HOST = "x86_64-unknown-linux-gnu"


@dataclass(frozen=True)
class _Call:
    command: tuple[str, ...]
    cwd: Path
    env: dict[str, str]
    timeout: int


@dataclass
class _Tools:
    toolchain_exit: int = 0
    build_exit: int = 0
    produce_binary: bool = True
    calls: list[_Call] = field(default_factory=list)

    def __call__(
        self,
        command: Sequence[str],
        *,
        cwd: Path,
        env: Mapping[str, str],
        timeout: int,
    ) -> subprocess.CompletedProcess[str]:
        self.calls.append(_Call(tuple(command), cwd, dict(env), timeout))
        if command[0] == "rustc":
            return subprocess.CompletedProcess(
                command, self.toolchain_exit, f"host: {_HOST}\n"
            )
        if command[0] != "cargo":
            raise AssertionError("unexpected tool")
        if self.build_exit == 0 and self.produce_binary:
            target = Path(command[command.index("--target-dir") + 1])
            executable = target / _HOST / "debug" / "frico-rs"
            executable.parent.mkdir(parents=True)
            executable.touch(mode=0o700)
        return subprocess.CompletedProcess(command, self.build_exit, "")


class OfflineEngineTests(unittest.TestCase):
    def test_suite_selection_shares_one_host_engine_without_widening_imports(
        self,
    ) -> None:
        affected = ("root", "native", "system", "system-audio", "target", "vm")
        selections = [
            *(([suite], False, False, True) for suite in affected),
            (["system", "native", "vm", "system", "root"], False, False, True),
            (["board"], False, False, False),
            (list(affected), True, False, False),
            (list(affected), False, True, False),
        ]
        for names, list_only, injected, expected_build in selections:
            with self.subTest(names=names, list_only=list_only, injected=injected):
                self._check_selection(names, list_only, injected, expected_build)

    def _check_selection(
        self, names: list[str], list_only: bool, injected: bool, expected_build: bool
    ) -> None:
        registry = {suite.test_dir: suite for suite in suites.PYTHON_TEST_SUITES}
        with TemporaryDirectory() as tmp:
            checkout = Path(tmp) / "checkout"
            checkout.mkdir()
            tools = _Tools()
            engine_paths: list[Path] = []
            launched: list[str] = []

            def launch(
                argv: list[str], *, cwd: str, env: dict[str, str], check: bool
            ) -> subprocess.CompletedProcess[str]:
                suite = registry[argv[argv.index("-s") + 1]]
                launched.append(suite.name)
                self.assertEqual(cwd, str(checkout))
                self.assertFalse(check)
                self.assertEqual(
                    env["PYTHONPATH"],
                    os.pathsep.join(
                        str(checkout / part) for part in suite.pythonpath_parts
                    ),
                )
                self.assertNotIn("FRICO_STAGED_DIR", env)
                if expected_build:
                    engine = Path(env["FRICO_RS_BIN"])
                    self.assertTrue(engine.is_file())
                    engine_paths.append(engine)
                else:
                    self.assertNotIn("FRICO_RS_BIN", env)
                return subprocess.CompletedProcess(argv, 0)

            with (
                patch.dict(
                    os.environ,
                    {
                        "TMPDIR": tmp,
                        "FRICO_STAGED_DIR": "/unused",
                        "PYTHONPATH": "/unused",
                    },
                    clear=True,
                ),
                patch.object(
                    suites,
                    "offline_engine_env",
                    side_effect=partial(offline_engine_env, run_tool=tools),
                ) as provision,
                patch.object(
                    suites,
                    "offline_dsp_env",
                    side_effect=lambda _checkout, env, *, needed: nullcontext(env),
                ),
                patch.object(subprocess, "run", subprocess.run if injected else launch),
            ):
                result = suites.run_python_suites(
                    repo_root=checkout,
                    selected=names,
                    list_only=list_only,
                    runner=launch,
                    stream=io.StringIO(),
                )
                self.assertEqual(result, 0)
                self.assertEqual(provision.call_count, 0 if list_only else 1)
            self.assertEqual(launched, [] if list_only else list(dict.fromkeys(names)))
            self.assertEqual(len(tools.calls), 2 if expected_build else 0)
            if expected_build:
                self.assertEqual(len(set(engine_paths)), 1)
                self.assertFalse(engine_paths[0].exists())

    def test_unneeded_or_explicit_pair_never_provisions_rust(self) -> None:
        fake = _Tools()
        for needed, env in (
            (False, {}),
            (True, {"FRICO_RS_BIN": "/fixed/trusted/frico-rs"}),
            (True, {"FRICO_RS_BIN": ""}),
        ):
            with (
                self.subTest(needed=needed, env=env),
                offline_engine_env(
                    Path("/not-a-checkout"), env, needed=needed, run_tool=fake
                ) as child,
            ):
                self.assertEqual(child, env)
                self.assertIsNot(child, env)
        self.assertEqual(fake.calls, [])

    def test_explicit_wrong_binary_reaches_the_application_trust_check(self) -> None:
        checkout = Path(__file__).resolve().parents[1]
        fake = _Tools()
        env = {"FRICO_RS_BIN": "frico-rs", "PYTHONPATH": str(checkout / "src")}
        with offline_engine_env(checkout, env, needed=True, run_tool=fake) as child:
            result = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-c",
                    "from frico._engine import require_engine; require_engine()",
                ],
                cwd=checkout,
                env=child,
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(
            "The offline Rust engine is unavailable or incompatible.", result.stderr
        )
        self.assertEqual(fake.calls, [])

    def test_one_locked_offline_host_build_and_cleanup(self) -> None:
        with TemporaryDirectory() as tmp:
            checkout = Path(tmp).resolve() / "checkout"
            checkout.mkdir()
            temp_root = Path(tmp).resolve() / "staging"
            temp_root.mkdir()
            fake = _Tools()
            env = {
                "TMPDIR": str(temp_root),
                "CARGO_BUILD_TARGET": "aarch64-unknown-linux-musl",
                "RUSTUP_AUTO_INSTALL": "1",
                "CARGO_NET_OFFLINE": "false",
            }
            with offline_engine_env(checkout, env, needed=True, run_tool=fake) as child:
                compiler, cargo = fake.calls
                work = cargo.cwd
                target = work / "target"
                engine = target / _HOST / "debug" / "frico-rs"
                self.assertEqual(compiler.command, ("rustc", "+nightly", "-vV"))
                self.assertEqual(compiler.cwd, work)
                self.assertTrue(work.is_relative_to(temp_root))
                self.assertFalse(work.is_relative_to(checkout))
                self.assertEqual(
                    cargo.command,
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
                        _HOST,
                        "--target-dir",
                        str(target),
                        "--jobs",
                        "2",
                    ),
                )
                for call in fake.calls:
                    self.assertEqual(call.env["RUSTUP_AUTO_INSTALL"], "0")
                    self.assertEqual(call.env["CARGO_NET_OFFLINE"], "true")
                    self.assertEqual(
                        call.env["CARGO_BUILD_BUILD_DIR"], str(work / "build")
                    )
                    self.assertGreater(call.timeout, 0)
                self.assertEqual(child, env | {"FRICO_RS_BIN": str(engine)})
                self.assertTrue(engine.is_file())
                self.assertNotIn("FRICO_RS_BIN", env)
                self.assertEqual(env["RUSTUP_AUTO_INSTALL"], "1")
            self.assertFalse(work.exists())
            self.assertEqual(list(temp_root.iterdir()), [])

    def test_refuses_checkout_temp_root_before_running_tools(self) -> None:
        with TemporaryDirectory() as tmp:
            checkout = Path(tmp).resolve()
            fake = _Tools()
            with (
                self.assertRaisesRegex(DevToolError, "outside the checkout"),
                offline_engine_env(
                    checkout, {"TMPDIR": tmp}, needed=True, run_tool=fake
                ),
            ):
                self.fail("checkout staging was accepted")
            self.assertEqual(fake.calls, [])

    def test_missing_toolchain_or_failed_build_cleans_without_fallback(self) -> None:
        with TemporaryDirectory() as tmp:
            checkout = Path(tmp).resolve() / "checkout"
            checkout.mkdir()
            temp_root = Path(tmp).resolve() / "staging"
            temp_root.mkdir()
            for fake, message, calls in (
                (_Tools(toolchain_exit=1), "already installed nightly", 1),
                (_Tools(build_exit=101), "build failed", 2),
                (_Tools(produce_binary=False), "did not produce", 2),
            ):
                with (
                    self.subTest(message=message),
                    self.assertRaisesRegex(DevToolError, message),
                    offline_engine_env(
                        checkout,
                        {"TMPDIR": str(temp_root)},
                        needed=True,
                        run_tool=fake,
                    ),
                ):
                    self.fail("failed build was accepted")
                self.assertEqual(len(fake.calls), calls)
                self.assertEqual(list(temp_root.iterdir()), [])
