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
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from tools._frico_dev_parts import suites
from tools._frico_dev_parts.policy import DevToolError
from tools._frico_dev_parts.rust_engine import offline_engine_env

_HOST = "x86_64-unknown-linux-gnu"
_FRICO = "FRICO_RS_BIN"
_BOOT = "FRICO_BOOT_IMAGE_BIN"
_FIRMWARE = "FRICO_FIRMWARE_IMAGE_BIN"
_INTEGRITY_SUITES = (
    "system-base",
    "system-gamescope",
    "system-network",
    "system-power",
    "bringup-firmware",
)
_FRICO_SUITES = (
    "root",
    "native",
    "system",
    "system-audio",
    "steamframe",
    "xr-session",
    "xr-driver",
    "xr-controllers",
    "target",
    "vm",
    *_INTEGRITY_SUITES,
)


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
    omit_binary: str | None = None
    directory_instead: str | None = None
    build_timeout: bool = False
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
        if self.build_timeout:
            raise subprocess.TimeoutExpired(command, timeout)
        if self.build_exit == 0:
            target = Path(command[command.index("--target-dir") + 1])
            for index, flag in enumerate(command):
                if flag != "--bin" or command[index + 1] == self.omit_binary:
                    continue
                binary = command[index + 1]
                executable = target / _HOST / "debug" / binary
                executable.parent.mkdir(parents=True, exist_ok=True)
                if binary == self.directory_instead:
                    executable.mkdir()
                else:
                    executable.touch(mode=0o700)
        return subprocess.CompletedProcess(command, self.build_exit, "")


class OfflineEngineTests(unittest.TestCase):
    def test_suite_selection_shares_one_host_engine_without_widening_imports(
        self,
    ) -> None:
        selections = [
            *(
                (
                    [suite],
                    False,
                    False,
                    (_FRICO, _FIRMWARE) if suite == "bringup-firmware" else (_FRICO,),
                )
                for suite in _FRICO_SUITES
            ),
            (["system", "vm", "system", "root"], False, False, (_FRICO,)),
            (
                ["steamframe", "board", "xr-session", "xr-controllers"],
                False,
                False,
                (_FRICO,),
            ),
            (
                [*_INTEGRITY_SUITES, "board", "bringup-image", "system-network"],
                False,
                False,
                (_FRICO, _BOOT, _FIRMWARE),
            ),
            (["bringup-init", "bringup-image"], False, False, (_BOOT,)),
            (
                ["root", "bringup-image", "board", "native"],
                False,
                False,
                (_FRICO, _BOOT),
            ),
            (["board", "bringup-init"], False, False, ()),
            (["root", "bringup-image", "bringup-firmware"], True, False, ()),
            (["root", "bringup-image", "bringup-firmware"], False, True, ()),
        ]
        for names, list_only, injected, built in selections:
            with self.subTest(names=names, list_only=list_only, injected=injected):
                self._check_selection(names, list_only, injected, built)

    def test_explicit_firmware_pair_is_forwarded_only_to_its_suite(self) -> None:
        self._check_selection(
            ["native", "bringup-firmware", "board"],
            False,
            False,
            (_FRICO,),
            firmware_override="",
        )

    def _check_selection(
        self,
        names: list[str],
        list_only: bool,
        injected: bool,
        built: tuple[str, ...],
        *,
        firmware_override: str | None = None,
    ) -> None:
        registry = {suite.test_dir: suite for suite in suites.PYTHON_TEST_SUITES}
        with TemporaryDirectory() as tmp:
            checkout = Path(tmp) / "checkout"
            checkout.mkdir()
            tools = _Tools()
            engine_paths: dict[str, set[Path]] = {}
            launched: list[str] = []
            inherited = {
                "TMPDIR": tmp,
                "FRICO_STAGED_DIR": "/unused",
                "FRICO_INPUTS_DIR": "/unused-real-inputs",
                "PYTHONPATH": "/unused",
            }
            if firmware_override is not None:
                inherited[_FIRMWARE] = firmware_override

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
                self.assertNotIn("FRICO_INPUTS_DIR", env)
                for variable, applies in (
                    (_FRICO, suite.name in _FRICO_SUITES),
                    (_BOOT, suite.name == "bringup-image"),
                    (_FIRMWARE, suite.name == "bringup-firmware"),
                ):
                    if variable in built and applies:
                        engine = Path(env[variable])
                        self.assertTrue(engine.is_file())
                        engine_paths.setdefault(variable, set()).add(engine)
                    elif (
                        applies
                        and variable == _FIRMWARE
                        and firmware_override is not None
                    ):
                        self.assertEqual(env[variable], firmware_override)
                    else:
                        self.assertNotIn(variable, env)
                return subprocess.CompletedProcess(argv, 0)

            with (
                patch.dict(os.environ, inherited, clear=True),
                patch.object(
                    suites,
                    "offline_engine_env",
                    side_effect=partial(offline_engine_env, run_tool=tools),
                ) as provision,
                patch.object(
                    suites,
                    "offline_dsp_env",
                    side_effect=lambda _checkout, env, *, needed: nullcontext(env),
                ) as provision_dsp,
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
                expects_dsp = not (list_only or injected) and bool(
                    {"target", "native", "bringup-firmware"}.intersection(names)
                )
                self.assertEqual(provision_dsp.call_count, int(expects_dsp))
                self.assertEqual(dict(os.environ), inherited)
            self.assertEqual(launched, [] if list_only else list(dict.fromkeys(names)))
            self.assertEqual(len(tools.calls), 2 if built else 0)
            self.assertEqual(set(engine_paths), set(built))
            for paths in engine_paths.values():
                self.assertEqual(len(paths), 1)
                self.assertFalse(next(iter(paths)).exists())

    def test_unneeded_or_explicit_pair_never_provisions_rust(self) -> None:
        fake = _Tools()
        for needed, needs_boot_image, env in (
            (False, False, {}),
            (True, False, {_FRICO: "/fixed/trusted/frico-rs"}),
            (False, True, {_BOOT: ""}),
            (True, True, {_FRICO: "", _BOOT: "/fixed/trusted/boot-image"}),
        ):
            with (
                self.subTest(needed=needed, env=env),
                offline_engine_env(
                    Path("/not-a-checkout"),
                    env,
                    needed=needed,
                    needs_boot_image=needs_boot_image,
                    run_tool=fake,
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

    def test_explicit_pair_for_firmware_does_not_fall_back(self) -> None:
        checkout = Path(__file__).resolve().parents[1]
        fake = _Tools()
        env = {_FIRMWARE: "firmware-image", "PYTHONPATH": str(checkout / "src")}
        with offline_engine_env(
            checkout, env, needed=False, needs_firmware_image=True, run_tool=fake
        ) as child:
            result = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-c",
                    (
                        "from frico._engine import EngineSpec, require_engine; "
                        "require_engine(EngineSpec.FIRMWARE_IMAGE)"
                    ),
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
        for explicit, selections in (
            (
                {},
                (
                    "--package",
                    "device-tools",
                    "--bin",
                    "frico-rs",
                    "--package",
                    "boot-image",
                    "--bin",
                    "boot-image",
                    "--package",
                    "firmware-image",
                    "--bin",
                    "firmware-image",
                ),
            ),
            (
                {_BOOT: "", _FIRMWARE: ""},
                ("--package", "device-tools", "--bin", "frico-rs"),
            ),
            (
                {_FRICO: "/invalid/frico-rs", _FIRMWARE: "/trusted/firmware-image"},
                ("--package", "boot-image", "--bin", "boot-image"),
            ),
            (
                {_FRICO: "/trusted/frico-rs", _BOOT: "/trusted/boot-image"},
                ("--package", "firmware-image", "--bin", "firmware-image"),
            ),
        ):
            with self.subTest(explicit=explicit):
                self._check_locked_build(explicit, selections)

    def _check_locked_build(
        self, explicit: dict[str, str], selections: tuple[str, ...]
    ) -> None:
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
                **explicit,
            }
            with offline_engine_env(
                checkout,
                env,
                needed=True,
                needs_boot_image=True,
                needs_firmware_image=True,
                run_tool=fake,
            ) as child:
                compiler, cargo = fake.calls
                work = cargo.cwd
                target = work / "target"
                self.assertEqual(compiler.command, ("rustc", "+nightly", "-vV"))
                self.assertEqual(compiler.cwd, work)
                self.assertTrue(work.is_relative_to(temp_root))
                self.assertFalse(work.is_relative_to(checkout))
                self.assertEqual(stat.S_IMODE(work.stat().st_mode), 0o700)
                self.assertEqual(
                    cargo.command,
                    (
                        "cargo",
                        "+nightly",
                        "build",
                        "--offline",
                        "--locked",
                        *selections,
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
                automatic = {
                    variable: str(target / _HOST / "debug" / binary)
                    for variable, binary in (
                        (_FRICO, "frico-rs"),
                        (_BOOT, "boot-image"),
                        (_FIRMWARE, "firmware-image"),
                    )
                    if variable not in env
                }
                self.assertEqual(child, env | automatic)
                for executable in automatic.values():
                    self.assertTrue(Path(executable).is_file())
                self.assertEqual(
                    {_FRICO, _BOOT, _FIRMWARE}.intersection(env), set(explicit)
                )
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
                (_Tools(build_timeout=True), "timed out", 2),
                (_Tools(omit_binary="boot-image"), "did not produce.*boot-image", 2),
                (
                    _Tools(omit_binary="firmware-image"),
                    "did not produce.*firmware-image",
                    2,
                ),
                (_Tools(directory_instead="frico-rs"), "did not produce.*frico-rs", 2),
            ):
                with (
                    self.subTest(message=message),
                    self.assertRaisesRegex(DevToolError, message),
                    offline_engine_env(
                        checkout,
                        {"TMPDIR": str(temp_root)},
                        needed=True,
                        needs_boot_image=True,
                        needs_firmware_image=True,
                        run_tool=fake,
                    ),
                ):
                    self.fail("failed build was accepted")
                self.assertEqual(len(fake.calls), calls)
                self.assertEqual(list(temp_root.iterdir()), [])

    def test_interrupted_suite_cleans_both_binaries(self) -> None:
        with TemporaryDirectory() as tmp:
            checkout = Path(tmp) / "checkout"
            checkout.mkdir()
            tools = _Tools()
            with (
                self.assertRaises(KeyboardInterrupt),
                offline_engine_env(
                    checkout,
                    {"TMPDIR": tmp},
                    needed=True,
                    needs_boot_image=True,
                    run_tool=tools,
                ) as env,
            ):
                self.assertTrue(Path(env[_FRICO]).is_file())
                self.assertTrue(Path(env[_BOOT]).is_file())
                raise KeyboardInterrupt
            self.assertEqual(list(Path(tmp).iterdir()), [checkout])
