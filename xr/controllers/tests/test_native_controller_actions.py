# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Native client tests against device-free Khronos ABI fixtures."""

from __future__ import annotations

import ctypes.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from typing import cast
import unittest

from frico_xr_controllers.verifier import (
    DEFAULT_OPENXR_INCLUDE_DIR,
    JsonObject,
    compile_controller_actions_client,
    evaluate_controller_actions_outcome,
)

HOST_CC = os.environ.get("CC") or shutil.which("gcc") or shutil.which("clang")
FIXTURE = Path(__file__).resolve().parent / "fixtures" / "openxr_fixture.c"
HAS_HEADERS = all(
    (DEFAULT_OPENXR_INCLUDE_DIR / name).is_file()
    for name in ("openxr.h", "openxr_platform.h", "openxr_loader_negotiation.h")
)
HAS_CARGO = shutil.which("cargo") is not None
WMR_ARGS = ("--mode", "pico4-simulated-fallback", "--allow-simulated-fallback-profile")
CLIENT_NAME = "frico-xr-controller-actions"

# Case name, expected exit, CLI arguments, fixture condition.
CASES: tuple[tuple[str, int, tuple[str, ...], str], ...] = (
    ("pico4_profile_only", 0, ("--mode", "pico4-only"), ""),
    ("pico4_with_simulated_wmr_control", 0, WMR_ARGS, ""),
    ("negative_missing_bd_extension", 0, ("--mode", "negative-no-bd-ext"), ""),
    ("negative_wrong_profile_or_component", 0, ("--mode", "negative-profiles"), ""),
    (
        "negative_unfocused_and_invalid_sequences",
        0,
        ("--mode", "negative-sequences"),
        "",
    ),
    ("negative_no_service", 1, ("--mode", "pico4-only"), "no-service"),
)


def _report(proc: subprocess.CompletedProcess[str]) -> JsonObject:
    value: object = json.loads(proc.stdout)
    if not isinstance(value, dict):
        raise TypeError("expected client JSON object")
    return cast(JsonObject, value)


def _section(report: JsonObject, *path: str) -> JsonObject:
    for key in path:
        child = report[key]
        if not isinstance(child, dict):
            raise TypeError(f"expected JSON object at {key}")
        report = cast(JsonObject, child)
    return report


@unittest.skipUnless(HAS_CARGO, "Requires the offline Rust toolchain")
class HostClientTests(unittest.TestCase):
    scratch: Path
    client: Path

    @classmethod
    def setUpClass(cls) -> None:
        scratch = tempfile.TemporaryDirectory(prefix="controller-host-")
        cls.addClassCleanup(scratch.cleanup)
        cls.scratch = Path(scratch.name)
        cls.client = compile_controller_actions_client(
            cls.scratch / CLIENT_NAME, work_dir=cls.scratch, arch="host"
        )
        (cls.scratch / "empty").mkdir()
        if HOST_CC and HAS_HEADERS:
            subprocess.run(
                [
                    HOST_CC,
                    "-std=c11",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-Wpedantic",
                    "-O2",
                    "-fPIC",
                    "-shared",
                    f"-I{DEFAULT_OPENXR_INCLUDE_DIR.parent}",
                    str(FIXTURE),
                    "-o",
                    str(cls.scratch / "runtime.so"),
                ],
                check=True,
                capture_output=True,
                text=True,
                timeout=30,
            )

    def _run(
        self,
        args: tuple[str, ...],
        *,
        condition: str = "",
        use_system_loader: bool = False,
        missing_runtime: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        env = {
            "PATH": "/usr/bin:/bin",
            "FRICO_TEST_OPENXR_CASE": condition,
        }
        root = Path("/fixture") if use_system_loader else self.scratch
        env.update(
            dict.fromkeys(
                (
                    "HOME",
                    "XDG_CONFIG_HOME",
                    "XDG_CONFIG_DIRS",
                    "XDG_DATA_HOME",
                    "XDG_DATA_DIRS",
                    "XR_API_LAYER_PATH",
                ),
                str(root / "empty"),
            )
        )
        cmd: list[str] = []
        if use_system_loader:
            bwrap = shutil.which("bwrap")
            if not bwrap or not ctypes.util.find_library("openxr_loader"):
                self.skipTest("requires bwrap and an installed OpenXR loader library")
            cmd = [
                bwrap,
                "--unshare-all",
                "--clearenv",
                "--die-with-parent",
                "--ro-bind",
                "/usr",
                "/usr",
                "--symlink",
                "usr/lib",
                "/lib",
                "--symlink",
                "usr/lib64",
                "/lib64",
                "--ro-bind",
                str(self.scratch),
                str(root),
                "--tmpfs",
                "/etc",
                "--tmpfs",
                "/tmp",
                "--tmpfs",
                "/run",
            ]
            if not missing_runtime:
                manifest = {
                    "file_format_version": "1.0.0",
                    "runtime": {"library_path": str(root / "runtime.so")},
                }
                (self.scratch / "fixture.json").write_text(
                    json.dumps(manifest), encoding="utf-8"
                )
            env["XR_RUNTIME_JSON"] = str(
                root / ("missing.json" if missing_runtime else "fixture.json")
            )
            for name, value in env.items():
                cmd.extend(("--setenv", name, value))
        else:
            env["XR_RUNTIME_JSON"] = str(root / "missing.json")
        cmd.extend((str(root / CLIENT_NAME), *args))
        return subprocess.run(
            cmd, env=env, capture_output=True, text=True, timeout=15, check=False
        )

    def test_cli_opt_in_and_missing_loader(self) -> None:
        proc = self._run(("--mode", "pico4-simulated-fallback"))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("--allow-simulated-fallback-profile", proc.stderr)
        self.assertEqual(proc.stdout, "")

        missing = str(self.scratch / "secret-name" / "libopenxr_loader.so.1")
        proc = self._run(("--loader", missing))
        self.assertEqual(proc.returncode, 1)
        report = _report(proc)
        self.assertFalse(report["loader_ok"])
        self.assertFalse(report["overall_ok"])
        self.assertNotIn(missing, proc.stdout)

    def test_host_loader_missing_runtime_in_closed_sandbox(self) -> None:
        proc = self._run(
            ("--mode", "pico4-only"), use_system_loader=True, missing_runtime=True
        )
        self.assertEqual(proc.returncode, 1, proc.stderr)
        report = _report(proc)
        self.assertTrue(report["loader_ok"])
        self.assertFalse(report["overall_ok"])
        self.assertFalse(
            _section(report, "bindings")["pico4_profile_bindings_accepted"]
        )
        self.assertNotIn(str(self.scratch), proc.stdout)

    @unittest.skipUnless(
        HOST_CC and HAS_HEADERS,
        "Requires a host C compiler and Khronos fixture headers",
    )
    def test_all_six_cases_through_the_simulated_loader(self) -> None:
        for name, rc, args, condition in CASES:
            with self.subTest(name=name):
                proc = self._run(
                    (*args, "--loader", str(self.scratch / "runtime.so")),
                    condition=condition,
                )
                self.assertEqual(proc.returncode, rc, proc.stderr)
                passed, errors, _ = evaluate_controller_actions_outcome(
                    name,
                    rc,
                    _report(proc),
                    socket_ready=not condition,
                    extra_forbidden=(str(self.scratch),),
                )
                self.assertTrue(passed, errors)

    @unittest.skipUnless(
        HOST_CC and HAS_HEADERS,
        "Requires a host C compiler and Khronos fixture headers",
    )
    def test_all_six_cases_through_the_real_loader_in_closed_sandbox(self) -> None:
        for name, rc, args, condition in CASES:
            with self.subTest(name=name):
                actual = self._run(args, condition=condition, use_system_loader=True)
                direct = self._run(
                    (*args, "--loader", str(self.scratch / "runtime.so")),
                    condition=condition,
                )
                self.assertEqual(actual.returncode, rc, actual.stderr)
                actual_report = _report(actual)
                direct_report = _report(direct)
                # The Khronos loader can advertise its own instance extension.
                actual_count = actual_report.pop("extension_count")
                direct_count = direct_report.pop("extension_count")
                self.assertIsInstance(actual_count, int)
                self.assertIsInstance(direct_count, int)
                assert isinstance(actual_count, int) and isinstance(direct_count, int)
                self.assertGreaterEqual(actual_count, direct_count)
                self.assertEqual(actual_report, direct_report)

    @unittest.skipUnless(
        HOST_CC and HAS_HEADERS,
        "Requires a host C compiler and Khronos fixture headers",
    )
    def test_failure_reports_distinguish_controls_focus_time_pose_and_actions(
        self,
    ) -> None:
        loader = ("--loader", str(self.scratch / "runtime.so"))
        for condition, expected_error, args in (
            ("broken-profile-control", None, ("--mode", "negative-profiles")),
            ("no-focus", "session_did_not_reach_focused", ()),
            ("sync-not-focused", "sync_actions_did_not_succeed", ()),
            ("no-timespec", "action_or_space_query_failed", ()),
            ("invalid-time", "action_or_space_query_failed", ()),
            ("unresolved-profile", "action_or_space_query_failed", WMR_ARGS),
            ("active-unbound", "action_or_space_query_failed", ()),
            ("nan-float", "action_or_space_query_failed", ()),
        ):
            with self.subTest(condition=condition):
                proc = self._run((*args, *loader), condition=condition)
                self.assertEqual(proc.returncode, 1, proc.stderr)
                report = _report(proc)
                self.assertFalse(report["overall_ok"])
                self.assertEqual(report["error_detail"], expected_error)
                if condition in ("no-timespec", "invalid-time"):
                    pose = _section(report, "hands", "left", "grip_pose")
                    self.assertTrue(pose["space_created"])
                    self.assertFalse(pose["located"])
                    self.assertIsNone(pose["locate_result"])
                if condition == "unresolved-profile":
                    self.assertEqual(
                        _section(report, "hands", "left")[
                            "current_interaction_profile"
                        ],
                        "unresolved_non_null_profile",
                    )

        # The executable reports pose quality; the isolated service verifier
        # rejects invalid math even if all native action queries succeeded.
        proc = self._run((*WMR_ARGS, *loader), condition="invalid-pose")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = _report(proc)
        self.assertFalse(
            _section(report, "hands", "left", "grip_pose")["pose_math_valid"]
        )
        passed, errors, _ = evaluate_controller_actions_outcome(
            "pico4_with_simulated_wmr_control", 0, report
        )
        self.assertFalse(passed)
        self.assertTrue(any("pose_math_valid" in error for error in errors))


@unittest.skipUnless(
    HAS_CARGO and shutil.which("zig"), "Requires the offline Rust toolchain and Zig"
)
class Aarch64ClientTests(unittest.TestCase):
    def test_arm64_cross_compile_produces_gnu_elf64_aarch64(self) -> None:
        with tempfile.TemporaryDirectory(prefix="controller-arm64-") as scratch:
            root = Path(scratch)
            client = compile_controller_actions_client(
                root / f"{CLIENT_NAME}-aarch64", work_dir=root, arch="aarch64"
            )
            with client.open("rb") as binary:
                raw = binary.read(20)
            self.assertEqual(raw[:6], b"\x7fELF\x02\x01")
            self.assertEqual(int.from_bytes(raw[18:20], "little"), 183)
            readelf = shutil.which("readelf")
            if readelf:
                headers = subprocess.run(
                    [readelf, "-lVW", str(client)],
                    capture_output=True,
                    text=True,
                    check=True,
                    timeout=15,
                ).stdout
                self.assertIn("/lib/ld-linux-aarch64.so.1", headers)
                versions = [
                    (int(major), int(minor))
                    for major, minor in re.findall(r"Name: GLIBC_(\d+)\.(\d+)", headers)
                ]
                self.assertTrue(versions)
                self.assertLessEqual(max(versions), (2, 31))
