# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Focused regression tests for the PICO 4 ARMv8.2-class QEMU user-mode CPU baseline.

Verifies via invocation captures and script inspection that all ARM64 user-mode
``qemu-aarch64`` runners and shell test harnesses pass ``-cpu cortex-a76`` before the
guest executable. Emulated CPU baseline alignment only; does not claim physical PICO 4
hardware validation or native execution equivalence.
"""

from __future__ import annotations

import importlib
import importlib.util
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
from types import ModuleType
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
EXPECTED_QEMU_CPU = "cortex-a76"

_QEMU_CPU_ASSIGN_RE = re.compile(r'^\s*QEMU_CPU=["\']?([A-Za-z0-9_.-]+)["\']?\s*$')
_QEMU_BIN_ASSIGN_RE = re.compile(r'^\s*QEMU=["\']?([^"\'\s]+)["\']?\s*$')


def _load_file_module(mod_name: str, file_path: Path) -> ModuleType:
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    prev = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec = importlib.util.spec_from_file_location(mod_name, file_path)
        assert spec is not None and spec.loader is not None, (
            f"Failed to load spec: {file_path}"
        )
        mod = importlib.util.module_from_spec(spec)
        sys.modules[mod_name] = mod
        spec.loader.exec_module(mod)
        return mod
    finally:
        sys.dont_write_bytecode = prev


def _import_pkg_module(module_name: str, extra_path: Path) -> ModuleType:
    s = str(extra_path)
    if s not in sys.path:
        sys.path.insert(0, s)
    prev = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        return importlib.import_module(module_name)
    finally:
        sys.dont_write_bytecode = prev


def _assert_qemu_cpu(cmd: list[str], expected_cpu: str = EXPECTED_QEMU_CPU) -> None:
    """Assert the invoked ``qemu-aarch64`` command passes ``-cpu <expected_cpu>`` before the guest."""
    exec_indices = [
        i
        for i, tok in enumerate(cmd)
        if Path(tok).name == "qemu-aarch64"
        and not (i >= 1 and cmd[i - 1] in ("--ro-bind", "--bind"))
        and not (i >= 2 and cmd[i - 2] in ("--ro-bind", "--bind"))
    ]
    if len(exec_indices) != 1:
        raise AssertionError(
            f"Expected 1 executed qemu-aarch64 in {cmd!r}, found {len(exec_indices)}"
        )

    tail = cmd[exec_indices[0] + 1 :]
    cpu_val: str | None = None
    i = 0
    while i < len(tail) and tail[i].startswith("-"):
        if tail[i] == "-cpu" and i + 1 < len(tail):
            cpu_val = tail[i + 1]
            i += 2
        elif tail[i] in ("-L", "-E") and i + 1 < len(tail):
            i += 2
        else:
            i += 1
    if i >= len(tail):
        raise AssertionError(f"Missing guest executable after qemu-aarch64 in {cmd!r}")
    if cpu_val != expected_cpu:
        raise AssertionError(
            f"Expected qemu-aarch64 -cpu {expected_cpu!r} before guest in {cmd!r}, got {cpu_val!r}"
        )


def _assert_shell_script_qemu_cpu(
    script_text: str, label: str, expected_cpu: str = EXPECTED_QEMU_CPU
) -> int:
    """Verify every ``qemu-aarch64`` command line in a shell script passes ``-cpu <expected_cpu>``."""
    qemu_cpu_var: str | None = None
    qemu_bin_var: str | None = None
    checked = 0

    for raw_line in script_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        m_cpu = _QEMU_CPU_ASSIGN_RE.match(line)
        if m_cpu:
            qemu_cpu_var = m_cpu.group(1)
            continue
        m_bin = _QEMU_BIN_ASSIGN_RE.match(line)
        if m_bin:
            qemu_bin_var = m_bin.group(1)
            continue
        if "qemu-aarch64" not in line and not (qemu_bin_var and "$QEMU" in line):
            continue
        if line.startswith(("if ", "elif ", "echo ", "printf ", "command ")):
            continue

        # Strip optional `var=$(...)` wrapper and trailing shell redirections/background operator
        cmd_part = re.sub(r"^[A-Za-z_][A-Za-z0-9_]*=\$\((.+)\)$", r"\1", line)
        cmd_part = re.split(r"\s+(?:[0-9]*>[>&]?|\|\||&&|&)", cmd_part, maxsplit=1)[
            0
        ].strip()
        tokens = shlex.split(cmd_part)
        resolved = [
            tok.replace("${QEMU_CPU}", qemu_cpu_var or "")
            .replace("$QEMU_CPU", qemu_cpu_var or "")
            .replace("${QEMU}", qemu_bin_var or "")
            .replace("$QEMU", qemu_bin_var or "")
            for tok in tokens
        ]
        if any(Path(tok).name == "qemu-aarch64" for tok in resolved):
            _assert_qemu_cpu(resolved, expected_cpu=expected_cpu)
            checked += 1

    if checked == 0:
        raise AssertionError(f"No qemu-aarch64 invocations found in {label}")
    return checked


class TestQemuUserCpuPolicy(unittest.TestCase):
    """Regression checks ensuring all ARM64 user-mode QEMU command paths pass -cpu cortex-a76."""

    def test_drift_detector_rejects_missing_wrong_or_misplaced_cpu(self) -> None:
        prefix = [
            "bwrap",
            "--ro-bind",
            "/usr/bin/qemu-aarch64",
            "/_emu/qemu-aarch64",
            "/_emu/ld.so",
            "--library-path",
            "/_emu/lib",
        ]
        with self.assertRaises(AssertionError):
            _assert_qemu_cpu([*prefix, "/_emu/qemu-aarch64", "/usr/bin/probe"])
        with self.assertRaises(AssertionError):
            _assert_qemu_cpu(
                [*prefix, "/_emu/qemu-aarch64", "-cpu", "max", "/usr/bin/probe"]
            )
        with self.assertRaises(AssertionError):
            _assert_qemu_cpu(
                [
                    *prefix,
                    "/_emu/qemu-aarch64",
                    "/usr/bin/probe",
                    "-cpu",
                    EXPECTED_QEMU_CPU,
                ]
            )
        with self.assertRaises(AssertionError):
            _assert_shell_script_qemu_cpu("qemu-aarch64 /tmp/probe\n", "missing-cpu.sh")
        with self.assertRaises(AssertionError):
            _assert_shell_script_qemu_cpu(
                'QEMU_CPU="max"\nqemu-aarch64 -cpu "${QEMU_CPU}" /tmp/probe\n',
                "drifted.sh",
            )

        # Real builder negative: drifted qemu_cpu passed into a production command builder is caught
        audio_mod = _load_file_module(
            "_frico_cpu_audio", REPO_ROOT / "system" / "audio" / "check_audio_stack.py"
        )
        drifted_cmd = audio_mod.build_bwrap_qemu_cmd(
            Path("/tmp/fake-arm64root"),
            ["/arm64root/usr/bin/spa-inspect"],
            host_binds=["/usr/bin/qemu-aarch64"],
            qemu_cpu="max",
        )
        with self.assertRaises(AssertionError):
            _assert_qemu_cpu(drifted_cmd)

    def test_graphics_guest_runner_uses_cortex_a76(self) -> None:
        sandbox = _import_pkg_module(
            "_guest_graphics.sandbox", REPO_ROOT / "graphics" / "tools"
        )
        qemu = "/usr/bin/qemu-aarch64"
        loader = "/usr/lib/ld-linux-x86-64.so.2"
        with (
            mock.patch.object(
                sandbox,
                "_qemu_libraries",
                return_value=(("libc.so.6", "/usr/lib/libc.so.6"),),
            ) as libraries,
            mock.patch.object(
                sandbox,
                "run_bounded",
                return_value=subprocess.CompletedProcess([], 0, "{}", ""),
            ) as run,
        ):
            sandbox.run_in_bwrap(
                "/usr/bin/bwrap",
                qemu,
                loader,
                Path("/tmp/fake-usr"),
                Path("/tmp/fake-fixtures"),
                "/usr/share/vulkan/icd.d/freedreno_icd.aarch64.json",
                ["--format", "json"],
                timeout=15.0,
            )

        libraries.assert_called_once_with(qemu, loader)
        run.assert_called_once()
        cmd = run.call_args.args[0]
        _assert_qemu_cpu(cmd)
        self.assertEqual(
            cmd[-3:], ["/usr/bin/frico-gfx-check-aarch64", "--format", "json"]
        )

    def test_system_base_sandbox_uses_cortex_a76(self) -> None:
        base_builder = _import_pkg_module(
            "frico_system_base.builder", REPO_ROOT / "system" / "base" / "src"
        )
        fake_xr = mock.MagicMock()
        fake_xr._resolve_qemu_host_libs.return_value = (
            Path("/usr/lib/ld-linux-x86-64.so.2"),
            {},
        )
        fake_xr.parse_ld_list_output.return_value = {
            "resolved_count": 0,
            "not_found": [],
            "undefined_symbols": [],
            "non_sysroot_paths": [],
        }
        captured: list[list[str]] = []

        def _capture(
            cmd: list[str], **_kwargs: object
        ) -> subprocess.CompletedProcess[str]:
            captured.append(list(cmd))
            return subprocess.CompletedProcess(
                args=cmd, returncode=0, stdout="", stderr=""
            )

        with tempfile.TemporaryDirectory(prefix="frico-cpu-base-") as td:
            base_dir = Path(td) / "base"
            (base_dir / "usr").mkdir(parents=True)
            (base_dir / "etc").mkdir(parents=True)
            os.chmod(base_dir, 0o700)
            with (
                mock.patch.object(
                    base_builder, "import_frico_xr_driver", return_value=fake_xr
                ),
                mock.patch.object(
                    base_builder.shutil, "which", side_effect=lambda n: f"/usr/bin/{n}"
                ),
                mock.patch.object(base_builder.subprocess, "run", side_effect=_capture),
            ):
                base_builder.verify_sandbox_binaries(base_dir)

        self.assertTrue(captured)
        for cmd in captured:
            _assert_qemu_cpu(cmd)

    def test_system_gamescope_sandbox_uses_cortex_a76(self) -> None:
        gs_builder = _import_pkg_module(
            "frico_system_gamescope.builder", REPO_ROOT / "system" / "gamescope" / "src"
        )
        fake_xr = mock.MagicMock()
        fake_xr._resolve_qemu_host_libs.return_value = (
            Path("/usr/lib/ld-linux-x86-64.so.2"),
            {},
        )
        fake_comp = {
            "verified": True,
            "trusted_shipped_digest_matched": True,
            "composed_base_tree_sha256": gs_builder.TRUSTED_SHIPPED_COMPOSED_BASE_TREE_SHA256,
            "errors": [],
        }
        captured: list[list[str]] = []

        def _capture(
            cmd: list[str], **_kwargs: object
        ) -> subprocess.CompletedProcess[str]:
            captured.append(list(cmd))
            return subprocess.CompletedProcess(
                args=cmd, returncode=0, stdout="", stderr=""
            )

        with tempfile.TemporaryDirectory(prefix="frico-cpu-gs-") as td:
            comp_dir = Path(td) / "composed"
            (comp_dir / "base" / "usr").mkdir(parents=True)
            (comp_dir / "base" / "etc").mkdir(parents=True)
            os.chmod(comp_dir, 0o700)
            manifest = comp_dir / gs_builder.COMPOSED_MANIFEST_NAME
            manifest.write_text("{}\n", encoding="utf-8")
            os.chmod(manifest, 0o600)
            with (
                mock.patch.object(
                    gs_builder, "verify_composed_base", return_value=fake_comp
                ) as verify_mock,
                mock.patch.object(
                    gs_builder, "import_frico_xr_driver", return_value=fake_xr
                ),
                mock.patch.object(
                    gs_builder.shutil, "which", side_effect=lambda n: f"/usr/bin/{n}"
                ),
                mock.patch.object(gs_builder.subprocess, "run", side_effect=_capture),
            ):
                gs_builder.verify_sandbox_execution(composed_base_dir=comp_dir)
            verify_mock.assert_called_once()
            self.assertNotEqual(verify_mock.call_args.args[0], comp_dir)

        self.assertTrue(captured)
        for cmd in captured:
            _assert_qemu_cpu(cmd)

    def test_xr_driver_smoke_and_openxr_diag_use_cortex_a76(self) -> None:
        smoke_mod = _import_pkg_module(
            "frico_xr_driver.smoke", REPO_ROOT / "xr" / "driver"
        )
        with tempfile.TemporaryDirectory(prefix="frico-cpu-xr-") as td:
            sysroot = Path(td) / "sysroot"
            (sysroot / "usr").mkdir(parents=True)
            with (
                mock.patch.object(
                    smoke_mod.shutil, "which", side_effect=lambda n: f"/usr/bin/{n}"
                ),
                mock.patch.object(
                    smoke_mod,
                    "_resolve_qemu_host_libs",
                    return_value=(Path("/usr/lib/ld-linux-x86-64.so.2"), {}),
                ),
            ):
                smoke_cmd = smoke_mod.build_isolated_qemu_cmd(
                    sysroot, ["/usr/bin/driver-smoke"]
                )
        _assert_qemu_cpu(smoke_cmd)

        diag_mod = _load_file_module(
            "_frico_cpu_oxr_diag",
            REPO_ROOT / "xr" / "tools" / "real_monado_openxr_diag.py",
        )
        captured: list[list[str]] = []

        def _capture(
            cmd: list[str], **_kwargs: object
        ) -> subprocess.CompletedProcess[str]:
            captured.append(list(cmd))
            return subprocess.CompletedProcess(
                args=cmd, returncode=0, stdout="", stderr=""
            )

        with mock.patch.object(diag_mod.subprocess, "run", side_effect=_capture):
            diag_mod._run_in_isolated_bwrap(
                rootfs=Path("/tmp/fake-rootfs"),
                ldso_host="/host-emu/ld-linux-x86-64.so.2",
                emu_binds=[
                    "--ro-bind",
                    "/usr/bin/qemu-aarch64",
                    "/host-emu/qemu-aarch64",
                ],
                guest_argv=["/usr/bin/frico-xr-probe", "--format", "json"],
            )
        self.assertTrue(captured)
        _assert_qemu_cpu(captured[0])

    def test_steamframe_steamos_manager_sandboxes_use_cortex_a76(self) -> None:
        sm = _import_pkg_module(
            "frico_steamframe.steamos_manager", REPO_ROOT / "steamframe" / "src"
        )
        fake_closure = (Path("/usr/lib/ld-linux-x86-64.so.2"), [])

        with tempfile.TemporaryDirectory(prefix="frico-cpu-sm-") as td:
            root = Path(td)
            profile = root / "pico-phoenix.toml"
            profile.write_text(
                '[[device]]\ndevice = "pico_4"\nvariant = "phoenix"\n', encoding="utf-8"
            )
            sysroot = root / "sysroot"
            (sysroot / "usr" / "share" / "steamos-manager" / "devices").mkdir(
                parents=True
            )
            (
                sysroot
                / "usr"
                / "share"
                / "steamos-manager"
                / "devices"
                / "steam-frame.toml"
            ).write_text(
                '[[device]]\ndevice = "steam_frame"\nvariant = "galileo"\n',
                encoding="utf-8",
            )
            tools_dir = root / "tools"
            tools_dir.mkdir()

            def _fake_tool(name: str) -> Path:
                p = tools_dir / name
                p.touch()
                return p

            prof_cmds: list[list[str]] = []
            auto_scripts: list[str] = []

            def _cap_prof(
                cmd: list[str], **_kwargs: object
            ) -> subprocess.CompletedProcess[str]:
                prof_cmds.append(list(cmd))
                return subprocess.CompletedProcess(
                    args=cmd, returncode=1, stdout="", stderr="Error connecting to DBus"
                )

            def _cap_auto(
                cmd: list[str], **_kwargs: object
            ) -> subprocess.CompletedProcess[str]:
                for i in range(len(cmd) - 2):
                    if (
                        cmd[i] == "--ro-bind"
                        and cmd[i + 2] == "/tmp/run-auto-select.sh"
                    ):
                        auto_scripts.append(
                            Path(cmd[i + 1]).read_text(encoding="utf-8")
                        )
                return subprocess.CompletedProcess(
                    args=cmd,
                    returncode=0,
                    stdout='Manager2.DeviceModel: ("pico_4", "phoenix")\n',
                    stderr="",
                )

            with (
                mock.patch.object(
                    sm, "_require_host_sandbox_tool", side_effect=_fake_tool
                ),
                mock.patch.object(sm, "_verify_pinned_guest_binary"),
                mock.patch.object(
                    sm, "_resolve_host_elf_closure", return_value=fake_closure
                ),
            ):
                with mock.patch.object(sm.subprocess, "run", side_effect=_cap_prof):
                    sm.verify_profile_with_manager_binary(profile, sysroot_dir=sysroot)
                with mock.patch.object(sm.subprocess, "run", side_effect=_cap_auto):
                    sm.verify_automatic_selection_in_sandbox(
                        sysroot_dir=sysroot, compatible_list=["pico,phoenix"]
                    )

        self.assertTrue(prof_cmds)
        _assert_qemu_cpu(prof_cmds[0])
        self.assertTrue(auto_scripts)
        _assert_shell_script_qemu_cpu(
            auto_scripts[0], "steamos-manager run-auto-select.sh"
        )

    def test_system_network_and_audio_sandboxes_use_cortex_a76(self) -> None:
        net_mod = _load_file_module(
            "_frico_cpu_net", REPO_ROOT / "system" / "network" / "check_network.py"
        )
        with mock.patch.object(
            net_mod,
            "_resolve_host_qemu_runtime",
            return_value=(
                Path("/usr/bin/bwrap"),
                Path("/usr/bin/qemu-aarch64"),
                [("ld-linux-x86-64.so.2", Path("/usr/lib/ld-linux-x86-64.so.2"))],
            ),
        ):
            net_cmd = net_mod.build_isolated_bwrap_cmd(
                Path("/tmp/fake-usr"),
                Path("/tmp/fake-etc"),
                ["/usr/bin/NetworkManager", "--print-config"],
            )
        _assert_qemu_cpu(net_cmd)

        audio_mod = _load_file_module(
            "_frico_cpu_audio", REPO_ROOT / "system" / "audio" / "check_audio_stack.py"
        )
        audio_cmd = audio_mod.build_bwrap_qemu_cmd(
            Path("/tmp/fake-arm64root"),
            [
                "/arm64root/usr/bin/spa-inspect",
                "/usr/lib/overpressure-spa-alsa/libspa-alsa.so",
            ],
            host_binds=["/usr/bin/qemu-aarch64", "/lib64/ld-linux-x86-64.so.2"],
        )
        _assert_qemu_cpu(audio_cmd)

    def test_shell_harnesses_and_existing_xr_runners_use_cortex_a76(self) -> None:
        for rel in ("graphics/tests/run_tests.sh", "xr/tests/run_tests.sh"):
            script = REPO_ROOT / rel
            _assert_shell_script_qemu_cpu(script.read_text(encoding="utf-8"), rel)

        ctrl_mod = _import_pkg_module(
            "frico_xr_controllers.verifier", REPO_ROOT / "xr" / "controllers"
        )
        stereo_mod = _import_pkg_module(
            "frico_xr_driver.stereo_frame", REPO_ROOT / "xr" / "driver"
        )
        svc_mod = _load_file_module(
            "_frico_cpu_xr_svc",
            REPO_ROOT / "xr" / "tools" / "real_monado_service_diag.py",
        )
        self.assertEqual(ctrl_mod.DEFAULT_QEMU_CPU, EXPECTED_QEMU_CPU)
        self.assertEqual(stereo_mod.DEFAULT_QEMU_CPU, EXPECTED_QEMU_CPU)
        self.assertEqual(svc_mod.DEFAULT_QEMU_CPU, EXPECTED_QEMU_CPU)


if __name__ == "__main__":
    unittest.main()
