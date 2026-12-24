# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Standalone rendering, refusal, staging, and synthetic launch contracts."""

from __future__ import annotations

import json
import os
from pathlib import Path
import py_compile
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest

from _standalone_fixture import _build_complete_pico4_sandbox, _load_helper_module
from fixtures import build_arch_pkg, make_minimal_elf64, valid_steamvr_contract_blobs
from frico_target.catalog import (
    CURATED_BY_NAME,
    PROFILES,
    PackageSelection,
    resolve_package_selection,
)
from frico_target.safety import check_path_safety, scan_file_content_safety
from frico_target.stager import StageError, stage_pico4_target
from frico_target.standalone_session import (
    STANDALONE_HELPER_REL,
    STANDALONE_UNIT_REL,
    render_standalone_helper,
    render_standalone_user_unit,
    validate_standalone_helper_content,
    validate_standalone_unit_content,
)
from frico_target.verifier import verify_staged_target


class StandaloneContractCases(unittest.TestCase):
    def test_unit_and_helper_pass_static_safety_and_syntax_validation(self) -> None:
        unit_text = render_standalone_user_unit()
        helper_text = render_standalone_helper()

        self.assertEqual(validate_standalone_unit_content(unit_text), [])
        self.assertEqual(validate_standalone_helper_content(helper_text), [])
        self.assertIn("ConditionPathExists=/usr/bin/pico4-fan", unit_text)
        self.assertIn("ConditionPathExists=/usr/libexec/pico4/battery-guard", unit_text)

        # Distributed helper must NOT advertise or accept --sandbox-root, .sandbox-arch, or unit mutation
        self.assertNotIn("--sandbox-root", helper_text)
        self.assertNotIn(".sandbox-arch", helper_text)
        self.assertTrue(
            validate_standalone_helper_content(
                helper_text + '\nflag = "--sandbox-root"\n'
            )
        )
        self.assertTrue(
            validate_standalone_helper_content(
                helper_text + '\ncmd = "systemctl enable foo"\n'
            )
        )

        # Safety policy blocks both by default and allows only under explicit opt-in
        self.assertTrue(
            check_path_safety(
                STANDALONE_UNIT_REL, allow_opt_in_standalone_session=False
            )
        )
        self.assertTrue(
            check_path_safety(
                STANDALONE_HELPER_REL, allow_opt_in_standalone_session=False
            )
        )
        self.assertEqual(
            check_path_safety(
                STANDALONE_UNIT_REL, allow_opt_in_standalone_session=True
            ),
            [],
        )
        self.assertEqual(
            check_path_safety(
                STANDALONE_HELPER_REL, allow_opt_in_standalone_session=True
            ),
            [],
        )
        self.assertTrue(
            check_path_safety(
                "usr/lib/systemd/user/other-evil.service",
                allow_opt_in_standalone_session=True,
            )
        )

        # Negative unit content checks
        self.assertTrue(
            validate_standalone_unit_content(
                unit_text + "\n[Install]\nWantedBy=default.target\n"
            )
        )
        self.assertTrue(
            validate_standalone_unit_content(
                unit_text.replace("NoNewPrivileges=yes", "NoNewPrivileges=no")
            )
        )
        self.assertTrue(
            validate_standalone_unit_content(
                unit_text.replace("Restart=no", "Restart=always")
            )
        )
        self.assertTrue(
            scan_file_content_safety(
                STANDALONE_UNIT_REL,
                (unit_text + "\n[Install]\nWantedBy=default.target\n").encode("utf-8"),
                allow_opt_in_standalone_session=True,
            )
        )

    def test_sourceless_pyc_import_and_deterministic_helper_parity(self) -> None:
        """Sourceless .pyc-only frico_target import must render byte-identical helper without inspect/pprint."""
        import frico_target.standalone_session as ss_mod

        self.assertNotIn("inspect", ss_mod.__dict__)
        self.assertNotIn("pprint", ss_mod.__dict__)

        expected_helper = render_standalone_helper()
        self.assertEqual(validate_standalone_helper_content(expected_helper), [])

        src_pkg = Path(ss_mod.__file__).resolve().parent
        with tempfile.TemporaryDirectory(prefix="frico-sourceless-target-") as td:
            pyc_root = Path(td)
            pkg_dir = pyc_root / "frico_target"
            pkg_dir.mkdir(mode=0o700)
            for mod_name in ("__init__.py", "catalog.py", "standalone_session.py"):
                py_compile.compile(
                    str(src_pkg / mod_name),
                    cfile=str(pkg_dir / (Path(mod_name).stem + ".pyc")),
                    dfile=f"/sourceless/frico_target/{mod_name}",
                    doraise=True,
                )
            self.assertEqual(list(pkg_dir.glob("*.py")), [])

            probe_code = (
                "import json, sys\n"
                "from pathlib import Path\n"
                "sys.path.insert(0, sys.argv[1])\n"
                "import frico_target.standalone_session as ss\n"
                "p = Path(ss.__file__)\n"
                "assert p.suffix == '.pyc', f'expected .pyc, got {p}'\n"
                "assert not p.with_suffix('.py').exists(), 'unexpected .py alongside .pyc'\n"
                "txt = ss.render_standalone_helper()\n"
                "errs = ss.validate_standalone_helper_content(txt)\n"
                "assert errs == [], f'validation errors: {errs}'\n"
                "sys.stdout.write(txt)\n"
            )
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin"),
                "PYTHONDONTWRITEBYTECODE": "1",
                "LC_ALL": "C",
            }
            proc = subprocess.run(
                [sys.executable, "-I", "-c", probe_code, str(pyc_root)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=20,
            )
            self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr!r}")
            self.assertEqual(proc.stdout, expected_helper)

    def test_installed_cli_refuses_sandbox_root_and_checks_real_host_safely(
        self,
    ) -> None:
        """Installed helper CLI must reject --sandbox-root and stay strictly read-only on --check."""
        with tempfile.TemporaryDirectory(prefix="frico-standalone-cli-") as td:
            helper_path = Path(td) / "pico4-monado-standalone"
            helper_path.write_text(render_standalone_helper(), encoding="utf-8")
            os.chmod(helper_path, 0o755)

            proc_bad_flag = subprocess.run(
                [str(helper_path), "--sandbox-root", td],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_bad_flag.returncode, 2)
            self.assertIn(
                "unrecognized arguments: --sandbox-root", proc_bad_flag.stderr
            )

            proc_check = subprocess.run(
                [str(helper_path), "--check", "--format", "json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_check.returncode, 2)
            payload = json.loads(proc_check.stdout)
            self.assertFalse(payload["ready"])
            self.assertFalse(payload["proves_runtime_rendering_or_tracking"])
            self.assertFalse(payload["proves_physical_thermal_or_battery_safety"])
            self.assertEqual(
                payload["exec_wrapper"], "/usr/libexec/pico4/monado-service"
            )

    def test_local_controlled_stub_exec_lifecycle_independent_of_installed_cli(
        self,
    ) -> None:
        """Test build_exec_spec and wrapper/signal lifecycle strictly on local test stubs (never via CLI)."""
        fixed_now = 1700000100.0
        with tempfile.TemporaryDirectory(prefix="frico-standalone-life-") as td:
            sandbox = Path(td)
            helper_path, base_env = _build_complete_pico4_sandbox(
                sandbox, now=fixed_now
            )
            mod = _load_helper_module(helper_path)

            bad_rep = mod.run_preflight(
                root=sandbox, env=base_env, machine="x86_64", now=fixed_now
            )
            with self.assertRaises(RuntimeError):
                mod.build_exec_spec(bad_rep, ["--arg"])

            ok_rep = mod.run_preflight(
                root=sandbox, env=base_env, machine="aarch64", now=fixed_now
            )
            self.assertTrue(ok_rep["ready"], ok_rep["checks"])
            wrapper, exec_argv, exec_env = mod.build_exec_spec(ok_rep, ["--stub-arg"])
            self.assertEqual(wrapper, "/usr/libexec/pico4/monado-service")
            self.assertEqual(
                exec_argv, ["/usr/libexec/pico4/monado-service", "--stub-arg"]
            )

            receipt_path = sandbox / "stub-exec-receipt.json"
            stub_monado = sandbox / "test-stub-monado"
            stub_monado.write_text(
                f"""#!{sys.executable}
import json, os, signal, sys
from pathlib import Path

Path({str(receipt_path)!r}).write_text(
    json.dumps({{"pid": os.getpid(), "argv": sys.argv, "env": dict(os.environ)}}),
    encoding="utf-8",
)
stop = False
def _handle(signum, frame):
    global stop
    stop = True
signal.signal(signal.SIGTERM, _handle)
while not stop:
    signal.pause()
raise SystemExit(0)
""",
                encoding="utf-8",
            )
            os.chmod(stub_monado, 0o755)

            stub_wrapper = sandbox / "test-stub-wrapper"
            stub_wrapper.write_text(
                "#!/bin/sh\n"
                "export XRT_COMPOSITOR_FORCE_VK_DISPLAY=0 XRT_COMPOSITOR_PREFERRED_IMAGE_COUNT=3 XRT_COMPOSITOR_COMPUTE=0\n"
                f'exec "{stub_monado}" "$@"\n',
                encoding="utf-8",
            )
            os.chmod(stub_wrapper, 0o755)

            with subprocess.Popen(
                [str(stub_wrapper), *exec_argv[1:]],
                env=exec_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            ) as proc:
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline and not receipt_path.exists():
                    time.sleep(0.05)
                self.assertTrue(
                    receipt_path.exists(), "Local test stub never wrote receipt"
                )

                proc.send_signal(signal.SIGTERM)
                _, _ = proc.communicate(timeout=5)
                self.assertEqual(
                    proc.returncode,
                    0,
                    f"Expected clean exit 0 on SIGTERM, got {proc.returncode}",
                )

            receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
            self.assertEqual(receipt["argv"][1:], ["--stub-arg"])
            got_env = receipt["env"]
            self.assertEqual(got_env["XRT_COMPOSITOR_FORCE_VK_DISPLAY"], "0")
            self.assertEqual(got_env["XRT_COMPOSITOR_PREFERRED_IMAGE_COUNT"], "3")
            self.assertEqual(got_env["XRT_COMPOSITOR_COMPUTE"], "0")
            self.assertEqual(
                got_env["VK_DRIVER_FILES"],
                "/usr/share/vulkan/icd.d/freedreno_icd.aarch64.json",
            )
            self.assertEqual(got_env["PICO4_SLAM"], "1")
            self.assertEqual(got_env["PICO4_SLAM_BACKEND"], "basalt")
            self.assertEqual(got_env["SIMULATED_ENABLE"], "false")
            self.assertEqual(got_env["QWERTY_ENABLE"], "false")
            self.assertEqual(got_env["XRT_NO_STDIN"], "1")
            self.assertNotIn("HOME", got_env)

    def test_opt_in_staging_requires_pico4_power_supports_xr_core_and_assembles_ext4(
        self,
    ) -> None:
        """Opt-in standalone session requires monado+basalt+session+power, supports xr-core, and preserves default."""
        # Profile resolution keeps PROFILES unchanged while augmenting xr-core when opt-in is selected
        self.assertEqual(
            CURATED_BY_NAME["pico4-power"].runtime_depends, ("python", "systemd")
        )
        self.assertNotIn("upower", CURATED_BY_NAME["pico4-power"].runtime_depends)
        self.assertNotIn("pico4-power", PROFILES["xr-core"])
        self.assertIn("pico4-power", PROFILES["default"])
        xr_plain = [p.pkgname for p in resolve_package_selection(profile="xr-core")]
        xr_standalone = [
            p.pkgname
            for p in resolve_package_selection(
                profile="xr-core", include_standalone_session=True
            )
        ]
        self.assertNotIn("pico4-power", xr_plain)
        self.assertIn("pico4-power", xr_standalone)

        with tempfile.TemporaryDirectory(prefix="frico-standalone-stage-") as td:
            root = Path(td)
            pkg_dir = root / "pkgs"
            blobs = valid_steamvr_contract_blobs()

            p_monado, sha_monado = build_arch_pkg(
                pkg_dir / "pico4-monado-25.1.0-41-aarch64.pkg.tar.zst",
                pkgname="pico4-monado",
                pkgver="25.1.0-41",
                arch="aarch64",
                licenses=["BSL-1.0"],
                entries=[
                    {
                        "name": "etc/openxr/1/active_runtime.json",
                        "kind": "symlink",
                        "target": "/usr/share/openxr/1/openxr_monado.json",
                    },
                    {
                        "name": "usr/share/openxr/1/openxr_monado.json",
                        "kind": "file",
                        "data": blobs["openxr_manifest"],
                    },
                    {
                        "name": "usr/bin/monado-service",
                        "kind": "file",
                        "data": make_minimal_elf64(),
                        "mode": 0o755,
                    },
                    {
                        "name": "usr/lib/libopenxr_monado.so",
                        "kind": "file",
                        "data": make_minimal_elf64(),
                        "mode": 0o755,
                    },
                    {
                        "name": "usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so",
                        "kind": "file",
                        "data": make_minimal_elf64(),
                        "mode": 0o755,
                    },
                    {
                        "name": "usr/share/steamvr-monado/driver.vrdrivermanifest",
                        "kind": "file",
                        "data": blobs["driver_manifest"],
                    },
                    {
                        "name": "usr/share/steamvr-monado/resources/input/default_pico_controller_remapping.json",
                        "kind": "symlink",
                        "target": "/opt/steamvr/resources/input/default_pico_controller_remapping.json",
                    },
                    {
                        "name": "usr/share/steamvr-monado/resources/input/pico4_controller_profile.json",
                        "kind": "file",
                        "data": blobs["profile"],
                    },
                    {
                        "name": "usr/share/steamvr-monado/resources/input/pico4_vrcompositor_bindings.json",
                        "kind": "file",
                        "data": blobs["bindings"],
                    },
                    {
                        "name": "usr/share/steamvr-monado/resources/input/pico4_vrlink_bindings.json",
                        "kind": "file",
                        "data": blobs["bindings"],
                    },
                    {
                        "name": "usr/share/steamvr-monado/resources/input/pico4_hmd_profile.json",
                        "kind": "file",
                        "data": blobs["hmd_profile"],
                    },
                    {
                        "name": "usr/share/steamvr-monado/resources/input/pico4_hmd_vrcompositor_bindings.json",
                        "kind": "file",
                        "data": blobs["hmd_bindings"],
                    },
                    {
                        "name": "usr/share/licenses/pico4-monado/BSL-1.0.txt",
                        "kind": "file",
                        "data": b"BSL-1.0\n",
                    },
                ],
            )
            p_basalt, sha_basalt = build_arch_pkg(
                pkg_dir / "pico4-basalt-2.0.1-3-aarch64.pkg.tar.zst",
                pkgname="pico4-basalt",
                pkgver="2.0.1-3",
                arch="aarch64",
                licenses=["BSD-3-Clause"],
                entries=[
                    {
                        "name": "usr/lib/libbasalt.so.2.0.1",
                        "kind": "file",
                        "data": make_minimal_elf64(),
                        "mode": 0o755,
                    },
                    {
                        "name": "usr/lib/libbasalt.so",
                        "kind": "symlink",
                        "target": "libbasalt.so.2.0.1",
                    },
                    {
                        "name": "usr/share/pico4-basalt/pico4-vio.json",
                        "kind": "file",
                        "data": b'{"value0":{}}\n',
                    },
                    {
                        "name": "usr/share/licenses/pico4-basalt/LICENSE",
                        "kind": "file",
                        "data": b"BSD-3-Clause\n",
                    },
                ],
            )
            p_session, sha_session = build_arch_pkg(
                pkg_dir / "pico4-session-2026.12.7-1-any.pkg.tar.zst",
                pkgname="pico4-session",
                pkgver="2026.12.7-1",
                arch="any",
                licenses=["Unlicense"],
                entries=[
                    {
                        "name": "usr/libexec/pico4/monado-service",
                        "kind": "file",
                        "data": b'#!/bin/sh\nexec /usr/bin/monado-service "$@"\n',
                        "mode": 0o755,
                    },
                    {
                        "name": "usr/share/pico4/openvrpaths.vrpath",
                        "kind": "file",
                        "data": blobs["openvrpaths"],
                    },
                    {
                        "name": "usr/share/pico4/steamvr.vrsettings",
                        "kind": "file",
                        "data": blobs["vrsettings"],
                    },
                    {
                        "name": "usr/share/pico4/frame-controller-remapping.json",
                        "kind": "file",
                        "data": blobs["remapping"],
                    },
                ],
            )
            p_power, sha_power = build_arch_pkg(
                pkg_dir / "pico4-power-2026.12.4-1-any.pkg.tar.zst",
                pkgname="pico4-power",
                pkgver="2026.12.4-1",
                arch="any",
                licenses=["Unlicense"],
                entries=[
                    {
                        "name": "usr/bin/pico4-fan",
                        "kind": "file",
                        "data": b"#!/usr/bin/python3\n",
                        "mode": 0o755,
                    },
                    {
                        "name": "usr/libexec/pico4/battery-guard",
                        "kind": "file",
                        "data": b"#!/usr/bin/python3\n",
                        "mode": 0o755,
                    },
                    {
                        "name": "usr/libexec/pico4/powerkey",
                        "kind": "file",
                        "data": b"#!/usr/bin/python3\n",
                        "mode": 0o755,
                    },
                    {
                        "name": "usr/libexec/pico4/status-led",
                        "kind": "file",
                        "data": b"#!/usr/bin/python3\n",
                        "mode": 0o755,
                    },
                ],
            )
            p_power_incomplete, sha_power_inc = build_arch_pkg(
                pkg_dir / "pico4-power-incomplete-any.pkg.tar.zst",
                pkgname="pico4-power",
                pkgver="2026.12.4-1",
                arch="any",
                licenses=["Unlicense"],
                entries=[
                    {
                        "name": "usr/libexec/pico4/status-led",
                        "kind": "file",
                        "data": b"#!/usr/bin/python3\n",
                        "mode": 0o755,
                    },
                ],
            )

            sels_full = [
                PackageSelection(
                    pkgname="pico4-monado",
                    filename=p_monado.name,
                    sha256=sha_monado,
                    repo_layer="overpressure-phoenix",
                    arch="aarch64",
                    upstream_license="BSL-1.0",
                    subsystem="xr",
                    purpose="Monado",
                    allow_exact=(
                        "etc/openxr/1/active_runtime.json",
                        "usr/share/openxr/1/openxr_monado.json",
                        "usr/bin/monado-service",
                        "usr/lib/libopenxr_monado.so",
                        "usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so",
                        "usr/share/steamvr-monado/driver.vrdrivermanifest",
                        "usr/share/licenses/pico4-monado/BSL-1.0.txt",
                    ),
                    allow_prefixes=("usr/share/steamvr-monado/resources/",),
                    required_paths=("usr/bin/monado-service",),
                ),
                PackageSelection(
                    pkgname="pico4-basalt",
                    filename=p_basalt.name,
                    sha256=sha_basalt,
                    repo_layer="overpressure-phoenix",
                    arch="aarch64",
                    upstream_license="BSD-3-Clause",
                    subsystem="xr",
                    purpose="Basalt",
                    allow_exact=(
                        "usr/lib/libbasalt.so",
                        "usr/lib/libbasalt.so.2.0.1",
                        "usr/share/pico4-basalt/pico4-vio.json",
                        "usr/share/licenses/pico4-basalt/LICENSE",
                    ),
                    required_paths=("usr/lib/libbasalt.so",),
                ),
                PackageSelection(
                    pkgname="pico4-session",
                    filename=p_session.name,
                    sha256=sha_session,
                    repo_layer="overpressure-phoenix",
                    arch="any",
                    upstream_license="Unlicense",
                    subsystem="session-config",
                    purpose="Session",
                    allow_exact=(
                        "usr/libexec/pico4/monado-service",
                        "usr/share/pico4/openvrpaths.vrpath",
                        "usr/share/pico4/steamvr.vrsettings",
                        "usr/share/pico4/frame-controller-remapping.json",
                    ),
                    required_paths=("usr/libexec/pico4/monado-service",),
                ),
                PackageSelection(
                    pkgname="pico4-power",
                    filename=p_power.name,
                    sha256=sha_power,
                    repo_layer="overpressure-phoenix",
                    arch="any",
                    upstream_license="Unlicense",
                    subsystem="power",
                    purpose="Power",
                    allow_exact=(
                        "usr/bin/pico4-fan",
                        "usr/libexec/pico4/battery-guard",
                        "usr/libexec/pico4/powerkey",
                        "usr/libexec/pico4/status-led",
                    ),
                    required_paths=(
                        "usr/bin/pico4-fan",
                        "usr/libexec/pico4/battery-guard",
                    ),
                ),
            ]

            # 1. Opt-in without pico4-basalt or without pico4-power must fail closed
            with self.assertRaises(StageError):
                stage_pico4_target(
                    pkg_dir,
                    root / "out-missing-basalt",
                    selections_override=[sels_full[0], sels_full[2], sels_full[3]],
                    include_standalone_session=True,
                )
            with self.assertRaises(StageError):
                stage_pico4_target(
                    pkg_dir,
                    root / "out-missing-power",
                    selections_override=[sels_full[0], sels_full[1], sels_full[2]],
                    include_standalone_session=True,
                )

            # Opt-in with pico4-power missing pico4-fan/battery-guard must also fail closed
            sel_power_inc = PackageSelection(
                pkgname="pico4-power",
                filename=p_power_incomplete.name,
                sha256=sha_power_inc,
                repo_layer="overpressure-phoenix",
                arch="any",
                upstream_license="Unlicense",
                subsystem="power",
                purpose="Incomplete Power",
                allow_exact=("usr/libexec/pico4/status-led",),
                required_paths=("usr/libexec/pico4/status-led",),
            )
            with self.assertRaises(StageError):
                stage_pico4_target(
                    pkg_dir,
                    root / "out-incomplete-power",
                    selections_override=[
                        sels_full[0],
                        sels_full[1],
                        sels_full[2],
                        sel_power_inc,
                    ],
                    include_standalone_session=True,
                )

            # 2. Default stage omits standalone session files
            out_def = root / "stage-default"
            man_def = stage_pico4_target(
                pkg_dir, out_def, selections_override=sels_full
            )
            self.assertFalse(man_def["include_standalone_session"])
            self.assertFalse((out_def / "overlay" / STANDALONE_HELPER_REL).exists())
            self.assertFalse((out_def / "overlay" / STANDALONE_UNIT_REL).exists())

            # 3. Opt-in stage adds both MIT files + power helpers, verifies cleanly, and assembles via frico_system
            out_opt = root / "stage-optin"
            man_opt = stage_pico4_target(
                pkg_dir,
                out_opt,
                selections_override=sels_full,
                include_standalone_session=True,
            )
            self.assertTrue(man_opt["include_standalone_session"])
            self.assertTrue((out_opt / "overlay" / STANDALONE_HELPER_REL).is_file())
            self.assertTrue((out_opt / "overlay" / STANDALONE_UNIT_REL).is_file())
            self.assertTrue((out_opt / "overlay/usr/bin/pico4-fan").is_file())
            self.assertTrue(
                (out_opt / "overlay/usr/libexec/pico4/battery-guard").is_file()
            )
            self.assertEqual(
                stat.S_IMODE(
                    (out_opt / "overlay" / STANDALONE_HELPER_REL).stat().st_mode
                ),
                0o755,
            )
            self.assertEqual(
                stat.S_IMODE(
                    (out_opt / "overlay" / STANDALONE_UNIT_REL).stat().st_mode
                ),
                0o644,
            )

            ver = verify_staged_target(out_opt, validate_xr=True)
            self.assertTrue(ver["verified"], ver["errors"])
            self.assertTrue(ver["include_standalone_session"])
            self.assertTrue(ver["xr_contract_validation"]["passed"])

            repo_root = Path(__file__).resolve().parents[2]
            sys_src = str(repo_root / "system" / "src")
            if sys_src not in sys.path:
                sys.path.insert(0, sys_src)
            from frico_system.assembler import (
                AssemblyConfig,
                DirectoryLayerSpec,
                assemble_ext4,
            )

            base_dir = root / "base"
            (base_dir / "etc").mkdir(parents=True)
            (base_dir / "etc/os-release").write_text("ID=steamos\n", encoding="utf-8")
            ext4_path = root / "optin.ext4"
            asm = assemble_ext4(
                AssemblyConfig(
                    name="frico-optin-standalone-handoff",
                    layout="usr-merge",
                    require_aarch64_elf=True,
                    base_dir=DirectoryLayerSpec(path=base_dir, layer_kind="base_dir"),
                    overlays=[
                        DirectoryLayerSpec(
                            path=out_opt / "overlay", layer_kind="overlay"
                        )
                    ],
                ),
                ext4_path,
                work_dir=root / "work",
                verify=True,
                check_all_bytes=True,
            )
            self.assertTrue(asm["verification"]["verified"])
            self.assertTrue(asm["verification"]["e2fsck_clean"])
            paths = {e["path"] for e in asm["entries"]}
            self.assertIn("/" + STANDALONE_HELPER_REL, paths)
            self.assertIn("/" + STANDALONE_UNIT_REL, paths)
            self.assertIn("/usr/bin/pico4-fan", paths)
            self.assertIn("/usr/libexec/pico4/battery-guard", paths)
