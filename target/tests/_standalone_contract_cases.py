# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Standalone rendering, refusal, staging, and synthetic launch contracts."""

from __future__ import annotations

from collections.abc import Generator
from contextlib import contextmanager
import hashlib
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
from typing import BinaryIO
import unittest
from unittest import mock

from _standalone_fixture import (
    StandaloneFixture,
    _build_complete_pico4_sandbox,
)
from _standalone_installed import assert_installed_lifecycle
from fixtures import build_arch_pkg, make_minimal_elf64, valid_steamvr_contract_blobs
from frico_target.catalog import (
    CURATED_BY_NAME,
    PROFILES,
    PackageSelection,
    resolve_package_selection,
)
from frico_target.dsp_helper_asset import (
    DSP_RUNTIME_HELPER_REL,
    DSP_RUNTIME_INPUT_ENV,
    DspHelperAssetError,
    load_trusted_dsp_runtime_payload,
)
from frico_target.safety import check_path_safety, scan_file_content_safety
from frico_target.stager import StageError, stage_pico4_target
from frico_target.standalone_session import (
    IDENTITY_CLIENT,
    IDENTITY_ENV,
    IDENTITY_REL,
    STANDALONE_HELPER_REL,
    STANDALONE_INPUT_ENV,
    STANDALONE_RUST,
    STANDALONE_UNIT,
    STANDALONE_UNIT_REL,
    StandaloneAssetError,
    load_trusted_standalone_helper,
    render_standalone_user_unit,
    standalone_asset_identity,
    validate_standalone_helper_content,
    validate_standalone_unit_content,
)
from frico_target.verifier import _validate_manifest_schema, verify_staged_target

_PREVIOUS_RELEASE = (
    "854174e50e932d6ab8d77de066925d3fe04b379b483f3d47f13aab5a423256db",
    660808,
)


class StandaloneContractCases(unittest.TestCase):
    def test_new_stage_rejects_previous_identity_and_same_size_tampering(self) -> None:
        from frico_target._imports import import_frico_system

        import_frico_system()
        from frico_system import _file_integrity  # type: ignore[import-not-found]

        previous = standalone_asset_identity(STANDALONE_HELPER_REL, *_PREVIOUS_RELEASE)
        self.assertIsNotNone(previous)
        self.assertNotEqual(previous, STANDALONE_RUST)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            output = root / "stage"

            def refuse(reason: str = "pinned static AArch64 ELF") -> None:
                with self.assertRaisesRegex(StageError, reason):
                    stage_pico4_target(
                        root, output, profile="xr-core", include_standalone_session=True
                    )
                self.assertFalse(output.exists())

            trusted = load_trusted_standalone_helper()
            altered = root / "altered"
            altered.write_bytes(trusted[: _PREVIOUS_RELEASE[1]])
            with mock.patch.dict(os.environ, {STANDALONE_INPUT_ENV: str(altered)}):
                refuse("pinned Rust asset size")

            # Even if the size check passed, never accept a retired receipt.
            with mock.patch.object(
                _file_integrity, "verified_package_snapshot"
            ) as verify:
                snapshot = mock.Mock()
                verify.return_value.__enter__.return_value = (
                    snapshot,
                    _PREVIOUS_RELEASE,
                )
                refuse()
                verify.assert_called_once_with(
                    Path(os.environ[STANDALONE_INPUT_ENV]),
                    STANDALONE_RUST.sha256,
                    max_bytes=STANDALONE_RUST.size,
                    directory=Path(tempfile.gettempdir()),
                )
                snapshot.read.assert_not_called()

            # Exercise the real verifier with a one-byte change to the current ELF.
            altered.write_bytes(trusted[:-1] + bytes([trusted[-1] ^ 1]))
            with mock.patch.dict(os.environ, {STANDALONE_INPUT_ENV: str(altered)}):
                refuse()

    def test_unit_and_helper_pass_static_safety_and_syntax_validation(self) -> None:
        unit_text = render_standalone_user_unit()
        self.assertIn(
            "\nType=notify\nNotifyAccess=main\nTimeoutStartSec=90\n", unit_text
        )
        self.assertIn("\nTimeoutStopSec=10\n", unit_text)
        helper_bytes = load_trusted_standalone_helper()

        self.assertEqual(validate_standalone_unit_content(unit_text), [])
        self.assertEqual(validate_standalone_helper_content(helper_bytes), [])
        self.assertIn("ConditionPathExists=/usr/bin/pico4-fan", unit_text)
        self.assertIn("ConditionPathExists=/usr/libexec/pico4/battery-guard", unit_text)

        # Distributed helper must NOT advertise or accept --sandbox-root, .sandbox-arch, or unit mutation
        self.assertNotIn(b".sandbox-arch", helper_bytes)
        self.assertTrue(
            validate_standalone_helper_content(
                helper_bytes + b'\nflag = "--sandbox-root"\n'
            )
        )
        self.assertTrue(
            validate_standalone_helper_content(
                helper_bytes + b'\ncmd = "systemctl enable foo"\n'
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
        self._assert_stage_loaders_return_the_verified_snapshot()

    def _assert_stage_loaders_return_the_verified_snapshot(self) -> None:
        from frico_target._imports import import_frico_system

        import_frico_system()
        from frico_system import _file_integrity  # type: ignore[import-not-found]

        verify = _file_integrity.verified_package_snapshot
        for variable, load, error_type, refusal in (
            (
                DSP_RUNTIME_INPUT_ENV,
                lambda path: load_trusted_dsp_runtime_payload(path)[0],
                DspHelperAssetError,
                "DSP helper SHA-256 or size does not match the independent Rust pin.",
            ),
            (
                STANDALONE_INPUT_ENV,
                load_trusted_standalone_helper,
                StandaloneAssetError,
                "Standalone helper does not match the pinned static AArch64 ELF.",
            ),
        ):
            with self.subTest(helper=variable), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                trusted = Path(os.environ[variable]).read_bytes()
                altered = trusted[:-1] + bytes((trusted[-1] ^ 1,))
                path = root / "input"
                path.write_bytes(trusted)
                replacement = root / "replacement"
                replacement.write_bytes(altered)

                @contextmanager
                def swap_after_verification(
                    source: Path,
                    expected_sha256: str,
                    *,
                    max_bytes: int,
                    directory: Path,
                    replacement: Path = replacement,
                ) -> Generator[tuple[BinaryIO, tuple[str, int]], None, None]:
                    with verify(
                        source,
                        expected_sha256,
                        max_bytes=max_bytes,
                        directory=directory,
                    ) as snapshot:
                        replacement.replace(source)
                        yield snapshot

                with mock.patch.object(
                    _file_integrity,
                    "verified_package_snapshot",
                    swap_after_verification,
                ):
                    self.assertEqual(load(path), trusted)
                    self.assertEqual(path.read_bytes(), altered)

                with self.assertRaises(error_type) as rejected:
                    load(path)
                self.assertEqual(str(rejected.exception), refusal)

                path.write_bytes(trusted)
                symlink = root / "link"
                symlink.symlink_to(path)
                with self.assertRaisesRegex(error_type, "not a regular file"):
                    load(symlink)
                with (
                    mock.patch.dict(os.environ),
                    mock.patch.object(sys, "prefix", str(root)),
                ):
                    os.environ.pop("FRICO_RS_BIN", None)
                    with self.assertRaises(error_type) as unpaired:
                        load(path)
                    self.assertEqual(str(unpaired.exception), refusal)

    def test_sourceless_pyc_import_and_deterministic_helper_parity(self) -> None:
        """Sourceless .pyc-only packaging must load the byte-identical pinned helper."""
        import frico_target.standalone_session as ss_mod

        self.assertNotIn("inspect", ss_mod.__dict__)
        self.assertNotIn("pprint", ss_mod.__dict__)

        expected_helper = load_trusted_standalone_helper()
        self.assertEqual(validate_standalone_helper_content(expected_helper), [])

        src_pkg = Path(ss_mod.__file__).resolve().parent
        with tempfile.TemporaryDirectory(prefix="frico-sourceless-target-") as td:
            pyc_root = Path(td)
            pkg_dir = pyc_root / "frico_target"
            pkg_dir.mkdir(mode=0o700)
            for mod_name in (
                "__init__.py",
                "_imports.py",
                "catalog.py",
                "standalone_session.py",
            ):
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
                "sys.path.insert(0, sys.argv[3])\n"
                "sys.path.insert(0, sys.argv[1])\n"
                "import frico_target.standalone_session as ss\n"
                "p = Path(ss.__file__)\n"
                "assert p.suffix == '.pyc', f'expected .pyc, got {p}'\n"
                "assert not p.with_suffix('.py').exists(), 'unexpected .py alongside .pyc'\n"
                "raw = ss.load_trusted_standalone_helper(Path(sys.argv[2]))\n"
                "errs = ss.validate_standalone_helper_content(raw)\n"
                "assert errs == [], f'validation errors: {errs}'\n"
                "sys.stdout.buffer.write(raw)\n"
            )
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin"),
                "PYTHONDONTWRITEBYTECODE": "1",
                "LC_ALL": "C",
            }
            if "FRICO_RS_BIN" in os.environ:
                env["FRICO_RS_BIN"] = os.environ["FRICO_RS_BIN"]
            proc = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-c",
                    probe_code,
                    str(pyc_root),
                    os.environ[STANDALONE_INPUT_ENV],
                    str(src_pkg.parents[2] / "system" / "src"),
                ],
                env=env,
                capture_output=True,
                check=False,
                timeout=20,
            )
            self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr!r}")
            self.assertEqual(proc.stdout, expected_helper)

    def test_installed_cli_refuses_sandbox_root_and_checks_real_host_safely(
        self,
    ) -> None:
        """Reject regular DRM placeholders and unsafe telemetry using the installed ELF."""
        with tempfile.TemporaryDirectory(prefix="frico-standalone-cli-") as td:
            assert_installed_lifecycle(self, Path(td))

    def test_local_controlled_stub_exec_lifecycle_independent_of_installed_cli(
        self,
    ) -> None:
        """Test build_exec_spec and wrapper/signal lifecycle strictly on local test stubs (never via CLI)."""
        fixed_now = 1700000100.0
        with tempfile.TemporaryDirectory(prefix="frico-standalone-life-") as td:
            sandbox = Path(td)
            _, base_env = _build_complete_pico4_sandbox(sandbox, now=fixed_now)
            mod = StandaloneFixture()

            bad_rep = mod.run_preflight(
                root=sandbox, env=base_env, machine="x86_64", now=fixed_now
            )
            self.assertIsNone(bad_rep["_fixture_exec"])

            ok_rep = mod.run_preflight(
                root=sandbox,
                env=base_env,
                machine="aarch64",
                now=fixed_now,
                forwarded=["--stub-arg"],
            )
            self.assertTrue(ok_rep["ready"], ok_rep["checks"])
            spec = ok_rep["_fixture_exec"]
            assert spec is not None
            wrapper, exec_argv, exec_env = spec["wrapper"], spec["argv"], spec["env"]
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
            self.assertFalse((out_def / "overlay" / IDENTITY_REL).exists())

            # New opt-in stages require both independent inputs; absence must leave no stage.
            for name in (STANDALONE_INPUT_ENV, DSP_RUNTIME_INPUT_ENV, IDENTITY_ENV):
                with self.subTest(missing_pin=name), mock.patch.dict(os.environ):
                    os.environ.pop(name, None)
                    absent = root / "unavailable-pin"
                    with self.assertRaisesRegex(StageError, name):
                        stage_pico4_target(
                            pkg_dir,
                            absent,
                            selections_override=sels_full,
                            include_standalone_session=True,
                        )
                    self.assertFalse(absent.exists())
            symlinked_helper = root / "linked-helper"
            symlinked_helper.symlink_to(
                Path(os.environ[STANDALONE_INPUT_ENV]).resolve(strict=True)
            )
            with mock.patch.dict(
                os.environ, {STANDALONE_INPUT_ENV: str(symlinked_helper)}
            ):
                absent = root / "symlink-input"
                with self.assertRaisesRegex(StageError, "regular file"):
                    stage_pico4_target(
                        pkg_dir,
                        absent,
                        selections_override=sels_full,
                        include_standalone_session=True,
                    )
                self.assertFalse(absent.exists())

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
            client = out_opt / "overlay" / IDENTITY_REL
            self.assertEqual(stat.S_IMODE(client.stat().st_mode), 0o755)
            self.assertEqual(
                hashlib.sha256(client.read_bytes()).hexdigest(), IDENTITY_CLIENT.sha256
            )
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

            self.assertFalse((out_opt / "overlay" / DSP_RUNTIME_HELPER_REL).exists())
            with mock.patch.dict(
                os.environ, {STANDALONE_INPUT_ENV: "", DSP_RUNTIME_INPUT_ENV: ""}
            ):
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
            self._assert_standalone_registrations(out_opt)

    def _assert_standalone_registrations(self, stage: Path) -> None:
        """Old registrations are known, but SHA-256 and size must match the staged bytes."""
        from frico_target._imports import import_frico_system

        contract, _, _ = import_frico_system()
        path = stage / "manifest.json"
        manifest = json.loads(path.read_bytes())
        records = {row["relative_path"]: row for row in manifest["staged_files"]}
        helper = records[STANDALONE_HELPER_REL]
        unit = records[STANDALONE_UNIT_REL]
        self.assertEqual(
            (helper["sha256"], helper["size_bytes"], helper["elf_arch"]),
            (STANDALONE_RUST.sha256, STANDALONE_RUST.size, "aarch64"),
        )
        self.assertEqual(
            (unit["sha256"], unit["size_bytes"], unit["mode"]),
            (STANDALONE_UNIT.sha256, STANDALONE_UNIT.size, "0644"),
        )
        # Check historical manifests without substituting bytes for the staged files.
        old_unit = {
            **unit,
            "sha256": "94cc6b2065dd5c0bc87d4f061b9afd00476b8f5be6afe497b626b03653947a98",
            "size_bytes": 1319,
        }
        power_only = (
            "683e48fbb666bbc23480ea9eb46f08887b2988587a4d9c963fb0f59f25e4cb16",
            656520,
        )
        for pin in (
            (helper["sha256"], helper["size_bytes"]),
            _PREVIOUS_RELEASE,
            power_only,
        ):
            for selected_unit in (unit, old_unit):
                for client in (True, False):
                    rows = dict(records)
                    rows[STANDALONE_HELPER_REL] = {
                        **helper,
                        "sha256": pin[0],
                        "size_bytes": pin[1],
                    }
                    rows[STANDALONE_UNIT_REL] = selected_unit
                    if not client:
                        del rows[IDENTITY_REL]
                    candidate = dict(
                        manifest,
                        staged_files=list(rows.values()),
                        staged_entry_count=len(rows),
                    )
                    errors = _validate_manifest_schema(
                        candidate, sys_contract=contract
                    )[0]
                    if (pin != power_only) == (selected_unit is unit) == client:
                        self.assertEqual(errors, [])
                    else:
                        self.assertIn("mismatched standalone supervisor", str(errors))

        for digest, size, arch in (
            (*_PREVIOUS_RELEASE, "aarch64"),
            (*power_only, "aarch64"),
            (
                "b1d826ad2d3768b13753e6b2c92ca5e6a746aadf2dbc369bbb9f9dabd5e3db1e",
                607512,
                "aarch64",
            ),
            (
                "7537b67d7257332fd4fb53ef7aa4532532b0c8831f1df963800c3888a7c21c41",
                607512,
                "aarch64",
            ),
            (
                "22da9094f55ed484dfd0779c9b34e79f8c00829469e3432667dadcfc43c62d1e",
                72165,
                None,
            ),
            (
                "c8c3a4fcce0262a15a9e7f3badc0041a75e26d5f1fb299a589144338ad2ed364",
                80183,
                None,
            ),
            (
                "d7d3af50dca78013107510b6f73f3c6b33a7f6b7bc358e92c585ec992f381121",
                80659,
                None,
            ),
            (
                "946a6bd3b74b471745a9bdb5db0abb2a41e5cca3759240568c763d0efbede009",
                560880,
                "aarch64",
            ),
            (
                "f3225e3d60c887feaa8a7636733df3d812b7c95241fef1fe178734bc06b82e20",
                573952,
                "aarch64",
            ),
            (
                "e1275afef59adb5e0dd9ebce7c9934df5fd4eccdca5fb6d6a1a4bd4216f7e196",
                608880,
                "aarch64",
            ),
        ):
            with self.subTest(historical_digest=digest):
                identity = standalone_asset_identity(
                    STANDALONE_HELPER_REL, digest, size
                )
                assert identity is not None
                self.assertEqual(identity.elf_arch, arch)
                helper.update(sha256=digest, size_bytes=size, elf_arch=arch)
                path.write_text(json.dumps(manifest), encoding="utf-8")
                result = verify_staged_target(stage)
                self.assertFalse(result["verified"])
                self.assertTrue(
                    any(
                        f"SHA-256 mismatch at /{STANDALONE_HELPER_REL}" in err
                        for err in result["errors"]
                    )
                )
                self.assertFalse(
                    any(
                        "independently pinned MIT file" in err
                        for err in result["errors"]
                    )
                )

                helper["size_bytes"] = size + 1
                path.write_text(json.dumps(manifest), encoding="utf-8")
                result = verify_staged_target(stage)
                self.assertFalse(result["verified"])
                self.assertTrue(
                    any(
                        "independently pinned MIT file" in err
                        for err in result["errors"]
                    )
                )

        # A coherent caller-supplied manifest cannot bless altered bytes.
        elf = stage / "overlay" / STANDALONE_HELPER_REL
        altered = elf.read_bytes() + b"tamper"
        elf.write_bytes(altered)
        helper.update(
            sha256=hashlib.sha256(altered).hexdigest(),
            size_bytes=len(altered),
            elf_arch="aarch64",
        )
        path.write_text(json.dumps(manifest), encoding="utf-8")
        result = verify_staged_target(stage)
        self.assertFalse(result["verified"])
        self.assertTrue(
            any("independently pinned MIT file" in err for err in result["errors"])
        )
