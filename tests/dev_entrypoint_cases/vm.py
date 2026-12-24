# SPDX-License-Identifier: MIT
"""Vm developer entry-point cases."""

from __future__ import annotations

from collections.abc import Callable
import contextlib
from importlib import import_module
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
from typing import NoReturn, cast
import unittest
from unittest import mock

from .fixtures import REPO_ROOT, _sha256_bytes, _write_fake_repo, frico_dev


class VmCases(unittest.TestCase):
    def test_steamframe_cli_no_xr_passes_ext4_and_default_timeout_to_vm(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            _write_fake_repo(
                repo,
                base_url="https://github.com/example",
                kernel_bytes=b"k" * 16,
                pkg_bytes=b"p" * 16,
                xr_bytes=b"x" * 16,
                sys_bytes=b"s" * 16,
            )
            inputs = root / "inputs"
            inputs.mkdir()
            for filename in (
                "phoenix-7.2-15-Image.gz",
                "filesystem-test.pkg.tar.zst",
                "systemd-test.pkg.tar.zst",
                "pico4-base-test.pkg.tar.zst",
                "pico4-monado-test.pkg.tar.zst",
                "SHA256SUMS",
            ):
                (inputs / filename).touch()

            runner = mock.Mock(return_value=subprocess.CompletedProcess([], 7))
            run_vm_boot = frico_dev.run_vm_boot

            def run_with_fixture(**kwargs: object) -> int:
                result = run_vm_boot(repo_root=repo, runner=runner, **kwargs)
                assert isinstance(result, int)
                return result

            args = [
                "vm-boot",
                "--inputs-dir",
                str(inputs),
                "--steamframe",
                "--format",
                "json",
            ]
            with mock.patch.object(
                frico_dev, "run_vm_boot", side_effect=run_with_fixture
            ):
                with contextlib.redirect_stdout(io.StringIO()) as out:
                    self.assertEqual(frico_dev.main(args), 2)
                error = json.loads(out.getvalue())
                self.assertEqual(
                    error["missing_inputs"],
                    [
                        "openxr-test.pkg.tar.zst",
                        "vulkan-icd-loader-test.pkg.tar.zst",
                    ],
                )
                runner.assert_not_called()
                self.assertEqual(frico_dev.main([*args, "--no-xr"]), 7)

            runner.assert_called_once()
            cmd = runner.call_args.args[0]
            self.assertEqual(cmd[:4], [sys.executable, "-m", "frico_vm", "run"])
            for flag, value in (
                ("--root-mode", "ext4"),
                ("--kernel-profile", "phoenix-7.2-15"),
                ("--timeout", "60.0"),
            ):
                self.assertEqual(cmd[cmd.index(flag) + 1], value)
            self.assertIn("--steamframe", cmd)
            for flag in (
                "--enable-xr",
                "--xr-probe-bin",
                "--xr-mock-runtime",
                "--allow-unpinned-kernel",
            ):
                self.assertNotIn(flag, cmd)

    def test_steamframe_boot_rejects_non_pinned_kernel_options_before_running(
        self,
    ) -> None:
        runner = mock.Mock()
        for options, message in (
            ({"kernel_profile": "default"}, "requires --kernel-profile phoenix-7.2-15"),
            ({"allow_unpinned_kernel": True}, "--allow-unpinned-kernel is not allowed"),
            ({"timeout": float("nan")}, "--timeout must be a finite number"),
        ):
            with (
                self.subTest(options=options),
                self.assertRaisesRegex(frico_dev.DevToolError, message),
            ):
                frico_dev.run_vm_boot(
                    inputs_dir=REPO_ROOT, steamframe=True, runner=runner, **options
                )
        runner.assert_not_called()

    def test_vm_boot_builds_xr_in_scratch_wires_phoenix_and_cleans_up(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_repo = root / "repo"
            _write_fake_repo(
                fake_repo,
                base_url="https://github.com/example",
                kernel_bytes=b"k" * 16,
                pkg_bytes=b"p" * 16,
                xr_bytes=b"x" * 16,
                sys_bytes=b"s" * 16,
            )
            inputs_dir = root / "inputs"
            inputs_dir.mkdir()
            (inputs_dir / "phoenix-7.2-15-Image.gz").write_bytes(b"k" * 16)
            (inputs_dir / "filesystem-test.pkg.tar.zst").write_bytes(b"p" * 16)
            (inputs_dir / "openxr-test.pkg.tar.zst").write_bytes(b"x" * 16)

            oxr_headers = root / "oxr-inc"
            oxr_headers.mkdir()
            (oxr_headers / "openxr.h").write_text(
                "/* mock header */\n", encoding="utf-8"
            )

            scratch_parent = root / "scratch-parent"
            calls: list[tuple[list[str], dict[str, str], str | None]] = []
            observed_scratch_dirs: list[Path] = []

            def fake_runner(
                cmd: list[str],
                *,
                env: dict[str, str] | None = None,
                cwd: str | None = None,
                **_kwargs: object,
            ) -> subprocess.CompletedProcess[str]:
                calls.append((list(cmd), dict(env or {}), cwd))
                if cmd[0] == "/fake/make":
                    out_arg = next(a for a in cmd if a.startswith("OUT_DIR="))
                    out_dir = Path(out_arg.split("=", 1)[1])
                    observed_scratch_dirs.append(out_dir.parent)
                    (out_dir / "frico-xr-probe-aarch64").write_bytes(b"probe")
                    (out_dir / "oxr_inc").mkdir(parents=True, exist_ok=True)
                    os.symlink(oxr_headers, out_dir / "oxr_inc" / "openxr")
                elif cmd[0] == "/fake/zig":
                    out_idx = cmd.index("-o") + 1
                    Path(cmd[out_idx]).write_bytes(b"mock")
                return subprocess.CompletedProcess(cmd, 0, "", "")

            rc = frico_dev.run_vm_boot(
                inputs_dir=inputs_dir,
                repo_root=fake_repo,
                kernel_profile="phoenix-7.2-15",
                enable_xr=True,
                verify_only=False,
                workdir=scratch_parent,
                openxr_include_dir=str(oxr_headers),
                zig_bin="/fake/zig",
                make_bin="/fake/make",
                runner=fake_runner,
            )
            self.assertEqual(rc, 0)
            self.assertEqual(len(calls), 3)

            # 1. make -C xr linux-arm64 with all build outputs and Zig caches in scratch
            make_cmd, make_env, _ = calls[0]
            self.assertEqual(
                make_cmd[:4],
                ["/fake/make", "-C", str((fake_repo / "xr").resolve()), "linux-arm64"],
            )
            self.assertTrue(
                Path(make_env["ZIG_LOCAL_CACHE_DIR"]).is_relative_to(scratch_parent)
            )
            self.assertTrue(
                Path(make_env["ZIG_GLOBAL_CACHE_DIR"]).is_relative_to(scratch_parent)
            )
            cargo_dir = observed_scratch_dirs[0] / "xr-out" / "cargo"
            self.assertIn(f"RUST_OUT={cargo_dir}", make_cmd)
            self.assertEqual(make_env["CARGO_BUILD_BUILD_DIR"], str(cargo_dir))
            self.assertEqual(make_env["TMPDIR"], str(observed_scratch_dirs[0]))
            self.assertEqual(make_env["CARGO_NET_OFFLINE"], "true")
            self.assertEqual(make_env["RUSTUP_AUTO_INSTALL"], "0")

            # 2. zig cc mock runtime into scratch
            zig_cmd, zig_env, _ = calls[1]
            self.assertEqual(zig_cmd[:3], ["/fake/zig", "cc", "-target"])
            self.assertIn(
                str((fake_repo / "xr" / "tests" / "mock_openxr_runtime.c").resolve()),
                zig_cmd,
            )
            self.assertEqual(
                zig_env["ZIG_LOCAL_CACHE_DIR"], make_env["ZIG_LOCAL_CACHE_DIR"]
            )

            # 3. frico_vm run with isolated PYTHONPATH=vm, phoenix-7.2-15, and --enable-xr
            vm_cmd, vm_env, vm_cwd = calls[2]
            self.assertEqual(vm_cmd[1:4], ["-m", "frico_vm", "run"])
            self.assertIn("phoenix-7.2-15", vm_cmd)
            self.assertIn("--enable-xr", vm_cmd)
            self.assertIn("--xr-probe-bin", vm_cmd)
            self.assertIn("--xr-mock-runtime", vm_cmd)
            self.assertEqual(vm_env["PYTHONPATH"], str((fake_repo / "vm").resolve()))
            self.assertEqual(vm_env["PYTHONDONTWRITEBYTECODE"], "1")
            self.assertEqual(vm_cwd, str(fake_repo))
            self.assertEqual(vm_cmd[vm_cmd.index("--timeout") + 1], "30.0")

            # Scratch directory removed on exit, zero files written in xr/
            self.assertEqual(len(observed_scratch_dirs), 1)
            self.assertFalse(observed_scratch_dirs[0].exists())
            self.assertEqual(list((fake_repo / "xr").glob("build*")), [])

    def test_vm_boot_fails_closed_on_missing_xr_build_prerequisites(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            _write_fake_repo(
                repo,
                base_url="https://github.com/example",
                kernel_bytes=b"k" * 16,
                pkg_bytes=b"p" * 16,
                xr_bytes=b"x" * 16,
                sys_bytes=b"s" * 16,
            )
            inputs = root / "inputs"
            inputs.mkdir()
            for name in (
                "phoenix-7.2-15-Image.gz",
                "filesystem-test.pkg.tar.zst",
                "openxr-test.pkg.tar.zst",
            ):
                (inputs / name).touch()
            headers = root / "headers"
            headers.mkdir()
            (headers / "openxr.h").touch()
            runner = mock.Mock()
            scratch = root / "scratch"
            for tool in ("zig", "make"):
                present = {
                    name: f"/fake/{name}" for name in ("zig", "make") if name != tool
                }
                with (
                    self.subTest(tool=tool),
                    mock.patch("shutil.which", side_effect=present.get),
                    self.assertRaisesRegex(frico_dev.DevToolError, f"Missing `{tool}`"),
                ):
                    frico_dev.run_vm_boot(
                        inputs_dir=inputs,
                        repo_root=repo,
                        workdir=scratch,
                        runner=runner,
                    )
                runner.assert_not_called()
                self.assertEqual(list(scratch.iterdir()), [])

            runner.return_value = subprocess.CompletedProcess(
                [], 2, "", "error: cannot find libclang for bindgen"
            )
            with self.assertRaisesRegex(
                frico_dev.DevToolError, r"ARM64 probe \(rc=2\).*libclang"
            ):
                frico_dev.run_vm_boot(
                    inputs_dir=inputs,
                    repo_root=repo,
                    workdir=scratch,
                    runner=runner,
                    openxr_include_dir=str(headers),
                    zig_bin="/fake/zig",
                    make_bin="/fake/make",
                )
            runner.assert_called_once()
            self.assertEqual(list(scratch.iterdir()), [])

    def test_vm_boot_missing_inputs_fails_offline_without_running_tools(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            empty_inputs = Path(td) / "empty"
            empty_inputs.mkdir()
            called = False

            def fail_if_called(*_args: object, **_kwargs: object) -> NoReturn:
                nonlocal called
                called = True
                raise AssertionError(
                    "Should not invoke subprocesses when inputs are missing"
                )

            with self.assertRaisesRegex(
                frico_dev.DevToolError, "Missing pinned offline input"
            ):
                frico_dev.run_vm_boot(
                    inputs_dir=empty_inputs,
                    repo_root=REPO_ROOT,
                    runner=fail_if_called,
                )
            self.assertFalse(called)

    def test_openxr_header_fallback_extracts_from_verified_zst_pkg(self) -> None:
        try:
            zstd = import_module("compression.zstd")
        except ImportError:
            self.skipTest("Python compression.zstd unavailable in this interpreter")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tar_buf = io.BytesIO()
            with tarfile.open(fileobj=tar_buf, mode="w") as tf:
                hdr = b"#define XR_TEST 1\n"
                info = tarfile.TarInfo("usr/include/openxr/openxr.h")
                info.size = len(hdr)
                tf.addfile(info, io.BytesIO(hdr))
            pkg_path = root / "openxr.pkg.tar.zst"
            compress = cast("Callable[[bytes], bytes]", zstd.compress)
            compressed = compress(tar_buf.getvalue())
            pkg_path.write_bytes(compressed)

            out_dir = root / "extracted" / "openxr"
            resolved = frico_dev._extract_openxr_headers_from_pkg(
                pkg_path,
                expected_size=len(compressed),
                expected_sha256=_sha256_bytes(compressed),
                out_openxr_dir=out_dir,
            )
            self.assertEqual(resolved, out_dir)
            self.assertEqual(
                (out_dir / "openxr.h").read_text(encoding="utf-8"),
                "#define XR_TEST 1\n",
            )

            with self.assertRaisesRegex(
                frico_dev.DevToolError, "pinned verification failed"
            ):
                frico_dev._extract_openxr_headers_from_pkg(
                    pkg_path,
                    expected_size=len(compressed),
                    expected_sha256="0" * 64,
                    out_openxr_dir=root / "bad" / "openxr",
                )
