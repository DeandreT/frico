# SPDX-License-Identifier: MIT
"""Suite developer entry-point cases."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from .fixtures import REPO_ROOT, TOOL_PATH, RecordingRunner, frico_dev


class SuiteCases(unittest.TestCase):
    def test_python_suite_runner_isolates_pythonpath_without_duplicating_vm(
        self,
    ) -> None:
        fake_runner = RecordingRunner()
        recorded = fake_runner.calls

        old_env = {
            k: os.environ.get(k)
            for k in (
                "PYTHONPATH",
                "FRICO_NETWORK_STAGED_DIR",
                "FRICO_NETWORK_WORK_DIR",
                "FRICO_STAGED_DIR",
            )
        }
        os.environ["PYTHONPATH"] = "/polluted/path"
        os.environ["FRICO_NETWORK_STAGED_DIR"] = "/polluted/live-net"
        os.environ["FRICO_NETWORK_WORK_DIR"] = "/polluted/live-work"
        os.environ["FRICO_STAGED_DIR"] = "/polluted/staged"
        try:
            out = io.StringIO()
            rc = frico_dev.run_python_suites(
                repo_root=REPO_ROOT, runner=fake_runner, stream=out
            )
        finally:
            for k, v in old_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

        self.assertEqual(rc, 0)
        test_dirs = [cmd[-1] for cmd, _env, _cwd in recorded]
        self.assertEqual(
            test_dirs,
            [
                "tests",
                "board/tests",
                "native/tests",
                "steamframe/tests",
                "system/tests",
                "system/base/tests",
                "system/gamescope/tests",
                "system/audio",
                "system/power",
                "system/network",
                "target/tests",
                "vm/tests",
                "xr/driver/tests",
                "xr/session/tests",
                "xr/controllers/tests",
                "bringup/init",
            ],
        )
        self.assertEqual(test_dirs.count("vm/tests"), 1)
        self.assertEqual(
            recorded[test_dirs.index("vm/tests")][1]["PYTHONPATH"],
            os.pathsep.join(str(REPO_ROOT / p) for p in ("vm", "steamframe/src")),
        )
        native_idx = test_dirs.index("native/tests")
        self.assertEqual(
            recorded[native_idx][1]["PYTHONPATH"],
            os.pathsep.join(
                str((REPO_ROOT / path).resolve())
                for path in ("native/src", "native/tests")
            ),
        )
        target_idx = test_dirs.index("target/tests")
        self.assertEqual(
            recorded[target_idx][1]["PYTHONPATH"],
            str((REPO_ROOT / "target" / "src").resolve()),
        )
        base_idx = test_dirs.index("system/base/tests")
        self.assertEqual(
            recorded[base_idx][1]["PYTHONPATH"],
            str((REPO_ROOT / "system" / "base" / "src").resolve()),
        )
        gs_idx = test_dirs.index("system/gamescope/tests")
        self.assertEqual(
            recorded[gs_idx][1]["PYTHONPATH"],
            str((REPO_ROOT / "system" / "gamescope" / "src").resolve()),
        )
        xr_drv_idx = test_dirs.index("xr/driver/tests")
        self.assertEqual(
            recorded[xr_drv_idx][1]["PYTHONPATH"],
            str((REPO_ROOT / "xr" / "driver").resolve()),
        )
        xr_sess_idx = test_dirs.index("xr/session/tests")
        self.assertEqual(
            recorded[xr_sess_idx][1]["PYTHONPATH"],
            str((REPO_ROOT / "xr" / "session").resolve()),
        )
        xr_ctrl_idx = test_dirs.index("xr/controllers/tests")
        self.assertEqual(
            recorded[xr_ctrl_idx][1]["PYTHONPATH"],
            str((REPO_ROOT / "xr" / "controllers").resolve()),
        )
        for sub_dir in ("system/audio", "system/power", "system/network"):
            idx = test_dirs.index(sub_dir)
            self.assertIn("-p", recorded[idx][0])
            self.assertEqual(
                recorded[idx][0][recorded[idx][0].index("-p") + 1], "test_*.py"
            )
        for _cmd, env, cwd in recorded:
            self.assertNotIn("/polluted/path", env["PYTHONPATH"])
            self.assertEqual(env["PYTHONDONTWRITEBYTECODE"], "1")
            for stripped in frico_dev._LIVE_TEST_ENV_VARS_TO_STRIP:
                self.assertNotIn(stripped, env)
            self.assertEqual(cwd, str(REPO_ROOT))

    def test_bringup_opt_in_suites_isolate_paths_and_drop_real_bundles(self) -> None:
        runner = mock.Mock(return_value=subprocess.CompletedProcess([], 0))
        with mock.patch.dict(
            os.environ,
            {
                "PYTHONPATH": "/polluted/path",
                "FRICO_KERNEL_TEST_BUNDLE": "/unused/owner-bundle",
                "FRICO_VIRT_USB_TEST_BUNDLE": "/unused/virt-usb-bundle",
                "FRICO_COMPAT_INPUT_TEST_BUNDLE": "/unused/compat-input-bundle",
            },
        ):
            rc = frico_dev.run_python_suites(
                repo_root=REPO_ROOT,
                selected=["bringup-image", "bringup-kernel", "bringup-firmware"],
                runner=runner,
                stream=io.StringIO(),
            )
        self.assertEqual(rc, 0)
        dirs = ("bringup/image", "bringup/kernel", "bringup/firmware")
        self.assertEqual(runner.call_count, len(dirs))
        for call, suite_dir in zip(runner.call_args_list, dirs):
            self.assertEqual(
                call.args[0],
                [sys.executable, "-m", "unittest", "discover", "-s", suite_dir],
            )
            self.assertEqual(
                call.kwargs["env"]["PYTHONPATH"], str(REPO_ROOT / suite_dir)
            )
            self.assertNotIn("FRICO_KERNEL_TEST_BUNDLE", call.kwargs["env"])
            self.assertNotIn("FRICO_VIRT_USB_TEST_BUNDLE", call.kwargs["env"])
            self.assertNotIn("FRICO_COMPAT_INPUT_TEST_BUNDLE", call.kwargs["env"])

    def test_real_cli_dry_run_and_list_offline(self) -> None:
        res_list = subprocess.run(
            [sys.executable, str(TOOL_PATH), "test", "--list"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res_list.returncode, 0, res_list.stderr)
        lines = {
            line.split(maxsplit=1)[0]: line for line in res_list.stdout.splitlines()
        }
        for name, suffix in (
            ("bringup-init", "bringup/init"),
            ("bringup-image", "bringup/image (opt-in)"),
            ("bringup-kernel", "bringup/kernel (opt-in)"),
            ("bringup-firmware", "bringup/firmware (opt-in)"),
        ):
            self.assertIn(name, lines)
            self.assertTrue(lines[name].endswith(f"-s {suffix}"), lines[name])
        for expected in (
            "system/base/tests",
            "system/gamescope/tests",
            "system/audio",
            "system/power",
            "system/network",
            "target/tests",
            "vm/tests",
            "xr/driver/tests",
            "xr/session/tests",
            "xr/controllers/tests",
        ):
            self.assertIn(expected, res_list.stdout)
        for suite_name, expected_path, expected_tests in (
            ("system-gamescope", "system/gamescope/src", "system/gamescope/tests"),
            ("xr-controllers", "xr/controllers", "xr/controllers/tests"),
        ):
            res_one = subprocess.run(
                [
                    sys.executable,
                    str(TOOL_PATH),
                    "test",
                    "--suite",
                    suite_name,
                    "--list",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_one.returncode, 0, res_one.stderr)
            lines_one = res_one.stdout.strip().splitlines()
            self.assertEqual(len(lines_one), 1)
            self.assertIn(f"PYTHONPATH={expected_path}", lines_one[0])
            self.assertIn(f"-s {expected_tests}", lines_one[0])

        with tempfile.TemporaryDirectory() as td:
            fresh = Path(td) / "dry-dest"
            res_dry = subprocess.run(
                [
                    sys.executable,
                    str(TOOL_PATH),
                    "fetch-inputs",
                    "--dest",
                    str(fresh),
                    "--dry-run",
                    "--format",
                    "json",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_dry.returncode, 0, res_dry.stderr)
            payload = json.loads(res_dry.stdout)
            self.assertEqual(payload["mode"], "dry-run")
            self.assertEqual(payload["file_count"], 10)
            self.assertFalse(fresh.exists())

            fresh_sf = Path(td) / "dry-dest-sf"
            res_sf = subprocess.run(
                [
                    sys.executable,
                    str(TOOL_PATH),
                    "fetch-inputs",
                    "--dest",
                    str(fresh_sf),
                    "--steamframe",
                    "--dry-run",
                    "--format",
                    "json",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_sf.returncode, 0, res_sf.stderr)
            sf_payload = json.loads(res_sf.stdout)
            self.assertEqual(sf_payload["mode"], "dry-run")
            self.assertTrue(sf_payload["include_steamframe"])
            self.assertEqual(sf_payload["file_count"], 39)
            sf_names = [f["filename"] for f in sf_payload["files"]]
            self.assertNotIn("debian-trixie-arm64-linux", sf_names)
            self.assertIn("SHA256SUMS", sf_names)
            self.assertIn("vulkan-icd-loader-1.4.328.1-1-aarch64.pkg.tar.zst", sf_names)
            self.assertFalse(fresh_sf.exists())

            fresh_xr = Path(td) / "dry-dest-xr-runtime"
            res_xr = subprocess.run(
                [
                    sys.executable,
                    str(TOOL_PATH),
                    "fetch-inputs",
                    "--dest",
                    str(fresh_xr),
                    "--steamframe",
                    "--include",
                    "xr-runtime",
                    "--dry-run",
                    "--format",
                    "json",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_xr.returncode, 0, res_xr.stderr)
            xr_payload = json.loads(res_xr.stdout)
            self.assertEqual(xr_payload["mode"], "dry-run")
            self.assertEqual(xr_payload["includes"], ["xr-runtime"])
            self.assertEqual(xr_payload["file_count"], 71)
            xr_names = [item["filename"] for item in xr_payload["files"]]
            self.assertEqual(len(xr_names), 71)
            self.assertEqual(len(set(xr_names)), 71)
            self.assertFalse(fresh_xr.exists())

            fresh_nat = Path(td) / "dry-dest-native"
            res_nat = subprocess.run(
                [
                    sys.executable,
                    str(TOOL_PATH),
                    "fetch-inputs",
                    "--dest",
                    str(fresh_nat),
                    "--native",
                    "--dry-run",
                    "--format",
                    "json",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_nat.returncode, 0, res_nat.stderr)
            nat_payload = json.loads(res_nat.stdout)
            self.assertEqual(nat_payload["file_count"], 17)
            self.assertTrue(nat_payload["include_native"])
            self.assertFalse(nat_payload["include_xr"])
            self.assertFalse(fresh_nat.exists())

            fresh_all = Path(td) / "dry-dest-all"
            res_all = subprocess.run(
                [
                    sys.executable,
                    str(TOOL_PATH),
                    "fetch-inputs",
                    "--dest",
                    str(fresh_all),
                    "--native",
                    "--steamframe",
                    "--include",
                    "xr-driver",
                    "--include",
                    "audio",
                    "--include",
                    "audio-mismatch-fixtures",
                    "--dry-run",
                    "--format",
                    "json",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_all.returncode, 0, res_all.stderr)
            all_payload = json.loads(res_all.stdout)
            self.assertEqual(all_payload["file_count"], 76)
            seg_files = [
                f
                for f in all_payload["files"]
                if f.get("subdir") == frico_dev.AUDIO_MISMATCH_SUBDIR
            ]
            self.assertEqual(len(seg_files), 2)
            self.assertFalse(fresh_all.exists())

            res_bad = subprocess.run(
                [
                    sys.executable,
                    str(TOOL_PATH),
                    "fetch-inputs",
                    "--dest",
                    str(Path(td) / "bad-inc"),
                    "--include",
                    "xr-driver",
                    "--dry-run",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_bad.returncode, 1)
            self.assertIn("requires --steamframe", res_bad.stderr)

            for slug, extra_flags, expected_count in (
                ("dry-turnip", ["--steamframe", "--include", "turnip"], 54),
                (
                    "dry-xr-rt-turnip",
                    ["--steamframe", "--include", "xr-runtime", "--include", "turnip"],
                    77,
                ),
                ("dry-xr-service", ["--steamframe", "--include", "xr-service"], 80),
                (
                    "dry-xr-service-turnip",
                    ["--steamframe", "--include", "xr-service", "--include", "turnip"],
                    83,
                ),
                ("dry-net-delta", ["--network-delta"], 20),
                ("dry-sf-net", ["--steamframe", "--include", "network"], 65),
                ("dry-rt-delta", ["--pico4-runtime-delta"], 25),
                (
                    "dry-sf-nat-rt",
                    ["--steamframe", "--native", "--include", "pico4-runtime"],
                    130,
                ),
                ("dry-sf-gs", ["--steamframe", "--include", "gamescope"], 175),
                (
                    "dry-sf-nat-gs",
                    ["--steamframe", "--native", "--include", "gamescope"],
                    178,
                ),
                (
                    "dry-sf-nat-all",
                    [
                        "--steamframe",
                        "--native",
                        "--include",
                        "xr-service",
                        "--include",
                        "turnip",
                        "--include",
                        "audio",
                        "--include",
                        "network",
                        "--include",
                        "pico4-runtime",
                        "--include",
                        "gamescope",
                    ],
                    185,
                ),
            ):
                fresh_case = Path(td) / slug
                res_case = subprocess.run(
                    [
                        sys.executable,
                        str(TOOL_PATH),
                        "fetch-inputs",
                        "--dest",
                        str(fresh_case),
                        *extra_flags,
                        "--dry-run",
                        "--format",
                        "json",
                    ],
                    cwd=str(REPO_ROOT),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res_case.returncode, 0, res_case.stderr)
                case_payload = json.loads(res_case.stdout)
                self.assertEqual(case_payload["mode"], "dry-run")
                self.assertEqual(case_payload["file_count"], expected_count)
                case_names = [f["filename"] for f in case_payload["files"]]
                self.assertEqual(len(case_names), expected_count)
                self.assertEqual(len(set(case_names)), expected_count)
                self.assertFalse(fresh_case.exists())

            for bad_inc in ("turnip", "gamescope"):
                res_bad_inc = subprocess.run(
                    [
                        sys.executable,
                        str(TOOL_PATH),
                        "fetch-inputs",
                        "--dest",
                        str(Path(td) / f"bad-{bad_inc}"),
                        "--include",
                        bad_inc,
                        "--dry-run",
                    ],
                    cwd=str(REPO_ROOT),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res_bad_inc.returncode, 1)
                self.assertIn("requires --steamframe", res_bad_inc.stderr)
