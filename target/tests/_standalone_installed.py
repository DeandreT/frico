# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Exercise the installed ELF in a namespace with only synthetic prerequisites."""

from __future__ import annotations

import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import time
from unittest import TestCase

from _standalone_fixture import _build_complete_pico4_sandbox, arm_runner


def _native_stub(directory: Path) -> Path:
    fixture = (
        Path(__file__).resolve().parents[2]
        / "rust/tests/fixtures/standalone_session_stub.rs"
    )
    stub = directory / "native-stub"
    # This is a standalone std-only fixture, not a Cargo package or a production binary.
    build = subprocess.run(
        [
            "rustc",
            "--edition=2024",
            "-Zthreads=4",
            "-Ctarget-feature=+crt-static",
            "-Clink-arg=-fuse-ld=mold",
            str(fixture),
            "-o",
            str(stub),
        ],
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    if build.returncode:
        raise RuntimeError(
            f"Could not build the native Rust test fixture: {build.stderr}"
        )
    return stub


def _namespace(root: Path) -> list[str]:
    (root / "kernel-proc").mkdir()
    (root / "proc/self").symlink_to("/kernel-proc/self")
    (root / "dev/null").touch()
    tty = root / "dev/ttyHS1"
    tty.unlink()
    # stat/access can observe it; a blocking data-open cannot pass.
    os.mkfifo(tty, 0o600)
    command = [
        "bwrap",
        "--unshare-all",
        "--die-with-parent",
        "--clearenv",
        # W_OK must see the fixture's real permissions. The writable root is disposable.
        "--bind",
        str(root),
        "/",
        "--proc",
        "/kernel-proc",
        "--setenv",
        "HOME",
        "/absent-home",
        "--setenv",
        "XDG_RUNTIME_DIR",
        "/run/user/1000",
        "--chdir",
        "/",
    ]
    if platform.machine() in {"x86_64", "amd64"}:
        (root / "harness").mkdir()
        (root / "harness/qemu-aarch64").touch()
        (root / "runtime-libs").mkdir()
        qemu, *qemu_args = arm_runner()
        command.extend(
            [
                "--ro-bind",
                "/usr/lib",
                "/runtime-libs",
                "--tmpfs",
                "/runtime-libs/firmware",
                "--ro-bind",
                qemu,
                "/harness/qemu-aarch64",
                "/runtime-libs/ld-linux-x86-64.so.2",
                "--library-path",
                "/runtime-libs",
                "/harness/qemu-aarch64",
                *qemu_args,
            ]
        )
    elif platform.machine() not in {"aarch64", "arm64"}:
        raise RuntimeError(
            "The installed standalone fixture requires x86-64 or AArch64 Linux."
        )
    return [*command, "/usr/libexec/frico/pico4-monado-standalone"]


def assert_installed_lifecycle(test: TestCase, directory: Path) -> None:
    """Verify the installed ELF refuses namespace placeholders; see standalone_guest.py for the positive lifecycle."""
    root = directory / "installed-root"
    _build_complete_pico4_sandbox(root)
    stub = _native_stub(directory)
    for path in ("usr/bin/systemctl", "usr/libexec/pico4/monado-service"):
        target = root / path
        shutil.copyfile(stub, target)
        target.chmod(0o755)
    command = _namespace(root)
    heartbeat = root / "run/pico4-fan/state.json"

    def run(*args: str) -> subprocess.CompletedProcess[str]:
        state = json.loads(heartbeat.read_text(encoding="utf-8"))
        state["time"] = time.time()
        heartbeat.write_text(json.dumps(state), encoding="utf-8")
        return subprocess.run(
            [*command, *args],
            capture_output=True,
            check=False,
            text=True,
            timeout=20,
        )

    for options, forwarded in (
        (("--check", "--format", "json"), []),
        (
            ("--dry-run", "--format", "json", "--", "--fixture", "forwarded"),
            ["--fixture", "forwarded"],
        ),
    ):
        with test.subTest(options=options):
            result = run(*options)
            test.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            report = json.loads(result.stdout)
            test.assertFalse(report["ready"])
            test.assertEqual(len(report["checks"]), 13)
            failed = {
                check["check"]: check["detail"]
                for check in report["checks"]
                if not check["ok"]
            }
            test.assertEqual(
                set(failed),
                {
                    "gpu_and_panel",
                    "basalt_6dof_hardware",
                    "cooling_fan_protection",
                    "slpi_sensor_dsp",
                },
                failed,
            )
            test.assertIn(
                "/dev/dri/card0 is not a character device", failed["gpu_and_panel"]
            )
            test.assertIn(
                "/dev/spidev0.0 is not a character device",
                failed["basalt_6dof_hardware"],
            )
            test.assertIn(
                "/dev/ttyHS1 is not a character device",
                failed["cooling_fan_protection"],
            )
            test.assertIn(
                "/dev/fastrpc-sdsp is not a character device",
                failed["slpi_sensor_dsp"],
            )
            test.assertEqual(report["forwarded_args"], forwarded)
            test.assertEqual(
                report["exec_wrapper"], "/usr/libexec/pico4/monado-service"
            )
            test.assertFalse(report["proves_runtime_rendering_or_tracking"])
            test.assertFalse(report["proves_physical_thermal_or_battery_safety"])

    refused = run("--", "--fixture", "forwarded")
    test.assertEqual(refused.returncode, 2, refused.stdout + refused.stderr)
    test.assertIn("/dev/dri/card0 is not a character device", refused.stderr)
    test.assertNotIn("Synthetic wrapper", refused.stdout)

    battery = root / "sys/class/power_supply/battery/temp"
    battery.write_text("-502\n", encoding="ascii")
    blocked = run("--", "--fixture", "forwarded")
    test.assertEqual(blocked.returncode, 2, blocked.stdout + blocked.stderr)
    test.assertIn("below the plausible minimum", blocked.stderr)
    test.assertNotIn("Synthetic wrapper", blocked.stdout)

    battery.write_text("315\n", encoding="ascii")
    (root / "proc/device-tree/compatible").unlink()
    non_pico = run("--check", "--format", "json")
    test.assertEqual(non_pico.returncode, 2, non_pico.stdout + non_pico.stderr)
    report = json.loads(non_pico.stdout)
    test.assertFalse(report["ready"])
    test.assertFalse(report["proves_runtime_rendering_or_tracking"])
    test.assertFalse(report["proves_physical_thermal_or_battery_safety"])
    test.assertEqual(report["exec_wrapper"], "/usr/libexec/pico4/monado-service")
    checks = {check["check"]: check for check in report["checks"]}
    test.assertFalse(checks["board_identity"]["ok"])
    for name in ("battery_protection", "cooling_fan_protection"):
        test.assertFalse(checks[name]["ok"])
        test.assertIn("skipped host", checks[name]["detail"])

    invalid = run("--sandbox-root", "/")
    test.assertEqual(invalid.returncode, 2, invalid.stdout + invalid.stderr)
    test.assertIn("unrecognized arguments: --sandbox-root", invalid.stderr)
