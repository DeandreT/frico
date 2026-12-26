# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Fixed unprivileged lifecycle proof for the reviewed FOSS native ext4."""

from __future__ import annotations

from importlib import import_module
import json
from pathlib import Path
import stat
from tempfile import TemporaryDirectory

from ._native_boot_console import _import_frico_xr_driver_smoke
from ._native_boot_contract import NativeBootError
from .initramfs import CpioEntry

# Independent of any bundle-supplied manifest. Change only after reproducing
# and reviewing the entire FOSS image, including all loader inputs.
_IMAGE = "6c6c56b704c9b12460bf922d8fc8c3cd8bc47b75afc506246b0a1f49d85f4f5f"
_SERVICE = """[Unit]
Description=Read-only PICO OpenVR lifecycle check
After=basic.target systemd-logind.service
Before=frico-native-probe.service frico-native-report.service

[Service]
Type=oneshot
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_SYS_CHROOT
BindReadOnlyPaths=/usr:/run/frico-native-check/view/usr /etc:/run/frico-native-check/view/etc
TimeoutStartSec=55
StandardOutput=tty
StandardError=tty
TTYPath=/dev/console
ExecStart=/usr/bin/chroot --userspec=+1000:+1000 --groups= /run/frico-native-check/view /usr/bin/python3 -I -B -S /check.py
"""


def require_production_image(size: int, digest: str) -> None:
    if (size, digest) != (393216000, _IMAGE):
        raise NativeBootError("PICO lifecycle requires the exact reviewed FOSS ext4")


def lifecycle_payload(work: Path, header: Path) -> list[CpioEntry]:
    _import_frico_xr_driver_smoke()
    api = import_module("frico_xr_driver.openvr_lifecycle")
    root = Path(__file__).resolve().parents[2]
    with TemporaryDirectory(dir=work) as directory:
        stage = Path(directory)
        sdk = stage / "sdk"
        sdk.mkdir()
        (sdk / "openvr_driver.h").write_bytes(api._verified_sdk(header))
        probe = stage / "lifecycle"
        api.compile_probe(
            probe,
            openvr_include_dir=sdk,
            work_dir=stage,
            import_vm_helpers=api._import_vm_helpers,
            lifecycle=True,
        )
        files = {
            "lifecycle": probe.read_bytes(),
            "check.py": Path(__file__).with_name("_native_pico_guest.py").read_bytes(),
            "schema.py": (root / "xr/bridge/_frico_steamvr_schema.py").read_bytes(),
        }
    view = "ephemeral-run/frico-native-check/view"
    return [
        CpioEntry(
            "ephemeral-run/systemd/system/frico-pico-lifecycle.service",
            stat.S_IFREG | 0o644,
            _SERVICE.encode(),
        ),
        CpioEntry(view, stat.S_IFDIR | 0o755),
        *(
            CpioEntry(f"{view}/{name}", stat.S_IFREG | 0o644, data)
            for name, data in files.items()
        ),
    ]


def lifecycle_passed(console: str) -> bool:
    _import_frico_xr_driver_smoke()
    driver = import_module("frico_xr_driver.pico_driver")
    prefix = "FRICO_PICO_LIFECYCLE="
    lines = [
        line.removeprefix(prefix)
        for line in console.splitlines()
        if line.startswith(prefix)
    ]
    cases = ("missing-settings", "no-hardware")
    if (
        len(lines) != len(cases)
        or console.splitlines().count("FRICO_PICO_DEPENDENCIES_OK") != 1
    ):
        return False
    for case, line in zip(cases, lines, strict=True):
        try:
            result = json.loads(line)
        except ValueError:
            return False
        if (
            not isinstance(result, dict)
            or result.get("case") != case
            or type(result.get("exit_code")) is not int
            or not isinstance(result.get("probe"), dict)
            or result["probe"].get("cleanup_returned") is not False
            or not driver._passed(result, case, "pico-only")
        ):
            return False
    return True
