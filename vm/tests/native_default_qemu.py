# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Opt-in ARM64 test of the FOSS native root's conventional init and default target.

Run with PYTHONPATH=vm:native/src:system/base/src, the paired FRICO_RS_BIN
and FRICO_DSP_RUNTIME_BIN, and --inputs-dir pointing to the pinned flat
Steam Frame/native/pico4-runtime archive set. No supplied root or VM image.
"""

from __future__ import annotations

import argparse
from pathlib import Path
from tempfile import TemporaryDirectory

from frico_native import build_native_bundle
from frico_system_base import build_clean_base, verify_clean_base
from frico_vm.native_boot import run_native_filesystem_boot_check


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs-dir", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    args = parser.parse_args()
    inputs = args.inputs_dir
    with TemporaryDirectory(dir=args.work_dir, prefix="native-default-") as tmp:
        work = Path(tmp).resolve()
        base = work / "base-stage"
        bundle = work / "native"
        build_clean_base(inputs, base, profile="pico4-runtime")
        verified = verify_clean_base(base)
        if not verified["verified"]:
            raise RuntimeError("FOSS base verification failed")
        build_native_bundle(
            kernel_dir=inputs,
            pkg_dir=inputs,
            sha256sums_path=inputs / "SHA256SUMS",
            base_dir=base / "base",
            out_dir=bundle,
            assemble_rootfs=True,
        )
        report = run_native_filesystem_boot_check(
            bundle,
            inputs,
            workdir=work,
            ephemeral_overlay=True,
            vendor_default=True,
            memory_mb=768,
            timeout_sec=120,
        )
        if not report.overall_passed:
            raise RuntimeError("; ".join(report.failures))
        print("QEMU only: /sbin/init, vendor default and core services passed")


if __name__ == "__main__":
    main()
