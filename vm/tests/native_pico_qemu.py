# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Opt-in vendor-default QEMU check of the exact FOSS PICO-only ext4."""

from __future__ import annotations

import argparse
from pathlib import Path

from frico_vm.native_boot import run_native_filesystem_boot_check


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("bundle", "inputs-dir", "work-dir", "openvr-header"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    report = run_native_filesystem_boot_check(
        args.bundle,
        args.inputs_dir,
        workdir=args.work_dir,
        ephemeral_overlay=True,
        vendor_default=True,
        pico_lifecycle_header=args.openvr_header,
        memory_mb=768,
        timeout_sec=120,
    )
    if not report.overall_passed or not report.checks.get("pico_only_lifecycle"):
        raise RuntimeError("; ".join(report.failures))
    print(f"Read-only QEMU: {report.ext4_sha256_before}, {report.elapsed_seconds:.2f}s")
    print("UID/GID 1000: missing settings 105, no hardware 108, no devices, unloaded")
    print("Basalt, GTK2, IBus, OpenVR path and controller files verified")


if __name__ == "__main__":
    main()
