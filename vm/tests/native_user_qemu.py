# SPDX-License-Identifier: MIT
"""Opt-in stock user manager proof on the installed native ARM64 image."""

from __future__ import annotations

import argparse
from pathlib import Path

from frico_vm.native_boot import run_native_filesystem_boot_check


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("bundle", "inputs-dir", "work-dir"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    report = run_native_filesystem_boot_check(
        args.bundle,
        args.inputs_dir,
        workdir=args.work_dir,
        ephemeral_overlay=True,
        vendor_default=True,
        stock_user=True,
        memory_mb=768,
        timeout_sec=120,
    )
    witness = (report.system_services_report or {}).get("stock_user")
    if (
        not report.overall_passed
        or not report.checks.get("stock_user_manager")
        or not witness
    ):
        raise RuntimeError("; ".join(report.failures) or "Missing stock user evidence")
    print(f"Read-only QEMU: {report.ext4_sha256_before}, {report.elapsed_seconds:.2f}s")
    print(witness)


if __name__ == "__main__":
    main()
