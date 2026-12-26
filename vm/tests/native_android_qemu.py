# SPDX-License-Identifier: MIT
"""Opt-in whole Android v2 native user session. Requires separate execution approval."""

from __future__ import annotations

import argparse
from pathlib import Path

from frico_vm._native_android import AndroidCapture
from frico_vm.native_boot import (
    NativeBootError,
    NativeBootReport,
    run_native_filesystem_boot_check,
)


def qualify(
    bundle: Path,
    inputs: Path,
    work: Path,
    capture: AndroidCapture,
    *,
    usb_root: bool = False,
) -> NativeBootReport:
    """Keep capture available to the operator even if evidence evaluation raises."""
    report = run_native_filesystem_boot_check(
        bundle,
        inputs,
        workdir=work,
        android=capture,
        usb_root=usb_root,
        stock_user=True,
        vendor_default=True,
        ephemeral_overlay=True,
        memory_mb=768,
        timeout_sec=120,
    )
    if not (
        report.overall_passed
        and report.checks.get("stock_user_manager")
        and (report.system_services_report or {}).get("stock_user")
        and (not usb_root or report.checks.get("usb_root"))
        and capture.layout
    ):
        raise NativeBootError(
            "; ".join(report.failures) or "Missing Android stock user proof"
        )
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("bundle", "inputs-dir", "work-dir"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--usb-root", action="store_true")
    args = parser.parse_args()
    evidence = AndroidCapture()
    result = qualify(
        args.bundle, args.inputs_dir, args.work_dir, evidence, usb_root=args.usb_root
    )
    print(
        "Android v2 USB BOT stock user PASS"
        if args.usb_root
        else "Android v2 native stock user PASS",
        evidence.image_sha256,
        evidence.layout,
        result.ext4_sha256_before,
    )
