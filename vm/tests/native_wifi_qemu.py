# SPDX-License-Identifier: MIT
"""Boot the isolated stock Wi-Fi variant, with no NIC or radio."""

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
        stock_wifi=True,
        memory_mb=768,
        timeout_sec=120,
    )
    evidence = (report.system_services_report or {}).get("stock_wifi")
    if not report.overall_passed or not report.checks.get("stock_wifi") or not evidence:
        for line in report.console_output.splitlines():
            if line.startswith(("FRICO_NATIVE_WIFI_ERROR=", "wifi diagnostic ")):
                print(line[:220])
        raise RuntimeError("; ".join(report.failures) or "Missing stock Wi-Fi evidence")
    print(report.ext4_sha256_before, evidence)


if __name__ == "__main__":
    main()
