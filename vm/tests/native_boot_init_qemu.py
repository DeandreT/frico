# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Opt-in synthetic ARM64 test of the native guest init; no systemd is run."""

from __future__ import annotations

import argparse
from dataclasses import replace
import hashlib
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
from unittest.mock import patch

from frico_vm import _native_boot_bootstrap as bootstrap
from frico_vm._native_boot_init import _build_native_guest_init
from frico_vm.guest_xr import _run_qemu
from frico_vm.initramfs import CpioEntry, encode_cpio_newc
from frico_vm.manifest import load_manifest, sha256_file
from frico_vm.runner import _decompress_gzip_kernel


def _test(kernel_gz: Path, work: Path, qemu: str) -> None:
    manifest = load_manifest()
    pin = manifest.select_kernel("phoenix-7.2-15")
    if kernel_gz.is_symlink() or not kernel_gz.is_file():
        raise RuntimeError("Expected a regular pinned Phoenix gzip")
    if sha256_file(kernel_gz) != (pin.size, pin.sha256):
        raise RuntimeError("Wrong compressed Phoenix kernel identity")
    kernel = work / "Image"
    _decompress_gzip_kernel(kernel_gz, kernel)
    if sha256_file(kernel) != (pin.decompressed_size, pin.decompressed_sha256):
        raise RuntimeError("Wrong decoded Phoenix kernel identity")

    tree = work / "tree"
    (tree / "run").mkdir(parents=True)
    witness = tree / "usr/lib/systemd/systemd"
    witness.parent.mkdir(parents=True)
    # Required executable-shaped path only; there is deliberately no BusyBox
    # in these fixtures. No file in this disk can be executed by the bootstrap.
    witness.write_bytes(
        b"not a systemd binary; synthetic path for mount/staging tests\n"
    )
    witness.chmod(0o755)
    disk = work / "root.ext4"
    subprocess.run(
        [
            "/usr/bin/mke2fs",
            "-q",
            "-F",
            "-t",
            "ext4",
            "-d",
            str(tree),
            str(disk),
            "32M",
        ],
        check=True,
        timeout=15,
    )
    disk.chmod(0o400)
    disk_before = sha256_file(disk)
    init = _build_native_guest_init(work)
    print(f"Static ARM64 init SHA-256: {hashlib.sha256(init).hexdigest()}", flush=True)
    fixture_manifest = replace(manifest, packages=())
    switch = b"FRICO_NATIVE_BOOTSTRAP_SWITCH_ROOT=1"
    overlay_active = b"FRICO_NATIVE_BOOTSTRAP_OVERLAY=1"
    cases = (
        ("no_disk", False, False, "", "no_nvme0n1"),
        ("missing_run_mountpoint", False, True, "run", "mount_run_failed"),
        (
            "missing_probe_service",
            False,
            True,
            "ephemeral-run/systemd/system/frico-native-probe.service",
            "stage_service_failed",
        ),
        (
            "missing_overlay_service",
            True,
            True,
            "ephemeral-run/systemd/system/frico-native-standalone-unpriv.service",
            "stage_service_failed",
        ),
        ("strict_staged", False, True, "", "switch_root_exec_failed"),
        ("overlay_staged", True, True, "", "switch_root_exec_failed"),
        ("missing_vendor_init", True, True, "", "invalid_native_init"),
    )
    for name, overlay, attach_disk, omit, expected in cases:
        initrd = work / f"{name}.gz"
        vendor_default = name == "missing_vendor_init"

        def encode_fixture(
            entries: list[CpioEntry], omit: str = omit, name: str = name
        ) -> bytes:
            if omit and not any(entry.path == omit for entry in entries):
                raise RuntimeError(
                    f"{name}: omission target missing from real packager"
                )
            return encode_cpio_newc([entry for entry in entries if entry.path != omit])

        with (
            patch.object(bootstrap, "_build_native_guest_init", return_value=init),
            patch.object(bootstrap, "encode_cpio_newc", side_effect=encode_fixture),
        ):
            bootstrap.build_native_bootstrap_initramfs(
                fixture_manifest,
                work,
                initrd,
                expected_digest_paths=(),
                ld_list_targets=(),
                has_standalone_session=overlay and not vendor_default,
                ephemeral_overlay=overlay,
                request_logind=vendor_default,
                vendor_default=vendor_default,
            )
        cmd = bootstrap.build_native_boot_qemu_command(
            qemu_bin=qemu,
            kernel_path=kernel,
            initramfs_path=initrd,
            ext4_root_path=disk,
            memory_mb=768,
            vendor_default=vendor_default,
        )
        if not attach_disk:
            del cmd[cmd.index("-blockdev") : cmd.index("-append")]
        cmd[1:1] = [
            "-accel",
            "tcg",
            "-sandbox",
            "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
        ]
        if sha256_file(disk) != disk_before:
            raise RuntimeError(f"{name}: synthetic disk changed before QEMU")
        rc, timed_out, console = _run_qemu(cmd, work, timeout_seconds=40)
        if sha256_file(disk) != disk_before:
            raise RuntimeError(f"{name}: synthetic disk changed in QEMU")
        errors = [
            row
            for row in console.splitlines()
            if row.startswith(b"FRICO_NATIVE_BOOTSTRAP_ERROR=")
        ]
        if (
            rc != 0
            or timed_out
            or errors != [b"FRICO_NATIVE_BOOTSTRAP_ERROR=" + expected.encode("ascii")]
            or (switch in console) != (expected == "switch_root_exec_failed")
            or (overlay_active in console) != overlay
            or b"reboot: Power down" not in console
        ):
            raise RuntimeError(
                f"{name}: unexpected guest result\n{console[-3500:].decode(errors='replace')}"
            )
        print(
            f"{name}: {expected}, clean refusal, identical synthetic disk", flush=True
        )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    args = parser.parse_args()
    work = args.work_dir.resolve(strict=True)
    repo = Path(__file__).resolve().parents[2]
    details = work.stat()
    if (
        not work.is_dir()
        or details.st_uid != os.getuid()
        or stat.S_IMODE(details.st_mode) != 0o700
        or work.is_relative_to(repo)
    ):
        parser.error("--work-dir must be a private 0700 directory outside the checkout")
    qemu = shutil.which("qemu-system-aarch64")
    if qemu is None:
        parser.error("qemu-system-aarch64 is required")
    with tempfile.TemporaryDirectory(
        prefix="native-init-fixture-", dir=work
    ) as temporary:
        _test(args.kernel, Path(temporary), qemu)


if __name__ == "__main__":
    main()
