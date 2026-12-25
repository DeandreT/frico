# SPDX-License-Identifier: MIT
"""Isolated headless ARM64 QEMU lifecycle and guest boot verdicts."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import ExitStack
import gzip
import os
from pathlib import Path
import re
import secrets
import select
import shutil
import signal
import subprocess
import tempfile
import time
from types import ModuleType
from typing import Any

from ._runner_console import (
    ANSI_ESCAPE_RE,
    MAX_MONADO_STDERR_CHARS,
    POWEROFF_PATTERN,
    ParsedConsole,
    _try_parse_json_object,  # noqa: F401 - Compatibility import.
    parse_guest_console,
)
from ._runner_qemu import (
    ALLOWED_CPUS,
    ALLOWED_PROBE_MODES,
    EXT4_SUPERBLOCK_MAGIC,
    EXT4_SUPERBLOCK_MAGIC_OFFSET,
    INIT_PATH_PATTERN,
    MAX_EXT4_IMAGE_BYTES,
    SYSTEMD_UNIT_PATTERN,
    RunnerError,
    build_qemu_command,
    validate_ext4_image_file,
)
from ._runner_report import BootProbeReport
from ._runner_xr_evidence import (
    _evaluate_xr_console,
    evaluate_driver_smoke,
    evaluate_real_monado_client_abi,
)
from .ext4_root import (
    JOINT_TARGET_KEY_CHECKS,
    STEAMFRAME_INIT_PATH,
    STEAMFRAME_SMOKE_TARGET,
    _import_frico_steamframe,
    _import_frico_xr_driver_smoke,
    _import_frico_xr_monado_diag,
)
from .manifest import (
    MAX_DECOMPRESSED_KERNEL_BYTES,
    ManifestError,
    RuntimeManifest,
    _kernel_snapshot,
    _KernelPinError,
    sha256_file,
    verify_kernel_file,
)

__all__ = [
    "ALLOWED_CPUS",
    "ALLOWED_INITRAMFS_PROVENANCES",
    "ALLOWED_PROBE_MODES",
    "ANSI_ESCAPE_RE",
    "EXT4_SUPERBLOCK_MAGIC",
    "EXT4_SUPERBLOCK_MAGIC_OFFSET",
    "HEX32_RE",
    "INIT_PATH_PATTERN",
    "MAX_CONSOLE_BYTES",
    "MAX_EXT4_IMAGE_BYTES",
    "MAX_MONADO_STDERR_CHARS",
    "NONCE_PATTERN",
    "POWEROFF_PATTERN",
    "SYSTEMD_UNIT_PATTERN",
    "BootProbeReport",
    "ParsedConsole",
    "RunnerError",
    "build_qemu_command",
    "evaluate_guest_console",
    "evaluate_steamframe_joint_console",
    "parse_guest_console",
    "run_qemu_boot_probe",
    "validate_ext4_image_file",
]


ALLOWED_INITRAMFS_PROVENANCES = (
    "caller_provided",
    "verified_manifest_build",
    "frico_system_ext4_run",
    "frico_system_ext4_steamframe_joint",
)
MAX_CONSOLE_BYTES = 1024 * 1024
NONCE_PATTERN = re.compile(r"^[A-Za-z0-9_-]{4,64}$")
HEX32_RE = re.compile(r"^[0-9a-f]{32}$")


def evaluate_guest_console(
    manifest: RuntimeManifest,
    parsed: ParsedConsole,
    *,
    nonce: str,
    handshake_sent: bool,
    qemu_exit_code: int | None,
    timed_out: bool,
    kernel_profile: str | None = None,
    check_kernel_prefix: bool = True,
    expect_xr: bool = False,
    expect_ext4_root: bool = False,
    ext4_sha256_before: str | None = None,
    ext4_sha256_after: str | None = None,
    expected_xr_fixture_digests: dict[str, str] | None = None,
) -> tuple[
    dict[str, bool], tuple[str, ...], dict[str, Any] | None, dict[str, Any] | None
]:
    """Evaluate boot, identity, Holo Core binary, handshake, ext4 root, XR, failure, and shutdown checks."""
    facts = manifest.expected_guest_facts
    kernel_spec = manifest.select_kernel(kernel_profile)
    fields = parsed.fields
    checks: dict[str, bool] = {}
    failures: list[str] = []
    xr_pos_report: dict[str, Any] | None = None
    xr_neg_report: dict[str, Any] | None = None

    def record(name: str, ok: bool, detail: str) -> None:
        checks[name] = ok
        if not ok:
            failures.append(f"{name}: {detail}")

    record("not_timed_out", not timed_out, "QEMU guest exceeded wall-clock timeout")
    record(
        "console_not_truncated",
        not parsed.truncated,
        f"guest serial output exceeded {MAX_CONSOLE_BYTES} byte cap",
    )
    record(
        "clean_qemu_exit",
        qemu_exit_code == 0,
        f"expected QEMU exit code 0, got {qemu_exit_code}",
    )
    record(
        "kernel_poweroff_observed",
        parsed.kernel_poweroff_seen and fields.get("FRICO_VM_SHUTDOWN_REQUEST") == "1",
        "did not observe guest shutdown request and kernel 'reboot: Power down'",
    )
    record(
        "serial_handshake",
        (
            parsed.handshake_ready_seen
            and handshake_sent
            and fields.get("FRICO_VM_HANDSHAKE_PONG") == nonce
        ),
        f"expected handshake pong {nonce!r}, got {fields.get('FRICO_VM_HANDSHAKE_PONG')!r}",
    )
    record(
        "linux_identity",
        fields.get("FRICO_VM_UNAME_S") == facts.get("uname_s", "Linux")
        and bool(fields.get("FRICO_VM_UNAME_R"))
        and "Linux version" in fields.get("FRICO_VM_PROC_VERSION", ""),
        f"unexpected Linux identity uname_s={fields.get('FRICO_VM_UNAME_S')!r} uname_r={fields.get('FRICO_VM_UNAME_R')!r}",
    )
    if check_kernel_prefix and kernel_spec.expected_uname_r_prefix:
        uname_r = fields.get("FRICO_VM_UNAME_R", "")
        record(
            "expected_kernel_release",
            uname_r.startswith(kernel_spec.expected_uname_r_prefix),
            f"expected uname -r prefix {kernel_spec.expected_uname_r_prefix!r}, got {uname_r!r}",
        )
    record(
        "aarch64_identity",
        fields.get("FRICO_VM_UNAME_M") == facts.get("uname_m", "aarch64")
        and fields.get("FRICO_VM_PAGESIZE") == str(facts.get("pagesize", 4096))
        and fields.get("FRICO_VM_LONG_BIT") == str(facts.get("long_bit", 64))
        and fields.get("FRICO_VM_CPU_ARCH") == "8",
        (
            f"unexpected AArch64 identity uname_m={fields.get('FRICO_VM_UNAME_M')!r} "
            f"pagesize={fields.get('FRICO_VM_PAGESIZE')!r} long_bit={fields.get('FRICO_VM_LONG_BIT')!r} "
            f"cpu_arch={fields.get('FRICO_VM_CPU_ARCH')!r}"
        ),
    )

    if expect_ext4_root:
        expected_dev = (
            manifest.ext4_profile.block_device
            if manifest.ext4_profile is not None
            else "/dev/nvme0n1"
        )
        expected_blk_name = Path(expected_dev).name
        root_fstype = fields.get("FRICO_VM_ROOT_FSTYPE", "")
        root_source = fields.get("FRICO_VM_ROOT_SOURCE", "")
        root_blk = fields.get("FRICO_VM_ROOT_BLOCK_DEV", "")
        root_opts_tokens = [
            tok.strip()
            for tok in fields.get("FRICO_VM_ROOT_OPTS", "").split(",")
            if tok.strip()
        ]
        write_rc = fields.get("FRICO_VM_ROOT_WRITE_RC", "")
        write_rejected = write_rc.isdigit() and int(write_rc) != 0

        record(
            "ext4_root_mounted",
            fields.get("FRICO_VM_EXT4_ROOT_MODE") == "1"
            and root_fstype == "ext4"
            and (root_blk == expected_blk_name or root_source == expected_dev),
            f"expected ext4 root on {expected_dev}, got fstype={root_fstype!r} source={root_source!r} blk={root_blk!r}",
        )
        record(
            "ext4_root_readonly",
            ("ro" in root_opts_tokens)
            and ("rw" not in root_opts_tokens)
            and ("norecovery" in root_opts_tokens or "noload" in root_opts_tokens)
            and write_rejected,
            f"expected read-only+norecovery root opts + non-zero write RC, got opts={fields.get('FRICO_VM_ROOT_OPTS')!r} write_rc={write_rc!r}",
        )
        record(
            "ext4_image_unchanged",
            bool(ext4_sha256_before)
            and bool(ext4_sha256_after)
            and ext4_sha256_before == ext4_sha256_after,
            f"ext4 image hash changed or missing: before={ext4_sha256_before!r} after={ext4_sha256_after!r}",
        )
        record(
            "ext4_assembly_info_present",
            fields.get("FRICO_VM_ASSEMBLY_INFO_PRESENT") == "1",
            f"expected /usr/share/frico/assembly-info.json present on ext4 root, got {fields.get('FRICO_VM_ASSEMBLY_INFO_PRESENT')!r}",
        )
        if manifest.ext4_profile is not None:
            p4_pairs = [
                (
                    "usr/lib/systemd/zram-generator.conf.d/50-pico4.conf",
                    "FRICO_VM_PICO4_ZRAM_SHA256",
                ),
                ("etc/sysctl.d/50-pico4-memory.conf", "FRICO_VM_PICO4_SYSCTL_SHA256"),
                (
                    "usr/lib/systemd/system-preset/50-pico4-base.preset",
                    "FRICO_VM_PICO4_PRESET_SHA256",
                ),
            ]
            p4_mismatches: list[str] = []
            for mpath, fname in p4_pairs:
                spec = manifest.ext4_profile.expected_member_digests.get(mpath)
                if spec is None:
                    continue
                got_sha = fields.get(fname, "")
                if got_sha != spec.sha256:
                    p4_mismatches.append(f"{mpath}({got_sha!r}!={spec.sha256!r})")
            record(
                "pico4_open_pkg_digests",
                len(p4_mismatches) == 0,
                f"in-guest PICO 4 open package digest mismatch: {', '.join(p4_mismatches)}",
            )

    bash_banner = fields.get("FRICO_VM_BASH_BANNER", "")
    bash_banner_ok = all(
        sub in bash_banner for sub in facts.get("bash_banner_substrings", ())
    )
    record(
        "holo_bash_execution",
        fields.get("FRICO_VM_BASH_VERSION", "").startswith(
            str(facts.get("bash_version_prefix", ""))
        )
        and fields.get("FRICO_VM_MACHTYPE") == facts.get("machtype")
        and bash_banner_ok,
        f"unexpected Holo bash output version={fields.get('FRICO_VM_BASH_VERSION')!r} banner={bash_banner!r}",
    )

    ldso_banner = fields.get("FRICO_VM_LDSO_BANNER", "")
    libc_banner = fields.get("FRICO_VM_LIBC_BANNER", "")
    glibc_ok = (
        fields.get("FRICO_VM_GLIBC_CONF") == facts.get("glibc_conf")
        and all(sub in ldso_banner for sub in facts.get("ldso_banner_substrings", ()))
        and all(sub in libc_banner for sub in facts.get("libc_banner_substrings", ()))
    )
    record(
        "holo_glibc_ldso_execution",
        glibc_ok,
        f"unexpected Holo glibc/ldso output conf={fields.get('FRICO_VM_GLIBC_CONF')!r} ldso={ldso_banner!r} libc={libc_banner!r}",
    )

    bb_banner = fields.get("FRICO_VM_BUSYBOX_BANNER", "")
    record(
        "holo_busybox_execution",
        all(sub in bb_banner for sub in facts.get("busybox_banner_substrings", ())),
        f"unexpected Holo busybox output banner={bb_banner!r}",
    )

    ldd_joined = "\n".join(parsed.ldd_bash_lines)
    missing_libs = [
        lib
        for lib in facts.get("required_bash_linked_libs", ())
        if lib not in ldd_joined
    ]
    record(
        "holo_dynamic_linking",
        len(missing_libs) == 0,
        f"missing expected Holo Core linked libraries in ld.so --list /usr/bin/bash: {missing_libs}",
    )

    digest_pairs = [
        ("usr/bin/bash", "FRICO_VM_BASH_SHA256"),
        ("usr/lib/libc.so.6", "FRICO_VM_LIBC_SHA256"),
        ("usr/lib/ld-linux-aarch64.so.1", "FRICO_VM_LDSO_SHA256"),
        ("usr/bin/busybox", "FRICO_VM_BUSYBOX_SHA256"),
    ]
    digest_mismatches: list[str] = []
    for member_path, field_name in digest_pairs:
        spec = manifest.expected_member_digests.get(member_path)
        if spec is None:
            continue
        got_sha = fields.get(field_name, "")
        if got_sha != spec.sha256:
            digest_mismatches.append(f"{member_path}({got_sha!r}!={spec.sha256!r})")
    record(
        "in_guest_binary_digests",
        len(digest_mismatches) == 0,
        f"in-guest binary SHA-256 mismatch: {', '.join(digest_mismatches)}",
    )

    expected_fail_rc = str(facts.get("controlled_fail_exit_rc", 42))
    expected_missing_rc = str(facts.get("controlled_fail_missing_rc", 127))
    record(
        "controlled_failure_propagation",
        fields.get("FRICO_VM_FAIL_EXIT_RC") == expected_fail_rc
        and fields.get("FRICO_VM_FAIL_MISSING_RC") == expected_missing_rc,
        (
            f"unexpected controlled failure RCs exit={fields.get('FRICO_VM_FAIL_EXIT_RC')!r} "
            f"missing={fields.get('FRICO_VM_FAIL_MISSING_RC')!r}"
        ),
    )

    if expect_xr:
        xr_pos_report, xr_neg_report = _evaluate_xr_console(
            manifest,
            parsed,
            record,
            expected_xr_fixture_digests=expected_xr_fixture_digests,
        )

    record(
        "guest_probe_result_pass",
        fields.get("FRICO_VM_RESULT") == "PASS",
        f"guest reported FRICO_VM_RESULT={fields.get('FRICO_VM_RESULT')!r}",
    )

    return checks, tuple(failures), xr_pos_report, xr_neg_report


def _evaluate_real_monado_client_abi(
    manifest: RuntimeManifest,
    parsed: ParsedConsole,
    record: Callable[[str, bool, str], None],
    *,
    xr_diag: ModuleType | None = None,
) -> dict[str, Any] | None:
    diag = xr_diag if xr_diag is not None else _import_frico_xr_monado_diag()
    return evaluate_real_monado_client_abi(manifest, parsed, record, xr_diag=diag)


def _evaluate_xr_driver_smoke(
    parsed: ParsedConsole,
    record: Callable[[str, bool, str], None],
    *,
    expected_xr_fixture_digests: dict[str, str] | None = None,
    expected_target_digests: dict[str, str] | None = None,
    driver_smoke_mod: ModuleType | None = None,
) -> dict[str, Any]:
    driver = (
        driver_smoke_mod
        if driver_smoke_mod is not None
        else _import_frico_xr_driver_smoke()
    )
    return evaluate_driver_smoke(
        parsed,
        record,
        expected_xr_fixture_digests=expected_xr_fixture_digests,
        expected_target_digests=expected_target_digests,
        driver_smoke_mod=driver,
    )


def evaluate_steamframe_joint_console(
    manifest: RuntimeManifest,
    console_text: str,
    *,
    truncated: bool = False,
    nonce: str,
    handshake_sent: bool,
    qemu_exit_code: int | None,
    timed_out: bool,
    kernel_profile: str | None = None,
    kernel_pinned: bool = True,
    expect_xr: bool = False,
    expect_driver_smoke: bool = False,
    ext4_sha256_before: str | None = None,
    ext4_sha256_after: str | None = None,
    expected_xr_fixture_digests: dict[str, str] | None = None,
    expected_target_digests: dict[str, str] | None = None,
    systemd_vm_mod: ModuleType | None = None,
    xr_diag_mod: ModuleType | None = None,
    driver_smoke_mod: ModuleType | None = None,
) -> tuple[
    ParsedConsole,
    dict[str, str],
    dict[str, bool],
    tuple[str, ...],
    dict[str, Any] | None,
    dict[str, Any] | None,
    dict[str, Any] | None,
    dict[str, Any] | None,
]:
    """Evaluate joint Steam Frame systemd PID 1 + pinned PICO 4 kernel + RO ext4 + curated target + XR console."""
    sf_mod = (
        systemd_vm_mod if systemd_vm_mod is not None else _import_frico_steamframe()
    )
    sf_manifest = sf_mod.load_systemd_manifest()
    banner_sub = str(
        sf_manifest.expected_guest_facts.get(
            "systemd_banner_substring", "systemd 257.7-2.2-arch running in system mode"
        )
    )
    parsed_sf = sf_mod.parse_systemd_console(
        console_text,
        systemd_banner_substring=banner_sub,
        truncated=truncated,
    )
    sf_checks, sf_failures = sf_mod.evaluate_systemd_console(
        sf_manifest,
        parsed_sf,
        qemu_exit_code=qemu_exit_code,
        timed_out=timed_out,
        check_kernel_prefix=False,
    )

    parsed = parse_guest_console(console_text, truncated=truncated)
    fields = parsed.fields
    kernel_spec = manifest.select_kernel(kernel_profile)

    checks: dict[str, bool] = {}
    failures: list[str] = []

    def record(name: str, ok: bool, detail: str) -> None:
        checks[name] = ok
        if not ok:
            failures.append(f"{name}: {detail}")

    for k, v in sf_checks.items():
        checks[f"systemd_{k}"] = v
    for fail in sf_failures:
        failures.append(f"systemd_{fail}")

    record(
        "console_not_truncated",
        not parsed.truncated,
        f"guest serial output exceeded {MAX_CONSOLE_BYTES} byte cap",
    )

    # Independently verify pinned PICO 4 community kernel release (7.2.0-pico4), NOT generic Debian 6.12.
    expected_prefix = kernel_spec.expected_uname_r_prefix
    sf_uname_r = parsed_sf.fields.get("FRICO_SF_UNAME_R", "")
    proc_version = fields.get("FRICO_VM_PROC_VERSION", "")
    pinned_pico4_ok = (
        kernel_pinned
        and bool(expected_prefix)
        and expected_prefix != manifest.kernel.expected_uname_r_prefix
        and sf_uname_r.startswith(expected_prefix)
        and f"Linux version {expected_prefix}" in proc_version
    )
    record(
        "pinned_pico4_kernel_release",
        pinned_pico4_ok,
        f"expected pinned kernel prefix {expected_prefix!r} (non-generic), "
        f"got pinned={kernel_pinned}, uname_r={sf_uname_r!r}, proc_version={proc_version!r}",
    )

    record(
        "aarch64_cpu_arch",
        fields.get("FRICO_VM_CPU_ARCH") == "8",
        f"expected /proc/cpuinfo CPU architecture '8', got {fields.get('FRICO_VM_CPU_ARCH')!r}",
    )

    inv_id = fields.get("FRICO_VM_SYSTEMD_INVOCATION_ID", "")
    record(
        "joint_service_ran_under_systemd",
        fields.get("FRICO_VM_JOINT_SERVICE_START") == "1"
        and fields.get("FRICO_VM_JOINT_SERVICE_RAN") == "1"
        and bool(HEX32_RE.match(inv_id)),
        f"expected joint service markers + 32-hex systemd INVOCATION_ID, got "
        f"start={fields.get('FRICO_VM_JOINT_SERVICE_START')!r} "
        f"ran={fields.get('FRICO_VM_JOINT_SERVICE_RAN')!r} inv_id={inv_id!r}",
    )

    record(
        "serial_handshake",
        parsed.handshake_ready_seen
        and handshake_sent
        and fields.get("FRICO_VM_HANDSHAKE_PONG") == nonce,
        f"expected handshake pong {nonce!r}, got {fields.get('FRICO_VM_HANDSHAKE_PONG')!r}",
    )

    # Read-only NVMe ext4 rootfs + systemd /run tmpfs + host before/after disk hash equality
    expected_dev = (
        manifest.ext4_profile.block_device
        if manifest.ext4_profile is not None
        else "/dev/nvme0n1"
    )
    expected_blk_name = Path(expected_dev).name
    root_fstype = fields.get("FRICO_VM_ROOT_FSTYPE", "")
    root_source = fields.get("FRICO_VM_ROOT_SOURCE", "")
    root_blk = fields.get("FRICO_VM_ROOT_BLOCK_DEV", "")
    root_opts_tokens = [
        tok.strip()
        for tok in fields.get("FRICO_VM_ROOT_OPTS", "").split(",")
        if tok.strip()
    ]
    write_rc = fields.get("FRICO_VM_ROOT_WRITE_RC", "")
    write_rejected = write_rc.isdigit() and int(write_rc) != 0

    record(
        "ext4_root_mounted",
        fields.get("FRICO_VM_EXT4_ROOT_MODE") == "1"
        and root_fstype == "ext4"
        and (root_blk == expected_blk_name or root_source == expected_dev),
        f"expected ext4 root on {expected_dev}, got fstype={root_fstype!r} source={root_source!r} blk={root_blk!r}",
    )
    record(
        "ext4_root_readonly",
        ("ro" in root_opts_tokens)
        and ("rw" not in root_opts_tokens)
        and ("norecovery" in root_opts_tokens or "noload" in root_opts_tokens)
        and write_rejected,
        f"expected ro+norecovery/noload + non-zero write RC, got opts={fields.get('FRICO_VM_ROOT_OPTS')!r} write_rc={write_rc!r}",
    )
    record(
        "systemd_run_tmpfs",
        fields.get("FRICO_VM_RUN_FSTYPE") == "tmpfs",
        f"expected systemd-managed /run tmpfs, got {fields.get('FRICO_VM_RUN_FSTYPE')!r}",
    )
    record(
        "ext4_image_unchanged",
        bool(ext4_sha256_before)
        and bool(ext4_sha256_after)
        and ext4_sha256_before == ext4_sha256_after,
        f"ext4 image hash changed or missing: before={ext4_sha256_before!r} after={ext4_sha256_after!r}",
    )

    # Supplemental vm/ Holo Core binary + libm/libdl digests & BusyBox output
    bb_banner = fields.get("FRICO_VM_BUSYBOX_BANNER", "")
    bb_banner_ok = all(
        sub in bb_banner
        for sub in manifest.expected_guest_facts.get("busybox_banner_substrings", ())
    )
    supp_mismatches: list[str] = []
    bb_spec = manifest.expected_member_digests.get("usr/bin/busybox")
    if bb_spec is None or fields.get("FRICO_VM_BUSYBOX_SHA256", "") != bb_spec.sha256:
        supp_mismatches.append(
            f"usr/bin/busybox({fields.get('FRICO_VM_BUSYBOX_SHA256', '')!r}!={bb_spec.sha256 if bb_spec else None!r})"
        )
    if manifest.xr_profile is None:
        supp_mismatches.append("manifest missing xr_profile for libm/libdl pins")
    else:
        for rel, fld in (
            ("usr/lib/libm.so.6", "FRICO_VM_LIBM_SHA256"),
            ("usr/lib/libdl.so.2", "FRICO_VM_LIBDL_SHA256"),
        ):
            spec = manifest.xr_profile.expected_member_digests.get(rel)
            if spec is None or fields.get(fld, "") != spec.sha256:
                supp_mismatches.append(
                    f"{rel}({fields.get(fld, '')!r}!={spec.sha256 if spec else None!r})"
                )
    record(
        "vm_supplemental_digests",
        bb_banner_ok and len(supp_mismatches) == 0,
        f"busybox_banner_ok={bb_banner_ok}, mismatches={', '.join(supp_mismatches)}",
    )

    # Curated PICO 4 target/ key hashes + embedded provenance vs host stage_dir/manifest.json & sys_manifest
    target_mismatches: list[str] = []
    if not expected_target_digests:
        target_mismatches.append(
            "missing host expected_target_digests (refusing unverified target check)"
        )
    else:
        for rel_path, field_name, _ in JOINT_TARGET_KEY_CHECKS:
            exp_sha = expected_target_digests.get(rel_path)
            got_sha = fields.get(field_name, "")
            if not exp_sha:
                target_mismatches.append(f"/{rel_path}(missing host pin)")
            elif got_sha != exp_sha:
                target_mismatches.append(f"/{rel_path}({got_sha!r}!={exp_sha!r})")
        exp_asm_sha = expected_target_digests.get("usr/share/frico/assembly-info.json")
        got_asm_sha = fields.get("FRICO_VM_ASSEMBLY_INFO_SHA256", "")
        if fields.get("FRICO_VM_ASSEMBLY_INFO_PRESENT") != "1":
            target_mismatches.append("/usr/share/frico/assembly-info.json(absent)")
        elif not exp_asm_sha or got_asm_sha != exp_asm_sha:
            target_mismatches.append(
                f"/usr/share/frico/assembly-info.json({got_asm_sha!r}!={exp_asm_sha!r})"
            )
    record(
        "target_curated_digests",
        len(target_mismatches) == 0,
        "; ".join(target_mismatches) if target_mismatches else "ok",
    )
    record(
        "target_uncropped_omitted",
        fields.get("FRICO_VM_TARGET_OMITTED_ABSENT") == "1",
        f"expected FRICO_VM_TARGET_OMITTED_ABSENT='1', got {fields.get('FRICO_VM_TARGET_OMITTED_ABSENT')!r}",
    )

    xr_pos_report: dict[str, Any] | None = None
    xr_neg_report: dict[str, Any] | None = None
    xr_monado_client_abi: dict[str, Any] | None = None
    xr_driver_smoke_report: dict[str, Any] | None = None

    if expect_xr:
        xr_pos_report, xr_neg_report = _evaluate_xr_console(
            manifest,
            parsed,
            record,
            expected_xr_fixture_digests=expected_xr_fixture_digests,
        )
        record(
            "xr_simulation_labelled",
            fields.get("FRICO_VM_XR_SIMULATION_MODE") == "mock_openxr_runtime",
            f"expected FRICO_VM_XR_SIMULATION_MODE='mock_openxr_runtime', got {fields.get('FRICO_VM_XR_SIMULATION_MODE')!r}",
        )
        exp_active_sha = (expected_target_digests or {}).get(
            "etc/openxr/1/active_runtime.json", ""
        )
        post_active_sha = fields.get("FRICO_VM_TARGET_ACTIVE_RUNTIME_POST_SHA256", "")
        record(
            "target_monado_active_runtime_preserved",
            bool(exp_active_sha) and post_active_sha == exp_active_sha,
            f"expected post-probe /etc/openxr/1/active_runtime.json SHA-256 {exp_active_sha!r}, got {post_active_sha!r}",
        )
        xr_monado_client_abi = _evaluate_real_monado_client_abi(
            manifest,
            parsed,
            record,
            xr_diag=xr_diag_mod,
        )
        if expect_driver_smoke:
            xr_driver_smoke_report = _evaluate_xr_driver_smoke(
                parsed,
                record,
                expected_xr_fixture_digests=expected_xr_fixture_digests,
                expected_target_digests=expected_target_digests,
                driver_smoke_mod=driver_smoke_mod,
            )

    record(
        "guest_probe_result_pass",
        fields.get("FRICO_VM_RESULT") == "PASS"
        and fields.get("FRICO_VM_FORCED_FAILURE") != "1",
        f"guest reported FRICO_VM_RESULT={fields.get('FRICO_VM_RESULT')!r} "
        f"FRICO_VM_FORCED_FAILURE={fields.get('FRICO_VM_FORCED_FAILURE')!r}",
    )

    return (
        parsed,
        parsed_sf.fields,
        checks,
        tuple(failures),
        xr_pos_report,
        xr_neg_report,
        xr_monado_client_abi,
        xr_driver_smoke_report,
    )


def _terminate_process_group(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError):
        proc.terminate()
    try:
        proc.wait(timeout=3.0)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        proc.kill()
    try:
        proc.wait(timeout=3.0)
    except subprocess.TimeoutExpired:
        pass


def _decompress_gzip_kernel(src_gz: Path, dst_image: Path) -> None:
    total = 0
    try:
        with gzip.open(src_gz, "rb") as gz, dst_image.open("wb") as out:
            while True:
                chunk = gz.read(1 << 20)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_DECOMPRESSED_KERNEL_BYTES:
                    raise RunnerError(
                        f"Decompressed kernel exceeds {MAX_DECOMPRESSED_KERNEL_BYTES} byte cap"
                    )
                out.write(chunk)
    except (OSError, EOFError, gzip.BadGzipFile) as exc:
        raise RunnerError(f"Failed decompressing kernel {src_gz}: {exc}") from exc


def run_qemu_boot_probe(
    manifest: RuntimeManifest,
    *,
    kernel_path: Path,
    initramfs_path: Path | None = None,
    ext4_root_path: Path | None = None,
    qemu_bin: str | None = None,
    cpu: str = "cortex-a76",
    memory_mb: int | None = None,
    smp: int = 2,
    timeout_sec: float = 30.0,
    probe_mode: str = "normal",
    nonce: str | None = None,
    kernel_profile: str | None = None,
    allow_unpinned_kernel: bool = False,
    initramfs_provenance: str = "caller_provided",
    expect_xr: bool = False,
    expected_xr_fixture_digests: dict[str, str] | None = None,
    init_path: str = "/init",
    systemd_unit: str | None = None,
    workdir: Path | None = None,
    steamframe: bool = False,
    expected_target_digests: dict[str, str] | None = None,
    expect_driver_smoke: bool = False,
) -> BootProbeReport:
    """Verify kernel & root media, boot isolated QEMU ARM64 guest, run handshake, and verify console."""
    if not (1.0 <= timeout_sec <= 120.0):
        raise RunnerError(f"timeout_sec must be between 1 and 120, got {timeout_sec}")
    if initramfs_provenance not in ALLOWED_INITRAMFS_PROVENANCES:
        raise RunnerError(f"Invalid initramfs_provenance {initramfs_provenance!r}")
    if (initramfs_path is None) == (ext4_root_path is None):
        raise RunnerError("Specify exactly one of initramfs_path or ext4_root_path")
    if expect_driver_smoke and not (steamframe and expect_xr):
        raise RunnerError(
            "expect_driver_smoke requires steamframe=True and expect_xr=True"
        )

    expect_ext4 = ext4_root_path is not None
    root_mode = "ext4" if expect_ext4 else "initramfs"
    if steamframe:
        if not expect_ext4:
            raise RunnerError(
                "Verified --steamframe mode requires direct read-only ext4 root mode"
            )
        if allow_unpinned_kernel:
            raise RunnerError(
                "Verified --steamframe mode does not allow --allow-unpinned-kernel"
            )
        if init_path != STEAMFRAME_INIT_PATH:
            raise RunnerError(
                f"Verified --steamframe mode requires init_path={STEAMFRAME_INIT_PATH!r}, got {init_path!r}"
            )
        if systemd_unit != STEAMFRAME_SMOKE_TARGET:
            raise RunnerError(
                f"Verified --steamframe mode requires systemd_unit={STEAMFRAME_SMOKE_TARGET!r}, got {systemd_unit!r}"
            )
        if not expected_target_digests:
            raise RunnerError(
                "Verified --steamframe mode requires host-verified expected_target_digests"
            )

    kernel_spec = manifest.select_kernel(kernel_profile)
    if steamframe and (
        manifest.ext4_profile is None
        or kernel_spec.id != manifest.ext4_profile.default_kernel_profile
    ):
        raise RunnerError(
            f"Verified --steamframe mode requires pinned PICO 4 kernel profile, got {kernel_spec.id!r}"
        )
    effective_memory_mb = (
        memory_mb if memory_mb is not None else kernel_spec.recommended_memory_mb
    )

    initramfs_sha256: str | None = None
    ext4_sha256_before: str | None = None
    ext4_sha256_after: str | None = None

    with ExitStack() as kernel_files:
        image: Path | None = None

        def decompressed_image() -> Path:
            nonlocal image
            if workdir is not None:
                workdir.mkdir(parents=True, exist_ok=True)
            temporary = kernel_files.enter_context(
                tempfile.TemporaryDirectory(prefix="frico-vm-kern-", dir=workdir)
            )
            image = Path(temporary) / "Image"
            return image

        pins = ((kernel_spec.size, kernel_spec.sha256),)
        if (
            kernel_spec.compressed == "gzip"
            and kernel_spec.decompressed_size is not None
            and kernel_spec.decompressed_sha256 is not None
        ):
            pins += ((kernel_spec.decompressed_size, kernel_spec.decompressed_sha256),)
        try:
            snapshot = kernel_files.enter_context(
                _kernel_snapshot(kernel_path, None if allow_unpinned_kernel else pins)
            )
            kernel_header, kernel_pinned, kernel_errors = verify_kernel_file(
                kernel_spec,
                kernel_path,
                allow_unpinned_kernel=allow_unpinned_kernel,
                _snapshot=snapshot,
                _decompressed_output=decompressed_image,
            )
        except _KernelPinError as exc:
            raise RunnerError(f"Kernel integrity check failed: {exc}") from exc
        except ManifestError as exc:
            raise RunnerError(f"Kernel validation failed: {exc}") from exc
        if kernel_errors:
            raise RunnerError(
                "Kernel integrity check failed: " + "; ".join(kernel_errors)
            )

        if initramfs_path is not None:
            if not initramfs_path.is_file():
                raise RunnerError(f"Initramfs file not found: {initramfs_path}")
            try:
                _, initramfs_sha256 = sha256_file(initramfs_path)
            except ManifestError as exc:
                raise RunnerError(
                    f"Failed reading initramfs {initramfs_path}: {exc}"
                ) from exc
        else:
            assert ext4_root_path is not None
            _, ext4_sha256_before = validate_ext4_image_file(ext4_root_path)

        resolved_qemu = qemu_bin or shutil.which("qemu-system-aarch64")
        if not resolved_qemu:
            raise RunnerError("qemu-system-aarch64 not found in PATH")

        run_nonce = nonce if nonce is not None else f"frico-{secrets.token_hex(8)}"
        if not NONCE_PATTERN.match(run_nonce):
            raise RunnerError(f"Invalid handshake nonce {run_nonce!r}")

        cmd = build_qemu_command(
            qemu_bin=resolved_qemu,
            kernel_path=image if image is not None else snapshot.path,
            initramfs_path=initramfs_path,
            ext4_root_path=ext4_root_path,
            cpu=cpu,
            memory_mb=effective_memory_mb,
            smp=smp,
            probe_mode=probe_mode,
            init_path=init_path,
            systemd_unit=systemd_unit,
            steamframe_systemd=steamframe,
        )

        t0 = time.monotonic()
        deadline = t0 + timeout_sec
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=0,
            start_new_session=True,
        )
        assert proc.stdin is not None and proc.stdout is not None

        output = bytearray()
        truncated = False
        handshake_sent = False
        timed_out = False
        exit_code: int | None = None

        try:
            stdout_fd = proc.stdout.fileno()
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    break
                ready, _, _ = select.select([stdout_fd], [], [], min(0.2, remaining))
                if ready:
                    chunk = os.read(stdout_fd, 4096)
                    if not chunk:
                        break
                    if len(output) < MAX_CONSOLE_BYTES:
                        room = MAX_CONSOLE_BYTES - len(output)
                        output.extend(chunk[:room])
                        if len(chunk) > room:
                            truncated = True
                    else:
                        truncated = True
                    if (not handshake_sent) and (
                        b"FRICO_VM_HANDSHAKE_READY\n" in output
                        or b"FRICO_VM_HANDSHAKE_READY\r\n" in output
                    ):
                        try:
                            proc.stdin.write(
                                f"FRICO_PING {run_nonce}\n".encode("ascii")
                            )
                            proc.stdin.flush()
                            handshake_sent = True
                        except BrokenPipeError:
                            pass
                elif proc.poll() is not None:
                    while True:
                        r_drain, _, _ = select.select([stdout_fd], [], [], 0.05)
                        if not r_drain:
                            break
                        chunk = os.read(stdout_fd, 4096)
                        if not chunk:
                            break
                        if len(output) < MAX_CONSOLE_BYTES:
                            room = MAX_CONSOLE_BYTES - len(output)
                            output.extend(chunk[:room])
                            if len(chunk) > room:
                                truncated = True
                        else:
                            truncated = True
                    break

            if timed_out:
                _terminate_process_group(proc)
                exit_code = proc.poll()
            else:
                exit_code = proc.wait(timeout=5.0)
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass
            try:
                proc.stdout.close()
            except OSError:
                pass
            _terminate_process_group(proc)
    elapsed = time.monotonic() - t0
    if ext4_root_path is not None:
        _, ext4_sha256_after = validate_ext4_image_file(ext4_root_path)

    console_text = output.decode("utf-8", errors="replace")
    steamframe_fields: dict[str, str] = {}
    xr_monado_client_abi: dict[str, Any] | None = None
    xr_driver_smoke_report: dict[str, Any] | None = None
    if steamframe:
        (
            parsed,
            steamframe_fields,
            checks,
            failures,
            xr_pos_report,
            xr_neg_report,
            xr_monado_client_abi,
            xr_driver_smoke_report,
        ) = evaluate_steamframe_joint_console(
            manifest,
            console_text,
            truncated=truncated,
            nonce=run_nonce,
            handshake_sent=handshake_sent,
            qemu_exit_code=exit_code,
            timed_out=timed_out,
            kernel_profile=kernel_spec.id,
            kernel_pinned=kernel_pinned,
            expect_xr=expect_xr,
            expect_driver_smoke=expect_driver_smoke,
            ext4_sha256_before=ext4_sha256_before,
            ext4_sha256_after=ext4_sha256_after,
            expected_xr_fixture_digests=expected_xr_fixture_digests,
            expected_target_digests=expected_target_digests,
        )
    else:
        parsed = parse_guest_console(console_text, truncated=truncated)
        checks, failures, xr_pos_report, xr_neg_report = evaluate_guest_console(
            manifest,
            parsed,
            nonce=run_nonce,
            handshake_sent=handshake_sent,
            qemu_exit_code=exit_code,
            timed_out=timed_out,
            kernel_profile=kernel_spec.id,
            check_kernel_prefix=kernel_pinned,
            expect_xr=expect_xr,
            expect_ext4_root=expect_ext4,
            ext4_sha256_before=ext4_sha256_before,
            ext4_sha256_after=ext4_sha256_after,
            expected_xr_fixture_digests=expected_xr_fixture_digests,
        )

    exec_mode = (
        "qemu_system_aarch64_virt_ext4_nvme_ro_steamframe_systemd"
        if steamframe
        else (
            "qemu_system_aarch64_virt_ext4_nvme_ro"
            if expect_ext4
            else "qemu_system_aarch64_virt"
        )
    )
    boundaries: dict[str, Any] = {
        "execution_target": (
            "host_qemu_system_aarch64_virt_ext4_nvme_ro_steamframe"
            if steamframe
            else (
                "host_qemu_system_aarch64_virt_ext4_nvme_ro"
                if expect_ext4
                else "host_qemu_system_aarch64_virt"
            )
        ),
        "network_isolated": True,
        "host_folder_shares": False,
        "physical_devices": False,
        "disk_read_only": expect_ext4,
        "boot_ready": False,
        "suitable_for_device_deployment": False,
        "pico4_hardware_booted": False,
        "steamvr_executed": False,
        "proprietary_or_eula_artifacts": False,
    }
    if steamframe:
        boundaries.update(
            {
                "steamframe_systemd_pid1": True,
                "target_hardware_services_enabled": False,
                "test_smoke_units_non_deployment": True,
                "test_machine_id_non_deployment": True,
                "xr_mock_simulation_executed": expect_xr,
                "xr_monado_client_abi_checked": expect_xr,
                "xr_monado_client_abi_only": expect_xr,
                "monado_service_started": False,
                "live_openxr_instance_created": False,
                "live_hmd_reported": False,
            }
        )
        if expect_driver_smoke:
            boundaries.update(
                {
                    "xr_driver_abi_smoke_checked": True,
                    "xr_driver_init_called": False,
                    "xr_basalt_vit_checked": True,
                    "xr_basalt_tracking_api_called": False,
                    "xr_monado_service_ld_list_only": True,
                }
            )

    return BootProbeReport(
        manifest_name=manifest.name,
        kernel_profile=kernel_spec.id,
        kernel_sha256=kernel_header.sha256,
        kernel_pinned=kernel_pinned,
        root_mode=root_mode,
        initramfs_provenance=initramfs_provenance,
        initramfs_sha256=initramfs_sha256,
        ext4_sha256_before=ext4_sha256_before,
        ext4_sha256_after=ext4_sha256_after,
        init_path=init_path,
        systemd_unit=systemd_unit,
        expect_xr=expect_xr,
        execution_mode=exec_mode,
        qemu_binary=resolved_qemu,
        qemu_command=tuple(cmd),
        cpu_model=cpu,
        memory_mb=effective_memory_mb,
        smp=smp,
        probe_mode=probe_mode,
        nonce=run_nonce,
        handshake_sent=handshake_sent,
        qemu_exit_code=exit_code,
        timed_out=timed_out,
        elapsed_seconds=elapsed,
        checks=checks,
        failures=failures,
        overall_passed=len(failures) == 0,
        guest_fields=parsed.fields,
        ldd_bash_lines=parsed.ldd_bash_lines,
        xr_ldd_loader_lines=parsed.xr_ldd_loader_lines,
        xr_ldd_probe_lines=parsed.xr_ldd_probe_lines,
        xr_positive_report=xr_pos_report,
        xr_negative_report=xr_neg_report,
        console_output=console_text,
        console_truncated=truncated,
        scope_boundaries=boundaries,
        steamframe=steamframe,
        steamframe_fields=steamframe_fields,
        xr_ldd_monado_lines=parsed.xr_ldd_monado_lines,
        xr_monado_client_abi_report=xr_monado_client_abi,
        expect_driver_smoke=expect_driver_smoke,
        xr_driver_smoke_report=xr_driver_smoke_report,
    )
