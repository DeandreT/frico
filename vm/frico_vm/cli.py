# SPDX-License-Identifier: MIT
"""Command-line interface for Frico isolated ARM64 QEMU runtime harness."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import tempfile
from typing import Any

from . import __version__
from .ext4_root import (
    STEAMFRAME_INIT_PATH,
    STEAMFRAME_SMOKE_TARGET,
    Ext4RootError,
    OverlayMountSpec,
    build_ext4_rootfs,
    verify_steamframe_joint_inputs,
)
from .initramfs import InitramfsError, build_initramfs
from .manifest import DEFAULT_MANIFEST_PATH, ManifestError, load_manifest, verify_inputs
from .native_boot import (
    NativeBootError,
    NativeBootReport,
    run_native_filesystem_boot_check,
    verify_native_boot_inputs,
)
from .native_disk import configure_native_disk_cli
from .runner import (
    ALLOWED_CPUS,
    ALLOWED_PROBE_MODES,
    BootProbeReport,
    RunnerError,
    run_qemu_boot_probe,
)
from .session_disk import configure_session_disk_cli


def _emit_json(payload: dict[str, Any]) -> None:
    print(json.dumps(payload, indent=2))


def _parse_overlay_spec(raw: str, *, verify_manifest: bool) -> OverlayMountSpec:
    if ":" in raw:
        dir_part, prefix = raw.split(":", 1)
    else:
        dir_part, prefix = raw, ""
    if not dir_part:
        raise RunnerError(f"Invalid overlay specification: {raw!r}")
    return OverlayMountSpec(
        path=Path(dir_part),
        target_prefix=prefix.strip("/"),
        verify_manifest=verify_manifest,
    )


def _cmd_manifest(args: argparse.Namespace) -> int:
    manifest = load_manifest(
        Path(args.manifest) if args.manifest else DEFAULT_MANIFEST_PATH
    )
    if args.format == "json":
        _emit_json(manifest.to_dict())
        return 0

    print(f"Frico ARM64 VM Manifest: {manifest.name}")
    print("=" * 72)
    print(f"Description : {manifest.description}")
    print(
        f"Kernel      : {manifest.kernel.id} ({manifest.kernel.size} bytes, {manifest.kernel.license})"
    )
    print(f"  URL       : {manifest.kernel.url}")
    print(f"  SHA-256   : {manifest.kernel.sha256}")
    if manifest.alternate_kernels:
        print("Alt Kernels :")
        for kname, kspec in sorted(manifest.alternate_kernels.items()):
            print(
                f"  - {kname}: {kspec.filename} ({kspec.size} bytes, {kspec.license})"
            )
            print(f"    URL     : {kspec.url}")
            print(f"    SHA-256 : {kspec.sha256}")
    print(
        f"Base Pkgs   : {len(manifest.packages)} FOSS Holo Core aarch64 preview packages"
    )
    for pkg in manifest.packages:
        print(
            f"  - {pkg.name} {pkg.version} [{pkg.repo}] ({pkg.size} bytes, {', '.join(pkg.license)})"
        )
        print(f"    SHA-256 : {pkg.sha256}")
        print(f"    Files   : {', '.join(pkg.extract_files)}")
    if manifest.xr_profile is not None:
        print(
            f"XR Profile  : {len(manifest.xr_profile.packages)} optional Holo Core OpenXR packages"
        )
        for pkg in manifest.xr_profile.packages:
            print(
                f"  - {pkg.name} {pkg.version} [{pkg.repo}] ({pkg.size} bytes, {', '.join(pkg.license)})"
            )
            print(f"    SHA-256 : {pkg.sha256}")
            print(f"    Files   : {', '.join(pkg.extract_files)}")
    if manifest.ext4_profile is not None:
        print(
            f"Ext4 Profile: default_kernel={manifest.ext4_profile.default_kernel_profile}, "
            f"block_device={manifest.ext4_profile.block_device}, "
            f"{len(manifest.ext4_profile.packages)} pinned PICO 4 open package(s)"
        )
        for pkg in manifest.ext4_profile.packages:
            print(
                f"  - {pkg.name} {pkg.version} [{pkg.repo}] ({pkg.size} bytes, {', '.join(pkg.license)})"
            )
            print(f"    SHA-256 : {pkg.sha256}")
    print(
        "Scope       : Host QEMU ARM64 virt only (pico4_hardware_booted=False, steamvr_executed=False)"
    )
    return 0


def _cmd_verify_inputs(args: argparse.Namespace) -> int:
    manifest = load_manifest(
        Path(args.manifest) if args.manifest else DEFAULT_MANIFEST_PATH
    )
    enable_ext4 = args.root_mode == "ext4"
    steamframe = bool(getattr(args, "steamframe", False))
    xr_driver_probe_bin = (
        Path(args.xr_driver_probe_bin)
        if getattr(args, "xr_driver_probe_bin", None)
        else None
    )
    if steamframe and not enable_ext4:
        raise RunnerError("--steamframe requires --root-mode ext4")
    if xr_driver_probe_bin is not None and not (
        enable_ext4 and steamframe and args.enable_xr
    ):
        raise RunnerError(
            "--xr-driver-probe-bin requires --root-mode ext4 --steamframe --enable-xr"
        )
    if steamframe:
        report = verify_steamframe_joint_inputs(
            manifest,
            Path(args.inputs_dir),
            kernel_override=Path(args.kernel) if args.kernel else None,
            kernel_profile=args.kernel_profile,
            allow_unpinned_kernel=args.allow_unpinned_kernel,
            enable_xr=args.enable_xr,
            xr_probe_bin=Path(args.xr_probe_bin) if args.xr_probe_bin else None,
            xr_mock_runtime=Path(args.xr_mock_runtime)
            if args.xr_mock_runtime
            else None,
            xr_driver_probe_bin=xr_driver_probe_bin,
        )
    else:
        report = verify_inputs(
            manifest,
            Path(args.inputs_dir),
            kernel_override=Path(args.kernel) if args.kernel else None,
            kernel_profile=args.kernel_profile,
            allow_unpinned_kernel=args.allow_unpinned_kernel,
            enable_xr=args.enable_xr,
            enable_ext4=enable_ext4,
            xr_probe_bin=Path(args.xr_probe_bin) if args.xr_probe_bin else None,
            xr_mock_runtime=Path(args.xr_mock_runtime)
            if args.xr_mock_runtime
            else None,
        )
    if args.format == "json":
        _emit_json(report.to_dict())
    else:
        status = "PASS" if report.passed else "FAIL"
        driver_suffix = ", driver_smoke=True" if xr_driver_probe_bin is not None else ""
        print(
            f"Frico ARM64 VM Input Verification: {status} "
            f"({report.manifest_name}, root_mode={args.root_mode}, steamframe={steamframe}, "
            f"kernel={report.kernel_profile}, xr={report.enable_xr}{driver_suffix})"
        )
        if report.kernel_header:
            kh = report.kernel_header
            comp = f", compressed={kh.compressed}" if kh.compressed else ""
            print(
                f"  Kernel : {kh.path} (ARM64 LE, page_hint={kh.page_size_hint}{comp}, "
                f"{kh.size} bytes, sha256={kh.sha256})"
            )
        for item in report.verified_inputs:
            pin_label = "pinned" if item.pinned else "caller-unpinned"
            print(
                f"  [OK] {item.role:18s} {item.name:30s} ({pin_label}, {item.size} bytes)"
            )
        for err in report.errors:
            print(f"  [FAIL] {err}")
    return 0 if report.passed else 2


def _cmd_build_initramfs(args: argparse.Namespace) -> int:
    manifest = load_manifest(
        Path(args.manifest) if args.manifest else DEFAULT_MANIFEST_PATH
    )
    report = build_initramfs(
        manifest,
        Path(args.inputs_dir),
        Path(args.output),
        kernel_override=Path(args.kernel) if args.kernel else None,
        kernel_profile=args.kernel_profile,
        allow_unpinned_kernel=args.allow_unpinned_kernel,
        enable_xr=args.enable_xr,
        xr_probe_bin=Path(args.xr_probe_bin) if args.xr_probe_bin else None,
        xr_mock_runtime=Path(args.xr_mock_runtime) if args.xr_mock_runtime else None,
    )
    if args.format == "json":
        _emit_json(report.to_dict())
    else:
        print(f"Built deterministic Holo Core aarch64 initramfs: {report.output_path}")
        print(
            f"  Profile : kernel={report.kernel_profile} enable_xr={report.enable_xr}"
        )
        print(f"  Size    : {report.size} bytes ({report.entry_count} cpio entries)")
        print(f"  SHA-256 : {report.sha256}")
        print(f"  Files   : {', '.join(report.extracted_files)}")
    return 0


def _print_boot_report(report: BootProbeReport, *, include_console: bool) -> None:
    status = "PASS" if report.overall_passed else "FAIL"
    print(f"Frico Isolated ARM64 QEMU Boot Probe: {status}")
    print("=" * 72)
    driver_suffix = (
        ", driver_smoke=True" if getattr(report, "expect_driver_smoke", False) else ""
    )
    print(
        f"Manifest     : {report.manifest_name} "
        f"(root={report.root_mode}, steamframe={report.steamframe}, kernel={report.kernel_profile}, "
        f"pinned={report.kernel_pinned}, prov={report.initramfs_provenance}, xr={report.expect_xr}{driver_suffix})"
    )
    print(
        f"Emulator     : {report.qemu_binary} (-machine virt,gic-version=3 -cpu {report.cpu_model} "
        f"-smp {report.smp} -m {report.memory_mb}M -nic none)"
    )
    print(
        f"Outcome      : exit={report.qemu_exit_code} timed_out={report.timed_out} "
        f"elapsed={report.elapsed_seconds:.2f}s mode={report.probe_mode}"
    )
    gf = report.guest_fields
    sf = report.steamframe_fields
    if report.steamframe and sf:
        print(
            f"Guest Kernel : {sf.get('FRICO_SF_UNAME_S', '-')} {sf.get('FRICO_SF_UNAME_R', '-')} "
            f"({sf.get('FRICO_SF_UNAME_M', '-')}, pagesize={sf.get('FRICO_SF_PAGESIZE', '-')})"
        )
        print(
            f"Steam Frame  : pid1={sf.get('FRICO_SF_PID1_COMM', '-')} ({sf.get('FRICO_SF_PID1_EXE', '-')}) "
            f"os={sf.get('FRICO_SF_OS_ID', '-')}/{sf.get('FRICO_SF_OS_CODENAME', '-')} "
            f"ok={sf.get('FRICO_SF_OK_ACTIVE_STATE', '-')}/{sf.get('FRICO_SF_OK_EXIT_STATUS', '-')} "
            f"fail={sf.get('FRICO_SF_FAIL_ACTIVE_STATE', '-')}/{sf.get('FRICO_SF_FAIL_EXIT_STATUS', '-')}"
        )
    if gf:
        if not report.steamframe:
            print(
                f"Guest Kernel : {gf.get('FRICO_VM_UNAME_S', '-')} {gf.get('FRICO_VM_UNAME_R', '-')} "
                f"({gf.get('FRICO_VM_UNAME_M', '-')}, pagesize={gf.get('FRICO_VM_PAGESIZE', '-')})"
            )
        if report.root_mode == "ext4":
            print(
                f"Ext4 Root    : fstype={gf.get('FRICO_VM_ROOT_FSTYPE', '-')} "
                f"src={gf.get('FRICO_VM_ROOT_SOURCE', '-')} blk={gf.get('FRICO_VM_ROOT_BLOCK_DEV', '-')} "
                f"opts={gf.get('FRICO_VM_ROOT_OPTS', '-')} write_rc={gf.get('FRICO_VM_ROOT_WRITE_RC', '-')}"
            )
            print(
                f"Ext4 SHA-256 : before={(report.ext4_sha256_before or '-')[:16]}... "
                f"after={(report.ext4_sha256_after or '-')[:16]}... "
                f"equal={report.ext4_sha256_before == report.ext4_sha256_after}"
            )
        if not report.steamframe:
            print(f"Holo Bash    : {gf.get('FRICO_VM_BASH_BANNER', '-')}")
            print(f"Holo glibc   : {gf.get('FRICO_VM_LIBC_BANNER', '-')}")
            print(f"Holo ld.so   : {gf.get('FRICO_VM_LDSO_BANNER', '-')}")
        print(f"Holo BusyBox : {gf.get('FRICO_VM_BUSYBOX_BANNER', '-')}")
        print(
            f"Handshake    : sent={report.handshake_sent} nonce={report.nonce} "
            f"pong={gf.get('FRICO_VM_HANDSHAKE_PONG', '-')}"
        )
        if not report.steamframe:
            print(
                f"Failure RCs  : exit42={gf.get('FRICO_VM_FAIL_EXIT_RC', '-')} "
                f"missing127={gf.get('FRICO_VM_FAIL_MISSING_RC', '-')}"
            )
        if report.expect_xr:
            pos_rt = (
                report.xr_positive_report.get("runtime", {})
                if isinstance(report.xr_positive_report, dict)
                else {}
            )
            neg_rt = (
                report.xr_negative_report.get("runtime", {})
                if isinstance(report.xr_negative_report, dict)
                else {}
            )
            print(
                f"OpenXR Sim   : loader_sha256={gf.get('FRICO_VM_XR_LOADER_SHA256', '-')[:16]}... "
                f"pos_rc={gf.get('FRICO_VM_XR_POS_RC', '-')} ({pos_rt.get('name', '-')}, "
                f"api={pos_rt.get('negotiated_api_version', '-')}) "
                f"neg_rc={gf.get('FRICO_VM_XR_NEG_RC', '-')} ({neg_rt.get('enumerate_extensions_result', '-')})"
            )
            if report.steamframe and isinstance(
                report.xr_monado_client_abi_report, dict
            ):
                mc = report.xr_monado_client_abi_report
                print(
                    f"Monado ABI   : scope={mc.get('scope')} cls={mc.get('classification')} "
                    f"exts={mc.get('extension_count')} enum={mc.get('enumerate_extensions_result')} "
                    f"create={mc.get('create_instance_result')} ipc_absent={mc.get('ipc_absence_detected')} "
                    f"live_inst={mc.get('live_instance_created')} live_hmd={mc.get('live_hmd_reported')}"
                )
            ds: object = getattr(report, "xr_driver_smoke_report", None)
            if (
                report.steamframe
                and getattr(report, "expect_driver_smoke", False)
                and isinstance(ds, dict)
            ):
                dabi = (
                    ds.get("driver_monado_abi", {})
                    if isinstance(ds.get("driver_monado_abi"), dict)
                    else {}
                )
                bvit = (
                    ds.get("basalt_vit", {})
                    if isinstance(ds.get("basalt_vit"), dict)
                    else {}
                )
                mld = (
                    ds.get("monado_service_ld_list", {})
                    if isinstance(ds.get("monado_service_ld_list"), dict)
                    else {}
                )
                print(
                    f"Driver ABI   : ok={dabi.get('ok')} ifaces={dabi.get('reported_interface_count')} "
                    f"unsupported_rc={dabi.get('unsupported_rc')} init_called={dabi.get('init_called')}"
                )
                print(
                    f"Basalt VIT   : ok={bvit.get('ok')} vit_version={bvit.get('vit_version')} "
                    f"exports={bvit.get('found_vit_export_count')} "
                    f"tracking_called={bvit.get('tracking_api_called')}"
                )
                print(
                    f"Monado Svc   : ld_list_rc={mld.get('returncode')} resolved={mld.get('resolved_count')} "
                    f"not_found={mld.get('not_found_count')} undef={mld.get('undefined_symbol_count')} "
                    f"service_launched={mld.get('service_launched')}"
                )
    print("Checks:")
    for name, ok in report.checks.items():
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}")
    if report.failures:
        print("Failures:")
        for fail in report.failures:
            print(f"  - {fail}")
    print(
        f"Boundaries   : {report.scope_boundaries.get('execution_target', 'host_qemu_system_aarch64_virt')} only; "
        "network_isolated=True; boot_ready=False; suitable_for_device_deployment=False; "
        "pico4_hardware_booted=False; steamvr_executed=False"
    )
    if include_console:
        print("\n--- Guest Serial Console ---")
        print(report.console_output.rstrip("\n"))
        print("--- End Guest Serial Console ---")


def _cmd_boot_probe(args: argparse.Namespace) -> int:
    manifest = load_manifest(
        Path(args.manifest) if args.manifest else DEFAULT_MANIFEST_PATH
    )
    effective_timeout = args.timeout if args.timeout is not None else 30.0
    report = run_qemu_boot_probe(
        manifest,
        kernel_path=Path(args.kernel),
        initramfs_path=Path(args.initramfs),
        qemu_bin=args.qemu_bin,
        cpu=args.cpu,
        memory_mb=args.memory_mb,
        smp=args.smp,
        timeout_sec=effective_timeout,
        probe_mode=args.probe_mode,
        nonce=args.nonce,
        kernel_profile=args.kernel_profile,
        allow_unpinned_kernel=args.allow_unpinned_kernel,
        initramfs_provenance="caller_provided",
        expect_xr=args.enable_xr,
        workdir=Path(args.workdir) if args.workdir else None,
    )
    if args.format == "json":
        _emit_json(report.to_dict(include_console=args.include_console))
    else:
        _print_boot_report(report, include_console=args.include_console)
    return 0 if report.overall_passed else 2


def _cmd_run(args: argparse.Namespace) -> int:
    manifest = load_manifest(
        Path(args.manifest) if args.manifest else DEFAULT_MANIFEST_PATH
    )
    inputs_dir = Path(args.inputs_dir)
    kernel_override = Path(args.kernel) if args.kernel else None
    xr_probe_bin = Path(args.xr_probe_bin) if args.xr_probe_bin else None
    xr_mock_runtime = Path(args.xr_mock_runtime) if args.xr_mock_runtime else None
    xr_driver_probe_bin = (
        Path(args.xr_driver_probe_bin)
        if getattr(args, "xr_driver_probe_bin", None)
        else None
    )
    enable_ext4 = args.root_mode == "ext4"
    steamframe = bool(args.steamframe)

    if xr_driver_probe_bin is not None and not (
        enable_ext4 and steamframe and args.enable_xr
    ):
        raise RunnerError(
            "--xr-driver-probe-bin requires --root-mode ext4 --steamframe --enable-xr"
        )

    overlays: list[OverlayMountSpec] = [
        _parse_overlay_spec(item, verify_manifest=False)
        for item in (args.overlay_dir or [])
    ]
    overlays.extend(
        _parse_overlay_spec(item, verify_manifest=True)
        for item in (args.verified_overlay_dir or [])
    )

    if steamframe:
        if not enable_ext4:
            raise RunnerError("--steamframe requires --root-mode ext4")
        if overlays:
            raise RunnerError(
                "--overlay-dir and --verified-overlay-dir are not allowed in verified --steamframe mode"
            )
        if args.init_path is not None:
            raise RunnerError(
                f"--init-path cannot be overridden in verified --steamframe mode (PID 1 is pinned to {STEAMFRAME_INIT_PATH})"
            )
        if args.systemd_unit is not None:
            raise RunnerError(
                f"--systemd-unit cannot be overridden in verified --steamframe mode (target is pinned to {STEAMFRAME_SMOKE_TARGET})"
            )
        if args.allow_unpinned_kernel:
            raise RunnerError(
                "--allow-unpinned-kernel is not allowed in verified --steamframe mode"
            )
        effective_init_path = STEAMFRAME_INIT_PATH
        effective_systemd_unit: str | None = STEAMFRAME_SMOKE_TARGET
        effective_timeout = args.timeout if args.timeout is not None else 60.0
    else:
        effective_init_path = args.init_path if args.init_path is not None else "/init"
        effective_systemd_unit = args.systemd_unit
        effective_timeout = args.timeout if args.timeout is not None else 30.0
        if not enable_ext4 and (
            overlays
            or effective_init_path != "/init"
            or effective_systemd_unit is not None
        ):
            raise RunnerError(
                "--overlay-dir, --verified-overlay-dir, --init-path, and --systemd-unit require --root-mode ext4"
            )

    if args.enable_xr and (xr_probe_bin is None or xr_mock_runtime is None):
        raise RunnerError(
            "--enable-xr requires both --xr-probe-bin and --xr-mock-runtime paths"
        )

    effective_kp = args.kernel_profile
    if effective_kp is None and enable_ext4 and manifest.ext4_profile is not None:
        effective_kp = manifest.ext4_profile.default_kernel_profile

    if steamframe:
        verification = verify_steamframe_joint_inputs(
            manifest,
            inputs_dir,
            kernel_override=kernel_override,
            kernel_profile=effective_kp,
            allow_unpinned_kernel=False,
            enable_xr=args.enable_xr,
            xr_probe_bin=xr_probe_bin,
            xr_mock_runtime=xr_mock_runtime,
            xr_driver_probe_bin=xr_driver_probe_bin,
        )
    else:
        verification = verify_inputs(
            manifest,
            inputs_dir,
            kernel_override=kernel_override,
            kernel_profile=effective_kp,
            allow_unpinned_kernel=args.allow_unpinned_kernel,
            enable_xr=args.enable_xr,
            enable_ext4=enable_ext4,
            xr_probe_bin=xr_probe_bin,
            xr_mock_runtime=xr_mock_runtime,
        )
    if not verification.passed:
        if args.format == "json":
            _emit_json(
                {
                    "stage": "verify-inputs",
                    "verification": verification.to_dict(),
                    "overall_passed": False,
                }
            )
        else:
            print("Input verification failed:")
            for err in verification.errors:
                print(f"  - {err}")
        return 2

    assert verification.kernel_path is not None
    kernel_path = Path(verification.kernel_path)

    workdir_parent = Path(args.workdir) if args.workdir else None
    if workdir_parent is not None:
        try:
            workdir_parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise RunnerError(
                f"Failed creating workdir {workdir_parent}: {exc}"
            ) from exc

    with tempfile.TemporaryDirectory(
        prefix="frico-vm-run-", dir=workdir_parent
    ) as tmpdir:
        tmp_root = Path(tmpdir)
        if enable_ext4:
            ext4_path = tmp_root / "holo-core-rootfs.ext4"
            build_report = build_ext4_rootfs(
                manifest,
                inputs_dir,
                ext4_path,
                work_dir=tmp_root,
                kernel_override=kernel_override,
                kernel_profile=effective_kp,
                allow_unpinned_kernel=args.allow_unpinned_kernel,
                enable_xr=args.enable_xr,
                xr_probe_bin=xr_probe_bin,
                xr_mock_runtime=xr_mock_runtime,
                xr_driver_probe_bin=xr_driver_probe_bin,
                overlays=tuple(overlays),
                init_path=effective_init_path,
                steamframe=steamframe,
            )
            boot_report = run_qemu_boot_probe(
                manifest,
                kernel_path=kernel_path,
                ext4_root_path=ext4_path,
                qemu_bin=args.qemu_bin,
                cpu=args.cpu,
                memory_mb=args.memory_mb,
                smp=args.smp,
                timeout_sec=effective_timeout,
                probe_mode=args.probe_mode,
                nonce=args.nonce,
                kernel_profile=effective_kp,
                allow_unpinned_kernel=args.allow_unpinned_kernel,
                initramfs_provenance=(
                    "frico_system_ext4_steamframe_joint"
                    if steamframe
                    else "frico_system_ext4_run"
                ),
                expect_xr=args.enable_xr,
                expect_driver_smoke=(xr_driver_probe_bin is not None),
                expected_xr_fixture_digests=build_report.caller_xr_fixtures or None,
                init_path=effective_init_path,
                systemd_unit=effective_systemd_unit,
                workdir=tmp_root,
                steamframe=steamframe,
                expected_target_digests=build_report.target_member_digests
                if steamframe
                else None,
            )
            artifact_key = "ext4_rootfs"
        else:
            initramfs_path = tmp_root / "holo-core-initramfs.cpio.gz"
            build_report = build_initramfs(
                manifest,
                inputs_dir,
                initramfs_path,
                kernel_override=kernel_override,
                kernel_profile=effective_kp,
                allow_unpinned_kernel=args.allow_unpinned_kernel,
                enable_xr=args.enable_xr,
                xr_probe_bin=xr_probe_bin,
                xr_mock_runtime=xr_mock_runtime,
            )
            boot_report = run_qemu_boot_probe(
                manifest,
                kernel_path=kernel_path,
                initramfs_path=initramfs_path,
                qemu_bin=args.qemu_bin,
                cpu=args.cpu,
                memory_mb=args.memory_mb,
                smp=args.smp,
                timeout_sec=effective_timeout,
                probe_mode=args.probe_mode,
                nonce=args.nonce,
                kernel_profile=effective_kp,
                allow_unpinned_kernel=args.allow_unpinned_kernel,
                initramfs_provenance="verified_manifest_build",
                expect_xr=args.enable_xr,
                expected_xr_fixture_digests=build_report.caller_xr_fixtures or None,
                workdir=tmp_root,
            )
            artifact_key = "initramfs"

    if args.format == "json":
        payload = {
            "verification": verification.to_dict(),
            artifact_key: build_report.to_dict(),
            "boot_probe": boot_report.to_dict(include_console=args.include_console),
            "overall_passed": boot_report.overall_passed,
            "boot_ready": False,
            "suitable_for_device_deployment": False,
        }
        _emit_json(payload)
    else:
        _print_boot_report(boot_report, include_console=args.include_console)
    return 0 if boot_report.overall_passed else 2


def _print_native_boot_report(
    report: NativeBootReport, *, include_console: bool
) -> None:
    status = "PASS" if report.overall_passed else "FAIL"
    print(f"Frico Isolated ARM64 Unmodified Native Filesystem Boot Check: {status}")
    print("=" * 72)
    print(f"Bundle       : {report.bundle_dir}")
    print(
        f"Kernel       : {report.kernel_path} (sha256={report.kernel_sha256[:16]}...)"
    )
    print(
        f"Native Ext4  : {report.ext4_path} ({report.ext4_size_before} B, "
        f"before={report.ext4_sha256_before[:16]}..., after={report.ext4_sha256_after[:16]}..., "
        f"byte_identical={report.ext4_byte_identical})"
    )
    print(
        f"Emulator     : {report.qemu_binary} (-machine virt,gic-version=3 -cpu {report.cpu_model} "
        f"-smp {report.smp} -m {report.memory_mb}M -nic none)"
    )
    print(
        f"Outcome      : exit={report.qemu_exit_code} timed_out={report.timed_out} "
        f"elapsed={report.elapsed_seconds:.2f}s mode={report.probe_mode}"
    )
    gf = report.guest_fields
    if gf:
        print(
            f"Guest Kernel : {gf.get('FRICO_NATIVE_UNAME_S', '-')} {gf.get('FRICO_NATIVE_UNAME_R', '-')} "
            f"({gf.get('FRICO_NATIVE_UNAME_M', '-')}, pagesize={gf.get('FRICO_NATIVE_PAGESIZE', '-')}, "
            f"virt={gf.get('FRICO_NATIVE_DETECT_VIRT', '-')})"
        )
        print(
            f"Native PID 1 : {gf.get('FRICO_NATIVE_PID1_COMM', '-')} ({gf.get('FRICO_NATIVE_PID1_EXE', '-')}) "
            f"os={gf.get('FRICO_NATIVE_OS_ID', '-')}/{gf.get('FRICO_NATIVE_OS_CODENAME', '-')} "
            f"ok={gf.get('FRICO_NATIVE_OK_ACTIVE_STATE', '-')}/{gf.get('FRICO_NATIVE_OK_EXIT_STATUS', '-')} "
            f"fail={gf.get('FRICO_NATIVE_FAIL_ACTIVE_STATE', '-')}/{gf.get('FRICO_NATIVE_FAIL_EXIT_STATUS', '-')}"
        )
        if getattr(report, "ephemeral_overlay", False):
            print(
                f"Root Mount   : overlay={gf.get('FRICO_NATIVE_ROOT_FSTYPE', '-')} "
                f"lower={gf.get('FRICO_NATIVE_LOWER_FSTYPE', '-')}/{gf.get('FRICO_NATIVE_LOWER_BLOCK_DEV', '-')} "
                f"lower_opts={gf.get('FRICO_NATIVE_LOWER_OPTS', '-')} "
                f"lower_w_rc={gf.get('FRICO_NATIVE_LOWER_WRITE_RC', '-')} "
                f"ram_w_rc={gf.get('FRICO_NATIVE_OVERLAY_WRITE_RC', '-')} "
                f"run={gf.get('FRICO_NATIVE_RUN_FSTYPE', '-')}"
            )
        else:
            print(
                f"Root Mount   : fstype={gf.get('FRICO_NATIVE_ROOT_FSTYPE', '-')} "
                f"blk={gf.get('FRICO_NATIVE_ROOT_BLOCK_DEV', '-')} opts={gf.get('FRICO_NATIVE_ROOT_OPTS', '-')} "
                f"write_rc={gf.get('FRICO_NATIVE_ROOT_WRITE_RC', '-')} run={gf.get('FRICO_NATIVE_RUN_FSTYPE', '-')}"
            )
        print(
            f"Handshake    : sent={report.handshake_sent} nonce={report.nonce} "
            f"pong={gf.get('FRICO_VM_HANDSHAKE_PONG', '-')}"
        )
    sr: object = getattr(report, "system_services_report", None)
    if isinstance(sr, dict):
        su = sr.get("systemd_sysusers", {})
        lc = sr.get("ldconfig", {})
        rs = sr.get("systemd_random_seed", {})
        db = sr.get("dbus_broker", {})
        dl = sr.get("dbus_list_names", {})
        lg = sr.get("systemd_logind", {})
        print(
            f"Sys Services : sysusers={su.get('active_state')}/{su.get('sub_state')}(dbus={su.get('dbus_user_present')}) "
            f"ldconfig={lc.get('active_state')}/{lc.get('sub_state')}({lc.get('ld_so_cache_bytes')}B) "
            f"random-seed={rs.get('active_state')}/{rs.get('sub_state')}({rs.get('random_seed_bytes')}B)"
        )
        print(
            f"System D-Bus : broker={db.get('active_state')}/{db.get('sub_state')} "
            f"list_rc={dl.get('returncode')} names={dl.get('well_known_names')}"
        )
        queries = sr.get("system_dbus_service_queries", {})
        print(
            f"Bus Queries  : systemd1 Architecture={queries.get('systemd1', {}).get('status')} "
            f"login1 IdleHint={queries.get('login1', {}).get('status')} "
            f"logind={lg.get('active_state')}/{lg.get('sub_state')} "
            f"(target requested={lg.get('requested_by_target')})"
        )
    ld_ok = sum(1 for v in report.ld_list_results.values() if v.get("ok"))
    print(
        f"Native ELF ld: {ld_ok}/{len(report.ld_list_results)} clean via ld.so --list (executed=False)"
    )
    sc: object = getattr(report, "standalone_check_report", None)
    if isinstance(sc, dict):
        print(
            f"Standalone   : rc={sc.get('returncode')} ready={sc.get('ready')} "
            f"ordinary_user={sc.get('ordinary_user_ok')} runtime_dir={sc.get('runtime_dir_ok')} "
            f"board_identity={sc.get('board_identity_ok')} "
            f"failed={sc.get('checks_failed')}/{sc.get('checks_total')} launched={sc.get('launched')}"
        )
    if isinstance(report.external_monado_abi_report, dict):
        mc = report.external_monado_abi_report
        print(
            f"Ext Monado   : cls={mc.get('classification')} exts={mc.get('extension_count')} "
            f"create={mc.get('create_instance_result')} mock={mc.get('mock_runtime_present')} "
            f"live_inst={mc.get('live_instance_created')}"
        )
    if isinstance(report.external_driver_smoke_report, dict):
        dabi = report.external_driver_smoke_report.get("driver_monado_abi", {})
        bvit = report.external_driver_smoke_report.get("basalt_vit", {})
        print(
            f"Ext Driver   : ok={dabi.get('ok')} ifaces={dabi.get('reported_interface_count')} "
            f"unsupported_rc={dabi.get('unsupported_rc')} init_called={dabi.get('init_called')}"
        )
        print(
            f"Ext Basalt   : ok={bvit.get('ok')} vit={bvit.get('vit_version')} "
            f"exports={bvit.get('found_vit_export_count')} tracking_called={bvit.get('tracking_api_called')}"
        )
    if report.profile_gaps_observed:
        print("Profile Gaps Observed (honest non-masked findings):")
        for gap in report.profile_gaps_observed:
            print(f"  - {gap.get('gap')}: {gap.get('detail')}")
    print("Checks:")
    for name, ok in report.checks.items():
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}")
    if report.failures:
        print("Failures:")
        for fail in report.failures:
            print(f"  - {fail}")
    print(
        "Boundaries   : host_qemu_system_aarch64_virt only; native_ext4_mutated=False; "
        "systemd_pid1_substituted=False; mock_openxr_runtime_used=False; "
        "boot_ready=False; suitable_for_device_deployment=False; pico4_hardware_booted=False"
    )
    if include_console:
        print("\n--- Guest Serial Console ---")
        print(report.console_output.rstrip("\n"))
        print("--- End Guest Serial Console ---")


def _cmd_native_boot(args: argparse.Namespace) -> int:
    manifest = load_manifest(
        Path(args.manifest) if args.manifest else DEFAULT_MANIFEST_PATH
    )
    bundle_dir = Path(args.bundle_dir)
    inputs_dir = Path(args.inputs_dir)
    ext4_image = Path(args.ext4_image) if args.ext4_image else None
    ext4_manifest = Path(args.ext4_manifest) if args.ext4_manifest else None
    xr_probe_bin = Path(args.xr_probe_bin) if args.xr_probe_bin else None
    xr_driver_probe_bin = (
        Path(args.xr_driver_probe_bin) if args.xr_driver_probe_bin else None
    )
    ephemeral_overlay = bool(getattr(args, "ephemeral_overlay", False))

    if args.verify_only:
        ver = verify_native_boot_inputs(
            bundle_dir,
            inputs_dir,
            manifest=manifest,
            ext4_image=ext4_image,
            ext4_manifest_path=ext4_manifest,
            xr_probe_bin=xr_probe_bin,
            xr_driver_probe_bin=xr_driver_probe_bin,
            ephemeral_overlay=ephemeral_overlay,
        )
        if args.format == "json":
            _emit_json(ver.to_dict())
        else:
            status = "PASS" if ver.passed else "FAIL"
            mode_label = " [ephemeral-overlay]" if ephemeral_overlay else ""
            print(
                f"Frico Native Boot Pre-Check{mode_label}: {status} ({ver.bundle_dir})"
            )
            if ver.ext4_path:
                print(
                    f"  Native Ext4 : {ver.ext4_path} ({ver.ext4_size_bytes} B, "
                    f"entries={ver.ext4_entry_count}, sha256={(ver.ext4_sha256 or '-')[:16]}...)"
                )
            print(f"  LD Targets  : {len(ver.ld_list_targets)} native ARM64 ELF(s)")
            for gap in ver.static_profile_gaps:
                print(f"  [GAP] {gap['gap']}: {gap['detail']}")
            for err in ver.errors:
                print(f"  [FAIL] {err}")
        return 0 if ver.passed else 2

    report = run_native_filesystem_boot_check(
        bundle_dir,
        inputs_dir,
        manifest=manifest,
        ext4_image=ext4_image,
        ext4_manifest_path=ext4_manifest,
        xr_probe_bin=xr_probe_bin,
        xr_driver_probe_bin=xr_driver_probe_bin,
        qemu_bin=args.qemu_bin,
        cpu=args.cpu,
        memory_mb=args.memory_mb,
        smp=args.smp,
        timeout_sec=args.timeout,
        probe_mode=args.probe_mode,
        nonce=args.nonce,
        workdir=Path(args.workdir) if args.workdir else None,
        ephemeral_overlay=ephemeral_overlay,
    )
    if args.format == "json":
        payload = report.to_dict(include_console=args.include_console)
        payload["boot_ready"] = False
        payload["suitable_for_device_deployment"] = False
        _emit_json(payload)
    else:
        _print_native_boot_report(report, include_console=args.include_console)
    return 0 if report.overall_passed else 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="frico-vm",
        description=(
            "Frico isolated ARM64 QEMU system runtime harness for verifying authentic FOSS "
            "Holo Core aarch64 userspace (initramfs or direct read-only ext4 root via frico_system, "
            "with optional OpenXR loader integration) offline (host emulation only)."
        ),
    )
    parser.add_argument(
        "--version", action="version", version=f"frico-vm {__version__}"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    def add_common(p: argparse.ArgumentParser) -> None:
        p.add_argument(
            "--manifest",
            help="Path to pinned runtime manifest JSON (defaults to built-in manifest)",
        )
        p.add_argument(
            "--format", choices=("text", "json"), default="text", help="Output format"
        )

    def add_profile_opts(
        p: argparse.ArgumentParser,
        *,
        include_xr_bins: bool,
        include_root_mode: bool = False,
    ) -> None:
        if include_root_mode:
            p.add_argument(
                "--root-mode",
                choices=("initramfs", "ext4"),
                default="initramfs",
                help="Boot rootfs mode: 'initramfs' (baseline) or 'ext4' (direct RO NVMe ext4 via frico_system)",
            )
            p.add_argument(
                "--steamframe",
                action="store_true",
                help=(
                    "Joint verified ext4 mode: boot pinned PICO 4 7.2.0-pico4 kernel with authentic "
                    "Steam Frame systemd 257.7-2.2 PID 1, curated 12-package target/ overlay, and "
                    "optional OpenXR (simulation + no-runtime + real Monado client-ABI) checks"
                ),
            )
        p.add_argument(
            "--kernel-profile",
            default=None,
            help="Pinned kernel profile in manifest ('default', 'phoenix-7.2-15'; ext4 defaults to 'phoenix-7.2-15')",
        )
        p.add_argument(
            "--enable-xr",
            action="store_true",
            help="Enable optional Holo Core libopenxr_loader + Frico ARM64 OpenXR probe checks",
        )
        if include_xr_bins:
            p.add_argument(
                "--xr-probe-bin",
                help="Path to compiled ARM64 frico-xr-probe CLI binary",
            )
            p.add_argument(
                "--xr-mock-runtime",
                help="Path to compiled ARM64 libfrico_mock_openxr_runtime.so fixture",
            )
            if include_root_mode:
                p.add_argument(
                    "--xr-driver-probe-bin",
                    help=(
                        "Opt-in (--root-mode ext4 --steamframe --enable-xr): path to compiled ARM64 "
                        "frico-driver-smoke binary (OpenVR driver_monado.so factory + Basalt --vit + monado-service ld.so --list)"
                    ),
                )

    p_manifest = sub.add_parser(
        "manifest", help="Print the pinned upstream kernel + Holo Core manifest"
    )
    add_common(p_manifest)
    p_manifest.set_defaults(func=_cmd_manifest)

    p_verify = sub.add_parser(
        "verify-inputs",
        help="Verify local offline inputs against pinned SHA-256 digests",
    )
    add_common(p_verify)
    p_verify.add_argument(
        "--inputs-dir",
        required=True,
        help="Directory holding offline kernel and Holo Core packages",
    )
    p_verify.add_argument(
        "--kernel", help="Explicit ARM64 Linux kernel Image/Image.gz path"
    )
    p_verify.add_argument(
        "--allow-unpinned-kernel",
        action="store_true",
        help="Allow an alternate ARM64 Linux Image (still validates ARM64 Image header)",
    )
    add_profile_opts(p_verify, include_xr_bins=True, include_root_mode=True)
    p_verify.set_defaults(func=_cmd_verify_inputs)

    p_build = sub.add_parser(
        "build-initramfs",
        help="Build a deterministic fresh-only cpio.gz initramfs offline",
    )
    add_common(p_build)
    p_build.add_argument(
        "--inputs-dir", required=True, help="Directory holding verified offline inputs"
    )
    p_build.add_argument(
        "--output", required=True, help="Fresh destination path for .cpio.gz initramfs"
    )
    p_build.add_argument(
        "--kernel", help="Explicit ARM64 Linux kernel Image/Image.gz path"
    )
    p_build.add_argument("--allow-unpinned-kernel", action="store_true")
    add_profile_opts(p_build, include_xr_bins=True)
    p_build.set_defaults(func=_cmd_build_initramfs)

    def add_qemu_opts(p: argparse.ArgumentParser) -> None:
        p.add_argument(
            "--qemu-bin", help="Explicit qemu-system-aarch64 executable path"
        )
        p.add_argument(
            "--cpu",
            choices=ALLOWED_CPUS,
            default="cortex-a76",
            help="QEMU ARM64 CPU model",
        )
        p.add_argument(
            "--memory-mb",
            type=int,
            default=None,
            help="Guest RAM in MiB (128..1024; defaults to kernel profile recommendation)",
        )
        p.add_argument("--smp", type=int, default=2, help="Guest vCPU count (1..4)")
        p.add_argument(
            "--timeout",
            type=float,
            default=None,
            help="Wall-clock timeout in seconds (1..120; defaults to 60 in --steamframe mode, else 30)",
        )
        p.add_argument(
            "--probe-mode",
            choices=ALLOWED_PROBE_MODES,
            default="normal",
            help="Guest probe mode",
        )
        p.add_argument(
            "--nonce",
            help="Explicit serial handshake nonce (defaults to random per-run token)",
        )
        p.add_argument(
            "--include-console",
            action="store_true",
            help="Include raw guest serial output",
        )
        p.add_argument(
            "--workdir",
            help="Parent directory for temporary files (cleaned up automatically)",
        )
        p.add_argument("--allow-unpinned-kernel", action="store_true")

    p_boot = sub.add_parser(
        "boot-probe",
        help="Boot a prebuilt initramfs + verified kernel in isolated QEMU ARM64",
    )
    add_common(p_boot)
    p_boot.add_argument(
        "--kernel",
        required=True,
        help="ARM64 Linux kernel Image/Image.gz path (verified before boot)",
    )
    p_boot.add_argument(
        "--initramfs",
        required=True,
        help="Caller-provided prebuilt initramfs .cpio.gz path",
    )
    add_profile_opts(p_boot, include_xr_bins=False)
    add_qemu_opts(p_boot)
    p_boot.set_defaults(func=_cmd_boot_probe)

    p_run = sub.add_parser(
        "run",
        help="Offline verify inputs, assemble temporary initramfs or ext4 root, boot isolated QEMU ARM64, verify, and clean up",
    )
    add_common(p_run)
    p_run.add_argument(
        "--inputs-dir",
        required=True,
        help="Directory holding offline kernel and package inputs",
    )
    p_run.add_argument(
        "--kernel", help="Explicit ARM64 Linux kernel Image/Image.gz path"
    )
    add_profile_opts(p_run, include_xr_bins=True, include_root_mode=True)
    p_run.add_argument(
        "--overlay-dir",
        action="append",
        help="Ext4 mode hook: optional local overlay DIR[:TARGET_PREFIX] (e.g. future systemd unit/target overlay)",
    )
    p_run.add_argument(
        "--verified-overlay-dir",
        action="append",
        help="Ext4 mode hook: optional MANIFEST.sha256-verified overlay DIR[:TARGET_PREFIX]",
    )
    p_run.add_argument(
        "--init-path",
        default=None,
        help="Ext4 mode hook: PID 1 path passed via init= (default: /init; pinned to /usr/lib/systemd/systemd in --steamframe mode)",
    )
    p_run.add_argument(
        "--systemd-unit",
        default=None,
        help="Ext4 mode hook: optional systemd.unit=<UNIT> kernel parameter for future systemd boots",
    )
    add_qemu_opts(p_run)
    p_run.set_defaults(func=_cmd_run)

    p_native = sub.add_parser(
        "native-boot",
        help=(
            "Boot an already-verified unmodified Frico native board bundle + clean ARM64 ext4 "
            "read-only under isolated QEMU with external ephemeral bootstrap instrumentation"
        ),
    )
    add_common(p_native)
    p_native.add_argument(
        "--bundle-dir",
        required=True,
        help="Path to verified private Frico native board bundle directory (frico_native)",
    )
    p_native.add_argument(
        "--inputs-dir",
        required=True,
        help="Directory holding pinned Holo Core busybox + glibc archives for external ephemeral initramfs only",
    )
    p_native.add_argument(
        "--ext4-image",
        help="Optional explicit clean native ext4 image path (requires --ext4-manifest when bundle lacks rootfs/)",
    )
    p_native.add_argument(
        "--ext4-manifest",
        help="Paired frico_system manifest JSON for --ext4-image",
    )
    p_native.add_argument(
        "--xr-probe-bin",
        help="Opt-in external ARM64 frico-xr-probe binary (staged strictly in ephemeral /run tmpfs, no mock runtime)",
    )
    p_native.add_argument(
        "--xr-driver-probe-bin",
        help="Opt-in external ARM64 frico-driver-smoke binary (staged strictly in ephemeral /run tmpfs)",
    )
    p_native.add_argument(
        "--ephemeral-overlay",
        action="store_true",
        help=(
            "Opt-in: mount an EMPTY guest RAM tmpfs upper/work overlay over the strictly read-only "
            "NVMe ext4 lower disk to exercise real systemd-sysusers, ldconfig, systemd-random-seed, "
            "system D-Bus (including systemd1/login1 when supported), and unprivileged DynamicUser "
            "standalone --check without mutating the disk"
        ),
    )
    p_native.add_argument(
        "--verify-only",
        action="store_true",
        help="Verify native bundle, ext4 cleanliness, kernel pin, and bootstrap inputs offline without booting QEMU",
    )
    p_native.add_argument(
        "--qemu-bin", help="Explicit qemu-system-aarch64 executable path"
    )
    p_native.add_argument(
        "--cpu", choices=ALLOWED_CPUS, default="cortex-a76", help="QEMU ARM64 CPU model"
    )
    p_native.add_argument(
        "--memory-mb",
        type=int,
        default=512,
        help="Guest RAM in MiB (128..1024; default 512)",
    )
    p_native.add_argument("--smp", type=int, default=2, help="Guest vCPU count (1..4)")
    p_native.add_argument(
        "--timeout",
        type=float,
        default=60.0,
        help="Wall-clock timeout in seconds (1..120; default 60)",
    )
    p_native.add_argument(
        "--probe-mode",
        choices=ALLOWED_PROBE_MODES,
        default="normal",
        help="Guest probe mode",
    )
    p_native.add_argument(
        "--nonce",
        help="Explicit serial handshake nonce (defaults to random per-run token)",
    )
    p_native.add_argument(
        "--include-console", action="store_true", help="Include raw guest serial output"
    )
    p_native.add_argument(
        "--workdir",
        help="Parent directory for temporary ephemeral files (cleaned up automatically)",
    )
    p_native.set_defaults(func=_cmd_native_boot)
    configure_native_disk_cli(
        sub.add_parser("native-disk", help="Package and boot a pinned native QEMU disk")
    )
    configure_session_disk_cli(
        sub.add_parser(
            "session-disk", help="Package and boot a pinned ARM64 XR and audio session"
        )
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (
        ManifestError,
        InitramfsError,
        Ext4RootError,
        NativeBootError,
        RunnerError,
    ) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
