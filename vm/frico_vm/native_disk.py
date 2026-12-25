# SPDX-License-Identifier: MIT
"""Package and boot a pinned, read-only Frico disk under QEMU ARM64 firmware."""

from __future__ import annotations

import argparse
from collections.abc import Generator
from contextlib import contextmanager
import hashlib
from importlib import import_module
import json
import os
from pathlib import Path
import secrets
import stat
import tempfile
from typing import Any, BinaryIO, TypedDict, cast

from ._native_boot_contract import (
    DSP_HELPER_REL,
    MAX_MANIFEST_JSON_BYTES,
    MAX_NATIVE_EXT4_BYTES,
    NATIVE_BOOT_TARGET,
    NATIVE_KEY_DIGEST_CHECKS,
    NATIVE_LD_LIST_BASE_TARGETS,
    NATIVE_LD_LIST_XR_EXTENDED_TARGETS,
    NativeBootError,
    NativeBootVerification,
    _repo_root,
)
from ._native_disk_image import (
    MAX_DISK_SIZE,
    ROOT_OFFSET,
    SOURCE_DATE_EPOCH,
    TAIL_SIZE,
    _tool,
    build_boot_partition,
    build_gpt_disk,
    digest_span,
    sealed_snapshot,
    verify_gpt_disk,
)
from ._stream_digest import sha256_stream
from .guest_compose import SHA256, ComposeError, directory, read_at, regular_at, stamp
from .guest_compose_btrfs import _kernel_image
from .manifest import load_manifest
from .native_boot import (
    _import_frico_xr_driver_smoke,
    _run_native_serial,
    build_native_bootstrap_initramfs,
    evaluate_native_boot_console,
    verify_native_boot_inputs,
)

DISK_FILENAME = "frico-native-qemu.img"
MANIFEST_FILENAME = "manifest.json"
SCHEMA = "frico.native-qemu-disk.v1"
# Debian Trixie u-boot-qemu 2025.01-3+deb13u1, qemu_arm64/u-boot.bin.
FIRMWARE_SHA256 = "677348582906a57601d7252dbf31e3195284ce0dbf759228698f85e1625031c0"
FIRMWARE_SIZE = 1156912
MANIFEST_LIMIT = 16 * 1024
INITRAMFS_LIMIT = 16 * 1024 * 1024
_QEMU = "/usr/bin/qemu-system-aarch64"
_SCOPE = {
    "boot_ready": False,
    "flashable_image": False,
    "pico4_hardware_booted": False,
    "suitable_for_device_deployment": False,
}
_GUEST_CAPABILITIES = frozenset(
    {
        "has_mount_binary",
        "has_ld_so_cache",
        "has_empty_machine_id_mountpoint",
        "has_dsp_runtime_helper",
        "has_standalone_session",
    }
)
_CMDLINE = (
    f"console=ttyAMA0,115200 panic=-1 rdinit=/init systemd.unit={NATIVE_BOOT_TARGET} "
    "systemd.log_target=console systemd.log_level=info systemd.show_status=true "
    "systemd.crash_reboot=no loglevel=4 FRICO_VM_PROBE_MODE=normal"
)
_SCRIPT_FIT = f"""\
/dts-v1/;
/ {{
    description = "Frico native QEMU disk";
    timestamp = <{SOURCE_DATE_EPOCH}>;
    #address-cells = <1>;
    images {{
        boot-script {{
            description = "Load the pinned Frico kernel and bootstrap from NVMe";
            data = /incbin/("boot.cmd");
            type = "script";
            arch = "arm64";
            compression = "none";
        }};
    }};
    configurations {{
        default = "frico";
        frico {{
            script = "boot-script";
        }};
    }};
}};
"""


class DiskManifest(TypedDict):
    schema: str
    boot_ready: bool
    flashable_image: bool
    pico4_hardware_booted: bool
    suitable_for_device_deployment: bool
    firmware_sha256: str
    bundle_manifest_sha256: str
    disk_sha256: str
    disk_size_bytes: int
    boot_partition_sha256: str
    kernel_sha256: str
    initramfs_sha256: str
    boot_script_sha256: str
    root_sha256: str
    root_size_bytes: int
    profile_capabilities: dict[str, bool]
    expected_guest_digests: dict[str, str]
    ld_list_targets: list[str]
    static_profile_gaps: list[dict[str, str]]


def _json_bytes(doc: DiskManifest) -> bytes:
    return (json.dumps(doc, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def _pin(value: object) -> bool:
    return isinstance(value, str) and SHA256.fullmatch(value) is not None


def _parse_manifest(raw: bytes, expected_sha: str) -> DiskManifest:
    if not _pin(expected_sha) or hashlib.sha256(raw).hexdigest() != expected_sha:
        raise NativeBootError("Native disk manifest SHA-256 mismatch")
    try:
        doc = json.loads(raw)
        if (
            not isinstance(doc, dict)
            or doc.keys() != DiskManifest.__annotations__.keys()
            or doc["schema"] != SCHEMA
            or any(doc[key] is not False for key in _SCOPE)
            or any(
                not _pin(value) for key, value in doc.items() if key.endswith("_sha256")
            )
            or doc["firmware_sha256"] != FIRMWARE_SHA256
            or _json_bytes(doc) != raw
        ):
            raise ValueError
        root_size = doc["root_size_bytes"]
        if (
            type(root_size) is not int
            or not 4096 <= root_size <= MAX_NATIVE_EXT4_BYTES
            or root_size % 4096
            or type(doc["disk_size_bytes"]) is not int
            or doc["disk_size_bytes"] != ROOT_OFFSET + root_size + TAIL_SIZE
        ):
            raise ValueError
        caps = doc["profile_capabilities"]
        digests = doc["expected_guest_digests"]
        targets = doc["ld_list_targets"]
        gaps = doc["static_profile_gaps"]
        required = {path for path, _, req in NATIVE_KEY_DIGEST_CHECKS if req}
        allowed = {path for path, _, _ in NATIVE_KEY_DIGEST_CHECKS}
        allowed_targets = (
            NATIVE_LD_LIST_BASE_TARGETS + NATIVE_LD_LIST_XR_EXTENDED_TARGETS
        )
        if (
            not isinstance(caps, dict)
            or caps.keys() != _GUEST_CAPABILITIES
            or any(type(value) is not bool for value in caps.values())
            or not caps["has_mount_binary"]
            or not caps["has_empty_machine_id_mountpoint"]
            or not caps["has_dsp_runtime_helper"]
            or caps["has_standalone_session"]
            or not isinstance(digests, dict)
            or not (required | {DSP_HELPER_REL}) <= digests.keys() <= allowed
            or any(not _pin(value) for value in digests.values())
            or not isinstance(targets, list)
            or any(target not in allowed_targets for target in targets)
            or targets != [target for target in allowed_targets if target in targets]
            or not set(NATIVE_LD_LIST_BASE_TARGETS) <= set(targets)
            or not isinstance(gaps, list)
            or any(
                not isinstance(gap, dict)
                or gap.keys() != {"gap", "detail"}
                or any(not isinstance(value, str) for value in gap.values())
                for gap in gaps
            )
        ):
            raise ValueError
    except (UnicodeError, TypeError, ValueError, RecursionError) as exc:
        raise NativeBootError("Invalid native disk manifest") from exc
    return cast("DiskManifest", doc)


def _boot_script(kernel_size: int, initramfs_size: int) -> bytes:
    # The stock ramdisk address overlaps the 142 MB Image. Keep the disk's load
    # regions separate in 768 MiB virt RAM.
    base = 0x44000000
    ramdisk = 0x55000000
    if not 0 < kernel_size <= ramdisk - base:
        raise NativeBootError("Native kernel exceeds the firmware load region")
    return (
        f"setenv bootargs '{_CMDLINE}'\n"
        f"if load nvme 0:1 {base:x} /Image {kernel_size:x}"
        f' && test "${{filesize}}" = "{kernel_size:x}"; then\n'
        f"  if load nvme 0:1 {ramdisk:x} /bootstrap.cpio.gz {initramfs_size:x}"
        f' && test "${{filesize}}" = "{initramfs_size:x}"; then\n'
        f"    booti {base:x} {ramdisk:x}:${{filesize}} 0x40000000\n"
        "  fi\n"
        "fi\n"
        "echo Frico native disk boot failed\n"
        "reset\n"
    ).encode("ascii")


def _build_boot_script(output: Path, kernel_size: int, initramfs_size: int) -> str:
    return _compile_boot_script(output, _boot_script(kernel_size, initramfs_size))


def _compile_boot_script(output: Path, script: bytes) -> str:
    """Compile the fixed disk script as a standard U-Boot FIT with stock dtc."""
    text = output.with_name("boot.cmd")
    definition = output.with_name("boot.its")
    text.write_bytes(script)
    definition.write_text(_SCRIPT_FIT, encoding="ascii")
    _tool("/usr/bin/dtc", "-I", "dts", "-O", "dtb", "-o", str(output), str(definition))
    if not 0 < output.stat().st_size <= 4096:
        raise NativeBootError("U-Boot script exceeds the fixed FIT bound")
    return hashlib.sha256(output.read_bytes()).hexdigest()


def _verify_build_inputs(
    bundle: Path, inputs: Path, bundle_pin: str
) -> NativeBootVerification:
    if not _pin(bundle_pin):
        raise NativeBootError("A reviewed native bundle manifest SHA-256 is required")
    with directory(bundle) as parent:
        raw, _ = read_at(parent, "manifest.json", MAX_MANIFEST_JSON_BYTES)
    if hashlib.sha256(raw).hexdigest() != bundle_pin:
        raise NativeBootError("Native bundle manifest SHA-256 mismatch")
    verified = verify_native_boot_inputs(bundle, inputs)
    if not verified.passed or verified.bundle_manifest_sha256 != bundle_pin:
        raise NativeBootError(
            "Native bundle/input verification failed: " + "; ".join(verified.errors)
        )
    record = json.loads(raw)["combined_rootfs"]
    if any(
        record[key] is not False
        for key in (
            "allow_overlay_replace_used",
            "includes_manager_profile",
            "includes_standalone_session",
            "includes_wifi_overlay",
            "includes_audio_overlay",
        )
    ) or not all(
        verified.profile_capabilities.get(key) is True
        for key in (
            "has_mount_binary",
            "has_empty_machine_id_mountpoint",
            "has_xr_extended_libs",
            "has_dbus_system_bus",
            "has_mutable_boot_tools",
            "has_dsp_runtime_helper",
        )
    ):
        raise NativeBootError(
            "Native disk requires the verified default pico4-runtime root"
        )
    return verified


def _assemble(
    verified: NativeBootVerification, inputs: Path, output: Path, bundle_pin: str
) -> str:
    assert verified.kernel_path is not None and verified.ext4_path is not None
    assert verified.ext4_sha256 is not None
    with tempfile.TemporaryDirectory(prefix="build-", dir=output) as temp:
        scratch = Path(temp)
        kernel, initramfs = scratch / "Image", scratch / "bootstrap.cpio.gz"
        script = scratch / "boot.scr"
        _kernel_image(Path(verified.kernel_path), kernel)
        _, initramfs_sha, initramfs_size, _ = build_native_bootstrap_initramfs(
            load_manifest(),
            inputs,
            initramfs,
            expected_digest_paths=tuple(sorted(verified.expected_guest_digests)),
            ld_list_targets=verified.ld_list_targets,
            has_dsp_runtime_helper=True,
            gpt_root=True,
        )
        if not 0 < initramfs_size <= INITRAMFS_LIMIT:
            raise NativeBootError("Native bootstrap exceeds its firmware load region")
        script_sha = _build_boot_script(script, kernel.stat().st_size, initramfs_size)
        with kernel.open("rb") as stream:
            kernel_sha = sha256_stream(stream)
        boot_partition = scratch / "boot.ext2"
        boot_sha = build_boot_partition(
            kernel,
            (script, initramfs),
            boot_partition,
            f"{kernel_sha}/{initramfs_sha}/{script_sha}",
        )
        disk = output / DISK_FILENAME
        disk_sha = build_gpt_disk(
            disk,
            boot_partition,
            Path(verified.ext4_path),
            boot_sha=boot_sha,
            root_sha=verified.ext4_sha256,
            root_size=verified.ext4_size_bytes,
        )
    doc = DiskManifest(
        schema=SCHEMA,
        boot_ready=False,
        flashable_image=False,
        pico4_hardware_booted=False,
        suitable_for_device_deployment=False,
        firmware_sha256=FIRMWARE_SHA256,
        bundle_manifest_sha256=bundle_pin,
        disk_sha256=disk_sha,
        disk_size_bytes=disk.stat().st_size,
        boot_partition_sha256=boot_sha,
        kernel_sha256=kernel_sha,
        initramfs_sha256=initramfs_sha,
        boot_script_sha256=script_sha,
        root_sha256=verified.ext4_sha256,
        root_size_bytes=verified.ext4_size_bytes,
        profile_capabilities={
            key: verified.profile_capabilities[key] for key in _GUEST_CAPABILITIES
        },
        expected_guest_digests=verified.expected_guest_digests,
        ld_list_targets=list(verified.ld_list_targets),
        static_profile_gaps=list(verified.static_profile_gaps),
    )
    raw = _json_bytes(doc)
    manifest_sha = hashlib.sha256(raw).hexdigest()
    _parse_manifest(raw, manifest_sha)
    (output / MANIFEST_FILENAME).write_bytes(raw)
    for name in (DISK_FILENAME, MANIFEST_FILENAME):
        (output / name).chmod(0o400)
    return manifest_sha


def build_native_disk(
    bundle: Path, inputs: Path, output: Path, *, bundle_manifest_sha256: str
) -> str:
    """Build the package once, from reviewed offline native inputs only."""
    output = output.absolute()
    try:
        if not output.name or output.is_relative_to(_repo_root()):
            raise NativeBootError("Use a new output directory outside the source tree")
        verified = _verify_build_inputs(bundle, inputs, bundle_manifest_sha256)
        with directory(output.parent) as parent:
            os.mkdir(output.name, 0o700, dir_fd=parent)
        try:
            return _assemble(verified, inputs, output, bundle_manifest_sha256)
        except BaseException:
            for name in (DISK_FILENAME, MANIFEST_FILENAME):
                (output / name).unlink(missing_ok=True)
            output.rmdir()
            raise
    except (ComposeError, OSError) as exc:
        raise NativeBootError(f"Cannot build native QEMU disk: {exc}") from exc


def _private_member(stream: BinaryIO) -> os.stat_result:
    st = os.fstat(stream.fileno())
    if (
        st.st_uid != os.geteuid()
        or st.st_nlink != 1
        or stat.S_IMODE(st.st_mode) not in (0o400, 0o600)
    ):
        raise NativeBootError("Expected a private native disk set member")
    return st


@contextmanager
def _open_disk_set(
    package: Path, manifest_sha: str, firmware: Path
) -> Generator[tuple[DiskManifest, BinaryIO, BinaryIO], None, None]:
    try:
        with directory(package) as parent, directory(firmware.parent) as fw_parent:
            st = os.fstat(parent)
            if (
                st.st_uid != os.geteuid()
                or stat.S_IMODE(st.st_mode) not in (0o700, 0o500)
                or set(os.listdir(parent)) != {DISK_FILENAME, MANIFEST_FILENAME}
            ):
                raise NativeBootError("Expected a private native disk set")
            with (
                regular_at(parent, MANIFEST_FILENAME, failure="not_manifest") as man,
                regular_at(parent, DISK_FILENAME, failure="not_native_disk") as disk,
                regular_at(fw_parent, firmware.name, failure="not_firmware") as bios,
            ):
                expected_length = _private_member(man).st_size
                before = stamp(man)
                raw = man.read(MANIFEST_LIMIT + 1)
                if (
                    len(raw) != expected_length
                    or len(raw) > MANIFEST_LIMIT
                    or stamp(man) != before
                ):
                    raise NativeBootError(
                        "Native disk manifest changed or is too large"
                    )
                doc = _parse_manifest(raw, manifest_sha)
                disk_size = _private_member(disk).st_size
                if (
                    disk_size != doc["disk_size_bytes"]
                    or disk_size > MAX_DISK_SIZE
                    or stamp(bios)[2] != FIRMWARE_SIZE
                ):
                    raise NativeBootError("Invalid native disk or stock firmware file")
                with (
                    sealed_snapshot(
                        bios, size=FIRMWARE_SIZE, sha256=FIRMWARE_SHA256
                    ) as fw,
                    sealed_snapshot(
                        disk, size=disk_size, sha256=doc["disk_sha256"]
                    ) as fd,
                ):
                    verify_gpt_disk(
                        fd,
                        boot_sha=doc["boot_partition_sha256"],
                        root_sha=doc["root_sha256"],
                        root_size=doc["root_size_bytes"],
                    )
                    yield doc, fd, fw
    except (ComposeError, OSError) as exc:
        raise NativeBootError(f"Cannot open pinned native QEMU disk: {exc}") from exc


def _firmware_qemu_command(
    disk_fd: int, firmware_fd: int, *, session: bool = False
) -> list[str]:
    block_file = json.dumps(
        {
            "driver": "file",
            "node-name": "frico-native-file",
            "filename": "/dev/fdset/1",
            "read-only": True,
        }
    )
    block_raw = json.dumps(
        {
            "driver": "raw",
            "node-name": "frico-native-raw",
            "file": "frico-native-file",
            "read-only": True,
        }
    )
    return [
        _QEMU,
        "-accel",
        "tcg,thread=single",
        "-machine",
        "virt,gic-version=3",
        "-cpu",
        "cortex-a76",
        "-smp",
        "2",
        "-m",
        "2816M" if session else "768M",
        "-nodefaults",
        "-no-user-config",
        "-nographic",
        "-display",
        "none",
        "-monitor",
        "none",
        "-serial",
        "stdio",
        "-nic",
        "none",
        "-no-reboot",
        "-bios",
        f"/proc/self/fd/{firmware_fd}",
        "-add-fd",
        f"fd={disk_fd},set=1",
        "-blockdev",
        block_file,
        "-blockdev",
        block_raw,
        "-device",
        "nvme,id=nvme0,serial=frico-native-gpt",
        "-device",
        "nvme-ns,drive=frico-native-raw,bus=nvme0,nsid=1",
    ]


def verify_native_disk(
    package: Path, *, manifest_sha256: str, firmware: Path
) -> DiskManifest:
    with _open_disk_set(package, manifest_sha256, firmware) as (doc, _, _):
        return doc


def boot_native_disk(
    package: Path,
    *,
    manifest_sha256: str,
    firmware: Path,
    timeout: float = 80,
    include_console: bool = False,
) -> dict[str, Any]:
    if not 1 <= timeout <= 120:
        raise NativeBootError("QEMU timeout must be 1 to 120 seconds")
    nonce = f"frico-{secrets.token_hex(8)}"
    with _open_disk_set(package, manifest_sha256, firmware) as (doc, disk, fw):
        try:
            driver_report = import_module("frico_xr_driver._smoke_report")
        except ModuleNotFoundError as exc:
            if exc.name != "frico_xr_driver":
                raise NativeBootError(
                    "Native linkage report parser is unavailable"
                ) from exc
            driver_report = _import_frico_xr_driver_smoke()
        command = _firmware_qemu_command(disk.fileno(), fw.fileno())
        try:
            serial = _run_native_serial(
                command,
                nonce=nonce,
                timeout=timeout,
                fds=(disk.fileno(), fw.fileno()),
                cwd=Path("/"),
                gpt_root=True,
            )
        finally:
            disk_sha_after = digest_span(disk, 0, doc["disk_size_bytes"])
            root_sha_after = digest_span(disk, ROOT_OFFSET, doc["root_size_bytes"])
    parsed, checks, failures, gaps, _, ld_results, _, _ = evaluate_native_boot_console(
        serial.console,
        truncated=serial.truncated,
        nonce=nonce,
        handshake_sent=serial.handshake_sent,
        qemu_exit_code=serial.exit_code,
        timed_out=serial.timed_out,
        ext4_sha256_before=doc["root_sha256"],
        ext4_sha256_after=root_sha_after,
        ext4_size_before=doc["root_size_bytes"],
        ext4_size_after=doc["root_size_bytes"],
        profile_capabilities=doc["profile_capabilities"],
        expected_guest_digests=doc["expected_guest_digests"],
        ld_list_targets=tuple(doc["ld_list_targets"]),
        static_profile_gaps=tuple(doc["static_profile_gaps"]),
        driver_smoke_mod=driver_report,
        gpt_root=True,
    )
    disk_identical = disk_sha_after == doc["disk_sha256"]
    checks["whole_gpt_disk_unchanged"] = disk_identical
    report: dict[str, Any] = {
        **_SCOPE,
        "overall_passed": all(checks.values()) and not failures,
        "checks": checks,
        "failures": list(failures)
        + ([] if disk_identical else ["Whole GPT disk changed"]),
        "qemu_command": command,
        "qemu_exit_code": serial.exit_code,
        "timed_out": serial.timed_out,
        "guest_fields": parsed.fields,
        "profile_gaps_observed": gaps,
        "ld_list_results": ld_results,
        "firmware_sha256": doc["firmware_sha256"],
        "disk_sha256_before": doc["disk_sha256"],
        "disk_sha256_after": disk_sha_after,
        "root_sha256_before": doc["root_sha256"],
        "root_sha256_after": root_sha_after,
        "disk_byte_identical": disk_identical,
        "root_byte_identical": root_sha_after == doc["root_sha256"],
        "network_isolated": True,
        "disk_read_only": True,
        "ephemeral_ram_overlay_used": False,
    }
    if include_console:
        report["console_output"] = serial.console
    return report


def _cli(args: argparse.Namespace) -> int:
    if args.operation == "build":
        pin = build_native_disk(
            args.bundle_dir,
            args.inputs_dir,
            args.output,
            bundle_manifest_sha256=args.bundle_manifest_sha256,
        )
        result: dict[str, Any] = {**_SCOPE, "manifest_sha256": pin}
    else:
        options = {
            "manifest_sha256": args.manifest_sha256,
            "firmware": args.firmware,
        }
        if args.operation == "verify":
            result = {"verified": True, **verify_native_disk(args.disk_set, **options)}
        else:
            result = boot_native_disk(
                args.disk_set,
                timeout=args.timeout,
                include_console=args.include_console,
                **options,
            )
    print(json.dumps(result, sort_keys=True, indent=2))
    return 2 if result.get("overall_passed") is False else 0


def configure_native_disk_cli(parser: argparse.ArgumentParser) -> None:
    commands = parser.add_subparsers(dest="operation", required=True)
    builder = commands.add_parser("build", help="Build a pinned offline QEMU disk set")
    builder.add_argument("--bundle-dir", required=True, type=Path)
    builder.add_argument("--bundle-manifest-sha256", required=True)
    builder.add_argument("--inputs-dir", required=True, type=Path)
    builder.add_argument("--output", required=True, type=Path)
    verify = commands.add_parser(
        "verify", help="Verify the disk set and stock firmware"
    )
    boot = commands.add_parser("boot", help="Boot the independently pinned disk set")
    for command in (verify, boot):
        command.add_argument("--disk-set", required=True, type=Path)
        command.add_argument("--manifest-sha256", required=True)
        command.add_argument("--firmware", required=True, type=Path)
    boot.add_argument("--timeout", type=float, default=80)
    boot.add_argument("--include-console", action="store_true")
    for command in (builder, verify, boot):
        command.set_defaults(func=_cli)
