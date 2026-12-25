# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Assemble the explicitly approved combined native rootfs with frico_system."""

from __future__ import annotations

from contextlib import ExitStack
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from types import ModuleType
from typing import Any

from . import _pico_driver
from ._bundle_files import ROOTFS_IMAGE, ROOTFS_MANIFEST, BundleBuildError

_INIT_LINK = "../lib/systemd/systemd"


def _check_native_init(manifest: dict[str, Any]) -> None:
    """Check the actual verified image entries, without following any host link."""
    entries = {item["path"]: item for item in manifest["entries"]}
    for path, target in (("/sbin", "usr/bin"), ("/usr/bin/init", _INIT_LINK)):
        link = entries.get(path, {})
        if link.get("kind") != "symlink" or link.get("linkname") != target:
            raise BundleBuildError(f"Invalid native init link: {path}")
    # The VFS rejects non-directory ancestors. Require the fixed destination
    # itself to be the ARM64 executable, never another link or an interpreter.
    init = entries.get("/usr/lib/systemd/systemd", {})
    elf = init.get("elf", {})
    if (
        init.get("kind") != "file"
        or not int(init["mode"], 8) & 0o111
        or elf.get("arch") != "aarch64"
        or elf.get("bits") != 64
        or elf.get("endian") != "little"
        or elf.get("e_type") not in (2, 3)
    ):
        raise BundleBuildError("Native /sbin/init requires an executable ARM64 systemd")


def _assemble_combined_rootfs(
    *,
    root_fd: int,
    out_abs: Path,
    base_abs: Path,
    target_out_dir: Path,
    work_abs: Path | None,
    include_manager: bool,
    include_standalone_session: bool,
    include_wifi: bool,
    audio_manifest: dict[str, Any] | None,
    pico_only_driver: Path | None,
    allow_overlay_replace: bool,
    max_json_bytes: int,
    sys_assembler: ModuleType,
    sys_integrity: ModuleType,
) -> dict[str, Any]:
    """Build and describe the verified ext4 after the caller's comparison gates."""
    os.mkdir("rootfs", 0o700, dir_fd=root_fd)
    ext4_path = out_abs / ROOTFS_IMAGE
    ext4_man_path = out_abs / ROOTFS_MANIFEST
    overlay_specs = [
        sys_assembler.DirectoryLayerSpec(
            path=target_out_dir / "overlay",
            layer_kind="overlay",
            preserve_host_ownership=False,
            default_uid=0,
            default_gid=0,
        )
    ]
    if include_manager:
        overlay_specs.append(
            sys_assembler.DirectoryLayerSpec(
                path=out_abs / "manager-profile" / "overlay",
                layer_kind="overlay",
                preserve_host_ownership=False,
                default_uid=0,
                default_gid=0,
            )
        )
    if include_wifi:
        overlay_specs.append(
            sys_assembler.DirectoryLayerSpec(
                path=out_abs / "wifi-overlay" / "overlay",
                layer_kind="overlay",
                preserve_host_ownership=False,
                default_uid=0,
                default_gid=0,
            )
        )
    inject_specs: list[Any] = []
    if audio_manifest is not None:
        audio_root = out_abs / "audio-overlay"
        for item in audio_manifest["staged_files"]:
            inject_specs.append(
                sys_assembler.InjectFileSpec(
                    src=audio_root / item["relative_path"],
                    dest="/" + item["relative_path"],
                    mode=int(item["mode"], 8),
                    uid=0,
                    gid=0,
                    sha256=item["sha256"],
                )
            )

    optin_desc_parts: list[str] = []
    if include_manager:
        optin_desc_parts.append("identity-only steamos-manager profile")
    if include_standalone_session:
        optin_desc_parts.append("disabled-by-default standalone Monado session")
    if include_wifi:
        optin_desc_parts.append("NetworkManager iwd backend drop-in")
    if audio_manifest is not None:
        optin_desc_parts.append("scoped SPA_PLUGIN_DIR ALSA override")
    if pico_only_driver is not None:
        optin_desc_parts.append("pinned PICO-only OpenVR driver")
    desc_suffix = (
        " and opt-in " + ", ".join(optin_desc_parts) if optin_desc_parts else ""
    )

    asm_cfg = sys_assembler.AssemblyConfig(
        name="frico-pico4-native-combined",
        description=(
            "Offline private rootless ext4 rootfs combining an explicitly supplied "
            "ARM64 base with Frico's curated FOSS PICO 4 overlay" + desc_suffix
        ),
        completeness="base_plus_pico4_overlay",
        layout="usr-merge",
        volume_label="frico-pico4-nat",
        require_aarch64_elf=True,
        allow_suid=False,
        base_dir=sys_assembler.DirectoryLayerSpec(
            path=base_abs,
            layer_kind="base_dir",
            preserve_host_ownership=False,
            default_uid=0,
            default_gid=0,
        ),
        overlays=overlay_specs,
        inject_files=inject_specs,
        symlinks=[
            sys_assembler.SymlinkSpec(
                path="/usr/bin/init", target=_INIT_LINK, allow_override=False
            )
        ],
    )
    try:
        with ExitStack() as stack:
            if pico_only_driver is not None:
                scratch = stack.enter_context(
                    TemporaryDirectory(dir=out_abs, prefix="frico-openvr-")
                )
                asm_cfg.inject_files.append(
                    _pico_driver.stage_injection(
                        target_out_dir / "overlay",
                        pico_only_driver,
                        Path(scratch),
                    )
                )
            asm_manifest = sys_assembler.assemble_ext4(
                asm_cfg,
                ext4_path,
                manifest_path=ext4_man_path,
                work_dir=work_abs,
                verify=True,
                check_all_bytes=True,
            )
    except Exception as exc:
        raise BundleBuildError(
            f"frico_system combined ext4 assembly failed: {exc}"
        ) from exc

    _check_native_init(asm_manifest)
    ext4_man_sha, ext4_man_size = sys_integrity.sha256_file_bounded(
        ext4_man_path, max_bytes=max_json_bytes, follow_symlinks=False
    )
    record: dict[str, Any] = {
        "relative_path": ROOTFS_IMAGE,
        "manifest_relative_path": ROOTFS_MANIFEST,
        "sha256": asm_manifest["image"]["image_sha256"],
        "size_bytes": asm_manifest["image"]["image_size_bytes"],
        "tree_sha256": asm_manifest["image"]["tree_sha256"],
        "manifest_sha256": ext4_man_sha,
        "manifest_size_bytes": ext4_man_size,
        "verified": bool(asm_manifest["verification"]["verified"]),
        "e2fsck_clean": bool(asm_manifest["verification"]["e2fsck_clean"]),
        "entry_count": asm_manifest["entry_count"],
        "elf_counts_by_arch": asm_manifest["elf_summary"]["counts_by_arch"],
        "overridden_paths_count": len(asm_manifest.get("overridden_paths", [])),
        "allow_overlay_replace_used": allow_overlay_replace,
        "ownership_policy": "rootless_uid0_gid0_allow_suid_false",
        "includes_manager_profile": include_manager,
        "includes_standalone_session": include_standalone_session,
        "includes_wifi_overlay": include_wifi,
        "includes_audio_overlay": audio_manifest is not None,
        "boot_ready": False,
        "flashable_image": False,
    }
    if pico_only_driver is not None:
        record["pico_only_driver"] = _pico_driver.driver_record()
        try:
            _pico_driver.check_selection(
                target_out_dir / "overlay", record, asm_manifest
            )
        except (OSError, ValueError, RuntimeError) as exc:
            raise BundleBuildError(
                f"PICO-only driver verification failed: {exc}"
            ) from exc
    return record
