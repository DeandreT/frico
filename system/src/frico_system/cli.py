# SPDX-License-Identifier: MIT
"""Command-line interface for ``frico_system``."""

from __future__ import annotations

import argparse
from collections.abc import Callable
import json
import os
from pathlib import Path
import sys
from typing import Any

from .assembler import (
    AssemblyConfig,
    AssemblyError,
    DirectoryLayerSpec,
    InjectFileSpec,
    LockfileSpec,
    PackageSpec,
    assemble_ext4,
    load_recipe,
    plan_assembly,
)
from .contract import UNASSEMBLED_AND_UNVERIFIED, UPSTREAM_CONTRACT
from .ext4 import Ext4Error, verify_ext4_image
from .integrity import MAX_MANIFEST_BYTES, IntegrityError, normalize_sha256
from .vfs import ResourceLimits


def _parse_pkg_pin(spec: str) -> PackageSpec:
    if "=" not in spec:
        raise AssemblyError(
            f"Invalid --pkg-pin value {spec!r}; expected PATH=SHA256 (independent pin required)"
        )
    raw_path, raw_sha = spec.rsplit("=", 1)
    sha = normalize_sha256(raw_sha, context=f"--pkg-pin {raw_path}")
    return PackageSpec(path=Path(raw_path), sha256=sha)


def _parse_lockfile_pin(spec: str) -> LockfileSpec:
    if "=" not in spec:
        raise AssemblyError(
            f"Invalid --lockfile value {spec!r}; expected PATH=SHA256 (independent lockfile pin required)"
        )
    raw_path, raw_sha = spec.rsplit("=", 1)
    sha = normalize_sha256(raw_sha, context=f"--lockfile {raw_path}")
    p = Path(raw_path)
    return LockfileSpec(path=p, sha256=sha, name=p.name)


def _parse_overlay_spec(
    spec: str, *, verify_manifest: bool = False
) -> DirectoryLayerSpec:
    """Parse ``DIR`` or ``DIR:TARGET_PREFIX``."""
    if ":" in spec:
        raw_dir, prefix = spec.split(":", 1)
    else:
        raw_dir, prefix = spec, ""
    return DirectoryLayerSpec(
        path=Path(raw_dir),
        layer_kind="overlay",
        target_prefix=prefix,
        verify_manifest=verify_manifest,
    )


def _parse_inject_spec(spec: str) -> InjectFileSpec:
    """Parse ``SRC:DEST[:OCTAL_MODE[:SHA256]]``."""
    parts = spec.split(":")
    if len(parts) < 2 or len(parts) > 4:
        raise AssemblyError(
            f"Invalid --inject-file value {spec!r}; expected SRC:DEST[:OCTAL_MODE[:SHA256]]"
        )
    src = Path(parts[0])
    dest = parts[1]
    mode = int(parts[2], 8) if len(parts) >= 3 and parts[2] else None
    sha = (
        normalize_sha256(parts[3], context=f"--inject-file {src}")
        if len(parts) == 4 and parts[3]
        else None
    )
    return InjectFileSpec(src=src, dest=dest, mode=mode, sha256=sha)


def _build_config_from_args(args: argparse.Namespace) -> AssemblyConfig:
    if args.recipe is not None:
        cfg = load_recipe(
            Path(args.recipe),
            pkg_dir=Path(args.pkg_dir) if args.pkg_dir else None,
            lockfile_dir=Path(args.lockfile_dir) if args.lockfile_dir else None,
        )
    else:
        cfg = AssemblyConfig()

    if args.layout is not None:
        cfg.layout = args.layout
    if args.label is not None:
        cfg.volume_label = args.label
    if args.size_mib is not None:
        cfg.size_mib = args.size_mib
    if args.journal_mib is not None:
        cfg.journal_mib = args.journal_mib
    if args.source_date_epoch is not None:
        cfg.source_date_epoch = args.source_date_epoch
    elif os.environ.get("SOURCE_DATE_EPOCH") and args.recipe is None:
        cfg.source_date_epoch = int(os.environ["SOURCE_DATE_EPOCH"])
    if args.license_policy is not None:
        cfg.license_policy = args.license_policy
    if args.require_aarch64_elf:
        cfg.require_aarch64_elf = True
    if args.allow_suid:
        cfg.allow_suid = True
    if args.no_embed_manifest:
        cfg.embed_manifest = False
    if args.backend is not None:
        cfg.backend = args.backend
    if args.max_image_mib is not None:
        cfg.limits = ResourceLimits(
            max_compressed_pkg_bytes=cfg.limits.max_compressed_pkg_bytes,
            max_uncompressed_bytes=cfg.limits.max_uncompressed_bytes,
            max_file_bytes=cfg.limits.max_file_bytes,
            max_entries=cfg.limits.max_entries,
            max_image_mib=args.max_image_mib,
        )

    if args.base_dir is not None:
        cfg.base_dir = DirectoryLayerSpec(
            path=Path(args.base_dir),
            layer_kind="base_dir",
            preserve_host_ownership=bool(args.preserve_base_ownership),
        )
        if cfg.completeness == "partial_subset":
            cfg.completeness = "augmented_local_base"

    for lf in args.lockfile or []:
        cfg.lockfiles.append(_parse_lockfile_pin(lf))
    for pp in args.pkg_pin or []:
        cfg.packages.append(_parse_pkg_pin(pp))
    for p in args.pkg or []:
        cfg.packages.append(PackageSpec(path=Path(p)))
    for ov in args.overlay_dir or []:
        cfg.overlays.append(_parse_overlay_spec(ov, verify_manifest=False))
    for ov in args.verified_overlay_dir or []:
        cfg.overlays.append(_parse_overlay_spec(ov, verify_manifest=True))
    for inj in args.inject_file or []:
        cfg.inject_files.append(_parse_inject_spec(inj))

    return cfg


def _print_result(
    data: dict[str, Any],
    fmt: str,
    text_renderer: Callable[[dict[str, Any]], str],
) -> None:
    if fmt == "json":
        print(json.dumps(data, indent=2))
    else:
        print(text_renderer(data))


def _render_contract_text(data: dict[str, Any]) -> str:
    op = data["overpressure_packages"]
    hc = data["holo_core_preview"]
    lines = [
        "Frico ARM64 Userspace Assembly Contract",
        f"  Target: {data['target_hardware']['device']} ({data['target_hardware']['soc']})",
        f"  Holo Core preview snapshot: {hc['snapshot']} ({hc['core_repo_url']})",
        f"  overpressure/packages: tag {op['tag']} @ {op['commit']}",
        f"    SHA256SUMS pin:    {op['release_sha256sums_sha256']}",
        f"    packages.lock pin: {op['packages_lock_sha256']}",
        f"    packages.txt pin:  {op['packages_txt_sha256']}",
        "  Explicitly unassembled / unverified by offline partial assembly:",
    ]
    for item in data["unassembled_and_unverified"]:
        lines.append(f"    - {item}")
    return "\n".join(lines)


def _render_plan_text(data: dict[str, Any]) -> str:
    scope = data.get("trust_and_license_scope", {})
    lines = [
        f"Plan: {data['name']} (completeness={data['completeness']}, boot_ready={data['boot_ready']})",
        f"  Layout: {data['layout']} | Label: {data['volume_label']} | License policy: {data['license_policy']} ({scope.get('license_policy_applies_to', 'arch_packages_only')})",
        f"  All inputs ready: {data['all_inputs_ready']} | Base dir: {data['has_base_dir']} | Packages: {len(data['packages'])} | Overlays: {data['overlay_count']} | Injected files: {data['inject_file_count']}",
    ]
    if scope.get("note"):
        lines.append(f"  Scope note: {scope['note']}")
    for lf in data.get("lockfiles", []):
        status = "OK" if lf.get("pin_verified") else f"NOT READY ({lf.get('error')})"
        lines.append(f"  - lockfile {lf['filename']}: {status}")
    bd = data.get("base_dir")
    if bd is not None:
        status = (
            f"OK ({bd['trust_scope']})"
            if bd.get("valid")
            else f"NOT READY ({bd.get('error')})"
        )
        lines.append(f"  - base_dir {bd['path']}: {status}")
    for pkg in data["packages"]:
        status = "OK" if pkg["pin_verified"] else f"NOT READY ({pkg['error']})"
        lines.append(f"  - pkg {pkg['filename']} [{pkg['pin_source']}]: {status}")
    for ov in data.get("overlays", []):
        status = (
            f"OK ({ov['trust_scope']})"
            if ov.get("valid")
            else f"NOT READY ({ov.get('error')})"
        )
        lines.append(f"  - overlay {ov['path']} -> {ov['target_prefix']}: {status}")
    for inj in data.get("inject_files", []):
        status = "OK" if inj.get("valid") else f"NOT READY ({inj.get('error')})"
        lines.append(f"  - inject {inj['src']} -> {inj['dest']}: {status}")
    return "\n".join(lines)


def _render_assemble_text(data: dict[str, Any]) -> str:
    img = data["image"]
    ver = data.get("verification")
    elf = data["elf_summary"]
    lines = [
        f"Assembled private ext4 image: {img['image_path']}",
        f"  Size: {img['image_size_mib']} MiB ({img['image_size_bytes']} bytes, block={img['block_size']}, journal={img['journal_mib']} MiB)",
        f"  UUID: {img['filesystem_uuid']} | Label: {img['volume_label']} | Backend: {img['backend']}",
        f"  Image SHA-256: {img['image_sha256']}",
        f"  Tree SHA-256:  {img['tree_sha256']}",
        f"  Completeness:  {data['completeness']} (boot_ready={data['boot_ready']}, flashable_image={data['flashable_image']})",
        f"  Entries: {data['entry_count']} | Packages: {len(data['packages'])} | ELFs: {elf['counts_by_arch']}",
        f"  Usr-merge redirects: {len(data['usr_merge_redirects'])} | Skipped .INSTALL: {len(data['skipped_install_scripts'])} | Unexecuted hooks: {len(data['unexecuted_alpm_hooks'])}",
    ]
    if ver is not None:
        lines.append(
            f"  Read-only verification: verified={ver['verified']} "
            f"(e2fsck_clean={ver['e2fsck_clean']}, stats={ver['checked_stat_entries']}, "
            f"file_bytes={ver['checked_file_bytes']}, symlinks={ver['checked_symlinks']}, "
            f"usr_merge={ver['usr_merge_verified']})"
        )
    lines.append(f"  Manifest: {data.get('manifest_path')}")
    return "\n".join(lines)


def _render_verify_text(data: dict[str, Any]) -> str:
    sb = data.get("superblock", {})
    mode_label = "manifest" if data.get("manifest_supplied") else "filesystem-only"
    lines = [
        f"Verification ({mode_label}): {'PASS' if data['verified'] else 'FAIL'} ({data['image_path']})",
        f"  e2fsck -fn clean: {data['e2fsck_clean']} | Block size: {sb.get('Block size')} | UUID: {sb.get('Filesystem UUID')}",
        f"  Image SHA-256: {data['image_sha256']} (manifest match={data['image_sha256_verified']})",
        f"  Checked stats: {data['checked_stat_entries']} | File byte hashes: {data['checked_file_bytes']}/{data.get('expected_regular_files', 0)} | Symlinks: {data['checked_symlinks']} | Hardlinks: {data['checked_hardlinks']} | Usr-merge: {data['usr_merge_verified']}",
    ]
    for err in data.get("errors", []):
        lines.append(f"  ERROR: {err}")
    return "\n".join(lines)


def _add_shared_input_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--recipe", help="Path to declarative offline JSON assembly recipe")
    p.add_argument(
        "--pkg-dir",
        help="Local directory holding staged upstream package archives referenced by recipe",
    )
    p.add_argument(
        "--lockfile-dir",
        help="Local directory holding staged lockfiles referenced by recipe",
    )
    p.add_argument(
        "--base-dir",
        help="Prepared local base rootfs directory to augment (read-only, O_NOFOLLOW)",
    )
    p.add_argument(
        "--preserve-base-ownership",
        action="store_true",
        help="Keep host UID/GID from --base-dir instead of normalizing to root (0:0)",
    )
    p.add_argument(
        "--lockfile",
        action="append",
        help="Independent pinned lockfile/SHA256SUMS as PATH=SHA256",
    )
    p.add_argument(
        "--pkg-pin", action="append", help="Pinned package archive as PATH=SHA256"
    )
    p.add_argument(
        "--pkg",
        action="append",
        help="Package archive whose SHA-256 must appear in a pinned --lockfile",
    )
    p.add_argument(
        "--overlay-dir",
        action="append",
        help="Frico overlay directory as DIR or DIR:TARGET_PREFIX",
    )
    p.add_argument(
        "--verified-overlay-dir",
        action="append",
        help="Frico overlay directory with manifest.json verification (DIR or DIR:TARGET_PREFIX)",
    )
    p.add_argument(
        "--inject-file",
        action="append",
        help="Inject explicit Frico file/binary as SRC:DEST[:OCTAL_MODE[:SHA256]]",
    )
    p.add_argument("--layout", choices=("usr-merge", "preserve"), default=None)
    p.add_argument("--label", help="ext4 volume label (<= 16 UTF-8 bytes)")
    p.add_argument(
        "--size-mib",
        type=int,
        help="Explicit ext4 image size in MiB (default: auto-sized)",
    )
    p.add_argument(
        "--journal-mib",
        type=int,
        help="ext4 journal size in MiB (0 to disable journal, >=4 otherwise)",
    )
    p.add_argument(
        "--max-image-mib",
        type=int,
        help="Upper bound on generated ext4 image size in MiB",
    )
    p.add_argument("--source-date-epoch", type=int, help="Reproducible UNIX timestamp")
    p.add_argument(
        "--license-policy", choices=("foss-only", "allow-declared"), default=None
    )
    p.add_argument(
        "--require-aarch64-elf",
        action="store_true",
        help="Require at least one verified aarch64 ELF binary and reject non-aarch64 ELFs",
    )
    p.add_argument(
        "--allow-suid",
        action="store_true",
        help="Allow setuid/setgid bits from trusted inputs",
    )
    p.add_argument(
        "--no-embed-manifest",
        action="store_true",
        help="Do not write /usr/share/frico/assembly-info.json",
    )
    p.add_argument(
        "--backend", choices=("auto", "tarball", "dir-debugfs"), default=None
    )
    p.add_argument("--format", choices=("text", "json"), default="text")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="frico_system",
        description="MIT rootless offline ARM64 ext4 rootfs assembly and read-only verification for Frico",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_contract = sub.add_parser(
        "contract", help="Print verified upstream userspace contract and boundaries"
    )
    p_contract.add_argument("--format", choices=("text", "json"), default="text")

    p_plan = sub.add_parser(
        "plan", help="Validate pins and local inputs without building an image"
    )
    _add_shared_input_args(p_plan)

    p_asm = sub.add_parser(
        "assemble", help="Assemble a private ext4 Linux rootfs file rootlessly offline"
    )
    _add_shared_input_args(p_asm)
    p_asm.add_argument(
        "--output", required=True, help="Non-existent path for output private ext4 file"
    )
    p_asm.add_argument(
        "--manifest-out",
        help="Non-existent path for output manifest JSON (default: <output>.manifest.json)",
    )
    p_asm.add_argument(
        "--work-dir", help="Private scratch parent directory outside the repository"
    )
    p_asm.add_argument(
        "--no-verify",
        action="store_true",
        help="Skip automatic post-assembly read-only verification",
    )
    p_asm.add_argument(
        "--check-all-bytes",
        action="store_true",
        help="Hash every single file via debugfs cat during verification",
    )

    p_ver = sub.add_parser(
        "verify",
        help="Strictly read-only e2fsck/debugfs verification of an ext4 image file",
    )
    p_ver.add_argument("image", help="Path to ordinary ext4 image file")
    p_ver.add_argument(
        "--manifest",
        help="Path to assembly manifest JSON to verify entries, permissions, symlinks, and bytes",
    )
    p_ver.add_argument(
        "--check-all-bytes",
        action="store_true",
        help="Hash every single regular file via debugfs cat",
    )
    p_ver.add_argument("--format", choices=("text", "json"), default="text")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "contract":
            payload = dict(UPSTREAM_CONTRACT)
            payload["unassembled_and_unverified"] = list(UNASSEMBLED_AND_UNVERIFIED)
            _print_result(payload, args.format, _render_contract_text)
            return 0

        if args.command == "plan":
            cfg = _build_config_from_args(args)
            res = plan_assembly(cfg)
            _print_result(res, args.format, _render_plan_text)
            return 0 if res["all_inputs_ready"] else 2

        if args.command == "assemble":
            cfg = _build_config_from_args(args)
            res = assemble_ext4(
                cfg,
                Path(args.output),
                manifest_path=Path(args.manifest_out) if args.manifest_out else None,
                work_dir=Path(args.work_dir) if args.work_dir else None,
                verify=not args.no_verify,
                check_all_bytes=bool(args.check_all_bytes),
            )
            _print_result(res, args.format, _render_assemble_text)
            return 0

        if args.command == "verify":
            manifest_data: Any = None
            has_manifest_arg = args.manifest is not None
            if has_manifest_arg:
                mpath = Path(args.manifest)
                flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                try:
                    fd = os.open(mpath, flags)
                except OSError as exc:
                    raise AssemblyError(
                        f"Cannot safely open manifest {mpath}: {exc}"
                    ) from exc
                try:
                    st = os.fstat(fd)
                    import stat as _stat

                    if not _stat.S_ISREG(st.st_mode):
                        raise AssemblyError(
                            f"Manifest path is not a regular file: {mpath}"
                        )
                    if st.st_size > MAX_MANIFEST_BYTES:
                        raise AssemblyError(
                            f"Manifest file exceeds {MAX_MANIFEST_BYTES} bytes: {mpath}"
                        )
                    with os.fdopen(fd, "rb", closefd=False) as fh:
                        raw_manifest = fh.read(MAX_MANIFEST_BYTES + 1)
                finally:
                    os.close(fd)
                if len(raw_manifest) > MAX_MANIFEST_BYTES:
                    raise AssemblyError(
                        f"Manifest file exceeds {MAX_MANIFEST_BYTES} bytes: {mpath}"
                    )
                try:
                    manifest_data = json.loads(raw_manifest.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise AssemblyError(
                        f"Malformed JSON in manifest {mpath}: {exc}"
                    ) from exc
                if manifest_data is None:
                    raise Ext4Error(
                        "Invalid manifest: JSON null is not a Frico manifest object"
                    )
            res = verify_ext4_image(
                Path(args.image),
                manifest=manifest_data,
                check_all_bytes=bool(args.check_all_bytes),
            )
            _print_result(res, args.format, _render_verify_text)
            return 0 if res["verified"] else 2

        parser.error(f"Unknown command: {args.command}")
        return 1
    except (
        AssemblyError,
        IntegrityError,
        Ext4Error,
        ValueError,
        TypeError,
        UnicodeDecodeError,
        OSError,
        json.JSONDecodeError,
    ) as exc:
        if getattr(args, "format", "text") == "json":
            print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return 1
