# SPDX-License-Identifier: MIT
"""Rootless ext4 image assembly (``mke2fs -d``) and read-only verification (``e2fsck``/``debugfs``).

Never mounts images, never requests elevated privileges, never touches block
devices, and never overwrites existing output files.
"""

from __future__ import annotations

import errno
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
from typing import Any

from . import _ext4_verify
from ._ext4_input import (
    E2fsTools,
    Ext4Error,
    Ext4ImagePin,
    _debugfs_quote_path,
    open_ext4_input,
)
from ._ext4_verify import (
    _validate_frico_manifest,
    _verify_ext4_input,
    measure_native_ext4_image,
)
from ._vfs_local import open_content
from .integrity import CHUNK_SIZE
from .vfs import ResourceLimits, VirtualRootFS

__all__ = [
    "E2fsTools",
    "Ext4Error",
    "Ext4ImagePin",
    "build_ext4_image",
    "compute_image_geometry",
    "discover_e2fs_tools",
    "hex32_to_uuid",
    "measure_native_ext4_image",
    "reject_symlink_ancestry",
    "validate_output_file_target",
    "validate_volume_label",
    "verify_ext4_image",
]

# Compatibility names kept on frico_system.ext4 after extracting _ext4_verify.
_parse_batch_debugfs_stats = _ext4_verify._parse_batch_debugfs_stats
_parse_debugfs_superblock = _ext4_verify._parse_debugfs_superblock

_STANDARD_BIN_DIRS = ("/usr/bin", "/usr/sbin", "/sbin", "/bin")
_MKE2FS_VER_RE = re.compile(r"mke2fs\s+(\d+)\.(\d+)\.(\d+)")


def _locate_e2fs_tool(name: str, override: Path | None = None) -> Path:
    if override is not None:
        if not override.is_file() or not os.access(override, os.X_OK):
            raise Ext4Error(f"Configured {name} binary is not executable: {override}")
        return override

    for base in _STANDARD_BIN_DIRS:
        cand = Path(base) / name
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand

    found = shutil.which(name)
    if found:
        return Path(found)
    raise Ext4Error(
        f"Required e2fsprogs binary '{name}' not found in /usr/bin, /usr/sbin, or PATH"
    )


def discover_e2fs_tools(
    *,
    mke2fs: Path | None = None,
    e2fsck: Path | None = None,
    debugfs: Path | None = None,
) -> E2fsTools:
    """Locate system e2fsprogs binaries, preferring ``/usr/bin`` over Android SDK forks."""
    mke2fs_bin = _locate_e2fs_tool("mke2fs", mke2fs)
    e2fsck_bin = _locate_e2fs_tool("e2fsck", e2fsck)
    debugfs_bin = _locate_e2fs_tool("debugfs", debugfs)

    proc = subprocess.run(
        [str(mke2fs_bin), "-V"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    ver_text = (proc.stdout or "") + "\n" + (proc.stderr or "")
    is_android = "android-platform" in ver_text.lower()
    match = _MKE2FS_VER_RE.search(ver_text)
    version: tuple[int, int, int] | None = None
    if match:
        version = (int(match.group(1)), int(match.group(2)), int(match.group(3)))

    # e2fsprogs >= 1.47.1 supports `mke2fs -d <tarball>` natively; double-check usage text.
    usage = subprocess.run(
        [str(mke2fs_bin), "-h"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    usage_text = (usage.stdout or "") + "\n" + (usage.stderr or "")
    supports_tarball = (not is_android) and (
        "tarball" in usage_text or (version is not None and version >= (1, 47, 1))
    )

    return E2fsTools(
        mke2fs=mke2fs_bin,
        e2fsck=e2fsck_bin,
        debugfs=debugfs_bin,
        mke2fs_version=version,
        supports_tarball_input=supports_tarball,
        is_android_fork=is_android,
    )


def hex32_to_uuid(hex32: str) -> str:
    """Format 32 hex characters as a standard dashed UUID string."""
    h = hex32.lower()
    if len(h) != 32 or any(c not in "0123456789abcdef" for c in h):
        raise Ext4Error(
            f"Expected 32 hex characters for UUID derivation, got {hex32!r}"
        )
    return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def reject_symlink_ancestry(path: Path, *, label: str = "path") -> None:
    """Reject any symlink component anywhere in ``path`` or its parent ancestry."""
    abs_path = Path(os.path.abspath(path))
    cur = Path(abs_path.anchor)
    for part in abs_path.parts[1:]:
        cur = cur / part
        if os.path.islink(cur):
            raise Ext4Error(f"Refusing symlink component in {label} path: {cur}")


def validate_output_file_target(path: Path) -> None:
    """Verify ``path`` is a safe, non-existent ordinary file destination (no overwrite, no /dev, no symlink ancestry)."""
    if str(path).startswith("/dev/"):
        raise Ext4Error(f"Refusing to write to device path: {path}")
    reject_symlink_ancestry(path, label="output")
    if os.path.lexists(path):
        raise Ext4Error(f"Refusing to overwrite existing output path: {path}")
    parent = path.parent
    if not parent.exists():
        raise Ext4Error(f"Output parent directory does not exist: {parent}")
    if not parent.is_dir():
        raise Ext4Error(f"Output parent is not a directory: {parent}")


def validate_volume_label(label: str) -> str:
    if "\x00" in label or "\n" in label or "\r" in label:
        raise Ext4Error(f"Invalid control character in volume label: {label!r}")
    if len(label.encode("utf-8")) > 16:
        raise Ext4Error(
            f"ext4 volume label exceeds 16-byte limit ({len(label.encode('utf-8'))} bytes): {label!r}"
        )
    return label


def compute_image_geometry(
    vfs: VirtualRootFS,
    *,
    size_mib: int | None = None,
    journal_mib: int | None = None,
    limits: ResourceLimits | None = None,
) -> tuple[int, int, int]:
    """Return ``(size_mib, journal_mib, min_inodes)`` within resource bounds."""
    lim = limits or vfs.limits
    used_bytes, needed_inodes = vfs.estimate_used_bytes()
    used_mib = max(1, (used_bytes + (1 << 20) - 1) // (1 << 20))
    inode_table_mib = max(2, (needed_inodes * 512 + (1 << 20) - 1) // (1 << 20))

    if journal_mib is None:
        rough_mib = used_mib + inode_table_mib + 16
        chosen_journal = 4 if rough_mib < 256 else min(64, max(4, rough_mib // 16))
    else:
        if journal_mib < 0 or (0 < journal_mib < 4):
            raise Ext4Error(
                f"Invalid journal_mib={journal_mib}: must be 0 (no journal) or >= 4 MiB for 4 KiB ext4 blocks"
            )
        chosen_journal = journal_mib

    slack_mib = max(8, (used_mib * 20 + 99) // 100)
    min_size_mib = max(16, used_mib + inode_table_mib + chosen_journal + slack_mib)

    if size_mib is None:
        chosen_size = min_size_mib
    else:
        if size_mib < min_size_mib:
            raise Ext4Error(
                f"Requested size_mib={size_mib} is too small for content+journal (minimum {min_size_mib} MiB)"
            )
        chosen_size = size_mib

    if chosen_size > lim.max_image_mib:
        raise Ext4Error(
            f"Planned ext4 image size ({chosen_size} MiB) exceeds max_image_mib limit ({lim.max_image_mib} MiB)"
        )

    default_inodes = (chosen_size * 1024 * 1024) // 16384
    min_inodes = max(needed_inodes * 2, 1024)
    explicit_inodes = min_inodes if min_inodes > default_inodes else 0
    return chosen_size, chosen_journal, explicit_inodes


def _publish_private_file_no_overwrite(src: Path, dst: Path) -> str:
    """Publish ``src`` to ``dst`` (mode 0600) without overwriting; return SHA-256."""
    validate_output_file_target(dst)
    os.chmod(src, 0o600)

    # First try atomic hardlink + unlink on same filesystem (fails if dst exists).
    try:
        os.link(src, dst)
    except OSError as exc:
        if exc.errno == errno.EEXIST:
            raise Ext4Error(
                f"Refusing to overwrite existing output path: {dst}"
            ) from exc
        if exc.errno != errno.EXDEV:
            raise Ext4Error(f"Cannot publish image to {dst}: {exc}") from exc
    else:
        # Compute SHA-256 before unlinking temp alias
        hasher = hashlib.sha256()
        with open(dst, "rb") as fh:
            while True:
                chunk = fh.read(CHUNK_SIZE)
                if not chunk:
                    break
                hasher.update(chunk)
        src.unlink(missing_ok=True)
        return hasher.hexdigest()

    # Cross-filesystem copy with O_CREAT | O_EXCL and mode 0600
    hasher = hashlib.sha256()
    dst_fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with open(src, "rb") as in_fh, os.fdopen(dst_fd, "wb", closefd=False) as out_fh:
            while True:
                chunk = in_fh.read(CHUNK_SIZE)
                if not chunk:
                    break
                hasher.update(chunk)
                out_fh.write(chunk)
            out_fh.flush()
            os.fsync(dst_fd)
    except BaseException:
        os.close(dst_fd)
        try:
            dst.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    os.close(dst_fd)
    src.unlink(missing_ok=True)
    return hasher.hexdigest()


def _populate_staging_dir_for_fallback(
    vfs: VirtualRootFS, stage_dir: Path
) -> list[str]:
    """Materialize an owner-readable staging dir and debugfs metadata fixup commands.

    Used only when e2fsprogs lacks ``mke2fs -d <tarball>`` (older than 1.47.1)
    or when ``backend="dir-debugfs"`` is explicitly requested in tests.
    """
    stage_dir.mkdir(mode=0o700)
    epoch = vfs.source_date_epoch
    cmds: list[str] = [
        "sif / uid 0",
        "sif / gid 0",
        "sif / mode 040755",
        f"sif / mtime @{epoch}",
        f"sif / ctime @{epoch}",
        f"sif / atime @{epoch}",
    ]

    for e in vfs.sorted_entries():
        host_dst = stage_dir / e.path
        qpath = _debugfs_quote_path(e.path)

        if e.kind == "dir":
            host_dst.mkdir(parents=True, exist_ok=True)
            os.chmod(host_dst, 0o700)
            ext_mode = 0o040000 | (e.mode & 0o7777)
            cmds.extend(
                [
                    f"sif {qpath} uid {e.uid}",
                    f"sif {qpath} gid {e.gid}",
                    f"sif {qpath} mode 0{ext_mode:o}",
                    f"sif {qpath} mtime @{e.mtime}",
                    f"sif {qpath} ctime @{epoch}",
                    f"sif {qpath} atime @{epoch}",
                ]
            )
        elif e.kind == "file":
            assert e.content_path is not None and e.sha256 is not None
            host_dst.parent.mkdir(parents=True, exist_ok=True)
            hasher = hashlib.sha256()
            total = 0
            with (
                open_content(e) as src_fd,
                os.fdopen(src_fd, "rb", closefd=False) as inf,
                os.fdopen(
                    os.open(host_dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb"
                ) as outf,
            ):
                while chunk := inf.read(CHUNK_SIZE):
                    total += len(chunk)
                    if total > e.size:
                        raise Ext4Error(
                            f"Source file /{e.path} grew beyond expected size"
                        )
                    hasher.update(chunk)
                    outf.write(chunk)
                if total != e.size or hasher.hexdigest() != e.sha256:
                    raise Ext4Error(
                        f"Source file /{e.path} changed content during staging"
                    )
            ext_mode = 0o100000 | (e.mode & 0o7777)
            cmds.extend(
                [
                    f"sif {qpath} uid {e.uid}",
                    f"sif {qpath} gid {e.gid}",
                    f"sif {qpath} mode 0{ext_mode:o}",
                    f"sif {qpath} mtime @{e.mtime}",
                    f"sif {qpath} ctime @{epoch}",
                    f"sif {qpath} atime @{epoch}",
                ]
            )
        elif e.kind == "symlink":
            assert e.linkname is not None
            host_dst.parent.mkdir(parents=True, exist_ok=True)
            os.symlink(e.linkname, host_dst)
            cmds.extend(
                [
                    f"sif {qpath} uid {e.uid}",
                    f"sif {qpath} gid {e.gid}",
                    f"sif {qpath} mtime @{e.mtime}",
                    f"sif {qpath} ctime @{epoch}",
                    f"sif {qpath} atime @{epoch}",
                ]
            )
        elif e.kind == "hardlink":
            assert e.linkname is not None
            host_dst.parent.mkdir(parents=True, exist_ok=True)
            os.link(stage_dir / e.linkname, host_dst)

    return cmds


def build_ext4_image(
    vfs: VirtualRootFS,
    output_path: Path,
    work_dir: Path,
    *,
    label: str = "frico-pico4-root",
    size_mib: int | None = None,
    journal_mib: int | None = None,
    backend: str = "auto",
    tools: E2fsTools | None = None,
) -> dict[str, Any]:
    """Build a deterministic, rootless, private ext4 image file from ``vfs``."""
    validate_output_file_target(output_path)
    clean_label = validate_volume_label(label)
    vfs.finalize()

    e2tools = tools or discover_e2fs_tools()
    if backend == "auto":
        chosen_backend = "tarball" if e2tools.supports_tarball_input else "dir-debugfs"
    elif backend in ("tarball", "dir-debugfs"):
        if backend == "tarball" and not e2tools.supports_tarball_input:
            raise Ext4Error(
                f"Backend 'tarball' requested but {e2tools.mke2fs} does not support -d <tarball>"
            )
        chosen_backend = backend
    else:
        raise Ext4Error(f"Unsupported ext4 backend: {backend!r}")

    chosen_size_mib, chosen_journal_mib, explicit_inodes = compute_image_geometry(
        vfs, size_mib=size_mib, journal_mib=journal_mib
    )
    tree_sha256 = vfs.compute_tree_sha256(label=clean_label)
    fs_uuid = hex32_to_uuid(tree_sha256[:32])
    hash_seed = hex32_to_uuid(tree_sha256[32:])

    temp_img = work_dir / f"rootfs-{os.getpid()}.ext4.tmp"
    tar_path = work_dir / f"rootfs-{os.getpid()}.tar"
    stage_dir = work_dir / f"stage-{os.getpid()}"
    debugfs_cmds_file = work_dir / f"debugfs-fixup-{os.getpid()}.cmds"

    features = "^orphan_file,^metadata_csum_seed"
    if chosen_journal_mib == 0:
        features = "^has_journal," + features

    mke2fs_cmd: list[str] = [
        str(e2tools.mke2fs),
        "-t",
        "ext4",
        "-q",
        "-F",
        "-b",
        "4096",
        "-L",
        clean_label,
        "-m",
        "0",
        "-O",
        features,
        "-U",
        fs_uuid,
        "-E",
        f"lazy_itable_init=0,lazy_journal_init=0,root_owner=0:0,hash_seed={hash_seed}",
    ]
    if chosen_journal_mib > 0:
        mke2fs_cmd.extend(["-J", f"size={chosen_journal_mib}"])
    if explicit_inodes > 0:
        mke2fs_cmd.extend(["-N", str(explicit_inodes)])

    env = os.environ.copy()
    env["E2FSPROGS_FAKE_TIME"] = str(vfs.source_date_epoch)

    try:
        if chosen_backend == "tarball":
            vfs.write_canonical_tar(tar_path)
            mke2fs_cmd.extend(
                ["-d", str(tar_path), str(temp_img), f"{chosen_size_mib}M"]
            )
            res = subprocess.run(
                mke2fs_cmd,
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=300,
                check=False,
            )
            tar_path.unlink(missing_ok=True)
            if res.returncode != 0:
                raise Ext4Error(
                    f"mke2fs failed (rc={res.returncode}): {(res.stderr or res.stdout).strip()}"
                )
        else:
            cmds = _populate_staging_dir_for_fallback(vfs, stage_dir)
            mke2fs_cmd.extend(
                ["-d", str(stage_dir), str(temp_img), f"{chosen_size_mib}M"]
            )
            res = subprocess.run(
                mke2fs_cmd,
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=300,
                check=False,
            )
            shutil.rmtree(stage_dir, ignore_errors=True)
            if res.returncode != 0:
                raise Ext4Error(
                    f"mke2fs failed (rc={res.returncode}): {(res.stderr or res.stdout).strip()}"
                )
            debugfs_cmds_file.write_text("\n".join(cmds) + "\n", encoding="utf-8")
            dbg = subprocess.run(
                [
                    str(e2tools.debugfs),
                    "-w",
                    "-f",
                    str(debugfs_cmds_file),
                    str(temp_img),
                ],
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=300,
                check=False,
            )
            debugfs_cmds_file.unlink(missing_ok=True)
            err_lines = [
                line
                for line in (dbg.stderr or "").splitlines()
                if line.strip() and not line.startswith("debugfs ")
            ]
            if dbg.returncode != 0 or err_lines:
                raise Ext4Error(
                    f"debugfs metadata normalization failed (rc={dbg.returncode}): "
                    + "; ".join(err_lines[:5])
                )

        image_size_bytes = temp_img.stat().st_size
        image_sha256 = _publish_private_file_no_overwrite(temp_img, output_path)
    finally:
        tar_path.unlink(missing_ok=True)
        debugfs_cmds_file.unlink(missing_ok=True)
        temp_img.unlink(missing_ok=True)
        if stage_dir.exists():
            shutil.rmtree(stage_dir, ignore_errors=True)

    return {
        "image_path": str(output_path),
        "image_size_bytes": image_size_bytes,
        "image_size_mib": chosen_size_mib,
        "journal_mib": chosen_journal_mib,
        "block_size": 4096,
        "volume_label": clean_label,
        "filesystem_uuid": fs_uuid,
        "hash_seed": hash_seed,
        "tree_sha256": tree_sha256,
        "image_sha256": image_sha256,
        "backend": chosen_backend,
        "mke2fs_binary": str(e2tools.mke2fs),
        "mke2fs_version": ".".join(map(str, e2tools.mke2fs_version))
        if e2tools.mke2fs_version
        else None,
        "source_date_epoch": vfs.source_date_epoch,
    }


def verify_ext4_image(
    image_path: Path,
    *,
    manifest: object = None,
    check_all_bytes: bool = False,
    max_byte_checks: int = 256,
    max_single_file_read: int = 128 * 1024 * 1024,
    tools: E2fsTools | None = None,
    expected_image: Ext4ImagePin | None = None,
    max_image_bytes: int | None = None,
    require_ext4_magic: bool = False,
) -> dict[str, Any]:
    """Verify an ext4 image strictly read-only via ``e2fsck -fn`` and ``debugfs``.

    Never mounts the image and never opens it read-write.
    - When ``manifest is None`` and ``check_all_bytes=False``: performs bare
      filesystem-only verification (``e2fsck -fn`` + superblock stats).
    - When ``check_all_bytes=True`` without a manifest: raises :class:`Ext4Error`.
    - When ``manifest`` is provided: validates that it is a coherent Frico v1
      manifest (raising :class:`Ext4Error` if malformed/empty/unsupported) and
      verifies whole-image hash, superblock fields, every inode stat, symlinks,
      hardlinks, and regular file byte SHA-256 digests.
    - An optional independent image pin and the manifest's image identity
      are both checked against one measurement before e2fsprogs reads the image.
    """
    if check_all_bytes and manifest is None:
        raise Ext4Error(
            "check_all_bytes=True requires a Frico assembly manifest (cannot verify all file bytes without one)"
        )

    validated_manifest: dict[str, Any] | None = None
    if manifest is not None:
        validated_manifest = _validate_frico_manifest(manifest)

    with open_ext4_input(image_path) as image:
        return _verify_ext4_input(
            image,
            validated_manifest,
            check_all_bytes=check_all_bytes,
            max_byte_checks=max_byte_checks,
            max_single_file_read=max_single_file_read,
            tools=tools,
            expected_image=expected_image,
            max_image_bytes=max_image_bytes,
            require_ext4_magic=require_ext4_magic,
            discover_tools=discover_e2fs_tools,
        )
