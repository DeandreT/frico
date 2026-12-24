# SPDX-License-Identifier: MIT
"""Rootless ext4 image assembly (``mke2fs -d``) and read-only verification (``e2fsck``/``debugfs``).

Never mounts images, never requests elevated privileges, never touches block
devices, and never overwrites existing output files.
"""

from __future__ import annotations

from dataclasses import dataclass
import errno
import hashlib
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
from typing import Any

from ._ext4_input import Ext4Error, Ext4Input, open_ext4_input
from .integrity import (
    CHUNK_SIZE,
    IntegrityError,
    normalize_pins,
    normalize_sha256,
)
from .vfs import USR_MERGE_SYMLINKS, ResourceLimits, VfsEntry, VirtualRootFS

_STANDARD_BIN_DIRS = ("/usr/bin", "/usr/sbin", "/sbin", "/bin")
_MKE2FS_VER_RE = re.compile(r"mke2fs\s+(\d+)\.(\d+)\.(\d+)")
_STAT_INODE_RE = re.compile(
    r"^Inode:\s+(\d+)\s+Type:\s+(\S+)\s+Mode:\s+([0-7]+)\s+Flags:"
)
_STAT_USER_RE = re.compile(
    r"^User:\s+(\d+)\s+Group:\s+(\d+)\s+Project:\s+\d+\s+Size:\s+(\d+)"
)
_STAT_LINKS_RE = re.compile(r"^Links:\s+(\d+)\s+")
_STAT_FASTLINK_RE = re.compile(r'^Fast link dest:\s+"(.*)"\s*$')


@dataclass(frozen=True)
class E2fsTools:
    mke2fs: Path
    e2fsck: Path
    debugfs: Path
    mke2fs_version: tuple[int, int, int] | None
    supports_tarball_input: bool
    is_android_fork: bool


@dataclass(frozen=True)
class Ext4ImagePin:
    sha256: str
    size_bytes: int
    label: str = "Ext4 image"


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
    raise Ext4Error(f"Required e2fsprogs binary '{name}' not found in /usr/bin, /usr/sbin, or PATH")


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
    )
    usage_text = (usage.stdout or "") + "\n" + (usage.stderr or "")
    supports_tarball = (
        (not is_android)
        and ("tarball" in usage_text or (version is not None and version >= (1, 47, 1)))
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
        raise Ext4Error(f"Expected 32 hex characters for UUID derivation, got {hex32!r}")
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
            raise Ext4Error(f"Refusing to overwrite existing output path: {dst}") from exc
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


def _debugfs_quote_path(virtual_path: str) -> str:
    """Quote a virtual path for debugfs commands, rejecting embedded double quotes."""
    if '"' in virtual_path or "\n" in virtual_path or "\r" in virtual_path or "\x00" in virtual_path:
        raise Ext4Error(f"Path contains characters unsupported by debugfs scripting: {virtual_path!r}")
    full = "/" + virtual_path.lstrip("/") if virtual_path else "/"
    return f'"{full}"'


def _populate_staging_dir_for_fallback(vfs: VirtualRootFS, stage_dir: Path) -> list[str]:
    """Materialize an owner-readable staging dir and debugfs metadata fixup commands.

    Used only when e2fsprogs lacks ``mke2fs -d <tarball>`` (older than 1.47.1)
    or when ``backend="dir-debugfs"`` is explicitly requested in tests.
    """
    stage_dir.mkdir(mode=0o700)
    epoch = vfs.source_date_epoch
    cmds: list[str] = [
        f"sif / uid 0",
        f"sif / gid 0",
        f"sif / mode 040755",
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
            src_fd = os.open(e.content_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            dst_fd = os.open(host_dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                with os.fdopen(src_fd, "rb", closefd=False) as inf, os.fdopen(
                    dst_fd, "wb", closefd=False
                ) as outf:
                    while True:
                        chunk = inf.read(CHUNK_SIZE)
                        if not chunk:
                            break
                        hasher.update(chunk)
                        outf.write(chunk)
            finally:
                os.close(src_fd)
                os.close(dst_fd)
            if hasher.hexdigest() != e.sha256:
                raise Ext4Error(f"Source file /{e.path} changed content during staging")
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
            mke2fs_cmd.extend(["-d", str(tar_path), str(temp_img), f"{chosen_size_mib}M"])
            res = subprocess.run(
                mke2fs_cmd,
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=300,
            )
            tar_path.unlink(missing_ok=True)
            if res.returncode != 0:
                raise Ext4Error(
                    f"mke2fs failed (rc={res.returncode}): {(res.stderr or res.stdout).strip()}"
                )
        else:
            cmds = _populate_staging_dir_for_fallback(vfs, stage_dir)
            mke2fs_cmd.extend(["-d", str(stage_dir), str(temp_img), f"{chosen_size_mib}M"])
            res = subprocess.run(
                mke2fs_cmd,
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=300,
            )
            shutil.rmtree(stage_dir, ignore_errors=True)
            if res.returncode != 0:
                raise Ext4Error(
                    f"mke2fs failed (rc={res.returncode}): {(res.stderr or res.stdout).strip()}"
                )
            debugfs_cmds_file.write_text("\n".join(cmds) + "\n", encoding="utf-8")
            dbg = subprocess.run(
                [str(e2tools.debugfs), "-w", "-f", str(debugfs_cmds_file), str(temp_img)],
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=300,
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
        "mke2fs_version": ".".join(map(str, e2tools.mke2fs_version)) if e2tools.mke2fs_version else None,
        "source_date_epoch": vfs.source_date_epoch,
    }


def _parse_debugfs_superblock(stats_stdout: str) -> dict[str, Any]:
    info: dict[str, Any] = {}
    for line in stats_stdout.splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        key = k.strip()
        val = v.strip()
        if key in (
            "Filesystem volume name",
            "Filesystem UUID",
            "Filesystem state",
            "Filesystem features",
            "Block size",
            "Block count",
            "Inode count",
            "Directory Hash Seed",
        ):
            info[key] = val
    return info


def _parse_batch_debugfs_stats(stdout: str) -> dict[str, dict[str, Any]]:
    """Parse ``debugfs -f`` output containing sequential ``stat "<path>"`` blocks."""
    results: dict[str, dict[str, Any]] = {}
    current_path: str | None = None
    current_rec: dict[str, Any] | None = None

    for line in stdout.splitlines():
        if line.startswith("debugfs: stat "):
            rest = line[len("debugfs: stat ") :].strip()
            if rest.startswith('"') and rest.endswith('"') and len(rest) >= 2:
                current_path = rest[1:-1]
            else:
                current_path = rest
            current_rec = {"found": False}
            results[current_path] = current_rec
            continue
        if current_rec is None:
            continue
        m_inode = _STAT_INODE_RE.match(line)
        if m_inode:
            current_rec["found"] = True
            current_rec["inode"] = int(m_inode.group(1))
            current_rec["type"] = m_inode.group(2)
            current_rec["mode"] = int(m_inode.group(3), 8)
            continue
        m_user = _STAT_USER_RE.match(line)
        if m_user:
            current_rec["uid"] = int(m_user.group(1))
            current_rec["gid"] = int(m_user.group(2))
            current_rec["size"] = int(m_user.group(3))
            continue
        m_links = _STAT_LINKS_RE.match(line)
        if m_links:
            current_rec["links"] = int(m_links.group(1))
            continue
        m_fast = _STAT_FASTLINK_RE.match(line)
        if m_fast:
            current_rec["fast_link_dest"] = m_fast.group(1)
            continue

    return results


def _debugfs_cat_hash(
    debugfs_bin: Path,
    image_path: Path,
    virtual_path: str,
    *,
    max_bytes: int,
) -> tuple[str, int, bytes | None]:
    """Read a file or slow symlink via read-only ``debugfs -R cat`` and hash its bytes."""
    qpath = _debugfs_quote_path(virtual_path)
    hasher = hashlib.sha256()
    total = 0
    small_buf = bytearray()
    with subprocess.Popen(
        [str(debugfs_bin), "-R", f"cat {qpath}", str(image_path)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as proc:
        assert proc.stdout is not None and proc.stderr is not None
        try:
            while True:
                chunk = proc.stdout.read(CHUNK_SIZE)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    proc.kill()
                    raise Ext4Error(
                        f"debugfs cat for {virtual_path} exceeded max read limit ({max_bytes} bytes)"
                    )
                hasher.update(chunk)
                if len(small_buf) < 4096:
                    small_buf.extend(chunk[: 4096 - len(small_buf)])
            stderr_data = proc.stderr.read().decode("utf-8", errors="replace")
            rc = proc.wait(timeout=30)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)

    err_lines = [
        l for l in stderr_data.splitlines() if l.strip() and not l.startswith("debugfs ")
    ]
    if rc != 0 or err_lines:
        raise Ext4Error(
            f"debugfs cat failed for {virtual_path} (rc={rc}): {'; '.join(err_lines[:3])}"
        )
    return hasher.hexdigest(), total, bytes(small_buf) if total <= 4096 else None


def _is_nonneg_int(val: Any) -> bool:
    return type(val) is int and val >= 0


def _validate_frico_manifest(manifest: Any) -> dict[str, Any]:
    """Validate that a supplied verification manifest is a coherent Frico v1 manifest."""
    if not isinstance(manifest, dict):
        raise Ext4Error(
            f"Invalid manifest: expected JSON object, got {type(manifest).__name__}"
        )
    if manifest.get("generator") != "frico_system":
        raise Ext4Error(
            f"Invalid manifest: expected generator='frico_system', got {manifest.get('generator')!r}"
        )
    schema_ver = manifest.get("schema_version")
    if type(schema_ver) is not int or schema_ver != 1:
        raise Ext4Error(
            f"Unsupported manifest schema_version={schema_ver!r} (expected integer 1)"
        )
    layout = manifest.get("layout")
    if layout not in ("usr-merge", "preserve"):
        raise Ext4Error(f"Invalid manifest layout={layout!r} (expected 'usr-merge' or 'preserve')")

    image = manifest.get("image")
    if not isinstance(image, dict):
        raise Ext4Error("Invalid manifest: missing or non-object 'image' section")

    raw_img_sha = image.get("image_sha256")
    if not isinstance(raw_img_sha, str):
        raise Ext4Error("Invalid manifest: missing required 'image.image_sha256'")
    try:
        img_sha = normalize_sha256(raw_img_sha, context="manifest image.image_sha256")
    except IntegrityError as exc:
        raise Ext4Error(str(exc)) from exc

    fs_uuid = image.get("filesystem_uuid")
    if not isinstance(fs_uuid, str) or not fs_uuid.strip():
        raise Ext4Error("Invalid manifest: missing required 'image.filesystem_uuid'")

    vol_label = image.get("volume_label")
    if not isinstance(vol_label, str):
        raise Ext4Error("Invalid manifest: missing required 'image.volume_label'")

    hash_seed = image.get("hash_seed")
    if not isinstance(hash_seed, str) or not hash_seed.strip():
        raise Ext4Error("Invalid manifest: missing required 'image.hash_seed'")

    img_size_bytes = image.get("image_size_bytes")
    if type(img_size_bytes) is not int or img_size_bytes <= 0:
        raise Ext4Error("Invalid manifest: missing or invalid 'image.image_size_bytes'")

    entries = manifest.get("entries")
    if not isinstance(entries, list) or not entries:
        raise Ext4Error("Invalid manifest: 'entries' must be a non-empty list")

    entry_count = manifest.get("entry_count")
    if type(entry_count) is not int or entry_count != len(entries):
        raise Ext4Error(
            f"Incoherent manifest: entry_count={entry_count!r} does not match len(entries)={len(entries)}"
        )

    valid_kinds = ("dir", "file", "symlink", "hardlink")
    seen_paths: dict[str, str] = {}
    hardlinks_to_check: list[tuple[str, str]] = []
    file_pins = normalize_pins(
        (entry["sha256"], f"manifest file {entry.get('path')} sha256")
        for entry in entries
        if isinstance(entry, dict)
        and entry.get("kind") == "file"
        and isinstance(entry.get("sha256"), str)
    )

    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise Ext4Error(f"Invalid manifest: entries[{idx}] must be an object")
        path = entry.get("path")
        if (
            not isinstance(path, str)
            or not path.startswith("/")
            or path == "/"
            or "\x00" in path
            or "\n" in path
            or "\r" in path
            or '"' in path
        ):
            raise Ext4Error(f"Invalid manifest: entries[{idx}].path is malformed: {path!r}")
        if path in seen_paths:
            raise Ext4Error(f"Incoherent manifest: duplicate entry path {path!r}")

        kind = entry.get("kind")
        if kind not in valid_kinds:
            raise Ext4Error(f"Invalid manifest: entries[{idx}] ({path}) has invalid kind {kind!r}")

        raw_mode = entry.get("mode")
        if not isinstance(raw_mode, str) or not raw_mode:
            raise Ext4Error(f"Invalid manifest: entries[{idx}] ({path}) missing octal mode string")
        try:
            mode_val = int(raw_mode, 8)
        except ValueError as exc:
            raise Ext4Error(
                f"Invalid manifest: entries[{idx}] ({path}) has non-octal mode {raw_mode!r}"
            ) from exc
        if mode_val < 0 or mode_val > 0o7777:
            raise Ext4Error(f"Invalid manifest: entries[{idx}] ({path}) mode out of range: {raw_mode!r}")

        for field_name in ("uid", "gid", "size"):
            if not _is_nonneg_int(entry.get(field_name)):
                raise Ext4Error(
                    f"Invalid manifest: entries[{idx}] ({path}) has invalid {field_name}={entry.get(field_name)!r}"
                )

        if kind == "file":
            raw_sha = entry.get("sha256")
            if not isinstance(raw_sha, str):
                raise Ext4Error(f"Invalid manifest: file entry {path} missing 'sha256'")
            result = next(file_pins)
            if isinstance(result, IntegrityError):
                raise Ext4Error(str(result)) from result
        elif kind == "symlink":
            ln = entry.get("linkname")
            if not isinstance(ln, str) or not ln:
                raise Ext4Error(f"Invalid manifest: symlink entry {path} missing 'linkname'")
        elif kind == "hardlink":
            ln = entry.get("linkname")
            if not isinstance(ln, str) or not ln:
                raise Ext4Error(f"Invalid manifest: hardlink entry {path} missing 'linkname'")
            hardlinks_to_check.append((path, "/" + ln.lstrip("/")))

        seen_paths[path] = kind

    for hl_path, target_path in hardlinks_to_check:
        if seen_paths.get(target_path) != "file":
            raise Ext4Error(
                f"Incoherent manifest: hardlink {hl_path} references non-file or missing target {target_path}"
            )

    return {
        "image_sha256": img_sha,
        "image_size_bytes": img_size_bytes,
        "filesystem_uuid": fs_uuid,
        "volume_label": vol_label,
        "hash_seed": hash_seed,
        "layout": layout,
        "entries": entries,
    }


def verify_ext4_image(
    image_path: Path,
    *,
    manifest: dict[str, Any] | None = None,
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
            image, validated_manifest, check_all_bytes=check_all_bytes,
            max_byte_checks=max_byte_checks, max_single_file_read=max_single_file_read,
            tools=tools, expected_image=expected_image, max_image_bytes=max_image_bytes,
            require_ext4_magic=require_ext4_magic,
        )


def measure_native_ext4_image(image_path: Path, *, max_image_bytes: int) -> tuple[str, int]:
    """Independently measure a native ext4 file at a consumer's ownership boundary."""
    with open_ext4_input(image_path) as image:
        return image.measure(max_image_bytes, require_ext4_magic=True)


def _verify_ext4_input(
    image: Ext4Input,
    validated_manifest: dict[str, Any] | None,
    *,
    check_all_bytes: bool,
    max_byte_checks: int,
    max_single_file_read: int,
    tools: E2fsTools | None,
    expected_image: Ext4ImagePin | None,
    max_image_bytes: int | None,
    require_ext4_magic: bool,
) -> dict[str, Any]:
    independent_identity: tuple[str, int] | None = None
    if expected_image is not None:
        if type(expected_image.size_bytes) is not int or expected_image.size_bytes <= 0:
            raise Ext4Error(f"Invalid byte count for {expected_image.label}")
        independent_identity = (
            normalize_sha256(expected_image.sha256, context=f"{expected_image.label} pin"),
            expected_image.size_bytes,
        )
    errors: list[str] = []

    actual_image_sha256, actual_image_size = image.measure(max_image_bytes, require_ext4_magic=require_ext4_magic)
    if expected_image is not None and independent_identity != (actual_image_sha256, actual_image_size):
        errors.append(f"{expected_image.label} SHA-256/size mismatch")
    image_sha256_verified: bool | None = None
    if validated_manifest is not None:
        exp_img_sha = validated_manifest["image_sha256"]
        exp_img_size = validated_manifest["image_size_bytes"]
        if actual_image_size != exp_img_size:
            errors.append(
                f"Whole-image size mismatch: expected {exp_img_size} bytes, got {actual_image_size} bytes"
            )
        if actual_image_sha256 != exp_img_sha:
            errors.append(
                f"Whole-image SHA-256 mismatch: expected {exp_img_sha}, got {actual_image_sha256}"
            )
            image_sha256_verified = False
        else:
            image_sha256_verified = True

    entries = validated_manifest["entries"] if validated_manifest is not None else []
    expected_regular_files = sum(1 for entry in entries if entry["kind"] == "file")
    report = {
        "verified": False,
        "manifest_supplied": validated_manifest is not None,
        "check_all_bytes": check_all_bytes,
        "image_path": str(image.path),
        "image_size_bytes": actual_image_size,
        "image_sha256": actual_image_sha256,
        "image_sha256_verified": image_sha256_verified,
        "e2fsck_clean": False,
        "superblock": {},
        "checked_stat_entries": 0,
        "expected_regular_files": expected_regular_files,
        "checked_file_bytes": 0,
        "checked_symlinks": 0,
        "checked_hardlinks": 0,
        "usr_merge_verified": False,
        "errors": errors,
    }
    if errors:
        return report

    e2tools = tools or discover_e2fs_tools()
    image.check_unchanged()
    image_path = image.tool_path

    # 1. Read-only e2fsck -fn
    fsck = subprocess.run(
        [str(e2tools.e2fsck), "-fn", str(image_path)],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=180,
    )
    if fsck.returncode != 0:
        errors.append(
            f"e2fsck -fn failed (rc={fsck.returncode}): {(fsck.stdout + fsck.stderr).strip()}"
        )

    # 2. Read-only debugfs superblock stats
    image.check_unchanged()
    stats_proc = subprocess.run(
        [str(e2tools.debugfs), "-R", "stats", str(image_path)],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
    )
    if stats_proc.returncode != 0:
        errors.append(f"debugfs stats failed (rc={stats_proc.returncode}): {stats_proc.stderr.strip()}")
        superblock: dict[str, Any] = {}
    else:
        superblock = _parse_debugfs_superblock(stats_proc.stdout)

    if superblock.get("Block size") not in (None, "4096"):
        errors.append(f"Unexpected ext4 block size: {superblock.get('Block size')!r} (expected '4096')")
    if superblock.get("Filesystem state") not in (None, "clean"):
        errors.append(f"Unexpected ext4 filesystem state: {superblock.get('Filesystem state')!r}")

    checked_stats = 0
    checked_file_bytes = 0
    checked_symlinks = 0
    checked_hardlinks = 0
    usr_merge_verified = False

    if validated_manifest is not None:
        expected_uuid = validated_manifest["filesystem_uuid"]
        expected_label = validated_manifest["volume_label"]
        expected_seed = validated_manifest["hash_seed"]
        if superblock.get("Filesystem UUID") != expected_uuid:
            errors.append(
                f"UUID mismatch: expected {expected_uuid}, got {superblock.get('Filesystem UUID')}"
            )
        if superblock.get("Filesystem volume name") != expected_label:
            errors.append(
                f"Volume label mismatch: expected {expected_label!r}, got {superblock.get('Filesystem volume name')!r}"
            )
        if superblock.get("Directory Hash Seed") != expected_seed:
            errors.append(
                f"Hash seed mismatch: expected {expected_seed}, got {superblock.get('Directory Hash Seed')}"
            )

        stat_paths: list[str] = ["/"] + [str(e["path"]) for e in entries]

        # Batch stat all entries in one read-only debugfs invocation
        cmd_lines = [f"stat {_debugfs_quote_path(p)}" for p in stat_paths]
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False) as tf:
            tf.write("\n".join(cmd_lines) + "\n")
            cmd_file = Path(tf.name)
        try:
            image.check_unchanged()
            batch = subprocess.run(
                [str(e2tools.debugfs), "-f", str(cmd_file), str(image_path)],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=180,
            )
        finally:
            cmd_file.unlink(missing_ok=True)

        parsed_stats = _parse_batch_debugfs_stats(batch.stdout)

        # Verify root inode
        root_stat = parsed_stats.get("/")
        if not root_stat or not root_stat.get("found"):
            errors.append("Root inode '/' missing in ext4 image")
        else:
            if root_stat.get("type") != "directory":
                errors.append(f"Root '/' type is {root_stat.get('type')}, expected directory")
            if root_stat.get("uid") != 0 or root_stat.get("gid") != 0:
                errors.append(f"Root '/' owner is {root_stat.get('uid')}:{root_stat.get('gid')}, expected 0:0")

        kind_to_ext_type = {
            "dir": "directory",
            "file": "regular",
            "symlink": "symlink",
            "hardlink": "regular",
        }

        file_candidates: list[dict[str, Any]] = []
        hardlink_entries: list[dict[str, Any]] = []

        for entry in entries:
            path = str(entry["path"])
            kind = str(entry["kind"])
            exp_mode = int(str(entry["mode"]), 8)
            exp_uid = int(entry["uid"])
            exp_gid = int(entry["gid"])
            exp_size = int(entry["size"])

            st_rec = parsed_stats.get(path)
            checked_stats += 1
            if not st_rec or not st_rec.get("found"):
                errors.append(f"Missing path in ext4 image: {path}")
                continue

            exp_type = kind_to_ext_type[kind]
            if st_rec.get("type") != exp_type:
                errors.append(f"{path}: type {st_rec.get('type')!r} != expected {exp_type!r}")
                continue
            if st_rec.get("uid") != exp_uid or st_rec.get("gid") != exp_gid:
                errors.append(
                    f"{path}: owner {st_rec.get('uid')}:{st_rec.get('gid')} != expected {exp_uid}:{exp_gid}"
                )
            if kind != "symlink" and st_rec.get("mode") != exp_mode:
                errors.append(
                    f"{path}: mode {st_rec.get('mode', 0):04o} != expected {exp_mode:04o}"
                )
            if kind in ("file", "symlink", "hardlink") and st_rec.get("size") != exp_size:
                errors.append(f"{path}: size {st_rec.get('size')} != expected {exp_size}")

            if kind == "symlink":
                checked_symlinks += 1
                exp_target = str(entry["linkname"])
                fast_dest = st_rec.get("fast_link_dest")
                if fast_dest is not None:
                    actual_target = fast_dest
                else:
                    # Slow symlink (> 60 bytes): read target string via read-only debugfs cat
                    image.check_unchanged()
                    _, sym_len, sym_bytes = _debugfs_cat_hash(
                        e2tools.debugfs,
                        image_path,
                        path,
                        max_bytes=4096,
                    )
                    if sym_bytes is None or sym_len != exp_size:
                        errors.append(f"{path}: slow symlink read mismatch")
                        continue
                    actual_target = sym_bytes.decode("utf-8", errors="replace")
                if actual_target != exp_target:
                    errors.append(
                        f"{path}: symlink target {actual_target!r} != expected {exp_target!r}"
                    )
            elif kind == "file":
                file_candidates.append(entry)
            elif kind == "hardlink":
                hardlink_entries.append(entry)

        # Verify hardlinks share the exact same ext4 inode number as their target
        for hl in hardlink_entries:
            checked_hardlinks += 1
            hl_path = str(hl["path"])
            target_path = "/" + str(hl["linkname"]).lstrip("/")
            hl_st = parsed_stats.get(hl_path, {})
            tgt_st = parsed_stats.get(target_path, {})
            if not hl_st.get("found") or not tgt_st.get("found"):
                continue
            if hl_st.get("inode") != tgt_st.get("inode"):
                errors.append(
                    f"Hardlink {hl_path} (inode {hl_st.get('inode')}) does not share inode with "
                    f"{target_path} (inode {tgt_st.get('inode')})"
                )
            if int(hl_st.get("links", 0)) < 2:
                errors.append(f"Hardlink {hl_path} has link count {hl_st.get('links')} < 2")

        # Verify file bytes via read-only debugfs cat
        if check_all_bytes or len(file_candidates) <= max_byte_checks:
            to_verify_bytes = file_candidates
        else:
            priority = [
                f
                for f in file_candidates
                if f.get("elf")
                or str(f.get("source_layer", "")).startswith(("inject:", "overlay:", "frico:"))
                or "pico4" in str(f.get("path", ""))
            ]
            seen_p = {str(f["path"]) for f in priority}
            rest = [f for f in file_candidates if str(f["path"]) not in seen_p]
            to_verify_bytes = (priority + rest)[:max_byte_checks]

        for fentry in to_verify_bytes:
            fpath = str(fentry["path"])
            exp_sha = str(fentry["sha256"]).lower()
            exp_size = int(fentry["size"])
            if exp_size > max_single_file_read:
                if check_all_bytes:
                    errors.append(
                        f"{fpath}: size {exp_size} exceeds max_single_file_read ({max_single_file_read}); "
                        "cannot complete check_all_bytes verification"
                    )
                continue
            image.check_unchanged()
            try:
                got_sha, got_size, _ = _debugfs_cat_hash(
                    e2tools.debugfs,
                    image_path,
                    fpath,
                    max_bytes=max(exp_size, 1) + 4096,
                )
            except Ext4Error as exc:
                errors.append(str(exc))
                continue
            checked_file_bytes += 1
            if got_size != exp_size or got_sha != exp_sha:
                errors.append(
                    f"{fpath}: content mismatch (got {got_size}B sha256={got_sha}, "
                    f"expected {exp_size}B sha256={exp_sha})"
                )

        if check_all_bytes and checked_file_bytes != expected_regular_files:
            errors.append(
                f"check_all_bytes incomplete: checked {checked_file_bytes} of "
                f"{expected_regular_files} regular files"
            )

        if validated_manifest["layout"] == "usr-merge":
            missing_um = []
            for alias, target in USR_MERGE_SYMLINKS:
                p = "/" + alias
                rec = parsed_stats.get(p)
                if not rec or not rec.get("found") or rec.get("type") != "symlink":
                    missing_um.append(f"{p} (missing or not symlink)")
                elif rec.get("fast_link_dest") != target:
                    missing_um.append(f"{p} -> {rec.get('fast_link_dest')!r} != {target!r}")
            if missing_um:
                errors.append("usr-merge verification failed: " + ", ".join(missing_um))
            else:
                usr_merge_verified = True

    return {
        **report,
        "verified": len(errors) == 0,
        "e2fsck_clean": fsck.returncode == 0,
        "superblock": superblock,
        "checked_stat_entries": checked_stats,
        "expected_regular_files": expected_regular_files,
        "checked_file_bytes": checked_file_bytes,
        "checked_symlinks": checked_symlinks,
        "checked_hardlinks": checked_hardlinks,
        "usr_merge_verified": usr_merge_verified,
    }
