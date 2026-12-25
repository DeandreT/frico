# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Deterministic ext4 assembly and exhaustive debugfs verification for board layers."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile
from typing import Any

from ._bundle_files import BundleBuildError, BundleVerifyError
from ._imports import import_frico_system

BOARD_LAYER_LABEL = "frico-pico4-lyr"
BOARD_LAYER_OVERLAY_ROOT = "/overlay"
BOARD_LAYER_LAYOUT = "preserve"
MAX_BOARD_LAYER_IMAGE_BYTES = 128 * 1024 * 1024
MAX_BOARD_LAYER_FILE_BYTES = 64 * 1024 * 1024
MAX_BOARD_LAYER_ENTRIES = 4096

_FORBIDDEN_EXT4_FEATURES = frozenset(
    {"has_journal", "orphan_file", "metadata_csum_seed"}
)
_LS_P_LINE_RE = re.compile(r"^/(\d+)/([0-7]+)/(\d+)/(\d+)/([^/]*)/(\d*)/$")
_STAT_INODE_RE = re.compile(
    r"^Inode:\s+(\d+)\s+Type:\s+(\S+)\s+Mode:\s+([0-7]+)\s+Flags:"
)
_STAT_USER_RE = re.compile(
    r"^User:\s+(\d+)\s+Group:\s+(\d+)\s+Project:\s+\d+\s+Size:\s+(\d+)"
)
_STAT_ACL_RE = re.compile(r"^File ACL:\s+(\d+)\s*$")
_STAT_LINKS_RE = re.compile(r"^Links:\s+(\d+)\s+")

_KIND_TO_EXT_TYPE = {
    "dir": "directory",
    "file": "regular",
    "symlink": "symlink",
}
_KIND_TO_S_IFMT = {
    "dir": 0o040000,
    "file": 0o100000,
    "symlink": 0o120000,
}


@dataclass(frozen=True, slots=True)
class BoardLayerEntry:
    """One canonical entry beneath ``/overlay/`` inside ``board-layer.ext4``."""

    kind: str  # "dir" | "file" | "symlink"
    mode: int
    size: int  # 0 for dir and symlink in board-layer.index; byte length for file
    digest_or_target: (
        str  # "-" for dir, 64-hex sha256 for file, link target for symlink
    )
    rel_path: str
    host_path: Path | None = None

    @property
    def mode_octal(self) -> str:
        return f"{self.mode:04o}"

    @property
    def ext4_path(self) -> str:
        return f"{BOARD_LAYER_OVERLAY_ROOT}/{self.rel_path}"

    @property
    def vfs_size(self) -> int:
        if self.kind == "symlink":
            return len(self.digest_or_target.encode("utf-8"))
        return self.size


def compute_board_layer_vfs_tree_sha256(
    entries: tuple[BoardLayerEntry, ...],
    *,
    source_date_epoch: int,
    label: str = BOARD_LAYER_LABEL,
) -> tuple[str, str, str]:
    """Recompute the exact ``frico_system`` VFS tree digest, UUID, and hash seed."""
    _, sys_ext4, _, _ = import_frico_system()

    # Include the synthetic /overlay directory created by assemble_ext4.
    vfs_rows: list[tuple[int, int, str, str, int, int, str, str]] = [
        (0, 0, "overlay", "dir", 0o755, 0, "", "")
    ]
    kind_rank = {"dir": 0, "file": 1, "symlink": 2}
    for entry in entries:
        vpath = f"overlay/{entry.rel_path}"
        sha = entry.digest_or_target if entry.kind == "file" else ""
        linkname = entry.digest_or_target if entry.kind == "symlink" else ""
        vfs_rows.append(
            (
                kind_rank[entry.kind],
                vpath.count("/"),
                vpath,
                entry.kind,
                entry.mode,
                entry.vfs_size,
                sha,
                linkname,
            )
        )
    vfs_rows.sort(key=lambda item: (item[0], item[1], item[2]))

    hasher = hashlib.sha256()
    hasher.update(
        (
            f"frico-vfs-v1\nlayout={BOARD_LAYER_LAYOUT}\n"
            f"label={label}\nepoch={source_date_epoch}\n"
        ).encode()
    )
    for _, _, vpath, kind, mode, size, sha, linkname in vfs_rows:
        line = (
            f"{vpath}\t{kind}\t{mode:04o}\t0:0\t"
            f"{source_date_epoch}\t{size}\t{sha}\t{linkname}\n"
        )
        hasher.update(line.encode("utf-8"))

    tree_sha256 = hasher.hexdigest()
    fs_uuid = str(sys_ext4.hex32_to_uuid(tree_sha256[:32]))
    hash_seed = str(sys_ext4.hex32_to_uuid(tree_sha256[32:]))
    return tree_sha256, fs_uuid, hash_seed


def build_in_memory_ext4_manifest(
    entries: tuple[BoardLayerEntry, ...],
    *,
    image_sha256: str,
    image_size_bytes: int,
    filesystem_uuid: str,
    hash_seed: str,
    source_date_epoch: int,
) -> dict[str, Any]:
    """Build the path-free in-memory ``frico_system`` v1 manifest for ``verify_ext4_image``."""
    manifest_entries: list[dict[str, Any]] = [
        {
            "path": BOARD_LAYER_OVERLAY_ROOT,
            "kind": "dir",
            "mode": "0755",
            "uid": 0,
            "gid": 0,
            "mtime": source_date_epoch,
            "size": 0,
            "source_layer": "board-layer",
        }
    ]
    for entry in entries:
        rec: dict[str, Any] = {
            "path": entry.ext4_path,
            "kind": entry.kind,
            "mode": entry.mode_octal,
            "uid": 0,
            "gid": 0,
            "mtime": source_date_epoch,
            "size": entry.vfs_size,
            "source_layer": "board-layer",
        }
        if entry.kind == "file":
            rec["sha256"] = entry.digest_or_target
        elif entry.kind == "symlink":
            rec["linkname"] = entry.digest_or_target
        manifest_entries.append(rec)

    return {
        "schema_version": 1,
        "generator": "frico_system",
        "layout": BOARD_LAYER_LAYOUT,
        "image": {
            "image_sha256": image_sha256,
            "image_size_bytes": image_size_bytes,
            "filesystem_uuid": filesystem_uuid,
            "volume_label": BOARD_LAYER_LABEL,
            "hash_seed": hash_seed,
        },
        "entry_count": len(manifest_entries),
        "entries": manifest_entries,
    }


def assemble_board_layer_ext4(
    entries: tuple[BoardLayerEntry, ...],
    image_path: Path,
    *,
    scratch_dir: Path,
    source_date_epoch: int,
) -> dict[str, Any]:
    """Assemble the deterministic journal-free rootless ext4 board-layer volume."""
    sys_assembler, _, _, sys_vfs = import_frico_system()

    directories = [
        sys_assembler.DirSpec(path=BOARD_LAYER_OVERLAY_ROOT, mode=0o755, uid=0, gid=0)
    ]
    inject_files = []
    symlinks = []

    for entry in entries:
        if entry.kind == "dir":
            directories.append(
                sys_assembler.DirSpec(
                    path=entry.ext4_path,
                    mode=entry.mode,
                    uid=0,
                    gid=0,
                )
            )
        elif entry.kind == "file":
            if entry.host_path is None:
                raise BundleBuildError(
                    f"Internal error: missing source path for /{entry.rel_path}"
                )
            inject_files.append(
                sys_assembler.InjectFileSpec(
                    src=entry.host_path,
                    dest=entry.ext4_path,
                    mode=entry.mode,
                    uid=0,
                    gid=0,
                    sha256=entry.digest_or_target,
                )
            )
        elif entry.kind == "symlink":
            symlinks.append(
                sys_assembler.SymlinkSpec(
                    path=entry.ext4_path,
                    target=entry.digest_or_target,
                    uid=0,
                    gid=0,
                )
            )
        else:
            raise BundleBuildError(
                f"Unsupported board-layer entry kind: {entry.kind!r}"
            )

    limits = sys_vfs.ResourceLimits(
        max_file_bytes=MAX_BOARD_LAYER_FILE_BYTES,
        max_entries=MAX_BOARD_LAYER_ENTRIES + 1,
        max_image_mib=MAX_BOARD_LAYER_IMAGE_BYTES // (1024 * 1024),
    )
    asm_cfg = sys_assembler.AssemblyConfig(
        name="frico-pico4-board-layer",
        description="Deterministic read-only PICO 4 FOSS board-layer ext4 volume",
        completeness="pico4_board_layer_only",
        layout=BOARD_LAYER_LAYOUT,
        volume_label=BOARD_LAYER_LABEL,
        source_date_epoch=source_date_epoch,
        journal_mib=0,
        require_aarch64_elf=True,
        allow_suid=False,
        ensure_runtime_dirs=False,
        embed_manifest=False,
        limits=limits,
        base_dir=None,
        directories=directories,
        inject_files=inject_files,
        symlinks=symlinks,
    )
    ext4_work = scratch_dir / "ext4-work"
    ext4_work.mkdir(mode=0o700, exist_ok=True)
    temp_manifest = scratch_dir / "assembly-manifest.json"
    try:
        asm_manifest = sys_assembler.assemble_ext4(
            asm_cfg,
            image_path,
            manifest_path=temp_manifest,
            work_dir=ext4_work,
            verify=True,
            check_all_bytes=True,
        )
    except Exception as exc:
        raise BundleBuildError(f"Board-layer ext4 assembly failed: {exc}") from exc

    image_info = asm_manifest.get("image")
    if not isinstance(image_info, dict):
        raise BundleBuildError("frico_system returned malformed image metadata")
    return image_info


def _quote_debugfs_path(path: str) -> str:
    if '"' in path or "\n" in path or "\r" in path or "\x00" in path:
        raise BundleVerifyError(
            f"Board-layer path contains unsupported debugfs characters: {path!r}"
        )
    return f'"{path}"'


def _parse_audit_output(
    stdout: str,
    expected_commands: list[tuple[str, str]],
) -> tuple[
    dict[str, list[tuple[str, int, int, int, int]]],
    dict[str, dict[str, Any]],
    dict[str, list[str]],
]:
    ls_results: dict[str, list[tuple[str, int, int, int, int]]] = {}
    stat_results: dict[str, dict[str, Any]] = {}
    ea_results: dict[str, list[str]] = {}

    seen_commands: list[tuple[str, str]] = []
    cur_kind: str | None = None
    cur_path: str | None = None

    for raw_line in stdout.splitlines():
        if raw_line.startswith("debugfs: "):
            cmd = raw_line[len("debugfs: ") :].strip()
            matched_kind: str | None = None
            arg = ""
            for prefix, kind in (
                ("ls -p ", "ls"),
                ("stat ", "stat"),
                ("ea_list ", "ea"),
            ):
                if cmd.startswith(prefix):
                    matched_kind = kind
                    arg = cmd[len(prefix) :].strip()
                    break
            if (
                matched_kind is None
                or len(arg) < 2
                or not (arg.startswith('"') and arg.endswith('"'))
            ):
                raise BundleVerifyError(
                    f"Unexpected debugfs command echo: {raw_line!r}"
                )
            path = arg[1:-1]
            cur_kind = matched_kind
            cur_path = path
            seen_commands.append((cur_kind, cur_path))
            if cur_kind == "ls":
                ls_results[cur_path] = []
            elif cur_kind == "stat":
                stat_results[cur_path] = {"found": False}
            else:
                ea_results[cur_path] = []
            continue

        if cur_kind is None or cur_path is None:
            if raw_line.strip():
                raise BundleVerifyError(
                    f"Unexpected output before debugfs command header: {raw_line!r}"
                )
            continue

        if cur_kind == "ls":
            if not raw_line:
                continue
            m_ls = _LS_P_LINE_RE.match(raw_line)
            if not m_ls:
                raise BundleVerifyError(
                    f"Malformed debugfs ls -p line for {cur_path}: {raw_line!r}"
                )
            ino = int(m_ls.group(1))
            mode_full = int(m_ls.group(2), 8)
            uid = int(m_ls.group(3))
            gid = int(m_ls.group(4))
            name = m_ls.group(5)
            if ino == 0:
                if name:
                    raise BundleVerifyError(
                        f"Non-empty deleted/zero-inode entry in {cur_path}: {name!r}"
                    )
                continue
            if not name:
                raise BundleVerifyError(f"Unnamed active inode {ino} inside {cur_path}")
            if name in (".", ".."):
                continue
            ls_results[cur_path].append((name, ino, mode_full, uid, gid))
        elif cur_kind == "stat":
            rec = stat_results[cur_path]
            m_inode = _STAT_INODE_RE.match(raw_line)
            if m_inode:
                rec["found"] = True
                rec["inode"] = int(m_inode.group(1))
                rec["type"] = m_inode.group(2)
                rec["mode"] = int(m_inode.group(3), 8)
                continue
            m_user = _STAT_USER_RE.match(raw_line)
            if m_user:
                rec["uid"] = int(m_user.group(1))
                rec["gid"] = int(m_user.group(2))
                rec["size"] = int(m_user.group(3))
                continue
            m_acl = _STAT_ACL_RE.match(raw_line)
            if m_acl:
                rec["file_acl"] = int(m_acl.group(1))
                continue
            m_links = _STAT_LINKS_RE.match(raw_line)
            if m_links:
                rec["links"] = int(m_links.group(1))
                continue
        elif cur_kind == "ea" and raw_line.strip():
            ea_results[cur_path].append(raw_line.strip())

    if seen_commands != expected_commands:
        raise BundleVerifyError(
            "Read-only debugfs audit output did not match the expected command sequence"
        )
    return ls_results, stat_results, ea_results


def _run_debugfs_structure_audit(
    image_path: Path,
    entries: tuple[BoardLayerEntry, ...],
    *,
    expected_stamp: tuple[int, int, int, int, int, int],
    superblock: dict[str, Any],
) -> None:
    """Enforce zero hidden entries, empty lost+found, zero hardlinks, and zero xattrs."""
    _, sys_ext4, _, _ = import_frico_system()
    from frico_system._ext4_input import open_ext4_input

    raw_features = str(superblock.get("Filesystem features") or "").split()
    forbidden = sorted(set(raw_features) & _FORBIDDEN_EXT4_FEATURES)
    if forbidden:
        raise BundleVerifyError(
            f"board-layer.ext4 has disallowed ext4 features: {', '.join(forbidden)}"
        )

    expected_children: dict[str, dict[str, BoardLayerEntry]] = {
        BOARD_LAYER_OVERLAY_ROOT: {}
    }
    for entry in entries:
        if entry.kind == "dir":
            expected_children[entry.ext4_path] = {}

    for entry in entries:
        if "/" in entry.rel_path:
            parent_rel, leaf = entry.rel_path.rsplit("/", 1)
            parent_ext4 = f"{BOARD_LAYER_OVERLAY_ROOT}/{parent_rel}"
        else:
            leaf = entry.rel_path
            parent_ext4 = BOARD_LAYER_OVERLAY_ROOT
        if parent_ext4 not in expected_children:
            raise BundleVerifyError(
                f"Internal error: missing parent dir {parent_ext4} for {entry.ext4_path}"
            )
        expected_children[parent_ext4][leaf] = entry

    ls_dirs = ["/", "/lost+found", BOARD_LAYER_OVERLAY_ROOT] + [
        entry.ext4_path for entry in entries if entry.kind == "dir"
    ]
    all_paths = ["/", "/lost+found", BOARD_LAYER_OVERLAY_ROOT] + [
        entry.ext4_path for entry in entries
    ]

    expected_commands: list[tuple[str, str]] = []
    cmd_lines: list[str] = []
    for dpath in ls_dirs:
        expected_commands.append(("ls", dpath))
        cmd_lines.append(f"ls -p {_quote_debugfs_path(dpath)}")
    for path in all_paths:
        expected_commands.append(("stat", path))
        cmd_lines.append(f"stat {_quote_debugfs_path(path)}")
    for path in all_paths:
        expected_commands.append(("ea", path))
        cmd_lines.append(f"ea_list {_quote_debugfs_path(path)}")

    tools = sys_ext4.discover_e2fs_tools()
    with open_ext4_input(image_path) as ext4_input:
        actual_stamp = (
            ext4_input.initial.st_dev,
            ext4_input.initial.st_ino,
            ext4_input.initial.st_mode,
            ext4_input.initial.st_size,
            ext4_input.initial.st_mtime_ns,
            ext4_input.initial.st_ctime_ns,
        )
        if actual_stamp != expected_stamp:
            raise BundleVerifyError(
                "board-layer.ext4 changed between verification stages"
            )
        with tempfile.NamedTemporaryFile(
            "w", encoding="utf-8", prefix="frico-bl-dbg-", delete=False
        ) as tf:
            tf.write("\n".join(cmd_lines) + "\n")
            cmd_file = Path(tf.name)
        try:
            ext4_input.check_unchanged()
            proc = subprocess.run(
                [str(tools.debugfs), "-f", str(cmd_file), str(ext4_input.tool_path)],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=180,
                check=False,
            )
            ext4_input.check_unchanged()
        finally:
            cmd_file.unlink(missing_ok=True)

    stderr_errors = [
        line.strip()
        for line in (proc.stderr or "").splitlines()
        if line.strip() and not line.startswith("debugfs ")
    ]
    if proc.returncode != 0 or stderr_errors:
        detail = "; ".join(stderr_errors[:5]) or f"rc={proc.returncode}"
        raise BundleVerifyError(f"debugfs structural audit failed: {detail}")

    ls_results, stat_results, ea_results = _parse_audit_output(
        proc.stdout, expected_commands
    )

    # 1. Zero extended attributes on every inode (both inline and external ACL block).
    for path in all_paths:
        if ea_results.get(path):
            raise BundleVerifyError(
                f"board-layer.ext4 contains disallowed extended attributes on {path}"
            )
        st = stat_results.get(path)
        if not st or not st.get("found"):
            raise BundleVerifyError(f"board-layer.ext4 missing inode {path}")
        if st.get("file_acl", 0) != 0:
            raise BundleVerifyError(
                f"board-layer.ext4 inode {path} has non-zero File ACL block ({st.get('file_acl')})"
            )

    # 2. Exact ext4 root layout: only empty /lost+found (0700) and /overlay (0755).
    root_entries = {
        name: (ino, mode_f, uid, gid) for name, ino, mode_f, uid, gid in ls_results["/"]
    }
    if set(root_entries.keys()) != {"lost+found", "overlay"}:
        raise BundleVerifyError(
            f"board-layer.ext4 root '/' entries must be ['lost+found', 'overlay'], got {sorted(root_entries)}"
        )
    if ls_results["/lost+found"]:
        names = sorted(item[0] for item in ls_results["/lost+found"])
        raise BundleVerifyError(
            f"board-layer.ext4 /lost+found must be empty, found: {names}"
        )

    for fixed_path, exp_mode, exp_links in (
        ("/", 0o755, 4),
        ("/lost+found", 0o700, 2),
        (BOARD_LAYER_OVERLAY_ROOT, 0o755, None),
    ):
        st = stat_results[fixed_path]
        if (
            st.get("type") != "directory"
            or st.get("mode") != exp_mode
            or st.get("uid") != 0
            or st.get("gid") != 0
        ):
            raise BundleVerifyError(
                f"board-layer.ext4 {fixed_path} metadata mismatch: "
                f"type={st.get('type')!r} mode={st.get('mode', 0):04o} "
                f"owner={st.get('uid')}:{st.get('gid')}"
            )
        if exp_links is not None and st.get("links") != exp_links:
            raise BundleVerifyError(
                f"board-layer.ext4 {fixed_path} link count {st.get('links')} != {exp_links}"
            )

    # 3. 1:1 child verification for /overlay and every directory beneath it.
    seen_leaf_inodes: dict[int, str] = {}
    for parent_ext4, exp_map in expected_children.items():
        observed_list = ls_results[parent_ext4]
        observed_names: dict[str, tuple[int, int, int, int]] = {}
        for name, ino, mode_full, uid, gid in observed_list:
            if name in observed_names:
                raise BundleVerifyError(
                    f"board-layer.ext4 duplicate directory entry {name!r} in {parent_ext4}"
                )
            observed_names[name] = (ino, mode_full, uid, gid)

        extra = sorted(set(observed_names) - set(exp_map))
        missing = sorted(set(exp_map) - set(observed_names))
        if extra or missing:
            raise BundleVerifyError(
                f"board-layer.ext4 directory {parent_ext4} mismatch: extra={extra}, missing={missing}"
            )

        for name, entry in exp_map.items():
            ino, mode_full, uid, gid = observed_names[name]
            if uid != 0 or gid != 0:
                raise BundleVerifyError(
                    f"board-layer.ext4 {entry.ext4_path} owner {uid}:{gid} != 0:0"
                )
            if (mode_full & 0o170000) != _KIND_TO_S_IFMT[entry.kind]:
                raise BundleVerifyError(
                    f"board-layer.ext4 {entry.ext4_path} file type bits {mode_full:06o} "
                    f"do not match {entry.kind}"
                )
            if (mode_full & 0o7777) != entry.mode or (mode_full & 0o7000) != 0:
                raise BundleVerifyError(
                    f"board-layer.ext4 {entry.ext4_path} mode {mode_full & 0o7777:04o} "
                    f"!= expected {entry.mode_octal}"
                )
            st = stat_results[entry.ext4_path]
            if (
                st.get("type") != _KIND_TO_EXT_TYPE[entry.kind]
                or st.get("uid") != 0
                or st.get("gid") != 0
                or st.get("mode") != entry.mode
                or (st.get("mode", 0) & 0o7000) != 0
            ):
                raise BundleVerifyError(
                    f"board-layer.ext4 stat mismatch for {entry.ext4_path}"
                )
            if entry.kind != "dir":
                if st.get("links") != 1:
                    raise BundleVerifyError(
                        f"board-layer.ext4 {entry.ext4_path} has link count {st.get('links')} (hardlinks forbidden)"
                    )
                prev = seen_leaf_inodes.get(ino)
                if prev is not None:
                    raise BundleVerifyError(
                        f"board-layer.ext4 {entry.ext4_path} shares inode {ino} with {prev} (hardlinks forbidden)"
                    )
                seen_leaf_inodes[ino] = entry.ext4_path


def verify_board_layer_ext4(
    image_path: Path,
    entries: tuple[BoardLayerEntry, ...],
    *,
    expected_image_sha256: str,
    expected_image_size_bytes: int,
    expected_filesystem_uuid: str,
    expected_hash_seed: str,
    source_date_epoch: int,
) -> tuple[str, int]:
    """Run ``e2fsck -fn``, full ``debugfs`` byte readback, and structural/xattr audits."""
    _, sys_ext4, _, _ = import_frico_system()

    try:
        st_before = os.lstat(image_path)
    except OSError as exc:
        raise BundleVerifyError(f"Cannot lstat board-layer.ext4: {exc}") from exc
    stamp_before = (
        st_before.st_dev,
        st_before.st_ino,
        st_before.st_mode,
        st_before.st_size,
        st_before.st_mtime_ns,
        st_before.st_ctime_ns,
    )

    if (
        expected_image_size_bytes <= 0
        or expected_image_size_bytes > MAX_BOARD_LAYER_IMAGE_BYTES
        or expected_image_size_bytes % 4096 != 0
    ):
        raise BundleVerifyError(
            f"board-layer.ext4 size {expected_image_size_bytes} must be a 4 KiB multiple <= {MAX_BOARD_LAYER_IMAGE_BYTES}"
        )

    in_memory_manifest = build_in_memory_ext4_manifest(
        entries,
        image_sha256=expected_image_sha256,
        image_size_bytes=expected_image_size_bytes,
        filesystem_uuid=expected_filesystem_uuid,
        hash_seed=expected_hash_seed,
        source_date_epoch=source_date_epoch,
    )
    try:
        report = sys_ext4.verify_ext4_image(
            image_path,
            manifest=in_memory_manifest,
            check_all_bytes=True,
            expected_image=sys_ext4.Ext4ImagePin(
                expected_image_sha256,
                expected_image_size_bytes,
                "Board-layer ext4 image",
            ),
            max_image_bytes=MAX_BOARD_LAYER_IMAGE_BYTES,
            require_ext4_magic=True,
        )
    except Exception as exc:
        raise BundleVerifyError(f"board-layer.ext4 verification error: {exc}") from exc

    if not report.get("verified") or not report.get("e2fsck_clean"):
        errs = report.get("errors") or ["ext4 verification failed"]
        raise BundleVerifyError(
            f"board-layer.ext4 verification failed: {'; '.join(errs[:5])}"
        )

    _run_debugfs_structure_audit(
        image_path,
        entries,
        expected_stamp=stamp_before,
        superblock=report.get("superblock") or {},
    )
    return str(report["image_sha256"]), int(report["image_size_bytes"])
