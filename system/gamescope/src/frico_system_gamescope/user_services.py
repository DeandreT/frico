# SPDX-License-Identifier: MIT
"""Compose stock user-manager files offline, without creating an account."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
from typing import Any

from . import client_libraries, safety
from ._contracts import GamescopeBuildError, GamescopeVerifyError, _LayerEntry
from ._imports import _ensure_sys_path, repo_root
from ._verification import (
    _composed_base_records,
    _compute_composed_base_tree_sha256,
    _hash_tree_as_composed_base,
)

# Pin the paired bridge's layout line and v1 header together, before decoding
# any paths. All member selections, digests and modes come from the Rust policy.
_PREFIX_SHA256 = "a1cf582e56b00f49f2ea3a784d2e343d2305d6dc254e82f04e0be0cc680b011f"
_SHARED = frozenset(
    {
        "usr/lib/libtirpc.so.3.0.0",
        "usr/lib/libtirpc.so.3",
        "usr/share/licenses/libtirpc/LICENSE",
    }
)


def _collect(inputs: Path) -> bytes:
    _ensure_sys_path(repo_root() / "src")
    from frico._engine import EngineSpec, EngineUnavailable, _pinned_engine

    try:
        with _pinned_engine(EngineSpec.FRICO_RS) as fd:
            result = subprocess.run(
                ["frico-rs", "curated-boot-v1", "user-service-composition"],
                executable=f"/proc/self/fd/{fd}",
                pass_fds=(fd,),
                cwd=inputs,
                env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"},
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=60,
                check=False,
            )
    except (EngineUnavailable, OSError, subprocess.TimeoutExpired) as exc:
        raise GamescopeBuildError("Paired user-service collector unavailable") from exc
    if result.returncode:
        raise GamescopeBuildError("User-service archive or paired engine refused")
    return result.stdout


def _decode(frame: bytes) -> tuple[dict[str, _LayerEntry], str, str]:
    layout, _, rest = frame.partition(b"\n")
    header, _, payload = rest.partition(b"\n")
    if hashlib.sha256(layout + b"\n" + header + b"\n").hexdigest() != _PREFIX_SHA256:
        raise GamescopeVerifyError("Unexpected user-service layout or header")
    _, size, digest, spec = header.decode("ascii").split()
    if len(payload) != int(size) or hashlib.sha256(payload).hexdigest() != digest:
        raise GamescopeVerifyError("User-service payload mismatch")
    files, links = json.loads(layout)
    entries: dict[str, _LayerEntry] = {}
    offset = 0
    for path, mode, length, sha in files:
        data = payload[offset : offset + length]
        if hashlib.sha256(data).hexdigest() != sha:
            raise GamescopeVerifyError(f"User-service member mismatch: {path}")
        entries[path] = _LayerEntry(path, "file", mode, data, length, sha256=sha)
        offset += length
    for path, mode, target in links:
        entries[path] = _LayerEntry(path, "symlink", mode, linkname=target)
    return entries, spec, digest


def _plan(
    source: list[dict[str, Any]], entries: dict[str, _LayerEntry]
) -> tuple[dict[str, _LayerEntry], str]:
    expected = {record["path"]: record for record in source}
    if expected.keys() & entries.keys() != _SHARED:
        raise GamescopeVerifyError("Expected exactly the three shared libtirpc paths")
    additions: dict[str, _LayerEntry] = {}
    for path, entry in entries.items():
        record = entry.to_manifest_record()
        del record["source_pkg"]
        if path in _SHARED:
            if expected[path] != record:
                raise GamescopeVerifyError(f"Shared libtirpc mismatch: {path}")
            continue
        for parent in Path(path).parents:
            if parent == Path("."):
                break
            directory = expected.setdefault(
                str(parent), {"path": str(parent), "kind": "dir", "mode": "0755"}
            )
            if directory["kind"] != "dir":
                raise GamescopeVerifyError(f"Non-directory ancestor: {parent}")
        expected[path] = record
        additions[path] = entry
    return additions, _compute_composed_base_tree_sha256(list(expected.values()))


def compose_user_services(
    base_dir: Path, inputs_dir: Path, output: Path
) -> dict[str, Any]:
    """Publish a fresh native base only after independent whole-tree readback."""
    base = safety.validate_existing_dir(base_dir, "base_dir")
    inputs = safety.validate_existing_dir(inputs_dir, "inputs_dir")
    safety.assert_non_overlapping(base, "base_dir", inputs, "inputs_dir")
    source = _composed_base_records(base)
    predecessor = client_libraries._TREE_SHA
    if (
        stat.S_IMODE(base.lstat().st_mode) != 0o755
        or _compute_composed_base_tree_sha256(source) != predecessor
    ):
        raise GamescopeVerifyError("Expected the exact client-library composition")
    entries, spec, payload = _decode(_collect(inputs))
    additions, expected = _plan(source, entries)
    fd, out = safety.create_private_fresh_dir(
        output, forbidden_overlaps=[(base, "base_dir"), (inputs, "inputs_dir")]
    )
    try:
        with tempfile.TemporaryDirectory(dir=out) as tmp:
            merged = Path(tmp) / "merged"
            delta = Path(tmp) / "delta"
            for directory in (delta, merged):
                directory.mkdir(mode=0o700)
                root = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    os.fchmod(root, 0o755)
                    if directory == delta:
                        client_libraries._stage(root, additions)
                    else:
                        safety.copy_merge_no_clobber_confined(base, delta, root)
                finally:
                    os.close(root)
            if (
                stat.S_IMODE(merged.lstat().st_mode) != 0o755
                or _hash_tree_as_composed_base(merged) != expected
            ):
                raise GamescopeVerifyError("User-service composition digest mismatch")
            if (
                stat.S_IMODE(base.lstat().st_mode) != 0o755
                or _hash_tree_as_composed_base(base) != predecessor
            ):
                raise GamescopeVerifyError("Client-library predecessor changed")
            os.rename(merged, "base", dst_dir_fd=fd)
    finally:
        os.close(fd)
    return {
        "base_dir": str(out / "base"),
        "source_tree_sha256": predecessor,
        "tree_sha256": expected,
        "user_service_spec_sha256": spec,
        "user_service_payload_sha256": payload,
        "shared_paths": sorted(_SHARED),
        "added_files_and_links": len(additions),
        "account_created": False,
        "service_activation": False,
    }
