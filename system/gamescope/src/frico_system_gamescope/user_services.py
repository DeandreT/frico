# SPDX-License-Identifier: MIT
"""Compose stock user-manager or Wi-Fi authority files offline."""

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
_WIFI_PREFIX_SHA256 = "2825dae2b578d5d57bc8c7e099845298032834457a122f92217c1f58182c0668"
_USER_TREE_SHA256 = "3657b0f6e323bfc0438265d84755de1e6e8a126e97ae0b431a0b58949ffa429d"
_SHARED = frozenset(
    {
        "usr/lib/libtirpc.so.3.0.0",
        "usr/lib/libtirpc.so.3",
        "usr/share/licenses/libtirpc/LICENSE",
    }
)


def _collect(inputs: Path, *, wifi: bool = False) -> bytes:
    _ensure_sys_path(repo_root() / "src")
    from frico._engine import EngineSpec, EngineUnavailable, _pinned_engine

    operation = "wifi-authorization-composition" if wifi else "user-service-composition"
    try:
        with _pinned_engine(EngineSpec.FRICO_RS) as fd:
            result = subprocess.run(
                ["frico-rs", "curated-boot-v1", operation],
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
        raise GamescopeBuildError(f"Paired {operation} collector unavailable") from exc
    if result.returncode:
        raise GamescopeBuildError(f"{operation}: archive or paired engine refused")
    return result.stdout


def _decode(
    frame: bytes, *, wifi: bool = False
) -> tuple[dict[str, _LayerEntry], str, str]:
    layout, _, rest = frame.partition(b"\n")
    header, _, payload = rest.partition(b"\n")
    prefix = _WIFI_PREFIX_SHA256 if wifi else _PREFIX_SHA256
    if hashlib.sha256(layout + b"\n" + header + b"\n").hexdigest() != prefix:
        raise GamescopeVerifyError("Unexpected service layout or header")
    _, size, digest, spec = header.decode("ascii").split()
    if len(payload) != int(size) or hashlib.sha256(payload).hexdigest() != digest:
        raise GamescopeVerifyError("Service payload mismatch")
    files, links = json.loads(layout)
    entries: dict[str, _LayerEntry] = {}
    offset = 0
    for path, mode, length, sha in files:
        data = payload[offset : offset + length]
        if hashlib.sha256(data).hexdigest() != sha:
            raise GamescopeVerifyError(f"Service member mismatch: {path}")
        entries[path] = _LayerEntry(path, "file", mode, data, length, sha256=sha)
        offset += length
    for path, mode, target in links:
        entries[path] = _LayerEntry(path, "symlink", mode, linkname=target)
    return entries, spec, digest


def _plan(
    source: list[dict[str, Any]], entries: dict[str, _LayerEntry], *, wifi: bool = False
) -> tuple[dict[str, _LayerEntry], str]:
    expected = {record["path"]: record for record in source}
    shared = frozenset() if wifi else _SHARED
    if expected.keys() & entries.keys() != shared:
        if wifi:
            raise GamescopeVerifyError("Wi-Fi authorization requires a disjoint layer")
        raise GamescopeVerifyError("Expected exactly the three shared libtirpc paths")
    additions: dict[str, _LayerEntry] = {}
    for path, entry in entries.items():
        record = entry.to_manifest_record()
        del record["source_pkg"]
        if path in shared:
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
    """Add the stock user manager to the client-library composition."""
    return _compose(base_dir, inputs_dir, output, wifi=False)


def compose_wifi_authorization(
    base_dir: Path, inputs_dir: Path, output: Path
) -> dict[str, Any]:
    """Add only the pinned stock authority to the stock user-manager base."""
    return _compose(base_dir, inputs_dir, output, wifi=True)


def _compose(
    base_dir: Path, inputs_dir: Path, output: Path, *, wifi: bool
) -> dict[str, Any]:
    """Publish a fresh native base only after independent whole-tree readback."""
    base = safety.validate_existing_dir(base_dir, "base_dir")
    inputs = safety.validate_existing_dir(inputs_dir, "inputs_dir")
    safety.assert_non_overlapping(base, "base_dir", inputs, "inputs_dir")
    source = _composed_base_records(base)
    predecessor = _USER_TREE_SHA256 if wifi else client_libraries._TREE_SHA
    if (
        stat.S_IMODE(base.lstat().st_mode) != 0o755
        or _compute_composed_base_tree_sha256(source) != predecessor
    ):
        layer = "user-service" if wifi else "client-library"
        raise GamescopeVerifyError(f"Expected the exact {layer} composition")
    entries, spec, payload = _decode(_collect(inputs, wifi=wifi), wifi=wifi)
    additions, expected = _plan(source, entries, wifi=wifi)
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
                raise GamescopeVerifyError("Service composition digest mismatch")
            if (
                stat.S_IMODE(base.lstat().st_mode) != 0o755
                or _hash_tree_as_composed_base(base) != predecessor
            ):
                raise GamescopeVerifyError("Service composition predecessor changed")
            os.rename(merged, "base", dst_dir_fd=fd)
    finally:
        os.close(fd)
    return {
        "base_dir": str(out / "base"),
        "source_tree_sha256": predecessor,
        "tree_sha256": expected,
        (
            "wifi_authorization_layout_sha256" if wifi else "user_service_spec_sha256"
        ): spec,
        (
            "wifi_authorization_payload_sha256"
            if wifi
            else "user_service_payload_sha256"
        ): payload,
        "shared_paths": [] if wifi else sorted(_SHARED),
        "added_files_and_links": len(additions),
        "account_created": False,
        "service_activation": False,
    }
