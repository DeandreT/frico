# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Opt-in, offline GTK2 and IBus composition for the exact shipped Gamescope base."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace
import json
import os
from pathlib import Path
import subprocess
import tempfile
from typing import Any

from . import _archives, _inputs, _sandbox, safety
from ._contracts import (
    DEFAULT_QEMU_CPU,
    MAX_ARCHIVE_FILE_BYTES,
    MAX_LAYER_ENTRIES,
    MAX_PKG_UNCOMPRESSED_BYTES,
    GamescopeBuildError,
    GamescopeVerifyError,
    _LayerEntry,
    _ResolvedPin,
)
from ._imports import (
    import_frico_system,
    import_frico_system_base,
    import_frico_xr_driver,
    repo_root,
)
from ._verification import _hash_tree_as_composed_base
from .profile import COMPATIBLE_BASE_PROFILE, TRUSTED_SHIPPED_COMPOSED_BASE_TREE_SHA256

_MANIFEST = "system/gamescope/manifests/client_libraries.json"
_MANIFEST_SHA = "8c981eecf7b2d01b1985c3208fec7465bf91d040c3b8b58f302970b730d26f12"
_TREE_SHA = "995325b51e9898a550aff60d326ec5ddd8640302b7fe93295bb495073d7bcb27"
_SYMBOLS = {
    "libgtk-x11-2.0.so.0": ("gtk_check_version", "gtk_init_check", "gtk_window_new"),
    "libibus-1.0.so.5": (
        "ibus_init",
        "ibus_bus_new",
        "ibus_input_context_process_key_event",
    ),
}
_PROBE = """\
import ctypes, json, os, sys
library = ctypes.CDLL(sys.argv[1], mode=os.RTLD_NOW | os.RTLD_LOCAL)
for symbol in sys.argv[2:]:
    getattr(library, symbol)
print(json.dumps(sys.argv[1:]))
"""


def _read_pinned(path: Path, label: str) -> tuple[dict[str, Any], bytes]:
    _, _, integrity, _ = import_frico_system()
    try:
        with integrity.verified_package_snapshot(
            path,
            _MANIFEST_SHA,
            max_bytes=128 * 1024,
            directory=Path(tempfile.gettempdir()),
            label=label,
            reject_symlink_ancestry=True,
        ) as (snapshot, _):
            data = snapshot.read()
    except integrity.IntegrityError as exc:
        raise GamescopeBuildError(str(exc)) from exc
    return json.loads(data), data


def _pins() -> list[_ResolvedPin]:
    catalog = _inputs._load_pin_catalog(
        describe_base=lambda: import_frico_system_base().describe_profile_inputs(
            COMPATIBLE_BASE_PROFILE
        ),
        default_manifest=lambda: repo_root() / _MANIFEST,
        read_manifest=_read_pinned,
    )
    exact = {
        pkg["name"]: tuple(pkg["extract_files"])
        for pkg in catalog["manifest_doc"]["packages"]
    }
    pins = [
        replace(pin, extract_files=exact[pin.name], manifest_source=_MANIFEST)
        for pin in catalog["delta_pins"]
    ] + catalog["reused_pins"]
    paths = [path for pin in pins for path in pin.extract_files]
    if len(set(paths)) != len(paths) or any(not pin.extract_files for pin in pins):
        raise GamescopeBuildError("Duplicate or empty client library selection")
    return pins


def _extract(dirs: tuple[Path, ...]) -> dict[str, _LayerEntry]:
    entries: dict[str, _LayerEntry] = {}
    _, _, integrity, _ = import_frico_system()
    for pin in _pins():
        path = _inputs._locate_archive(dirs, pin.filename)
        if path is None:
            raise GamescopeBuildError(f"Missing client library archive: {pin.filename}")
        try:
            with _archives._verified_archive_input(
                path, pin, max_archive_bytes=MAX_ARCHIVE_FILE_BYTES
            ) as snapshot:
                _archives._extract_selected_entries(
                    pin,
                    snapshot,
                    entries,
                    max_archive_bytes=MAX_ARCHIVE_FILE_BYTES,
                    max_uncompressed_bytes=MAX_PKG_UNCOMPRESSED_BYTES,
                    max_entries=MAX_LAYER_ENTRIES,
                    thirdparty_zstd=_archives.load_thirdparty_zstd(),
                )
        except integrity.IntegrityError as exc:
            raise GamescopeBuildError(str(exc)) from exc
    return entries


def _stage(root_fd: int, entries: dict[str, _LayerEntry]) -> None:
    for rel, entry in entries.items():
        *parents, name = rel.split("/")
        parent, opened = safety.open_or_mkdir_confined_dir(root_fd, tuple(parents))
        try:
            if entry.kind == "symlink" and entry.linkname is not None:
                safety.create_confined_symlink(parent, name, entry.linkname)
            elif entry.kind == "file":
                safety.write_confined_new_file(
                    parent, name, entry.data, mode=entry.mode
                )
            else:
                raise GamescopeBuildError(f"Unexpected client library member: {rel}")
        finally:
            for fd in reversed(opened):
                os.close(fd)


def _probe_verified(root: Path) -> None:
    """Call only on a freshly captured, digest-verified, private tree."""
    run = _sandbox._closed_runner(
        30, "bwrap", "qemu-aarch64", DEFAULT_QEMU_CPU, import_frico_xr_driver
    )
    for name, symbols in _SYMBOLS.items():
        expected = [name, *symbols]
        try:
            listing = run(
                root, ["/usr/lib/ld-linux-aarch64.so.1", "--list", f"/usr/lib/{name}"]
            )
            if (
                listing["returncode"]
                or not listing["stdout"]
                or "not found" in listing["stdout"]
            ):
                raise GamescopeVerifyError(
                    f"ARM64 loader failed for {name}: {listing['stderr'][:300]}"
                )
            probe = run(root, ["/usr/bin/python3", "-I", "-S", "-c", _PROBE, *expected])
            if probe["returncode"] or probe["stdout"] != json.dumps(expected):
                raise GamescopeVerifyError(
                    f"ARM64 symbol probe failed for {name}: {probe['stderr'][-300:]}"
                )
        except subprocess.TimeoutExpired as exc:
            raise GamescopeVerifyError(f"ARM64 probe timed out for {name}") from exc


def compose_client_libraries(
    base_dir: Path, inputs: Sequence[Path], output: Path, *, probe_loader: bool = False
) -> dict[str, Any]:
    """Preserve every base path and publish only the pinned composition as base/."""
    base = safety.validate_existing_dir(base_dir, "base_dir")
    dirs = _inputs._normalize_inputs_dirs(inputs)
    if _hash_tree_as_composed_base(base) != TRUSTED_SHIPPED_COMPOSED_BASE_TREE_SHA256:
        raise GamescopeVerifyError(
            "Expected the unmodified shipped Gamescope composition"
        )
    entries = _extract(dirs)
    overlaps = [(base, "base_dir"), *((d, "inputs_dir") for d in dirs)]
    fd, out = safety.create_private_fresh_dir(output, forbidden_overlaps=overlaps)
    try:
        with tempfile.TemporaryDirectory(dir=out) as tmp:
            work = Path(tmp)
            delta = work / "delta"
            merged = work / "merged"
            for path in (delta, merged):
                path.mkdir(mode=0o700)
                directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    os.fchmod(directory, 0o755)
                    if path == delta:
                        _stage(directory, entries)
                    else:
                        safety.copy_merge_no_clobber_confined(base, delta, directory)
                finally:
                    os.close(directory)
            if _hash_tree_as_composed_base(merged) != _TREE_SHA:
                raise GamescopeVerifyError("Client library composition digest mismatch")
            if probe_loader:
                _probe_verified(merged)
            os.rename(merged, "base", dst_dir_fd=fd)
    finally:
        os.close(fd)
    return {
        "base_dir": str(out / "base"),
        "source_tree_sha256": TRUSTED_SHIPPED_COMPOSED_BASE_TREE_SHA256,
        "tree_sha256": _TREE_SHA,
        "manifest_sha256": _MANIFEST_SHA,
        "added_files_and_links": len(entries),
        "loader_verified": probe_loader,
        "verified_symbols": _SYMBOLS if probe_loader else {},
        "client_executed": False,
        "hardware_verified": False,
    }
