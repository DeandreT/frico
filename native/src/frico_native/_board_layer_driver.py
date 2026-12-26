# SPDX-License-Identifier: MIT
"""Bind the optional board-layer driver to the verified combined image."""

from __future__ import annotations

from dataclasses import replace
import hashlib
from pathlib import Path
import subprocess
from typing import Any

from ._board_layer_ext4 import BoardLayerEntry
from ._board_layer_index import ParsedBoardLayerIndex
from ._bundle_files import ROOTFS_IMAGE, BundleBuildError, BundleVerifyError
from ._imports import import_frico_system
from ._pico_driver import _PATH, driver_record
from .safety import _check_no_symlink_components

_REL = _PATH.lstrip("/")


def select_driver(
    target: dict[str, BoardLayerEntry],
    verified: dict[str, Any],
    manifest: dict[str, Any],
    selection: bool | ParsedBoardLayerIndex,
) -> tuple[str, int] | None:
    """Change only the verified stock row, before merging optional overlays."""
    if selection is False:
        return None
    stock = target.get(_REL)
    if isinstance(selection, ParsedBoardLayerIndex):
        # The existing consumer supplies an independent manifest pin. Its index
        # can nominate a variant, never supply the expected replacement bytes.
        row = next((e for e in selection.entries if e.rel_path == _REL), None)
        if row is None or (stock and row.digest_or_target == stock.digest_or_target):
            return None
    rootfs = manifest.get("combined_rootfs")
    if (
        verified.get("combined_rootfs_verified") is not True
        or verified.get("pico_only_driver_verified") is not True
        or not isinstance(rootfs, dict)
    ):
        raise BundleVerifyError(
            "PICO-only export requires a verified PICO-only combined image"
        )
    pin = driver_record()
    if (
        rootfs.get("pico_only_driver") != pin
        or pin["path"] != _PATH
        or stock is None
        or stock.kind != "file"
        or stock.digest_or_target != pin["stock_sha256"]
    ):
        raise BundleVerifyError("Invalid PICO-only selection or stock predecessor")
    target[_REL] = BoardLayerEntry(
        "file", 0o755, pin["size_bytes"], pin["sha256"], _REL
    )
    identity = verified["combined_rootfs_identity"]
    digest, size = identity["sha256"], identity["size_bytes"]
    if not isinstance(digest, str) or type(size) is not int:
        raise BundleVerifyError("Invalid verified combined image identity")
    return digest, size


def materialize_driver(
    entries: tuple[BoardLayerEntry, ...],
    source: tuple[str, int] | None,
    bundle: Path,
    scratch: Path,
) -> tuple[BoardLayerEntry, ...]:
    """Recover the pinned plugin without requiring a second external input."""
    if source is None:
        return entries
    _, ext4, _, _ = import_frico_system()
    from frico_system._ext4_input import Ext4Error, open_ext4_input

    image = bundle / ROOTFS_IMAGE
    _check_no_symlink_components(image, "combined image", require_existing=True)
    driver = next(e for e in entries if e.rel_path == _REL)
    try:
        with open_ext4_input(image) as opened:
            if opened.measure(source[1], require_ext4_magic=True) != source:
                raise BundleBuildError(
                    "Combined image changed before driver extraction"
                )
            result = subprocess.run(
                [
                    str(ext4.discover_e2fs_tools().debugfs),
                    "-R",
                    f"cat {_PATH}",
                    str(opened.tool_path),
                ],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=30,
                check=True,
            )
    except (Ext4Error, OSError, subprocess.SubprocessError) as exc:
        raise BundleBuildError("Cannot read verified PICO-only driver") from exc
    if (
        any(
            line.strip() and not line.startswith(b"debugfs ")
            for line in result.stderr.splitlines()
        )
        or len(result.stdout) != driver.size
        or hashlib.sha256(result.stdout).hexdigest() != driver.digest_or_target
    ):
        raise BundleBuildError("Combined image PICO-only driver mismatch")
    path = scratch / "driver_monado.so"
    with path.open("xb") as output:
        output.write(result.stdout)
    return tuple(replace(e, host_path=path) if e is driver else e for e in entries)
