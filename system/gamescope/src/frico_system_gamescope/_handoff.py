# SPDX-License-Identifier: MIT
"""Carry accepted source manifests through Gamescope composition."""

from __future__ import annotations

from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
from typing import Any

from ._contracts import MAX_ARCHIVE_FILE_BYTES, GamescopeBuildError
from ._verification import _materialized_file_digests
from .safety import (
    MAX_JSON_READ_BYTES,
    _open_source_dir,
    read_regular_file_bounded_nofollow,
    scan_tree_structure,
)


def source_entries(root: Path, verdict: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Reopen only bounded metadata and require the exact control bytes accepted earlier."""
    with ExitStack() as stack:
        fd = _open_source_dir(stack, root.absolute().parts)
        raw = read_regular_file_bounded_nofollow(
            Path("manifest.json"),
            "manifest.json",
            max_bytes=MAX_JSON_READ_BYTES,
            dir_fd=fd,
        )
    if hashlib.sha256(raw).hexdigest() != verdict.get("manifest_sha256"):
        raise GamescopeBuildError(f"Verified source manifest changed: {root}")
    return {record["path"]: record for record in json.loads(raw)["entries"]}


def _check_structure(
    observed: dict[str, dict[str, Any]], expected: dict[str, dict[str, Any]], label: str
) -> None:
    different = observed.keys() ^ expected.keys()
    if different:
        raise GamescopeBuildError(
            f"{label} differs from verified source paths at /{min(different)}"
        )
    for rel, rec in expected.items():
        actual = observed[rel]
        if (
            actual["kind"] != rec["kind"]
            or (rec["kind"] == "symlink" and actual["linkname"] != rec["linkname"])
            or (rec["kind"] != "symlink" and f"{actual['mode']:04o}" != rec["mode"])
            or (rec["kind"] == "file" and actual["size"] != rec["size_bytes"])
        ):
            raise GamescopeBuildError(
                f"{label} differs from verified source metadata at /{rel}"
            )


def verify_composed_copy(
    merged: Path,
    base: dict[str, dict[str, Any]],
    layer: dict[str, dict[str, Any]],
    copied_base: dict[str, dict[str, Any]],
    copied_layer: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    """Check both source structures and compare the destination bytes to their original pins."""
    _check_structure(copied_base, base, "Clean base")
    _check_structure(copied_layer, layer, "Gamescope overlay")
    expected = layer | base  # No leaf collisions; the base owns any shared directory.
    actual = scan_tree_structure(merged)
    _check_structure(actual, expected, "Composed copy")
    digests = _materialized_file_digests(
        merged, expected, actual, MAX_ARCHIVE_FILE_BYTES
    )

    records: list[dict[str, Any]] = []
    for rel, rec in sorted(expected.items()):
        kind = rec["kind"]
        out = {
            "path": rel,
            "kind": kind,
            "mode": f"{actual[rel]['mode']:04o}",
            "layer": "base" if rel in base else "gamescope",
        }
        if kind == "file":
            digest = digests[rel]
            if digest != (rec["sha256"], rec["size_bytes"]):
                raise GamescopeBuildError(
                    f"Composed copy differs from verified source digest at /{rel}"
                )
            out.update(sha256=rec["sha256"], size_bytes=rec["size_bytes"])
        elif kind == "symlink":
            out["linkname"] = rec["linkname"]
        records.append(out)
    return records
