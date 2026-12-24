# SPDX-License-Identifier: MIT
"""Typed, read-only native report-tree request through the paired engine."""

from __future__ import annotations

from collections.abc import Sequence
import json
import os
from pathlib import Path
from typing import TypedDict


class ReportPin(TypedDict):
    name: str
    sha256: str
    size_bytes: int


def staged_report_mismatches(
    directory: Path, pins: Sequence[ReportPin], max_file_bytes: int
) -> list[int] | None:
    """Return mismatching input indexes, or None for a refusal requiring local diagnostics."""
    from frico_system.native_boundary import (
        _REQUEST_LIMIT,
        ArtifactEngineUnavailable,
        _response,
        _run_request,
    )

    root = os.fsencode(directory.absolute())
    if len(root) > 4096:
        raise ArtifactEngineUnavailable()
    payload = json.dumps(
        {
            "operation": "verify_staged_tree",
            "policy": "native_reports",
            "root_hex": root.hex(),
            "files": list(pins),
            "max_file_bytes": max_file_bytes,
        },
        separators=(",", ":"),
        allow_nan=False,
    ).encode("ascii")
    if len(payload) > _REQUEST_LIMIT:
        raise ArtifactEngineUnavailable()
    output_limit = 2048
    code, stdout = _run_request(payload, output_limit=output_limit)
    ok, body = _response(code, stdout, output_limit=output_limit)
    if not ok and body == {"code": "STAGED_TREE_REFUSED"}:
        return None
    match body:
        case {
            "checked_files": int(count),
            "mismatched_files": list(indexes),
            **extra,
        } if ok and not extra and type(count) is int and count == len(pins):
            previous = -1
            result: list[int] = []
            for index in indexes:
                if type(index) is not int or not previous < index < count:
                    raise ArtifactEngineUnavailable()
                result.append(index)
                previous = index
            return result
    raise ArtifactEngineUnavailable()
