# SPDX-License-Identifier: MIT
"""Decode the paired Gamescope tree verdict into existing report metadata."""

from dataclasses import dataclass
import json
import os
from pathlib import Path
from typing import Any, Literal

from frico_system import native_boundary as bridge
from frico_system.integrity import IntegrityError

from .safety import MAX_WALK_ENTRIES

_REFUSALS = {
    "GAMESCOPE_ROOT": "Cannot safely open private Gamescope stage or its tree",
    "GAMESCOPE_MANIFEST": "Gamescope tree could not use the exact manifest bytes",
    "GAMESCOPE_CHANGED": "Gamescope materialized tree changed or could not be verified safely",
    "GAMESCOPE_LIMIT": "Gamescope tree exceeded a file or diagnostic limit",
}


@dataclass(frozen=True)
class Check:
    kind_mismatch: bool
    mode_mismatch: bool
    unsafe_mode: bool
    data_mismatch: bool
    read_issue: str | None


@dataclass(frozen=True)
class TreeVerdict:
    root_mode: int | None
    structure: dict[str, dict[str, Any]]
    checks: dict[str, Check]
    missing: list[str]
    extra: list[str]
    digest: str | None
    scan_issue: str | None


def _text(raw: object) -> str:
    if (
        not isinstance(raw, str)
        or not raw
        or len(raw) % 2
        or not bridge._HEX.fullmatch(raw)
    ):
        raise bridge.ArtifactEngineUnavailable()
    decoded = bytes.fromhex(raw)
    if b"\0" in decoded:
        raise bridge.ArtifactEngineUnavailable()
    return os.fsdecode(decoded)


def _scan_issue(value: object) -> str | None:
    match value:
        case None:
            return None
        case {"code": "limit", **extra} if not extra:
            return f"Tree walk exceeded safety limit ({MAX_WALK_ENTRIES} entries)"
        case {"code": "special", "path_hex": path, **extra} if not extra:
            return f"Refusing special non-regular/non-dir node /{_text(path)}"
        case {
            "code": "unsafe_link",
            "path_hex": path,
            "target_hex": target,
            **extra,
        } if not extra:
            return f"Unsafe symlink target {_text(target)!r} for /{_text(path)}"
        case {
            "code": "escaping_link",
            "path_hex": path,
            "target_hex": target,
            **extra,
        } if not extra:
            return f"Symlink /{_text(path)} -> {_text(target)!r} escapes virtual root"
    raise bridge.ArtifactEngineUnavailable()


def _read_issue(value: object, path: Path, max_bytes: int) -> str | None:
    match value:
        case None:
            return None
        case {"code": "too_large", "size": size, **extra} if not extra:
            return f"File {path} exceeds size limit ({bridge._uint(size)} bytes > {max_bytes} bytes)"
        case {"code": ("open" | "read") as code, "errno": errno, **extra} if not extra:
            reason = "safely open" if code == "open" else "read"
            return f"Cannot {reason} {path}: {bridge._os_error(errno, path)}"
    raise bridge.ArtifactEngineUnavailable()


def _decode(
    result: object,
    root: Path,
    max_file_bytes: int,
    indexed: dict[int, tuple[str, dict[str, Any]]],
) -> TreeVerdict:
    match result:
        case {
            "root_mode": root_mode,
            "rows": list(rows),
            "missing": list(missing),
            "scan_issue": issue,
            "tree_sha256": digest,
            **extra_fields,
        } if (
            not extra_fields
            and len(rows) <= MAX_WALK_ENTRIES
            and len(missing) <= len(indexed)
            and (
                digest is None
                or isinstance(digest, str)
                and bridge._DIGEST.fullmatch(digest)
            )
        ):
            structure: dict[str, dict[str, Any]] = {}
            checks: dict[str, Check] = {}
            extra: list[str] = []
            used: set[int] = set()
            for row in rows:
                match row:
                    case {
                        "index": index,
                        "path_hex": path_hex,
                        "kind": ("dir" | "file" | "symlink") as kind,
                        "mode": mode,
                        "size_bytes": size,
                        "link_hex": link_hex,
                        "kind_mismatch": bool(kind_mismatch),
                        "mode_mismatch": bool(mode_mismatch),
                        "unsafe_mode": bool(unsafe_mode),
                        "data_mismatch": bool(data_mismatch),
                        "read_issue": read_issue,
                        **row_extra,
                    } if not row_extra:
                        if index is None:
                            rel = _text(path_hex)
                            rec: dict[str, Any] = {}
                            extra.append(rel)
                        else:
                            index = bridge._uint(index)
                            if (
                                index not in indexed
                                or index in used
                                or path_hex is not None
                            ):
                                raise bridge.ArtifactEngineUnavailable()
                            used.add(index)
                            rel, rec = indexed[index]
                            checks[rel] = Check(
                                kind_mismatch,
                                mode_mismatch,
                                unsafe_mode,
                                data_mismatch,
                                _read_issue(read_issue, root / rel, max_file_bytes),
                            )
                        if rel in structure:
                            raise bridge.ArtifactEngineUnavailable()
                        link = None
                        if kind == "symlink":
                            link = (
                                _text(link_hex)
                                if link_hex is not None
                                else rec.get("linkname")
                            )
                            if not isinstance(link, str):
                                raise bridge.ArtifactEngineUnavailable()
                        structure[rel] = {
                            "kind": kind,
                            "mode": bridge._uint(mode, maximum=0o7777),
                            "size": bridge._uint(size),
                            "linkname": link,
                        }
                    case _:
                        raise bridge.ArtifactEngineUnavailable()
            absent: list[str] = []
            for missing_index in missing:
                index = bridge._uint(missing_index)
                if index not in indexed or index in used:
                    raise bridge.ArtifactEngineUnavailable()
                used.add(index)
                absent.append(indexed[index][0])
            if len(used) != len(indexed):
                raise bridge.ArtifactEngineUnavailable()
            return TreeVerdict(
                bridge._uint(root_mode, maximum=0o7777),
                structure,
                checks,
                absent,
                sorted(extra),
                digest,
                _scan_issue(issue),
            )
    raise bridge.ArtifactEngineUnavailable()


def verify_materialized_tree(
    output: Path,
    manifest_sha256: str,
    variant: Literal["layer", "composed"],
    max_file_bytes: int,
    indexed: dict[int, tuple[str, dict[str, Any]]],
) -> TreeVerdict:
    try:
        payload = json.dumps(
            {
                "operation": "verify_staged_tree",
                "policy": "gamescope_materialized",
                "variant": variant,
                "root_hex": os.fsencode(output).hex(),
                "manifest_sha256": manifest_sha256,
                "max_file_bytes": max_file_bytes,
            },
            separators=(",", ":"),
        ).encode("ascii")
        if len(payload) > bridge._REQUEST_LIMIT:
            raise bridge.ArtifactEngineUnavailable()
        rc, raw = bridge._run_request(payload)
        ok, result = bridge._response(rc, raw)
        if not ok:
            match result:
                case {"code": str(code), **extra} if not extra and code in _REFUSALS:
                    raise IntegrityError(_REFUSALS[code])
            raise bridge.ArtifactEngineUnavailable()
        tree = output / ("overlay" if variant == "layer" else "base")
        return _decode(result, tree, max_file_bytes, indexed)
    except (UnicodeError, bridge.ArtifactEngineUnavailable) as exc:
        raise IntegrityError(str(bridge.ArtifactEngineUnavailable())) from exc
