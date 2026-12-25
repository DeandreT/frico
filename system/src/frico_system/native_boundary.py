# SPDX-License-Identifier: MIT
"""The versioned Python boundary to Frico's Rust overlay verifier."""

from __future__ import annotations

from collections.abc import Iterator
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import sys
from typing import BinaryIO, Final, Literal, NamedTuple, NoReturn, TypedDict

_PROTOCOL: Final = "frico.artifact.bridge.v1"
_REQUEST_LIMIT: Final = 64 * 1024
_MANIFEST_PIN_LIMIT: Final = 8 * 1024 * 1024
_LARGE_MANIFEST_PIN_LIMIT: Final = 16 * 1024 * 1024
_MANIFEST_PIN_PREFIX: Final = b"frico.manifest-pin.v1\0"
_STATIC_ELF_MAGIC: Final = b"FRICOEL1"
_RESPONSE_LIMIT: Final = 32 * 1024 * 1024
_TIMEOUT_SECONDS: Final = 900
_DIGEST: Final = re.compile(r"[0-9a-f]{64}")
_HEX: Final = re.compile(r"[0-9a-f]*")

StaticElfRole = Literal[
    "exec_512k",
    "exec_2m",
    "exec_4m",
    "gamescope_guest_run",
]
StaticElfRefusalCode = Literal[
    "INVALID_SIZE",
    "INVALID_HEADER",
    "DYNAMIC_LOADER_SEGMENT",
    "INVALID_LOAD_SEGMENT",
    "ENTRY_NOT_EXECUTABLE",
]
_STATIC_ELF_ROLES: Final[dict[str, tuple[int, int, tuple[int, ...]]]] = {
    "exec_512k": (1, 512 * 1024, (2,)),
    "exec_2m": (2, 2 * 1024 * 1024, (2,)),
    "exec_4m": (3, 4 * 1024 * 1024, (2,)),
    "gamescope_guest_run": (4, 512 * 1024, (2, 3)),
}


class ArtifactEngineUnavailable(ValueError):
    """The paired engine or its protocol could not be used."""

    def __init__(self) -> None:
        super().__init__(
            "The offline Rust artifact engine is unavailable or incompatible."
        )


class ArtifactRefusal(ValueError):
    """The Rust verifier refused an overlay."""


class StaticElfRefusal(ArtifactRefusal):
    """The Rust verifier refused a candidate static AArch64 ELF."""

    def __init__(self, code: StaticElfRefusalCode) -> None:
        self.code: StaticElfRefusalCode = code
        super().__init__(code)


class StaticElfVerdict(NamedTuple):
    role: StaticElfRole
    size_bytes: int
    elf_type: int
    entry: int
    sha256: str


class OverlayFileIdentity(NamedTuple):
    sha256: str
    size_bytes: int
    stamp: tuple[int, ...]
    elf_header: bytes


class OverlayReport(TypedDict):
    manifest_sha256: str
    verified_files: list[str]
    implied_dirs: list[str]
    skeleton_kind: object
    file_identities: dict[str, OverlayFileIdentity]


def verify_overlay_manifest(
    overlay_dir: Path, expected_manifest_sha256: str | None
) -> OverlayReport:
    """Send one bounded request through the shared paired-engine transport."""
    try:
        raw_path = os.fsencode(overlay_dir)
    except UnicodeError:
        raise ArtifactEngineUnavailable() from None
    if len(raw_path) > _REQUEST_LIMIT // 2 or (
        expected_manifest_sha256 is not None
        and len(expected_manifest_sha256) > _REQUEST_LIMIT
    ):
        raise ArtifactEngineUnavailable()
    payload = json.dumps(
        {
            "operation": "verify_overlay_manifest",
            "overlay_dir_hex": raw_path.hex(),
            "expected_manifest_sha256": expected_manifest_sha256,
        },
        separators=(",", ":"),
    ).encode("ascii")
    if len(payload) > _REQUEST_LIMIT:
        raise ArtifactEngineUnavailable()
    returncode, stdout = _run_request(payload)
    return _decode_response(returncode, stdout, overlay_dir)


def check_manifest_pin(
    raw: bytes, expected_sha256: str, *, allow_large: bool = False
) -> tuple[str, bool]:
    """Check already-read bytes against a canonical pin; default to the 8 MiB cap."""
    max_bytes = _LARGE_MANIFEST_PIN_LIMIT if allow_large else _MANIFEST_PIN_LIMIT
    if len(raw) > max_bytes or not _DIGEST.fullmatch(expected_sha256):
        raise ArtifactEngineUnavailable()
    payload = _MANIFEST_PIN_PREFIX + expected_sha256.encode("ascii") + raw
    limit = 512
    code, output = _run_request(payload, output_limit=limit)
    ok, body = _response(code, output, output_limit=limit)
    if ok:
        match body:
            case {
                "manifest_sha256": str(digest),
                "pin_matched": bool(matched),
                **extra,
            } if not extra and _DIGEST.fullmatch(digest):
                return digest, matched
    raise ArtifactEngineUnavailable()


def _select_checkout_engine() -> None:
    # Standalone `PYTHONPATH=system/src` commands use the checkout's sibling
    # package even when invoked from another directory.
    system_dir = Path(__file__).resolve().parent.parent.parent
    checkout_src = system_dir.parent / "src"
    source_root = str(checkout_src)
    if (
        system_dir.name == "system"
        and (checkout_src / "frico" / "__init__.py").is_file()
        and sys.path[:1] != [source_root]
    ):
        sys.path[:] = [
            source_root,
            *(entry for entry in sys.path if entry != source_root),
        ]


def _run_request(
    payload: bytes,
    *,
    output_limit: int | None = None,
    stdout_sink: BinaryIO | None = None,
    command: Literal[
        "python-v1", "tree-digest-python-v1", "static-elf-v1"
    ] = "python-v1",
) -> tuple[int, bytes]:
    _select_checkout_engine()
    from frico._engine import EngineUnavailable, run_engine

    try:
        completed = run_engine(
            ("artifact", command),
            payload=payload,
            timeout=_TIMEOUT_SECONDS,
            output_limit=_RESPONSE_LIMIT if output_limit is None else output_limit,
            stdout_sink=stdout_sink,
        )
    except EngineUnavailable:
        raise ArtifactEngineUnavailable() from None
    return completed.returncode, completed.stdout


def verify_held_vm_input(
    role: Literal["source", "guest_run"], size: int, pin: str, chunks: Iterator[bytes]
) -> bool:
    """Return false only for a valid digest refusal from the paired engine."""
    _select_checkout_engine()
    from frico._engine import EngineUnavailable
    from frico._engine import verify_held_vm_input as request

    try:
        completed = request(role, size, pin, chunks, timeout=_TIMEOUT_SECONDS)
    except EngineUnavailable:
        raise ArtifactEngineUnavailable() from None
    success, receipt = _response(
        completed.returncode, completed.stdout, output_limit=4096
    )
    if not success and receipt == {"code": "DIGEST_MISMATCH"}:
        return False
    if (
        success
        and isinstance(receipt, dict)
        and type(receipt.get("bytes")) is int
        and receipt == {"bytes": size, "sha256": pin}
    ):
        return True
    raise ArtifactEngineUnavailable()


def verify_static_aarch64_elf(role: StaticElfRole, data: bytes) -> StaticElfVerdict:
    """Verify one bounded static AArch64 ELF through the paired Rust bridge."""
    spec = _STATIC_ELF_ROLES.get(role) if isinstance(role, str) else None
    if spec is None or type(data) is not bytes:
        raise ArtifactEngineUnavailable()
    tag, max_bytes, allowed_types = spec
    size = len(data)
    header = _STATIC_ELF_MAGIC + bytes((tag,)) + size.to_bytes(8, "big")
    frame = header + data if size <= max_bytes else header
    code, output = _run_request(frame, output_limit=4096, command="static-elf-v1")
    ok, body = _response(code, output, output_limit=4096)
    if not ok:
        match body:
            case {"code": str(reason), **extra} if not extra:
                if reason == "INVALID_SIZE":
                    raise StaticElfRefusal("INVALID_SIZE")
                if reason == "INVALID_HEADER":
                    raise StaticElfRefusal("INVALID_HEADER")
                if reason == "DYNAMIC_LOADER_SEGMENT":
                    raise StaticElfRefusal("DYNAMIC_LOADER_SEGMENT")
                if reason == "INVALID_LOAD_SEGMENT":
                    raise StaticElfRefusal("INVALID_LOAD_SEGMENT")
                if reason == "ENTRY_NOT_EXECUTABLE":
                    raise StaticElfRefusal("ENTRY_NOT_EXECUTABLE")
        raise ArtifactEngineUnavailable()
    if size > max_bytes:
        raise ArtifactEngineUnavailable()
    expected_digest = hashlib.sha256(data).hexdigest()
    match body:
        case {
            "role": str(returned_role),
            "bytes": returned_bytes,
            "elf_type": elf_type,
            "entry": entry,
            "sha256": str(digest),
            **extra,
        } if (
            not extra
            and returned_role == role
            and type(returned_bytes) is int
            and returned_bytes == size
            and 64 <= returned_bytes <= max_bytes
            and type(elf_type) is int
            and elf_type in allowed_types
            and type(entry) is int
            and 0 < entry < (1 << 64)
            and entry % 4 == 0
            and digest == expected_digest
        ):
            return StaticElfVerdict(
                role=role,
                size_bytes=returned_bytes,
                elf_type=elf_type,
                entry=entry,
                sha256=digest,
            )
    raise ArtifactEngineUnavailable()


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate response field")
    return result


def _invalid_constant(value: str) -> NoReturn:
    raise ValueError(f"Invalid JSON number: {value}")


def _finite_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        _invalid_constant(value)
    return number


def _strings(value: object) -> list[str]:
    if not isinstance(value, list):
        raise ArtifactEngineUnavailable()
    result: list[str] = []
    for item in value:
        if not isinstance(item, str):
            raise ArtifactEngineUnavailable()
        result.append(item)
    return result


def _file_identities(value: object) -> dict[str, OverlayFileIdentity]:
    if not isinstance(value, dict):
        raise ArtifactEngineUnavailable()
    identities: dict[str, OverlayFileIdentity] = {}
    for path, record in value.items():
        if not isinstance(path, str) or any(
            part in ("", ".", "..") or "\x00" in part for part in path.split("/")
        ):
            raise ArtifactEngineUnavailable()
        match record:
            case {
                "sha256": str(digest),
                "size_bytes": size,
                "stamp": list(stamp),
                "elf_header_hex": str(header),
                **extra,
            } if not extra and _DIGEST.fullmatch(digest):
                size = _uint(size, maximum=4 * 1024 * 1024)
                if len(stamp) != 8 or any(type(part) is not int for part in stamp):
                    raise ArtifactEngineUnavailable()
                if (
                    stamp[3] != size
                    or not 0 <= stamp[2] <= 0xFFFF
                    or not stat.S_ISREG(stamp[2])
                ):
                    raise ArtifactEngineUnavailable()
                if header and (
                    len(header) != 2 * min(size, 64)
                    or not header.startswith("7f454c46")
                    or not _HEX.fullmatch(header)
                ):
                    raise ArtifactEngineUnavailable()
                identities[path] = OverlayFileIdentity(
                    digest, size, tuple(stamp), bytes.fromhex(header)
                )
            case _:
                raise ArtifactEngineUnavailable()
    return identities


def _decode_response(
    returncode: int, stdout: bytes, overlay_dir: Path
) -> OverlayReport:
    succeeded, body = _response(returncode, stdout)
    if not succeeded:
        raise ArtifactRefusal(_refusal_message(body, overlay_dir))
    match body:
        case {
            "manifest_sha256": str(digest),
            "verified_files": files,
            "implied_dirs": dirs,
            "skeleton_kind": kind,
            "file_identities": identities,
            **extra_result,
        } if not extra_result and _DIGEST.fullmatch(digest):
            verified_files = _strings(files)
            file_identities = _file_identities(identities)
            if (
                "manifest.json" in verified_files
                or file_identities.keys() != {*verified_files, "manifest.json"}
                or file_identities["manifest.json"].sha256 != digest
            ):
                raise ArtifactEngineUnavailable()
            return OverlayReport(
                manifest_sha256=digest,
                verified_files=verified_files,
                implied_dirs=_strings(dirs),
                skeleton_kind=kind,
                file_identities=file_identities,
            )
    raise ArtifactEngineUnavailable()


def _response(
    returncode: int, stdout: bytes, *, output_limit: int | None = None
) -> tuple[bool, object]:
    limit = _RESPONSE_LIMIT if output_limit is None else output_limit
    if not 0 < len(stdout) <= limit:
        raise ArtifactEngineUnavailable()
    try:
        response: object = json.loads(
            stdout.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=_invalid_constant,
            parse_float=_finite_float,
        )
    except (ValueError, RecursionError):
        raise ArtifactEngineUnavailable() from None
    match response:
        case {"protocol": protocol, "result": result, **extra} if (
            returncode == 0 and protocol == _PROTOCOL and not extra
        ):
            return True, result
        case {"protocol": protocol, "error": error, **extra} if (
            returncode == 2 and protocol == _PROTOCOL and not extra
        ):
            return False, error
    raise ArtifactEngineUnavailable()


def _path_detail(encoded: str) -> str:
    if len(encoded) % 2 or not _HEX.fullmatch(encoded):
        raise ArtifactEngineUnavailable()
    return os.fsdecode(bytes.fromhex(encoded))


def _uint(value: object, *, maximum: int = (1 << 64) - 1) -> int:
    if type(value) is not int or not 0 <= value <= maximum:
        raise ArtifactEngineUnavailable()
    return value


def _os_error(errno: object, path: Path) -> str:
    number = _uint(errno, maximum=(1 << 31) - 1)
    return str(OSError(number, os.strerror(number), str(path)))


def _file_path(file: object, root: Path) -> Path:
    match file:
        case {"kind": "manifest", **extra} if not extra:
            return root / "manifest.json"
        case {"kind": "listed", "rel": str(rel), **extra} if not extra:
            return root.absolute() / rel
    raise ArtifactEngineUnavailable()


def _refusal_message(error: object, root: Path) -> str:
    """Translate the known refusal schema into the existing caller diagnostics."""
    manifest = root / "manifest.json"
    match error:
        case {"code": "OVERLAY_DIR_SYMLINK", **extra} if not extra:
            return f"Refusing symlink overlay directory: {root}"
        case {"code": "OVERLAY_DIR_MISSING", **extra} if not extra:
            return f"Overlay directory does not exist: {root}"
        case {"code": "MANIFEST_MISSING", **extra} if not extra:
            return f"Overlay manifest not found: {manifest}"
        case {"code": "INVALID_MANIFEST_PIN", "value": str(value), **extra} if (
            not extra
        ):
            return f"Invalid overlay manifest.json sha256 pin: expected 64 lowercase hex characters, got {value!r}"
        case {"code": "FILE_OPEN_FAILED", "file": file, "errno": errno, **extra} if (
            not extra
        ):
            path = _file_path(file, root)
            return f"Cannot safely open {path}: {_os_error(errno, path)}"
        case {"code": "FILE_NOT_REGULAR", "file": file, **extra} if not extra:
            return f"Refusing non-regular file: {_file_path(file, root)}"
        case {"code": "FILE_CHANGED", "file": file, **extra} if not extra:
            return f"Verified overlay file changed during verification: {_file_path(file, root)}"
        case {
            "code": "FILE_TOO_LARGE",
            "file": file,
            "size": size,
            "limit": limit,
            **extra,
        } if not extra:
            return (
                f"File {_file_path(file, root)} exceeds size limit "
                f"({_uint(size)} bytes > {_uint(limit)} bytes)"
            )
        case {
            "code": "FILE_GREW_PAST_LIMIT",
            "file": file,
            "limit": limit,
            **extra,
        } if not extra:
            return f"File {_file_path(file, root)} exceeded size limit while reading (> {_uint(limit)} bytes)"
        case {"code": "FILE_READ_FAILED", "file": file, "errno": errno, **extra} if (
            not extra
        ):
            path = _file_path(file, root)
            return f"Cannot read {path}: {_os_error(errno, path)}"
        case {
            "code": "MANIFEST_DIGEST_MISMATCH",
            "expected": str(expected),
            "actual": str(actual),
            **extra,
        } if not extra and _DIGEST.fullmatch(expected) and _DIGEST.fullmatch(actual):
            return f"SHA-256 mismatch for overlay manifest.json (manifest.json): expected {expected}, got {actual}"
        case {"code": "MANIFEST_NOT_UTF8", "valid_up_to": offset, **extra} if not extra:
            return f"Invalid overlay manifest {manifest}: invalid UTF-8 at byte {_uint(offset)}"
        case {
            "code": "MANIFEST_NOT_JSON",
            "line": line,
            "column": column,
            "detail": str(detail),
            **extra,
        } if not extra:
            return f"Invalid overlay manifest {manifest}: {detail} (line {_uint(line)}, column {_uint(column)})"
        case {"code": "MANIFEST_SHAPE", **extra} if not extra:
            return f"Overlay manifest {manifest} does not contain a 'staged_files' list"
        case {"code": "MANIFEST_EMPTY", **extra} if not extra:
            return f"Overlay manifest {manifest} has an empty 'staged_files' list"
        case {"code": "MALFORMED_ITEM", "index": index, **extra} if not extra:
            return f"Malformed staged_files[{_uint(index)}] item in {manifest}"
        case {"code": "REL_PATH_INVALID", "value": value, **extra} if not extra:
            return f"Invalid empty or non-string relative_path in overlay manifest: {value!r}"
        case {"code": "REL_PATH_UNSAFE_CHAR", "value": str(value), **extra} if (
            not extra
        ):
            return f"Unsafe character in overlay manifest relative_path: {value!r}"
        case {"code": "REL_PATH_NON_CANONICAL", "value": str(value), **extra} if (
            not extra
        ):
            return f"Non-canonical relative_path in overlay manifest: {value!r}"
        case {"code": "REL_PATH_UNSAFE_SEGMENT", "value": str(value), **extra} if (
            not extra
        ):
            return f"Unsafe relative_path {value!r} in overlay manifest"
        case {"code": "REL_PATH_RESERVED", **extra} if not extra:
            return "Overlay manifest must not list 'manifest.json' inside staged_files"
        case {"code": "DUPLICATE_ENTRY", "rel": str(rel), **extra} if not extra:
            return (
                f"Duplicate staged_files entry {rel!r} in overlay manifest {manifest}"
            )
        case {"code": "DIGEST_MISSING", "rel": str(rel), **extra} if not extra:
            return f"Missing or non-string sha256 for {rel!r} in overlay manifest {manifest}"
        case {
            "code": "DIGEST_INVALID",
            "rel": str(rel),
            "value": str(value),
            **extra,
        } if not extra:
            return f"Invalid overlay file {rel} sha256: expected 64 lowercase hex characters, got {value!r}"
        case {"code": "SIZE_INVALID", "rel": str(rel), "value": value, **extra} if (
            not extra
        ):
            return f"Invalid size_bytes {value!r} for {rel!r} in overlay manifest"
        case {"code": "TRAVERSES_SYMLINK", "prefix": str(prefix), **extra} if not extra:
            return f"Overlay manifest traverses symlink directory: {root.absolute() / prefix}"
        case {
            "code": "FILE_DIGEST_MISMATCH",
            "rel": str(rel),
            "expected": str(expected),
            "actual": str(actual),
            **extra,
        } if not extra and _DIGEST.fullmatch(expected) and _DIGEST.fullmatch(actual):
            return f"SHA-256 mismatch for overlay file {rel} ({Path(rel).name}): expected {expected}, got {actual}"
        case {
            "code": "SIZE_MISMATCH",
            "rel": str(rel),
            "expected": expected,
            "actual": actual,
            **extra,
        } if not extra:
            return f"Size mismatch for overlay file {rel}: expected {_uint(expected)}, got {_uint(actual)}"
        case {"code": "PATH_CONFLICT", "rel": str(rel), **extra} if not extra:
            return f"Overlay manifest path conflict between file and directory: {rel!r}"
        case {"code": "SCAN_FAILED", "dir": str(encoded), "errno": errno, **extra} if (
            not extra
        ):
            path = root / _path_detail(encoded)
            return f"Cannot scan verified overlay directory {path}: {_os_error(errno, path)}"
        case {
            "code": "ENTRY_STAT_FAILED",
            "path": str(encoded),
            "errno": errno,
            **extra,
        } if not extra:
            path = root / _path_detail(encoded)
            return (
                f"Cannot stat verified overlay entry {path}: {_os_error(errno, path)}"
            )
        case {"code": "UNLISTED_SYMLINK", "path": str(encoded), **extra} if not extra:
            return f"Verified overlay contains unlisted/disallowed symlink: {_path_detail(encoded)!r}"
        case {"code": "UNLISTED_DIRECTORY", "path": str(encoded), **extra} if not extra:
            return f"Verified overlay contains unlisted directory: {_path_detail(encoded)!r}"
        case {"code": "UNLISTED_FILE", "path": str(encoded), **extra} if not extra:
            return f"Verified overlay contains unlisted file: {_path_detail(encoded)!r}"
        case {"code": "SPECIAL_ENTRY", "path": str(encoded), **extra} if not extra:
            return f"Verified overlay contains non-regular special entry: {_path_detail(encoded)!r}"
    raise ArtifactEngineUnavailable()
