# SPDX-License-Identifier: MIT
"""Bind local audio plugin reads to the paired verifier's evidence."""

from __future__ import annotations

from contextlib import ExitStack
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import stat
from typing import BinaryIO

from _frico_audio_contract import AudioDiagError
from _frico_audio_packages import _is_valid_aarch64_elf

from frico_system.integrity import IntegrityError, sha256_file_bounded
from frico_system.vfs import parse_elf_header

_MANIFEST_LIMIT = 8 * 1024 * 1024


def _stamp(info: os.stat_result) -> tuple[int, ...]:
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


@dataclass(frozen=True)
class MaterializedFile:
    relative_path: str
    limit: int
    file: BinaryIO
    size: int
    # Parent descriptor, entry name and the observed identity of each path component.
    entries: list[tuple[int, str, tuple[int, ...]]]

    def ensure_unchanged(self) -> None:
        try:
            for parent, name, before in self.entries:
                if (
                    _stamp(os.stat(name, dir_fd=parent, follow_symlinks=False))
                    != before
                ):
                    break
            else:
                if _stamp(os.fstat(self.file.fileno())) == self.entries[-1][2]:
                    return
        except OSError:
            pass
        raise AudioDiagError(f"File /{self.relative_path} changed during verification")

    def read(self, *, header_only: bool) -> bytes:
        self.ensure_unchanged()
        # Use an unbuffered descriptor: a header check must not reread the full input.
        try:
            self.file.seek(0)
            data = self.file.read(64 if header_only else self.size + 1)
        except OSError as exc:
            raise AudioDiagError(f"Cannot read /{self.relative_path}: {exc}") from None
        self.ensure_unchanged()
        expected_size = min(self.size, 64) if header_only else self.size
        if len(data) != expected_size:
            raise AudioDiagError(f"File /{self.relative_path} changed while reading")
        return data

    def sha256(self) -> str:
        self.ensure_unchanged()
        # Follow only this process's descriptor link, never a link supplied by a caller.
        # The engine receives no inherited input descriptor.
        descriptor = Path(f"/proc/{os.getpid()}/fd/{self.file.fileno()}")
        try:
            digest, size = sha256_file_bounded(
                descriptor, max_bytes=self.limit, follow_symlinks=True
            )
        except IntegrityError as exc:
            raise AudioDiagError(
                str(exc).replace(str(descriptor), f"/{self.relative_path}")
            ) from None
        self.ensure_unchanged()
        if size != self.size:
            raise AudioDiagError(f"File /{self.relative_path} changed while reading")
        return digest


def open_materialized(
    stack: ExitStack, root: Path, rel: str, *, max_bytes: int
) -> MaterializedFile | None:
    """Open a regular file without following any component, retaining its lookup chain."""
    parts = rel.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise AudioDiagError(f"Unsafe relative path: {rel!r}")
    entries: list[tuple[int, str, tuple[int, ...]]] = []
    try:
        parent = os.open("/", os.O_PATH | os.O_DIRECTORY)
        stack.callback(os.close, parent)
        for name in (*root.absolute().parts[1:], *parts[:-1]):
            child = os.open(name, os.O_PATH | os.O_NOFOLLOW, dir_fd=parent)
            stack.callback(os.close, child)
            info = os.fstat(child)
            if stat.S_ISLNK(info.st_mode):
                raise AudioDiagError(f"Refusing symlink directory component at /{rel}")
            if not stat.S_ISDIR(info.st_mode):
                raise AudioDiagError(f"Non-directory component on path /{rel}")
            entries.append((parent, name, _stamp(info)))
            parent = child
        leaf = os.open(parts[-1], os.O_PATH | os.O_NOFOLLOW, dir_fd=parent)
        stack.callback(os.close, leaf)
        info = os.fstat(leaf)
        if stat.S_ISLNK(info.st_mode):
            raise AudioDiagError(f"Refusing symlink at /{rel}")
        if not stat.S_ISREG(info.st_mode):
            raise AudioDiagError(f"Non-regular file at /{rel}")
        if info.st_size > max_bytes:
            raise AudioDiagError(
                f"File /{rel} exceeds size limit ({info.st_size} > {max_bytes} bytes)"
            )
        entries.append((parent, parts[-1], _stamp(info)))
        file = stack.enter_context(
            open(f"/proc/self/fd/{leaf}", "rb", buffering=0)  # noqa: SIM115 - ExitStack owns it.
        )
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise AudioDiagError(f"Cannot safely open /{rel}: {exc}") from None
    result = MaterializedFile(rel, max_bytes, file, info.st_size, entries)
    result.ensure_unchanged()
    return result


def validated_overlay_plugin(
    plugin: MaterializedFile,
    stage_root: Path,
    verification: dict[str, object],
    *,
    capture: bool = False,
) -> tuple[bool, str, bytes]:
    """Read ELF evidence or copy bytes from the file guarded throughout overlay verification."""
    rel = plugin.relative_path
    with ExitStack() as stack:
        manifest = open_materialized(
            stack, stage_root, "manifest.json", max_bytes=_MANIFEST_LIMIT
        )
        if manifest is None:
            raise AudioDiagError(f"Verified manifest is missing for /{rel}")
        raw = manifest.read(header_only=False)
    if hashlib.sha256(raw).hexdigest() != verification.get("manifest_sha256"):
        raise AudioDiagError(f"Verified manifest changed before inspection of /{rel}")
    # The overlay verifier already validated these exact manifest bytes and checked the
    # regular file's digest. Flat overlays also report which files were verified.
    listed = verification.get("verified_files")
    record = next(
        (
            entry
            for entry in json.loads(raw)["staged_files"]
            if entry["relative_path"] == rel
        ),
        None,
    )
    if record is None or (isinstance(listed, list) and rel not in listed):
        raise AudioDiagError(f"Verified manifest has no file evidence for /{rel}")
    digest = record.get("sha256")
    if not isinstance(digest, str):
        raise AudioDiagError(f"Verified manifest has no file digest for /{rel}")
    data = plugin.read(header_only=not capture)
    return _is_valid_aarch64_elf(parse_elf_header(data[:64])), digest, data
