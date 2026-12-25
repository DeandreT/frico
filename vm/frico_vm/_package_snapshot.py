# SPDX-License-Identifier: MIT
"""Hand a path-only VM decoder a private copy of a Rust-verified archive."""

from __future__ import annotations

from collections.abc import Generator, Iterator
from contextlib import ExitStack, contextmanager
import os
from pathlib import Path
from shutil import copyfileobj
import sys
from tempfile import TemporaryDirectory
from typing import Literal

_ADAPTER_UNAVAILABLE = "The offline Rust artifact adapter is unavailable."


class PackageSnapshotError(ValueError):
    """Package admission or private staging failed before decoding."""


def _select_system_adapter() -> None:
    system_src = str(Path(__file__).resolve().parents[2] / "system" / "src")
    if system_src not in sys.path and Path(system_src, "frico_system").is_dir():
        sys.path.insert(0, system_src)


def verify_held_vm_input(
    role: Literal["source", "guest_run"], size: int, pin: str, chunks: Iterator[bytes]
) -> bool:
    _select_system_adapter()
    try:
        from frico_system.native_boundary import ArtifactEngineUnavailable
        from frico_system.native_boundary import verify_held_vm_input as verify
    except ImportError as exc:
        raise PackageSnapshotError(_ADAPTER_UNAVAILABLE) from exc
    try:
        return verify(role, size, pin, chunks)
    except (ArtifactEngineUnavailable, ImportError) as exc:
        raise PackageSnapshotError(_ADAPTER_UNAVAILABLE) from exc


@contextmanager
def verified_package_path(
    path: Path,
    expected_size: int,
    expected_sha256: str,
    *,
    follow_symlinks: bool,
    directory: Path | None = None,
) -> Generator[Path, None, None]:
    """Yield a read-only private path with the input basename, valid only within the context."""
    _select_system_adapter()
    try:
        from frico_system._file_integrity import (
            IntegrityError,
            verified_package_snapshot,
        )
    except ImportError as exc:
        raise PackageSnapshotError(_ADAPTER_UNAVAILABLE) from exc

    try:
        source = path.resolve(strict=True) if follow_symlinks else path
    except (OSError, RuntimeError) as exc:
        raise PackageSnapshotError(f"Cannot safely resolve {path}: {exc}") from exc

    with ExitStack() as files:
        try:
            scratch = Path(
                files.enter_context(
                    TemporaryDirectory(prefix="frico-vm-pkg-", dir=directory)
                )
            )
            archive = scratch / path.name
            with verified_package_snapshot(
                source, expected_sha256, max_bytes=expected_size, directory=scratch
            ) as (stream, (_, size)):
                if size != expected_size:
                    raise PackageSnapshotError(
                        f"Package size mismatch for {path.name}: got {size}, expected {expected_size}"
                    )
                # The verifier has already bounded this read-only stream to the exact size.
                fd = os.open(archive, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
                with os.fdopen(fd, "wb") as out:
                    copyfileobj(stream, out, length=1024 * 1024)
        except ImportError as exc:
            raise PackageSnapshotError(_ADAPTER_UNAVAILABLE) from exc
        except IntegrityError as exc:
            raise PackageSnapshotError(str(exc)) from exc
        except OSError as exc:
            raise PackageSnapshotError(
                f"Cannot stage package {path.name} in scratch: {exc}"
            ) from exc
        yield archive
