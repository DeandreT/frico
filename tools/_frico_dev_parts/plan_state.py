# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Shared staging-plan validation and deduplication."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from .policy import (
    ALLOWED_PACKAGE_ARCHES,
    MAX_SINGLE_FILE_BYTES,
    DevToolError,
    PinnedInput,
    _normalize_licenses,
    _validate_basename,
    _validate_foss_metadata,
    _validate_sha256,
    _validate_subdir,
    _validate_url,
)


class StagingPlan:
    """Shared file identity, size bounds, and URL policy for manifest planning."""

    def __init__(
        self,
        repo_root: Path,
        allowed_hosts: frozenset[str],
        allowed_schemes: frozenset[str],
    ) -> None:
        self.repo_root = repo_root
        self.allowed_hosts = allowed_hosts
        self.allowed_schemes = allowed_schemes
        self.items_by_key: dict[tuple[str | None, str], PinnedInput] = {}
        self.flat_filenames: set[str] = set()
        self.segregated_filenames: set[str] = set()

    def add_item(self, item: PinnedInput) -> None:
        _validate_subdir(item.subdir, item.filename)
        if item.subdir is None:
            if item.filename in self.segregated_filenames:
                raise DevToolError(
                    f"Filename collision between flat and segregated staging for {item.filename!r}"
                )
            self.flat_filenames.add(item.filename)
        else:
            if item.filename in self.flat_filenames:
                raise DevToolError(
                    f"Filename collision between segregated and flat staging for {item.filename!r}"
                )
            self.segregated_filenames.add(item.filename)

        key = (item.subdir, item.filename)
        existing = self.items_by_key.get(key)
        if existing is not None:
            if existing.sha256 != item.sha256:
                raise DevToolError(
                    f"Conflicting SHA-256 pins for {item.relative_path!r} across shipped manifests"
                )
            if (
                existing.expected_size is not None
                and item.expected_size is not None
                and existing.expected_size != item.expected_size
            ):
                raise DevToolError(
                    f"Conflicting size pins for {item.relative_path!r} across shipped manifests"
                )
            # Keep exact size when either manifest pins exact byte length.
            if existing.expected_size is None and item.expected_size is not None:
                self.items_by_key[key] = item
            return
        self.items_by_key[key] = item

    def parse_sized_entry(
        self,
        obj: Mapping[str, object],
        *,
        role: str,
        label: str,
        source_manifest: str,
        require_arch: bool = False,
        size_key: str = "size",
        license_key: str = "license",
        subdir: str | None = None,
    ) -> PinnedInput:
        fname = _validate_basename(obj.get("filename"), f"{label}.filename")
        sha = _validate_sha256(obj.get("sha256"), f"{label}.sha256")
        if require_arch:
            arch = obj.get("arch")
            if not isinstance(arch, str) or arch not in ALLOWED_PACKAGE_ARCHES:
                raise DevToolError(
                    f"{label}.arch must be in {sorted(ALLOWED_PACKAGE_ARCHES)}: {arch!r}"
                )
        size = obj.get(size_key)
        if (
            not isinstance(size, int)
            or isinstance(size, bool)
            or size <= 0
            or size > MAX_SINGLE_FILE_BYTES
        ):
            raise DevToolError(
                f"{label}.{size_key} must be a positive integer <= {MAX_SINGLE_FILE_BYTES} bytes"
            )
        licenses = _normalize_licenses(obj.get(license_key), label)
        _validate_foss_metadata(fname, licenses, label)
        url = _validate_url(
            obj.get("url"),
            f"{label}.url",
            allowed_hosts=self.allowed_hosts,
            allowed_schemes=self.allowed_schemes,
        )
        return PinnedInput(
            filename=fname,
            url=url,
            sha256=sha,
            expected_size=size,
            max_bytes=size,
            licenses=licenses,
            role=role,
            source_manifest=source_manifest,
            subdir=_validate_subdir(subdir, label),
        )
