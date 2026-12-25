# SPDX-License-Identifier: MIT
"""Manifest schema and report records for the ARM64 VM tools."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any


class ManifestError(ValueError):
    """Raised when a manifest is malformed or an input artifact fails integrity checks."""


@dataclass(frozen=True)
class KernelSpec:
    id: str
    filename: str
    description: str
    url: str
    license: str
    size: int
    sha256: str
    upstream_index_entry: str
    expected_uname_r_prefix: str
    compressed: str | None = None
    decompressed_size: int | None = None
    decompressed_sha256: str | None = None
    recommended_memory_mb: int = 512

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "filename": self.filename,
            "description": self.description,
            "url": self.url,
            "license": self.license,
            "size": self.size,
            "sha256": self.sha256,
            "upstream_index_entry": self.upstream_index_entry,
            "expected_uname_r_prefix": self.expected_uname_r_prefix,
            "compressed": self.compressed,
            "decompressed_size": self.decompressed_size,
            "decompressed_sha256": self.decompressed_sha256,
            "recommended_memory_mb": self.recommended_memory_mb,
        }


@dataclass(frozen=True)
class PackageSpec:
    name: str
    repo: str
    version: str
    arch: str
    filename: str
    url: str
    license: tuple[str, ...]
    packager: str
    size: int
    sha256: str
    extract_files: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "repo": self.repo,
            "version": self.version,
            "arch": self.arch,
            "filename": self.filename,
            "url": self.url,
            "license": list(self.license),
            "packager": self.packager,
            "size": self.size,
            "sha256": self.sha256,
            "extract_files": list(self.extract_files),
        }


@dataclass(frozen=True)
class MemberDigestSpec:
    path: str
    sha256: str
    elf_build_id: str | None
    require_aarch64_elf: bool


@dataclass(frozen=True)
class XrProfileSpec:
    description: str
    extra_extract_from_base: dict[str, tuple[str, ...]]
    packages: tuple[PackageSpec, ...]
    expected_member_digests: dict[str, MemberDigestSpec]
    expected_guest_xr_facts: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "description": self.description,
            "extra_extract_from_base": {
                k: list(v) for k, v in self.extra_extract_from_base.items()
            },
            "packages": [p.to_dict() for p in self.packages],
            "expected_member_digests": {
                k: {
                    "sha256": v.sha256,
                    "elf_build_id": v.elf_build_id,
                    "require_aarch64_elf": v.require_aarch64_elf,
                }
                for k, v in self.expected_member_digests.items()
            },
            "expected_guest_xr_facts": dict(self.expected_guest_xr_facts),
        }


@dataclass(frozen=True)
class Ext4ProfileSpec:
    description: str
    default_kernel_profile: str
    volume_label: str
    block_device: str
    packages: tuple[PackageSpec, ...]
    expected_member_digests: dict[str, MemberDigestSpec]

    def to_dict(self) -> dict[str, Any]:
        return {
            "description": self.description,
            "default_kernel_profile": self.default_kernel_profile,
            "volume_label": self.volume_label,
            "block_device": self.block_device,
            "packages": [p.to_dict() for p in self.packages],
            "expected_member_digests": {
                k: {
                    "sha256": v.sha256,
                    "elf_build_id": v.elf_build_id,
                    "require_aarch64_elf": v.require_aarch64_elf,
                }
                for k, v in self.expected_member_digests.items()
            },
        }


@dataclass(frozen=True)
class RuntimeManifest:
    schema_version: int | float
    name: str
    description: str
    scope_boundaries: dict[str, Any]
    primary_sources: dict[str, Any]
    kernel: KernelSpec
    alternate_kernels: dict[str, KernelSpec]
    packages: tuple[PackageSpec, ...]
    expected_member_digests: dict[str, MemberDigestSpec]
    expected_guest_facts: dict[str, Any]
    xr_profile: XrProfileSpec | None = None
    ext4_profile: Ext4ProfileSpec | None = None
    source_path: Path | None = None

    def select_kernel(self, profile: str | None = None) -> KernelSpec:
        if profile is None or profile in ("default", self.kernel.id):
            return self.kernel
        if profile in self.alternate_kernels:
            return self.alternate_kernels[profile]
        valid = ["default", self.kernel.id, *sorted(self.alternate_kernels.keys())]
        raise ManifestError(
            f"Unknown kernel profile {profile!r}; available: {', '.join(valid)}"
        )

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "schema_version": self.schema_version,
            "name": self.name,
            "description": self.description,
            "scope_boundaries": dict(self.scope_boundaries),
            "primary_sources": dict(self.primary_sources),
            "kernel": self.kernel.to_dict(),
            "alternate_kernels": {
                k: v.to_dict() for k, v in self.alternate_kernels.items()
            },
            "packages": [p.to_dict() for p in self.packages],
            "expected_member_digests": {
                k: {
                    "sha256": v.sha256,
                    "elf_build_id": v.elf_build_id,
                    "require_aarch64_elf": v.require_aarch64_elf,
                }
                for k, v in self.expected_member_digests.items()
            },
            "expected_guest_facts": dict(self.expected_guest_facts),
        }
        if self.xr_profile is not None:
            payload["xr_profile"] = self.xr_profile.to_dict()
        if self.ext4_profile is not None:
            payload["ext4_profile"] = self.ext4_profile.to_dict()
        return payload


@dataclass(frozen=True)
class KernelHeaderInfo:
    path: str
    size: int
    little_endian: bool
    page_size_hint: str
    image_size: int
    sha256: str
    compressed: str | None = None
    decompressed_size: int | None = None
    decompressed_sha256: str | None = None


@dataclass(frozen=True)
class VerifiedInput:
    role: str
    name: str
    path: str
    size: int
    sha256: str
    pinned: bool


@dataclass(frozen=True)
class InputVerificationReport:
    manifest_name: str
    kernel_profile: str
    enable_xr: bool
    passed: bool
    kernel_path: str | None
    kernel_header: KernelHeaderInfo | None
    verified_inputs: tuple[VerifiedInput, ...]
    errors: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "manifest_name": self.manifest_name,
            "kernel_profile": self.kernel_profile,
            "enable_xr": self.enable_xr,
            "passed": self.passed,
            "kernel_path": self.kernel_path,
            "kernel_header": (
                {
                    "path": self.kernel_header.path,
                    "size": self.kernel_header.size,
                    "little_endian": self.kernel_header.little_endian,
                    "page_size_hint": self.kernel_header.page_size_hint,
                    "image_size": self.kernel_header.image_size,
                    "sha256": self.kernel_header.sha256,
                    "compressed": self.kernel_header.compressed,
                    "decompressed_size": self.kernel_header.decompressed_size,
                    "decompressed_sha256": self.kernel_header.decompressed_sha256,
                }
                if self.kernel_header
                else None
            ),
            "verified_inputs": [
                {
                    "role": v.role,
                    "name": v.name,
                    "path": v.path,
                    "size": v.size,
                    "sha256": v.sha256,
                    "pinned": v.pinned,
                }
                for v in self.verified_inputs
            ],
            "errors": list(self.errors),
        }
