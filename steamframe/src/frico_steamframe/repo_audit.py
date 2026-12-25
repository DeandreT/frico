# SPDX-License-Identifier: MIT
"""Offline Pacman sync DB and local DB compatibility auditor for Steam Frame OS -> PICO 4.

Inspects user-supplied Pacman sync databases (.db / .db.tar.xz / .db.tar.gz /
.db.tar.zst via Python 3.14 stdlib compression.zstd) or extracted
/var/lib/pacman/local directories strictly in memory without writing or
extracting archive members to disk.

Enforces conservative license classification (unknown, missing, ambiguous
such as "custom"/"Various", proprietary, and board-specific packages are never
marked redistributable) and version-specific upstream systemd kernel floors.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import gzip
import io
import lzma
import os
from pathlib import Path
import re
import stat
import sys
import tarfile
from typing import Any
import zlib

from .catalog import (
    DECKARD_HARDWARE_EXACT,
    DISPOSITION_INCOMPATIBLE_DECKARD_HARDWARE,
    DISPOSITION_INCOMPATIBLE_SM8650_KERNEL_BOOT,
    DISPOSITION_NEEDS_ADAPTATION_PICO4,
    DISPOSITION_PROPRIETARY_OWNER_ONLY,
    DISPOSITION_REUSABLE_FOSS,
    DISPOSITION_UNKNOWN_REVIEW,
    KNOWN_FEX_X86_SHARDS,
    LICENSE_STATUS_AMBIGUOUS,
    LICENSE_STATUS_MISSING,
    LICENSE_STATUS_PROPRIETARY,
    LICENSE_STATUS_UNAMBIGUOUS_FOSS,
    NEEDS_ADAPTATION_EXACT,
    PROPRIETARY_LICENSE_TOKENS,
    PROPRIETARY_VALVE_EXACT,
    PROPRIETARY_VALVE_PREFIXES,
    REMAINING_HARD_BLOCKERS,
    REUSABLE_FOSS_EXACT,
    SM8650_KERNEL_BOOT_EXACT,
    SM8650_KERNEL_BOOT_PREFIXES,
    UNAMBIGUOUS_FOSS_LICENSES,
)

MAX_DB_ARCHIVE_BYTES = 32 * 1024 * 1024
MAX_DB_DECOMPRESSED_BYTES = 64 * 1024 * 1024
MAX_DESC_BYTES = 512 * 1024
MAX_TOTAL_DESC_BYTES = 32 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 25_000

ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
XZ_MAGIC = b"\xfd7zXZ\x00"
GZIP_MAGIC = b"\x1f\x8b"


class RepoAuditError(ValueError):
    """Raised when a Pacman DB archive or local directory cannot be safely read."""


@dataclass
class PackageFinding:
    name: str
    version: str
    arch: str
    licenses: list[str]
    license_status: str  # unambiguous_foss | ambiguous_review_required | missing_license | proprietary_or_ssa
    disposition: str
    redistributable_by_frico: bool
    arch_compatible: bool
    reason: str
    description: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RepoAuditReport:
    source: str
    source_kind: str  # "pacman_sync_db" or "pacman_local_dir"
    total_packages: int
    skipped_debug_packages: int
    counts_by_disposition: dict[str, int]
    counts_by_license_status: dict[str, int]
    non_redistributable_count: int
    incompatible_arch_count: int
    detected_systemd_version: str | None
    detected_glibc_version: str | None
    detected_linux_api_headers: str | None
    compatibility_gaps: list[str]
    warnings: list[str]
    packages: list[PackageFinding]
    public_availability_note: str = (
        "Public HTTP accessibility of upstream repositories does not confer redistribution rights; "
        "Frico does not redistribute upstream binaries."
    )
    boot_ready: bool = False
    remaining_hard_blockers: list[str] = field(
        default_factory=lambda: list(REMAINING_HARD_BLOCKERS)
    )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def parse_pacman_desc(text: str) -> dict[str, list[str]]:
    """Parse Arch/Pacman `desc` key-value blocks (%KEY% followed by lines)."""
    sections: dict[str, list[str]] = {}
    current: str | None = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if len(line) >= 3 and line.startswith("%") and line.endswith("%"):
            current = line[1:-1]
            sections.setdefault(current, [])
        elif current is not None:
            sections[current].append(line)
    return sections


def evaluate_license_status(licenses: list[str]) -> tuple[str, bool]:
    """Conservatively classify Pacman %LICENSE% entries.

    Returns ``(license_status, is_unambiguous_foss)``. Empty lists, proprietary/SSA
    markers, "custom", "Various", or any unrecognized strings are never treated as
    unambiguous FOSS.
    """
    cleaned = [tok.strip() for tok in licenses if tok and tok.strip()]
    if not cleaned:
        return LICENSE_STATUS_MISSING, False

    for lic in cleaned:
        low = lic.lower()
        if any(tok in low for tok in PROPRIETARY_LICENSE_TOKENS):
            return LICENSE_STATUS_PROPRIETARY, False

    for lic in cleaned:
        low = re.sub(r"\s+", " ", lic.lower())
        if low not in UNAMBIGUOUS_FOSS_LICENSES:
            return LICENSE_STATUS_AMBIGUOUS, False

    return LICENSE_STATUS_UNAMBIGUOUS_FOSS, True


def _major_minor(version: str) -> tuple[int, int] | None:
    v = version.split(":", 1)[-1]
    m = re.match(r"^(\d+)(?:\.(\d+))?", v)
    if not m:
        return None
    return int(m.group(1)), int(m.group(2) or 0)


def classify_package(sections: dict[str, list[str]]) -> PackageFinding:
    """Classify a single parsed Pacman package entry conservatively for PICO 4 porting."""
    name = (sections.get("NAME") or [""])[0]
    version = (sections.get("VERSION") or [""])[0]
    arch = (sections.get("ARCH") or ["unknown"])[0]
    licenses = list(sections.get("LICENSE") or [])
    desc = (sections.get("DESC") or [""])[0]

    lic_status, unambiguous_foss = evaluate_license_status(licenses)
    arch_ok = arch in ("aarch64", "any")

    # 1. SM8650 kernel & U-Boot/EFI boot chain (board-specific -> conservatively non-redistributable)
    if name in SM8650_KERNEL_BOOT_EXACT or any(
        name.startswith(p) for p in SM8650_KERNEL_BOOT_PREFIXES
    ):
        return PackageFinding(
            name=name,
            version=version,
            arch=arch,
            licenses=licenses,
            license_status=lic_status,
            disposition=DISPOSITION_INCOMPATIBLE_SM8650_KERNEL_BOOT,
            redistributable_by_frico=False,
            arch_compatible=arch_ok,
            reason=(
                "Targets Steam Frame SM8650 kernel or U-Boot/UEFI boot LUN flow; incompatible with "
                "PICO 4 ('pico,phoenix' / SM8250) and excluded from Frico redistribution."
            ),
            description=desc,
        )

    # 2. Steam Frame PCB / FPGA / PMIC / display / firmware packages (board-specific -> conservative False)
    if name in DECKARD_HARDWARE_EXACT:
        return PackageFinding(
            name=name,
            version=version,
            arch=arch,
            licenses=licenses,
            license_status=lic_status,
            disposition=DISPOSITION_INCOMPATIBLE_DECKARD_HARDWARE,
            redistributable_by_frico=False,
            arch_compatible=arch_ok,
            reason=(
                "Board-specific to Valve Steam Frame PCB (SM8650/FPGA/PMIC/display/firmware); "
                "incompatible with PICO 4 and treated conservatively as non-redistributable."
            ),
            description=desc,
        )

    # 3. Proprietary Valve Steam / SteamVR / Vulkan layers or proprietary license text
    if (
        name in PROPRIETARY_VALVE_EXACT
        or any(name.startswith(p) for p in PROPRIETARY_VALVE_PREFIXES)
        or lic_status == LICENSE_STATUS_PROPRIETARY
    ):
        return PackageFinding(
            name=name,
            version=version,
            arch=arch,
            licenses=licenses,
            license_status=LICENSE_STATUS_PROPRIETARY
            if lic_status != LICENSE_STATUS_PROPRIETARY
            else lic_status,
            disposition=DISPOSITION_PROPRIETARY_OWNER_ONLY,
            redistributable_by_frico=False,
            arch_compatible=arch_ok,
            reason=(
                "Proprietary or Steam Subscriber Agreement restricted; cannot be redistributed by "
                "Frico and must be obtained personally by the owner under Valve's terms."
            ),
            description=desc,
        )

    # 4. Packages requiring explicit PICO 4 adaptation (redistributable ONLY if unambiguous FOSS!)
    if name in NEEDS_ADAPTATION_EXACT:
        extra = ""
        if name == "steamos-manager":
            extra = " (requires exact PICO 4 board compatible 'pico,phoenix' profile without unverified tuning)"
        elif name == "holo-zram-swap":
            extra = " (requires tuning verified for target 8 GB RAM headroom)"
        elif name == "deckard-steamvr-session":
            extra = " (requires PICO 4 HMD/SLAM/OpenVR driver bridge beneath SteamVR + nested gamescope)"
        elif "qualcomm" in name or "kgsl" in name:
            extra = " (downstream KGSL/vendor graphics driver conflicts with mainline SM8250 DRM msm + Mesa Turnip)"
        lic_note = (
            ""
            if unambiguous_foss
            else f" License metadata ({lic_status}) requires manual review."
        )
        return PackageFinding(
            name=name,
            version=version,
            arch=arch,
            licenses=licenses,
            license_status=lic_status,
            disposition=DISPOSITION_NEEDS_ADAPTATION_PICO4,
            redistributable_by_frico=unambiguous_foss,
            arch_compatible=arch_ok,
            reason=f"Architecture reusable on PICO 4 but requires target adaptation{extra}.{lic_note}",
            description=desc,
        )

    # 5. Verified FOSS-family userspace packages (still strictly gated on unambiguous FOSS license!)
    if name in REUSABLE_FOSS_EXACT:
        if not arch_ok:
            reason = f"Package architecture '{arch}' is incompatible with PICO 4 (requires aarch64/any)."
        elif name in KNOWN_FEX_X86_SHARDS:
            reason = (
                "FEX x86_64 userspace rootfs/WSI shard (packaged as aarch64); runtime viability on "
                "PICO 4 SM8250 8 GB RAM is unverified."
            )
        else:
            reason = "Known ARM64 userspace package family compatible with mainline SM8250 Linux ABI."
        if not unambiguous_foss:
            reason += f" Declared license metadata ({lic_status}) is ambiguous/missing; requires manual review."
        return PackageFinding(
            name=name,
            version=version,
            arch=arch,
            licenses=licenses,
            license_status=lic_status,
            disposition=DISPOSITION_REUSABLE_FOSS,
            redistributable_by_frico=unambiguous_foss,
            arch_compatible=arch_ok,
            reason=reason,
            description=desc,
        )

    # 6. Fail-closed for all unrecognized packages regardless of license text
    return PackageFinding(
        name=name,
        version=version,
        arch=arch,
        licenses=licenses,
        license_status=lic_status,
        disposition=DISPOSITION_UNKNOWN_REVIEW,
        redistributable_by_frico=False,
        arch_compatible=arch_ok,
        reason=(
            f"Unrecognized package (license_status={lic_status}); treated conservatively as "
            "non-redistributable until license and hardware dependencies are audited."
            if arch_ok
            else f"Unrecognized package with incompatible architecture '{arch}' (PICO 4 requires aarch64/any)."
        ),
        description=desc,
    )


def _decompress_bounded_db(raw: bytes, max_decompressed_bytes: int) -> bytes:
    """Decompress a Pacman sync DB (.tar / .gz / .xz / .zst) within a hard output cap."""
    if raw.startswith(ZSTD_MAGIC):
        if sys.version_info < (3, 14):
            raise RepoAuditError(
                "Zstandard-compressed Pacman DB requires Python 3.14+ stdlib compression.zstd "
                "or decompressing to .tar/.tar.xz first."
            )
        try:
            from compression import zstd
        except ImportError as exc:
            raise RepoAuditError(
                "Zstandard-compressed Pacman DB requires Python 3.14+ stdlib compression.zstd "
                "or decompressing to .tar/.tar.xz first."
            ) from exc
        try:
            with zstd.ZstdFile(io.BytesIO(raw), mode="rb") as zfh:
                out = zfh.read(max_decompressed_bytes + 1)
        except (zstd.ZstdError, OSError, EOFError) as exc:
            raise RepoAuditError(f"Failed to decompress zstd Pacman DB: {exc}") from exc
        if len(out) > max_decompressed_bytes:
            raise RepoAuditError(
                f"Decompressed zstd Pacman DB exceeded safety cap ({max_decompressed_bytes} bytes)."
            )
        return out

    if raw.startswith(XZ_MAGIC):
        try:
            with lzma.LZMAFile(io.BytesIO(raw), mode="rb") as xfh:
                out = xfh.read(max_decompressed_bytes + 1)
        except (lzma.LZMAError, OSError, EOFError) as exc:
            raise RepoAuditError(f"Failed to decompress xz Pacman DB: {exc}") from exc
        if len(out) > max_decompressed_bytes:
            raise RepoAuditError(
                f"Decompressed xz Pacman DB exceeded safety cap ({max_decompressed_bytes} bytes)."
            )
        return out

    if raw.startswith(GZIP_MAGIC):
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(raw), mode="rb") as gfh:
                out = gfh.read(max_decompressed_bytes + 1)
        except (OSError, EOFError, zlib.error) as exc:
            raise RepoAuditError(f"Failed to decompress gzip Pacman DB: {exc}") from exc
        if len(out) > max_decompressed_bytes:
            raise RepoAuditError(
                f"Decompressed gzip Pacman DB exceeded safety cap ({max_decompressed_bytes} bytes)."
            )
        return out

    if len(raw) > max_decompressed_bytes:
        raise RepoAuditError(
            f"Pacman DB exceeds safety cap ({max_decompressed_bytes} bytes)."
        )
    return raw


def _read_regular_file_bounded(
    path: Path, max_bytes: int, *, follow_symlinks: bool = True
) -> bytes:
    flags = os.O_RDONLY | (0 if follow_symlinks else getattr(os, "O_NOFOLLOW", 0))
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise RepoAuditError(f"Cannot open {path}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            os.close(fd)
            raise RepoAuditError(f"Not a regular file: {path}")
        fh = os.fdopen(fd, "rb")
    except RepoAuditError:
        raise
    except OSError as exc:
        try:
            os.close(fd)
        except OSError:
            pass
        raise RepoAuditError(f"Cannot inspect {path}: {exc}") from exc

    with fh:
        try:
            data = fh.read(max_bytes + 1)
        except OSError as exc:
            raise RepoAuditError(f"I/O error reading {path}: {exc}") from exc
    if len(data) > max_bytes:
        raise RepoAuditError(f"File {path} exceeds safety cap ({max_bytes} bytes).")
    return data


def _load_desc_entries_from_db(
    path: Path,
    *,
    max_decompressed_bytes: int = MAX_DB_DECOMPRESSED_BYTES,
    max_members: int = MAX_ARCHIVE_MEMBERS,
) -> list[dict[str, list[str]]]:
    raw = _read_regular_file_bounded(path, MAX_DB_ARCHIVE_BYTES)
    if len(raw) < 4:
        raise RepoAuditError(f"Pacman DB {path} is truncated ({len(raw)} bytes).")

    tar_bytes = _decompress_bounded_db(raw, max_decompressed_bytes)
    entries: list[dict[str, list[str]]] = []
    total_desc_bytes = 0

    try:
        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tf:
            count = 0
            while True:
                member = tf.next()
                if member is None:
                    break
                count += 1
                if count > max_members:
                    raise RepoAuditError(
                        f"Archive exceeds maximum member count ({max_members})."
                    )
                norm = member.name.replace("\\", "/")
                if norm.startswith(("/", "../")) or "/../" in f"/{norm}/":
                    raise RepoAuditError(
                        f"Rejected unsafe archive member path: {member.name!r}"
                    )
                if not member.isfile() or not norm.endswith("/desc"):
                    continue
                if member.size > MAX_DESC_BYTES:
                    raise RepoAuditError(
                        f"Oversized desc member {member.name!r} ({member.size} bytes)."
                    )
                extracted = tf.extractfile(member)
                if extracted is None:
                    continue
                raw_desc = extracted.read(MAX_DESC_BYTES + 1)
                if len(raw_desc) > MAX_DESC_BYTES:
                    raise RepoAuditError(
                        f"Decompressed desc member {member.name!r} exceeded safety cap."
                    )
                total_desc_bytes += len(raw_desc)
                if total_desc_bytes > MAX_TOTAL_DESC_BYTES:
                    raise RepoAuditError("Total desc payload exceeded safety cap.")
                parsed = parse_pacman_desc(raw_desc.decode("utf-8", errors="replace"))
                if parsed.get("NAME"):
                    entries.append(parsed)
    except RepoAuditError:
        raise
    except (tarfile.TarError, EOFError, OSError) as exc:
        raise RepoAuditError(f"Failed to read Pacman DB archive {path}: {exc}") from exc

    return entries


def _load_desc_entries_from_local_dir(
    path: Path,
    *,
    root_boundary: Path | None = None,
    max_members: int = MAX_ARCHIVE_MEMBERS,
) -> list[dict[str, list[str]]]:
    entries: list[dict[str, list[str]]] = []
    boundary = (root_boundary or path).resolve()
    try:
        dir_entries = sorted(os.scandir(path), key=lambda e: e.name)
    except OSError as exc:
        raise RepoAuditError(f"Cannot list local Pacman DB {path}: {exc}") from exc

    count = 0
    for child in dir_entries:
        try:
            if child.is_symlink() or not child.is_dir(follow_symlinks=False):
                continue
        except OSError:
            continue
        count += 1
        if count > max_members:
            raise RepoAuditError(
                f"Local Pacman DB exceeds maximum package count ({max_members})."
            )
        desc_path = Path(child.path) / "desc"
        if desc_path.is_symlink():
            raise RepoAuditError(
                f"Rejected symlink desc file in local DB: {desc_path.name}"
            )
        if not desc_path.exists():
            continue
        resolved = desc_path.resolve(strict=False)
        if resolved != boundary and boundary not in resolved.parents:
            raise RepoAuditError(f"Rejected out-of-root local DB path: {desc_path}")
        raw_desc = _read_regular_file_bounded(
            desc_path, MAX_DESC_BYTES, follow_symlinks=False
        )
        parsed = parse_pacman_desc(raw_desc.decode("utf-8", errors="replace"))
        if parsed.get("NAME"):
            entries.append(parsed)
    return entries


def _evaluate_systemd_kernel_note(systemd_ver: str) -> tuple[str | None, str | None]:
    """Return (gap_msg, warn_msg) using version-specific upstream systemd README baselines."""
    mm = _major_minor(systemd_ver)
    if mm is None:
        return None, None
    major = mm[0]
    if major >= 260:
        return (
            (
                f"systemd {systemd_ver} requires Linux kernel >= 5.10 minimum baseline (>= 5.14 recommended, "
                "per systemd v262.1 README); documented ByteDance GPL 4.19.81 baseline cannot boot it."
            ),
            None,
        )
    if major >= 258:
        return (
            (
                f"systemd {systemd_ver} requires Linux kernel >= 5.4 minimum baseline (>= 5.7 recommended, "
                "per systemd v258 README); documented ByteDance GPL 4.19.81 baseline cannot boot it."
            ),
            None,
        )
    if major >= 250:
        return (
            None,
            (
                f"systemd {systemd_ver} has minimum baseline Linux 3.15 and recommended baseline Linux 5.4 "
                "(per systemd v257 README); documented 4.19.81 baseline is below recommended 5.4 and still "
                "lacks binderfs (5.0+) and mainline DRM msm."
            ),
        )
    return None, None


def audit_pacman_repo(
    path: Path,
    *,
    include_debug: bool = False,
    root_boundary: Path | None = None,
    max_decompressed_bytes: int = MAX_DB_DECOMPRESSED_BYTES,
    max_members: int = MAX_ARCHIVE_MEMBERS,
) -> RepoAuditReport:
    """Audit a Pacman sync DB file or local DB directory for PICO 4 compatibility."""
    if not path.exists():
        raise RepoAuditError(f"Path does not exist: {path}")

    if path.is_dir():
        source_kind = "pacman_local_dir"
        raw_entries = _load_desc_entries_from_local_dir(
            path, root_boundary=root_boundary, max_members=max_members
        )
    elif path.is_file():
        source_kind = "pacman_sync_db"
        raw_entries = _load_desc_entries_from_db(
            path, max_decompressed_bytes=max_decompressed_bytes, max_members=max_members
        )
    else:
        raise RepoAuditError(f"Unsupported input type: {path}")

    if not raw_entries:
        raise RepoAuditError(f"No valid Pacman package `desc` entries found in {path}")

    findings: list[PackageFinding] = []
    skipped_debug = 0
    counts: dict[str, int] = {
        DISPOSITION_REUSABLE_FOSS: 0,
        DISPOSITION_PROPRIETARY_OWNER_ONLY: 0,
        DISPOSITION_INCOMPATIBLE_SM8650_KERNEL_BOOT: 0,
        DISPOSITION_INCOMPATIBLE_DECKARD_HARDWARE: 0,
        DISPOSITION_NEEDS_ADAPTATION_PICO4: 0,
        DISPOSITION_UNKNOWN_REVIEW: 0,
    }
    lic_counts: dict[str, int] = {
        LICENSE_STATUS_UNAMBIGUOUS_FOSS: 0,
        LICENSE_STATUS_AMBIGUOUS: 0,
        LICENSE_STATUS_MISSING: 0,
        LICENSE_STATUS_PROPRIETARY: 0,
    }

    systemd_ver: str | None = None
    glibc_ver: str | None = None
    linux_headers_ver: str | None = None

    for entry in raw_entries:
        name = (entry.get("NAME") or [""])[0]
        if not include_debug and name.endswith("-debug"):
            skipped_debug += 1
            continue
        finding = classify_package(entry)
        findings.append(finding)
        counts[finding.disposition] = counts.get(finding.disposition, 0) + 1
        lic_counts[finding.license_status] = (
            lic_counts.get(finding.license_status, 0) + 1
        )
        if name == "systemd":
            systemd_ver = finding.version
        elif name == "glibc":
            glibc_ver = finding.version
        elif name == "linux-api-headers":
            linux_headers_ver = finding.version

    findings.sort(key=lambda f: (f.disposition, f.name))

    non_redist = sum(1 for f in findings if not f.redistributable_by_frico)
    bad_arch = sum(1 for f in findings if not f.arch_compatible)

    gaps: list[str] = []
    warnings: list[str] = []

    if bad_arch > 0:
        gaps.append(
            f"{bad_arch} package(s) target a non-aarch64 architecture (e.g., x86_64 Steam Deck repo). "
            "PICO 4 requires aarch64/any packages."
        )
    if counts[DISPOSITION_INCOMPATIBLE_SM8650_KERNEL_BOOT] > 0:
        gaps.append(
            f"{counts[DISPOSITION_INCOMPATIBLE_SM8650_KERNEL_BOOT]} SM8650 kernel/U-Boot/EFI package(s) "
            "cannot boot on PICO 4 ('pico,phoenix' / SM8250); guard via active IgnorePkg and supply "
            "a mainline SM8250 kernel."
        )
    if counts[DISPOSITION_INCOMPATIBLE_DECKARD_HARDWARE] > 0:
        gaps.append(
            f"{counts[DISPOSITION_INCOMPATIBLE_DECKARD_HARDWARE]} Steam Frame PCB/FPGA/firmware package(s) "
            "target Deckard-only hardware and must be stripped or replaced for PICO 4."
        )
    if counts[DISPOSITION_PROPRIETARY_OWNER_ONLY] > 0:
        warnings.append(
            f"{counts[DISPOSITION_PROPRIETARY_OWNER_ONLY]} proprietary/SSA package(s) detected: "
            "non-redistributable by Frico (owner-supplied personal use only; public HTTP != redistribution)."
        )
    if (
        lic_counts[LICENSE_STATUS_AMBIGUOUS] > 0
        or lic_counts[LICENSE_STATUS_MISSING] > 0
    ):
        warnings.append(
            f"{lic_counts[LICENSE_STATUS_AMBIGUOUS]} ambiguous-license (e.g. 'custom'/'Various') and "
            f"{lic_counts[LICENSE_STATUS_MISSING]} missing-license package(s) treated conservatively as "
            "non-redistributable pending manual license review."
        )
    if counts[DISPOSITION_NEEDS_ADAPTATION_PICO4] > 0:
        warnings.append(
            f"{counts[DISPOSITION_NEEDS_ADAPTATION_PICO4]} package(s) require PICO 4 adaptation "
            "(steamos-manager 'pico,phoenix' profile, DRM msm vs KGSL, HMD OpenVR bridge)."
        )
    if counts[DISPOSITION_UNKNOWN_REVIEW] > 0:
        warnings.append(
            f"{counts[DISPOSITION_UNKNOWN_REVIEW]} unrecognized package(s) require manual license and "
            "hardware compatibility review (fail-closed)."
        )

    if systemd_ver is not None:
        sd_gap, sd_warn = _evaluate_systemd_kernel_note(systemd_ver)
        if sd_gap:
            gaps.append(sd_gap)
        if sd_warn:
            warnings.append(sd_warn)

    if linux_headers_ver is not None:
        mm = _major_minor(linux_headers_ver)
        if mm is not None and mm >= (6, 0):
            warnings.append(
                f"linux-api-headers {linux_headers_ver} targets a 6.x/7.x kernel ABI; ensure target "
                "SM8250 kernel provides required syscalls (binderfs, cgroup2, DRM msm)."
            )

    return RepoAuditReport(
        source=str(path),
        source_kind=source_kind,
        total_packages=len(findings),
        skipped_debug_packages=skipped_debug,
        counts_by_disposition=counts,
        counts_by_license_status=lic_counts,
        non_redistributable_count=non_redist,
        incompatible_arch_count=bad_arch,
        detected_systemd_version=systemd_ver,
        detected_glibc_version=glibc_ver,
        detected_linux_api_headers=linux_headers_ver,
        compatibility_gaps=gaps,
        warnings=warnings,
        packages=findings,
    )
