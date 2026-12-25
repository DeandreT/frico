# SPDX-License-Identifier: MIT
"""Verified upstream userspace contract, FOSS license boundaries, and limits.

Records the primary-source ARM64 Holo Core / Overpressure PICO 4 userspace
contract without bundling upstream packages or mass lockfiles in tree.
"""

from __future__ import annotations

import re
from typing import Any

# Default reproducible build timestamp: 2026-12-11T07:15:19Z (overpressure/packages 2026.12.6 tag)
DEFAULT_SOURCE_DATE_EPOCH = 1796973319

# Primary-source pinned upstream references verified during investigation.
UPSTREAM_CONTRACT: dict[str, Any] = {
    "target_hardware": {
        "device": "PICO 4 (A8110, codename phoenix)",
        "soc": "Qualcomm SXR2130P / SM8250 (ARM64 Little Endian, 4 KiB page size)",
        "dt_compatible": "pico,phoenix",
    },
    "overpressure_docs": {
        "userspace": "https://docs.overpressure.org/phoenix/docs/internals/userspace/",
        "session": "https://docs.overpressure.org/phoenix/docs/internals/session/",
        "distribution": "https://docs.overpressure.org/phoenix/docs/internals/distribution/",
        "third_party": "https://docs.overpressure.org/overpressure/THIRD-PARTY/",
    },
    "overpressure_packages": {
        "repository": "https://github.com/overpressure/packages",
        "tag": "2026.12.6",
        "commit": "a78867170d00cbc4cfc6854eb6968813da10eaf3",
        "release_sha256sums_url": "https://github.com/overpressure/packages/releases/download/2026.12.6/SHA256SUMS",
        "release_sha256sums_sha256": "f9537f85957a8a3dda7c318dff34c28239671c569184147c8dc86588921882e8",
        "packages_lock_path": "headsets/phoenix/steamos/packages.lock",
        "packages_lock_sha256": "381f1e8b33371db26df8d07c4f49c9b90d56b37baaef7e570dfd9f6476fcd5fa",
        "packages_txt_path": "headsets/phoenix/steamos/packages.txt",
        "packages_txt_sha256": "906fe7bbecdb0851657c5a7e871132a368fd7d8a7abc092a19f162c829e25e52",
        "own_license": "Unlicense",
        "layer_order": [
            "overpressure-phoenix",
            "overpressure-sm8250",
            "overpressure-common",
        ],
    },
    "holo_core_preview": {
        "snapshot": "mash-20251118.3",
        "core_repo_url": "https://holo-packages.steamos.cloud/holo-core-aarch64-preview/mash-20251118.3/core/os/aarch64",
        "extra_repo_url": "https://holo-packages.steamos.cloud/holo-core-aarch64-preview/mash-20251118.3/extra/os/aarch64",
        "core_db_sha256": "749c5120622a0218a83259e3d3e0d70383e7e29ff710f419f068024a29aa28e5",
        "immutability": "fixed public preview snapshot (unsigned; integrity relies on independent SHA-256 pins)",
    },
    "steam_frame_hotfixes": {
        "repo_url": "https://steamdeck-packages.steamos.cloud/archlinux-deckard-hotfixes/release/0.3.x",
        "immutability": "moving hotfix repository (keeps only current package file; unsigned)",
        "legal_boundary": (
            "Contains both open-source packages (e.g., systemd, Mesa, gamescope, PipeWire) and "
            "proprietary Valve packages (deckard-steam-rel, deckard-steamvr-rel). Frico excludes "
            "all proprietary Valve packages, Steam Client, SteamVR, recovery images, and vendor blobs."
        ),
    },
    "rootfs_layout_contract": {
        "filesystem": "ext4 (4 KiB blocks, features ^orphan_file,^metadata_csum_seed)",
        "usr_merge": {
            "bin": "usr/bin",
            "sbin": "usr/bin",
            "lib": "usr/lib",
            "lib64": "usr/lib",
            "usr/sbin": "bin",
            "usr/lib64": "lib",
            "var/run": "../run",
            "var/lock": "../run/lock",
        },
        "expected_runtime_mountpoints": [
            "dev",
            "proc",
            "sys",
            "run",
            "tmp",
            "data",
            "mnt/vendor/persist",
        ],
        "init_chain": "kernel (devtmpfs on /dev) -> /usr/libexec/overpressure/preinit -> /usr/lib/systemd/systemd",
    },
}

# Known proprietary / prohibited packages that Frico refuses to assemble in FOSS-only mode.
PROHIBITED_PACKAGE_NAMES: frozenset[str] = frozenset(
    {
        "deckard-steam-rel",
        "deckard-steamvr-rel",
        "steam",
        "steam-native-runtime",
        "steamvr",
        "steamos-repair",
    }
)

PROHIBITED_PACKAGE_PREFIXES: tuple[str, ...] = (
    "deckard-steam-",
    "deckard-steamvr-rel",
    "steam-client",
    "steamvr-bin",
    "pico-vendor-",
    "pico-stock-",
    "qcom-proprietary-",
)

# Publicly licensed FOSS identifiers accepted by `--license-policy foss-only`.
# Covers both SPDX identifiers and legacy Arch PKGBUILD license tags observed in Holo Core / overpressure.
ALLOWED_FOSS_LICENSE_TOKENS: frozenset[str] = frozenset(
    {
        # Permissive / Public Domain
        "0BSD",
        "BSD",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "BSD-3-Clause-Clear",
        "BSD-4-Clause",
        "BSL-1.0",
        "CC0-1.0",
        "ISC",
        "MIT",
        "MIT-0",
        "Unlicense",
        "WTFPL",
        "Zlib",
        "zlib",
        "Apache",
        "Apache-2.0",
        "Apache-2.0 WITH LLVM-exception",
        "NCSA",
        "PostgreSQL",
        "Python-2.0",
        "PSF-2.0",
        "X11",
        "HPND",
        "bzip2-1.0.6",
        "curl",
        "Libpng",
        "libpng-2.0",
        "OpenSSL",
        "Unicode-3.0",
        "Unicode-DFS-2016",
        # Copyleft / Weak Copyleft
        "GPL",
        "GPL2",
        "GPL3",
        "GPL-2.0",
        "GPL-2.0-only",
        "GPL-2.0-or-later",
        "GPL-3.0",
        "GPL-3.0-only",
        "GPL-3.0-or-later",
        "GPL-3.0-or-later WITH Autoconf-exception-3.0",
        "GPL-3.0-or-later WITH GCC-exception-3.1",
        "LGPL",
        "LGPL2.1",
        "LGPL3",
        "LGPL-2.0-only",
        "LGPL-2.0-or-later",
        "LGPL-2.1-only",
        "LGPL-2.1-or-later",
        "LGPL-3.0-only",
        "LGPL-3.0-or-later",
        "MPL",
        "MPL-2.0",
        "EPL-2.0",
        "CDDL-1.0",
        "GFDL-1.3-or-later",
        "GFDL-1.3-only",
        "FDL",
        "FDL1.3",
        "OFL-1.1",
        "CC-BY-4.0",
        "CC-BY-SA-4.0",
        "Artistic-2.0",
        "Artistic-1.0-Perl",
        "Freetype",
        "FTL",
        "SGI-B-2.0",
        "Public-Domain",
        "LicenseRef-Public-Domain",
    }
)

_SPDX_OP_RE = re.compile(r"\s+(?:AND|OR)\s+")

# Concrete items that an offline assembly does NOT satisfy or guarantee.
UNASSEMBLED_AND_UNVERIFIED: list[str] = [
    (
        "Partial subset is NOT a bootable or complete OS: assembling a small subset of Holo Core and "
        "PICO 4 packages omits glibc/systemd/kernel/Mesa/PipeWire/NetworkManager/udev/PAM/user accounts "
        "unless supplied via a full owner-prepared local base tree."
    ),
    (
        "No package install scripts or ALPM hooks are executed offline: .INSTALL scripts, ldconfig cache "
        "generation (/etc/ld.so.cache), systemd-sysusers, systemd-tmpfiles, systemctl preset-all, "
        "ca-certificates trust store generation, and depmod remain unexecuted."
    ),
    (
        "FOSS-only license checks apply to Arch package .PKGINFO metadata only: known proprietary Valve "
        "or vendor Arch packages (such as deckard-steam-rel and deckard-steamvr-rel) are blocked when "
        "ingested as .pkg.tar.* archives under --license-policy foss-only, but arbitrary operator-supplied "
        "local base directories (--base-dir), unverified overlays (--overlay-dir), and injected files "
        "(--inject-file) are operator-trusted and their licenses or contents are not verified or guaranteed."
    ),
    (
        "No live QEMU boot or physical headset validation is performed by frico_system: read-only "
        "e2fsck/debugfs verifies ext4 metadata, ownership, permissions, symlinks, and exact bytes only; "
        "runtime execution requires the separate vm/ QEMU smoke test and board/ kernel+DTB."
    ),
    (
        "Not a flashable device image: outputs are ordinary private ext4 files for offline inspection "
        "and read-only VM testing, never GPT partition images or fastboot/EDL flash payloads."
    ),
]


def is_prohibited_package_name(pkgname: str) -> bool:
    """Return True if ``pkgname`` matches a prohibited proprietary/vendor package."""
    norm = pkgname.strip().lower()
    if norm in PROHIBITED_PACKAGE_NAMES:
        return True
    return any(norm.startswith(prefix) for prefix in PROHIBITED_PACKAGE_PREFIXES)


def _normalize_license_atom(atom: str) -> str:
    cleaned = atom.strip()
    while cleaned.startswith("(") and cleaned.endswith(")"):
        inner = cleaned[1:-1].strip()
        if inner.count("(") == inner.count(")"):
            cleaned = inner
        else:
            break
    return cleaned


def is_allowed_foss_license(license_expr: str) -> bool:
    """Check whether an Arch .PKGINFO license string is strictly recognized FOSS.

    Splits compound SPDX expressions on ``AND``/``OR`` and requires every leaf
    license token to belong to :data:`ALLOWED_FOSS_LICENSE_TOKENS`. Unknown,
    empty, ``custom*``, ``proprietary``, or Valve EULA tags are rejected.
    """
    expr = license_expr.strip()
    if not expr:
        return False
    if expr in ALLOWED_FOSS_LICENSE_TOKENS:
        return True
    lower = expr.lower()
    if (
        "proprietary" in lower
        or "valve" in lower
        or "eula" in lower
        or lower.startswith("custom")
    ):
        return False

    atoms = [_normalize_license_atom(part) for part in _SPDX_OP_RE.split(expr)]
    if not atoms:
        return False
    return all(atom in ALLOWED_FOSS_LICENSE_TOKENS for atom in atoms)


def validate_package_license_policy(
    pkgname: str,
    licenses: list[str],
    *,
    policy: str = "foss-only",
) -> list[str]:
    """Validate package name and ``.PKGINFO`` licenses; return list of violations."""
    violations: list[str] = []
    if is_prohibited_package_name(pkgname):
        violations.append(
            f"Package '{pkgname}' is prohibited under Frico's non-proprietary policy."
        )
    if policy == "foss-only":
        if not licenses:
            violations.append(
                f"Package '{pkgname}' declares no license in .PKGINFO (required by foss-only policy)."
            )
        else:
            for lic in licenses:
                if not is_allowed_foss_license(lic):
                    violations.append(
                        f"Package '{pkgname}' declares non-allowlisted license '{lic}' under foss-only policy."
                    )
    elif policy == "allow-declared":
        if not licenses:
            violations.append(f"Package '{pkgname}' declares no license in .PKGINFO.")
    else:
        violations.append(f"Unsupported license policy: {policy!r}")
    return violations
