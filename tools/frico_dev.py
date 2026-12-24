#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Compact root developer entry points for Frico.

Default build/test/run commands are strictly offline and never write inside
component trees (`board/`, `steamframe/`, `system/`, `vm/`, `xr/`).

Network access occurs ONLY when the user explicitly runs `fetch-inputs` to
stage the fixed shipped manifests' pinned public FOSS inputs into a new private
directory outside the repository.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import shlex
import shutil
import ssl
import stat
import subprocess
import sys
import tarfile
import tempfile
from typing import Any, Callable
import urllib.error
import urllib.parse
import urllib.request


REPO_ROOT = Path(__file__).resolve().parent.parent
VM_MANIFEST_REL = Path("vm/manifests/holo_core_aarch64_preview.json")
SYSTEM_SUBSET_RECIPE_REL = Path("system/recipes/pico4-foss-subset.recipe.json")
STEAMFRAME_SYSTEMD_MANIFEST_REL = Path("steamframe/manifests/steamframe_systemd_257_foss.json")
TARGET_CATALOG_REL = Path("target/src/frico_target/catalog.py")
XR_MONADO_DIAG_REL = Path("xr/tools/real_monado_openxr_diag.py")
XR_SERVICE_DIAG_REL = Path("xr/tools/real_monado_service_diag.py")
XR_DRIVER_SMOKE_REL = Path("xr/driver/frico_xr_driver/smoke.py")
NATIVE_PINS_REL = Path("native/src/frico_native/pins.py")
XR_DRIVER_MANIFEST_REL = Path("xr/driver/manifests/pico4_driver_monado_closure.json")
XR_MONADO_BASALT_DELTA_REL = Path("xr/driver/manifests/pico4_monado_basalt_delta.json")
TURNIP_MANIFEST_REL = Path("graphics/manifests/steamframe_arm64_turnip.json")
LAVAPIPE_MANIFEST_REL = Path("graphics/manifests/holo_core_arm64_lavapipe.json")
AUDIO_ABI_PINS_REL = Path("system/audio/audio_abi_pins.json")
NETWORK_PINS_REL = Path("system/network/network_pins.json")
PICO4_RUNTIME_DELTA_REL = Path("system/base/manifests/pico4_runtime_delta.json")
SYSTEM_BASE_MAIN_REL = Path("system/base/src/frico_system_base/__main__.py")
SYSTEM_BASE_CLI_REL = Path("system/base/src/frico_system_base/cli.py")
GAMESCOPE_DELTA_REL = Path("system/gamescope/manifests/pico4_gamescope_delta.json")
SYSTEM_GAMESCOPE_MAIN_REL = Path("system/gamescope/src/frico_system_gamescope/__main__.py")
SYSTEM_GAMESCOPE_CLI_REL = Path("system/gamescope/src/frico_system_gamescope/cli.py")
AUDIO_MISMATCH_SUBDIR = "diagnostic-fixtures/audio-mismatch-1.4.9"
OPTIONAL_INCLUDES = (
    "xr-driver",
    "xr-runtime",
    "xr-service",
    "turnip",
    "audio",
    "audio-mismatch-fixtures",
    "network",
    "pico4-runtime",
    "gamescope",
)
CLEAN_BASE_PROFILES = ("minimal", "xr-extended", "pico4-runtime")
_EMULATION_ONLY_NAME_TOKENS = (
    "vulkan-swrast",
    "lavapipe",
    "libvulkan_lvp",
    "mock_openxr",
    "frico-mock",
)

ALLOWED_INITIAL_HOSTS = frozenset(
    {
        "holo-packages.steamos.cloud",
        "github.com",
        "deb.debian.org",
    }
)
ALLOWED_REDIRECT_HOSTS = ALLOWED_INITIAL_HOSTS | frozenset(
    {
        "objects.githubusercontent.com",
        "raw.githubusercontent.com",
        "release-assets.githubusercontent.com",
        "cdn-fastly.deb.debian.org",
        "debian.map.fastlydns.net",
    }
)

MAX_SINGLE_FILE_BYTES = 67_108_864  # 64 MiB
MAX_CHECKSUM_FILE_BYTES = 1_048_576  # 1 MiB
MAX_TOTAL_FETCH_BYTES = 402_653_184  # 384 MiB
MAX_REDIRECTS = 5
MAX_OPENXR_HEADERS_BYTES = 4_194_304  # 4 MiB
CHUNK_SIZE = 65_536

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SAFE_SUBDIR_SEG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_SPDX_COMPOUND_SPLIT_RE = re.compile(r"\s+(?:and|or)\s+", re.IGNORECASE)
ALLOWED_FOSS_LICENSES = frozenset(
    {
        "0bsd",
        "afl-2.1",
        "apache-2.0",
        "apache-2.0 with llvm-exception",
        "beerware",
        "bsd-2-clause",
        "bsd-3-clause",
        "bsd-3-clause-clear",
        "bsd-3-clause with pcre2-exception",
        "bsd-4-clause-uc",
        "bsl-1.0",
        "bzip2-1.0.6",
        "cc0-1.0",
        "custom:public_domain",
        "ftl",
        "gfdl-1.3-or-later",
        "gpl",
        "gpl-2.0-only",
        "gpl-2.0-or-later",
        "gpl-2.0-or-later with linux-syscall-note",
        "gpl-3.0-only",
        "gpl-3.0-or-later",
        "gpl-3.0-with-gcc-exception",
        "hpnd",
        "hpnd-doc",
        "hpnd-doc-sell",
        "hpnd-sell-variant",
        "icu",
        "ijg",
        "isc",
        "lgpl",
        "lgpl-2.0-only",
        "lgpl-2.0-or-later",
        "lgpl-2.1-only",
        "lgpl-2.1-or-later",
        "lgpl-3.0-or-later",
        "libpng-2.0",
        "libtiff",
        "licenseref-public-domain",
        "licenseref-publicdomain",
        "licenseref-unicode-3.0",
        "mit",
        "mit-0",
        "mit-open-group",
        "mpl-2.0",
        "naist-2003",
        "ntp",
        "psf-2.0",
        "sgi-b-2.0",
        "sissl",
        "smlnj",
        "unlicense",
        "x11",
        "x11-distribute-modifications-variant",
        "zlib",
    }
)
# Exact reviewed FOSS license mappings (never blanket exceptions).
_NATIVE_REVIEWED_LICENSE_MAP: dict[tuple[str, str], tuple[str, ...]] = {
    (
        "sm8250-pico4-phoenix.dtb",
        "BSD-3-Clause (DTS) / GPL-2.0-only (linked dtsi)",
    ): ("BSD-3-Clause", "GPL-2.0-only"),
}
_TURNIP_REVIEWED_PKGINFO_CUSTOM: dict[tuple[str, str], tuple[str, ...]] = {
    ("deckard-mesa-linux-aarch64", "custom"): ("MIT", "SGI-B-2.0"),
}
_NETWORK_REVIEWED_RAW_LICENSES: dict[tuple[str, str], str] = {
    ("steamos-customizations-deckard", "lgplv2+"): "LGPL-2.1-or-later",
    ("keyutils", "gpl2"): "GPL-2.0-or-later AND LGPL-2.1-or-later",
    ("keyutils", "lgpl2.1"): "GPL-2.0-or-later AND LGPL-2.1-or-later",
    ("krb5", "custom"): "MIT",
    ("libidn2", "gpl2"): "GPL-2.0-or-later AND LGPL-3.0-or-later",
    ("libidn2", "lgpl3"): "GPL-2.0-or-later AND LGPL-3.0-or-later",
    ("libssh2", "bsd"): "BSD-3-Clause",
}
_PICO4_RUNTIME_REVIEWED_PKGINFO: dict[tuple[str, str], str] = {
    ("bzip2", "bsd"): "bzip2-1.0.6",
    ("libmnl", "lgpl2.1"): "LGPL-2.1-or-later",
    ("mpdecimal", "bsd"): "BSD-2-Clause",
    ("sed", "gpl3"): "GPL-3.0-or-later",
    ("sqlite", "licenseref-sqlite"): "LicenseRef-Public-Domain",
    ("tzdata", "licenseref-tz"): "LicenseRef-Public-Domain AND BSD-3-Clause",
    ("v4l-utils", "lgpl"): "GPL-2.0-or-later AND LGPL-2.1-or-later",
}
_GAMESCOPE_REVIEWED_SPDX_EXPRS: dict[tuple[str, str], tuple[str, ...]] = {
    ("svt-av1", "BSD-3-Clause-Clear AND AOM-Patent-1.0"): ("BSD-3-Clause-Clear",),
}
_XORG_XSERVER_VERIFIED_SPDX = (
    "MIT AND BSD-3-Clause AND ISC AND HPND-sell-variant AND MIT-open-group AND SGI-B-2.0 AND X11"
)
_GAMESCOPE_REVIEWED_PKGINFO: dict[tuple[str, str], str] = {
    ("libavif", "licenseref-libavif"): "BSD-2-Clause",
    ("libxext", "licenseref-libxext"): "MIT-open-group AND X11",
    ("libxkbfile", "licenseref-libxkbfile"): "MIT AND X11",
    ("libyuv", "custom"): "BSD-3-Clause",
    ("svt-av1", "bsd"): "BSD-3-Clause-Clear AND AOM-Patent-1.0",
    (
        "svt-av1",
        "custom: alliance for open media patent license 1.0",
    ): "BSD-3-Clause-Clear AND AOM-Patent-1.0",
    ("xkeyboard-config", "licenseref-xkeyboard-config"): "MIT AND X11",
    ("xorg-xkbcomp", "licenseref-xkbcomp"): "MIT AND X11",
    ("xorg-server-common", "licenseref-adobe-display-postscript"): _XORG_XSERVER_VERIFIED_SPDX,
    ("xorg-server-common", "licenseref-dec-3-clause"): _XORG_XSERVER_VERIFIED_SPDX,
    (
        "xorg-server-common",
        "licenseref-hpnd-sell-mit-disclaimer-xserver",
    ): _XORG_XSERVER_VERIFIED_SPDX,
    ("xorg-xwayland", "licenseref-adobe-display-postscript"): _XORG_XSERVER_VERIFIED_SPDX,
    ("xorg-xwayland", "licenseref-dec-3-clause"): _XORG_XSERVER_VERIFIED_SPDX,
    (
        "xorg-xwayland",
        "licenseref-hpnd-sell-mit-disclaimer-xserver",
    ): _XORG_XSERVER_VERIFIED_SPDX,
}
_LIVE_TEST_ENV_VARS_TO_STRIP: tuple[str, ...] = (
    "FRICO_NETWORK_STAGED_DIR",
    "FRICO_NETWORK_WORK_DIR",
    "FRICO_AUDIO_STAGED_DIR",
    "FRICO_XR_STAGED_DIR",
    "FRICO_STAGED_DIR",
    "FRICO_INPUTS_DIR",
    "FRICO_KERNEL_TEST_BUNDLE",
    "FRICO_VIRT_USB_TEST_BUNDLE",
)
_XR_DRIVER_REVIEWED_CUSTOM_RAW: dict[tuple[str, str], str] = {
    ("blas", "custom"): "BSD-3-Clause",
    ("cblas", "custom"): "BSD-3-Clause",
    ("lapack", "custom"): "BSD-3-Clause",
    ("libpng", "custom"): "libpng-2.0",
    ("libglvnd", "custom:bsd-like"): "MIT",
    ("libbsd", "custom"): (
        "BSD-2-Clause AND BSD-3-Clause AND ISC AND MIT AND Beerware AND LicenseRef-Public-Domain"
    ),
    ("libmd", "bsd"): (
        "BSD-2-Clause AND BSD-3-Clause AND ISC AND Beerware AND LicenseRef-Public-Domain"
    ),
}
ALLOWED_PACKAGE_ARCHES = frozenset({"aarch64", "any"})
_FORBIDDEN_LICENSE_TOKENS = (
    "proprietary",
    "eula",
    "commercial",
    "all rights reserved",
    "non-free",
    "nonfree",
    "unfree",
    "valve",
    "steam",
)
_FORBIDDEN_NAME_TOKENS = (
    "deckard-steam",
    "steamvr",
    "steamclient",
    "steamos-recovery",
    "steamos-firmware",
    "linux-firmware",
    "holo-firmware",
    "qcom-firmware",
    "jupiter-",
    "pico-os",
    "pico4-slamd",
    "vendor-blob",
)


class DevToolError(RuntimeError):
    """Operational or policy validation failure in root developer entry points."""


@dataclass(frozen=True)
class PythonTestSuite:
    name: str
    pythonpath_parts: tuple[str, ...]
    test_dir: str
    pattern: str | None = None
    opt_in: bool = False


PYTHON_TEST_SUITES: tuple[PythonTestSuite, ...] = (
    PythonTestSuite("root", ("src",), "tests"),
    PythonTestSuite("board", ("board",), "board/tests"),
    PythonTestSuite("native", ("native/src", "native/tests"), "native/tests"),
    PythonTestSuite("steamframe", ("steamframe/src", "steamframe"), "steamframe/tests"),
    PythonTestSuite("system", ("system/src", "system"), "system/tests"),
    PythonTestSuite("system-base", ("system/base/src",), "system/base/tests"),
    PythonTestSuite("system-gamescope", ("system/gamescope/src",), "system/gamescope/tests"),
    PythonTestSuite("system-audio", ("system/audio",), "system/audio", pattern="test_*.py"),
    PythonTestSuite("system-power", ("system/power",), "system/power", pattern="test_*.py"),
    PythonTestSuite("system-network", ("system/network",), "system/network", pattern="test_*.py"),
    PythonTestSuite("target", ("target/src",), "target/tests"),
    PythonTestSuite("vm", ("vm",), "vm/tests"),
    PythonTestSuite("xr-driver", ("xr/driver",), "xr/driver/tests"),
    PythonTestSuite("xr-session", ("xr/session",), "xr/session/tests"),
    PythonTestSuite("xr-controllers", ("xr/controllers",), "xr/controllers/tests"),
    PythonTestSuite("bringup-init", ("bringup/init",), "bringup/init"),
    PythonTestSuite("bringup-image", ("bringup/image",), "bringup/image", opt_in=True),
    PythonTestSuite("bringup-kernel", ("bringup/kernel",), "bringup/kernel", opt_in=True),
    PythonTestSuite("bringup-firmware", ("bringup/firmware",), "bringup/firmware", opt_in=True),
)


@dataclass(frozen=True)
class PinnedInput:
    filename: str
    url: str
    sha256: str
    expected_size: int | None
    max_bytes: int
    licenses: tuple[str, ...]
    role: str
    source_manifest: str
    subdir: str | None = None

    @property
    def relative_path(self) -> str:
        return f"{self.subdir}/{self.filename}" if self.subdir else self.filename

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "filename": self.filename,
            "relative_path": self.relative_path,
            "url": self.url,
            "sha256": self.sha256,
            "expected_size": self.expected_size,
            "max_bytes": self.max_bytes,
            "licenses": list(self.licenses),
            "role": self.role,
            "source_manifest": self.source_manifest,
        }
        if self.subdir is not None:
            payload["subdir"] = self.subdir
        return payload


def _validate_subdir(subdir: str | None, label: str) -> str | None:
    if subdir is None:
        return None
    if not isinstance(subdir, str) or not subdir or subdir.startswith("/") or subdir.endswith("/"):
        raise DevToolError(f"{label} subdir must be a clean relative path: {subdir!r}")
    parts = subdir.split("/")
    for part in parts:
        if not part or part in (".", "..") or not _SAFE_SUBDIR_SEG_RE.match(part):
            raise DevToolError(f"{label} subdir has unsafe component: {subdir!r}")
    return subdir


def _validate_basename(name: Any, label: str) -> str:
    if not isinstance(name, str) or not name:
        raise DevToolError(f"{label} must be a non-empty filename")
    if (
        "/" in name
        or "\\" in name
        or "\x00" in name
        or name in (".", "..")
        or name.startswith(".")
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in name)
    ):
        raise DevToolError(f"{label} is not a safe basename: {name!r}")
    return name


def _validate_sha256(value: Any, label: str) -> str:
    if not isinstance(value, str) or not _SHA256_RE.match(value):
        raise DevToolError(f"{label} must be a 64-char lowercase hex SHA-256 digest")
    return value


def _validate_foss_metadata(name: str, licenses: tuple[str, ...], label: str) -> None:
    if not licenses:
        raise DevToolError(f"{label} is missing FOSS license metadata")
    lowered_name = name.lower()
    for token in _FORBIDDEN_NAME_TOKENS:
        if token in lowered_name:
            raise DevToolError(f"Refusing non-FOSS/proprietary artifact name in {label}: {name!r}")
    for lic in licenses:
        lowered = lic.strip().lower()
        if not lowered:
            raise DevToolError(f"{label} has an empty license string")
        for token in _FORBIDDEN_LICENSE_TOKENS:
            if token in lowered:
                raise DevToolError(f"Refusing non-FOSS license in {label}: {lic!r}")
        atoms = [part.strip() for part in _SPDX_COMPOUND_SPLIT_RE.split(lowered)]
        if not atoms or any(atom not in ALLOWED_FOSS_LICENSES for atom in atoms):
            raise DevToolError(f"Refusing unrecognized/non-FOSS license in {label}: {lic!r}")


def _validate_url(
    url: Any,
    label: str,
    *,
    allowed_hosts: frozenset[str],
    allowed_schemes: frozenset[str] = frozenset({"https"}),
) -> str:
    if not isinstance(url, str) or not url:
        raise DevToolError(f"{label} must be a non-empty URL")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in url):
        raise DevToolError(f"{label} contains whitespace or control characters")
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() not in allowed_schemes:
        raise DevToolError(f"{label} must use an allowed scheme ({sorted(allowed_schemes)}): {url!r}")
    if parsed.username is not None or parsed.password is not None:
        raise DevToolError(f"{label} must not contain embedded credentials")
    host = (parsed.hostname or "").lower()
    if host not in allowed_hosts:
        raise DevToolError(f"{label} host {host!r} is outside the pinned public FOSS allowlist")
    if not parsed.path or parsed.path == "/":
        raise DevToolError(f"{label} is missing a file path")
    return url


def _resolve_fixed_repo_file(repo_root: Path, rel_path: Path, label: str) -> Path:
    """Resolve a fixed repo-relative file without symlinks or repository escapes."""
    canonical_root = repo_root.resolve(strict=True)
    cur = canonical_root
    for part in rel_path.parts:
        cur = cur / part
        if cur.is_symlink():
            raise DevToolError(f"Refusing symlinked {label} path: {rel_path}")
    try:
        resolved = cur.resolve(strict=True)
    except OSError as exc:
        raise DevToolError(f"Missing shipped {label} {rel_path}: {exc}") from exc
    if not resolved.is_relative_to(canonical_root):
        raise DevToolError(f"Shipped {label} path escaped repository root: {rel_path}")
    if not resolved.is_file():
        raise DevToolError(f"Shipped {label} is not a regular file: {rel_path}")
    return resolved


def _load_fixed_json(repo_root: Path, rel_path: Path) -> dict[str, Any]:
    resolved = _resolve_fixed_repo_file(repo_root, rel_path, "manifest")
    try:
        data = json.loads(resolved.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise DevToolError(f"Failed to parse shipped manifest {rel_path}: {exc}") from exc
    if not isinstance(data, dict):
        raise DevToolError(f"Shipped manifest {rel_path} must be a JSON object")
    return data


def _load_fixed_python_module(repo_root: Path, rel_path: Path, label: str) -> Any:
    """Import a fixed shipped Python module read-only without writing bytecode."""
    resolved = _resolve_fixed_repo_file(repo_root, rel_path, label)

    mod_name = f"_frico_shipped_{hashlib.sha256(str(resolved).encode()).hexdigest()[:12]}"
    spec = importlib.util.spec_from_file_location(mod_name, resolved)
    if spec is None or spec.loader is None:
        raise DevToolError(f"Failed loading shipped {label}: {rel_path}")
    mod = importlib.util.module_from_spec(spec)
    prev_no_bytecode = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    sys.modules[mod_name] = mod
    try:
        spec.loader.exec_module(mod)
    except Exception as exc:
        raise DevToolError(f"Failed executing shipped {label} {rel_path}: {exc}") from exc
    finally:
        sys.modules.pop(mod_name, None)
        sys.dont_write_bytecode = prev_no_bytecode
    return mod


def _normalize_licenses(raw: Any, label: str) -> tuple[str, ...]:
    if isinstance(raw, str):
        return (raw,)
    if isinstance(raw, list) and all(isinstance(item, str) for item in raw):
        return tuple(raw)
    raise DevToolError(f"{label} license must be a string or list of strings")


def _normalize_includes(includes: list[str] | tuple[str, ...] | None) -> tuple[str, ...]:
    if not includes:
        return ()
    ordered: list[str] = []
    seen: set[str] = set()
    for raw in includes:
        name = raw.strip()
        if name not in OPTIONAL_INCLUDES:
            raise DevToolError(
                f"Unknown --include component {raw!r}; allowed: {', '.join(OPTIONAL_INCLUDES)}"
            )
        if name not in seen:
            seen.add(name)
            ordered.append(name)
    return tuple(ordered)


def load_staging_plan(
    *,
    repo_root: Path = REPO_ROOT,
    kernel_profile: str = "phoenix-7.2-15",
    include_xr: bool = True,
    include_system_subset: bool = False,
    include_steamframe: bool = False,
    include_native: bool = False,
    include_network_delta: bool = False,
    include_pico4_runtime_delta: bool = False,
    includes: list[str] | tuple[str, ...] | None = None,
    allowed_hosts: frozenset[str] = ALLOWED_INITIAL_HOSTS,
    allowed_schemes: frozenset[str] = frozenset({"https"}),
) -> list[PinnedInput]:
    """Load and validate the fixed shipped manifest pin list (no network I/O)."""
    norm_includes = _normalize_includes(includes)
    if include_network_delta and include_pico4_runtime_delta:
        raise DevToolError(
            "Do not combine --network-delta and --pico4-runtime-delta; stage each delta into its own "
            "fresh directory or use --steamframe --include pico4-runtime for one combined directory"
        )
    if include_network_delta:
        if include_steamframe or include_native or norm_includes or include_system_subset:
            raise DevToolError(
                "--network-delta stages only the network delta files for pairing with an existing "
                "shared directory; use --steamframe --include network for combined staging"
            )
        if not include_xr:
            raise DevToolError("--network-delta omits VM OpenXR packages; do not combine with --no-xr")
        if kernel_profile != "phoenix-7.2-15":
            raise DevToolError("--network-delta omits kernel files; do not override --kernel-profile")
    if include_pico4_runtime_delta:
        if include_steamframe or include_native or norm_includes or include_system_subset:
            raise DevToolError(
                "--pico4-runtime-delta stages only the 25 pico4-runtime delta files for pairing with "
                "existing shared/network directories; use --steamframe --include pico4-runtime for combined staging"
            )
        if not include_xr:
            raise DevToolError("--pico4-runtime-delta omits VM OpenXR packages; do not combine with --no-xr")
        if kernel_profile != "phoenix-7.2-15":
            raise DevToolError("--pico4-runtime-delta omits kernel files; do not override --kernel-profile")
    if include_steamframe:
        if kernel_profile != "phoenix-7.2-15":
            raise DevToolError(
                "--steamframe requires --kernel-profile phoenix-7.2-15 (Debian kernel is omitted)"
            )
        if not include_xr:
            raise DevToolError("--steamframe includes the OpenXR packages and cannot be combined with --no-xr")
    if include_native:
        if kernel_profile != "phoenix-7.2-15":
            raise DevToolError(
                "--native requires --kernel-profile phoenix-7.2-15 (pins overpressure/linux phoenix/7.2-15)"
            )
        if not include_steamframe:
            if not include_xr:
                raise DevToolError("--native alone omits VM OpenXR packages; do not combine with --no-xr")
            if include_system_subset:
                raise DevToolError(
                    "--native alone excludes Holo/system test subsets; add --steamframe to combine"
                )
    if norm_includes:
        if not include_steamframe:
            raise DevToolError(
                f"--include ({', '.join(norm_includes)}) requires --steamframe "
                "because optional component verifiers reuse the Steam Frame base closure"
            )
        if "audio-mismatch-fixtures" in norm_includes and "audio" not in norm_includes:
            raise DevToolError(
                "--include audio-mismatch-fixtures requires --include audio"
            )

    items_by_key: dict[tuple[str | None, str], PinnedInput] = {}
    flat_filenames: set[str] = set()
    segregated_filenames: set[str] = set()

    def add_item(item: PinnedInput) -> None:
        _validate_subdir(item.subdir, item.filename)
        if item.subdir is None:
            if item.filename in segregated_filenames:
                raise DevToolError(
                    f"Filename collision between flat and segregated staging for {item.filename!r}"
                )
            flat_filenames.add(item.filename)
        else:
            if item.filename in flat_filenames:
                raise DevToolError(
                    f"Filename collision between segregated and flat staging for {item.filename!r}"
                )
            segregated_filenames.add(item.filename)

        key = (item.subdir, item.filename)
        existing = items_by_key.get(key)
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
                items_by_key[key] = item
            return
        items_by_key[key] = item

    def parse_sized_entry(
        obj: dict[str, Any],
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
                raise DevToolError(f"{label}.arch must be in {sorted(ALLOWED_PACKAGE_ARCHES)}: {arch!r}")
        size = obj.get(size_key)
        if not isinstance(size, int) or isinstance(size, bool) or size <= 0 or size > MAX_SINGLE_FILE_BYTES:
            raise DevToolError(
                f"{label}.{size_key} must be a positive integer <= {MAX_SINGLE_FILE_BYTES} bytes"
            )
        licenses = _normalize_licenses(obj.get(license_key), label)
        _validate_foss_metadata(fname, licenses, label)
        url = _validate_url(
            obj.get("url"),
            f"{label}.url",
            allowed_hosts=allowed_hosts,
            allowed_schemes=allowed_schemes,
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

    def add_target_curated_and_checksums() -> None:
        target_mod = _load_fixed_python_module(repo_root, TARGET_CATALOG_REL, "target catalog")
        curated = getattr(target_mod, "CURATED_PACKAGES", None)
        upstream_pin = getattr(target_mod, "UPSTREAM_PIN", None)
        if not isinstance(curated, (tuple, list)) or not curated:
            raise DevToolError("Shipped target catalog CURATED_PACKAGES is missing or empty")
        if not isinstance(upstream_pin, dict):
            raise DevToolError("Shipped target catalog UPSTREAM_PIN is missing or invalid")

        for idx, pkg in enumerate(curated):
            label = f"target.CURATED_PACKAGES[{idx}]"
            fname = _validate_basename(getattr(pkg, "filename", None), f"{label}.filename")
            sha = _validate_sha256(getattr(pkg, "sha256", None), f"{label}.sha256")
            arch = getattr(pkg, "arch", None)
            if not isinstance(arch, str) or arch not in ALLOWED_PACKAGE_ARCHES:
                raise DevToolError(f"{label}.arch must be in {sorted(ALLOWED_PACKAGE_ARCHES)}: {arch!r}")
            licenses = _normalize_licenses(getattr(pkg, "upstream_license", None), label)
            _validate_foss_metadata(fname, licenses, label)
            url = _validate_url(
                getattr(pkg, "origin_url", None),
                f"{label}.origin_url",
                allowed_hosts=allowed_hosts,
                allowed_schemes=allowed_schemes,
            )
            add_item(
                PinnedInput(
                    filename=fname,
                    url=url,
                    sha256=sha,
                    expected_size=None,
                    max_bytes=MAX_SINGLE_FILE_BYTES,
                    licenses=licenses,
                    role="target-pico4",
                    source_manifest=str(TARGET_CATALOG_REL),
                )
            )

        sums_url = _validate_url(
            upstream_pin.get("sha256sums_url"),
            "target.UPSTREAM_PIN.sha256sums_url",
            allowed_hosts=allowed_hosts,
            allowed_schemes=allowed_schemes,
        )
        sums_sha = _validate_sha256(
            upstream_pin.get("sha256sums_sha256"),
            "target.UPSTREAM_PIN.sha256sums_sha256",
        )
        sums_tail = urllib.parse.urlsplit(sums_url).path.rsplit("/", 1)[-1]
        if sums_tail != "SHA256SUMS":
            raise DevToolError(
                f"target.UPSTREAM_PIN.sha256sums_url must end with '/SHA256SUMS': {sums_url!r}"
            )
        add_item(
            PinnedInput(
                filename="SHA256SUMS",
                url=sums_url,
                sha256=sums_sha,
                expected_size=None,
                max_bytes=MAX_CHECKSUM_FILE_BYTES,
                licenses=("Unlicense",),
                role="target-checksums",
                source_manifest=str(TARGET_CATALOG_REL),
            )
        )

    def add_native_kernel_release(only_canonical_names: set[str] | None = None) -> None:
        # Import pins.py directly without importing unfinished native/__init__.py.
        native_mod = _load_fixed_python_module(repo_root, NATIVE_PINS_REL, "native pins")
        kfiles = getattr(native_mod, "KERNEL_RELEASE_FILES", None)
        if not isinstance(kfiles, (tuple, list)) or len(kfiles) != 4:
            raise DevToolError("Shipped native pins KERNEL_RELEASE_FILES must define 4 kernel release files")
        matched: set[str] = set()
        for idx, kpin in enumerate(kfiles):
            label = f"native.KERNEL_RELEASE_FILES[{idx}]"
            canonical = _validate_basename(getattr(kpin, "canonical_name", None), f"{label}.canonical_name")
            if only_canonical_names is not None and canonical not in only_canonical_names:
                continue
            matched.add(canonical)
            accepted = getattr(kpin, "accepted_input_names", ())
            if not isinstance(accepted, (tuple, list)) or canonical not in accepted:
                raise DevToolError(f"{label}.accepted_input_names must include canonical_name {canonical!r}")
            # Use recognized phoenix-7.2-15-Image.gz alias when accepted so VM and native share one file.
            if "phoenix-7.2-15-Image.gz" in accepted:
                fname = "phoenix-7.2-15-Image.gz"
            else:
                fname = canonical
            fname = _validate_basename(fname, f"{label}.filename")
            sha = _validate_sha256(getattr(kpin, "sha256", None), f"{label}.sha256")
            exp_size = getattr(kpin, "expected_size", None)
            max_b = getattr(kpin, "max_bytes", None)
            if not isinstance(exp_size, int) or isinstance(exp_size, bool) or exp_size <= 0 or exp_size > MAX_SINGLE_FILE_BYTES:
                raise DevToolError(
                    f"{label}.expected_size must be a positive integer <= {MAX_SINGLE_FILE_BYTES} bytes"
                )
            if not isinstance(max_b, int) or isinstance(max_b, bool) or max_b < exp_size or max_b > MAX_SINGLE_FILE_BYTES:
                raise DevToolError(f"{label}.max_bytes is invalid: {max_b!r}")
            raw_lic = getattr(kpin, "upstream_license", None)
            if not isinstance(raw_lic, str) or not raw_lic.strip():
                raise DevToolError(f"{label}.upstream_license must be a non-empty string")
            mapped_lic = _NATIVE_REVIEWED_LICENSE_MAP.get((canonical, raw_lic))
            licenses = mapped_lic if mapped_lic is not None else (raw_lic,)
            _validate_foss_metadata(fname, licenses, label)
            url = _validate_url(
                getattr(kpin, "url", None),
                f"{label}.url",
                allowed_hosts=allowed_hosts,
                allowed_schemes=allowed_schemes,
            )
            add_item(
                PinnedInput(
                    filename=fname,
                    url=url,
                    sha256=sha,
                    expected_size=exp_size,
                    max_bytes=exp_size,
                    licenses=licenses,
                    role="native-kernel",
                    source_manifest=str(NATIVE_PINS_REL),
                )
            )
        if only_canonical_names is not None and matched != only_canonical_names:
            missing_k = sorted(only_canonical_names - matched)
            raise DevToolError(f"Reused native kernel file(s) missing from {NATIVE_PINS_REL}: {missing_k}")

    include_vm_layer = (
        not include_native and not include_network_delta and not include_pico4_runtime_delta
    ) or include_steamframe
    if include_vm_layer:
        vm_data = _load_fixed_json(repo_root, VM_MANIFEST_REL)
        scope = vm_data.get("scope_boundaries")
        if not isinstance(scope, dict) or scope.get("proprietary_or_eula_artifacts") is not False:
            raise DevToolError("VM manifest must explicitly declare proprietary_or_eula_artifacts=false")

        if kernel_profile == "default":
            kernel_obj = vm_data.get("kernel")
        else:
            alt_kernels = vm_data.get("alternate_kernels")
            if not isinstance(alt_kernels, dict) or kernel_profile not in alt_kernels:
                available = ["default"] + (sorted(alt_kernels.keys()) if isinstance(alt_kernels, dict) else [])
                raise DevToolError(
                    f"Unknown kernel profile {kernel_profile!r}; shipped profiles: {', '.join(available)}"
                )
            kernel_obj = alt_kernels[kernel_profile]

        if not isinstance(kernel_obj, dict):
            raise DevToolError(f"Invalid kernel specification for profile {kernel_profile!r}")

        add_item(
            parse_sized_entry(
                kernel_obj,
                role=f"kernel:{kernel_profile}",
                label=f"kernel[{kernel_profile}]",
                source_manifest=str(VM_MANIFEST_REL),
            )
        )

        base_pkgs = vm_data.get("packages")
        if not isinstance(base_pkgs, list) or not base_pkgs:
            raise DevToolError("VM manifest packages list is missing or empty")
        for idx, pkg in enumerate(base_pkgs):
            if not isinstance(pkg, dict):
                raise DevToolError(f"VM manifest packages[{idx}] must be an object")
            add_item(
                parse_sized_entry(
                    pkg,
                    role="vm-base",
                    label=f"packages[{idx}]",
                    source_manifest=str(VM_MANIFEST_REL),
                    require_arch=True,
                )
            )

        if include_xr:
            xr_profile = vm_data.get("xr_profile")
            if not isinstance(xr_profile, dict) or not isinstance(xr_profile.get("packages"), list):
                raise DevToolError("VM manifest xr_profile.packages is missing")
            for idx, pkg in enumerate(xr_profile["packages"]):
                if not isinstance(pkg, dict):
                    raise DevToolError(f"VM manifest xr_profile.packages[{idx}] must be an object")
                add_item(
                    parse_sized_entry(
                        pkg,
                        role="vm-xr",
                        label=f"xr_profile.packages[{idx}]",
                        source_manifest=str(VM_MANIFEST_REL),
                        require_arch=True,
                    )
                )

        if include_steamframe:
            ext4_profile = vm_data.get("ext4_profile")
            if isinstance(ext4_profile, dict) and isinstance(ext4_profile.get("packages"), list):
                for idx, pkg in enumerate(ext4_profile["packages"]):
                    if not isinstance(pkg, dict):
                        raise DevToolError(f"VM manifest ext4_profile.packages[{idx}] must be an object")
                    add_item(
                        parse_sized_entry(
                            pkg,
                            role="vm-ext4",
                            label=f"ext4_profile.packages[{idx}]",
                            source_manifest=str(VM_MANIFEST_REL),
                            require_arch=True,
                        )
                    )

            # Steam Frame systemd 257 FOSS dependency closure (intentionally omits Debian kernel).
            sf_data = _load_fixed_json(repo_root, STEAMFRAME_SYSTEMD_MANIFEST_REL)
            sf_scope = sf_data.get("scope_boundaries")
            if (
                not isinstance(sf_scope, dict)
                or sf_scope.get("proprietary_or_eula_artifacts") is not False
                or sf_scope.get("steam_client_included") is not False
                or sf_scope.get("firmware_or_keys_included") is not False
            ):
                raise DevToolError(
                    "Steam Frame systemd manifest must declare proprietary_or_eula_artifacts=false, "
                    "steam_client_included=false, and firmware_or_keys_included=false"
                )
            sf_pkgs = sf_data.get("packages")
            if not isinstance(sf_pkgs, list) or not sf_pkgs:
                raise DevToolError("Steam Frame systemd manifest packages list is missing or empty")
            for idx, pkg in enumerate(sf_pkgs):
                if not isinstance(pkg, dict):
                    raise DevToolError(f"Steam Frame systemd packages[{idx}] must be an object")
                add_item(
                    parse_sized_entry(
                        pkg,
                        role="steamframe-systemd",
                        label=f"steamframe.packages[{idx}]",
                        source_manifest=str(STEAMFRAME_SYSTEMD_MANIFEST_REL),
                        require_arch=True,
                    )
                )

            # Pinned curated PICO 4 adaptation packages + SHA256SUMS directly from target/ catalog.
            add_target_curated_and_checksums()

            # Minimal real Monado client-ABI Vulkan loader dependency directly from xr/ diag module.
            xr_diag_mod = _load_fixed_python_module(repo_root, XR_MONADO_DIAG_REL, "xr monado diagnostic")
            vk_pin = getattr(xr_diag_mod, "VULKAN_ICD_LOADER_DELTA_PIN", None)
            if not isinstance(vk_pin, dict):
                raise DevToolError(
                    "Shipped xr monado diagnostic VULKAN_ICD_LOADER_DELTA_PIN is missing or invalid"
                )
            add_item(
                parse_sized_entry(
                    vk_pin,
                    role="xr-monado-delta",
                    label="xr.VULKAN_ICD_LOADER_DELTA_PIN",
                    source_manifest=str(XR_MONADO_DIAG_REL),
                    require_arch=True,
                )
            )

    if include_native:
        add_native_kernel_release()
        add_target_curated_and_checksums()

    def add_xr_closure_manifest(
        rel_path: Path,
        *,
        role: str,
        label_prefix: str,
        required_false_scope_keys: tuple[str, ...],
        only_filenames: set[str] | None = None,
    ) -> None:
        drv_data = _load_fixed_json(repo_root, rel_path)
        drv_scope = drv_data.get("scope_boundaries")
        if not isinstance(drv_scope, dict) or any(
            drv_scope.get(k) is not False for k in required_false_scope_keys
        ):
            raise DevToolError(
                f"{rel_path} must declare {', '.join(f'{k}=false' for k in required_false_scope_keys)}"
            )
        drv_pkgs = drv_data.get("packages")
        if not isinstance(drv_pkgs, list) or not drv_pkgs:
            raise DevToolError(f"{rel_path} packages list is missing or empty")
        matched: set[str] = set()
        for idx, pkg in enumerate(drv_pkgs):
            if not isinstance(pkg, dict):
                raise DevToolError(f"{label_prefix}.packages[{idx}] must be an object")
            label = f"{label_prefix}.packages[{idx}]"
            pkg_name = str(pkg.get("name", "")).strip()
            fname = _validate_basename(pkg.get("filename"), f"{label}.filename")
            if only_filenames is not None and fname not in only_filenames:
                continue
            matched.add(fname)
            sha = _validate_sha256(pkg.get("sha256"), f"{label}.sha256")
            arch = pkg.get("arch")
            if not isinstance(arch, str) or arch not in ALLOWED_PACKAGE_ARCHES:
                raise DevToolError(f"{label}.arch must be in {sorted(ALLOWED_PACKAGE_ARCHES)}: {arch!r}")
            size = pkg.get("size")
            if not isinstance(size, int) or isinstance(size, bool) or size <= 0 or size > MAX_SINGLE_FILE_BYTES:
                raise DevToolError(
                    f"{label}.size must be a positive integer <= {MAX_SINGLE_FILE_BYTES} bytes"
                )
            repo = str(pkg.get("repo", ""))
            lock_match = pkg.get("overpressure_lock_match")
            if repo != "overpressure-packages-2026.12.6" and lock_match is not True:
                raise DevToolError(f"{label} ({fname}) must match overpressure packages.lock")
            if repo == "overpressure-packages-2026.12.6" and (None, fname) not in items_by_key:
                raise DevToolError(
                    f"{label} ({fname}) from overpressure release must already be pinned by target/"
                )

            vspdx = pkg.get("verified_spdx_license")
            if not isinstance(vspdx, str) or not vspdx.strip():
                raise DevToolError(f"{label} is missing verified_spdx_license")
            _validate_foss_metadata(fname, (vspdx,), f"{label}.verified_spdx_license")

            raw_lics = _normalize_licenses(pkg.get("license"), f"{label}.license")
            for raw_entry in raw_lics:
                low_raw = raw_entry.strip().lower()
                if not low_raw:
                    raise DevToolError(f"{label}.license contains an empty entry")
                for token in _FORBIDDEN_LICENSE_TOKENS:
                    if token in low_raw:
                        raise DevToolError(f"Refusing non-FOSS raw license in {label}: {raw_entry!r}")
                expected_spdx = _XR_DRIVER_REVIEWED_CUSTOM_RAW.get((pkg_name, low_raw))
                if expected_spdx is not None:
                    if vspdx.strip() != expected_spdx:
                        raise DevToolError(
                            f"Unreviewed/modified verified_spdx_license for {pkg_name!r}: "
                            f"got {vspdx!r}, expected {expected_spdx!r}"
                        )
                else:
                    _validate_foss_metadata(fname, (raw_entry,), f"{label}.license")

            url = _validate_url(
                pkg.get("url"),
                f"{label}.url",
                allowed_hosts=allowed_hosts,
                allowed_schemes=allowed_schemes,
            )
            add_item(
                PinnedInput(
                    filename=fname,
                    url=url,
                    sha256=sha,
                    expected_size=size,
                    max_bytes=size,
                    licenses=(vspdx.strip(),),
                    role=role,
                    source_manifest=str(rel_path),
                )
            )
        if only_filenames is not None and matched != only_filenames:
            missing_f = sorted(only_filenames - matched)
            raise DevToolError(f"Reused package(s) missing from {rel_path}: {missing_f}")

    want_xr_runtime = "xr-runtime" in norm_includes or "xr-service" in norm_includes
    want_xr_driver = "xr-driver" in norm_includes or want_xr_runtime

    if want_xr_driver:
        add_xr_closure_manifest(
            XR_DRIVER_MANIFEST_REL,
            role="xr-driver",
            label_prefix="xr_driver",
            required_false_scope_keys=(
                "proprietary_or_eula_artifacts",
                "steamvr_included",
                "firmware_or_keys_included",
            ),
        )

    if want_xr_runtime:
        add_xr_closure_manifest(
            XR_MONADO_BASALT_DELTA_REL,
            role="xr-runtime",
            label_prefix="xr_runtime",
            required_false_scope_keys=(
                "proprietary_or_eula_artifacts",
                "firmware_or_keys_included",
                "monado_service_launched",
                "basalt_tracking_api_called",
            ),
        )

    if "xr-service" in norm_includes:
        canonical_root = repo_root.resolve(strict=True)
        # Pre-verify every fixed repo file consumed by resolve_service_closure_pins
        # stays strictly inside the repository without symlinks.
        _resolve_fixed_repo_file(repo_root, XR_SERVICE_DIAG_REL, "xr service diagnostic")
        _resolve_fixed_repo_file(repo_root, XR_MONADO_DIAG_REL, "xr monado diagnostic")
        _resolve_fixed_repo_file(repo_root, XR_DRIVER_MANIFEST_REL, "manifest")
        _resolve_fixed_repo_file(repo_root, XR_MONADO_BASALT_DELTA_REL, "manifest")
        lava_data = _load_fixed_json(repo_root, LAVAPIPE_MANIFEST_REL)
        if lava_data.get("license") != "MIT" or not isinstance(lava_data.get("packages"), list) or not lava_data["packages"]:
            raise DevToolError(
                f"{LAVAPIPE_MANIFEST_REL} must declare MIT license and a non-empty packages list"
            )
        if os.path.lexists(canonical_root / XR_DRIVER_SMOKE_REL):
            _resolve_fixed_repo_file(repo_root, XR_DRIVER_SMOKE_REL, "xr driver smoke")

        prev_sys_path = list(sys.path)
        prev_no_bytecode = sys.dont_write_bytecode
        isolated_mod_names = ("real_monado_openxr_diag", "frico_xr_driver", "frico_xr_driver.smoke")
        saved_mods = {name: sys.modules.pop(name) for name in isolated_mod_names if name in sys.modules}
        sys.dont_write_bytecode = True
        try:
            svc_mod = _load_fixed_python_module(repo_root, XR_SERVICE_DIAG_REL, "xr service diagnostic")
            resolver = getattr(svc_mod, "resolve_service_closure_pins", None)
            if not callable(resolver):
                raise DevToolError(
                    "Shipped xr service diagnostic resolve_service_closure_pins is missing or not callable"
                )
            try:
                svc_closure = resolver(canonical_root)
            except Exception as exc:
                raise DevToolError(f"Failed resolving xr-service closure pins: {exc}") from exc
        finally:
            sys.path[:] = prev_sys_path
            sys.dont_write_bytecode = prev_no_bytecode
            for name in isolated_mod_names:
                sys.modules.pop(name, None)
            sys.modules.update(saved_mods)

        if not isinstance(svc_closure, dict):
            raise DevToolError("xr-service resolve_service_closure_pins must return an object")
        svc_pkgs = svc_closure.get("packages")
        if not isinstance(svc_pkgs, list) or not svc_pkgs:
            raise DevToolError("xr-service closure packages list is missing or empty")
        declared_count = svc_closure.get("unique_package_count")
        if declared_count is not None and declared_count != len(svc_pkgs):
            raise DevToolError(
                f"xr-service unique_package_count ({declared_count!r}) != len(packages) ({len(svc_pkgs)})"
            )

        seen_svc_names: set[str] = set()
        for idx, pkg in enumerate(svc_pkgs):
            if not isinstance(pkg, dict):
                raise DevToolError(f"xr_service.packages[{idx}] must be an object")
            label = f"xr_service.packages[{idx}]"
            pkg_name = str(pkg.get("name", "")).strip()
            if not pkg_name:
                raise DevToolError(f"{label}.name must be a non-empty package name")
            if pkg_name in seen_svc_names:
                raise DevToolError(f"Duplicate package name in xr-service closure: {pkg_name!r}")
            seen_svc_names.add(pkg_name)
            fname = _validate_basename(pkg.get("filename"), f"{label}.filename")
            sha = _validate_sha256(pkg.get("sha256"), f"{label}.sha256")
            arch = pkg.get("arch")
            if not isinstance(arch, str) or arch not in ALLOWED_PACKAGE_ARCHES:
                raise DevToolError(f"{label}.arch must be in {sorted(ALLOWED_PACKAGE_ARCHES)}: {arch!r}")
            size = pkg.get("size")
            if not isinstance(size, int) or isinstance(size, bool) or size <= 0 or size > MAX_SINGLE_FILE_BYTES:
                raise DevToolError(
                    f"{label}.size must be a positive integer <= {MAX_SINGLE_FILE_BYTES} bytes"
                )
            raw_lics = _normalize_licenses(pkg.get("license"), f"{label}.license")
            validated_lics: list[str] = []
            already_staged = (None, fname) in items_by_key
            for raw_entry in raw_lics:
                low_raw = raw_entry.strip().lower()
                if not low_raw:
                    raise DevToolError(f"{label}.license contains an empty entry")
                for token in _FORBIDDEN_LICENSE_TOKENS:
                    if token in low_raw:
                        raise DevToolError(f"Refusing non-FOSS license in {label}: {raw_entry!r}")
                reviewed = _XR_DRIVER_REVIEWED_CUSTOM_RAW.get((pkg_name, low_raw)) if already_staged else None
                if reviewed is not None:
                    _validate_foss_metadata(fname, (reviewed,), f"{label}.license")
                    validated_lics.append(reviewed)
                else:
                    _validate_foss_metadata(fname, (raw_entry,), f"{label}.license")
                    validated_lics.append(raw_entry.strip())
            url = _validate_url(
                pkg.get("url"),
                f"{label}.url",
                allowed_hosts=allowed_hosts,
                allowed_schemes=allowed_schemes,
            )
            add_item(
                PinnedInput(
                    filename=fname,
                    url=url,
                    sha256=sha,
                    expected_size=size,
                    max_bytes=size,
                    licenses=tuple(validated_lics),
                    role="xr-service",
                    source_manifest=str(XR_SERVICE_DIAG_REL),
                )
            )

    if "turnip" in norm_includes:
        turnip_data = _load_fixed_json(repo_root, TURNIP_MANIFEST_REL)
        turnip_scope = turnip_data.get("scope_boundaries")
        required_false_turnip = (
            "proprietary_or_eula_artifacts",
            "firmware_or_keys_included",
            "simulated_gpu_devices",
            "kgsl_used",
        )
        if not isinstance(turnip_scope, dict) or any(
            turnip_scope.get(k) is not False for k in required_false_turnip
        ):
            raise DevToolError(
                f"{TURNIP_MANIFEST_REL} must declare "
                + ", ".join(f"{k}=false" for k in required_false_turnip)
            )
        turnip_sources = turnip_data.get("primary_sources")
        if isinstance(turnip_sources, dict):
            rel_sums = turnip_sources.get("overpressure_release_2026_12_6_sha256sums")
            if isinstance(rel_sums, dict) and (None, "SHA256SUMS") in items_by_key:
                rel_sha = _validate_sha256(
                    rel_sums.get("sha256"),
                    "turnip.primary_sources.overpressure_release_2026_12_6_sha256sums.sha256",
                )
                if rel_sha != items_by_key[(None, "SHA256SUMS")].sha256:
                    raise DevToolError(
                        "Conflicting SHA256SUMS pin between turnip manifest and target catalog"
                    )
        turnip_pkgs = turnip_data.get("packages")
        if not isinstance(turnip_pkgs, list) or not turnip_pkgs:
            raise DevToolError(f"{TURNIP_MANIFEST_REL} packages list is missing or empty")
        for idx, pkg in enumerate(turnip_pkgs):
            if not isinstance(pkg, dict):
                raise DevToolError(f"turnip.packages[{idx}] must be an object")
            label = f"turnip.packages[{idx}]"
            pkg_name = str(pkg.get("name", "")).strip()
            repo = str(pkg.get("repo", "")).strip()
            lock_ok = pkg.get("overpressure_lock_match") is True
            release_ok = (
                pkg_name == "overpressure-libdisplay-info"
                and repo == "overpressure-2026.12.6"
                and pkg.get("overpressure_release_sha256sums_match") is True
            )
            if not (lock_ok or release_ok):
                raise DevToolError(
                    f"{label} ({pkg_name!r}) must match overpressure packages.lock or "
                    "approved overpressure-libdisplay-info release SHA256SUMS pin"
                )
            entry = parse_sized_entry(
                pkg,
                role="turnip",
                label=label,
                source_manifest=str(TURNIP_MANIFEST_REL),
                require_arch=True,
            )
            if "pkginfo_license" in pkg:
                raw_pkginfo = _normalize_licenses(pkg.get("pkginfo_license"), f"{label}.pkginfo_license")
                for raw_entry in raw_pkginfo:
                    low_raw = raw_entry.strip().lower()
                    if not low_raw:
                        raise DevToolError(f"{label}.pkginfo_license contains an empty entry")
                    for token in _FORBIDDEN_LICENSE_TOKENS:
                        if token in low_raw:
                            raise DevToolError(
                                f"Refusing non-FOSS pkginfo_license in {label}: {raw_entry!r}"
                            )
                    reviewed_lics = _TURNIP_REVIEWED_PKGINFO_CUSTOM.get((pkg_name, low_raw))
                    if reviewed_lics is not None:
                        lic_file = pkg.get("license_file")
                        if not isinstance(lic_file, str) or not lic_file.strip():
                            raise DevToolError(
                                f"{label} is missing license_file for reviewed custom pkginfo_license"
                            )
                        if entry.licenses != reviewed_lics:
                            raise DevToolError(
                                f"Unreviewed/modified license for {pkg_name!r}: "
                                f"got {entry.licenses!r}, expected {reviewed_lics!r}"
                            )
                    else:
                        _validate_foss_metadata(entry.filename, (raw_entry,), f"{label}.pkginfo_license")
            add_item(entry)

    if "audio" in norm_includes:
        audio_data = _load_fixed_json(repo_root, AUDIO_ABI_PINS_REL)
        audio_pkgs = audio_data.get("audio_packages")
        if not isinstance(audio_pkgs, list) or not audio_pkgs:
            raise DevToolError("system/audio manifest audio_packages list is missing or empty")
        for idx, pkg in enumerate(audio_pkgs):
            if not isinstance(pkg, dict):
                raise DevToolError(f"system/audio audio_packages[{idx}] must be an object")
            label = f"audio.audio_packages[{idx}]"
            if pkg.get("overpressure_lock_match") is not True:
                raise DevToolError(f"{label} must declare overpressure_lock_match=true")
            add_item(
                parse_sized_entry(
                    pkg,
                    role="audio-abi",
                    label=label,
                    source_manifest=str(AUDIO_ABI_PINS_REL),
                    require_arch=True,
                    size_key="size_bytes",
                    license_key="licenses",
                )
            )

        if "audio-mismatch-fixtures" in norm_includes:
            mm_pkgs = audio_data.get("mismatch_fixture_packages")
            if not isinstance(mm_pkgs, list) or not mm_pkgs:
                raise DevToolError("system/audio manifest mismatch_fixture_packages list is missing or empty")
            for idx, pkg in enumerate(mm_pkgs):
                if not isinstance(pkg, dict):
                    raise DevToolError(f"system/audio mismatch_fixture_packages[{idx}] must be an object")
                label = f"audio.mismatch_fixture_packages[{idx}]"
                purpose = pkg.get("purpose")
                if not isinstance(purpose, str) or not purpose.strip():
                    raise DevToolError(f"{label} is missing diagnostic purpose description")
                add_item(
                    parse_sized_entry(
                        pkg,
                        role="audio-mismatch-fixture",
                        label=label,
                        source_manifest=str(AUDIO_ABI_PINS_REL),
                        require_arch=True,
                        size_key="size_bytes",
                        license_key="licenses",
                        subdir=AUDIO_MISMATCH_SUBDIR,
                    )
                )

    if include_network_delta or "network" in norm_includes:
        net_data = _load_fixed_json(repo_root, NETWORK_PINS_REL)
        net_scope = net_data.get("scope_boundaries")
        required_false_net = (
            "proprietary_or_eula_artifacts",
            "firmware_or_keys_included",
            "networkmanager_daemon_launched",
            "iwd_or_bluez_daemon_launched",
        )
        if not isinstance(net_scope, dict) or any(
            net_scope.get(k) is not False for k in required_false_net
        ):
            raise DevToolError(
                f"{NETWORK_PINS_REL} must declare "
                + ", ".join(f"{k}=false" for k in required_false_net)
            )
        net_pkgs = net_data.get("network_packages")
        if not isinstance(net_pkgs, list) or not net_pkgs:
            raise DevToolError(f"{NETWORK_PINS_REL} network_packages list is missing or empty")

        delta_filenames: set[str] = set()
        for idx, pkg in enumerate(net_pkgs):
            if not isinstance(pkg, dict):
                raise DevToolError(f"network.network_packages[{idx}] must be an object")
            label = f"network.network_packages[{idx}]"
            pkg_name = str(pkg.get("pkgname", "")).strip()
            if not pkg_name:
                raise DevToolError(f"{label}.pkgname must be a non-empty string")
            fname = _validate_basename(pkg.get("filename"), f"{label}.filename")
            if fname in delta_filenames:
                raise DevToolError(f"Duplicate filename in {NETWORK_PINS_REL}: {fname!r}")
            delta_filenames.add(fname)
            sha = _validate_sha256(pkg.get("sha256"), f"{label}.sha256")
            arch = pkg.get("arch")
            if not isinstance(arch, str) or arch not in ALLOWED_PACKAGE_ARCHES:
                raise DevToolError(f"{label}.arch must be in {sorted(ALLOWED_PACKAGE_ARCHES)}: {arch!r}")
            size = pkg.get("size_bytes")
            if not isinstance(size, int) or isinstance(size, bool) or size <= 0 or size > MAX_SINGLE_FILE_BYTES:
                raise DevToolError(
                    f"{label}.size_bytes must be a positive integer <= {MAX_SINGLE_FILE_BYTES} bytes"
                )
            if pkg.get("overpressure_lock_match") is not True:
                raise DevToolError(f"{label} ({fname}) must declare overpressure_lock_match=true")

            vspdx = pkg.get("verified_spdx_license")
            if not isinstance(vspdx, str) or not vspdx.strip():
                raise DevToolError(f"{label} is missing verified_spdx_license")
            _validate_foss_metadata(fname, (vspdx,), f"{label}.verified_spdx_license")

            raw_lics = _normalize_licenses(pkg.get("licenses"), f"{label}.licenses")
            for raw_entry in raw_lics:
                low_raw = raw_entry.strip().lower()
                if not low_raw:
                    raise DevToolError(f"{label}.licenses contains an empty entry")
                for token in _FORBIDDEN_LICENSE_TOKENS:
                    if token in low_raw:
                        raise DevToolError(f"Refusing non-FOSS raw license in {label}: {raw_entry!r}")
                expected_spdx = _NETWORK_REVIEWED_RAW_LICENSES.get((pkg_name, low_raw))
                if expected_spdx is not None:
                    if (pkg_name, low_raw) == ("krb5", "custom"):
                        note = pkg.get("license_note")
                        if not isinstance(note, str) or not note.strip():
                            raise DevToolError(f"{label} is missing license_note for reviewed krb5 custom license")
                    if vspdx.strip() != expected_spdx:
                        raise DevToolError(
                            f"Unreviewed/modified verified_spdx_license for {pkg_name!r}: "
                            f"got {vspdx!r}, expected {expected_spdx!r}"
                        )
                else:
                    _validate_foss_metadata(fname, (raw_entry,), f"{label}.licenses")

            url = _validate_url(
                pkg.get("url"),
                f"{label}.url",
                allowed_hosts=allowed_hosts,
                allowed_schemes=allowed_schemes,
            )
            add_item(
                PinnedInput(
                    filename=fname,
                    url=url,
                    sha256=sha,
                    expected_size=size,
                    max_bytes=size,
                    licenses=(vspdx.strip(),),
                    role="network-delta",
                    source_manifest=str(NETWORK_PINS_REL),
                )
            )

        lock_obj = net_data.get("packages_lock")
        if not isinstance(lock_obj, dict):
            raise DevToolError(f"{NETWORK_PINS_REL} is missing packages_lock")
        lock_fname = _validate_basename(lock_obj.get("filename"), "network.packages_lock.filename")
        if lock_fname != "packages.lock":
            raise DevToolError(f"network.packages_lock.filename must be 'packages.lock': {lock_fname!r}")
        lock_sha = _validate_sha256(lock_obj.get("sha256"), "network.packages_lock.sha256")
        lock_size = lock_obj.get("size_bytes")
        if not isinstance(lock_size, int) or isinstance(lock_size, bool) or lock_size <= 0 or lock_size > MAX_CHECKSUM_FILE_BYTES:
            raise DevToolError(
                f"network.packages_lock.size_bytes must be a positive integer <= {MAX_CHECKSUM_FILE_BYTES} bytes"
            )
        lock_lics = _normalize_licenses(lock_obj.get("licenses"), "network.packages_lock.licenses")
        _validate_foss_metadata(lock_fname, lock_lics, "network.packages_lock")
        lock_url_raw = lock_obj.get("github_raw_url") or lock_obj.get("url")
        lock_url = _validate_url(
            lock_url_raw,
            "network.packages_lock.url",
            allowed_hosts=allowed_hosts,
            allowed_schemes=allowed_schemes,
        )
        add_item(
            PinnedInput(
                filename=lock_fname,
                url=lock_url,
                sha256=lock_sha,
                expected_size=lock_size,
                max_bytes=lock_size,
                licenses=lock_lics,
                role="network-lock",
                source_manifest=str(NETWORK_PINS_REL),
            )
        )

        # Combined `--steamframe --include network` resolves only the declared reused sibling pins
        # (deduplicating automatically when --native / xr-driver / xr-runtime / xr-service are also enabled).
        reused = net_data.get("reused_sources")
        if not isinstance(reused, dict):
            raise DevToolError(f"{NETWORK_PINS_REL} is missing reused_sources")
        expected_reused_paths = {
            "steamframe_systemd_manifest": str(STEAMFRAME_SYSTEMD_MANIFEST_REL),
            "xr_driver_closure_manifest": str(XR_DRIVER_MANIFEST_REL),
            "xr_monado_basalt_delta_manifest": str(XR_MONADO_BASALT_DELTA_REL),
            "target_catalog": str(TARGET_CATALOG_REL),
            "native_kernel_pins": str(NATIVE_PINS_REL),
        }
        unknown_reused = sorted(set(reused) - set(expected_reused_paths))
        if unknown_reused:
            raise DevToolError(f"Unsupported reused_sources key(s) in {NETWORK_PINS_REL}: {unknown_reused}")

        for src_key, expected_rel in expected_reused_paths.items():
            spec = reused.get(src_key)
            if spec is None:
                continue
            if not isinstance(spec, dict) or spec.get("path") != expected_rel:
                raise DevToolError(
                    f"{NETWORK_PINS_REL} reused_sources.{src_key}.path must equal {expected_rel!r}"
                )
            names_key = "files" if src_key == "native_kernel_pins" else "packages"
            names_raw = spec.get(names_key)
            if not isinstance(names_raw, list) or not all(isinstance(n, str) and n for n in names_raw):
                raise DevToolError(f"{NETWORK_PINS_REL} reused_sources.{src_key}.{names_key} is invalid")
            overlap = sorted(set(names_raw) & delta_filenames)
            if overlap:
                raise DevToolError(
                    f"Duplicate pin(s) between network_packages and reused_sources.{src_key}: {overlap}"
                )

            if "network" not in norm_includes:
                continue
            if src_key in ("steamframe_systemd_manifest", "target_catalog"):
                for fn in names_raw:
                    if (None, fn) not in items_by_key:
                        raise DevToolError(
                            f"Reused network pin {fn!r} from {src_key} is not in --steamframe plan"
                        )
            elif src_key == "xr_driver_closure_manifest":
                add_xr_closure_manifest(
                    XR_DRIVER_MANIFEST_REL,
                    role="xr-driver",
                    label_prefix="network.reused_xr_driver",
                    required_false_scope_keys=(
                        "proprietary_or_eula_artifacts",
                        "steamvr_included",
                        "firmware_or_keys_included",
                    ),
                    only_filenames=set(names_raw),
                )
            elif src_key == "xr_monado_basalt_delta_manifest":
                add_xr_closure_manifest(
                    XR_MONADO_BASALT_DELTA_REL,
                    role="xr-runtime",
                    label_prefix="network.reused_xr_runtime",
                    required_false_scope_keys=(
                        "proprietary_or_eula_artifacts",
                        "firmware_or_keys_included",
                        "monado_service_launched",
                        "basalt_tracking_api_called",
                    ),
                    only_filenames=set(names_raw),
                )
            elif src_key == "native_kernel_pins":
                add_native_kernel_release(only_canonical_names=set(names_raw))

    want_gamescope = "gamescope" in norm_includes
    want_pico4_runtime = "pico4-runtime" in norm_includes or want_gamescope

    if include_pico4_runtime_delta or want_pico4_runtime:
        canonical_root = repo_root.resolve(strict=True)
        # Pre-verify fixed repo manifests and frico_system_base entry modules stay inside repo without symlinks.
        _resolve_fixed_repo_file(repo_root, SYSTEM_BASE_MAIN_REL, "system base cli")
        _resolve_fixed_repo_file(repo_root, SYSTEM_BASE_CLI_REL, "system base cli")
        delta_data = _load_fixed_json(repo_root, PICO4_RUNTIME_DELTA_REL)
        delta_scope = delta_data.get("scope_boundaries")
        required_false_rt = (
            "lavapipe_included",
            "proprietary_or_eula_artifacts",
            "firmware_or_keys_included",
            "target_overlay_included",
        )
        if not isinstance(delta_scope, dict) or any(
            delta_scope.get(k) is not False for k in required_false_rt
        ):
            raise DevToolError(
                f"{PICO4_RUNTIME_DELTA_REL} must declare "
                + ", ".join(f"{k}=false" for k in required_false_rt)
            )
        delta_manifest_pkgs = delta_data.get("packages")
        if not isinstance(delta_manifest_pkgs, list) or not delta_manifest_pkgs:
            raise DevToolError(f"{PICO4_RUNTIME_DELTA_REL} packages list is missing or empty")
        delta_verified_by_fname: dict[str, tuple[str, int, str]] = {}
        for idx, dpkg in enumerate(delta_manifest_pkgs):
            if not isinstance(dpkg, dict):
                raise DevToolError(f"pico4_runtime_delta.packages[{idx}] must be an object")
            dlabel = f"pico4_runtime_delta.packages[{idx}]"
            dname = str(dpkg.get("name", "")).strip()
            if not dname:
                raise DevToolError(f"{dlabel}.name must be a non-empty string")
            dfname = _validate_basename(dpkg.get("filename"), f"{dlabel}.filename")
            if dfname in delta_verified_by_fname:
                raise DevToolError(f"Duplicate filename in {PICO4_RUNTIME_DELTA_REL}: {dfname!r}")
            dsha = _validate_sha256(dpkg.get("sha256"), f"{dlabel}.sha256")
            dsize = dpkg.get("size_bytes")
            if (
                not isinstance(dsize, int)
                or isinstance(dsize, bool)
                or dsize <= 0
                or dsize > MAX_SINGLE_FILE_BYTES
            ):
                raise DevToolError(
                    f"{dlabel}.size_bytes must be a positive integer <= {MAX_SINGLE_FILE_BYTES} bytes"
                )
            if dpkg.get("overpressure_lock_match") is not True:
                raise DevToolError(f"{dlabel} ({dfname}) must declare overpressure_lock_match=true")
            dvspdx = dpkg.get("verified_spdx_license")
            if not isinstance(dvspdx, str) or not dvspdx.strip():
                raise DevToolError(f"{dlabel} is missing verified_spdx_license")
            dvspdx_clean = dvspdx.strip()
            _validate_foss_metadata(dfname, (dvspdx_clean,), f"{dlabel}.verified_spdx_license")
            raw_pi = _normalize_licenses(dpkg.get("pkginfo_licenses"), f"{dlabel}.pkginfo_licenses")
            if not raw_pi:
                raise DevToolError(f"{dlabel}.pkginfo_licenses must not be empty")
            for pi_entry in raw_pi:
                low_pi = pi_entry.strip().lower()
                if not low_pi:
                    raise DevToolError(f"{dlabel}.pkginfo_licenses contains an empty entry")
                for token in _FORBIDDEN_LICENSE_TOKENS:
                    if token in low_pi:
                        raise DevToolError(f"Refusing non-FOSS pkginfo license in {dlabel}: {pi_entry!r}")
                expected_pi = _PICO4_RUNTIME_REVIEWED_PKGINFO.get((dname, low_pi))
                if expected_pi is not None:
                    if dvspdx_clean != expected_pi:
                        raise DevToolError(
                            f"Unreviewed/modified verified_spdx_license for {dname!r}: "
                            f"got {dvspdx!r}, expected {expected_pi!r}"
                        )
                else:
                    _validate_foss_metadata(dfname, (pi_entry,), f"{dlabel}.pkginfo_licenses")
            delta_verified_by_fname[dfname] = (dsha, dsize, dvspdx_clean)

        expected_reused_manifest_rels = {
            str(STEAMFRAME_SYSTEMD_MANIFEST_REL),
            str(VM_MANIFEST_REL),
            str(XR_DRIVER_MANIFEST_REL),
            str(XR_MONADO_BASALT_DELTA_REL),
            str(TURNIP_MANIFEST_REL),
            str(AUDIO_ABI_PINS_REL),
            str(NETWORK_PINS_REL),
        }
        for rel_str in expected_reused_manifest_rels:
            _resolve_fixed_repo_file(repo_root, Path(rel_str), "manifest")

        # Delegate profile resolution to the canonical frico_system_base profile-inputs CLI (strictly offline).
        sb_env = os.environ.copy()
        sb_env.pop("PYTHONPATH", None)
        sb_env["PYTHONPATH"] = str((canonical_root / "system" / "base" / "src").resolve())
        sb_env["PYTHONDONTWRITEBYTECODE"] = "1"
        sb_res = subprocess.run(
            [
                sys.executable,
                "-m",
                "frico_system_base",
                "profile-inputs",
                "--profile",
                "pico4-runtime",
                "--format",
                "json",
            ],
            cwd=str(canonical_root),
            env=sb_env,
            capture_output=True,
            text=True,
            check=False,
        )
        if sb_res.returncode != 0:
            detail = (sb_res.stderr or sb_res.stdout or "").strip()
            raise DevToolError(
                f"Failed resolving pico4-runtime pins via frico_system_base (rc={sb_res.returncode}): {detail}"
            )
        try:
            rt_info = json.loads(sb_res.stdout)
        except json.JSONDecodeError as exc:
            raise DevToolError(f"Invalid JSON from frico_system_base profile-inputs: {exc}") from exc
        if not isinstance(rt_info, dict) or rt_info.get("profile") != "pico4-runtime":
            raise DevToolError("frico_system_base profile-inputs returned unexpected profile payload")
        if rt_info.get("lavapipe_excluded") is not True:
            raise DevToolError("pico4-runtime profile-inputs must declare lavapipe_excluded=true")
        if rt_info.get("delta_manifest_relpath") != str(PICO4_RUNTIME_DELTA_REL):
            raise DevToolError(
                f"Unexpected pico4-runtime delta_manifest_relpath: {rt_info.get('delta_manifest_relpath')!r}"
            )

        reused_list = rt_info.get("reused_manifests")
        if not isinstance(reused_list, list) or not reused_list:
            raise DevToolError("pico4-runtime profile-inputs is missing reused_manifests")
        for rm in reused_list:
            rel_path_str = rm.get("repo_relpath") if isinstance(rm, dict) else None
            if not isinstance(rel_path_str, str) or rel_path_str not in expected_reused_manifest_rels:
                raise DevToolError(f"Unsupported reused manifest in pico4-runtime: {rel_path_str!r}")

        all_rt_pkgs = rt_info.get("all_packages")
        delta_rt_pkgs = rt_info.get("delta_packages")
        if not isinstance(all_rt_pkgs, list) or not all_rt_pkgs:
            raise DevToolError("pico4-runtime profile-inputs all_packages is missing or empty")
        if not isinstance(delta_rt_pkgs, list) or not delta_rt_pkgs:
            raise DevToolError("pico4-runtime profile-inputs delta_packages is missing or empty")
        if rt_info.get("package_count") != len(all_rt_pkgs):
            raise DevToolError("pico4-runtime package_count mismatch")
        if rt_info.get("delta_package_count") != len(delta_rt_pkgs):
            raise DevToolError("pico4-runtime delta_package_count mismatch")

        delta_fnames_set = {
            _validate_basename(p.get("filename"), f"pico4_runtime.delta[{i}].filename")
            for i, p in enumerate(delta_rt_pkgs)
            if isinstance(p, dict)
        }
        selected_rt_pkgs = delta_rt_pkgs if include_pico4_runtime_delta else all_rt_pkgs

        seen_rt_fnames: set[str] = set()
        for idx, pkg in enumerate(selected_rt_pkgs):
            if not isinstance(pkg, dict):
                raise DevToolError(f"pico4_runtime.packages[{idx}] must be an object")
            label = f"pico4_runtime.packages[{idx}]"
            pkg_name = str(pkg.get("name", "")).strip()
            if not pkg_name:
                raise DevToolError(f"{label}.name must be a non-empty string")
            fname = _validate_basename(pkg.get("filename"), f"{label}.filename")
            if fname in seen_rt_fnames:
                raise DevToolError(f"Duplicate filename in pico4-runtime pins: {fname!r}")
            seen_rt_fnames.add(fname)
            low_fname = fname.lower()
            for emu_tok in _EMULATION_ONLY_NAME_TOKENS:
                if emu_tok in low_fname:
                    raise DevToolError(
                        f"Refusing emulation-only artifact in pico4-runtime profile ({label}): {fname!r}"
                    )
            sha = _validate_sha256(pkg.get("sha256"), f"{label}.sha256")
            arch = pkg.get("arch")
            if not isinstance(arch, str) or arch not in ALLOWED_PACKAGE_ARCHES:
                raise DevToolError(f"{label}.arch must be in {sorted(ALLOWED_PACKAGE_ARCHES)}: {arch!r}")
            size = pkg.get("size_bytes")
            if not isinstance(size, int) or isinstance(size, bool) or size <= 0 or size > MAX_SINGLE_FILE_BYTES:
                raise DevToolError(
                    f"{label}.size_bytes must be a positive integer <= {MAX_SINGLE_FILE_BYTES} bytes"
                )
            raw_lics = _normalize_licenses(pkg.get("licenses"), f"{label}.licenses")
            if not raw_lics:
                raise DevToolError(f"{label}.licenses must not be empty")
            validated_lics: list[str] = []
            for raw_entry in raw_lics:
                low_raw = raw_entry.strip().lower()
                if not low_raw:
                    raise DevToolError(f"{label}.licenses contains an empty entry")
                for token in _FORBIDDEN_LICENSE_TOKENS:
                    if token in low_raw:
                        raise DevToolError(f"Refusing non-FOSS license in {label}: {raw_entry!r}")
                reviewed = _NETWORK_REVIEWED_RAW_LICENSES.get((pkg_name, low_raw)) or _XR_DRIVER_REVIEWED_CUSTOM_RAW.get(
                    (pkg_name, low_raw)
                )
                if reviewed is not None:
                    _validate_foss_metadata(fname, (reviewed,), f"{label}.licenses")
                    validated_lics.append(reviewed)
                else:
                    _validate_foss_metadata(fname, (raw_entry,), f"{label}.licenses")
                    validated_lics.append(raw_entry.strip())
            url = _validate_url(
                pkg.get("url"),
                f"{label}.url",
                allowed_hosts=allowed_hosts,
                allowed_schemes=allowed_schemes,
            )
            is_delta = fname in delta_fnames_set
            if is_delta:
                expected_delta = delta_verified_by_fname.get(fname)
                if expected_delta is None:
                    raise DevToolError(
                        f"pico4-runtime delta pin {fname!r} is missing from {PICO4_RUNTIME_DELTA_REL}"
                    )
                if (sha, size) != expected_delta[:2]:
                    raise DevToolError(
                        f"pico4-runtime delta pin mismatch for {fname!r} between profile-inputs and {PICO4_RUNTIME_DELTA_REL}"
                    )
                if " AND ".join(validated_lics) != expected_delta[2]:
                    raise DevToolError(
                        f"pico4-runtime delta license mismatch for {fname!r}: "
                        f"got {validated_lics!r}, expected {expected_delta[2]!r}"
                    )
            add_item(
                PinnedInput(
                    filename=fname,
                    url=url,
                    sha256=sha,
                    expected_size=size,
                    max_bytes=size,
                    licenses=tuple(validated_lics),
                    role="pico4-runtime-delta" if is_delta else "pico4-runtime",
                    source_manifest=str(PICO4_RUNTIME_DELTA_REL),
                )
            )
        missing_delta_from_cli = sorted(set(delta_verified_by_fname) - delta_fnames_set)
        if missing_delta_from_cli:
            raise DevToolError(
                f"pico4-runtime profile-inputs omitted delta pin(s) from {PICO4_RUNTIME_DELTA_REL}: "
                f"{missing_delta_from_cli}"
            )

    if want_gamescope:
        canonical_root = repo_root.resolve(strict=True)
        # Pre-verify fixed repo manifest and frico_system_gamescope CLI entry modules stay inside repo without symlinks.
        _resolve_fixed_repo_file(repo_root, SYSTEM_GAMESCOPE_MAIN_REL, "system gamescope cli")
        _resolve_fixed_repo_file(repo_root, SYSTEM_GAMESCOPE_CLI_REL, "system gamescope cli")
        gs_delta_data = _load_fixed_json(repo_root, GAMESCOPE_DELTA_REL)
        gs_compat = gs_delta_data.get("compatible_base_profile")
        if not isinstance(gs_compat, dict) or gs_compat.get("profile") != "pico4-runtime":
            raise DevToolError(
                f"{GAMESCOPE_DELTA_REL} compatible_base_profile.profile must equal 'pico4-runtime'"
            )
        gs_scope = gs_delta_data.get("scope_boundaries")
        required_false_gs = (
            "lavapipe_included",
            "proprietary_or_eula_artifacts",
            "steamvr_or_steam_client_included",
            "firmware_or_keys_included",
            "target_overlay_included",
            "service_activation_policy_included",
            "boot_ready",
            "flashable_image",
        )
        if not isinstance(gs_scope, dict) or any(
            gs_scope.get(k) is not False for k in required_false_gs
        ):
            raise DevToolError(
                f"{GAMESCOPE_DELTA_REL} must declare "
                + ", ".join(f"{k}=false" for k in required_false_gs)
            )
        gs_sources = gs_delta_data.get("primary_sources")
        if isinstance(gs_sources, dict):
            gs_rel_sums = gs_sources.get("overpressure_release_sha256sums")
            if isinstance(gs_rel_sums, dict) and (None, "SHA256SUMS") in items_by_key:
                gs_rel_sha = _validate_sha256(
                    gs_rel_sums.get("sha256"),
                    "gamescope_delta.primary_sources.overpressure_release_sha256sums.sha256",
                )
                if gs_rel_sha != items_by_key[(None, "SHA256SUMS")].sha256:
                    raise DevToolError(
                        "Conflicting SHA256SUMS pin between gamescope delta manifest and target catalog"
                    )

        gs_delta_pkgs = gs_delta_data.get("packages")
        if not isinstance(gs_delta_pkgs, list) or not gs_delta_pkgs:
            raise DevToolError(f"{GAMESCOPE_DELTA_REL} packages list is missing or empty")
        gs_delta_verified_by_fname: dict[str, tuple[str, int, str]] = {}
        for idx, dpkg in enumerate(gs_delta_pkgs):
            if not isinstance(dpkg, dict):
                raise DevToolError(f"gamescope_delta.packages[{idx}] must be an object")
            dlabel = f"gamescope_delta.packages[{idx}]"
            dname = str(dpkg.get("name", "")).strip()
            if not dname:
                raise DevToolError(f"{dlabel}.name must be a non-empty string")
            dfname = _validate_basename(dpkg.get("filename"), f"{dlabel}.filename")
            dsha = _validate_sha256(dpkg.get("sha256"), f"{dlabel}.sha256")
            dsize = dpkg.get("size_bytes")
            if (
                not isinstance(dsize, int)
                or isinstance(dsize, bool)
                or dsize <= 0
                or dsize > MAX_SINGLE_FILE_BYTES
            ):
                raise DevToolError(
                    f"{dlabel}.size_bytes must be a positive integer <= {MAX_SINGLE_FILE_BYTES} bytes"
                )
            drepo = str(dpkg.get("repo", "")).strip()
            lock_ok = dpkg.get("overpressure_lock_match") is True
            release_ok = (
                dname == "overpressure-gamescope"
                and drepo == "overpressure-packages-2026.12.6"
                and dpkg.get("overpressure_release_match") is True
            )
            if not (lock_ok or release_ok):
                raise DevToolError(
                    f"{dlabel} ({dfname}) must declare overpressure_lock_match=true or "
                    "approved overpressure-gamescope release pin"
                )
            dvspdx = dpkg.get("verified_spdx_license")
            if not isinstance(dvspdx, str) or not dvspdx.strip():
                raise DevToolError(f"{dlabel} is missing verified_spdx_license")
            dvspdx_clean = dvspdx.strip()
            reviewed_spdx = _GAMESCOPE_REVIEWED_SPDX_EXPRS.get((dname, dvspdx_clean))
            if reviewed_spdx is not None:
                _validate_foss_metadata(dfname, reviewed_spdx, f"{dlabel}.verified_spdx_license")
            else:
                _validate_foss_metadata(dfname, (dvspdx_clean,), f"{dlabel}.verified_spdx_license")
            if "pkginfo_licenses" in dpkg:
                raw_pi = _normalize_licenses(dpkg.get("pkginfo_licenses"), f"{dlabel}.pkginfo_licenses")
                for pi_entry in raw_pi:
                    low_pi = pi_entry.strip().lower()
                    if not low_pi:
                        raise DevToolError(f"{dlabel}.pkginfo_licenses contains an empty entry")
                    for token in _FORBIDDEN_LICENSE_TOKENS:
                        if token in low_pi:
                            raise DevToolError(
                                f"Refusing non-FOSS pkginfo license in {dlabel}: {pi_entry!r}"
                            )
                    expected_pi = _GAMESCOPE_REVIEWED_PKGINFO.get((dname, low_pi))
                    if expected_pi is not None:
                        if dvspdx_clean != expected_pi:
                            raise DevToolError(
                                f"Unreviewed/modified verified_spdx_license for {dname!r}: "
                                f"got {dvspdx!r}, expected {expected_pi!r}"
                            )
                    else:
                        _validate_foss_metadata(dfname, (pi_entry,), f"{dlabel}.pkginfo_licenses")
            gs_delta_verified_by_fname[dfname] = (dsha, dsize, dvspdx_clean)

        expected_gs_reused_manifest_rels = {
            str(STEAMFRAME_SYSTEMD_MANIFEST_REL),
            str(XR_DRIVER_MANIFEST_REL),
            str(XR_MONADO_BASALT_DELTA_REL),
            str(TURNIP_MANIFEST_REL),
        }
        for rel_str in expected_gs_reused_manifest_rels:
            _resolve_fixed_repo_file(repo_root, Path(rel_str), "manifest")

        # Delegate layer resolution to the canonical frico_system_gamescope layer-inputs CLI (strictly offline).
        gs_env = os.environ.copy()
        gs_env.pop("PYTHONPATH", None)
        gs_env["PYTHONPATH"] = str((canonical_root / "system" / "gamescope" / "src").resolve())
        gs_env["PYTHONDONTWRITEBYTECODE"] = "1"
        gs_res = subprocess.run(
            [
                sys.executable,
                "-m",
                "frico_system_gamescope",
                "layer-inputs",
                "--format",
                "json",
            ],
            cwd=str(canonical_root),
            env=gs_env,
            capture_output=True,
            text=True,
            check=False,
        )
        if gs_res.returncode != 0:
            detail = (gs_res.stderr or gs_res.stdout or "").strip()
            raise DevToolError(
                f"Failed resolving gamescope pins via frico_system_gamescope (rc={gs_res.returncode}): {detail}"
            )
        try:
            gs_info = json.loads(gs_res.stdout)
        except json.JSONDecodeError as exc:
            raise DevToolError(
                f"Invalid JSON from frico_system_gamescope layer-inputs: {exc}"
            ) from exc
        if not isinstance(gs_info, dict) or gs_info.get("layer_name") != "gamescope-xwayland":
            raise DevToolError(
                "frico_system_gamescope layer-inputs returned unexpected layer payload"
            )
        if gs_info.get("compatible_base_profile") != "pico4-runtime":
            raise DevToolError(
                "gamescope layer-inputs compatible_base_profile must equal 'pico4-runtime'"
            )
        for req_true in ("lavapipe_excluded", "proprietary_excluded", "steamvr_excluded"):
            if gs_info.get(req_true) is not True:
                raise DevToolError(f"gamescope layer-inputs must declare {req_true}=true")
        for req_false in ("boot_ready", "flashable_image"):
            if gs_info.get(req_false) is not False:
                raise DevToolError(f"gamescope layer-inputs must declare {req_false}=false")
        if gs_info.get("delta_manifest_relpath") != str(GAMESCOPE_DELTA_REL):
            raise DevToolError(
                f"gamescope delta_manifest_relpath mismatch: {gs_info.get('delta_manifest_relpath')!r}"
            )
        gs_reused_m = gs_info.get("reused_manifests")
        if not isinstance(gs_reused_m, list) or not gs_reused_m:
            raise DevToolError("gamescope layer-inputs reused_manifests is missing or empty")
        for rm in gs_reused_m:
            if (
                not isinstance(rm, dict)
                or rm.get("repo_relpath") not in expected_gs_reused_manifest_rels
            ):
                raise DevToolError(
                    f"Unexpected gamescope reused manifest outside fixed allowlist: {rm!r}"
                )

        all_gs_pkgs = gs_info.get("all_packages")
        delta_gs_pkgs = gs_info.get("delta_packages")
        reused_gs_pkgs = gs_info.get("reused_packages")
        if not isinstance(all_gs_pkgs, list) or not all_gs_pkgs:
            raise DevToolError("gamescope layer-inputs all_packages is missing or empty")
        if not isinstance(delta_gs_pkgs, list) or not delta_gs_pkgs:
            raise DevToolError("gamescope layer-inputs delta_packages is missing or empty")
        if not isinstance(reused_gs_pkgs, list) or not reused_gs_pkgs:
            raise DevToolError("gamescope layer-inputs reused_packages is missing or empty")
        if gs_info.get("package_count") != len(all_gs_pkgs):
            raise DevToolError("gamescope package_count mismatch")
        if gs_info.get("delta_package_count") != len(delta_gs_pkgs):
            raise DevToolError("gamescope delta_package_count mismatch")
        if gs_info.get("reused_package_count") != len(reused_gs_pkgs):
            raise DevToolError("gamescope reused_package_count mismatch")
        if len(all_gs_pkgs) != len(delta_gs_pkgs) + len(reused_gs_pkgs):
            raise DevToolError("gamescope all_packages count != delta_packages + reused_packages")

        seen_gs_fnames: set[str] = set()
        for idx, pkg in enumerate(all_gs_pkgs):
            if not isinstance(pkg, dict):
                raise DevToolError(f"gamescope.all_packages[{idx}] must be an object")
            label = f"gamescope.all_packages[{idx}]"
            pkg_name = str(pkg.get("name", "")).strip()
            if not pkg_name:
                raise DevToolError(f"{label}.name must be a non-empty string")
            fname = _validate_basename(pkg.get("filename"), f"{label}.filename")
            if fname in seen_gs_fnames:
                raise DevToolError(f"Duplicate filename in gamescope pins: {fname!r}")
            seen_gs_fnames.add(fname)
            low_fname = fname.lower()
            for emu_tok in _EMULATION_ONLY_NAME_TOKENS:
                if emu_tok in low_fname:
                    raise DevToolError(
                        f"Refusing emulation-only artifact in gamescope layer ({label}): {fname!r}"
                    )
            sha = _validate_sha256(pkg.get("sha256"), f"{label}.sha256")
            arch = pkg.get("arch")
            if not isinstance(arch, str) or arch not in ALLOWED_PACKAGE_ARCHES:
                raise DevToolError(
                    f"{label}.arch must be in {sorted(ALLOWED_PACKAGE_ARCHES)}: {arch!r}"
                )
            size = pkg.get("size_bytes")
            if (
                not isinstance(size, int)
                or isinstance(size, bool)
                or size <= 0
                or size > MAX_SINGLE_FILE_BYTES
            ):
                raise DevToolError(
                    f"{label}.size_bytes must be a positive integer <= {MAX_SINGLE_FILE_BYTES} bytes"
                )
            raw_lics = _normalize_licenses(pkg.get("licenses"), f"{label}.licenses")
            _validate_foss_metadata(fname, raw_lics, f"{label}.licenses")
            url = _validate_url(
                pkg.get("url"),
                f"{label}.url",
                allowed_hosts=allowed_hosts,
                allowed_schemes=allowed_schemes,
            )
            role = pkg.get("role")
            if role == "reused_from_base":
                if (None, fname) not in items_by_key:
                    raise DevToolError(
                        f"Reused gamescope pin {fname!r} is missing from implied pico4-runtime plan"
                    )
                add_item(
                    PinnedInput(
                        filename=fname,
                        url=url,
                        sha256=sha,
                        expected_size=size,
                        max_bytes=size,
                        licenses=raw_lics,
                        role="gamescope-reused",
                        source_manifest=str(GAMESCOPE_DELTA_REL),
                    )
                )
            elif role == "delta":
                expected_delta = gs_delta_verified_by_fname.get(fname)
                if expected_delta is None:
                    raise DevToolError(
                        f"Gamescope delta pin {fname!r} is missing from {GAMESCOPE_DELTA_REL}"
                    )
                if (sha, size) != expected_delta[:2]:
                    raise DevToolError(
                        f"Gamescope delta pin mismatch for {fname!r} between layer-inputs and {GAMESCOPE_DELTA_REL}"
                    )
                add_item(
                    PinnedInput(
                        filename=fname,
                        url=url,
                        sha256=sha,
                        expected_size=size,
                        max_bytes=size,
                        licenses=raw_lics,
                        role="gamescope-delta",
                        source_manifest=str(GAMESCOPE_DELTA_REL),
                    )
                )
            else:
                raise DevToolError(f"Unexpected gamescope package role for {fname!r}: {role!r}")

    if include_system_subset:
        sys_data = _load_fixed_json(repo_root, SYSTEM_SUBSET_RECIPE_REL)
        if sys_data.get("license_policy") != "foss-only":
            raise DevToolError("System subset recipe must enforce license_policy='foss-only'")
        limits = sys_data.get("limits")
        raw_cap = (
            limits.get("max_compressed_pkg_bytes")
            if isinstance(limits, dict)
            else MAX_SINGLE_FILE_BYTES
        )
        if not isinstance(raw_cap, int) or isinstance(raw_cap, bool) or raw_cap <= 0:
            raise DevToolError("System subset recipe limits.max_compressed_pkg_bytes is invalid")
        pkg_cap = min(raw_cap, MAX_SINGLE_FILE_BYTES)

        sys_pkgs = sys_data.get("packages")
        if not isinstance(sys_pkgs, list) or not sys_pkgs:
            raise DevToolError("System subset recipe packages list is missing or empty")
        for idx, pkg in enumerate(sys_pkgs):
            if not isinstance(pkg, dict):
                raise DevToolError(f"System subset recipe packages[{idx}] must be an object")
            label = f"system_subset.packages[{idx}]"
            fname = _validate_basename(pkg.get("filename"), f"{label}.filename")
            sha = _validate_sha256(pkg.get("sha256"), f"{label}.sha256")
            licenses = _normalize_licenses(pkg.get("license"), label)
            _validate_foss_metadata(fname, licenses, label)
            url = _validate_url(
                pkg.get("origin_url"),
                f"{label}.origin_url",
                allowed_hosts=allowed_hosts,
                allowed_schemes=allowed_schemes,
            )
            add_item(
                PinnedInput(
                    filename=fname,
                    url=url,
                    sha256=sha,
                    expected_size=None,
                    max_bytes=pkg_cap,
                    licenses=licenses,
                    role="system-subset",
                    source_manifest=str(SYSTEM_SUBSET_RECIPE_REL),
                )
            )

    plan = list(items_by_key.values())
    known_total = sum(item.expected_size for item in plan if item.expected_size is not None)
    if known_total > MAX_TOTAL_FETCH_BYTES:
        raise DevToolError(
            f"Planned pinned download total ({known_total} B) exceeds cap ({MAX_TOTAL_FETCH_BYTES} B)"
        )
    return plan


def _canonical_path_for_check(path: Path) -> tuple[Path, Path, list[Path]]:
    """Return `(abs_path, deepest_existing_ancestor, missing_dirs)` resolving symlinks on ancestors."""
    raw = str(path)
    if not raw or "\x00" in raw:
        raise DevToolError("Path must be non-empty without NUL bytes")
    abs_path = Path(os.path.abspath(raw))
    probe = abs_path
    missing_parts: list[str] = []
    while not os.path.lexists(probe):
        if probe.parent == probe:
            break
        missing_parts.append(probe.name)
        probe = probe.parent
    missing_parts.reverse()

    try:
        anc_stat = os.stat(probe)
    except OSError as exc:
        raise DevToolError(f"Path ancestor is not accessible ({probe}): {exc}") from exc
    if not stat.S_ISDIR(anc_stat.st_mode):
        raise DevToolError(f"Path ancestor is not a directory: {probe}")

    canonical_anc = probe.resolve(strict=True)
    canonical_target = canonical_anc.joinpath(*missing_parts)

    missing_dirs: list[Path] = []
    cur = probe
    for part in missing_parts:
        cur = cur / part
        missing_dirs.append(cur)

    return canonical_target, probe, missing_dirs


def _validate_outside_repo_dest(dest: Path, repo_root: Path) -> tuple[Path, Path, list[Path]]:
    """Validate that `dest` is a non-existent path strictly outside `repo_root`.

    Returns `(dest_abs, deepest_existing_ancestor, missing_dirs)`.
    """
    raw = str(dest)
    if not raw or "\x00" in raw:
        raise DevToolError("Destination path must be non-empty without NUL bytes")
    dest_abs = Path(os.path.abspath(raw))
    if os.path.lexists(dest_abs):
        raise DevToolError(
            f"Destination already exists (refusing overwrite): {dest_abs}. "
            "Specify a new private directory outside the repository."
        )

    canonical_repo = repo_root.resolve(strict=True)
    canonical_dest, probe, missing_dirs = _canonical_path_for_check(dest_abs)

    if (
        canonical_dest == canonical_repo
        or canonical_dest.is_relative_to(canonical_repo)
        or canonical_repo.is_relative_to(canonical_dest)
    ):
        raise DevToolError(
            f"Destination must be outside the repository tree ({canonical_repo}): {dest_abs}"
        )

    for forbidden_prefix in (Path("/dev"), Path("/proc"), Path("/sys")):
        if canonical_dest == forbidden_prefix or canonical_dest.is_relative_to(forbidden_prefix):
            raise DevToolError(f"Refusing system pseudo-filesystem destination: {canonical_dest}")

    return dest_abs, probe, missing_dirs


def _create_new_private_dest(dest: Path, repo_root: Path) -> tuple[Path, list[Path]]:
    """Atomically create a new private (0700) directory strictly outside `repo_root`."""
    dest_abs, _anc, missing_dirs = _validate_outside_repo_dest(dest, repo_root)
    canonical_repo = repo_root.resolve(strict=True)

    created_dirs: list[Path] = []
    try:
        for idx, dpath in enumerate(missing_dirs):
            is_final = idx == len(missing_dirs) - 1
            try:
                os.mkdir(dpath, 0o700)
                created_dirs.append(dpath)
            except FileExistsError as exc:
                if is_final:
                    raise DevToolError(
                        f"Destination already exists (refusing overwrite): {dest_abs}"
                    ) from exc
                st = os.lstat(dpath)
                if not stat.S_ISDIR(st.st_mode):
                    raise DevToolError(f"Destination ancestor is not a real directory: {dpath}") from exc
            except OSError as exc:
                raise DevToolError(f"Failed creating private directory {dpath}: {exc}") from exc

        st = os.lstat(dest_abs)
        if not stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode):
            raise DevToolError(f"Destination is not a real directory: {dest_abs}")
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            raise DevToolError(f"Destination is not owned by the current user: {dest_abs}")
        os.chmod(dest_abs, 0o700)

        resolved_final = dest_abs.resolve(strict=True)
        if (
            resolved_final == canonical_repo
            or resolved_final.is_relative_to(canonical_repo)
            or canonical_repo.is_relative_to(resolved_final)
        ):
            raise DevToolError(f"Destination resolved inside repository tree: {resolved_final}")
    except Exception:
        for created in reversed(created_dirs):
            try:
                os.rmdir(created)
            except OSError:
                pass
        raise

    return dest_abs, created_dirs


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(
        self,
        *,
        allowed_hosts: frozenset[str],
        allowed_schemes: frozenset[str],
        max_redirects: int = MAX_REDIRECTS,
    ) -> None:
        super().__init__()
        self._allowed_hosts = allowed_hosts
        self._allowed_schemes = allowed_schemes
        self._max_redirects = max_redirects

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        hops = int(getattr(req, "_frico_redirect_hops", 0)) + 1
        if hops > self._max_redirects:
            raise DevToolError(f"Too many HTTP redirects (>{self._max_redirects}) for {req.full_url}")
        target = urllib.parse.urljoin(req.full_url, newurl)
        _validate_url(
            target,
            "redirect target",
            allowed_hosts=self._allowed_hosts,
            allowed_schemes=self._allowed_schemes,
        )
        next_req = super().redirect_request(req, fp, code, msg, headers, target)
        if next_req is None:
            return None
        for sensitive in ("Authorization", "Cookie", "Proxy-Authorization"):
            next_req.remove_header(sensitive)
            next_req.unredirected_hdrs.pop(sensitive.capitalize(), None)
        setattr(next_req, "_frico_redirect_hops", hops)
        return next_req


def _build_safe_opener(
    *,
    allowed_redirect_hosts: frozenset[str] = ALLOWED_REDIRECT_HOSTS,
    allowed_schemes: frozenset[str] = frozenset({"https"}),
) -> urllib.request.OpenerDirector:
    handlers: list[urllib.request.BaseHandler] = [
        urllib.request.ProxyHandler({}),
        urllib.request.UnknownHandler(),
        urllib.request.HTTPDefaultErrorHandler(),
        urllib.request.HTTPErrorProcessor(),
        _SafeRedirectHandler(
            allowed_hosts=allowed_redirect_hosts,
            allowed_schemes=allowed_schemes,
        ),
    ]
    if "https" in allowed_schemes:
        handlers.append(urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    if "http" in allowed_schemes:
        handlers.append(urllib.request.HTTPHandler())
    opener = urllib.request.OpenerDirector()
    for handler in handlers:
        opener.add_handler(handler)
    return opener


def _download_verified_item(
    item: PinnedInput,
    dest_dir: Path,
    *,
    opener: urllib.request.OpenerDirector,
    timeout: float,
    remaining_total_budget: int,
) -> tuple[Path, int]:
    final_path = dest_dir / item.filename
    if os.path.lexists(final_path):
        raise DevToolError(f"Refusing to overwrite existing file: {final_path}")

    req = urllib.request.Request(
        item.url,
        headers={
            "User-Agent": "frico-fetch-inputs/1.0",
            "Accept": "application/octet-stream",
        },
        method="GET",
    )
    tmp_path = dest_dir / f".frico-stage-{os.getpid()}-{hashlib.sha256(item.filename.encode()).hexdigest()[:12]}.part"
    if os.path.lexists(tmp_path):
        raise DevToolError(f"Temporary staging file already exists: {tmp_path}")

    fd: int | None = None
    bytes_read = 0
    hasher = hashlib.sha256()
    max_allowed = min(item.max_bytes, remaining_total_budget)
    if max_allowed <= 0 or (item.expected_size is not None and item.expected_size > max_allowed):
        raise DevToolError(
            f"Cumulative transfer cap ({MAX_TOTAL_FETCH_BYTES} bytes) exceeded before {item.filename}"
        )

    try:
        try:
            resp = opener.open(req, timeout=timeout)
        except urllib.error.HTTPError as exc:
            code = exc.code
            exc.close()
            raise DevToolError(f"HTTP {code} fetching {item.filename}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise DevToolError(f"Network error fetching {item.filename}: {exc}") from exc

        with resp:
            status_code = getattr(resp, "status", 200)
            if status_code != 200:
                raise DevToolError(f"Unexpected HTTP status {status_code} fetching {item.filename}")
            raw_cl = resp.headers.get("Content-Length") if hasattr(resp, "headers") and resp.headers else None
            if raw_cl is not None:
                try:
                    content_length = int(raw_cl.strip())
                except ValueError as exc:
                    raise DevToolError(f"Invalid Content-Length for {item.filename}: {raw_cl!r}") from exc
                if content_length < 0:
                    raise DevToolError(f"Negative Content-Length for {item.filename}")
                if item.expected_size is not None and content_length != item.expected_size:
                    raise DevToolError(
                        f"Content-Length mismatch for {item.filename}: "
                        f"got {content_length}, expected {item.expected_size}"
                    )
                if content_length > max_allowed:
                    raise DevToolError(
                        f"Content-Length exceeds bound for {item.filename}: "
                        f"{content_length} > {max_allowed}"
                    )

            fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            while True:
                chunk = resp.read(CHUNK_SIZE)
                if not chunk:
                    break
                bytes_read += len(chunk)
                if bytes_read > max_allowed:
                    raise DevToolError(
                        f"Transfer for {item.filename} exceeded size bound ({max_allowed} bytes)"
                    )
                hasher.update(chunk)
                view = memoryview(chunk)
                written = 0
                while written < len(view):
                    written += os.write(fd, view[written:])
            os.close(fd)
            fd = None

        if bytes_read <= 0:
            raise DevToolError(f"Empty download for {item.filename}")
        if item.expected_size is not None and bytes_read != item.expected_size:
            raise DevToolError(
                f"Size mismatch for {item.filename}: got {bytes_read}, expected {item.expected_size}"
            )
        digest = hasher.hexdigest()
        if digest != item.sha256:
            raise DevToolError(
                f"SHA-256 mismatch for {item.filename}: got {digest}, expected {item.sha256}"
            )

        # Hard-link without overwrite (fails if destination somehow appeared).
        os.link(tmp_path, final_path)
        os.unlink(tmp_path)
        return final_path, bytes_read
    except Exception:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if os.path.lexists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        raise


def _ensure_private_subdir(dest_dir: Path, subdir: str, created_dirs: list[Path]) -> Path:
    cur = dest_dir
    for part in subdir.split("/"):
        cur = cur / part
        if not os.path.lexists(cur):
            os.mkdir(cur, 0o700)
            os.chmod(cur, 0o700)
            created_dirs.append(cur)
        else:
            st = os.lstat(cur)
            if not stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode):
                raise DevToolError(f"Segregated subdirectory is not a real directory: {cur}")
    return cur


def stage_inputs(
    *,
    dest: Path,
    repo_root: Path = REPO_ROOT,
    kernel_profile: str = "phoenix-7.2-15",
    include_xr: bool = True,
    include_system_subset: bool = False,
    include_steamframe: bool = False,
    include_native: bool = False,
    include_network_delta: bool = False,
    include_pico4_runtime_delta: bool = False,
    includes: list[str] | tuple[str, ...] | None = None,
    timeout: float = 60.0,
    dry_run: bool = False,
    allowed_initial_hosts: frozenset[str] = ALLOWED_INITIAL_HOSTS,
    allowed_redirect_hosts: frozenset[str] = ALLOWED_REDIRECT_HOSTS,
    allowed_schemes: frozenset[str] = frozenset({"https"}),
    opener: urllib.request.OpenerDirector | None = None,
    progress_cb: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Explicitly stage pinned public FOSS inputs into a new private directory."""
    if not math.isfinite(timeout) or timeout < 1.0 or timeout > 300.0:
        raise DevToolError("--timeout must be a finite number between 1 and 300 seconds")

    norm_includes = _normalize_includes(includes)
    plan = load_staging_plan(
        repo_root=repo_root,
        kernel_profile=kernel_profile,
        include_xr=include_xr,
        include_system_subset=include_system_subset,
        include_steamframe=include_steamframe,
        include_native=include_native,
        include_network_delta=include_network_delta,
        include_pico4_runtime_delta=include_pico4_runtime_delta,
        includes=norm_includes,
        allowed_hosts=allowed_initial_hosts,
        allowed_schemes=allowed_schemes,
    )

    include_vm_layer = (
        not include_native and not include_network_delta and not include_pico4_runtime_delta
    ) or include_steamframe
    if dry_run:
        dest_abs, _anc, _missing = _validate_outside_repo_dest(dest, repo_root)
        return {
            "mode": "dry-run",
            "dest": str(dest_abs),
            "kernel_profile": kernel_profile,
            "include_xr": include_xr if include_vm_layer else False,
            "include_system_subset": include_system_subset,
            "include_steamframe": include_steamframe,
            "include_native": include_native,
            "include_network_delta": include_network_delta,
            "include_pico4_runtime_delta": include_pico4_runtime_delta,
            "includes": list(norm_includes),
            "file_count": len(plan),
            "files": [item.to_dict() for item in plan],
            "executed_or_installed": False,
        }

    dest_dir, created_dirs = _create_new_private_dest(dest, repo_root)
    active_opener = opener or _build_safe_opener(
        allowed_redirect_hosts=allowed_redirect_hosts,
        allowed_schemes=allowed_schemes,
    )

    staged_files: list[dict[str, Any]] = []
    created_files: list[Path] = []
    total_bytes = 0

    try:
        for idx, item in enumerate(plan, start=1):
            if progress_cb is not None:
                size_note = f"{item.expected_size} B" if item.expected_size else f"<= {item.max_bytes} B"
                progress_cb(f"[{idx}/{len(plan)}] Fetching {item.relative_path} ({size_note})...")
            target_dir = (
                _ensure_private_subdir(dest_dir, item.subdir, created_dirs)
                if item.subdir is not None
                else dest_dir
            )
            final_path, actual_bytes = _download_verified_item(
                item,
                target_dir,
                opener=active_opener,
                timeout=timeout,
                remaining_total_budget=MAX_TOTAL_FETCH_BYTES - total_bytes,
            )
            created_files.append(final_path)
            total_bytes += actual_bytes
            rec: dict[str, Any] = {
                "filename": item.filename,
                "relative_path": item.relative_path,
                "path": str(final_path),
                "role": item.role,
                "size": actual_bytes,
                "sha256": item.sha256,
                "licenses": list(item.licenses),
                "source_manifest": item.source_manifest,
            }
            if item.subdir is not None:
                rec["subdir"] = item.subdir
            staged_files.append(rec)
    except Exception:
        # Roll back only files and directories created by this staging attempt.
        for fpath in reversed(created_files):
            try:
                os.unlink(fpath)
            except OSError:
                pass
        for dpath in reversed(created_dirs):
            try:
                os.rmdir(dpath)
            except OSError:
                pass
        raise

    return {
        "mode": "staged",
        "dest": str(dest_dir),
        "kernel_profile": kernel_profile,
        "include_xr": include_xr if include_vm_layer else False,
        "include_system_subset": include_system_subset,
        "include_steamframe": include_steamframe,
        "include_native": include_native,
        "include_network_delta": include_network_delta,
        "include_pico4_runtime_delta": include_pico4_runtime_delta,
        "includes": list(norm_includes),
        "file_count": len(staged_files),
        "total_bytes": total_bytes,
        "files": staged_files,
        "executed_or_installed": False,
    }


def _resolve_input_file(inputs_dir: Path, filename: str, subdirs: tuple[str, ...]) -> Path | None:
    candidates = [inputs_dir / filename] + [inputs_dir / sub / filename for sub in subdirs]
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


def _sha256_file(path: Path) -> tuple[int, str]:
    hasher = hashlib.sha256()
    total = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(CHUNK_SIZE)
            if not chunk:
                break
            total += len(chunk)
            hasher.update(chunk)
    return total, hasher.hexdigest()


def _extract_openxr_headers_from_pkg(
    pkg_path: Path,
    *,
    expected_size: int,
    expected_sha256: str,
    out_openxr_dir: Path,
) -> Path:
    """Safely extract `usr/include/openxr/*.h` from a SHA-256-verified Holo Core openxr package."""
    actual_size, actual_sha = _sha256_file(pkg_path)
    if actual_size != expected_size or actual_sha != expected_sha256:
        raise DevToolError(
            f"Cannot extract OpenXR headers: pinned verification failed for {pkg_path.name}"
        )

    out_openxr_dir.mkdir(parents=True, exist_ok=True)
    extracted_bytes = 0
    extracted_files = 0

    def extract_from_tar_stream(raw_stream: Any) -> None:
        nonlocal extracted_bytes, extracted_files
        with tarfile.open(fileobj=raw_stream, mode="r|") as tf:
            for member in tf:
                norm = member.name.lstrip("./")
                if not norm.startswith("usr/include/openxr/") or not norm.endswith(".h"):
                    continue
                rel = norm[len("usr/include/openxr/") :]
                if not rel or "/" in rel or rel in (".", ".."):
                    continue
                if not member.isfile():
                    raise DevToolError(f"Unexpected non-regular OpenXR header entry: {member.name!r}")
                if member.size < 0 or extracted_bytes + member.size > MAX_OPENXR_HEADERS_BYTES:
                    raise DevToolError("OpenXR header extraction exceeded safety byte cap")
                stream = tf.extractfile(member)
                if stream is None:
                    raise DevToolError(f"Failed reading tar member {member.name!r}")
                data = stream.read(member.size + 1)
                if len(data) != member.size:
                    raise DevToolError(f"Truncated or oversized tar member {member.name!r}")
                extracted_bytes += len(data)
                target = out_openxr_dir / rel
                fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                try:
                    os.write(fd, data)
                finally:
                    os.close(fd)
                extracted_files += 1

    try:
        from compression import zstd as py_zstd  # type: ignore[import-not-found]
    except ImportError:
        py_zstd = None

    if py_zstd is not None:
        with py_zstd.open(pkg_path, mode="rb") as zf:
            extract_from_tar_stream(zf)
    else:
        zstd_bin = shutil.which("zstd")
        if not zstd_bin:
            raise DevToolError(
                "Missing OpenXR headers in /usr/include/openxr and neither Python compression.zstd "
                "nor `zstd` is available to extract headers from the verified openxr package."
            )
        proc = subprocess.Popen(
            [zstd_bin, "-dc", str(pkg_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert proc.stdout is not None and proc.stderr is not None
        try:
            extract_from_tar_stream(proc.stdout)
        finally:
            proc.stdout.close()
            stderr_bytes = proc.stderr.read()
            proc.stderr.close()
            rc = proc.wait()
        if rc != 0:
            raise DevToolError(
                f"zstd decompression failed for {pkg_path.name}: {stderr_bytes.decode('utf-8', 'replace').strip()}"
            )

    if extracted_files == 0 or not (out_openxr_dir / "openxr.h").is_file():
        raise DevToolError(f"Verified {pkg_path.name} did not yield usr/include/openxr/openxr.h")
    return out_openxr_dir


def _resolve_openxr_headers(
    *,
    explicit_dir: str | None,
    inputs_dir: Path,
    vm_manifest: dict[str, Any],
    scratch_dir: Path,
) -> Path:
    candidate_raw = explicit_dir or os.environ.get("OPENXR_INCLUDE_DIR")
    if candidate_raw:
        cand = Path(candidate_raw).resolve()
        if not (cand / "openxr.h").is_file():
            raise DevToolError(f"OpenXR header not found at {cand / 'openxr.h'}")
        return cand

    sys_dir = Path("/usr/include/openxr")
    if (sys_dir / "openxr.h").is_file():
        return sys_dir

    xr_pkgs = (vm_manifest.get("xr_profile") or {}).get("packages") or []
    oxr_spec = next((p for p in xr_pkgs if isinstance(p, dict) and p.get("name") == "openxr"), None)
    if not isinstance(oxr_spec, dict):
        raise DevToolError("OpenXR headers not found in /usr/include/openxr and manifest lacks openxr pkg")
    pkg_path = _resolve_input_file(
        inputs_dir,
        str(oxr_spec["filename"]),
        ("holo", "packages", "overpressure", "p4", str(oxr_spec.get("repo", "extra"))),
    )
    if pkg_path is None:
        raise DevToolError(
            "OpenXR headers not found in /usr/include/openxr and pinned openxr package is missing in --inputs-dir"
        )
    return _extract_openxr_headers_from_pkg(
        pkg_path,
        expected_size=int(oxr_spec["size"]),
        expected_sha256=str(oxr_spec["sha256"]),
        out_openxr_dir=scratch_dir / "oxr-headers" / "openxr",
    )


def _check_vm_inputs_present(
    *,
    repo_root: Path,
    vm_manifest: dict[str, Any],
    inputs_dir: Path,
    kernel_profile: str,
    kernel_override: str | None,
    enable_xr: bool,
    steamframe: bool = False,
    require_xr_runtime: bool = False,
) -> list[str]:
    missing: list[str] = []
    seen: set[str] = set()

    def require_file(fname: str, subdirs: tuple[str, ...]) -> None:
        if fname in seen:
            return
        seen.add(fname)
        if _resolve_input_file(inputs_dir, fname, subdirs) is None:
            missing.append(fname)

    if not kernel_override:
        if kernel_profile == "default":
            kspec = vm_manifest.get("kernel")
        else:
            kspec = (vm_manifest.get("alternate_kernels") or {}).get(kernel_profile)
        if not isinstance(kspec, dict):
            raise DevToolError(f"Unknown kernel profile {kernel_profile!r}")
        require_file(str(kspec["filename"]), ("kernel",))

    if not steamframe:
        pkgs = list(vm_manifest.get("packages") or [])
        if enable_xr:
            pkgs.extend((vm_manifest.get("xr_profile") or {}).get("packages") or [])
        for pkg in pkgs:
            fname = str(pkg["filename"])
            repo = str(pkg.get("repo", ""))
            require_file(fname, ("holo", "packages", "overpressure", "p4", repo))
        return missing

    # Joint --root-mode ext4 --steamframe dependency set:
    # 34 files for --no-xr (kernel + 19 Frame systemd pkgs + BusyBox + 12 target pkgs + SHA256SUMS),
    # 37 files for XR (adds openxr, jsoncpp, vulkan-icd-loader). Old Holo bash-5.3.3-2 and
    # filesystem-2025.10.12-1 are intentionally NOT required (Frame Bash & filesystem win).
    sf_data = _load_fixed_json(repo_root, STEAMFRAME_SYSTEMD_MANIFEST_REL)
    for pkg in sf_data.get("packages") or []:
        fname = str(pkg["filename"])
        repo = str(pkg.get("repo", ""))
        require_file(fname, ("holo", "packages", "overpressure", "p4", repo))

    for pkg in vm_manifest.get("packages") or []:
        if pkg.get("name") == "busybox":
            require_file(str(pkg["filename"]), ("holo", "packages", "overpressure", "p4", str(pkg.get("repo", ""))))

    target_mod = _load_fixed_python_module(repo_root, TARGET_CATALOG_REL, "target catalog")
    for pkg in getattr(target_mod, "CURATED_PACKAGES", ()):
        require_file(str(pkg.filename), ("overpressure", "packages", "p4"))
    require_file("SHA256SUMS", ("overpressure", "packages", "p4"))

    if enable_xr:
        for pkg in (vm_manifest.get("xr_profile") or {}).get("packages") or []:
            fname = str(pkg["filename"])
            repo = str(pkg.get("repo", ""))
            require_file(fname, ("holo", "packages", "overpressure", "p4", repo))
        xr_diag_mod = _load_fixed_python_module(repo_root, XR_MONADO_DIAG_REL, "xr monado diagnostic")
        vk_pin = getattr(xr_diag_mod, "VULKAN_ICD_LOADER_DELTA_PIN", None)
        if not isinstance(vk_pin, dict) or not vk_pin.get("filename"):
            raise DevToolError("Shipped xr monado diagnostic VULKAN_ICD_LOADER_DELTA_PIN is invalid")
        require_file(
            str(vk_pin["filename"]),
            ("holo", "packages", "overpressure", "p4", str(vk_pin.get("repo", "extra"))),
        )
        if require_xr_runtime:
            for rel_manifest in (XR_DRIVER_MANIFEST_REL, XR_MONADO_BASALT_DELTA_REL):
                manifest_data = _load_fixed_json(repo_root, rel_manifest)
                for pkg in manifest_data.get("packages") or []:
                    fname = str(pkg["filename"])
                    repo = str(pkg.get("repo", ""))
                    require_file(fname, ("holo", "packages", "overpressure", "p4", repo))

    return missing


def _compile_xr_artifacts_in_scratch(
    *,
    repo_root: Path,
    scratch_dir: Path,
    openxr_include_dir: Path,
    zig_bin: str,
    make_bin: str | None,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> tuple[Path, Path]:
    """Cross-compile xr/ ARM64 probe + mock runtime strictly inside `scratch_dir`."""
    xr_dir = (repo_root / "xr").resolve(strict=True)
    xr_out = scratch_dir / "xr-out"
    zig_local = scratch_dir / "zig-local"
    zig_global = scratch_dir / "zig-global"
    xr_out.mkdir(parents=True, exist_ok=True)
    zig_local.mkdir(parents=True, exist_ok=True)
    zig_global.mkdir(parents=True, exist_ok=True)

    build_env = os.environ.copy()
    build_env["ZIG_LOCAL_CACHE_DIR"] = str(zig_local)
    build_env["ZIG_GLOBAL_CACHE_DIR"] = str(zig_global)

    oxr_inc_parent = xr_out / "oxr_inc"
    probe_bin = xr_out / "frico-xr-probe-aarch64"
    mock_lib = xr_out / "libfrico_mock_openxr_runtime.so"

    if make_bin:
        probe_cmd = [
            make_bin,
            "-C",
            str(xr_dir),
            "linux-arm64",
            f"OUT_DIR={xr_out}",
            f"OPENXR_INCLUDE_DIR={openxr_include_dir}",
            f"ZIG={zig_bin}",
        ]
    else:
        oxr_inc_parent.mkdir(parents=True, exist_ok=True)
        os.symlink(openxr_include_dir, oxr_inc_parent / "openxr")
        probe_cmd = [
            zig_bin,
            "cc",
            "-target",
            "aarch64-linux-gnu.2.31",
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wpedantic",
            "-O2",
            "-DFRICO_XR_DLOPEN_LOADER",
            f"-I{xr_dir / 'src'}",
            f"-I{oxr_inc_parent}",
            str(xr_dir / "src" / "frico_xr_probe.c"),
            str(xr_dir / "src" / "frico_xr_json.c"),
            str(xr_dir / "src" / "main_linux.c"),
            "-ldl",
            "-o",
            str(probe_bin),
        ]

    res = runner(probe_cmd, env=build_env, capture_output=True, text=True, check=False)
    if res.returncode != 0:
        detail = (res.stderr or res.stdout or "").strip()
        raise DevToolError(f"Failed cross-compiling xr/ ARM64 probe (rc={res.returncode}): {detail}")

    # `make -C xr linux-arm64` already creates `<xr_out>/oxr_inc/openxr`; ensure it exists for direct mocks too.
    if not (oxr_inc_parent / "openxr").exists():
        oxr_inc_parent.mkdir(parents=True, exist_ok=True)
        os.symlink(openxr_include_dir, oxr_inc_parent / "openxr")

    mock_cmd = [
        zig_bin,
        "cc",
        "-target",
        "aarch64-linux-gnu.2.31",
        "-std=c11",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-Wpedantic",
        "-O2",
        "-shared",
        "-fPIC",
        "-fvisibility=hidden",
        f"-I{oxr_inc_parent}",
        str(xr_dir / "tests" / "mock_openxr_runtime.c"),
        "-o",
        str(mock_lib),
    ]
    res_mock = runner(mock_cmd, env=build_env, capture_output=True, text=True, check=False)
    if res_mock.returncode != 0:
        detail = (res_mock.stderr or res_mock.stdout or "").strip()
        raise DevToolError(
            f"Failed cross-compiling xr/ ARM64 mock OpenXR runtime (rc={res_mock.returncode}): {detail}"
        )

    return probe_bin, mock_lib


def run_vm_boot(
    *,
    inputs_dir: Path,
    repo_root: Path = REPO_ROOT,
    kernel_profile: str = "phoenix-7.2-15",
    steamframe: bool = False,
    enable_xr: bool = True,
    verify_only: bool = False,
    output_format: str = "text",
    workdir: Path | None = None,
    openxr_include_dir: str | None = None,
    zig_bin: str | None = None,
    make_bin: str | None = None,
    qemu_bin: str | None = None,
    cpu: str | None = None,
    memory_mb: int | None = None,
    smp: int | None = None,
    timeout: float | None = None,
    probe_mode: str = "normal",
    include_console: bool = False,
    kernel_override: str | None = None,
    allow_unpinned_kernel: bool = False,
    xr_driver_probe_bin: str | None = None,
    runner: Callable[..., subprocess.CompletedProcess[Any]] = subprocess.run,
) -> int:
    """Offline verify/boot the ARM64 system VM (baseline initramfs or joint ext4 --steamframe)."""
    if steamframe:
        if allow_unpinned_kernel:
            raise DevToolError("--allow-unpinned-kernel is not allowed with --steamframe")
        if kernel_profile != "phoenix-7.2-15":
            raise DevToolError(
                "--steamframe requires --kernel-profile phoenix-7.2-15 (generic Debian kernel is not allowed)"
            )

    driver_probe_abs: Path | None = None
    if xr_driver_probe_bin is not None:
        if not (steamframe and enable_xr):
            raise DevToolError(
                "--xr-driver-probe-bin requires --steamframe with XR enabled (omit --no-xr)"
            )
        probe_raw = Path(xr_driver_probe_bin)
        if probe_raw.is_symlink():
            raise DevToolError(f"Refusing symlink --xr-driver-probe-bin: {probe_raw}")
        if not probe_raw.is_file():
            raise DevToolError(f"--xr-driver-probe-bin file not found: {probe_raw}")
        driver_probe_abs = Path(os.path.abspath(str(probe_raw)))

    effective_timeout = timeout if timeout is not None else (60.0 if steamframe else 30.0)
    if not math.isfinite(effective_timeout) or effective_timeout < 1.0 or effective_timeout > 120.0:
        raise DevToolError("--timeout must be a finite number between 1 and 120 seconds")
    if memory_mb is not None and (memory_mb < 128 or memory_mb > 1024):
        raise DevToolError("--memory-mb must be between 128 and 1024")
    if smp is not None and (smp < 1 or smp > 4):
        raise DevToolError("--smp must be between 1 and 4")

    if steamframe and driver_probe_abs is not None:
        fetch_hint = (
            "  python3 tools/frico_dev.py fetch-inputs --dest /path/outside/repo "
            "--steamframe --include xr-runtime"
        )
    elif steamframe:
        fetch_hint = "  python3 tools/frico_dev.py fetch-inputs --dest /path/outside/repo --steamframe"
    else:
        fetch_hint = (
            f"  python3 tools/frico_dev.py fetch-inputs --dest /path/outside/repo "
            f"--kernel-profile {kernel_profile}"
        )

    if not inputs_dir.is_dir():
        raise DevToolError(
            f"Offline inputs directory not found: {inputs_dir}\n"
            "Supply the pinned FOSS inputs manually, or explicitly run:\n"
            f"{fetch_hint}"
        )

    vm_manifest = _load_fixed_json(repo_root, VM_MANIFEST_REL)
    missing = _check_vm_inputs_present(
        repo_root=repo_root,
        vm_manifest=vm_manifest,
        inputs_dir=inputs_dir,
        kernel_profile=kernel_profile,
        kernel_override=kernel_override,
        enable_xr=enable_xr,
        steamframe=steamframe,
        require_xr_runtime=driver_probe_abs is not None,
    )
    if missing:
        if output_format == "json":
            print(
                json.dumps(
                    {
                        "stage": "verify-inputs",
                        "passed": False,
                        "overall_passed": False,
                        "steamframe": steamframe,
                        "root_mode": "ext4" if steamframe else "initramfs",
                        "kernel_profile": kernel_profile,
                        "enable_xr": enable_xr,
                        "missing_inputs": missing,
                        "errors": [f"Missing pinned offline input {name!r} in {inputs_dir}" for name in missing],
                    },
                    indent=2,
                )
            )
            return 2
        missing_list = ", ".join(missing)
        raise DevToolError(
            f"Missing pinned offline input(s) in {inputs_dir}: {missing_list}\n"
            "Provide these pinned FOSS files manually, or stage them explicitly into a new private "
            "directory outside the repository:\n"
            f"{fetch_hint}"
        )

    workdir_parent: Path | None = None
    if workdir is not None:
        workdir_parent = Path(os.path.abspath(str(workdir)))
        canonical_repo = repo_root.resolve(strict=True)
        canonical_wd, _anc, _missing = _canonical_path_for_check(workdir_parent)
        if canonical_wd == canonical_repo or canonical_wd.is_relative_to(canonical_repo):
            raise DevToolError(f"--workdir must be outside the repository tree: {workdir_parent}")
        workdir_parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="frico-vm-boot-", dir=workdir_parent) as tmp_str:
        scratch_dir = Path(tmp_str)
        os.chmod(scratch_dir, 0o700)

        probe_bin: Path | None = None
        mock_lib: Path | None = None
        if enable_xr:
            resolved_zig = zig_bin or shutil.which("zig")
            if not resolved_zig:
                raise DevToolError(
                    "Missing `zig` compiler required to cross-compile xr/ ARM64 probe + mock runtime"
                )
            resolved_make = make_bin if make_bin is not None else shutil.which("make")
            resolved_oxr_dir = _resolve_openxr_headers(
                explicit_dir=openxr_include_dir,
                inputs_dir=inputs_dir,
                vm_manifest=vm_manifest,
                scratch_dir=scratch_dir,
            )
            probe_bin, mock_lib = _compile_xr_artifacts_in_scratch(
                repo_root=repo_root,
                scratch_dir=scratch_dir,
                openxr_include_dir=resolved_oxr_dir,
                zig_bin=resolved_zig,
                make_bin=resolved_make,
                runner=runner,
            )

        vm_work = scratch_dir / "vm-work"
        vm_work.mkdir(mode=0o700, exist_ok=True)

        vm_subcmd = "verify-inputs" if verify_only else "run"
        vm_cmd: list[str] = [
            sys.executable,
            "-m",
            "frico_vm",
            vm_subcmd,
            "--inputs-dir",
            str(inputs_dir),
            "--kernel-profile",
            kernel_profile,
            "--format",
            output_format,
        ]
        if steamframe:
            vm_cmd.extend(["--root-mode", "ext4", "--steamframe"])
        if kernel_override:
            vm_cmd.extend(["--kernel", kernel_override])
        if allow_unpinned_kernel:
            vm_cmd.append("--allow-unpinned-kernel")
        if enable_xr:
            assert probe_bin is not None and mock_lib is not None
            vm_cmd.extend(
                [
                    "--enable-xr",
                    "--xr-probe-bin",
                    str(probe_bin),
                    "--xr-mock-runtime",
                    str(mock_lib),
                ]
            )
            if driver_probe_abs is not None:
                vm_cmd.extend(["--xr-driver-probe-bin", str(driver_probe_abs)])
        if not verify_only:
            vm_cmd.extend(
                ["--workdir", str(vm_work), "--timeout", str(effective_timeout), "--probe-mode", probe_mode]
            )
            if qemu_bin:
                vm_cmd.extend(["--qemu-bin", qemu_bin])
            if cpu:
                vm_cmd.extend(["--cpu", cpu])
            if memory_mb is not None:
                vm_cmd.extend(["--memory-mb", str(memory_mb)])
            if smp is not None:
                vm_cmd.extend(["--smp", str(smp)])
            if include_console:
                vm_cmd.append("--include-console")

        vm_env = os.environ.copy()
        vm_env["PYTHONPATH"] = str((repo_root / "vm").resolve())
        vm_env["PYTHONDONTWRITEBYTECODE"] = "1"

        res = runner(vm_cmd, cwd=str(repo_root), env=vm_env, check=False)
        return int(res.returncode)


def run_native_build(
    *,
    inputs_dir: Path,
    output_dir: Path,
    repo_root: Path = REPO_ROOT,
    work_dir: Path | None = None,
    base_dir: Path | None = None,
    include_manager_profile: bool = False,
    include_standalone_session: bool = False,
    include_wifi: bool = False,
    include_audio: bool = False,
    assemble_rootfs: bool = False,
    output_format: str = "text",
    runner: Callable[..., subprocess.CompletedProcess[Any]] = subprocess.run,
) -> int:
    """Offline pass-through to `frico_native build` (never activates services or auto-replaces stock files)."""
    if not inputs_dir.is_dir():
        raise DevToolError(
            f"Offline native inputs directory not found: {inputs_dir}\n"
            "Supply the pinned FOSS inputs manually, or explicitly run:\n"
            "  python3 tools/frico_dev.py fetch-inputs --dest /path/outside/repo --native"
        )
    if assemble_rootfs and base_dir is None:
        raise DevToolError("--assemble-rootfs requires --base-dir")
    if include_audio and base_dir is None:
        raise DevToolError("--include-audio requires --base-dir")

    # Enforce fresh private destination strictly outside the repository before invoking frico_native.
    out_abs, _anc, _missing = _validate_outside_repo_dest(output_dir, repo_root)

    cmd: list[str] = [
        sys.executable,
        "-m",
        "frico_native",
        "build",
        "--inputs-dir",
        str(inputs_dir),
        "--output",
        str(out_abs),
        "--format",
        output_format,
    ]
    if work_dir is not None:
        wd_abs = Path(os.path.abspath(str(work_dir)))
        canonical_repo = repo_root.resolve(strict=True)
        canonical_wd, _wanc, _wmiss = _canonical_path_for_check(wd_abs)
        if canonical_wd == canonical_repo or canonical_wd.is_relative_to(canonical_repo):
            raise DevToolError(f"--work-dir must be outside the repository tree: {wd_abs}")
        cmd.extend(["--work-dir", str(wd_abs)])
    if base_dir is not None:
        cmd.extend(["--base-dir", str(base_dir)])
    if include_manager_profile:
        cmd.append("--include-manager-profile")
    if include_standalone_session:
        cmd.append("--include-standalone-session")
    if include_wifi:
        cmd.append("--include-wifi")
    if include_audio:
        cmd.append("--include-audio")
    if assemble_rootfs:
        cmd.append("--assemble-rootfs")

    env = os.environ.copy()
    env["PYTHONPATH"] = str((repo_root / "native" / "src").resolve())
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    res = runner(cmd, cwd=str(repo_root), env=env, check=False)
    return int(res.returncode)


def run_native_verify(
    *,
    bundle_dir: Path,
    repo_root: Path = REPO_ROOT,
    output_format: str = "text",
    runner: Callable[..., subprocess.CompletedProcess[Any]] = subprocess.run,
) -> int:
    """Strictly read-only offline pass-through to `frico_native verify`."""
    cmd = [
        sys.executable,
        "-m",
        "frico_native",
        "verify",
        str(bundle_dir),
        "--format",
        output_format,
    ]
    env = os.environ.copy()
    env["PYTHONPATH"] = str((repo_root / "native" / "src").resolve())
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    res = runner(cmd, cwd=str(repo_root), env=env, check=False)
    return int(res.returncode)


def run_native_boot(
    *,
    bundle_dir: Path,
    inputs_dir: Path,
    repo_root: Path = REPO_ROOT,
    ext4_image: Path | None = None,
    ext4_manifest: Path | None = None,
    xr_probe_bin: str | None = None,
    xr_driver_probe_bin: str | None = None,
    ephemeral_overlay: bool = False,
    verify_only: bool = False,
    workdir: Path | None = None,
    qemu_bin: str | None = None,
    cpu: str | None = None,
    memory_mb: int | None = None,
    smp: int | None = None,
    timeout: float | None = None,
    probe_mode: str = "normal",
    nonce: str | None = None,
    include_console: bool = False,
    output_format: str = "text",
    runner: Callable[..., subprocess.CompletedProcess[Any]] = subprocess.run,
) -> int:
    """Offline pass-through to `frico_vm native-boot` (external ephemeral initramfs, zero disk mutation)."""
    if bundle_dir.is_symlink():
        raise DevToolError(f"Refusing symlink --bundle-dir: {bundle_dir}")
    if not bundle_dir.is_dir():
        raise DevToolError(f"Offline native bundle directory not found: {bundle_dir}")

    if inputs_dir.is_symlink():
        raise DevToolError(f"Refusing symlink --inputs-dir: {inputs_dir}")
    if not inputs_dir.is_dir():
        raise DevToolError(
            f"Offline bootstrap inputs directory not found: {inputs_dir}\n"
            "Supply pinned Holo Core busybox + glibc archives manually, or explicitly run:\n"
            "  python3 tools/frico_dev.py fetch-inputs --dest /path/outside/repo --steamframe"
        )

    if (ext4_image is None) != (ext4_manifest is None):
        raise DevToolError("--ext4-image and --ext4-manifest must be provided together")
    ext4_img_abs: Path | None = None
    ext4_man_abs: Path | None = None
    if ext4_image is not None and ext4_manifest is not None:
        if ext4_image.is_symlink():
            raise DevToolError(f"Refusing symlink --ext4-image: {ext4_image}")
        if not ext4_image.is_file():
            raise DevToolError(f"--ext4-image file not found: {ext4_image}")
        if ext4_manifest.is_symlink():
            raise DevToolError(f"Refusing symlink --ext4-manifest: {ext4_manifest}")
        if not ext4_manifest.is_file():
            raise DevToolError(f"--ext4-manifest file not found: {ext4_manifest}")
        ext4_img_abs = Path(os.path.abspath(str(ext4_image)))
        ext4_man_abs = Path(os.path.abspath(str(ext4_manifest)))

    xr_probe_abs: Path | None = None
    if xr_probe_bin is not None:
        raw_p = Path(xr_probe_bin)
        if raw_p.is_symlink():
            raise DevToolError(f"Refusing symlink --xr-probe-bin: {raw_p}")
        if not raw_p.is_file():
            raise DevToolError(f"--xr-probe-bin file not found: {raw_p}")
        xr_probe_abs = Path(os.path.abspath(str(raw_p)))

    driver_probe_abs: Path | None = None
    if xr_driver_probe_bin is not None:
        raw_dp = Path(xr_driver_probe_bin)
        if raw_dp.is_symlink():
            raise DevToolError(f"Refusing symlink --xr-driver-probe-bin: {raw_dp}")
        if not raw_dp.is_file():
            raise DevToolError(f"--xr-driver-probe-bin file not found: {raw_dp}")
        driver_probe_abs = Path(os.path.abspath(str(raw_dp)))

    if probe_mode not in ("normal", "force-fail"):
        raise DevToolError(f"Invalid --probe-mode {probe_mode!r}; expected 'normal' or 'force-fail'")
    if timeout is not None and (not math.isfinite(timeout) or timeout < 1.0 or timeout > 120.0):
        raise DevToolError("--timeout must be a finite number between 1 and 120 seconds")
    if memory_mb is not None and (memory_mb < 128 or memory_mb > 1024):
        raise DevToolError("--memory-mb must be between 128 and 1024")
    if smp is not None and (smp < 1 or smp > 4):
        raise DevToolError("--smp must be between 1 and 4")
    if nonce is not None and (
        not nonce or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in nonce)
    ):
        raise DevToolError("--nonce must be a non-empty token without whitespace or control characters")

    wd_abs: Path | None = None
    if workdir is not None:
        if workdir.is_symlink():
            raise DevToolError(f"Refusing symlink --workdir: {workdir}")
        wd_abs = Path(os.path.abspath(str(workdir)))
        canonical_repo = repo_root.resolve(strict=True)
        canonical_wd, _wanc, _wmiss = _canonical_path_for_check(wd_abs)
        if canonical_wd == canonical_repo or canonical_wd.is_relative_to(canonical_repo):
            raise DevToolError(f"--workdir must be outside the repository tree: {wd_abs}")

    cmd: list[str] = [
        sys.executable,
        "-m",
        "frico_vm",
        "native-boot",
        "--bundle-dir",
        str(Path(os.path.abspath(str(bundle_dir)))),
        "--inputs-dir",
        str(Path(os.path.abspath(str(inputs_dir)))),
        "--format",
        output_format,
    ]
    if ext4_img_abs is not None and ext4_man_abs is not None:
        cmd.extend(["--ext4-image", str(ext4_img_abs), "--ext4-manifest", str(ext4_man_abs)])
    if xr_probe_abs is not None:
        cmd.extend(["--xr-probe-bin", str(xr_probe_abs)])
    if driver_probe_abs is not None:
        cmd.extend(["--xr-driver-probe-bin", str(driver_probe_abs)])
    if ephemeral_overlay:
        cmd.append("--ephemeral-overlay")
    if verify_only:
        cmd.append("--verify-only")
    else:
        if wd_abs is not None:
            cmd.extend(["--workdir", str(wd_abs)])
        if qemu_bin:
            cmd.extend(["--qemu-bin", qemu_bin])
        if cpu:
            cmd.extend(["--cpu", cpu])
        if memory_mb is not None:
            cmd.extend(["--memory-mb", str(memory_mb)])
        if smp is not None:
            cmd.extend(["--smp", str(smp)])
        if timeout is not None:
            cmd.extend(["--timeout", str(timeout)])
        if probe_mode != "normal":
            cmd.extend(["--probe-mode", probe_mode])
        if nonce is not None:
            cmd.extend(["--nonce", nonce])
        if include_console:
            cmd.append("--include-console")

    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env["PYTHONPATH"] = str((repo_root / "vm").resolve())
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    res = runner(cmd, cwd=str(repo_root), env=env, check=False)
    return int(res.returncode)


def _normalize_clean_base_inputs_dirs(
    inputs_dir: Path | list[Path] | tuple[Path, ...],
    *,
    profile: str,
) -> list[Path]:
    raw_dirs: list[Path] = [inputs_dir] if isinstance(inputs_dir, Path) else list(inputs_dir)
    if not raw_dirs:
        raise DevToolError("At least one --inputs-dir path is required")
    if profile == "minimal":
        hint = "  python3 tools/frico_dev.py fetch-inputs --dest /path/outside/repo --steamframe"
    elif profile == "pico4-runtime":
        hint = (
            "  python3 tools/frico_dev.py fetch-inputs --dest /path/outside/repo "
            "--steamframe --native --include pico4-runtime"
        )
    else:
        hint = (
            "  python3 tools/frico_dev.py fetch-inputs --dest /path/outside/repo "
            "--steamframe --include xr-runtime"
        )
    deduped: list[Path] = []
    seen_resolved: set[Path] = set()
    for d in raw_dirs:
        if d.is_symlink():
            raise DevToolError(f"Refusing symlink --inputs-dir: {d}")
        if not d.is_dir():
            raise DevToolError(
                f"Offline clean-base inputs directory not found: {d}\n"
                "Supply the pinned FOSS inputs manually, or explicitly run:\n"
                f"{hint}"
            )
        resolved = d.resolve(strict=True)
        if resolved not in seen_resolved:
            seen_resolved.add(resolved)
            deduped.append(Path(os.path.abspath(str(d))))
    return deduped


def run_clean_base_plan(
    *,
    inputs_dir: Path | list[Path] | tuple[Path, ...],
    profile: str = "minimal",
    output_format: str = "text",
    repo_root: Path = REPO_ROOT,
    runner: Callable[..., subprocess.CompletedProcess[Any]] = subprocess.run,
) -> int:
    """Strictly read-only offline pass-through to `frico_system_base plan` (repeatable --inputs-dir)."""
    if profile not in CLEAN_BASE_PROFILES:
        raise DevToolError(
            f"Unknown clean-base profile {profile!r}; supported choices: {', '.join(CLEAN_BASE_PROFILES)}"
        )
    input_dirs = _normalize_clean_base_inputs_dirs(inputs_dir, profile=profile)
    cmd = [sys.executable, "-m", "frico_system_base", "plan"]
    for d in input_dirs:
        cmd.extend(["--inputs-dir", str(d)])
    cmd.extend(["--profile", profile, "--format", output_format])
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env["PYTHONPATH"] = str((repo_root / "system" / "base" / "src").resolve())
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    res = runner(cmd, cwd=str(repo_root), env=env, check=False)
    return int(res.returncode)


def run_clean_base_build(
    *,
    inputs_dir: Path | list[Path] | tuple[Path, ...],
    output_dir: Path,
    profile: str = "minimal",
    output_format: str = "text",
    repo_root: Path = REPO_ROOT,
    runner: Callable[..., subprocess.CompletedProcess[Any]] = subprocess.run,
) -> int:
    """Offline pass-through to `frico_system_base build` into a fresh private directory outside repo."""
    if profile not in CLEAN_BASE_PROFILES:
        raise DevToolError(
            f"Unknown clean-base profile {profile!r}; supported choices: {', '.join(CLEAN_BASE_PROFILES)}"
        )
    input_dirs = _normalize_clean_base_inputs_dirs(inputs_dir, profile=profile)
    out_abs, _anc, _missing = _validate_outside_repo_dest(output_dir, repo_root)
    cmd = [sys.executable, "-m", "frico_system_base", "build"]
    for d in input_dirs:
        cmd.extend(["--inputs-dir", str(d)])
    cmd.extend(["--output", str(out_abs), "--profile", profile, "--format", output_format])
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env["PYTHONPATH"] = str((repo_root / "system" / "base" / "src").resolve())
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    res = runner(cmd, cwd=str(repo_root), env=env, check=False)
    return int(res.returncode)


def run_clean_base_verify(
    *,
    output_dir: Path,
    output_format: str = "text",
    repo_root: Path = REPO_ROOT,
    runner: Callable[..., subprocess.CompletedProcess[Any]] = subprocess.run,
) -> int:
    """Strictly read-only offline pass-through to `frico_system_base verify`."""
    cmd = [
        sys.executable,
        "-m",
        "frico_system_base",
        "verify",
        str(output_dir),
        "--format",
        output_format,
    ]
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env["PYTHONPATH"] = str((repo_root / "system" / "base" / "src").resolve())
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    res = runner(cmd, cwd=str(repo_root), env=env, check=False)
    return int(res.returncode)


def run_python_suites(
    *,
    repo_root: Path = REPO_ROOT,
    selected: list[str] | None = None,
    verbose: bool = False,
    list_only: bool = False,
    runner: Callable[..., subprocess.CompletedProcess[Any]] = subprocess.run,
    stream: Any = None,
) -> int:
    """Run existing offline Python unittest suites, each in its own isolated PYTHONPATH."""
    out = stream if stream is not None else sys.stdout
    suite_map = {s.name: s for s in PYTHON_TEST_SUITES}

    if selected:
        suites: list[PythonTestSuite] = []
        seen: set[str] = set()
        for name in selected:
            if name not in suite_map:
                raise DevToolError(
                    f"Unknown Python suite {name!r}; available: {', '.join(suite_map)}"
                )
            if name not in seen:
                suites.append(suite_map[name])
                seen.add(name)
    else:
        suites = [suite for suite in PYTHON_TEST_SUITES if list_only or not suite.opt_in]

    if list_only:
        for suite in suites:
            pypath = os.pathsep.join(suite.pythonpath_parts)
            pat = f" -p {suite.pattern}" if suite.pattern else ""
            opt_in = " (opt-in)" if suite.opt_in else ""
            print(f"{suite.name:15s} PYTHONPATH={pypath:28s} discover{pat} -s {suite.test_dir}{opt_in}", file=out)
        return 0

    failures: list[str] = []
    for suite in suites:
        resolved_pypath = os.pathsep.join(str((repo_root / p).resolve()) for p in suite.pythonpath_parts)
        env = os.environ.copy()
        env.pop("PYTHONPATH", None)
        for live_var in _LIVE_TEST_ENV_VARS_TO_STRIP:
            env.pop(live_var, None)
        env["PYTHONPATH"] = resolved_pypath
        env["PYTHONDONTWRITEBYTECODE"] = "1"

        cmd = [sys.executable, "-m", "unittest", "discover"]
        if suite.pattern:
            cmd.extend(["-p", suite.pattern])
        cmd.extend(["-s", suite.test_dir])
        if verbose:
            cmd.append("-v")

        print(f"==> [{suite.name}] PYTHONPATH={os.pathsep.join(suite.pythonpath_parts)}", file=out, flush=True)
        res = runner(cmd, cwd=str(repo_root), env=env, check=False)
        if res.returncode != 0:
            failures.append(suite.name)

    if failures:
        print(f"FAILED Python suite(s): {', '.join(failures)}", file=out)
        return 1
    print(f"OK: {len(suites)} isolated offline Python suite(s) passed.", file=out)
    return 0


def _cmd_test(args: argparse.Namespace) -> int:
    return run_python_suites(
        selected=args.suite or None,
        verbose=args.verbose,
        list_only=args.list,
    )


def _cmd_fetch_inputs(args: argparse.Namespace) -> int:
    progress_cb = None if args.format == "json" else (lambda msg: print(msg, file=sys.stderr, flush=True))
    result = stage_inputs(
        dest=Path(args.dest),
        kernel_profile=args.kernel_profile,
        include_xr=not args.no_xr,
        include_system_subset=args.include_system_subset,
        include_steamframe=args.steamframe,
        include_native=args.native,
        include_network_delta=args.network_delta,
        include_pico4_runtime_delta=args.pico4_runtime_delta,
        includes=args.include or None,
        timeout=args.timeout,
        dry_run=args.dry_run,
        progress_cb=progress_cb,
    )
    if args.format == "json":
        print(json.dumps(result, indent=2))
        return 0

    if result["mode"] == "dry-run":
        print(f"Dry-run staging plan ({result['file_count']} pinned public FOSS files):")
        print(f"  Destination : {result['dest']} (must be a new private dir outside repo)")
        for item in result["files"]:
            sz = f"{item['expected_size']} B" if item["expected_size"] else f"<= {item['max_bytes']} B"
            rel = item.get("relative_path", item["filename"])
            print(f"  - [{item['role']}] {rel} ({sz}, {', '.join(item['licenses'])})")
            print(f"      URL     : {item['url']}")
            print(f"      SHA-256 : {item['sha256']}")
        print("No network requests were made and no files were written.")
        return 0

    print(
        f"Staged {result['file_count']} verified public FOSS inputs ({result['total_bytes']} bytes) "
        f"into private directory: {result['dest']}"
    )
    print("No upstream files were executed, installed, or activated.")
    print("Next offline command(s):")
    if result.get("include_network_delta"):
        print(
            f"  python3 system/network/check_network.py verify-staged "
            f"--pkg-dir {result['dest']} --pkg-dir /path/to/existing-shared-inputs"
        )
        return 0
    if result.get("include_pico4_runtime_delta"):
        print(
            f"  python3 tools/frico_dev.py clean-base-plan --profile pico4-runtime "
            f"--inputs-dir /path/to/existing-shared-inputs --inputs-dir {result['dest']}"
        )
        return 0
    if (not result.get("include_native")) or result.get("include_steamframe"):
        sf_flag = " --steamframe" if result.get("include_steamframe") else ""
        print(
            f"  python3 tools/frico_dev.py vm-boot --inputs-dir {result['dest']} "
            f"--kernel-profile {result['kernel_profile']}{sf_flag}"
        )
    if result.get("include_native"):
        print(
            f"  python3 tools/frico_dev.py native-build --inputs-dir {result['dest']} "
            "--output /path/to/new-private-native-bundle"
        )
    if result.get("include_steamframe") or result.get("include_native"):
        print(
            f"  PYTHONPATH=target/src python3 -m frico_target plan "
            f"--pkg-dir {result['dest']} --sha256sums {result['dest']}/SHA256SUMS"
        )
    staged_includes = set(result.get("includes") or [])
    if "xr-driver" in staged_includes or "xr-runtime" in staged_includes or "xr-service" in staged_includes:
        print(
            f"  PYTHONPATH=xr/driver python3 -m frico_xr_driver verify-inputs --pkg-dir {result['dest']}"
        )
    if "xr-runtime" in staged_includes or "xr-service" in staged_includes:
        print(
            f"  PYTHONPATH=xr/driver python3 -m frico_xr_driver check-service-basalt "
            f"--pkg-dir {result['dest']} --work-dir /path/to/private-scratch"
        )
    if "xr-service" in staged_includes:
        print(
            f"  python3 xr/tools/real_monado_service_diag.py verify-inputs --inputs-dir {result['dest']} "
            "# emulation-only CPU Lavapipe; never stage in a native root"
        )
    if "turnip" in staged_includes:
        print(
            f"  make -C graphics test-arm64-guest GUEST_INPUTS_DIR={result['dest']} GUEST_PROFILE=turnip"
        )
    if "audio" in staged_includes:
        mm_hint = (
            f" --mismatch-pkg-dir {result['dest']}/{AUDIO_MISMATCH_SUBDIR}"
            if "audio-mismatch-fixtures" in staged_includes
            else ""
        )
        print(
            f"  python3 system/audio/check_audio_stack.py verify-sandbox "
            f"--pkg-dir {result['dest']}{mm_hint} --work-dir /path/to/private-scratch"
        )
    if "network" in staged_includes:
        print(
            f"  python3 system/network/check_network.py verify-staged --pkg-dir {result['dest']}"
        )
    if "pico4-runtime" in staged_includes or "gamescope" in staged_includes:
        print(
            f"  python3 tools/frico_dev.py clean-base-plan --inputs-dir {result['dest']} --profile pico4-runtime"
        )
    if "gamescope" in staged_includes:
        print(
            f"  PYTHONPATH=system/gamescope/src python3 -m frico_system_gamescope build "
            f"--inputs-dir {result['dest']} --base-dir /path/to/clean-base/base "
            "--output /path/to/new-private-gamescope-layer"
        )
    return 0


def _cmd_vm_boot(args: argparse.Namespace) -> int:
    return run_vm_boot(
        inputs_dir=Path(args.inputs_dir),
        kernel_profile=args.kernel_profile,
        steamframe=args.steamframe,
        enable_xr=not args.no_xr,
        verify_only=args.verify_only,
        output_format=args.format,
        workdir=Path(args.workdir) if args.workdir else None,
        openxr_include_dir=args.openxr_include_dir,
        zig_bin=args.zig_bin,
        qemu_bin=args.qemu_bin,
        cpu=args.cpu,
        memory_mb=args.memory_mb,
        smp=args.smp,
        timeout=args.timeout,
        probe_mode=args.probe_mode,
        include_console=args.include_console,
        kernel_override=args.kernel,
        allow_unpinned_kernel=args.allow_unpinned_kernel,
        xr_driver_probe_bin=args.xr_driver_probe_bin,
    )


def _cmd_clean_base_plan(args: argparse.Namespace) -> int:
    return run_clean_base_plan(
        inputs_dir=[Path(p) for p in args.inputs_dir],
        profile=args.profile,
        output_format=args.format,
    )


def _cmd_clean_base_build(args: argparse.Namespace) -> int:
    return run_clean_base_build(
        inputs_dir=[Path(p) for p in args.inputs_dir],
        output_dir=Path(args.output),
        profile=args.profile,
        output_format=args.format,
    )


def _cmd_clean_base_verify(args: argparse.Namespace) -> int:
    return run_clean_base_verify(
        output_dir=Path(args.output_dir),
        output_format=args.format,
    )


def _cmd_native_build(args: argparse.Namespace) -> int:
    return run_native_build(
        inputs_dir=Path(args.inputs_dir),
        output_dir=Path(args.output),
        work_dir=Path(args.work_dir) if args.work_dir else None,
        base_dir=Path(args.base_dir) if args.base_dir else None,
        include_manager_profile=args.include_manager_profile,
        include_standalone_session=args.include_standalone_session,
        include_wifi=args.include_wifi,
        include_audio=args.include_audio,
        assemble_rootfs=args.assemble_rootfs,
        output_format=args.format,
    )


def _cmd_native_verify(args: argparse.Namespace) -> int:
    return run_native_verify(
        bundle_dir=Path(args.bundle_dir),
        output_format=args.format,
    )


def _cmd_native_boot(args: argparse.Namespace) -> int:
    return run_native_boot(
        bundle_dir=Path(args.bundle_dir),
        inputs_dir=Path(args.inputs_dir),
        ext4_image=Path(args.ext4_image) if args.ext4_image else None,
        ext4_manifest=Path(args.ext4_manifest) if args.ext4_manifest else None,
        xr_probe_bin=args.xr_probe_bin,
        xr_driver_probe_bin=args.xr_driver_probe_bin,
        ephemeral_overlay=args.ephemeral_overlay,
        verify_only=args.verify_only,
        workdir=Path(args.workdir) if args.workdir else None,
        qemu_bin=args.qemu_bin,
        cpu=args.cpu,
        memory_mb=args.memory_mb,
        smp=args.smp,
        timeout=args.timeout,
        probe_mode=args.probe_mode,
        nonce=args.nonce,
        include_console=args.include_console,
        output_format=args.format,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="frico_dev.py",
        description=(
            "Compact Frico root developer entry points. Offline by default; "
            "only `fetch-inputs` explicitly downloads pinned public FOSS inputs."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_test = sub.add_parser(
        "test",
        help="Run isolated offline Python unittest suites with no live input requirements",
    )
    p_test.add_argument(
        "--suite",
        action="append",
        choices=[s.name for s in PYTHON_TEST_SUITES],
        help="Run only selected offline Python suite(s) (repeatable; opt-in suites require selection)",
    )
    p_test.add_argument("-v", "--verbose", action="store_true", help="Verbose unittest output")
    p_test.add_argument("--list", action="store_true", help="List isolated suites without running")
    p_test.set_defaults(func=_cmd_test)

    p_fetch = sub.add_parser(
        "fetch-inputs",
        help="Explicit opt-in: download pinned public FOSS inputs into a new private dir outside the repo",
    )
    p_fetch.add_argument(
        "--dest",
        required=True,
        help="New private destination directory strictly outside the repository (refuses existing paths)",
    )
    p_fetch.add_argument(
        "--kernel-profile",
        choices=("phoenix-7.2-15", "default"),
        default="phoenix-7.2-15",
        help="Shipped kernel profile to stage (default: phoenix-7.2-15)",
    )
    p_fetch.add_argument(
        "--no-xr",
        action="store_true",
        help="Skip the 3 optional Holo Core OpenXR packages",
    )
    p_fetch.add_argument(
        "--native",
        action="store_true",
        help=(
            "Stage native PICO 4 release inputs only (4 phoenix/7.2-15 kernel/DTB/config/version files "
            "using phoenix-7.2-15-Image.gz alias, 12 target/ packages, and SHA256SUMS; omits QEMU/Holo "
            "test deps unless combined with --steamframe)"
        ),
    )
    p_fetch.add_argument(
        "--network-delta",
        action="store_true",
        help=(
            "Stage ONLY the 20 network delta files from system/network/network_pins.json "
            "(19 network packages + packages.lock) into a separate dir for pairing with an existing "
            "shared inputs directory without duplicate downloads"
        ),
    )
    p_fetch.add_argument(
        "--pico4-runtime-delta",
        action="store_true",
        help=(
            "Stage ONLY the 25 pico4-runtime delta packages from frico_system_base profile-inputs "
            "(zero Lavapipe/emulation packages) into a separate dir for pairing with existing shared "
            "and network directories without duplicate downloads"
        ),
    )
    p_fetch.add_argument(
        "--steamframe",
        action="store_true",
        help=(
            "Stage the integrated virtual-boot FOSS set into one flat private dir: "
            "phoenix-7.2-15 kernel, vm/ base+XR+ext4 packages, 19 Steam Frame systemd "
            "packages (omitting Debian kernel), target/ 12 curated PICO 4 packages + SHA256SUMS, "
            "and xr/ vulkan-icd-loader dependency"
        ),
    )
    p_fetch.add_argument(
        "--include",
        action="append",
        choices=OPTIONAL_INCLUDES,
        help=(
            "Optional additive component(s) on --steamframe (repeatable): "
            "'xr-driver' (26 extra driver_monado.so closure pkgs), "
            "'xr-runtime' (xr-driver + 6 incremental monado-service/pico4-basalt linkage pkgs), "
            "'xr-service' (implies xr-runtime; adds emulation-only CPU Lavapipe/LLVM closure for "
            "isolated monado-service diagnostic—Lavapipe is for emulation only), "
            "'turnip' (Steam Frame Mesa Turnip ICD + Khronos loader closure, works alone or combined), "
            "'audio' (6 matching PipeWire 1:1.6.8/WirePlumber/ALSA pkgs), "
            "'audio-mismatch-fixtures' (requires --include audio; segregates 2 incompatible 1:1.4.9-1 "
            "diagnostic fixtures under diagnostic-fixtures/audio-mismatch-1.4.9/), "
            "'network' (19 QCA6390/NetworkManager/iwd/BlueZ delta pkgs + packages.lock + 6 reused "
            "sibling pins deduplicated cleanly with --native / xr-*), "
            "'pico4-runtime' (all 110 clean-base pico4-runtime FOSS packages via frico_system_base "
            "profile-inputs; combines cleanly with --steamframe --native and excludes emulation-only Lavapipe), "
            "'gamescope' (implies pico4-runtime; adds 48 optional ARM64 Gamescope/Xwayland/SDL3/EGL-Zink delta pkgs "
            "via frico_system_gamescope layer-inputs while reusing 5 base pins and excluding Lavapipe/SteamVR)"
        ),
    )
    p_fetch.add_argument(
        "--include-system-subset",
        action="store_true",
        help="Also stage the small pinned FOSS packages for system/recipes/pico4-foss-subset.recipe.json",
    )
    p_fetch.add_argument(
        "--timeout",
        type=float,
        default=60.0,
        help="Per-request network timeout in seconds (1..300, default: 60)",
    )
    p_fetch.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate destination and print exact pinned URLs/digests without network access",
    )
    p_fetch.add_argument("--format", choices=("text", "json"), default="text", help="Output format")
    p_fetch.set_defaults(func=_cmd_fetch_inputs)

    p_vm = sub.add_parser(
        "vm-boot",
        help="Offline: compile xr/ probe+mock in temp scratch and verify/boot QEMU ARM64 system VM",
    )
    p_vm.add_argument(
        "--inputs-dir",
        required=True,
        help="Directory holding already-supplied pinned FOSS kernel and Holo Core packages",
    )
    p_vm.add_argument(
        "--kernel-profile",
        choices=("phoenix-7.2-15", "default"),
        default="phoenix-7.2-15",
        help="Manifest kernel profile (default: phoenix-7.2-15)",
    )
    p_vm.add_argument(
        "--steamframe",
        action="store_true",
        help=(
            "Joint verified ext4 mode (--root-mode ext4 --steamframe): boot pinned phoenix-7.2-15 "
            "with Steam Frame systemd 257.7-2.2 PID 1, curated 12-package target/ overlay, and "
            "default OpenXR checks (simulation + no-runtime + real libopenxr_monado.so client ABI)"
        ),
    )
    p_vm.add_argument("--no-xr", action="store_true", help="Omit OpenXR probe/loader checks")
    p_vm.add_argument(
        "--xr-driver-probe-bin",
        help=(
            "Opt-in (requires --steamframe with XR enabled): path to compiled ARM64 "
            "frico-driver-smoke binary (OpenVR driver_monado.so + Basalt VIT + monado-service linkage)"
        ),
    )
    p_vm.add_argument(
        "--verify-only",
        action="store_true",
        help="Build xr/ in scratch (when XR enabled) and verify inputs without launching QEMU",
    )
    p_vm.add_argument("--workdir", help="Optional parent directory outside the repo for temp scratch")
    p_vm.add_argument("--openxr-include-dir", help="Explicit directory containing openxr.h")
    p_vm.add_argument("--zig-bin", help="Explicit zig compiler executable path")
    p_vm.add_argument("--qemu-bin", help="Explicit qemu-system-aarch64 executable path")
    p_vm.add_argument("--cpu", help="QEMU ARM64 CPU model (forwarded to frico_vm)")
    p_vm.add_argument("--memory-mb", type=int, help="Guest RAM in MiB (128..1024)")
    p_vm.add_argument("--smp", type=int, help="Guest vCPU count (1..4)")
    p_vm.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="QEMU timeout in seconds (1..120; defaults to 60 with --steamframe, 30 otherwise)",
    )
    p_vm.add_argument("--probe-mode", default="normal", help="Guest probe mode (normal|force-fail)")
    p_vm.add_argument("--include-console", action="store_true", help="Include raw guest serial console")
    p_vm.add_argument("--kernel", help="Explicit local ARM64 kernel Image/Image.gz path")
    p_vm.add_argument(
        "--allow-unpinned-kernel",
        action="store_true",
        help="Allow an unpinned local ARM64 kernel Image (still validates ARM64 header)",
    )
    p_vm.add_argument("--format", choices=("text", "json"), default="text", help="Output format")
    p_vm.set_defaults(func=_cmd_vm_boot)

    p_nb = sub.add_parser(
        "native-build",
        help="Offline: build a fresh private non-flashable native board bundle via frico_native",
    )
    p_nb.add_argument("--inputs-dir", required=True, help="Directory holding staged native kernel + target inputs")
    p_nb.add_argument("--output", required=True, help="New private output directory strictly outside the repo")
    p_nb.add_argument("--work-dir", "--workdir", dest="work_dir", help="Optional private scratch parent outside the repo")
    p_nb.add_argument("--base-dir", help="Optional offline prepared ARM64 base directory (read-only)")
    p_nb.add_argument(
        "--include-manager-profile",
        action="store_true",
        help="Opt-in: stage identity-only steamos-manager PICO 4 profile in separate overlay",
    )
    p_nb.add_argument(
        "--include-standalone-session",
        action="store_true",
        help=(
            "Opt-in (disabled by default; no service activation): stage guarded standalone "
            "Monado+Basalt user unit after verifying kernel/DTB power and pico4-power prerequisites "
            "(offline bundle only; not hardware-ready)"
        ),
    )
    p_nb.add_argument(
        "--include-wifi",
        action="store_true",
        help=(
            "Opt-in (no service activation or stock replacement): stage separate MIT NetworkManager "
            "iwd drop-in after verifying QCA6390 kernel/DTB, pico4-base, and optional --base-dir "
            "clean-base NetworkManager+iwd prerequisites"
        ),
    )
    p_nb.add_argument(
        "--include-audio",
        action="store_true",
        help=(
            "Opt-in (requires --base-dir; no activation or stock replacement): stage separate "
            "SPA_PLUGIN_DIR ALSA override after verifying clean-base PipeWire 1:1.6.8 runtime prerequisites"
        ),
    )
    p_nb.add_argument(
        "--assemble-rootfs",
        action="store_true",
        help="Opt-in (requires --base-dir): assemble combined private ext4 via frico_system",
    )
    p_nb.add_argument("--format", choices=("text", "json"), default="text", help="Output format")
    p_nb.set_defaults(func=_cmd_native_build)

    p_nv = sub.add_parser(
        "native-verify",
        help="Offline: strictly read-only verification of an existing native board bundle via frico_native",
    )
    p_nv.add_argument("bundle_dir", help="Existing frico_native bundle directory")
    p_nv.add_argument("--format", choices=("text", "json"), default="text", help="Output format")
    p_nv.set_defaults(func=_cmd_native_verify)

    p_nboot = sub.add_parser(
        "native-boot",
        help=(
            "Offline: boot a verified unmodified native board bundle + combined ext4 read-only in QEMU "
            "(external ephemeral initramfs, zero disk mutation, host emulation only)"
        ),
    )
    p_nboot.add_argument(
        "--bundle-dir",
        required=True,
        help="Existing verified private Frico native board bundle directory",
    )
    p_nboot.add_argument(
        "--inputs-dir",
        required=True,
        help="Directory holding pinned Holo Core busybox + glibc archives for external ephemeral initramfs only",
    )
    p_nboot.add_argument(
        "--ext4-image",
        help="Optional explicit clean native ext4 image path (requires --ext4-manifest)",
    )
    p_nboot.add_argument(
        "--ext4-manifest",
        help="Paired frico_system manifest JSON for --ext4-image",
    )
    p_nboot.add_argument(
        "--xr-probe-bin",
        help="Opt-in external ARM64 frico-xr-probe binary (staged strictly in ephemeral /run tmpfs)",
    )
    p_nboot.add_argument(
        "--xr-driver-probe-bin",
        help="Opt-in external ARM64 frico-driver-smoke binary (staged strictly in ephemeral /run tmpfs)",
    )
    p_nboot.add_argument(
        "--ephemeral-overlay",
        action="store_true",
        help=(
            "Opt-in: give only the QEMU guest an empty temporary RAM layer over the read-only disk "
            "for guest system services and an unprivileged launcher preflight (forwarded for both "
            "--verify-only and live; zero disk mutation, zero headset activity)"
        ),
    )
    p_nboot.add_argument(
        "--verify-only",
        action="store_true",
        help="Offline pre-check: verify native bundle, clean ext4, kernel pin, and bootstrap inputs without booting QEMU",
    )
    p_nboot.add_argument(
        "--workdir",
        "--work-dir",
        dest="workdir",
        help="Optional private scratch parent directory outside the repo for ephemeral bootstrap files",
    )
    p_nboot.add_argument("--qemu-bin", help="Explicit qemu-system-aarch64 executable path")
    p_nboot.add_argument("--cpu", help="QEMU ARM64 CPU model (forwarded to frico_vm)")
    p_nboot.add_argument("--memory-mb", type=int, help="Guest RAM in MiB (128..1024)")
    p_nboot.add_argument("--smp", type=int, help="Guest vCPU count (1..4)")
    p_nboot.add_argument("--timeout", type=float, default=None, help="QEMU timeout in seconds (1..120; default 60)")
    p_nboot.add_argument(
        "--probe-mode",
        choices=("normal", "force-fail"),
        default="normal",
        help="Guest probe mode (normal|force-fail)",
    )
    p_nboot.add_argument("--nonce", help="Explicit serial handshake nonce (forwarded to frico_vm)")
    p_nboot.add_argument("--include-console", action="store_true", help="Include raw guest serial console")
    p_nboot.add_argument("--format", choices=("text", "json"), default="text", help="Output format")
    p_nboot.set_defaults(func=_cmd_native_boot)

    p_cbp = sub.add_parser(
        "clean-base-plan",
        help="Offline: read-only verification of staged FOSS inputs for frico_system_base",
    )
    p_cbp.add_argument(
        "--inputs-dir",
        action="append",
        required=True,
        help="Directory holding staged FOSS archives (repeatable to combine shared + delta dirs read-only)",
    )
    p_cbp.add_argument(
        "--profile",
        choices=CLEAN_BASE_PROFILES,
        default="minimal",
        help="Clean base profile (minimal, xr-extended, or pico4-runtime)",
    )
    p_cbp.add_argument("--format", choices=("text", "json"), default="text", help="Output format")
    p_cbp.set_defaults(func=_cmd_clean_base_plan)

    p_cbb = sub.add_parser(
        "clean-base-build",
        help="Offline: build a fresh private clean ARM64 base tree outside the repo via frico_system_base",
    )
    p_cbb.add_argument(
        "--inputs-dir",
        action="append",
        required=True,
        help="Directory holding staged FOSS archives (repeatable to combine shared + delta dirs read-only)",
    )
    p_cbb.add_argument("--output", required=True, help="New private output directory strictly outside the repo")
    p_cbb.add_argument(
        "--profile",
        choices=CLEAN_BASE_PROFILES,
        default="minimal",
        help="Clean base profile (minimal, xr-extended, or pico4-runtime)",
    )
    p_cbb.add_argument("--format", choices=("text", "json"), default="text", help="Output format")
    p_cbb.set_defaults(func=_cmd_clean_base_build)

    p_cbv = sub.add_parser(
        "clean-base-verify",
        help="Offline: strictly read-only verification of an existing clean ARM64 base output",
    )
    p_cbv.add_argument("output_dir", help="Existing clean base directory containing manifest.json and base/")
    p_cbv.add_argument("--format", choices=("text", "json"), default="text", help="Output format")
    p_cbv.set_defaults(func=_cmd_clean_base_verify)

    return parser


def _expand_extra_args(argv: list[str]) -> list[str]:
    """Expand optional `--extra-args <str>` via POSIX shlex without shell evaluation."""
    if not argv:
        return argv
    out: list[str] = []
    extra_tokens: list[str] = []
    idx = 0
    while idx < len(argv):
        tok = argv[idx]
        if tok == "--extra-args":
            if idx + 1 >= len(argv):
                raise DevToolError("--extra-args requires a string argument")
            raw = argv[idx + 1]
            idx += 2
            if raw.strip():
                try:
                    extra_tokens.extend(shlex.split(raw, posix=True))
                except ValueError as exc:
                    raise DevToolError(f"Invalid quoting in --extra-args: {exc}") from exc
            continue
        if tok.startswith("--extra-args="):
            raw = tok.split("=", 1)[1]
            idx += 1
            if raw.strip():
                try:
                    extra_tokens.extend(shlex.split(raw, posix=True))
                except ValueError as exc:
                    raise DevToolError(f"Invalid quoting in --extra-args: {exc}") from exc
            continue
        out.append(tok)
        idx += 1
    return out + extra_tokens


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    try:
        expanded = _expand_extra_args(raw_argv)
    except DevToolError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    parser = build_parser()
    args = parser.parse_args(expanded)
    try:
        return int(args.func(args))
    except DevToolError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
