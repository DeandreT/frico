# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Pinned manifest paths, artifact metadata policy, and confined readers."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
import types
from typing import Any
import urllib.parse

REPO_ROOT = Path(__file__).resolve().parents[2]
VM_MANIFEST_REL = Path("vm/manifests/holo_core_aarch64_preview.json")
SYSTEM_SUBSET_RECIPE_REL = Path("system/recipes/pico4-foss-subset.recipe.json")
STEAMFRAME_SYSTEMD_MANIFEST_REL = Path(
    "steamframe/manifests/steamframe_systemd_257_foss.json"
)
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
SYSTEM_GAMESCOPE_MAIN_REL = Path(
    "system/gamescope/src/frico_system_gamescope/__main__.py"
)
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
_XORG_XSERVER_VERIFIED_SPDX = "MIT AND BSD-3-Clause AND ISC AND HPND-sell-variant AND MIT-open-group AND SGI-B-2.0 AND X11"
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
    (
        "xorg-server-common",
        "licenseref-adobe-display-postscript",
    ): _XORG_XSERVER_VERIFIED_SPDX,
    ("xorg-server-common", "licenseref-dec-3-clause"): _XORG_XSERVER_VERIFIED_SPDX,
    (
        "xorg-server-common",
        "licenseref-hpnd-sell-mit-disclaimer-xserver",
    ): _XORG_XSERVER_VERIFIED_SPDX,
    (
        "xorg-xwayland",
        "licenseref-adobe-display-postscript",
    ): _XORG_XSERVER_VERIFIED_SPDX,
    ("xorg-xwayland", "licenseref-dec-3-clause"): _XORG_XSERVER_VERIFIED_SPDX,
    (
        "xorg-xwayland",
        "licenseref-hpnd-sell-mit-disclaimer-xserver",
    ): _XORG_XSERVER_VERIFIED_SPDX,
}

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
    if (
        not isinstance(subdir, str)
        or not subdir
        or subdir.startswith("/")
        or subdir.endswith("/")
    ):
        raise DevToolError(f"{label} subdir must be a clean relative path: {subdir!r}")
    parts = subdir.split("/")
    for part in parts:
        if not part or part in (".", "..") or not _SAFE_SUBDIR_SEG_RE.match(part):
            raise DevToolError(f"{label} subdir has unsafe component: {subdir!r}")
    return subdir


def _validate_basename(name: object, label: str) -> str:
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


def _validate_sha256(value: object, label: str) -> str:
    if not isinstance(value, str) or not _SHA256_RE.match(value):
        raise DevToolError(f"{label} must be a 64-char lowercase hex SHA-256 digest")
    return value


def _validate_foss_metadata(name: str, licenses: tuple[str, ...], label: str) -> None:
    if not licenses:
        raise DevToolError(f"{label} is missing FOSS license metadata")
    lowered_name = name.lower()
    for token in _FORBIDDEN_NAME_TOKENS:
        if token in lowered_name:
            raise DevToolError(
                f"Refusing non-FOSS/proprietary artifact name in {label}: {name!r}"
            )
    for lic in licenses:
        lowered = lic.strip().lower()
        if not lowered:
            raise DevToolError(f"{label} has an empty license string")
        for token in _FORBIDDEN_LICENSE_TOKENS:
            if token in lowered:
                raise DevToolError(f"Refusing non-FOSS license in {label}: {lic!r}")
        atoms = [part.strip() for part in _SPDX_COMPOUND_SPLIT_RE.split(lowered)]
        if not atoms or any(atom not in ALLOWED_FOSS_LICENSES for atom in atoms):
            raise DevToolError(
                f"Refusing unrecognized/non-FOSS license in {label}: {lic!r}"
            )


def _validate_url(
    url: object,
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
        raise DevToolError(
            f"{label} must use an allowed scheme ({sorted(allowed_schemes)}): {url!r}"
        )
    if parsed.username is not None or parsed.password is not None:
        raise DevToolError(f"{label} must not contain embedded credentials")
    host = (parsed.hostname or "").lower()
    if host not in allowed_hosts:
        raise DevToolError(
            f"{label} host {host!r} is outside the pinned public FOSS allowlist"
        )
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
        raise DevToolError(
            f"Failed to parse shipped manifest {rel_path}: {exc}"
        ) from exc
    if not isinstance(data, dict):
        raise DevToolError(f"Shipped manifest {rel_path} must be a JSON object")
    return data


def _load_fixed_python_module(
    repo_root: Path, rel_path: Path, label: str
) -> types.ModuleType:
    """Import a fixed shipped Python module read-only without writing bytecode."""
    resolved = _resolve_fixed_repo_file(repo_root, rel_path, label)

    mod_name = (
        f"_frico_shipped_{hashlib.sha256(str(resolved).encode()).hexdigest()[:12]}"
    )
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
        raise DevToolError(
            f"Failed executing shipped {label} {rel_path}: {exc}"
        ) from exc
    finally:
        sys.modules.pop(mod_name, None)
        sys.dont_write_bytecode = prev_no_bytecode
    return mod


def _normalize_licenses(raw: object, label: str) -> tuple[str, ...]:
    if isinstance(raw, str):
        return (raw,)
    if isinstance(raw, list):
        licenses = tuple(item for item in raw if isinstance(item, str))
        if len(licenses) == len(raw):
            return licenses
    raise DevToolError(f"{label} license must be a string or list of strings")


def _normalize_includes(
    includes: list[str] | tuple[str, ...] | None,
) -> tuple[str, ...]:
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
