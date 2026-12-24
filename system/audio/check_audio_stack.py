# SPDX-License-Identifier: MIT
"""Offline ARM64 PICO 4 audio stack ABI, config, and sandboxed SPA-ALSA diagnostic.

Reuses existing Frico modules read-only (frico_system, target catalog, steamframe
manifest) without duplicating input catalogs, modifying host/hardware state,
accessing real audio/camera devices, or performing runtime network I/O.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from typing import Any

try:
    from compression import zstd as _stdlib_zstd  # Python 3.14+
except ImportError:  # pragma: no cover
    _stdlib_zstd = None  # type: ignore[assignment]

AUDIO_DIR = Path(__file__).resolve().parent
REPO_ROOT = AUDIO_DIR.parents[1]
PINS_JSON_PATH = AUDIO_DIR / "audio_abi_pins.json"
PROBE_C_PATH = AUDIO_DIR / "spa_alsa_probe.c"

# Reuse existing Frico packages read-only without editing sibling trees.
for _extra_src in (REPO_ROOT / "system" / "src", REPO_ROOT / "target" / "src"):
    _s = str(_extra_src)
    if _s not in sys.path and _extra_src.is_dir():
        sys.path.insert(0, _s)

from frico_system.contract import validate_package_license_policy  # noqa: E402
from frico_system.ext4 import Ext4Error, reject_symlink_ancestry  # noqa: E402
from frico_system.integrity import (  # noqa: E402
    IntegrityError,
    sha256_file_bounded,
    verify_file_sha256,
    verify_overlay_manifest,
)
from frico_system.vfs import (  # noqa: E402
    MAX_PKGINFO_BYTES,
    VfsError,
    normalize_virtual_path,
    parse_elf_header,
    resolve_virtual_symlink,
)

MAX_PKG_COMPRESSED_BYTES = 64 * 1024 * 1024
MAX_PKG_UNCOMPRESSED_BYTES = 256 * 1024 * 1024
MAX_CONFIG_READ_BYTES = 256 * 1024
MAX_OPTIN_PLUGIN_BYTES = 4 * 1024 * 1024
DEFAULT_QEMU_CPU = "cortex-a76"
_DEPEND_EQ_RE = re.compile(r"^([a-zA-Z0-9@._+-]+)=([^\s<>=]+)$")
_LIBPW_SONAME_RE = re.compile(r"^usr/lib/libpipewire-0\.3\.so\.0\.(\d+)(\d{2})\.(\d+)$")
_LIBPW_BASENAME_RE = re.compile(r"^libpipewire-0\.3\.so\.0\.(\d+)(\d{2})\.(\d+)$")

# Opt-in non-destructive PipeWire 1:1.6.8 SPA-ALSA selection constants.
OPTIN_SPA_PLUGIN_PREFIX = "usr/lib/overpressure-spa-0.2"
OPTIN_SPA_ALSA_REL = "usr/lib/overpressure-spa-0.2/alsa/libspa-alsa.so"
STOCK_SPA_ALSA_REL = "usr/lib/spa-0.2/alsa/libspa-alsa.so"
STOCK_SPA_SUPPORT_REL = "usr/lib/spa-0.2/support/libspa-support.so"
PATCHED_SPA_ALSA_STAGED_REL = "usr/lib/overpressure-spa-alsa/libspa-alsa.so"
OPTIN_SPA_PLUGIN_DIR_VALUE = "/usr/lib/overpressure-spa-0.2:/usr/lib/spa-0.2"
OPTIN_DROPIN_FILENAME = "52-pico4-overpressure-spa-alsa.conf"
OPTIN_REQUIRED_BASE_UNITS: tuple[str, ...] = (
    "usr/lib/systemd/user/pipewire.service",
    "usr/lib/systemd/user/wireplumber.service",
)
OPTIN_OPTIONAL_BASE_UNITS: tuple[str, ...] = (
    "usr/lib/systemd/user/wireplumber@.service",
)
OPTIN_UNIT_DROPIN_RELS: dict[str, str] = {
    "usr/lib/systemd/user/pipewire.service": f"etc/systemd/user/pipewire.service.d/{OPTIN_DROPIN_FILENAME}",
    "usr/lib/systemd/user/wireplumber.service": f"etc/systemd/user/wireplumber.service.d/{OPTIN_DROPIN_FILENAME}",
    "usr/lib/systemd/user/wireplumber@.service": f"etc/systemd/user/wireplumber@.service.d/{OPTIN_DROPIN_FILENAME}",
}
OPTIN_OVERLAY_SCHEMA_VERSION = 1

# Tight SPDX synonym map for standard Arch/FSF exception tags observed in pinned Holo Core
# and Steam Frame base runtime packages (gcc-libs, systemd-libs), keeping frico_system's
# foss-only validator strictly read-only and never allowing custom/proprietary tags.
_ARCH_FOSS_LICENSE_SYNONYMS: dict[str, str] = {
    "GPL-3.0-with-GCC-exception": "GPL-3.0-or-later WITH GCC-exception-3.1",
    "GPL-3.0-with-autoconf-exception": "GPL-3.0-or-later WITH Autoconf-exception-3.0",
    "GPL-2.0-or-later WITH Linux-syscall-note": "GPL-2.0-or-later",
    "GPL-2.0-only WITH Linux-syscall-note": "GPL-2.0-only",
}


def normalize_audio_foss_licenses(licenses: list[str]) -> list[str]:
    """Normalize exact known Arch/FSF exception tags to frico_system SPDX tokens."""
    out: list[str] = []
    for expr in licenses:
        s = expr.strip()
        if s in _ARCH_FOSS_LICENSE_SYNONYMS:
            out.append(_ARCH_FOSS_LICENSE_SYNONYMS[s])
            continue
        parts = re.split(r"(\s+(?:AND|OR)\s+)", s)
        rebuilt = [
            _ARCH_FOSS_LICENSE_SYNONYMS.get(part.strip(), part) if part.strip() else part
            for part in parts
        ]
        out.append("".join(rebuilt))
    return out

# Strict runtime file allowlist extracted into private sandbox root (never touches host).
_SANDBOX_KEEP_PREFIXES: tuple[str, ...] = (
    "usr/lib/ld-linux-aarch64",
    "usr/lib/libc.so",
    "usr/lib/libm.so",
    "usr/lib/libdl.so",
    "usr/lib/libpthread.so",
    "usr/lib/librt.so",
    "usr/lib/libgcc_s.so",
    "usr/lib/libudev.so",
    "usr/lib/libcap.so",
    "usr/lib/libasound.so",
    "usr/lib/libpipewire-0.3.so",
    "usr/lib/pipewire-0.3/",
    "usr/lib/spa-0.2/support/",
    "usr/lib/spa-0.2/alsa/",
    "usr/lib/spa-0.2/audioconvert/",
    "usr/lib/overpressure-spa-alsa/",
    "usr/lib/systemd/user/",
    "usr/share/alsa/",
    "usr/share/pipewire/",
    "usr/share/wireplumber/",
    "etc/pipewire/",
    "etc/wireplumber/",
)
_SANDBOX_KEEP_EXACT: frozenset[str] = frozenset(
    {
        "usr/bin/spa-inspect",
        "usr/bin/spa-json-dump",
        "usr/bin/pw-config",
    }
)


class AudioDiagError(RuntimeError):
    """Raised on pin, ABI, isolation, or tool errors during audio diagnostics."""


def load_resolved_pins() -> dict[str, Any]:
    """Merge minimal audio delta pins with read-only pins from target/ and steamframe/."""
    delta = json.loads(PINS_JSON_PATH.read_text(encoding="utf-8"))
    if delta.get("schema_version") != 1:
        raise AudioDiagError(f"Unsupported audio_abi_pins.json schema_version: {delta.get('schema_version')!r}")

    # 1. Read-only reuse from target/src/frico_target/catalog.py
    from frico_target.catalog import CURATED_BY_NAME  # noqa: PLC0415

    resolved_packages: list[dict[str, Any]] = []
    for pkgname in delta["reused_sources"]["target_catalog"]["packages"]:
        sel = CURATED_BY_NAME[pkgname]
        resolved_packages.append(
            {
                "pkgname": sel.pkgname,
                "filename": sel.filename,
                "sha256": sel.sha256,
                "url": sel.origin_url,
                "arch": sel.arch,
                "licenses": [sel.upstream_license],
                "source_catalog": "target/src/frico_target/catalog.py",
                "runtime_depends": list(sel.runtime_depends),
                "size_bytes": None,
            }
        )

    # 2. Read-only reuse from steamframe/manifests/steamframe_systemd_257_foss.json
    sf_path = REPO_ROOT / delta["reused_sources"]["steamframe_manifest"]["path"]
    sf_data = json.loads(sf_path.read_text(encoding="utf-8"))
    sf_by_name = {p["name"]: p for p in sf_data["packages"]}
    for pkgname in delta["reused_sources"]["steamframe_manifest"]["packages"]:
        item = sf_by_name[pkgname]
        resolved_packages.append(
            {
                "pkgname": item["name"],
                "filename": item["filename"],
                "sha256": item["sha256"],
                "url": item["url"],
                "arch": item["arch"],
                "licenses": list(item["license"]),
                "source_catalog": delta["reused_sources"]["steamframe_manifest"]["path"],
                "size_bytes": int(item["size"]),
            }
        )

    # 3. Minimal audio-only delta packages from system/audio/audio_abi_pins.json
    for item in delta["audio_packages"]:
        rec = dict(item)
        rec["source_catalog"] = "system/audio/audio_abi_pins.json"
        resolved_packages.append(rec)

    known_bytes = sum(int(p["size_bytes"]) for p in resolved_packages if p.get("size_bytes"))
    mismatch_bytes = sum(int(p["size_bytes"]) for p in delta["mismatch_fixture_packages"])
    return {
        "schema_version": 1,
        "name": delta["name"],
        "abi_contract": delta["abi_contract"],
        "packages": resolved_packages,
        "mismatch_fixture_packages": delta["mismatch_fixture_packages"],
        "expected_member_digests": delta["expected_member_digests"],
        "known_compressed_bytes": known_bytes,
        "mismatch_compressed_bytes": mismatch_bytes,
        "max_compressed_download_mib": delta["abi_contract"]["max_compressed_download_mib"],
    }


def _decompress_pkg_tar_bounded(pkg_path: Path, *, max_bytes: int = MAX_PKG_UNCOMPRESSED_BYTES) -> bytes:
    """Decompress a verified local ``.pkg.tar.zst`` (or ``.xz``/``.gz``/``.tar``) within a strict byte cap."""
    name = pkg_path.name.lower()
    if name.endswith(".zst") or name.endswith(".zstd"):
        if _stdlib_zstd is not None:
            out = bytearray()
            with _stdlib_zstd.open(pkg_path, "rb") as fh:
                while True:
                    chunk = fh.read(65536)
                    if not chunk:
                        break
                    out.extend(chunk)
                    if len(out) > max_bytes:
                        raise AudioDiagError(f"Decompression of {pkg_path.name} exceeded {max_bytes} bytes")
            return bytes(out)
        zstd_bin = shutil.which("zstd")
        if not zstd_bin:
            raise AudioDiagError("Cannot decompress .zst: Python lacks compression.zstd and zstd not found")
        with subprocess.Popen(
            [zstd_bin, "-dc", "--no-progress", "--", str(pkg_path)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ) as proc:
            assert proc.stdout is not None and proc.stderr is not None
            out = bytearray()
            while True:
                chunk = proc.stdout.read(65536)
                if not chunk:
                    break
                out.extend(chunk)
                if len(out) > max_bytes:
                    proc.kill()
                    raise AudioDiagError(f"Decompression of {pkg_path.name} exceeded {max_bytes} bytes")
            err = proc.stderr.read().decode("utf-8", errors="replace")
            if proc.wait(timeout=30) != 0:
                raise AudioDiagError(f"zstd failed on {pkg_path.name}: {err.strip()}")
            return bytes(out)
    if name.endswith(".tar"):
        raw = pkg_path.read_bytes()
        if len(raw) > max_bytes:
            raise AudioDiagError(f"Archive {pkg_path.name} exceeded {max_bytes} bytes")
        return raw
    raise AudioDiagError(f"Unsupported package extension: {pkg_path.name}")


def _is_valid_aarch64_elf(elf: dict[str, Any] | None) -> bool:
    return bool(
        isinstance(elf, dict)
        and elf.get("arch") == "aarch64"
        and elf.get("bits") == 64
        and elf.get("endian") == "little"
    )


def _decode_libpw_soname_version(match: re.Match[str]) -> str:
    maj_min = int(match.group(1))
    micro = int(match.group(2))
    return f"{maj_min // 10}.{maj_min % 10}.{micro}"


def inspect_arch_pkg_metadata(
    pkg_path: Path,
    *,
    expected_sha256: str | None = None,
) -> dict[str, Any]:
    """Read-only inspection of .PKGINFO (including depends), ELF headers, and key member hashes."""
    if expected_sha256 is not None:
        pkg_sha, comp_size = verify_file_sha256(
            pkg_path,
            expected_sha256,
            max_bytes=MAX_PKG_COMPRESSED_BYTES,
            label=f"package {pkg_path.name}",
        )
    else:
        pkg_sha, comp_size = sha256_file_bounded(
            pkg_path, max_bytes=MAX_PKG_COMPRESSED_BYTES, follow_symlinks=False
        )

    raw_tar = _decompress_pkg_tar_bounded(pkg_path)
    pkginfo: dict[str, Any] = {"pkgname": "", "pkgver": "", "arch": "", "licenses": [], "depends": []}
    members_meta: dict[str, dict[str, Any]] = {}
    soname_pw_versions: list[str] = []
    soname_member_paths: list[str] = []
    has_install = False

    with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:") as tf:
        for m in tf.getmembers():
            raw_name = m.name[2:] if m.name.startswith("./") else m.name
            if raw_name == ".PKGINFO":
                if not m.isreg() or m.size > MAX_PKGINFO_BYTES:
                    raise AudioDiagError(f"Invalid .PKGINFO in {pkg_path.name}")
                ef = tf.extractfile(m)
                assert ef is not None
                text = ef.read(MAX_PKGINFO_BYTES).decode("utf-8", errors="replace")
                for line in text.splitlines():
                    s = line.strip()
                    if not s or s.startswith("#") or "=" not in s:
                        continue
                    k, v = [p.strip() for p in s.split("=", 1)]
                    if k == "license" and v:
                        pkginfo["licenses"].append(v)
                    elif k == "depend" and v:
                        pkginfo["depends"].append(v)
                    elif k in ("pkgname", "pkgver", "arch") and not pkginfo[k]:
                        pkginfo[k] = v
                continue
            if raw_name == ".INSTALL":
                has_install = True
                continue
            if raw_name.startswith("."):
                continue

            norm = normalize_virtual_path(raw_name)
            if not norm:
                continue
            sm = _LIBPW_SONAME_RE.match(norm)
            if sm and m.isreg():
                soname_pw_versions.append(_decode_libpw_soname_version(sm))
                soname_member_paths.append(norm)

            if m.isreg() and (
                norm
                in (
                    "usr/lib/overpressure-spa-alsa/libspa-alsa.so",
                    "usr/lib/spa-0.2/alsa/libspa-alsa.so",
                    "usr/lib/libasound.so.2.0.0",
                    "etc/pipewire/pipewire.conf.d/51-pico4-quantum.conf",
                    "etc/wireplumber/wireplumber.conf.d/51-pico4-sound-card.conf",
                    "etc/wireplumber/wireplumber.conf.d/50-pico4-no-cameras.conf",
                    "usr/share/alsa/ucm2/conf.d/sm8250/PICO4.conf",
                    "usr/share/alsa/ucm2/conf.d/sm8250/PICO4-HiFi.conf",
                )
                or sm is not None
            ):
                ef = tf.extractfile(m)
                assert ef is not None
                payload = ef.read()
                members_meta[norm] = {
                    "size": len(payload),
                    "sha256": hashlib.sha256(payload).hexdigest(),
                    "elf": parse_elf_header(payload[:64]),
                }

    soname_pw_ver = soname_pw_versions[0] if len(soname_pw_versions) == 1 else None
    soname_member_path = soname_member_paths[0] if len(soname_member_paths) == 1 else None

    return {
        "filename": pkg_path.name,
        "sha256": pkg_sha,
        "compressed_bytes": comp_size,
        "pkginfo": pkginfo,
        "soname_pipewire_version": soname_pw_ver,
        "soname_member_path": soname_member_path,
        "soname_member_paths": soname_member_paths,
        "has_install_script": has_install,
        "members": members_meta,
    }


def _split_epoch_upstream_ver(pkgver: str) -> tuple[str, str]:
    """Return ``(epoch_and_upstream, pkgrel_or_empty)`` e.g. ``('1:1.6.8', '1.2')``."""
    if "-" in pkgver:
        base, rel = pkgver.rsplit("-", 1)
        return base, rel
    return pkgver, ""


def _strip_epoch(ver: str) -> str:
    return ver.split(":", 1)[1] if ":" in ver else ver


def check_package_abi_compat(
    overpressure_spa_alsa_pkg: Path,
    pipewire_audio_pkg: Path,
    *,
    libpipewire_pkg: Path | None = None,
    expected_pins: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Verify strict ABI-lock compatibility between overpressure-spa-alsa and PipeWire packages.

    When ``expected_pins`` is supplied (including ``{}``), every supplied archive filename
    must appear in ``expected_pins`` and match its SHA-256 pin before inspection. Pass
    ``expected_pins=None`` (CLI ``--allow-unpinned``) strictly for static inspection of
    operator-provided archives.
    """
    errors: list[str] = []

    def _resolve_required_pin(pkg_path: Path, role: str) -> str | None:
        if expected_pins is None:
            return None
        if pkg_path.name not in expected_pins:
            raise IntegrityError(
                f"Unpinned {role} package {pkg_path.name!r}: filename is not listed in expected_pins "
                "(use --allow-unpinned / expected_pins=None for unpinned static inspection)"
            )
        pin = expected_pins[pkg_path.name]
        if not isinstance(pin, str) or not pin.strip():
            raise IntegrityError(f"Invalid empty SHA-256 pin for {role} package {pkg_path.name!r}")
        return pin

    spa_meta = inspect_arch_pkg_metadata(
        overpressure_spa_alsa_pkg,
        expected_sha256=_resolve_required_pin(overpressure_spa_alsa_pkg, "overpressure-spa-alsa"),
    )
    pwa_meta = inspect_arch_pkg_metadata(
        pipewire_audio_pkg,
        expected_sha256=_resolve_required_pin(pipewire_audio_pkg, "pipewire-audio"),
    )
    lpw_meta = (
        inspect_arch_pkg_metadata(
            libpipewire_pkg,
            expected_sha256=_resolve_required_pin(libpipewire_pkg, "libpipewire"),
        )
        if libpipewire_pkg is not None
        else None
    )

    # 1. Role/pkgname, ARM64 architecture, and FOSS license gates
    role_expectations: list[tuple[str, dict[str, Any]]] = [
        ("overpressure-spa-alsa", spa_meta),
        ("pipewire-audio", pwa_meta),
    ]
    if lpw_meta is not None:
        role_expectations.append(("libpipewire", lpw_meta))

    for expected_pkgname, meta in role_expectations:
        pi = meta["pkginfo"]
        actual_pkgname = pi["pkgname"]
        if actual_pkgname != expected_pkgname:
            errors.append(
                f"Role mismatch for {expected_pkgname} input ({meta['filename']}): "
                f".PKGINFO declares pkgname={actual_pkgname!r}, expected {expected_pkgname!r}"
            )
        if pi["arch"] != "aarch64":
            errors.append(
                f"Package {actual_pkgname or meta['filename']} has arch={pi['arch']!r}, expected 'aarch64'"
            )
        lic_errs = validate_package_license_policy(
            actual_pkgname or meta["filename"],
            normalize_audio_foss_licenses(pi["licenses"]),
            policy="foss-only",
        )
        errors.extend(lic_errs)

    # 2. Extract exact pipewire-audio=<ver> ABI lock from overpressure-spa-alsa .PKGINFO
    required_pwa_ver: str | None = None
    for dep in spa_meta["pkginfo"]["depends"]:
        m = _DEPEND_EQ_RE.match(dep)
        if m and m.group(1) == "pipewire-audio":
            required_pwa_ver = m.group(2)
            break
    if required_pwa_ver is None:
        errors.append(
            "overpressure-spa-alsa .PKGINFO does not declare exact 'pipewire-audio=<ver>' ABI lock"
        )

    pwa_pkgver = pwa_meta["pkginfo"]["pkgver"]
    pwa_base_ver, _ = _split_epoch_upstream_ver(pwa_pkgver)
    req_base_ver, req_rel = _split_epoch_upstream_ver(required_pwa_ver or "")

    version_match = False
    if required_pwa_ver is not None:
        if req_rel:
            version_match = pwa_pkgver == required_pwa_ver
        else:
            version_match = pwa_base_ver == req_base_ver
        if not version_match:
            errors.append(
                f"ABI version mismatch: overpressure-spa-alsa requires pipewire-audio={required_pwa_ver}, "
                f"but supplied pipewire-audio is {pwa_pkgver!r}"
            )

    # 3. Verify libpipewire version, SONAME, and valid aarch64 ELF binary if supplied
    libpw_version_match: bool | None = None
    if lpw_meta is not None:
        lpw_pkgver = lpw_meta["pkginfo"]["pkgver"]
        lpw_base_ver, _ = _split_epoch_upstream_ver(lpw_pkgver)
        expected_upstream = _strip_epoch(req_base_ver) if required_pwa_ver else ""
        soname_paths = lpw_meta["soname_member_paths"]
        soname_ver = lpw_meta["soname_pipewire_version"]
        lpw_ok = (lpw_base_ver == req_base_ver) if required_pwa_ver else False
        if not lpw_ok:
            errors.append(
                f"libpipewire version mismatch: overpressure-spa-alsa requires {req_base_ver}, "
                f"but supplied libpipewire is {lpw_pkgver!r}"
            )
        if len(soname_paths) == 0:
            errors.append(
                f"libpipewire package {lpw_meta['filename']} missing versioned usr/lib/libpipewire-0.3.so.0.*.0"
            )
            lpw_ok = False
        elif len(soname_paths) > 1:
            errors.append(
                f"libpipewire package {lpw_meta['filename']} contains multiple versioned libpipewire libraries: {soname_paths}"
            )
            lpw_ok = False
        else:
            lpw_member = lpw_meta["members"].get(soname_paths[0])
            if not lpw_member or not _is_valid_aarch64_elf(lpw_member.get("elf")):
                errors.append(
                    f"{soname_paths[0]} in {lpw_meta['filename']} is not a valid little-endian aarch64 ELF64 binary"
                )
                lpw_ok = False
            if expected_upstream and soname_ver != expected_upstream:
                errors.append(
                    f"libpipewire SONAME version mismatch: expected {expected_upstream}, found {soname_ver}"
                )
                lpw_ok = False
        libpw_version_match = lpw_ok

    # 4. Verify ARM64 ELF libspa-alsa.so presence and distinct patched digest vs stock pipewire-audio
    op_so = spa_meta["members"].get("usr/lib/overpressure-spa-alsa/libspa-alsa.so")
    stock_so = pwa_meta["members"].get("usr/lib/spa-0.2/alsa/libspa-alsa.so")
    if op_so is None:
        errors.append("overpressure-spa-alsa missing usr/lib/overpressure-spa-alsa/libspa-alsa.so")
    elif not _is_valid_aarch64_elf(op_so.get("elf")):
        errors.append("usr/lib/overpressure-spa-alsa/libspa-alsa.so is not a valid little-endian aarch64 ELF64 binary")
    if stock_so is None:
        errors.append("pipewire-audio missing usr/lib/spa-0.2/alsa/libspa-alsa.so")
    elif not _is_valid_aarch64_elf(stock_so.get("elf")):
        errors.append("usr/lib/spa-0.2/alsa/libspa-alsa.so is not a valid little-endian aarch64 ELF64 binary")
    if op_so is not None and stock_so is not None and op_so["sha256"] == stock_so["sha256"]:
        errors.append(
            "overpressure-spa-alsa libspa-alsa.so has identical SHA-256 to stock pipewire-audio plugin"
        )

    return {
        "compatible": len(errors) == 0,
        "pinned_verified": expected_pins is not None,
        "required_pipewire_audio": required_pwa_ver,
        "supplied_pipewire_audio": pwa_pkgver,
        "supplied_libpipewire": lpw_meta["pkginfo"]["pkgver"] if lpw_meta else None,
        "libpipewire_soname_version": lpw_meta["soname_pipewire_version"] if lpw_meta else None,
        "pipewire_audio_version_match": version_match,
        "libpipewire_version_match": libpw_version_match,
        "overpressure_spa_alsa_sha256": op_so["sha256"] if op_so else None,
        "stock_spa_alsa_sha256": stock_so["sha256"] if stock_so else None,
        "errors": errors,
    }


def _discover_qemu_host_binds(qemu_bin: Path) -> list[str]:
    """Return ONLY the minimal host x86_64 binaries/libraries required to execute qemu-aarch64."""
    ldd_bin = Path("/usr/bin/ldd")
    if not ldd_bin.is_file():
        raise AudioDiagError("/usr/bin/ldd not found")
    proc = subprocess.run(
        [str(ldd_bin), str(qemu_bin)],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    )
    binds: set[str] = {str(qemu_bin)}
    for interp in ("/lib64/ld-linux-x86-64.so.2",):
        if os.path.exists(interp):
            binds.add(interp)
            binds.add(os.path.realpath(interp))
    for line in proc.stdout.splitlines():
        for m in re.finditer(r"(/\S+\.so(?:\.\S*)?)", line):
            p = m.group(1)
            if os.path.exists(p):
                binds.add(p)
                binds.add(os.path.realpath(p))
    return sorted(binds)


def build_bwrap_qemu_cmd(
    arm64_root: Path,
    guest_argv: list[str],
    *,
    qemu_bin: Path = Path("/usr/bin/qemu-aarch64"),
    bwrap_bin: Path = Path("/usr/bin/bwrap"),
    host_binds: list[str] | None = None,
    wireplumber_config_mode: bool = False,
    extra_ro_binds: list[tuple[Path, str]] | None = None,
    extra_env: dict[str, str] | None = None,
    qemu_cpu: str = DEFAULT_QEMU_CPU,
) -> list[str]:
    """Construct a network-free ``bwrap --unshare-all`` command with zero host audio/camera/config mounts."""
    binds = host_binds if host_binds is not None else _discover_qemu_host_binds(qemu_bin)
    cmd: list[str] = [
        str(bwrap_bin),
        "--unshare-all",
        "--die-with-parent",
        "--clearenv",
        "--setenv",
        "HOME",
        "/tmp",
        "--setenv",
        "XDG_CONFIG_HOME",
        "/tmp/empty-xdg",
        "--setenv",
        "XDG_RUNTIME_DIR",
        "/run",
        "--setenv",
        "LC_ALL",
        "C",
    ]
    if extra_env:
        for k, v in sorted(extra_env.items()):
            cmd.extend(["--setenv", k, v])

    for p in binds:
        cmd.extend(["--ro-bind", p, p])

    cmd.extend(["--ro-bind", str(arm64_root), "/arm64root"])
    if wireplumber_config_mode:
        # WirePlumber uses libpipewire's pw_conf loader against wireplumber dirs;
        # binding private wireplumber dirs into /usr/share/pipewire & /etc/pipewire
        # lets authentic ARM64 pw-config/libpipewire load wireplumber.conf + PICO 4 drop-ins.
        cmd.extend(
            [
                "--ro-bind",
                str(arm64_root / "usr/share/wireplumber"),
                "/usr/share/pipewire",
                "--ro-bind",
                str(arm64_root / "etc/wireplumber"),
                "/etc/pipewire",
            ]
        )
    else:
        cmd.extend(
            [
                "--ro-bind",
                str(arm64_root / "etc"),
                "/etc",
                "--ro-bind",
                str(arm64_root / "usr/share"),
                "/usr/share",
                "--ro-bind",
                str(arm64_root / "usr/lib/spa-0.2"),
                "/usr/lib/spa-0.2",
                "--ro-bind",
                str(arm64_root / "usr/lib/overpressure-spa-alsa"),
                "/usr/lib/overpressure-spa-alsa",
            ]
        )

    if extra_ro_binds:
        for src, dst in extra_ro_binds:
            cmd.extend(["--ro-bind", str(src), dst])

    cmd.extend(
        [
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "--tmpfs",
            "/tmp",
            "--tmpfs",
            "/run",
            "--",
            str(qemu_bin),
            "-cpu",
            qemu_cpu,
            "-L",
            "/arm64root",
            *guest_argv,
        ]
    )
    return cmd


def _find_pico4_sound_card_props(wp_alsa_rules: list[Any]) -> dict[str, Any] | None:
    """Return the update-props dict for PICO 4's platform-sound rule from merged ALSA rules."""
    for rule in wp_alsa_rules:
        if not isinstance(rule, dict):
            continue
        matches = rule.get("matches", [])
        if not isinstance(matches, list):
            continue
        match_names = {m.get("node.name") for m in matches if isinstance(m, dict)}
        if (
            "~alsa_output.platform-sound.*" in match_names
            and "~alsa_input.platform-sound.*" in match_names
        ):
            props = rule.get("actions", {}).get("update-props", {})
            return props if isinstance(props, dict) else {}
    return None


def validate_pico4_parsed_configs(
    pipewire_ctx_props: dict[str, Any],
    wp_alsa_rules: list[Any],
    wp_profiles: dict[str, Any],
    expected: dict[str, Any],
) -> list[str]:
    """Validate authentic parsed PICO 4 PipeWire/WirePlumber JSON configs against contract."""
    errors: list[str] = []

    min_q = pipewire_ctx_props.get("default.clock.min-quantum")
    if min_q != expected["pipewire_min_quantum"]:
        errors.append(
            f"PipeWire default.clock.min-quantum={min_q!r}, expected {expected['pipewire_min_quantum']!r}"
        )

    # Locate PICO 4 platform-sound rule in merged WirePlumber monitor.alsa.rules
    props = _find_pico4_sound_card_props(wp_alsa_rules)
    if props is None:
        errors.append("Merged monitor.alsa.rules missing PICO 4 platform-sound match rule")
    else:
        if props.get("api.alsa.period-size") != expected["alsa_period_size"]:
            errors.append(
                f"PICO 4 api.alsa.period-size={props.get('api.alsa.period-size')!r}, expected {expected['alsa_period_size']!r}"
            )
        if props.get("api.alsa.headroom") != expected["alsa_headroom"]:
            errors.append(
                f"PICO 4 api.alsa.headroom={props.get('api.alsa.headroom')!r}, expected {expected['alsa_headroom']!r}"
            )
        if props.get("api.alsa.disable-batch") is not expected["alsa_disable_batch"]:
            errors.append(
                f"PICO 4 api.alsa.disable-batch={props.get('api.alsa.disable-batch')!r}, expected {expected['alsa_disable_batch']!r}"
            )

    main_prof = wp_profiles.get("main") if isinstance(wp_profiles, dict) else None
    if not isinstance(main_prof, dict):
        errors.append("Merged wireplumber.profiles missing 'main' profile")
    else:
        if main_prof.get("monitor.v4l2") != expected["wireplumber_monitor_v4l2"]:
            errors.append(
                f"WirePlumber main monitor.v4l2={main_prof.get('monitor.v4l2')!r}, expected {expected['wireplumber_monitor_v4l2']!r}"
            )
        if main_prof.get("monitor.libcamera") != expected["wireplumber_monitor_libcamera"]:
            errors.append(
                f"WirePlumber main monitor.libcamera={main_prof.get('monitor.libcamera')!r}, expected {expected['wireplumber_monitor_libcamera']!r}"
            )

    return errors


def _read_rel_regular_nofol(
    root: Path,
    rel: str,
    *,
    max_bytes: int,
) -> tuple[bytes | None, str | None, str | None]:
    """Read a regular non-symlink file at ``rel`` under ``root`` without following symlinks.

    Returns ``(data, sha256, error_message)``. When missing, returns ``(None, None, None)``.
    """
    parts = [p for p in rel.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        return None, None, f"Unsafe relative path: {rel!r}"
    cur = root
    for part in parts[:-1]:
        cur = cur / part
        if not os.path.lexists(cur):
            return None, None, None
        if os.path.islink(cur):
            return None, None, f"Refusing symlink directory component at /{rel}"
        if not cur.is_dir():
            return None, None, f"Non-directory component on path /{rel}"
    leaf = cur / parts[-1]
    if not os.path.lexists(leaf):
        return None, None, None
    if os.path.islink(leaf):
        return None, None, f"Refusing symlink at /{rel}"
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(leaf, flags)
    except OSError as exc:
        return None, None, f"Cannot safely open /{rel}: {exc}"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, None, f"Non-regular file at /{rel}"
        if st.st_size > max_bytes:
            return None, None, f"File /{rel} exceeds size limit ({st.st_size} > {max_bytes} bytes)"
        with os.fdopen(fd, "rb", closefd=False) as fh:
            data = fh.read(max_bytes + 1)
        if len(data) > max_bytes:
            return None, None, f"File /{rel} exceeded size limit while reading"
        return data, hashlib.sha256(data).hexdigest(), None
    finally:
        os.close(fd)


def _check_rel_dir_nofol(root: Path, rel: str) -> tuple[Path | None, str | None]:
    """Safely descend to directory ``rel`` under ``root`` without traversing symlinks."""
    parts = [p for p in rel.split("/") if p]
    cur = root
    for part in parts:
        cur = cur / part
        if not os.path.lexists(cur):
            return None, None
        if os.path.islink(cur):
            return None, f"Refusing symlink directory at /{rel}"
        if not cur.is_dir():
            return None, f"Non-directory at /{rel}"
    return cur, None


def render_spa_plugin_dir_dropin() -> str:
    """Render the scoped systemd user drop-in selecting overpressure-spa-alsa via SPA_PLUGIN_DIR."""
    return (
        "# SPDX-License-Identifier: MIT\n"
        "# Frico opt-in PICO 4 audio integration (ABI-locked to pipewire-audio=1:1.6.8).\n"
        "# Prepends /usr/lib/overpressure-spa-0.2 ahead of /usr/lib/spa-0.2 in SPA_PLUGIN_DIR\n"
        "# so api.alsa.* resolves to overpressure-spa-alsa while keeping stock /usr/lib/spa-0.2/\n"
        "# untouched and without creating or enabling any new services or pacman hooks.\n"
        "[Service]\n"
        f"Environment=SPA_PLUGIN_DIR={OPTIN_SPA_PLUGIN_DIR_VALUE}\n"
    )


def parse_spa_plugin_dir_dropin(dropin_path: Path) -> tuple[str | None, list[str]]:
    """Strictly parse a scoped ``52-pico4-overpressure-spa-alsa.conf`` systemd drop-in."""
    errors: list[str] = []
    if os.path.islink(dropin_path) or not dropin_path.is_file():
        return None, [f"Missing or non-regular drop-in: {dropin_path.name}"]
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(dropin_path, flags)
    except OSError as exc:
        return None, [f"Cannot safely open drop-in {dropin_path.name}: {exc}"]
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > 16384:
            return None, [f"Invalid drop-in {dropin_path.name}: not a small regular file"]
        with os.fdopen(fd, "rb", closefd=False) as fh:
            text = fh.read(16385).decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return None, [f"Cannot read drop-in {dropin_path.name}: {exc}"]
    finally:
        os.close(fd)

    section: str | None = None
    found_values: list[str] = []
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
            if section != "Service":
                errors.append(
                    f"{dropin_path.name}:{lineno}: disallowed systemd section [{section}] (only [Service] permitted)"
                )
            continue
        if section != "Service":
            errors.append(f"{dropin_path.name}:{lineno}: directive outside [Service] section")
            continue
        if not line.startswith("Environment="):
            errors.append(
                f"{dropin_path.name}:{lineno}: disallowed directive {line!r} (only Environment=SPA_PLUGIN_DIR=... permitted)"
            )
            continue
        env_spec = line.split("=", 1)[1].strip()
        if len(env_spec) >= 2 and env_spec[0] == env_spec[-1] and env_spec[0] in ('"', "'"):
            env_spec = env_spec[1:-1]
        if not env_spec.startswith("SPA_PLUGIN_DIR="):
            errors.append(
                f"{dropin_path.name}:{lineno}: disallowed Environment key {env_spec!r} (only SPA_PLUGIN_DIR permitted)"
            )
            continue
        found_values.append(env_spec.split("=", 1)[1])

    if len(found_values) != 1:
        errors.append(
            f"{dropin_path.name}: expected exactly one Environment=SPA_PLUGIN_DIR=... entry, found {len(found_values)}"
        )
        return None, errors
    return found_values[0], errors


def _conf_maps_alsa_to_stock(conf_text: str) -> bool:
    """Return True if a PipeWire/WirePlumber config maps ``api.alsa.*`` to ``alsa/libspa-alsa``."""
    return bool(re.search(r"api\.alsa\.\*\s*=\s*\"?alsa/libspa-alsa\"?", conf_text))


def _scan_dir_for_spa_plugin_dir(root: Path, rel_dir: str) -> tuple[list[str], list[str]]:
    """Return ``(matches, errors)`` for any ``.conf`` file mentioning ``SPA_PLUGIN_DIR``."""
    matches: list[str] = []
    errors: list[str] = []
    d, err = _check_rel_dir_nofol(root, rel_dir)
    if err:
        errors.append(err)
        return matches, errors
    if d is None:
        return matches, errors
    try:
        entries = sorted(os.scandir(d), key=lambda e: e.name)
    except OSError as exc:
        errors.append(f"Cannot scan /{rel_dir}: {exc}")
        return matches, errors
    for dirent in entries:
        if not dirent.name.endswith(".conf"):
            continue
        rel_file = f"{rel_dir}/{dirent.name}"
        data, _, rerr = _read_rel_regular_nofol(root, rel_file, max_bytes=MAX_CONFIG_READ_BYTES)
        if rerr:
            errors.append(rerr)
            continue
        if data is not None and b"SPA_PLUGIN_DIR" in data:
            matches.append(f"/{rel_file}")
    return matches, errors


def _verify_pico4_overlay_readonly(
    pico4_overlay: Path,
    *,
    expected_manifest_sha256: str | None = None,
) -> tuple[Path | None, str, dict[str, Any], list[str]]:
    """Verify a PICO 4 overlay read-only (supports both frico_target and frico_system flat layouts)."""
    errors: list[str] = []
    try:
        reject_symlink_ancestry(pico4_overlay, label="pico4_overlay")
    except Ext4Error as exc:
        return None, "invalid", {}, [str(exc)]
    if os.path.islink(pico4_overlay) or not pico4_overlay.is_dir():
        return None, "invalid", {}, [f"PICO 4 overlay directory does not exist or is a symlink: {pico4_overlay}"]

    sub_overlay = pico4_overlay / "overlay"
    manifest_path = pico4_overlay / "manifest.json"
    if (
        os.path.lexists(sub_overlay)
        and not os.path.islink(sub_overlay)
        and sub_overlay.is_dir()
        and os.path.lexists(manifest_path)
    ):
        # Layout A: frico_target staged output (<dir>/manifest.json + <dir>/overlay/...)
        from frico_target.verifier import VerifyError, verify_staged_target  # noqa: PLC0415

        try:
            res = verify_staged_target(
                pico4_overlay,
                validate_xr=True,
                expected_manifest_sha256=expected_manifest_sha256,
            )
        except VerifyError as exc:
            return None, "frico_target", {}, [f"frico_target overlay verification failed: {exc}"]
        if not res.get("verified"):
            errs = list(res.get("errors", [])) or ["frico_target overlay failed verification"]
            return None, "frico_target", res, errs
        return sub_overlay, "frico_target", res, []

    # Layout B: flat frico_system verified overlay (<dir>/manifest.json + files directly under <dir>)
    try:
        res = verify_overlay_manifest(
            pico4_overlay, expected_manifest_sha256=expected_manifest_sha256
        )
    except IntegrityError as exc:
        return None, "frico_system_flat", {}, [f"PICO 4 overlay manifest verification failed: {exc}"]
    return pico4_overlay, "frico_system_flat", res, []


def inspect_audio_integration_state(
    base_root: Path,
    pico4_overlay: Path,
    *,
    optin_overlay: Path | None = None,
    expected_pico4_manifest_sha256: str | None = None,
    expected_optin_manifest_sha256: str | None = None,
    require_pinned_plugin: bool = True,
) -> dict[str, Any]:
    """Strictly read-only check of an offline ARM64 base root, PICO 4 overlay, and optional opt-in overlay.

    Tells callers (such as ``native/``) without modifying any supplied directory whether
    ``overpressure-spa-alsa`` can be safely used, and whether it is ``staged-only``,
    ``selected``, ``incompatible``, or ``unknown``.
    """
    pins = load_resolved_pins()
    contract = pins["abi_contract"]
    expected_pw_ver = str(contract["required_pipewire_library_version"])
    pinned_patched_sha = pins["expected_member_digests"][PATCHED_SPA_ALSA_STAGED_REL]["sha256"]
    pinned_stock_sha = pins["expected_member_digests"][STOCK_SPA_ALSA_REL]["sha256"]

    errors: list[str] = []
    warnings: list[str] = []
    base_compat_errors: list[str] = []
    base_pristine_issues: list[str] = []
    overlay_errors: list[str] = []
    optin_errors: list[str] = []

    base_checks: dict[str, Any] = {
        "pipewire_versions_found": [],
        "pipewire_version_match": False,
        "stock_spa_alsa_sha256": None,
        "stock_spa_alsa_matches_pinned": False,
        "stock_spa_support_ok": False,
        "libasound_ok": False,
        "pipewire_conf_ok": False,
        "wireplumber_conf_ok": False,
        "required_user_units_present": [],
        "optional_user_units_present": [],
        "existing_spa_plugin_dir_refs": [],
        "existing_optin_plugin_dir_present": False,
        "existing_alpm_hook_present": False,
    }

    # 1. Inspect offline ARM64 base_root strictly read-only
    base_accessible = True
    try:
        reject_symlink_ancestry(base_root, label="base_root")
        if os.path.islink(base_root) or not base_root.is_dir():
            base_compat_errors.append(f"Base root does not exist or is a symlink: {base_root}")
            base_accessible = False
    except Ext4Error as exc:
        base_compat_errors.append(str(exc))
        base_accessible = False

    if base_accessible:
        usr_lib_dir, uerr = _check_rel_dir_nofol(base_root, "usr/lib")
        if uerr:
            base_compat_errors.append(uerr)
        elif usr_lib_dir is None:
            base_compat_errors.append("Base root missing /usr/lib directory")
        else:
            pw_versions: list[str] = []
            pw_files: list[str] = []
            asound_candidates: list[str] = []
            for dirent in sorted(os.scandir(usr_lib_dir), key=lambda e: e.name):
                st = os.lstat(dirent.path)
                if not stat.S_ISREG(st.st_mode):
                    continue
                bm = _LIBPW_BASENAME_RE.match(dirent.name)
                if bm:
                    rel = f"usr/lib/{dirent.name}"
                    data, _, rerr = _read_rel_regular_nofol(
                        base_root, rel, max_bytes=MAX_PKG_COMPRESSED_BYTES
                    )
                    if rerr or data is None:
                        base_compat_errors.append(rerr or f"Unreadable /{rel}")
                    elif not _is_valid_aarch64_elf(parse_elf_header(data[:64])):
                        base_compat_errors.append(f"Base /{rel} is not a valid little-endian aarch64 ELF64 binary")
                    else:
                        pw_versions.append(_decode_libpw_soname_version(bm))
                        pw_files.append(dirent.name)
                elif dirent.name.startswith("libasound.so.2."):
                    asound_candidates.append(f"usr/lib/{dirent.name}")

            base_checks["pipewire_versions_found"] = pw_versions
            if len(pw_versions) == 0:
                base_compat_errors.append(
                    f"Base root missing versioned ARM64 /usr/lib/libpipewire-0.3.so.0.*.0 (requires {expected_pw_ver})"
                )
            elif len(pw_versions) > 1:
                base_compat_errors.append(
                    f"Base root contains multiple libpipewire versions ({pw_versions}); refusing ambiguous base"
                )
            elif pw_versions[0] != expected_pw_ver:
                base_compat_errors.append(
                    f"Base root PipeWire ABI mismatch: found libpipewire {pw_versions[0]}, "
                    f"but overpressure-spa-alsa is ABI-locked to {expected_pw_ver}"
                )
            else:
                base_checks["pipewire_version_match"] = True
                # If usr/lib/libpipewire-0.3.so.0 symlink exists, verify it points to the matching 1.6.8 library
                soname_link = usr_lib_dir / "libpipewire-0.3.so.0"
                if os.path.islink(soname_link):
                    target_name = os.readlink(soname_link)
                    if target_name != pw_files[0]:
                        base_compat_errors.append(
                            f"Base /usr/lib/libpipewire-0.3.so.0 points to {target_name!r}, expected {pw_files[0]!r}"
                        )

            # Check libasound
            asound_ok = False
            for rel in asound_candidates:
                data, _, rerr = _read_rel_regular_nofol(
                    base_root, rel, max_bytes=MAX_PKG_COMPRESSED_BYTES
                )
                if not rerr and data is not None and _is_valid_aarch64_elf(parse_elf_header(data[:64])):
                    asound_ok = True
                    break
            base_checks["libasound_ok"] = asound_ok
            if not asound_ok:
                base_compat_errors.append("Base root missing valid ARM64 ELF /usr/lib/libasound.so.2.*")

        # Check stock SPA-ALSA plugin
        stock_data, stock_sha, serr = _read_rel_regular_nofol(
            base_root, STOCK_SPA_ALSA_REL, max_bytes=MAX_OPTIN_PLUGIN_BYTES * 2
        )
        if serr:
            base_compat_errors.append(serr)
        elif stock_data is None:
            base_compat_errors.append(f"Base root missing stock /{STOCK_SPA_ALSA_REL}")
        elif not _is_valid_aarch64_elf(parse_elf_header(stock_data[:64])):
            base_compat_errors.append(f"Base /{STOCK_SPA_ALSA_REL} is not a valid little-endian aarch64 ELF64 binary")
        else:
            base_checks["stock_spa_alsa_sha256"] = stock_sha
            base_checks["stock_spa_alsa_matches_pinned"] = stock_sha == pinned_stock_sha

        # Check stock SPA support plugin
        sup_data, _, superr = _read_rel_regular_nofol(
            base_root, STOCK_SPA_SUPPORT_REL, max_bytes=MAX_OPTIN_PLUGIN_BYTES * 2
        )
        if superr:
            base_compat_errors.append(superr)
        elif sup_data is None or not _is_valid_aarch64_elf(parse_elf_header(sup_data[:64])):
            base_compat_errors.append(f"Base root missing valid ARM64 ELF /{STOCK_SPA_SUPPORT_REL}")
        else:
            base_checks["stock_spa_support_ok"] = True

        # Check PipeWire & WirePlumber base configs map api.alsa.* -> alsa/libspa-alsa
        for key, rel in (
            ("pipewire_conf_ok", "usr/share/pipewire/pipewire.conf"),
            ("wireplumber_conf_ok", "usr/share/wireplumber/wireplumber.conf"),
        ):
            cdata, _, cerr = _read_rel_regular_nofol(base_root, rel, max_bytes=MAX_CONFIG_READ_BYTES)
            if cerr:
                base_compat_errors.append(cerr)
            elif cdata is None:
                base_compat_errors.append(f"Base root missing /{rel}")
            else:
                txt = cdata.decode("utf-8", errors="replace")
                if not _conf_maps_alsa_to_stock(txt):
                    base_pristine_issues.append(
                        f"Base /{rel} does not contain stock 'api.alsa.* = alsa/libspa-alsa' mapping"
                    )
                else:
                    base_checks[key] = True

        # Check existing systemd user units (we NEVER create or enable new services)
        for urel in OPTIN_REQUIRED_BASE_UNITS:
            udata, _, uerr = _read_rel_regular_nofol(base_root, urel, max_bytes=MAX_CONFIG_READ_BYTES)
            if uerr:
                base_compat_errors.append(uerr)
            elif udata is None:
                base_compat_errors.append(f"Base root missing required existing user unit /{urel}")
            else:
                base_checks["required_user_units_present"].append(f"/{urel}")
        for urel in OPTIN_OPTIONAL_BASE_UNITS:
            udata, _, uerr = _read_rel_regular_nofol(base_root, urel, max_bytes=MAX_CONFIG_READ_BYTES)
            if uerr:
                base_pristine_issues.append(uerr)
            elif udata is not None:
                base_checks["optional_user_units_present"].append(f"/{urel}")

        # Pristine checks on base_root (must not already contain opt-in dir, ALPM hook, or SPA_PLUGIN_DIR overrides)
        opt_dir, oerr = _check_rel_dir_nofol(base_root, OPTIN_SPA_PLUGIN_PREFIX)
        if oerr or opt_dir is not None:
            base_checks["existing_optin_plugin_dir_present"] = True
            base_pristine_issues.append(
                oerr or f"Base root already contains /{OPTIN_SPA_PLUGIN_PREFIX} (not pristine)"
            )
        hook_data, _, herr = _read_rel_regular_nofol(
            base_root, "usr/share/libalpm/hooks/overpressure-spa-alsa.hook", max_bytes=MAX_CONFIG_READ_BYTES
        )
        if herr or hook_data is not None:
            base_checks["existing_alpm_hook_present"] = True
            base_pristine_issues.append(
                herr or "Base root contains destructive /usr/share/libalpm/hooks/overpressure-spa-alsa.hook"
            )
        for scan_rel in (
            "etc/systemd/user/pipewire.service.d",
            "etc/systemd/user/wireplumber.service.d",
            "etc/systemd/user/wireplumber@.service.d",
            "usr/lib/systemd/user/pipewire.service.d",
            "usr/lib/systemd/user/wireplumber.service.d",
            "usr/lib/systemd/user/wireplumber@.service.d",
            "etc/environment.d",
        ):
            refs, serr = _scan_dir_for_spa_plugin_dir(base_root, scan_rel)
            base_pristine_issues.extend(serr)
            if refs:
                base_checks["existing_spa_plugin_dir_refs"].extend(refs)
                base_pristine_issues.append(
                    f"Base root already sets SPA_PLUGIN_DIR in {refs} (not pristine)"
                )

    # 2. Verify PICO 4 overlay read-only (frico_target or flat frico_system manifest)
    overlay_root, overlay_layout, _, ov_errs = _verify_pico4_overlay_readonly(
        pico4_overlay, expected_manifest_sha256=expected_pico4_manifest_sha256
    )
    overlay_errors.extend(ov_errs)
    overlay_checks: dict[str, Any] = {
        "layout": overlay_layout,
        "manifest_verified": len(ov_errs) == 0,
        "patched_spa_alsa_sha256": None,
        "patched_spa_alsa_matches_pinned": False,
        "pico4_configs_present": [],
        "pico4_configs_missing": [],
    }
    patched_sha: str | None = None
    if overlay_root is not None:
        pdata, psha, perr = _read_rel_regular_nofol(
            overlay_root, PATCHED_SPA_ALSA_STAGED_REL, max_bytes=MAX_OPTIN_PLUGIN_BYTES
        )
        if perr:
            overlay_errors.append(perr)
        elif pdata is None:
            overlay_errors.append(
                f"Verified PICO 4 overlay missing /{PATCHED_SPA_ALSA_STAGED_REL}"
            )
        elif not _is_valid_aarch64_elf(parse_elf_header(pdata[:64])):
            overlay_errors.append(
                f"PICO 4 overlay /{PATCHED_SPA_ALSA_STAGED_REL} is not a valid little-endian aarch64 ELF64 binary"
            )
        else:
            patched_sha = psha
            overlay_checks["patched_spa_alsa_sha256"] = psha
            overlay_checks["patched_spa_alsa_matches_pinned"] = psha == pinned_patched_sha
            if require_pinned_plugin and psha != pinned_patched_sha:
                overlay_errors.append(
                    f"PICO 4 overlay /{PATCHED_SPA_ALSA_STAGED_REL} SHA-256 ({psha}) does not match "
                    f"pinned overpressure-spa-alsa 1.6.8-1 digest ({pinned_patched_sha})"
                )

        # Check whether stock plugin in base_root was already overwritten in-place with patched bytes
        if patched_sha is not None and base_checks["stock_spa_alsa_sha256"] == patched_sha:
            base_pristine_issues.append(
                f"Base /{STOCK_SPA_ALSA_REL} already matches patched overpressure-spa-alsa digest (stock overwritten in-place)"
            )

        # Check PICO 4 audio config presence in overlay (warn if camera exclusion omitted, error if core audio configs missing)
        for crel in (
            "etc/pipewire/pipewire.conf.d/51-pico4-quantum.conf",
            "etc/wireplumber/wireplumber.conf.d/51-pico4-sound-card.conf",
            "usr/share/alsa/ucm2/conf.d/sm8250/PICO4.conf",
            "usr/share/alsa/ucm2/conf.d/sm8250/PICO4-HiFi.conf",
        ):
            cdata, _, cerr = _read_rel_regular_nofol(overlay_root, crel, max_bytes=MAX_CONFIG_READ_BYTES)
            if cerr:
                overlay_errors.append(cerr)
            elif cdata is None:
                overlay_checks["pico4_configs_missing"].append(f"/{crel}")
            else:
                overlay_checks["pico4_configs_present"].append(f"/{crel}")
        cam_data, _, _ = _read_rel_regular_nofol(
            overlay_root,
            "etc/wireplumber/wireplumber.conf.d/50-pico4-no-cameras.conf",
            max_bytes=MAX_CONFIG_READ_BYTES,
        )
        if cam_data is not None:
            overlay_checks["pico4_configs_present"].append(
                "/etc/wireplumber/wireplumber.conf.d/50-pico4-no-cameras.conf"
            )
        else:
            warnings.append(
                "Overlay does not include /etc/wireplumber/wireplumber.conf.d/50-pico4-no-cameras.conf (from pico4-xr)"
            )

    # 3. Optionally inspect separate opt-in overlay read-only
    optin_checks: dict[str, Any] | None = None
    if optin_overlay is not None:
        optin_checks = {
            "manifest_verified": False,
            "optin_spa_alsa_sha256": None,
            "matches_pico4_overlay_plugin": False,
            "dropins_verified": [],
            "spa_plugin_dir_values": {},
            "non_destructive": True,
        }
        try:
            reject_symlink_ancestry(optin_overlay, label="optin_overlay")
            ov_res = verify_overlay_manifest(
                optin_overlay, expected_manifest_sha256=expected_optin_manifest_sha256
            )
            optin_checks["manifest_verified"] = True
            listed = set(ov_res["verified_files"])
        except (Ext4Error, IntegrityError) as exc:
            optin_errors.append(f"Opt-in overlay verification failed: {exc}")
            listed = set()

        if optin_checks["manifest_verified"]:
            expected_dropin_rels = [OPTIN_UNIT_DROPIN_RELS[u] for u in OPTIN_REQUIRED_BASE_UNITS]
            for opt_u in OPTIN_OPTIONAL_BASE_UNITS:
                if f"/{opt_u}" in base_checks["optional_user_units_present"]:
                    expected_dropin_rels.append(OPTIN_UNIT_DROPIN_RELS[opt_u])
            allowed_optin_files = {OPTIN_SPA_ALSA_REL, *expected_dropin_rels}

            # Reject any destructive/out-of-scope file inside optin_overlay
            unexpected = sorted(listed - allowed_optin_files)
            if unexpected:
                optin_checks["non_destructive"] = False
                optin_errors.append(
                    f"Opt-in overlay contains unexpected or out-of-scope files: {unexpected}"
                )
            missing_optin = sorted(allowed_optin_files - listed)
            if missing_optin:
                optin_errors.append(f"Opt-in overlay missing required files: {missing_optin}")

            # Verify plugin bytes match pico4_overlay's verified patched plugin
            odata, osha, oerr = _read_rel_regular_nofol(
                optin_overlay, OPTIN_SPA_ALSA_REL, max_bytes=MAX_OPTIN_PLUGIN_BYTES
            )
            if oerr or odata is None:
                optin_errors.append(oerr or f"Opt-in overlay missing /{OPTIN_SPA_ALSA_REL}")
            elif not _is_valid_aarch64_elf(parse_elf_header(odata[:64])):
                optin_errors.append(f"Opt-in /{OPTIN_SPA_ALSA_REL} is not a valid aarch64 ELF64 binary")
            else:
                optin_checks["optin_spa_alsa_sha256"] = osha
                if patched_sha is not None and osha == patched_sha:
                    optin_checks["matches_pico4_overlay_plugin"] = True
                else:
                    optin_errors.append(
                        f"Opt-in /{OPTIN_SPA_ALSA_REL} SHA-256 ({osha}) does not match verified PICO 4 overlay plugin ({patched_sha})"
                    )

            # Parse every required drop-in strictly
            for drel in expected_dropin_rels:
                if drel not in listed:
                    continue
                val, derrs = parse_spa_plugin_dir_dropin(optin_overlay / drel)
                optin_errors.extend(derrs)
                if val is not None:
                    optin_checks["spa_plugin_dir_values"][f"/{drel}"] = val
                    if val != OPTIN_SPA_PLUGIN_DIR_VALUE:
                        optin_errors.append(
                            f"Drop-in /{drel} sets SPA_PLUGIN_DIR={val!r}, expected {OPTIN_SPA_PLUGIN_DIR_VALUE!r}"
                        )
                    elif not derrs:
                        optin_checks["dropins_verified"].append(f"/{drel}")

    errors.extend(base_compat_errors)
    errors.extend(overlay_errors)
    errors.extend(base_pristine_issues)
    errors.extend(optin_errors)

    base_compatible = len(base_compat_errors) == 0
    overlay_compatible = len(overlay_errors) == 0
    base_pristine = base_compatible and len(base_pristine_issues) == 0
    can_use_patched_plugin = base_compatible and overlay_compatible

    if not can_use_patched_plugin:
        selection_status = "incompatible"
    elif not base_pristine:
        selection_status = "unknown"
    elif optin_overlay is None:
        selection_status = "staged-only"
    elif len(optin_errors) == 0:
        selection_status = "selected"
    else:
        selection_status = "unknown"

    return {
        "can_use_patched_plugin": can_use_patched_plugin,
        "base_pristine": base_pristine,
        "selection_status": selection_status,
        "mechanism": "SPA_PLUGIN_DIR",
        "spa_plugin_dir": OPTIN_SPA_PLUGIN_DIR_VALUE,
        "required_pipewire_version": expected_pw_ver,
        "base_checks": base_checks,
        "overlay_checks": overlay_checks,
        "optin_checks": optin_checks,
        "errors": errors,
        "warnings": warnings,
    }


def stage_optin_spa_alsa_overlay(
    base_root: Path,
    pico4_overlay: Path,
    out_dir: Path,
    *,
    expected_pico4_manifest_sha256: str | None = None,
    require_pinned_plugin: bool = True,
) -> dict[str, Any]:
    """Create a separate, verified opt-in overlay enabling ``overpressure-spa-alsa`` via ``SPA_PLUGIN_DIR``.

    Strictly read-only on ``base_root`` and ``pico4_overlay``: never modifies stock
    ``/usr/lib/spa-0.2/alsa/libspa-alsa.so``, never creates or enables new services, and
    never installs pacman hooks. Fails closed before creating ``out_dir`` if ``base_root``
    is incompatible, incomplete, or non-pristine, or if ``pico4_overlay`` fails verification.
    """
    try:
        reject_symlink_ancestry(out_dir, label="out_dir")
    except Ext4Error as exc:
        raise AudioDiagError(str(exc)) from exc
    if os.path.lexists(out_dir):
        raise AudioDiagError(f"Opt-in output directory already exists (refusing to overwrite): {out_dir}")

    state = inspect_audio_integration_state(
        base_root,
        pico4_overlay,
        expected_pico4_manifest_sha256=expected_pico4_manifest_sha256,
        require_pinned_plugin=require_pinned_plugin,
    )
    if state["selection_status"] != "staged-only" or not state["can_use_patched_plugin"] or not state["base_pristine"]:
        detail = "; ".join(state["errors"]) or f"selection_status={state['selection_status']!r}"
        raise AudioDiagError(
            f"Refusing to stage opt-in SPA-ALSA overlay (status={state['selection_status']}): {detail}"
        )

    overlay_root, _, _, _ = _verify_pico4_overlay_readonly(
        pico4_overlay, expected_manifest_sha256=expected_pico4_manifest_sha256
    )
    assert overlay_root is not None
    plugin_bytes, plugin_sha, perr = _read_rel_regular_nofol(
        overlay_root, PATCHED_SPA_ALSA_STAGED_REL, max_bytes=MAX_OPTIN_PLUGIN_BYTES
    )
    if perr or plugin_bytes is None or plugin_sha is None:
        raise AudioDiagError(perr or f"Failed to read verified /{PATCHED_SPA_ALSA_STAGED_REL}")

    dropin_rels = [OPTIN_UNIT_DROPIN_RELS[u] for u in OPTIN_REQUIRED_BASE_UNITS]
    for opt_u in OPTIN_OPTIONAL_BASE_UNITS:
        if f"/{opt_u}" in state["base_checks"]["optional_user_units_present"]:
            dropin_rels.append(OPTIN_UNIT_DROPIN_RELS[opt_u])

    dropin_bytes = render_spa_plugin_dir_dropin().encode("utf-8")
    dropin_sha = hashlib.sha256(dropin_bytes).hexdigest()

    created = False
    try:
        out_dir.mkdir(parents=False, exist_ok=False, mode=0o700)
        os.chmod(out_dir, 0o700)
        created = True

        staged_files: list[dict[str, Any]] = []

        def _write_staged(rel: str, payload: bytes, sha: str, mode: int, lic: str, purpose: str) -> None:
            parts = rel.split("/")
            cur = out_dir
            for part in parts[:-1]:
                cur = cur / part
                if not cur.exists():
                    cur.mkdir(mode=0o755)
                os.chmod(cur, 0o755)
            dst = cur / parts[-1]
            dst.write_bytes(payload)
            os.chmod(dst, mode)
            staged_files.append(
                {
                    "relative_path": rel,
                    "size_bytes": len(payload),
                    "sha256": sha,
                    "mode": f"{mode:04o}",
                    "license": lic,
                    "purpose": purpose,
                }
            )

        for drel in sorted(dropin_rels):
            _write_staged(
                drel,
                dropin_bytes,
                dropin_sha,
                0o644,
                "MIT",
                "Scoped SPA_PLUGIN_DIR search-order drop-in for existing PipeWire/WirePlumber user service",
            )
        _write_staged(
            OPTIN_SPA_ALSA_REL,
            plugin_bytes,
            plugin_sha,
            0o755,
            "LGPL-2.1-or-later",
            "Verified overpressure-spa-alsa 1.6.8 plugin placed in separate SPA_PLUGIN_DIR overlay prefix",
        )
        staged_files.sort(key=lambda item: item["relative_path"])

        manifest_doc = {
            "schema_version": OPTIN_OVERLAY_SCHEMA_VERSION,
            "generator": "frico_system_audio.stage_optin_spa_alsa_overlay",
            "mechanism": "SPA_PLUGIN_DIR",
            "spa_plugin_dir": OPTIN_SPA_PLUGIN_DIR_VALUE,
            "abi_lock": {
                "required_pipewire_version": state["required_pipewire_version"],
                "overpressure_spa_alsa_sha256": plugin_sha,
                "base_stock_spa_alsa_sha256": state["base_checks"]["stock_spa_alsa_sha256"],
            },
            "non_destructive": True,
            "stock_files_replaced": [],
            "new_services_created_or_enabled": [],
            "pacman_hooks_installed": [],
            "staged_files": staged_files,
        }
        manifest_bytes = (json.dumps(manifest_doc, indent=2, sort_keys=False) + "\n").encode("utf-8")
        manifest_path = out_dir / "manifest.json"
        manifest_path.write_bytes(manifest_bytes)
        os.chmod(manifest_path, 0o644)
        manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()

        # Self-verify with frico_system's fail-closed manifest verifier and read-only state inspector
        verify_overlay_manifest(out_dir, expected_manifest_sha256=manifest_sha)
        post_state = inspect_audio_integration_state(
            base_root,
            pico4_overlay,
            optin_overlay=out_dir,
            expected_pico4_manifest_sha256=expected_pico4_manifest_sha256,
            expected_optin_manifest_sha256=manifest_sha,
            require_pinned_plugin=require_pinned_plugin,
        )
        if post_state["selection_status"] != "selected":
            raise AudioDiagError(
                f"Post-stage verification failed (status={post_state['selection_status']}): "
                + "; ".join(post_state["errors"])
            )

        return {
            "staged": True,
            "out_dir": str(out_dir),
            "manifest_sha256": manifest_sha,
            "selection_status": post_state["selection_status"],
            "mechanism": "SPA_PLUGIN_DIR",
            "spa_plugin_dir": OPTIN_SPA_PLUGIN_DIR_VALUE,
            "non_destructive": True,
            "staged_files": [f["relative_path"] for f in staged_files],
        }
    except Exception:
        if created:
            shutil.rmtree(out_dir, ignore_errors=True)
        raise


def _safe_extract_into_private_root(
    pkg_path: Path,
    expected_sha256: str,
    root: Path,
    *,
    only_prefixes: tuple[str, ...] = _SANDBOX_KEEP_PREFIXES,
    only_exact: frozenset[str] = _SANDBOX_KEEP_EXACT,
    expected_member_digests: dict[str, dict[str, Any]] | None = None,
) -> dict[str, str]:
    """Verify archive SHA-256, enforce FOSS license, and safely extract allowlisted runtime files."""
    verify_file_sha256(
        pkg_path,
        expected_sha256,
        max_bytes=MAX_PKG_COMPRESSED_BYTES,
        label=f"package {pkg_path.name}",
    )
    raw_tar = _decompress_pkg_tar_bounded(pkg_path)
    seen_digests: dict[str, str] = {}
    pkg_licenses: list[str] = []
    pkgname = pkg_path.name

    with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:") as tf:
        members = tf.getmembers()
        for m in members:
            raw_name = m.name[2:] if m.name.startswith("./") else m.name
            if raw_name == ".PKGINFO" and m.isreg() and m.size <= MAX_PKGINFO_BYTES:
                ef = tf.extractfile(m)
                assert ef is not None
                for line in ef.read(MAX_PKGINFO_BYTES).decode("utf-8", errors="replace").splitlines():
                    s = line.strip()
                    if s.startswith("pkgname ="):
                        pkgname = s.split("=", 1)[1].strip()
                    elif s.startswith("license ="):
                        pkg_licenses.append(s.split("=", 1)[1].strip())
                break

        lic_errs = validate_package_license_policy(
            pkgname, normalize_audio_foss_licenses(pkg_licenses), policy="foss-only"
        )
        if lic_errs:
            raise AudioDiagError("; ".join(lic_errs))

        for m in members:
            raw_name = m.name[2:] if m.name.startswith("./") else m.name
            if raw_name.startswith(".") or raw_name == ".":
                continue
            norm = normalize_virtual_path(raw_name)
            if not norm:
                continue
            if not (norm in only_exact or any(norm.startswith(p) for p in only_prefixes)):
                continue
            if m.isdev() or m.isfifo():
                raise AudioDiagError(f"Refusing device/FIFO {norm!r} in {pkg_path.name}")

            dst = root / norm
            if m.isdir():
                dst.mkdir(parents=True, exist_ok=True)
            elif m.issym():
                resolve_virtual_symlink(norm, m.linkname)
                dst.parent.mkdir(parents=True, exist_ok=True)
                if os.path.lexists(dst):
                    dst.unlink()
                os.symlink(m.linkname, dst)
            elif m.isreg():
                ef = tf.extractfile(m)
                assert ef is not None
                data = ef.read()
                digest = hashlib.sha256(data).hexdigest()
                if expected_member_digests and norm in expected_member_digests:
                    exp = expected_member_digests[norm]
                    if digest != exp["sha256"]:
                        raise AudioDiagError(
                            f"Member digest mismatch for /{norm}: expected {exp['sha256']}, got {digest}"
                        )
                    if exp.get("require_aarch64_elf"):
                        elf = parse_elf_header(data[:64])
                        if not elf or elf.get("arch") != "aarch64":
                            raise AudioDiagError(f"Member /{norm} is not a valid aarch64 ELF")
                dst.parent.mkdir(parents=True, exist_ok=True)
                if os.path.lexists(dst):
                    dst.unlink()
                dst.write_bytes(data)
                os.chmod(dst, m.mode & 0o777)
                seen_digests[norm] = digest
            else:
                raise AudioDiagError(f"Unsupported tar member type at /{norm} in {pkg_path.name}")

    return seen_digests


def compile_arm64_probe(out_bin: Path, cache_dir: Path) -> dict[str, Any]:
    """Cross-compile ``spa_alsa_probe.c`` to an ARM64 ELF binary in private scratch."""
    zig_bin = shutil.which("zig")
    aarch64_gcc = shutil.which("aarch64-linux-gnu-gcc")
    env = os.environ.copy()

    if zig_bin:
        cache_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        env["ZIG_GLOBAL_CACHE_DIR"] = str(cache_dir / "global")
        env["ZIG_LOCAL_CACHE_DIR"] = str(cache_dir / "local")
        cmd = [
            zig_bin,
            "cc",
            "-target",
            "aarch64-linux-gnu.2.38",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            str(PROBE_C_PATH),
            "-ldl",
            "-o",
            str(out_bin),
        ]
        compiler = "zig cc -target aarch64-linux-gnu.2.38"
    elif aarch64_gcc:
        cmd = [
            aarch64_gcc,
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            str(PROBE_C_PATH),
            "-ldl",
            "-o",
            str(out_bin),
        ]
        compiler = aarch64_gcc
    else:
        raise AudioDiagError(
            "No ARM64 C cross-compiler found (need 'zig' or 'aarch64-linux-gnu-gcc')"
        )

    proc = subprocess.run(
        cmd,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=120,
    )
    if proc.returncode != 0:
        raise AudioDiagError(
            f"ARM64 probe compilation failed ({compiler}): {(proc.stderr or proc.stdout).strip()}"
        )
    header = out_bin.read_bytes()[:64]
    elf = parse_elf_header(header)
    if not elf or elf.get("arch") != "aarch64":
        raise AudioDiagError(f"Compiled probe is not an aarch64 ELF binary: {elf}")
    os.chmod(out_bin, 0o755)
    return {"compiler": compiler, "elf": elf}


def _parse_kv_stdout(stdout: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def verify_audio_sandbox(
    pkg_dir: Path,
    work_dir: Path,
    *,
    mismatch_pkg_dir: Path | None = None,
    skip_probe_compile: bool = False,
) -> dict[str, Any]:
    """Run full isolated bwrap + qemu-aarch64 verification of the PICO 4 audio stack."""
    try:
        reject_symlink_ancestry(work_dir, label="work_dir")
    except Ext4Error as exc:
        raise AudioDiagError(str(exc)) from exc

    if os.path.islink(pkg_dir) or not pkg_dir.is_dir():
        raise AudioDiagError(f"Invalid --pkg-dir: {pkg_dir}")

    bwrap_bin = Path("/usr/bin/bwrap")
    qemu_bin = Path("/usr/bin/qemu-aarch64")
    for req_bin in (bwrap_bin, qemu_bin):
        if not req_bin.is_file() or not os.access(req_bin, os.X_OK):
            raise AudioDiagError(f"Required host sandbox binary missing: {req_bin}")

    pins = load_resolved_pins()
    contract = pins["abi_contract"]
    host_binds = _discover_qemu_host_binds(qemu_bin)

    # Confirm all required local packages are staged BEFORE creating scratch
    pkg_paths: dict[str, Path] = {}
    pin_map: dict[str, str] = {}
    for p in pins["packages"]:
        p_path = pkg_dir / p["filename"]
        if not os.path.lexists(p_path):
            raise AudioDiagError(
                f"Required pinned FOSS package not staged in {pkg_dir}: {p['filename']} ({p['url']})"
            )
        pkg_paths[p["pkgname"]] = p_path
        pin_map[p["filename"]] = p["sha256"]

    # 1. Static ABI compatibility check on matching 1:1.6.8 packages
    static_match = check_package_abi_compat(
        pkg_paths["overpressure-spa-alsa"],
        pkg_paths["pipewire-audio"],
        libpipewire_pkg=pkg_paths["libpipewire"],
        expected_pins=pin_map,
    )
    if not static_match["compatible"]:
        raise AudioDiagError(
            "Static ABI check failed on pinned matching packages: " + "; ".join(static_match["errors"])
        )

    work_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    scratch = Path(tempfile.mkdtemp(prefix="frico-audio-sbx-", dir=str(work_dir)))
    os.chmod(scratch, 0o700)

    try:
        arm64_root = scratch / "arm64root"
        for sub in (
            "usr/bin",
            "usr/lib",
            "usr/share",
            "etc/pipewire/pipewire.conf.d",
            "etc/wireplumber/wireplumber.conf.d",
        ):
            (arm64_root / sub).mkdir(parents=True, exist_ok=True)
        for link, target in (("bin", "usr/bin"), ("lib", "usr/lib"), ("lib64", "usr/lib"), ("sbin", "usr/bin")):
            os.symlink(target, arm64_root / link)

        verified_members: dict[str, str] = {}
        for p in pins["packages"]:
            digests = _safe_extract_into_private_root(
                pkg_paths[p["pkgname"]],
                p["sha256"],
                arm64_root,
                expected_member_digests=pins["expected_member_digests"],
            )
            verified_members.update(digests)

        missing_pinned_members = [
            k for k in pins["expected_member_digests"] if k not in verified_members
        ]
        if missing_pinned_members:
            raise AudioDiagError(
                f"Expected pinned members missing after extraction: {missing_pinned_members}"
            )

        # 2. Authentic ARM64 spa-inspect inside bwrap --unshare-all
        si_cmd = build_bwrap_qemu_cmd(
            arm64_root,
            ["/arm64root/usr/bin/spa-inspect", "/usr/lib/overpressure-spa-alsa/libspa-alsa.so"],
            qemu_bin=qemu_bin,
            bwrap_bin=bwrap_bin,
            host_binds=host_binds,
        )
        si_proc = subprocess.run(si_cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
        if si_proc.returncode != 0:
            raise AudioDiagError(f"spa-inspect failed (rc={si_proc.returncode}): {si_proc.stderr.strip()}")
        enumerated_factories = re.findall(r"factory name:\s+'([^']+)'", si_proc.stdout)
        expected_factories = list(contract["expected_spa_alsa_factories"])
        if enumerated_factories != expected_factories:
            raise AudioDiagError(
                f"spa-inspect factory list mismatch: got {enumerated_factories}, expected {expected_factories}"
            )

        # 3. Authentic ARM64 pw-config parsing & merging of PICO 4 PipeWire + WirePlumber configs
        pw_q_cmd = build_bwrap_qemu_cmd(
            arm64_root,
            ["/arm64root/usr/bin/pw-config", "-N", "-r", "merge", "context.properties"],
            qemu_bin=qemu_bin,
            bwrap_bin=bwrap_bin,
            host_binds=host_binds,
        )
        pw_q_proc = subprocess.run(pw_q_cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
        if pw_q_proc.returncode != 0:
            raise AudioDiagError(f"pw-config pipewire merge failed: {pw_q_proc.stderr.strip()}")
        pw_ctx_props = json.loads(pw_q_proc.stdout)

        wp_rules_cmd = build_bwrap_qemu_cmd(
            arm64_root,
            ["/arm64root/usr/bin/pw-config", "-N", "-r", "-n", "wireplumber.conf", "merge", "monitor.alsa.rules"],
            qemu_bin=qemu_bin,
            bwrap_bin=bwrap_bin,
            host_binds=host_binds,
            wireplumber_config_mode=True,
        )
        wp_rules_proc = subprocess.run(wp_rules_cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
        if wp_rules_proc.returncode != 0:
            raise AudioDiagError(f"pw-config wireplumber alsa rules merge failed: {wp_rules_proc.stderr.strip()}")
        wp_alsa_rules = json.loads(wp_rules_proc.stdout)

        wp_prof_cmd = build_bwrap_qemu_cmd(
            arm64_root,
            ["/arm64root/usr/bin/pw-config", "-N", "-r", "-n", "wireplumber.conf", "merge", "wireplumber.profiles"],
            qemu_bin=qemu_bin,
            bwrap_bin=bwrap_bin,
            host_binds=host_binds,
            wireplumber_config_mode=True,
        )
        wp_prof_proc = subprocess.run(wp_prof_cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
        if wp_prof_proc.returncode != 0:
            raise AudioDiagError(f"pw-config wireplumber profiles merge failed: {wp_prof_proc.stderr.strip()}")
        wp_profiles = json.loads(wp_prof_proc.stdout)

        cfg_errors = validate_pico4_parsed_configs(
            pw_ctx_props, wp_alsa_rules, wp_profiles, contract["expected_pico4_config"]
        )
        if cfg_errors:
            raise AudioDiagError("PICO 4 config validation failed: " + "; ".join(cfg_errors))

        # 4. Compiled MIT ARM64 spa_alsa_probe runtime checks (ALSA null sink/source + silence + UCM2)
        probe_result: dict[str, Any] = {"executed": False}
        mismatch_result: dict[str, Any] = {
            "static_1_4_9_refused": None,
            "runtime_1_4_9_refused": None,
            "runtime_synthetic_refused": None,
        }

        if not skip_probe_compile:
            probe_bin = arm64_root / "usr/bin/frico-audio-probe"
            build_info = compile_arm64_probe(probe_bin, scratch / "cc-cache")
            pr_cmd = build_bwrap_qemu_cmd(
                arm64_root,
                [
                    "/arm64root/usr/bin/frico-audio-probe",
                    contract["required_pipewire_library_version"],
                    "/usr/lib/overpressure-spa-alsa/libspa-alsa.so",
                ],
                qemu_bin=qemu_bin,
                bwrap_bin=bwrap_bin,
                host_binds=host_binds,
            )
            pr_proc = subprocess.run(pr_cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
            if pr_proc.returncode != 0:
                raise AudioDiagError(
                    f"ARM64 spa_alsa_probe failed (rc={pr_proc.returncode}): {pr_proc.stderr.strip()}"
                )
            kv = _parse_kv_stdout(pr_proc.stdout)
            if (
                kv.get("pipewire_library_version") != contract["required_pipewire_library_version"]
                or kv.get("spa_null_sink_init") != "ok"
                or kv.get("spa_null_source_init") != "ok"
                or kv.get("alsa_null_silence_frames") != "1024"
                or kv.get("alsa_ucm2_pico4_parsed") != "ok"
            ):
                raise AudioDiagError(f"ARM64 spa_alsa_probe returned unexpected output: {kv}")
            probe_result = {
                "executed": True,
                "compiler": build_info["compiler"],
                "pipewire_library_version": kv["pipewire_library_version"],
                "spa_alsa_factory_count": int(kv["spa_alsa_factory_count"]),
                "spa_null_sink_init": kv["spa_null_sink_init"],
                "spa_null_source_init": kv["spa_null_source_init"],
                "alsa_null_silence_frames": int(kv["alsa_null_silence_frames"]),
                "alsa_ucm2_pico4_parsed": kv["alsa_ucm2_pico4_parsed"],
            }

            # 5A. Synthetic mismatch refusal (requesting 1.6.9 against real 1.6.8 libpipewire -> rc=20)
            syn_cmd = build_bwrap_qemu_cmd(
                arm64_root,
                [
                    "/arm64root/usr/bin/frico-audio-probe",
                    "1.6.9",
                    "/usr/lib/overpressure-spa-alsa/libspa-alsa.so",
                ],
                qemu_bin=qemu_bin,
                bwrap_bin=bwrap_bin,
                host_binds=host_binds,
            )
            syn_proc = subprocess.run(syn_cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
            mismatch_result["runtime_synthetic_refused"] = (
                syn_proc.returncode == 20 and "VERSION_MISMATCH" in syn_proc.stderr
            )
            if not mismatch_result["runtime_synthetic_refused"]:
                raise AudioDiagError(
                    f"Expected synthetic version mismatch refusal (rc=20), got rc={syn_proc.returncode}"
                )

            # 5B. Real Holo Core 1:1.4.9-1 mismatch refusal if staged in mismatch_pkg_dir or pkg_dir
            mm_dir = mismatch_pkg_dir or pkg_dir
            mm_by_name = {p["pkgname"]: p for p in pins["mismatch_fixture_packages"]}
            lpw_149_path = mm_dir / mm_by_name["libpipewire"]["filename"]
            pwa_149_path = mm_dir / mm_by_name["pipewire-audio"]["filename"]
            if os.path.lexists(pwa_149_path) and os.path.lexists(lpw_149_path):
                mm_pins = {
                    pkg_paths["overpressure-spa-alsa"].name: pin_map[pkg_paths["overpressure-spa-alsa"].name],
                    pwa_149_path.name: mm_by_name["pipewire-audio"]["sha256"],
                    lpw_149_path.name: mm_by_name["libpipewire"]["sha256"],
                }
                static_mm = check_package_abi_compat(
                    pkg_paths["overpressure-spa-alsa"],
                    pwa_149_path,
                    libpipewire_pkg=lpw_149_path,
                    expected_pins=mm_pins,
                )
                mismatch_result["static_1_4_9_refused"] = not static_mm["compatible"]
                mismatch_result["static_1_4_9_errors"] = static_mm["errors"]
                if static_mm["compatible"]:
                    raise AudioDiagError("Expected static ABI refusal for Holo Core 1:1.4.9-1!")

                # Swap only libpipewire-0.3.so* in an isolated copy of arm64_root
                mm_root = scratch / "arm64root-1.4.9"
                shutil.copytree(arm64_root, mm_root, symlinks=True)
                for old_lpw in (mm_root / "usr/lib").glob("libpipewire-0.3.so*"):
                    old_lpw.unlink()
                _safe_extract_into_private_root(
                    lpw_149_path,
                    mm_by_name["libpipewire"]["sha256"],
                    mm_root,
                    only_prefixes=("usr/lib/libpipewire-0.3.so",),
                    only_exact=frozenset(),
                )
                mm_cmd = build_bwrap_qemu_cmd(
                    mm_root,
                    [
                        "/arm64root/usr/bin/frico-audio-probe",
                        contract["required_pipewire_library_version"],
                        "/usr/lib/overpressure-spa-alsa/libspa-alsa.so",
                    ],
                    qemu_bin=qemu_bin,
                    bwrap_bin=bwrap_bin,
                    host_binds=host_binds,
                )
                mm_proc = subprocess.run(mm_cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
                mm_kv = _parse_kv_stdout(mm_proc.stdout)
                mismatch_result["runtime_1_4_9_refused"] = (
                    mm_proc.returncode == 20
                    and mm_kv.get("pipewire_library_version") == "1.4.9"
                    and "VERSION_MISMATCH" in mm_proc.stderr
                )
                mismatch_result["runtime_1_4_9_observed_version"] = mm_kv.get("pipewire_library_version")
                if not mismatch_result["runtime_1_4_9_refused"]:
                    raise AudioDiagError(
                        f"Expected runtime 1.4.9 mismatch refusal (rc=20), got rc={mm_proc.returncode} {mm_proc.stderr}"
                    )

        # 5C. End-to-end opt-in SPA-ALSA integration proof via genuine pw_context_load_spa_handle()
        optin_proof: dict[str, Any] = {"executed": False}
        if not skip_probe_compile:
            pico_pkg_names = {"overpressure-spa-alsa", "pico4-audio", "pico4-xr"}
            base_root = scratch / "pristine-base-1.6.8"
            pico4_ov = scratch / "verified-pico4-overlay"
            optin_ov = scratch / "staged-optin-overlay"

            base_root.mkdir(mode=0o700)
            for p in pins["packages"]:
                if p["pkgname"] in pico_pkg_names:
                    continue
                _safe_extract_into_private_root(
                    pkg_paths[p["pkgname"]],
                    p["sha256"],
                    base_root,
                    expected_member_digests=pins["expected_member_digests"],
                )

            pico4_ov.mkdir(mode=0o700)
            ov_digests: dict[str, str] = {}
            for p in pins["packages"]:
                if p["pkgname"] not in pico_pkg_names:
                    continue
                ov_digests.update(
                    _safe_extract_into_private_root(
                        pkg_paths[p["pkgname"]],
                        p["sha256"],
                        pico4_ov,
                        only_prefixes=(
                            "usr/lib/overpressure-spa-alsa/",
                            "etc/pipewire/",
                            "etc/wireplumber/",
                            "usr/share/alsa/ucm2/conf.d/sm8250/",
                        ),
                        only_exact=frozenset(),
                        expected_member_digests=pins["expected_member_digests"],
                    )
                )
            ov_staged_entries = [
                {
                    "relative_path": rel,
                    "sha256": sha,
                    "size_bytes": (pico4_ov / rel).stat().st_size,
                }
                for rel, sha in sorted(ov_digests.items())
            ]
            (pico4_ov / "manifest.json").write_text(
                json.dumps({"schema_version": 1, "staged_files": ov_staged_entries}, indent=2) + "\n",
                encoding="utf-8",
            )

            pre_state = inspect_audio_integration_state(base_root, pico4_ov)
            if pre_state["selection_status"] != "staged-only":
                raise AudioDiagError(
                    f"Expected pristine base + verified PICO 4 overlay to be 'staged-only', got {pre_state}"
                )

            stock_sha_before, _ = sha256_file_bounded(base_root / STOCK_SPA_ALSA_REL)
            stage_res = stage_optin_spa_alsa_overlay(base_root, pico4_ov, optin_ov)
            stock_sha_after, _ = sha256_file_bounded(base_root / STOCK_SPA_ALSA_REL)
            if stock_sha_before != stock_sha_after:
                raise AudioDiagError("Base stock libspa-alsa.so changed after stage_optin_spa_alsa_overlay!")

            post_state = inspect_audio_integration_state(base_root, pico4_ov, optin_overlay=optin_ov)
            if post_state["selection_status"] != "selected":
                raise AudioDiagError(
                    f"Expected opt-in state 'selected', got {post_state}"
                )

            # Parse SPA_PLUGIN_DIR directly from the staged WirePlumber systemd drop-in
            wp_dropin_path = optin_ov / OPTIN_UNIT_DROPIN_RELS["usr/lib/systemd/user/wireplumber.service"]
            parsed_spa_dir, dropin_errs = parse_spa_plugin_dir_dropin(wp_dropin_path)
            if dropin_errs or parsed_spa_dir != OPTIN_SPA_PLUGIN_DIR_VALUE:
                raise AudioDiagError(
                    f"Staged drop-in SPA_PLUGIN_DIR parse error: val={parsed_spa_dir!r}, errs={dropin_errs}"
                )

            # Confirm real ARM64 pw_context_load_spa_handle() resolution inside bwrap --unshare-all:
            # (A) Baseline without SPA_PLUGIN_DIR -> loads stock /usr/lib/spa-0.2/alsa/libspa-alsa.so
            # (B) With staged drop-in's SPA_PLUGIN_DIR -> loads /usr/lib/overpressure-spa-0.2/alsa/libspa-alsa.so
            #     while support.cpu and audio.convert still load from stock /usr/lib/spa-0.2/
            ctx_ro_binds = [
                (arm64_root / "usr/share/alsa", "/usr/share/alsa"),
                (arm64_root / "usr/lib/pipewire-0.3", "/usr/lib/pipewire-0.3"),
                (arm64_root / "usr/lib/spa-0.2", "/usr/lib/spa-0.2"),
                (arm64_root / "usr/lib/overpressure-spa-alsa", "/usr/lib/overpressure-spa-alsa"),
                (optin_ov / OPTIN_SPA_PLUGIN_PREFIX, f"/{OPTIN_SPA_PLUGIN_PREFIX}"),
            ]
            ctx_base_cmd = build_bwrap_qemu_cmd(
                arm64_root,
                [
                    "/arm64root/usr/bin/frico-audio-probe",
                    "--context-resolve",
                    contract["required_pipewire_library_version"],
                    "wireplumber.conf",
                ],
                qemu_bin=qemu_bin,
                bwrap_bin=bwrap_bin,
                host_binds=host_binds,
                wireplumber_config_mode=True,
                extra_ro_binds=ctx_ro_binds,
            )
            ctx_base_proc = subprocess.run(
                ctx_base_cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30
            )
            if ctx_base_proc.returncode != 0:
                raise AudioDiagError(
                    f"Baseline pw_context_load_spa_handle failed (rc={ctx_base_proc.returncode}): {ctx_base_proc.stderr.strip()}"
                )
            base_kv = _parse_kv_stdout(ctx_base_proc.stdout)

            ctx_optin_cmd = build_bwrap_qemu_cmd(
                arm64_root,
                [
                    "/arm64root/usr/bin/frico-audio-probe",
                    "--context-resolve",
                    contract["required_pipewire_library_version"],
                    "wireplumber.conf",
                ],
                qemu_bin=qemu_bin,
                bwrap_bin=bwrap_bin,
                host_binds=host_binds,
                wireplumber_config_mode=True,
                extra_ro_binds=ctx_ro_binds,
                extra_env={"SPA_PLUGIN_DIR": parsed_spa_dir},
            )
            ctx_optin_proc = subprocess.run(
                ctx_optin_cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30
            )
            if ctx_optin_proc.returncode != 0:
                raise AudioDiagError(
                    f"Opt-in pw_context_load_spa_handle failed (rc={ctx_optin_proc.returncode}): {ctx_optin_proc.stderr.strip()}"
                )
            optin_kv = _parse_kv_stdout(ctx_optin_proc.stdout)

            expected_base_loads = {
                "ctx_load_api_alsa_pcm_sink": f"/{STOCK_SPA_ALSA_REL}",
                "ctx_load_api_alsa_pcm_source": f"/{STOCK_SPA_ALSA_REL}",
                "ctx_load_support_cpu": f"/{STOCK_SPA_SUPPORT_REL}",
                "ctx_load_audio_convert": "/usr/lib/spa-0.2/audioconvert/libspa-audioconvert.so",
            }
            for k, want in expected_base_loads.items():
                if base_kv.get(k) != want:
                    raise AudioDiagError(
                        f"Baseline pw_context_load_spa_handle mismatch for {k}: got {base_kv.get(k)!r}, expected {want!r}"
                    )

            expected_optin_loads = {
                "ctx_load_api_alsa_pcm_sink": f"/{OPTIN_SPA_ALSA_REL}",
                "ctx_load_api_alsa_pcm_source": f"/{OPTIN_SPA_ALSA_REL}",
                "ctx_load_support_cpu": f"/{STOCK_SPA_SUPPORT_REL}",
                "ctx_load_audio_convert": "/usr/lib/spa-0.2/audioconvert/libspa-audioconvert.so",
            }
            for k, want in expected_optin_loads.items():
                if optin_kv.get(k) != want:
                    raise AudioDiagError(
                        f"Opt-in pw_context_load_spa_handle mismatch for {k}: got {optin_kv.get(k)!r}, expected {want!r}"
                    )

            # Confirm strict refusal of stage_optin_spa_alsa_overlay on a real Holo Core 1.4.9 base
            refused_149_optin: bool | None = None
            mm_dir = mismatch_pkg_dir or pkg_dir
            mm_by_name = {p["pkgname"]: p for p in pins["mismatch_fixture_packages"]}
            lpw_149_path = mm_dir / mm_by_name["libpipewire"]["filename"]
            if os.path.lexists(lpw_149_path):
                base_149 = scratch / "base-1.4.9"
                shutil.copytree(base_root, base_149, symlinks=True)
                for old_lpw in (base_149 / "usr/lib").glob("libpipewire-0.3.so*"):
                    old_lpw.unlink()
                _safe_extract_into_private_root(
                    lpw_149_path,
                    mm_by_name["libpipewire"]["sha256"],
                    base_149,
                    only_prefixes=("usr/lib/libpipewire-0.3.so",),
                    only_exact=frozenset(),
                )
                bad_out = scratch / "optin-refused-1.4.9"
                try:
                    stage_optin_spa_alsa_overlay(base_149, pico4_ov, bad_out)
                except AudioDiagError:
                    refused_149_optin = not os.path.lexists(bad_out)
                else:
                    raise AudioDiagError("stage_optin_spa_alsa_overlay unexpectedly succeeded on 1.4.9 base!")
                if not refused_149_optin:
                    raise AudioDiagError("Refused 1.4.9 stage_optin left behind an output directory!")

            optin_proof = {
                "executed": True,
                "mechanism": "SPA_PLUGIN_DIR",
                "spa_plugin_dir": parsed_spa_dir,
                "pre_stage_status": pre_state["selection_status"],
                "post_stage_status": post_state["selection_status"],
                "optin_staged_files": stage_res["staged_files"],
                "stock_spa_alsa_unchanged": stock_sha_before == stock_sha_after,
                "baseline_pw_context_loads": {
                    "api.alsa.pcm.sink": base_kv["ctx_load_api_alsa_pcm_sink"],
                    "api.alsa.pcm.source": base_kv["ctx_load_api_alsa_pcm_source"],
                    "support.cpu": base_kv["ctx_load_support_cpu"],
                    "audio.convert": base_kv["ctx_load_audio_convert"],
                },
                "optin_pw_context_loads": {
                    "api.alsa.pcm.sink": optin_kv["ctx_load_api_alsa_pcm_sink"],
                    "api.alsa.pcm.source": optin_kv["ctx_load_api_alsa_pcm_source"],
                    "support.cpu": optin_kv["ctx_load_support_cpu"],
                    "audio.convert": optin_kv["ctx_load_audio_convert"],
                },
                "incompatible_1_4_9_base_refused": refused_149_optin,
            }

        pico_alsa_props = _find_pico4_sound_card_props(wp_alsa_rules) or {}

        return {
            "verified": True,
            "isolation": {
                "sandbox": "bwrap --unshare-all --die-with-parent --clearenv",
                "emulator": str(qemu_bin),
                "qemu_cpu": DEFAULT_QEMU_CPU,
                "network_isolated": True,
                "real_audio_or_camera_devices": False,
                "host_configs_or_sockets_mounted": False,
            },
            "static_abi_compat": static_match,
            "spa_inspect_factories": enumerated_factories,
            "pico4_configs_verified": {
                "default_clock_min_quantum": pw_ctx_props.get("default.clock.min-quantum"),
                "alsa_period_size": pico_alsa_props.get("api.alsa.period-size"),
                "alsa_headroom": pico_alsa_props.get("api.alsa.headroom"),
                "alsa_disable_batch": pico_alsa_props.get("api.alsa.disable-batch"),
                "monitor_v4l2": wp_profiles["main"]["monitor.v4l2"],
                "monitor_libcamera": wp_profiles["main"]["monitor.libcamera"],
            },
            "arm64_runtime_probe": probe_result,
            "optin_context_selection_proof": optin_proof,
            "version_mismatch_refusal": mismatch_result,
            "verified_member_count": len(verified_members),
            "scope_limits": [
                "Verifies ARM64 ELF loading, SPA factory enumeration, PipeWire 1.6.8 ABI version gating, authentic PipeWire/WirePlumber/ALSA UCM2 config parsing, ALSA software 'null' PCM silence writes, and non-destructive SPA_PLUGIN_DIR selection via pw_context_load_spa_handle() only.",
                "Does not touch physical /dev/snd, /dev/video*, PICO 4 ADSP firmware, ACDB calibration blobs, SAMI speaker chain, or host audio services.",
            ],
        }
    except (IntegrityError, VfsError, Ext4Error, OSError, json.JSONDecodeError) as exc:
        raise AudioDiagError(str(exc)) from exc
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="check_audio_stack.py",
        description="Frico offline ARM64 PICO 4 audio ABI lock and sandboxed SPA-ALSA diagnostic",
    )
    sub = p.add_subparsers(dest="command", required=True)

    p_pins = sub.add_parser("pins", help="Show resolved FOSS audio package pins (reusing target/ and steamframe/ read-only)")
    p_pins.add_argument("--format", choices=("text", "json"), default="text")

    p_cc = sub.add_parser("check-compat", help="Offline static ABI/version-lock check on local package archives")
    p_cc.add_argument("--overpressure-spa-alsa", required=True, help="Path to overpressure-spa-alsa .pkg.tar.zst")
    p_cc.add_argument("--pipewire-audio", required=True, help="Path to pipewire-audio .pkg.tar.zst")
    p_cc.add_argument("--libpipewire", help="Optional path to libpipewire .pkg.tar.zst")
    p_cc.add_argument("--allow-unpinned", action="store_true", help="Check arbitrary owner-provided archives without enforcing pinned SHA-256")
    p_cc.add_argument("--format", choices=("text", "json"), default="text")

    p_sbx = sub.add_parser("verify-sandbox", help="Run isolated bwrap --unshare-all + qemu-aarch64 SPA-ALSA/config/null-PCM/opt-in proof")
    p_sbx.add_argument("--pkg-dir", required=True, help="Local directory holding independently pinned FOSS .pkg.tar.zst archives")
    p_sbx.add_argument("--mismatch-pkg-dir", help="Optional directory holding Holo Core 1:1.4.9-1 mismatch packages (defaults to --pkg-dir)")
    p_sbx.add_argument("--work-dir", required=True, help="Private scratch parent directory outside the repository")
    p_sbx.add_argument("--skip-probe-compile", action="store_true", help="Run spa-inspect and pw-config checks without compiling spa_alsa_probe.c")
    p_sbx.add_argument("--format", choices=("text", "json"), default="text")

    p_ins = sub.add_parser("inspect-integration", help="Strictly read-only check of offline ARM64 base + verified PICO 4 overlay + optional opt-in overlay")
    p_ins.add_argument("--base-root", required=True, help="Path to offline ARM64 base rootfs directory (read-only)")
    p_ins.add_argument("--pico4-overlay", required=True, help="Path to verified PICO 4 overlay (frico_target stage dir or flat manifest dir)")
    p_ins.add_argument("--optin-overlay", help="Optional path to staged opt-in SPA-ALSA overlay directory")
    p_ins.add_argument("--expected-pico4-manifest-sha256", help="Optional expected SHA-256 pin for PICO 4 overlay manifest.json")
    p_ins.add_argument("--expected-optin-manifest-sha256", help="Optional expected SHA-256 pin for opt-in overlay manifest.json")
    p_ins.add_argument("--allow-unpinned-plugin", action="store_true", help="Allow valid ARM64 ELF libspa-alsa.so whose digest differs from release 2026.12.6 pin")
    p_ins.add_argument("--format", choices=("text", "json"), default="text")

    p_opt = sub.add_parser("stage-optin", help="Create a separate verified opt-in overlay selecting overpressure-spa-alsa via SPA_PLUGIN_DIR")
    p_opt.add_argument("--base-root", required=True, help="Path to pristine matching PipeWire 1:1.6.8 ARM64 base rootfs (read-only)")
    p_opt.add_argument("--pico4-overlay", required=True, help="Path to verified PICO 4 overlay (read-only)")
    p_opt.add_argument("--out-dir", required=True, help="Fresh non-existent private output directory for the separate opt-in overlay")
    p_opt.add_argument("--expected-pico4-manifest-sha256", help="Optional expected SHA-256 pin for PICO 4 overlay manifest.json")
    p_opt.add_argument("--allow-unpinned-plugin", action="store_true", help="Allow valid ARM64 ELF libspa-alsa.so whose digest differs from release 2026.12.6 pin")
    p_opt.add_argument("--format", choices=("text", "json"), default="text")

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "pins":
            res = load_resolved_pins()
            if args.format == "json":
                print(json.dumps(res, indent=2))
            else:
                print(f"Resolved PICO 4 Audio ABI Pins ({len(res['packages'])} matching + {len(res['mismatch_fixture_packages'])} mismatch fixtures)")
                for p in res["packages"]:
                    print(f"  - {p['pkgname']:22s} {p['filename']} [{p['source_catalog']}]")
                print(f"  Required ABI lock: {res['abi_contract']['required_pipewire_audio_depend']}")
            return 0

        if args.command == "check-compat":
            pin_map: dict[str, str] | None = None
            if not args.allow_unpinned:
                pins = load_resolved_pins()
                pin_map = {p["filename"]: p["sha256"] for p in pins["packages"]}
                for mp in pins["mismatch_fixture_packages"]:
                    pin_map[mp["filename"]] = mp["sha256"]
            res = check_package_abi_compat(
                Path(args.overpressure_spa_alsa),
                Path(args.pipewire_audio),
                libpipewire_pkg=Path(args.libpipewire) if args.libpipewire else None,
                expected_pins=pin_map,
            )
            if args.format == "json":
                print(json.dumps(res, indent=2))
            else:
                print(f"Audio ABI compatibility: {'PASS' if res['compatible'] else 'REFUSED'}")
                print(f"  Required: {res['required_pipewire_audio']} | pipewire-audio: {res['supplied_pipewire_audio']} | libpipewire: {res['supplied_libpipewire']} (SONAME {res['libpipewire_soname_version']})")
                for err in res["errors"]:
                    print(f"  ERROR: {err}")
            return 0 if res["compatible"] else 2

        if args.command == "verify-sandbox":
            res = verify_audio_sandbox(
                Path(args.pkg_dir),
                Path(args.work_dir),
                mismatch_pkg_dir=Path(args.mismatch_pkg_dir) if args.mismatch_pkg_dir else None,
                skip_probe_compile=bool(args.skip_probe_compile),
            )
            if args.format == "json":
                print(json.dumps(res, indent=2))
            else:
                print("PICO 4 ARM64 Audio Stack Sandbox Verification: PASS")
                print(f"  Isolation: {res['isolation']['sandbox']} + {res['isolation']['emulator']}")
                print(f"  SPA-ALSA factories ({len(res['spa_inspect_factories'])}): {', '.join(res['spa_inspect_factories'])}")
                cfg = res["pico4_configs_verified"]
                print(
                    f"  PICO 4 configs (authentic pw-config): min-quantum={cfg['default_clock_min_quantum']}, "
                    f"period={cfg['alsa_period_size']}, headroom={cfg['alsa_headroom']}, disable-batch={cfg['alsa_disable_batch']}, "
                    f"monitor.v4l2={cfg['monitor_v4l2']}, monitor.libcamera={cfg['monitor_libcamera']}"
                )
                pr = res["arm64_runtime_probe"]
                if pr.get("executed"):
                    print(
                        f"  ARM64 probe: libpipewire={pr['pipewire_library_version']}, "
                        f"null-sink={pr['spa_null_sink_init']}, null-source={pr['spa_null_source_init']}, "
                        f"silence-frames={pr['alsa_null_silence_frames']}, ucm2={pr['alsa_ucm2_pico4_parsed']}"
                    )
                op = res.get("optin_context_selection_proof", {})
                if op.get("executed"):
                    print(
                        f"  Opt-in pw_context_load_spa_handle ({op['mechanism']}): "
                        f"baseline_alsa={op['baseline_pw_context_loads']['api.alsa.pcm.sink']}, "
                        f"optin_alsa={op['optin_pw_context_loads']['api.alsa.pcm.sink']}, "
                        f"stock_support={op['optin_pw_context_loads']['support.cpu']}, "
                        f"stock_audioconvert={op['optin_pw_context_loads']['audio.convert']}, "
                        f"stock_unchanged={op['stock_spa_alsa_unchanged']}, "
                        f"refused_1.4.9_base={op['incompatible_1_4_9_base_refused']}"
                    )
                mm = res["version_mismatch_refusal"]
                print(
                    f"  Version mismatch refusal: static_1.4.9={mm['static_1_4_9_refused']}, "
                    f"runtime_1.4.9={mm['runtime_1_4_9_refused']}, runtime_synthetic={mm['runtime_synthetic_refused']}"
                )
            return 0

        if args.command == "inspect-integration":
            res = inspect_audio_integration_state(
                Path(args.base_root),
                Path(args.pico4_overlay),
                optin_overlay=Path(args.optin_overlay) if args.optin_overlay else None,
                expected_pico4_manifest_sha256=args.expected_pico4_manifest_sha256,
                expected_optin_manifest_sha256=args.expected_optin_manifest_sha256,
                require_pinned_plugin=not bool(args.allow_unpinned_plugin),
            )
            if args.format == "json":
                print(json.dumps(res, indent=2))
            else:
                print(
                    f"PICO 4 Audio Integration State: {res['selection_status']} "
                    f"(can_use_patched_plugin={res['can_use_patched_plugin']}, base_pristine={res['base_pristine']})"
                )
                print(f"  Mechanism: {res['mechanism']}={res['spa_plugin_dir']}")
                for w in res["warnings"]:
                    print(f"  WARNING: {w}")
                for err in res["errors"]:
                    print(f"  ERROR: {err}")
            return 0 if (res["can_use_patched_plugin"] and res["selection_status"] in ("staged-only", "selected")) else 2

        if args.command == "stage-optin":
            res = stage_optin_spa_alsa_overlay(
                Path(args.base_root),
                Path(args.pico4_overlay),
                Path(args.out_dir),
                expected_pico4_manifest_sha256=args.expected_pico4_manifest_sha256,
                require_pinned_plugin=not bool(args.allow_unpinned_plugin),
            )
            if args.format == "json":
                print(json.dumps(res, indent=2))
            else:
                print(f"Staged opt-in PICO 4 SPA-ALSA overlay: {res['out_dir']}")
                print(f"  Status: {res['selection_status']} ({res['mechanism']}={res['spa_plugin_dir']})")
                print(f"  Manifest SHA-256: {res['manifest_sha256']}")
                print(f"  Files ({len(res['staged_files'])}): {', '.join(res['staged_files'])}")
            return 0

        return 1
    except (AudioDiagError, IntegrityError, VfsError, Ext4Error, ValueError, OSError) as exc:
        if getattr(args, "format", "text") == "json":
            print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
