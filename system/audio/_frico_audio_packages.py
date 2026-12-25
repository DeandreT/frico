# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Resolve pinned audio packages and inspect or extract bounded archives."""

from __future__ import annotations

from collections.abc import Callable
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
from tempfile import TemporaryFile, gettempdir
from typing import Any, BinaryIO

from _frico_audio_contract import (
    _DEPEND_EQ_RE,
    _LIBPW_SONAME_RE,
    MAX_PKG_COMPRESSED_BYTES,
    MAX_PKG_UNCOMPRESSED_BYTES,
    AudioDiagError,
)

from frico_system._file_integrity import FileDigest, verified_package_snapshot
from frico_system.contract import validate_package_license_policy
from frico_system.integrity import IntegrityError, sha256_file_bounded
from frico_system.vfs import (
    MAX_PKGINFO_BYTES,
    normalize_virtual_path,
    parse_elf_header,
    resolve_virtual_symlink,
)

if sys.version_info >= (3, 14):
    try:
        from compression import zstd as _stdlib_zstd
    except ImportError:  # pragma: no cover
        _stdlib_zstd = None
else:
    _stdlib_zstd = None


# Tight SPDX synonym map for standard Arch/FSF exception tags observed in pinned Holo Core
# and Steam Frame base runtime packages (gcc-libs, systemd-libs), keeping frico_system's
# foss-only validator strictly read-only and never allowing custom/proprietary tags.
_ARCH_FOSS_LICENSE_SYNONYMS: dict[str, str] = {
    "GPL-3.0-with-GCC-exception": "GPL-3.0-or-later WITH GCC-exception-3.1",
    "GPL-3.0-with-autoconf-exception": "GPL-3.0-or-later WITH Autoconf-exception-3.0",
    "GPL-2.0-or-later WITH Linux-syscall-note": "GPL-2.0-or-later",
    "GPL-2.0-only WITH Linux-syscall-note": "GPL-2.0-only",
    "BSD-3-Clause WITH PCRE2-exception": "BSD-3-Clause",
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
            _ARCH_FOSS_LICENSE_SYNONYMS.get(part.strip(), part)
            if part.strip()
            else part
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


def resolve_audio_pins(pins_json_path: Path, repo_root: Path) -> dict[str, Any]:
    """Merge minimal audio delta pins with read-only pins from target/ and steamframe/."""
    delta = json.loads(pins_json_path.read_text(encoding="utf-8"))
    if delta.get("schema_version") != 1:
        raise AudioDiagError(
            f"Unsupported audio_abi_pins.json schema_version: {delta.get('schema_version')!r}"
        )

    # 1. Read-only reuse from target/src/frico_target/catalog.py
    from frico_target.catalog import CURATED_BY_NAME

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
    sf_path = repo_root / delta["reused_sources"]["steamframe_manifest"]["path"]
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
                "source_catalog": delta["reused_sources"]["steamframe_manifest"][
                    "path"
                ],
                "size_bytes": int(item["size"]),
            }
        )

    # 3. Minimal audio-only delta packages from system/audio/audio_abi_pins.json
    for item in delta["audio_packages"]:
        rec = dict(item)
        rec["source_catalog"] = "system/audio/audio_abi_pins.json"
        resolved_packages.append(rec)

    known_bytes = sum(
        int(p["size_bytes"]) for p in resolved_packages if p.get("size_bytes")
    )
    mismatch_bytes = sum(
        int(p["size_bytes"]) for p in delta["mismatch_fixture_packages"]
    )
    return {
        "schema_version": 1,
        "name": delta["name"],
        "abi_contract": delta["abi_contract"],
        "packages": resolved_packages,
        "mismatch_fixture_packages": delta["mismatch_fixture_packages"],
        "expected_member_digests": delta["expected_member_digests"],
        "known_compressed_bytes": known_bytes,
        "mismatch_compressed_bytes": mismatch_bytes,
        "max_compressed_download_mib": delta["abi_contract"][
            "max_compressed_download_mib"
        ],
    }


def _decompress_pkg_tar_bounded(
    pkg_path: Path, *, max_bytes: int = MAX_PKG_UNCOMPRESSED_BYTES
) -> bytes:
    """Read an unpinned local archive through a verified snapshot and a bounded decoder."""
    raw_tar, _ = _read_verified_pkg_tar(pkg_path, None, max_bytes=max_bytes)
    return raw_tar


def _read_verified_pkg_tar(
    pkg_path: Path,
    expected_sha256: str | None,
    *,
    max_bytes: int = MAX_PKG_UNCOMPRESSED_BYTES,
) -> tuple[bytes, FileDigest]:
    if expected_sha256 is None:
        expected_sha256, _ = sha256_file_bounded(
            pkg_path, max_bytes=MAX_PKG_COMPRESSED_BYTES, follow_symlinks=False
        )
    with verified_package_snapshot(
        pkg_path,
        expected_sha256,
        max_bytes=MAX_PKG_COMPRESSED_BYTES,
        directory=Path(gettempdir()),
    ) as (snapshot, digest):
        return _decode_pkg_snapshot(snapshot, pkg_path.name, max_bytes), digest


def _read_bounded_zstd(
    read: Callable[[int], bytes], filename: str, max_bytes: int
) -> bytes:
    out = bytearray()
    while chunk := read(min(65536, max(0, max_bytes - len(out)) + 1)):
        out.extend(chunk)
        if len(out) > max_bytes:
            raise AudioDiagError(
                f"Decompression of {filename} exceeded {max_bytes} bytes"
            )
    return bytes(out)


def _decode_pkg_snapshot(snapshot: BinaryIO, filename: str, max_bytes: int) -> bytes:
    name = filename.lower()
    if name.endswith((".zst", ".zstd")):
        if _stdlib_zstd is not None:
            with _stdlib_zstd.open(snapshot, "rb") as fh:
                return _read_bounded_zstd(fh.read, filename, max_bytes)
        zstd_bin = shutil.which("zstd")
        if not zstd_bin:
            raise AudioDiagError(
                "Cannot decompress .zst: Python lacks compression.zstd and zstd not found"
            )
        with (
            TemporaryFile() as stderr,
            subprocess.Popen(
                [zstd_bin, "-dc", "--no-progress"],
                stdin=snapshot,
                stdout=subprocess.PIPE,
                stderr=stderr,
            ) as proc,
        ):
            assert proc.stdout is not None
            try:
                raw = _read_bounded_zstd(proc.stdout.read, filename, max_bytes)
                if proc.wait(timeout=30) != 0:
                    stderr.seek(0)
                    err = stderr.read(65536).decode("utf-8", errors="replace").strip()
                    raise AudioDiagError(f"zstd failed on {filename}: {err}")
                return raw
            finally:
                if proc.poll() is None:
                    proc.kill()
    if name.endswith(".tar"):
        raw = snapshot.read(max(0, max_bytes) + 1)
        if len(raw) > max_bytes:
            raise AudioDiagError(f"Archive {filename} exceeded {max_bytes} bytes")
        return raw
    raise AudioDiagError(f"Unsupported package extension: {filename}")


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
    raw_tar, (pkg_sha, comp_size) = _read_verified_pkg_tar(pkg_path, expected_sha256)
    pkginfo: dict[str, Any] = {
        "pkgname": "",
        "pkgver": "",
        "arch": "",
        "licenses": [],
        "depends": [],
    }
    members_meta: dict[str, dict[str, Any]] = {}
    soname_pw_versions: list[str] = []
    soname_member_paths: list[str] = []
    has_install = False

    with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:") as tf:
        for m in tf.getmembers():
            raw_name = m.name.removeprefix("./")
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
    soname_member_path = (
        soname_member_paths[0] if len(soname_member_paths) == 1 else None
    )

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
            raise IntegrityError(
                f"Invalid empty SHA-256 pin for {role} package {pkg_path.name!r}"
            )
        return pin

    spa_meta = inspect_arch_pkg_metadata(
        overpressure_spa_alsa_pkg,
        expected_sha256=_resolve_required_pin(
            overpressure_spa_alsa_pkg, "overpressure-spa-alsa"
        ),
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
        errors.append(
            "overpressure-spa-alsa missing usr/lib/overpressure-spa-alsa/libspa-alsa.so"
        )
    elif not _is_valid_aarch64_elf(op_so.get("elf")):
        errors.append(
            "usr/lib/overpressure-spa-alsa/libspa-alsa.so is not a valid little-endian aarch64 ELF64 binary"
        )
    if stock_so is None:
        errors.append("pipewire-audio missing usr/lib/spa-0.2/alsa/libspa-alsa.so")
    elif not _is_valid_aarch64_elf(stock_so.get("elf")):
        errors.append(
            "usr/lib/spa-0.2/alsa/libspa-alsa.so is not a valid little-endian aarch64 ELF64 binary"
        )
    if (
        op_so is not None
        and stock_so is not None
        and op_so["sha256"] == stock_so["sha256"]
    ):
        errors.append(
            "overpressure-spa-alsa libspa-alsa.so has identical SHA-256 to stock pipewire-audio plugin"
        )

    return {
        "compatible": len(errors) == 0,
        "pinned_verified": expected_pins is not None,
        "required_pipewire_audio": required_pwa_ver,
        "supplied_pipewire_audio": pwa_pkgver,
        "supplied_libpipewire": lpw_meta["pkginfo"]["pkgver"] if lpw_meta else None,
        "libpipewire_soname_version": lpw_meta["soname_pipewire_version"]
        if lpw_meta
        else None,
        "pipewire_audio_version_match": version_match,
        "libpipewire_version_match": libpw_version_match,
        "overpressure_spa_alsa_sha256": op_so["sha256"] if op_so else None,
        "stock_spa_alsa_sha256": stock_so["sha256"] if stock_so else None,
        "errors": errors,
    }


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
    raw_tar, _ = _read_verified_pkg_tar(pkg_path, expected_sha256)
    seen_digests: dict[str, str] = {}
    pkg_licenses: list[str] = []
    pkgname = pkg_path.name

    with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:") as tf:
        members = tf.getmembers()
        for m in members:
            raw_name = m.name.removeprefix("./")
            if raw_name == ".PKGINFO" and m.isreg() and m.size <= MAX_PKGINFO_BYTES:
                ef = tf.extractfile(m)
                assert ef is not None
                for line in (
                    ef.read(MAX_PKGINFO_BYTES)
                    .decode("utf-8", errors="replace")
                    .splitlines()
                ):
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
            raw_name = m.name.removeprefix("./")
            if raw_name.startswith(".") or raw_name == ".":
                continue
            norm = normalize_virtual_path(raw_name)
            if not norm:
                continue
            if not (
                norm in only_exact or any(norm.startswith(p) for p in only_prefixes)
            ):
                continue
            if m.isdev() or m.isfifo():
                raise AudioDiagError(
                    f"Refusing device/FIFO {norm!r} in {pkg_path.name}"
                )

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
                            raise AudioDiagError(
                                f"Member /{norm} is not a valid aarch64 ELF"
                            )
                dst.parent.mkdir(parents=True, exist_ok=True)
                if os.path.lexists(dst):
                    dst.unlink()
                dst.write_bytes(data)
                os.chmod(dst, m.mode & 0o777)
                seen_digests[norm] = digest
            else:
                raise AudioDiagError(
                    f"Unsupported tar member type at /{norm} in {pkg_path.name}"
                )

    return seen_digests
