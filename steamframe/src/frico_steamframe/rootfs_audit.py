# SPDX-License-Identifier: MIT
"""Strictly read-only, root-confined rootfs auditor for Steam Frame OS -> PICO 4.

Inspects an extracted local Steam Frame OS or Holo Core aarch64 rootfs tree
without executing or loading target binaries, without probing host paths or
host dynamic linker search dirs, and while resolving every intermediate path
component and symlink strictly inside the confined root directory.

Validates:
  - Upstream holo/steamos-manager DeviceMatch required fields (device, variant,
    dt.compatible == "pico,phoenix") via stdlib tomllib.
  - Documented ARM64 system-scope OpenXR loader search order (arch-specific
    active_runtime.aarch64.json before active_runtime.json; /etc/xdg then /etc;
    /usr/share alone is not active).
  - Documented Linux Vulkan-Loader system-scope ICD directories.
  - Real root-confined native aarch64 ELF verification for declared OpenXR and
    Vulkan Turnip library_path targets (distinguishing merely declared manifests
    from verified compatible ELF shared objects).
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
import json
import os
from pathlib import Path
import stat
from typing import Any

try:
    import tomllib  # Python 3.11+
except ImportError:  # pragma: no cover - Python 3.10 fallback
    tomllib = None  # type: ignore[assignment]

from .catalog import (
    PICO4_BOARD_COMPATIBLE,
    PICO4_IGNORE_PKGS,
    PICO4_SOC_COMPATIBLE,
    REMAINING_HARD_BLOCKERS,
)
from .elf_audit import ELFAnalysis, ELFParseError, analyze_elf, is_elf_file
from .repo_audit import RepoAuditError, audit_pacman_repo
from .steamos_manager import (
    AMBIGUOUS_PICO4_COMPATIBLES,
    STEAMOS_MANAGER_DEVICES_DIR,
    STEAMOS_MANAGER_IGNORED_ETC_DEVICES_DIR,
    validate_device_config_toml,
)

MAX_TEXT_FILE_BYTES = 1 * 1024 * 1024
DEFAULT_MAX_ELF_SAMPLES = 64
MAX_SYMLINK_DEPTH = 16

# Documented Khronos OpenXR-SDK-Source manifest_file.cpp system-scope order for aarch64 Linux:
# XDG_CONFIG_DIRS fallback (/etc/xdg) then SYSCONFDIR (/etc), decorated arch before undecorated.
OPENXR_SYSTEM_CANDIDATES: tuple[str, ...] = (
    "etc/xdg/openxr/1/active_runtime.aarch64.json",
    "etc/xdg/openxr/1/active_runtime.json",
    "etc/openxr/1/active_runtime.aarch64.json",
    "etc/openxr/1/active_runtime.json",
)
OPENXR_NON_ACTIVE_DATA_CANDIDATES: tuple[str, ...] = (
    "usr/share/openxr/1/active_runtime.aarch64.json",
    "usr/share/openxr/1/active_runtime.json",
)

# Documented Khronos Vulkan-Loader LoaderDriverInterface.md system-scope ICD search directories
VULKAN_SYSTEM_ICD_DIRS: tuple[str, ...] = (
    "etc/xdg/vulkan/icd.d",
    "usr/local/etc/vulkan/icd.d",
    "etc/vulkan/icd.d",
    "usr/local/share/vulkan/icd.d",
    "usr/share/vulkan/icd.d",
)


class RootfsAuditError(ValueError):
    """Raised when a rootfs directory does not exist or cannot be audited safely."""


@dataclass
class RootfsAuditReport:
    source: str
    os_classification: str  # "steam_frame_os", "holo_core_aarch64_preview", "steam_deck_os", "generic_linux", "unknown"
    os_release: dict[str, str]
    steamos_manager_profiles: list[dict[str, Any]]
    vulkan_icds: list[dict[str, Any]]
    openxr_runtime: dict[str, Any] | None
    has_deckard_mesavars: bool
    has_zram_config: bool
    active_pacman_ignorepkg: dict[str, Any]
    active_pacman_siglevels: list[str]
    staged_templates_detected: list[str]
    pacman_local_summary: dict[str, Any] | None
    elf_summary: dict[str, Any]
    elf_samples: list[dict[str, Any]]
    rejected_symlinks: list[str]
    compatibility_gaps: list[str]
    warnings: list[str]
    boot_ready: bool = False
    remaining_hard_blockers: list[str] = field(default_factory=lambda: list(REMAINING_HARD_BLOCKERS))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _is_within_root(candidate: Path, root_real: Path) -> bool:
    return candidate == root_real or root_real in candidate.parents


def _resolve_in_root(
    root_real: Path,
    rel_path: str,
    rejected: list[str],
    *,
    expect_dir: bool = False,
) -> Path | None:
    """Resolve ``rel_path`` component-by-component strictly inside ``root_real``.

    Never probes the host filesystem outside ``root_real``. Relative symlinks
    escaping above ``root_real``, explicit ``..`` escapes, and symlink loops are
    rejected and recorded in ``rejected``. Absolute symlinks are remapped
    strictly inside ``root_real`` (chroot semantics).
    """
    clean_label = "/" + rel_path.lstrip("/")
    pending: list[str] = [p for p in Path(rel_path.lstrip("/")).parts if p not in ("", ".")]
    current = root_real
    hops = 0

    while pending:
        part = pending.pop(0)
        if part in ("", "."):
            continue
        if part == "..":
            if current == root_real:
                rejected.append(f"{clean_label}: path traversal escapes rootfs")
                return None
            current = current.parent
            continue

        nxt = current / part
        try:
            st = os.lstat(nxt)
        except OSError:
            return None

        if stat.S_ISLNK(st.st_mode):
            hops += 1
            if hops > MAX_SYMLINK_DEPTH:
                rejected.append(f"{clean_label}: symlink loop/depth limit exceeded")
                return None
            try:
                target = os.readlink(nxt)
            except OSError:
                return None
            if target.startswith("/"):
                current = root_real
                target_parts = [p for p in Path(target.lstrip("/")).parts if p not in ("", ".")]
            else:
                target_parts = [p for p in Path(target).parts if p not in ("", ".")]
            pending = target_parts + pending
            continue

        current = nxt

    if not _is_within_root(current, root_real):
        rejected.append(f"{clean_label}: resolved outside rootfs")
        return None

    try:
        final_st = os.lstat(current)
    except OSError:
        return None
    if expect_dir:
        return current if stat.S_ISDIR(final_st.st_mode) else None
    return current if stat.S_ISREG(final_st.st_mode) else None


def _read_bounded_text(path: Path, max_bytes: int = MAX_TEXT_FILE_BYTES) -> tuple[str | None, str | None]:
    """Read a regular file without following symlinks within a strict byte cap."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        return None, f"I/O error opening {path.name}: {exc}"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            os.close(fd)
            return None, f"Skipped non-regular file {path.name}"
        fh = os.fdopen(fd, "rb")
    except OSError as exc:
        try:
            os.close(fd)
        except OSError:
            pass
        return None, f"I/O error inspecting {path.name}: {exc}"

    with fh:
        try:
            raw = fh.read(max_bytes + 1)
        except OSError as exc:
            return None, f"I/O error reading {path.name}: {exc}"

    if len(raw) > max_bytes:
        return None, f"Skipped oversized text file {path.name} (> {max_bytes} bytes)"
    return raw.decode("utf-8", errors="replace"), None


def _safe_read_text(root_real: Path, rel_path: str, rejected: list[str], warnings: list[str]) -> str | None:
    target = _resolve_in_root(root_real, rel_path, rejected, expect_dir=False)
    if target is None:
        return None
    text, err = _read_bounded_text(target, MAX_TEXT_FILE_BYTES)
    if err:
        warnings.append(f"/{rel_path.lstrip('/')}: {err}")
    return text


def _safe_list_regular_files(
    root_real: Path,
    rel_dir: str,
    suffix: str,
    rejected: list[str],
    warnings: list[str],
) -> list[tuple[str, Path]]:
    base = _resolve_in_root(root_real, rel_dir, rejected, expect_dir=True)
    if base is None:
        return []
    try:
        entries = sorted(os.scandir(base), key=lambda e: e.name)
    except OSError as exc:
        warnings.append(f"/{rel_dir.strip('/')}: cannot read directory ({exc})")
        return []

    out: list[tuple[str, Path]] = []
    prefix = rel_dir.strip("/")
    for entry in entries:
        if suffix and not entry.name.endswith(suffix):
            continue
        rel = f"{prefix}/{entry.name}" if prefix else entry.name
        resolved = _resolve_in_root(root_real, rel, rejected, expect_dir=False)
        if resolved is not None:
            out.append((f"/{rel}", resolved))
    return out


def _parse_os_release(text: str) -> dict[str, str]:
    data: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
            v = v[1:-1]
        data[k.strip()] = v
    return data


def _extract_active_pacman_servers(pacman_conf: str, mirrorlist: str) -> list[str]:
    servers: list[str] = []
    for text in (pacman_conf, mirrorlist):
        for raw in text.splitlines():
            line = raw.split("#", 1)[0].strip()
            if line.lower().startswith("server") and "=" in line:
                servers.append(line.split("=", 1)[1].strip().lower())
    return servers


def _classify_os(os_rel: dict[str, str], pacman_conf: str, mirrorlist: str) -> str:
    """Classify OS strictly from os-release and active pacman Server URLs (never IgnorePkg)."""
    os_id = os_rel.get("ID", "").strip().lower()
    variant = os_rel.get("VARIANT_ID", "").strip().lower()
    ver = os_rel.get("VERSION_ID", "").strip().lower()
    pretty = os_rel.get("PRETTY_NAME", "").strip().lower()
    servers = " ".join(_extract_active_pacman_servers(pacman_conf, mirrorlist))

    if os_id == "holo-core":
        return "holo_core_aarch64_preview"

    if os_id == "steamos":
        if "steamframe" in variant or "deckard" in variant or ver.startswith("0.") or "archlinux-deckard" in servers:
            return "steam_frame_os"
        if (
            "steamdeck" in variant
            or "jupiter" in variant
            or "galileo" in variant
            or "steamdeck-packages.steamos.cloud/archlinux-mirror" in servers
            or (ver.startswith("3.") and "holo-core-aarch64-preview" not in servers)
        ):
            return "steam_deck_os"
        if "holo-core-aarch64-preview" in servers:
            return "steam_frame_os"
        return "generic_linux"

    if "holo-core-aarch64-preview" in servers or (os_id == "arch" and "holo-core-aarch64-preview" in pretty):
        return "holo_core_aarch64_preview"
    if os_id:
        return "generic_linux"
    return "unknown"


def _parse_steamos_manager_toml(rel_path: str, text: str) -> dict[str, Any]:
    """Validate steamos-manager DeviceConfig TOML against shipped 26.4.1-2 rules."""
    return validate_device_config_toml(rel_path, text, toml_module=tomllib)


def _verify_manifest_library(
    root_real: Path,
    manifest_rel_path: str,
    resolved_manifest_path: Path,
    library_path: str,
    rejected: list[str],
) -> dict[str, Any]:
    """Resolve and verify a manifest ``library_path`` strictly inside ``root_real``.

    Never executes or dlopens target files and never consults host dynamic
    linker search paths. Supports absolute paths inside rootfs, relative paths
    relative to the real (or fallback declared) manifest directory inside
    rootfs, and symlinks contained within rootfs.
    """
    lib = library_path.strip()
    if "\\" in lib:
        return {
            "declared_library_path": library_path,
            "resolved_path": None,
            "status": "invalid_path",
            "elf_machine": None,
            "abi_verdict": None,
            "detail": f"Unexpected backslash path separator in Linux manifest library_path {library_path!r}.",
        }

    # Bare soname (no '/'): depends on runtime dynamic linker search path; cannot verify offline without host ld
    if "/" not in lib:
        return {
            "declared_library_path": library_path,
            "resolved_path": None,
            "status": "unresolved_bare_soname",
            "elf_machine": None,
            "abi_verdict": None,
            "detail": (
                f"Bare soname {library_path!r} (no directory component) cannot be verified offline "
                "without consulting target ld.so.cache/search paths; not treated as verified."
            ),
        }

    candidates_to_try: list[str] = []
    if lib.startswith("/"):
        candidates_to_try.append(lib.lstrip("/"))
    else:
        # Per OpenXR manifest_file.cpp & Vulkan LoaderDriverInterface.md:
        # resolve relative to real manifest file directory first, then declared path directory.
        try:
            real_parent_rel = resolved_manifest_path.parent.relative_to(root_real).as_posix()
            candidates_to_try.append(f"{real_parent_rel}/{lib}" if real_parent_rel != "." else lib)
        except ValueError:
            pass
        decl_parent_rel = Path(manifest_rel_path.lstrip("/")).parent.as_posix()
        decl_cand = f"{decl_parent_rel}/{lib}" if decl_parent_rel != "." else lib
        if decl_cand not in candidates_to_try:
            candidates_to_try.append(decl_cand)

    resolved_lib: Path | None = None
    escaped = False
    for cand in candidates_to_try:
        before_rej = len(rejected)
        resolved = _resolve_in_root(root_real, cand, rejected, expect_dir=False)
        if len(rejected) > before_rej:
            escaped = True
            break
        if resolved is not None:
            resolved_lib = resolved
            break

    if escaped:
        return {
            "declared_library_path": library_path,
            "resolved_path": None,
            "status": "escaping_path",
            "elf_machine": None,
            "abi_verdict": None,
            "detail": f"library_path {library_path!r} escapes target rootfs boundary.",
        }

    if resolved_lib is None:
        return {
            "declared_library_path": library_path,
            "resolved_path": None,
            "status": "missing",
            "elf_machine": None,
            "abi_verdict": None,
            "detail": f"Declared library_path {library_path!r} does not exist inside target rootfs.",
        }

    rel_display = "/" + resolved_lib.relative_to(root_real).as_posix()
    try:
        elf = analyze_elf(resolved_lib, display_path=rel_display, follow_symlinks=False)
    except ELFParseError as exc:
        return {
            "declared_library_path": library_path,
            "resolved_path": rel_display,
            "status": "invalid_elf",
            "elf_machine": None,
            "abi_verdict": None,
            "detail": f"Resolved library {rel_display} is not a valid ELF binary ({exc}).",
        }

    if elf.abi_verdict != "compatible":
        return {
            "declared_library_path": library_path,
            "resolved_path": rel_display,
            "status": "incompatible_elf",
            "elf_machine": elf.machine_name,
            "abi_verdict": elf.abi_verdict,
            "detail": (
                f"Resolved library {rel_display} is incompatible with native PICO 4 aarch64 glibc userspace "
                f"(machine={elf.machine_name}, endian={elf.endian}, verdict={elf.abi_verdict})."
            ),
        }

    return {
        "declared_library_path": library_path,
        "resolved_path": rel_display,
        "status": "verified_aarch64_elf",
        "elf_machine": elf.machine_name,
        "abi_verdict": elf.abi_verdict,
        "detail": f"Verified root-confined native aarch64 ELF library at {rel_display}.",
    }


def _audit_active_pacman_conf(pacman_conf: str) -> tuple[dict[str, Any], list[str]]:
    """Parse active IgnorePkg and SigLevel directives from /etc/pacman.conf ONLY."""
    ignored: set[str] = set()
    siglevels: list[str] = []
    for raw in pacman_conf.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or "=" not in line:
            continue
        key, rhs = line.split("=", 1)
        key_clean = key.strip()
        rhs_clean = rhs.strip()
        if key_clean == "IgnorePkg":
            ignored.update(tok for tok in rhs_clean.split() if tok)
        elif key_clean in ("SigLevel", "LocalFileSigLevel", "RemoteFileSigLevel"):
            siglevels.append(f"{key_clean} = {rhs_clean}")
    required = set(PICO4_IGNORE_PKGS)
    missing = sorted(required - ignored)
    return (
        {
            "active_pacman_conf_present": bool(pacman_conf.strip()),
            "configured_ignorepkg_count": len(ignored),
            "critical_deckard_pkgs_guarded": len(required) - len(missing),
            "critical_deckard_pkgs_total": len(required),
            "missing_critical_guards": missing,
            "guardrail_limitation": (
                "IgnorePkg is an upgrade guardrail only; it does not enforce licenses or prevent "
                "explicit manual `pacman -S <pkg>` installation."
            ),
        },
        siglevels,
    )


def _sample_elf_binaries(
    root_real: Path,
    max_samples: int,
    rejected: list[str],
    warnings: list[str],
) -> tuple[list[ELFAnalysis], list[str]]:
    scan_dirs = ("usr/bin", "bin", "usr/lib", "usr/libexec", "lib")
    analyses: list[ELFAnalysis] = []
    parse_errors: list[str] = []
    visited_dirs: set[Path] = set()

    for rel_dir in scan_dirs:
        if len(analyses) >= max_samples:
            break
        base = _resolve_in_root(root_real, rel_dir, rejected, expect_dir=True)
        if base is None or base in visited_dirs:
            continue
        visited_dirs.add(base)
        try:
            entries = sorted(os.scandir(base), key=lambda e: e.name)
        except OSError as exc:
            warnings.append(f"/{rel_dir}: cannot scan directory ({exc})")
            continue

        for entry in entries:
            if len(analyses) >= max_samples:
                break
            rel = f"{rel_dir}/{entry.name}"
            try:
                is_link = entry.is_symlink()
            except OSError:
                continue
            if is_link:
                _resolve_in_root(root_real, rel, rejected, expect_dir=False)
                continue
            target = _resolve_in_root(root_real, rel, rejected, expect_dir=False)
            if target is None or not is_elf_file(target):
                continue
            try:
                analyses.append(analyze_elf(target, display_path=f"/{rel}", follow_symlinks=False))
            except ELFParseError as exc:
                parse_errors.append(str(exc))

    return analyses, parse_errors


def audit_rootfs(path: Path, *, max_elf_samples: int = DEFAULT_MAX_ELF_SAMPLES) -> RootfsAuditReport:
    """Audit an extracted local Steam Frame / Holo Core rootfs directory for PICO 4 readiness."""
    try:
        st = os.stat(path)
    except OSError as exc:
        raise RootfsAuditError(f"Rootfs path cannot be accessed ({path}): {exc}") from exc
    if not stat.S_ISDIR(st.st_mode):
        raise RootfsAuditError(f"Rootfs path is not a directory: {path}")

    root_real = path.resolve()
    rejected_symlinks: list[str] = []
    gaps: list[str] = []
    warnings: list[str] = []

    os_rel_text = _safe_read_text(root_real, "etc/os-release", rejected_symlinks, warnings) or _safe_read_text(
        root_real, "usr/lib/os-release", rejected_symlinks, warnings
    )
    os_release = _parse_os_release(os_rel_text) if os_rel_text else {}

    active_pacman_conf = _safe_read_text(root_real, "etc/pacman.conf", rejected_symlinks, warnings) or ""
    mirrorlist = _safe_read_text(root_real, "etc/pacman.d/mirrorlist", rejected_symlinks, warnings) or ""

    staged_templates: list[str] = []
    for tpl_rel in (
        "templates/pacman/frico-holo-aarch64-foss.conf.template",
        "templates/steamos-manager/pico-phoenix.toml.template",
        "templates/env/pico4-mesavars.sh.template",
        "templates/systemd/50-frico-pico4-zram.conf.template",
        "etc/pacman.d/frico-holo-aarch64-foss.conf.template",
    ):
        if _resolve_in_root(root_real, tpl_rel, rejected_symlinks, expect_dir=False) is not None:
            staged_templates.append(f"/{tpl_rel}")

    os_class = _classify_os(os_release, active_pacman_conf, mirrorlist)

    if os_class == "steam_deck_os":
        gaps.append(
            "Rootfs identifies as Steam Deck OS (x86_64 SteamOS 3.x), not Steam Frame OS (aarch64 SteamOS 0.x)."
        )
    elif os_class == "holo_core_aarch64_preview":
        warnings.append(
            "Rootfs identifies as Collabora/Valve Holo Core aarch64 preview (base FOSS Arch aarch64 "
            "foundation, distinct from Steam Frame OS proper; lacks Steam Client, SteamVR, and session stack)."
        )
    elif os_class == "unknown":
        gaps.append(
            "Missing /etc/os-release and /usr/lib/os-release: target directory does not appear to be an "
            "extracted Linux OS rootfs (a staged template skeleton is not an OS)."
        )

    active_servers = _extract_active_pacman_servers(active_pacman_conf, mirrorlist)
    if any("steamdeck-packages.steamos.cloud/archlinux-mirror" in s for s in active_servers):
        gaps.append(
            "Active Pacman server configuration references steamdeck-packages.steamos.cloud/archlinux-mirror (x86_64 only)."
        )

    ignorepkg_info, siglevels = _audit_active_pacman_conf(active_pacman_conf)
    if not ignorepkg_info["active_pacman_conf_present"]:
        gaps.append(
            "Missing active /etc/pacman.conf (staged .template files are non-active and do not guard upgrades)."
        )
    elif ignorepkg_info["missing_critical_guards"]:
        gaps.append(
            f"Active /etc/pacman.conf IgnorePkg does not guard {len(ignorepkg_info['missing_critical_guards'])}/"
            f"{ignorepkg_info['critical_deckard_pkgs_total']} SM8650/Deckard hardware & kernel packages."
        )

    for sl in siglevels:
        low = sl.lower()
        if any(tok in low for tok in ("trustall", "never", "optional")):
            gaps.append(
                f"Permissive Pacman signature setting in active /etc/pacman.conf ({sl!r}); require "
                "trusted signatures (SigLevel = Required DatabaseRequired) so unsigned/untrusted "
                "packages cannot be installed."
            )

    # Active steamos-manager device profiles (shipped 26.4.1-2 loads ONLY /usr/share/steamos-manager/devices/*.toml)
    profiles: list[dict[str, Any]] = []
    for rel_file, fpath in _safe_list_regular_files(
        root_real, STEAMOS_MANAGER_DEVICES_DIR, ".toml", rejected_symlinks, warnings
    ):
        txt, err = _read_bounded_text(fpath, MAX_TEXT_FILE_BYTES)
        if err:
            warnings.append(f"{rel_file}: {err}")
            continue
        if txt is not None:
            parsed_prof = _parse_steamos_manager_toml(rel_file, txt)
            profiles.append(parsed_prof)
            if not parsed_prof.get("valid_schema", False):
                errs = "; ".join(parsed_prof.get("schema_errors") or ["invalid schema"])
                gaps.append(f"Invalid steamos-manager DeviceConfig {rel_file}: {errs}")

    # Flag misplaced /etc/steamos-manager/devices/*.toml (ignored by real steamos-manager 26.4.1-2)
    ignored_etc_profiles = _safe_list_regular_files(
        root_real, STEAMOS_MANAGER_IGNORED_ETC_DEVICES_DIR, ".toml", rejected_symlinks, warnings
    )
    if ignored_etc_profiles:
        etc_names = ", ".join(rel for rel, _ in ignored_etc_profiles)
        warnings.append(
            f"Found steamos-manager device TOML(s) under /{STEAMOS_MANAGER_IGNORED_ETC_DEVICES_DIR} "
            f"({etc_names}): shipped steamos-manager 26.4.1-2 ignores /etc/steamos-manager/devices "
            f"and loads ONLY /{STEAMOS_MANAGER_DEVICES_DIR}/*.toml."
        )

    valid_compats = {c for p in profiles if p.get("valid_schema") for c in p.get("dt_compatible", [])}
    has_exact_phoenix = PICO4_BOARD_COMPATIBLE in valid_compats
    has_generic_sm8250_only = (PICO4_SOC_COMPATIBLE in valid_compats) and not has_exact_phoenix
    has_sm8650 = "qcom,sm8650" in valid_compats

    # Detect unguarded ambiguous matchers (qcom,sm8250 / qcom,kona-mtp / qcom,kona without dt.present/dt.matches)
    # that can non-deterministically shadow pico,phoenix under steamos-manager's unsorted read_dir() scan.
    for prof in profiles:
        if not prof.get("valid_schema"):
            continue
        for matcher in prof.get("dt_matchers", []):
            compat = matcher.get("dt_compatible")
            unguarded = (not matcher.get("dt_present")) and (not matcher.get("dt_matches"))
            if compat in AMBIGUOUS_PICO4_COMPATIBLES and unguarded:
                if has_exact_phoenix or compat != PICO4_SOC_COMPATIBLE:
                    gaps.append(
                        f"steamos-manager profile {prof['path']} defines an unguarded ambiguous "
                        f"compatible {compat!r}; real steamos-manager scans /{STEAMOS_MANAGER_DEVICES_DIR} "
                        f"in unsorted read_dir order and can shadow exact '{PICO4_BOARD_COMPATIBLE}' "
                        f"or misidentify unrelated boards."
                    )
        if PICO4_BOARD_COMPATIBLE in prof.get("dt_compatible", []) and not prof.get("identity_only", True):
            tsecs = ", ".join(prof.get("tuning_sections", []))
            warnings.append(
                f"steamos-manager PICO 4 profile {prof['path']} includes hardware tuning section(s) "
                f"({tsecs}); prefer an identity-only profile until sysfs paths, thermal ceilings, and "
                f"26.4.1-2 schema compatibility are verified on hardware."
            )

    if not has_exact_phoenix:
        if has_generic_sm8250_only:
            gaps.append(
                f"steamos-manager profile matches generic SoC '{PICO4_SOC_COMPATIBLE}' instead of exact "
                f"PICO 4 board compatible '{PICO4_BOARD_COMPATIBLE}' (per overpressure/linux phoenix/7.2 DTS)."
            )
        elif has_sm8650:
            gaps.append(
                f"steamos-manager has Steam Frame SM8650 profile ('qcom,sm8650') and lacks a schema-valid "
                f"active PICO 4 board profile matching exact compatible '{PICO4_BOARD_COMPATIBLE}'."
            )
        else:
            gaps.append(
                f"Missing schema-valid active steamos-manager device profile for exact PICO 4 board "
                f"compatible '{PICO4_BOARD_COMPATIBLE}' in /{STEAMOS_MANAGER_DEVICES_DIR}/*.toml."
            )

    # Vulkan ICDs across documented Linux Vulkan-Loader system search dirs, with real ELF verification
    has_deckard_mesavars = _resolve_in_root(root_real, "usr/share/deckard/mesavars.sh", rejected_symlinks) is not None
    vulkan_icds: list[dict[str, Any]] = []
    seen_icd_paths: set[Path] = set()
    verified_turnip_icd = False
    declared_turnip_icd = False

    for icd_dir in VULKAN_SYSTEM_ICD_DIRS:
        for rel_file, fpath in _safe_list_regular_files(root_real, icd_dir, ".json", rejected_symlinks, warnings):
            if fpath in seen_icd_paths:
                continue
            seen_icd_paths.add(fpath)
            fname = Path(rel_file).name
            txt, err = _read_bounded_text(fpath, MAX_TEXT_FILE_BYTES)
            if err or txt is None:
                gaps.append(f"Unreadable Vulkan ICD manifest {rel_file}: {err}")
                continue
            try:
                doc = json.loads(txt)
            except json.JSONDecodeError as exc:
                gaps.append(f"Malformed JSON in Vulkan ICD manifest {rel_file}: {exc}")
                continue
            if not isinstance(doc, dict) or not isinstance(doc.get("ICD"), dict):
                gaps.append(f"Invalid Vulkan ICD schema in {rel_file}: expected top-level object with 'ICD' object.")
                continue
            lib_path = doc["ICD"].get("library_path")
            if not isinstance(lib_path, str) or not lib_path.strip():
                gaps.append(f"Invalid Vulkan ICD {rel_file}: missing non-empty string 'ICD.library_path'.")
                continue

            lib_check = _verify_manifest_library(root_real, rel_file, fpath, lib_path, rejected_symlinks)
            low_lib = lib_path.lower()
            low_name = fname.lower()
            resolved_low = (lib_check.get("resolved_path") or "").lower()
            is_turnip = ("freedreno" in low_lib) or ("freedreno" in low_name) or ("turnip" in low_name) or ("freedreno" in resolved_low)

            icd_record = {
                "manifest": rel_file,
                "is_turnip_declared": is_turnip,
                **lib_check,
            }
            vulkan_icds.append(icd_record)

            if "radeon" in low_lib or "amd" in low_lib:
                gaps.append(f"Vulkan ICD {rel_file} targets AMD/Radeon ({lib_path}), not Adreno 650 Turnip.")
            elif "kgsl" in low_lib:
                warnings.append(f"Vulkan ICD {rel_file} references KGSL ({lib_path}); mainline SM8250 uses DRM msm Turnip.")

            if is_turnip:
                declared_turnip_icd = True
                if lib_check["status"] == "verified_aarch64_elf":
                    verified_turnip_icd = True
                else:
                    gaps.append(f"Turnip Vulkan ICD {rel_file} library verification failed: {lib_check['detail']}")
            elif lib_check["status"] != "verified_aarch64_elf":
                warnings.append(f"Non-Turnip Vulkan ICD {rel_file} library not verified: {lib_check['detail']}")

    if not vulkan_icds:
        gaps.append(
            "Missing Vulkan ICD manifests across system search dirs (/etc/xdg/vulkan/icd.d, "
            "/etc/vulkan/icd.d, /usr/share/vulkan/icd.d); no Mesa Turnip driver verified."
        )
    elif not declared_turnip_icd:
        gaps.append("No Mesa Turnip/Freedreno Vulkan ICD declared in system Vulkan ICD directories.")
    elif not verified_turnip_icd:
        gaps.append(
            "Mesa Turnip Vulkan ICD was declared, but no root-confined native aarch64 Turnip ELF library "
            "was verified."
        )

    # OpenXR active runtime: documented Khronos system-scope order (/etc/xdg then /etc; aarch64 before plain)
    openxr_runtime: dict[str, Any] | None = None
    for oxr_rel in OPENXR_SYSTEM_CANDIDATES:
        resolved_oxr = _resolve_in_root(root_real, oxr_rel, rejected_symlinks, expect_dir=False)
        if resolved_oxr is None:
            continue
        oxr_txt, err = _read_bounded_text(resolved_oxr, MAX_TEXT_FILE_BYTES)
        if err or oxr_txt is None:
            gaps.append(f"Unreadable active OpenXR runtime manifest /{oxr_rel}: {err}")
            openxr_runtime = {"manifest": f"/{oxr_rel}", "status": "unreadable", "detail": err}
            break
        try:
            oxr_doc = json.loads(oxr_txt)
        except json.JSONDecodeError as exc:
            gaps.append(f"Malformed JSON in active OpenXR runtime manifest /{oxr_rel}: {exc}")
            openxr_runtime = {"manifest": f"/{oxr_rel}", "status": "invalid_json", "detail": str(exc)}
            break
        if not isinstance(oxr_doc, dict) or not isinstance(oxr_doc.get("runtime"), dict):
            gaps.append(f"Invalid OpenXR manifest /{oxr_rel}: expected top-level object with 'runtime' object.")
            openxr_runtime = {"manifest": f"/{oxr_rel}", "status": "invalid_schema"}
            break
        rt = oxr_doc["runtime"]
        rt_lib = rt.get("library_path")
        rt_name = rt.get("name")
        if not isinstance(rt_lib, str) or not rt_lib.strip():
            gaps.append(f"Invalid OpenXR manifest /{oxr_rel}: missing non-empty string 'runtime.library_path'.")
            openxr_runtime = {"manifest": f"/{oxr_rel}", "status": "invalid_runtime"}
            break

        lib_check = _verify_manifest_library(root_real, f"/{oxr_rel}", resolved_oxr, rt_lib, rejected_symlinks)
        openxr_runtime = {
            "manifest": f"/{oxr_rel}",
            "name": rt_name if isinstance(rt_name, str) else None,
            **lib_check,
        }
        if lib_check["status"] != "verified_aarch64_elf":
            gaps.append(f"Active OpenXR runtime /{oxr_rel} library verification failed: {lib_check['detail']}")
        break

    if openxr_runtime is None:
        non_active_found = [
            f"/{p}"
            for p in OPENXR_NON_ACTIVE_DATA_CANDIDATES
            if _resolve_in_root(root_real, p, rejected_symlinks, expect_dir=False) is not None
        ]
        if non_active_found:
            gaps.append(
                f"No active system-scope OpenXR runtime under /etc/xdg/openxr/1/ or /etc/openxr/1/ "
                f"(found only non-active data manifest(s) {', '.join(non_active_found)}, which the "
                "OpenXR loader does not select at system scope)."
            )
        else:
            gaps.append(
                "Missing active system-scope OpenXR runtime manifest "
                "(/etc/xdg/openxr/1/active_runtime.{aarch64.,}json or /etc/openxr/1/active_runtime.{aarch64.,}json)."
            )

    # Active ZRAM check
    zram_files = _safe_list_regular_files(
        root_real, "etc/systemd/zram-generator.conf.d", ".conf", rejected_symlinks, warnings
    )
    has_zram = bool(zram_files) or (
        _resolve_in_root(root_real, "etc/systemd/zram-generator.conf", rejected_symlinks) is not None
    )
    if not has_zram:
        warnings.append(
            "No active zram-generator configuration found (recommended for documented 8 GB RAM PICO 4)."
        )

    # Local Pacman DB audit (strictly resolved inside root_real through every intermediate component)
    pacman_local_summary: dict[str, Any] | None = None
    local_db_dir = _resolve_in_root(root_real, "var/lib/pacman/local", rejected_symlinks, expect_dir=True)
    if local_db_dir is not None:
        try:
            rep = audit_pacman_repo(local_db_dir, root_boundary=root_real)
            pacman_local_summary = {
                "total_packages": rep.total_packages,
                "counts_by_disposition": rep.counts_by_disposition,
                "counts_by_license_status": rep.counts_by_license_status,
                "non_redistributable_count": rep.non_redistributable_count,
                "incompatible_arch_count": rep.incompatible_arch_count,
                "detected_systemd_version": rep.detected_systemd_version,
            }
            gaps.extend(rep.compatibility_gaps)
            warnings.extend(rep.warnings)
        except RepoAuditError as exc:
            warnings.append(f"Skipped /var/lib/pacman/local audit: {exc}")

    if _resolve_in_root(root_real, "opt/steamvr/drivers/monado", rejected_symlinks, expect_dir=True) is not None:
        warnings.append(
            "Detected /opt/steamvr/drivers/monado (community driver_monado SteamVR integration; requires "
            "independent verification on the target PICO 4 unit)."
        )

    # Sample ELF binaries
    elf_analyses, elf_errors = _sample_elf_binaries(root_real, max_elf_samples, rejected_symlinks, warnings)
    verdict_counts: dict[str, int] = {"compatible": 0, "fex_x86_shard": 0, "warning": 0, "incompatible": 0}
    max_glibc: str | None = None
    max_glibc_tuple: tuple[int, ...] = ()
    for a in elf_analyses:
        verdict_counts[a.abi_verdict] = verdict_counts.get(a.abi_verdict, 0) + 1
        if a.max_glibc_version:
            vt = tuple(int(p) for p in a.max_glibc_version.split(".") if p.isdigit())
            if vt > max_glibc_tuple:
                max_glibc_tuple = vt
                max_glibc = a.max_glibc_version

    if verdict_counts["incompatible"] > 0:
        gaps.append(
            f"{verdict_counts['incompatible']} sampled ELF binary(ies) are ABI-incompatible with PICO 4 "
            "(wrong endianness/architecture or 4 KiB page misalignment)."
        )
    if verdict_counts["compatible"] == 0:
        if verdict_counts["fex_x86_shard"] > 0:
            gaps.append(
                "Sampled system binaries are x86_64/i386 with zero native aarch64 executables — looks like "
                "an x86_64 rootfs (e.g., Steam Deck), not an ARM64 Steam Frame / Holo Core rootfs."
            )
        else:
            gaps.append(
                "No native aarch64 ELF binary evidence found in sampled rootfs directories (/usr/bin, /usr/lib, etc.)."
            )
    if elf_errors:
        warnings.append(f"{len(elf_errors)} malformed/unreadable ELF file(s) encountered during sampling.")
    if rejected_symlinks:
        warnings.append(
            f"Blocked {len(rejected_symlinks)} symlink/traversal path(s) attempting to escape rootfs boundary."
        )

    elf_summary = {
        "sampled_count": len(elf_analyses),
        "parse_error_count": len(elf_errors),
        "verdict_counts": verdict_counts,
        "max_glibc_version": max_glibc,
    }

    return RootfsAuditReport(
        source=str(path),
        os_classification=os_class,
        os_release=os_release,
        steamos_manager_profiles=profiles,
        vulkan_icds=vulkan_icds,
        openxr_runtime=openxr_runtime,
        has_deckard_mesavars=has_deckard_mesavars,
        has_zram_config=has_zram,
        active_pacman_ignorepkg=ignorepkg_info,
        active_pacman_siglevels=siglevels,
        staged_templates_detected=staged_templates,
        pacman_local_summary=pacman_local_summary,
        elf_summary=elf_summary,
        elf_samples=[a.to_dict() for a in elf_analyses],
        rejected_symlinks=rejected_symlinks,
        compatibility_gaps=gaps,
        warnings=warnings,
    )
