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
from pathlib import Path, PurePosixPath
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
from .elf_audit import (
    ELFAnalysis,
    ELFParseError,
    EM_AARCH64,
    ET_DYN,
    ET_EXEC,
    ET_REL,
    analyze_elf,
    is_elf_file,
)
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
    zram_audit: dict[str, Any] = field(default_factory=dict)
    boot_ready: bool = False
    remaining_hard_blockers: list[str] = field(default_factory=lambda: list(REMAINING_HARD_BLOCKERS))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _is_within_root(candidate: Path, root_real: Path) -> bool:
    return candidate == root_real or root_real in candidate.parents


def _record_rejected(rejected: list[str], message: str) -> None:
    if message not in rejected:
        rejected.append(message)


def _targets_rootfs_devnull(root_real: Path, current: Path, raw_target: str) -> bool:
    """Return True iff symlink target ``raw_target`` from ``current`` normalizes to rootfs ``/dev/null`` without escaping."""
    if raw_target.startswith("/"):
        norm_parts: list[str] = []
        raw_iter = PurePosixPath(raw_target.lstrip("/")).parts
    else:
        rel_cur = current.relative_to(root_real)
        norm_parts = list(rel_cur.parts) if rel_cur != Path(".") else []
        raw_iter = PurePosixPath(raw_target).parts
    for seg in raw_iter:
        if seg in ("", "."):
            continue
        if seg == "..":
            if not norm_parts:
                return False
            norm_parts.pop()
        else:
            norm_parts.append(seg)
    return norm_parts == ["dev", "null"]


def _resolve_in_root_status(
    root_real: Path,
    rel_path: str,
    rejected: list[str],
    *,
    expect_dir: bool = False,
    detect_devnull_mask: bool = False,
) -> tuple[str, Path | None]:
    """Resolve ``rel_path`` component-by-component strictly inside ``root_real``.

    Never probes the host filesystem outside ``root_real``. Relative symlinks
    escaping above ``root_real``, explicit ``..`` escapes, and symlink loops are
    rejected and recorded in ``rejected``. Absolute symlinks are remapped
    strictly inside ``root_real`` (chroot semantics).

    Returns ``(status, resolved_path)`` where ``status`` is one of:
      - ``"ok"``: resolved inside ``root_real`` with expected kind (dir or regular file)
      - ``"absent"``: entry or non-symlink ancestor cleanly does not exist
      - ``"masked_devnull"``: (when ``detect_devnull_mask=True``) symlink target normalizes to rootfs ``/dev/null``
      - ``"masked_devnull_parent"``: (when ``detect_devnull_mask=True``) an ancestor symlink normalizes to ``/dev/null``
      - ``"dangling_symlink"``: a followed symlink target does not exist inside ``root_real``
      - ``"wrong_kind"``: non-directory ancestor or final file type does not match ``expect_dir``
      - ``"unreadable"``: ``os.lstat``/``os.readlink`` failed (e.g. permission denied)
      - ``"blocked"``: path traversal escape or symlink loop/depth limit exceeded (recorded in ``rejected``)
    """
    clean_label = "/" + rel_path.lstrip("/")
    pending: list[str] = [p for p in PurePosixPath(rel_path.lstrip("/")).parts if p not in ("", ".")]
    current = root_real
    hops = 0
    symlink_parts_remaining = 0

    while pending:
        part = pending.pop(0)
        from_symlink = symlink_parts_remaining > 0
        if from_symlink:
            symlink_parts_remaining -= 1
        if part in ("", "."):
            continue
        if part == "..":
            if current == root_real:
                _record_rejected(rejected, f"{clean_label}: path traversal escapes rootfs")
                return "blocked", None
            current = current.parent
            continue

        nxt = current / part
        try:
            st = os.lstat(nxt)
        except FileNotFoundError:
            return ("dangling_symlink" if from_symlink else "absent"), None
        except NotADirectoryError:
            return "wrong_kind", None
        except OSError:
            return "unreadable", None

        if stat.S_ISLNK(st.st_mode):
            hops += 1
            if hops > MAX_SYMLINK_DEPTH:
                _record_rejected(rejected, f"{clean_label}: symlink loop/depth limit exceeded")
                return "blocked", None
            try:
                raw_target = os.readlink(nxt)
            except OSError:
                return "unreadable", None

            if detect_devnull_mask and _targets_rootfs_devnull(root_real, current, raw_target):
                return ("masked_devnull" if not pending else "masked_devnull_parent"), None

            if raw_target.startswith("/"):
                current = root_real
                target_parts = [p for p in PurePosixPath(raw_target.lstrip("/")).parts if p not in ("", ".")]
            else:
                target_parts = [p for p in PurePosixPath(raw_target).parts if p not in ("", ".")]
            pending = target_parts + pending
            symlink_parts_remaining += len(target_parts)
            continue

        if pending and not stat.S_ISDIR(st.st_mode):
            return "wrong_kind", None
        current = nxt

    if not _is_within_root(current, root_real):
        _record_rejected(rejected, f"{clean_label}: resolved outside rootfs")
        return "blocked", None

    try:
        final_st = os.lstat(current)
    except FileNotFoundError:
        return "absent", None
    except OSError:
        return "unreadable", None
    if expect_dir:
        return ("ok", current) if stat.S_ISDIR(final_st.st_mode) else ("wrong_kind", None)
    return ("ok", current) if stat.S_ISREG(final_st.st_mode) else ("wrong_kind", None)


def _resolve_in_root(
    root_real: Path,
    rel_path: str,
    rejected: list[str],
    *,
    expect_dir: bool = False,
) -> Path | None:
    """Resolve ``rel_path`` component-by-component strictly inside ``root_real``."""
    status, resolved = _resolve_in_root_status(
        root_real,
        rel_path,
        rejected,
        expect_dir=expect_dir,
        detect_devnull_mask=False,
    )
    return resolved if status == "ok" else None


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


def _has_non_comment_config_line(text: str) -> bool:
    for line in text.splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith(("#", ";")):
            return True
    return False


def _inspect_zram_dir(
    root_real: Path,
    rel_dir: str,
    rejected: list[str],
) -> tuple[str, set[str]]:
    """Inspect a root-confined zram drop-in directory once without repeating child probes on failure."""
    status, base = _resolve_in_root_status(
        root_real,
        rel_dir,
        rejected,
        expect_dir=True,
        detect_devnull_mask=True,
    )
    if status != "ok" or base is None:
        return status, set()
    try:
        names = {entry.name for entry in os.scandir(base) if entry.name.endswith(".conf")}
    except OSError:
        return "unreadable", set()
    return "ok", names


def _path_entry_exists_nofollow(path: Path) -> bool:
    try:
        os.lstat(path)
        return True
    except OSError:
        return False


def _inspect_generator_regular_file(path: Path, display: str) -> tuple[str, str]:
    """Open a resolved regular generator file with O_NOFOLLOW to classify unreadability, empty mask, or ELF."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        return "unreadable", f"Cannot open {display}: {exc}"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return "wrong_kind", f"{display} is not a regular file"
        if st.st_size == 0:
            return "masked_empty", f"{display} is a 0-byte empty mask"
        if os.read(fd, 4) != b"\x7fELF":
            return "non_elf", f"{display} is not an ELF binary"
        return "elf_candidate", ""
    except OSError as exc:
        return "unreadable", f"Cannot read {display}: {exc}"
    finally:
        os.close(fd)


def _evaluate_zram_generator_binary(
    root_real: Path,
    rel_path: str,
    resolved: Path,
    rejected: list[str],
) -> tuple[bool, str, str, str | None, str | None]:
    """Verify a root-confined zram-generator candidate is an executable AArch64 ELF (never executes it).

    Rejects ET_REL, plain ET_DYN shared objects without an executable entry/PIE marker, wrong
    architectures, and non-executable files. When PT_INTERP is present, verifies the interpreter
    resolves strictly inside ``root_real`` to an ABI-compatible AArch64 ELF; static binaries need
    no external interpreter. DT_NEEDED library resolution and runtime execution remain unverified.
    """
    display = "/" + rel_path.lstrip("/")
    try:
        st = os.lstat(resolved)
    except OSError as exc:
        return False, "unreadable", f"Cannot stat {display}: {exc}", None, None
    if not stat.S_ISREG(st.st_mode):
        return False, "wrong_kind", f"{display} is not a regular file", None, None

    try:
        elf = analyze_elf(resolved, display_path=display, follow_symlinks=False)
    except ELFParseError as exc:
        return False, "invalid_elf", f"{display} is not a valid ELF binary ({exc})", None, None

    if elf.machine_id != EM_AARCH64 or elf.abi_verdict != "compatible":
        return (
            False,
            "incompatible_elf",
            f"{display} is incompatible with native PICO 4 aarch64 userspace "
            f"(machine={elf.machine_name}, verdict={elf.abi_verdict})",
            elf.interp,
            None,
        )
    if elf.elf_type == ET_REL:
        return False, "non_executable_elf", f"{display} is a relocatable ELF object (ET_REL), not an executable", None, None
    if elf.elf_type not in (ET_EXEC, ET_DYN):
        return False, "non_executable_elf", f"{display} has non-executable ELF type {elf.elf_type_name}", elf.interp, None
    if not elf.has_pt_load or elf.entry_point == 0:
        return (
            False,
            "non_executable_elf",
            f"{display} lacks executable PT_LOAD/entry point ({elf.elf_type_name}, e_entry=0x{elf.entry_point:x})",
            elf.interp,
            None,
        )
    if elf.elf_type == ET_DYN and not elf.interp and not elf.is_pie:
        return (
            False,
            "non_executable_elf",
            f"{display} is a plain ET_DYN shared object without PT_INTERP or DF_1_PIE, not an executable",
            None,
            None,
        )
    if not elf.interp and elf.has_dynamic_deps:
        return (
            False,
            "non_executable_elf",
            f"{display} declares DT_NEEDED dependencies without a PT_INTERP interpreter",
            None,
            None,
        )
    if (stat.S_IMODE(st.st_mode) & 0o111) == 0:
        return False, "non_executable", f"{display} lacks execute permission bits", elf.interp, None

    if elf.interp is None:
        return (
            True,
            "available_aarch64_elf",
            f"Verified executable static AArch64 ELF candidate ({elf.elf_type_name}) at {display}; "
            "no external PT_INTERP required (runtime execution and swap activation are not verified)",
            None,
            "not_required_static",
        )

    if not elf.interp.startswith("/"):
        return (
            False,
            "invalid_interpreter",
            f"{display} declares non-absolute PT_INTERP {elf.interp!r}",
            elf.interp,
            "invalid",
        )

    interp_st, interp_path = _resolve_in_root_status(
        root_real,
        elf.interp,
        rejected,
        expect_dir=False,
        detect_devnull_mask=False,
    )
    if interp_st == "blocked":
        return (
            False,
            "interpreter_blocked",
            f"{display} PT_INTERP {elf.interp} escapes target rootfs or exceeds symlink depth",
            elf.interp,
            "blocked",
        )
    if interp_st != "ok" or interp_path is None:
        return (
            False,
            "missing_interpreter",
            f"{display} requires PT_INTERP {elf.interp} which is unavailable inside target rootfs ({interp_st})",
            elf.interp,
            interp_st,
        )

    interp_disp = "/" + interp_path.relative_to(root_real).as_posix()
    try:
        interp_elf = analyze_elf(interp_path, display_path=interp_disp, follow_symlinks=False)
    except ELFParseError as exc:
        return (
            False,
            "invalid_interpreter",
            f"{display} PT_INTERP {elf.interp} ({interp_disp}) is not a valid ELF ({exc})",
            elf.interp,
            "invalid_elf",
        )
    if (
        interp_elf.machine_id != EM_AARCH64
        or interp_elf.abi_verdict != "compatible"
        or interp_elf.elf_type not in (ET_DYN, ET_EXEC)
    ):
        return (
            False,
            "incompatible_interpreter",
            f"{display} PT_INTERP {elf.interp} ({interp_disp}) is incompatible with native PICO 4 aarch64 "
            f"userspace (type={interp_elf.elf_type_name}, machine={interp_elf.machine_name}, verdict={interp_elf.abi_verdict})",
            elf.interp,
            "incompatible_elf",
        )

    return (
        True,
        "available_aarch64_elf",
        f"Verified executable AArch64 ELF candidate ({elf.elf_type_name}) at {display} with in-root PT_INTERP "
        f"{elf.interp} (DT_NEEDED shared libraries and runtime execution/swap activation are not verified)",
        elf.interp,
        "verified_in_root",
    )


def _audit_zram_generator(
    root_real: Path,
    rejected: list[str],
    warnings: list[str],
) -> tuple[bool, dict[str, Any]]:
    """Audit static zram-generator config files, admin overrides/masks, and generator ELF availability.

    Strictly static and root-confined: never executes scanned binaries, never resolves host paths,
    refuses to treat vendor entries as effective when an admin override or parent directory is
    malformed/unreadable/blocked, and never infers kernel zram support or active swap at runtime.
    """
    admin_config_paths: list[str] = []
    vendor_config_paths: list[str] = []
    shadowed_vendor_paths: list[str] = []
    masked_paths: list[str] = []
    config_masked_paths: list[str] = []
    empty_config_paths: list[str] = []
    invalid_paths: list[dict[str, str]] = []

    def _record_invalid(path: str, status: str, scope: str, detail: str) -> None:
        invalid_paths.append({"path": path, "status": status, "scope": scope, "detail": detail})
        if status == "masked_devnull":
            masked_paths.append(path)

    # Check top-level systemd directories once to avoid repeated symlink/escape diagnostics across children.
    etc_systemd_status, _ = _resolve_in_root_status(
        root_real, "etc/systemd", rejected, expect_dir=True, detect_devnull_mask=True
    )
    usr_systemd_status, usr_systemd_path = _resolve_in_root_status(
        root_real, "usr/lib/systemd", rejected, expect_dir=True, detect_devnull_mask=True
    )
    admin_root_ok = etc_systemd_status in ("ok", "absent")
    vendor_root_ok = usr_systemd_status in ("ok", "absent")
    if not admin_root_ok:
        _record_invalid(
            "/etc/systemd",
            etc_systemd_status,
            "parent",
            f"Admin directory /etc/systemd is invalid/inconclusive ({etc_systemd_status}).",
        )
    if not vendor_root_ok:
        _record_invalid(
            "/usr/lib/systemd",
            usr_systemd_status,
            "parent",
            f"Vendor directory /usr/lib/systemd is invalid/inconclusive ({usr_systemd_status}).",
        )

    def _classify_config_entry(
        disp: str,
        status: str,
        resolved: Path | None,
        *,
        target_list: list[str],
        role_label: str,
    ) -> None:
        if status == "masked_devnull":
            masked_paths.append(disp)
            config_masked_paths.append(disp)
            return
        if status == "ok" and resolved is not None:
            txt, err = _read_bounded_text(resolved, MAX_TEXT_FILE_BYTES)
            if err is not None or txt is None:
                _record_invalid(disp, "unreadable", "config", err or f"Unreadable {role_label} at {disp}.")
                return
            if txt == "":
                masked_paths.append(disp)
                config_masked_paths.append(disp)
            elif _has_non_comment_config_line(txt):
                target_list.append(disp)
            else:
                empty_config_paths.append(disp)
            return
        _record_invalid(disp, status, "config", f"Malformed {role_label} at {disp} ({status}).")

    def _evaluate_config_pair(
        admin_rel: str,
        vendor_rel: str,
        *,
        check_admin: bool,
        check_vendor: bool,
        vendor_exists_hint: bool,
    ) -> None:
        admin_disp = "/" + admin_rel.lstrip("/")
        vendor_disp = "/" + vendor_rel.lstrip("/")

        a_status, a_path = (
            _resolve_in_root_status(root_real, admin_rel, rejected, expect_dir=False, detect_devnull_mask=True)
            if check_admin
            else ("absent", None)
        )
        if a_status != "absent":
            if vendor_exists_hint:
                shadowed_vendor_paths.append(vendor_disp)
            _classify_config_entry(
                admin_disp, a_status, a_path, target_list=admin_config_paths, role_label="admin override"
            )
            return

        if not check_vendor:
            return
        v_status, v_path = _resolve_in_root_status(
            root_real, vendor_rel, rejected, expect_dir=False, detect_devnull_mask=True
        )
        if v_status != "absent":
            _classify_config_entry(
                vendor_disp, v_status, v_path, target_list=vendor_config_paths, role_label="vendor zram config"
            )

    # 1. Main configuration file (/etc overrides/masks /usr/lib)
    vendor_main_exists = (
        usr_systemd_status == "ok"
        and usr_systemd_path is not None
        and _path_entry_exists_nofollow(usr_systemd_path / "zram-generator.conf")
    )
    if admin_root_ok:
        _evaluate_config_pair(
            "etc/systemd/zram-generator.conf",
            "usr/lib/systemd/zram-generator.conf",
            check_admin=(etc_systemd_status == "ok"),
            check_vendor=(usr_systemd_status == "ok" and vendor_main_exists),
            vendor_exists_hint=vendor_main_exists,
        )
    elif vendor_main_exists:
        shadowed_vendor_paths.append("/usr/lib/systemd/zram-generator.conf")

    # 2. Drop-in configuration directories (/etc overrides/masks /usr/lib)
    if etc_systemd_status == "ok":
        admin_dropin_status, admin_dropins = _inspect_zram_dir(
            root_real, "etc/systemd/zram-generator.conf.d", rejected
        )
    else:
        admin_dropin_status, admin_dropins = etc_systemd_status, set()

    if usr_systemd_status == "ok":
        vendor_dropin_status, vendor_dropins = _inspect_zram_dir(
            root_real, "usr/lib/systemd/zram-generator.conf.d", rejected
        )
    else:
        vendor_dropin_status, vendor_dropins = usr_systemd_status, set()

    admin_dropin_dir_ok = admin_root_ok and admin_dropin_status in ("ok", "absent")
    if admin_root_ok and not admin_dropin_dir_ok:
        _record_invalid(
            "/etc/systemd/zram-generator.conf.d",
            admin_dropin_status,
            "config",
            f"Admin drop-in directory /etc/systemd/zram-generator.conf.d is invalid/inconclusive ({admin_dropin_status}).",
        )
    if vendor_root_ok and vendor_dropin_status not in ("ok", "absent"):
        _record_invalid(
            "/usr/lib/systemd/zram-generator.conf.d",
            vendor_dropin_status,
            "config",
            f"Vendor drop-in directory /usr/lib/systemd/zram-generator.conf.d is invalid/inconclusive ({vendor_dropin_status}).",
        )

    if admin_dropin_dir_ok:
        for name in sorted(admin_dropins | vendor_dropins):
            _evaluate_config_pair(
                f"etc/systemd/zram-generator.conf.d/{name}",
                f"usr/lib/systemd/zram-generator.conf.d/{name}",
                check_admin=(name in admin_dropins),
                check_vendor=(vendor_dropin_status == "ok" and name in vendor_dropins),
                vendor_exists_hint=(name in vendor_dropins),
            )
    else:
        for name in sorted(vendor_dropins):
            shadowed_vendor_paths.append(f"/usr/lib/systemd/zram-generator.conf.d/{name}")

    config_invalids = [e for e in invalid_paths if e["scope"] in ("parent", "config")]
    if config_invalids:
        effective_config_paths: list[str] = []
        config_status = "invalid_or_inconclusive"
        config_present = False
    else:
        effective_config_paths = sorted(admin_config_paths + vendor_config_paths)
        if effective_config_paths:
            config_status = "present"
            config_present = True
        elif config_masked_paths or empty_config_paths:
            config_status = "masked_or_empty"
            config_present = False
        else:
            config_status = "absent"
            config_present = False

    # 3. Generator executable availability (/etc/systemd/system-generators/zram-generator overrides/masks /usr/lib)
    admin_gen_dir_rel = "etc/systemd/system-generators"
    vendor_gen_dir_rel = "usr/lib/systemd/system-generators"
    admin_gen_rel = f"{admin_gen_dir_rel}/zram-generator"
    vendor_gen_rel = f"{vendor_gen_dir_rel}/zram-generator"

    generator_path: str | None = None
    generator_present = False
    generator_masked = False
    generator_available = False
    generator_status = "missing"
    generator_detail = "No zram-generator executable found at /usr/lib/systemd/system-generators/zram-generator."
    generator_interpreter: str | None = None
    generator_interpreter_status: str | None = None

    admin_gen_dir_status = (
        _resolve_in_root_status(root_real, admin_gen_dir_rel, rejected, expect_dir=True, detect_devnull_mask=True)[0]
        if etc_systemd_status == "ok"
        else etc_systemd_status
    )
    vendor_gen_dir_status, vendor_gen_dir_path = (
        _resolve_in_root_status(root_real, vendor_gen_dir_rel, rejected, expect_dir=True, detect_devnull_mask=True)
        if usr_systemd_status == "ok"
        else (usr_systemd_status, None)
    )
    vendor_gen_entry_exists = (
        vendor_gen_dir_status == "ok"
        and vendor_gen_dir_path is not None
        and _path_entry_exists_nofollow(vendor_gen_dir_path / "zram-generator")
    )

    def _classify_generator_entry(rel_path: str, status: str, resolved: Path | None, *, is_admin: bool) -> None:
        nonlocal generator_path, generator_present, generator_masked, generator_available
        nonlocal generator_status, generator_detail, generator_interpreter, generator_interpreter_status
        disp = "/" + rel_path.lstrip("/")
        role = "admin override" if is_admin else "vendor generator entry"

        if status == "masked_devnull":
            masked_paths.append(disp)
            generator_masked = True
            generator_present = vendor_gen_entry_exists if is_admin else False
            generator_path = ("/" + vendor_gen_rel) if generator_present else None
            generator_status = "masked"
            generator_detail = (
                f"zram-generator is masked by {disp}"
                + (
                    f" (vendor entry present at /{vendor_gen_rel})."
                    if (is_admin and generator_present)
                    else "."
                )
            )
            return

        if status == "ok" and resolved is not None:
            file_kind, file_detail = _inspect_generator_regular_file(resolved, disp)
            if file_kind == "masked_empty":
                masked_paths.append(disp)
                generator_masked = True
                generator_present = vendor_gen_entry_exists if is_admin else False
                generator_path = ("/" + vendor_gen_rel) if generator_present else None
                generator_status = "masked"
                generator_detail = (
                    f"zram-generator is masked by empty {disp}"
                    + (
                        f" (vendor entry present at /{vendor_gen_rel})."
                        if (is_admin and generator_present)
                        else "."
                    )
                )
                return
            if file_kind in ("unreadable", "wrong_kind"):
                _record_invalid(disp, file_kind, "generator", file_detail)
                generator_status = "invalid_or_inconclusive"
                generator_detail = (
                    f"Malformed {role} at {disp} ({file_kind}: {file_detail})"
                    + ("; refusing to treat vendor zram-generator as available." if is_admin else ".")
                )
                return
            generator_present = True
            generator_path = disp
            if file_kind == "non_elf":
                generator_status = "non_elf"
                generator_detail = file_detail
                return
            (
                generator_available,
                generator_status,
                generator_detail,
                generator_interpreter,
                generator_interpreter_status,
            ) = _evaluate_zram_generator_binary(root_real, rel_path, resolved, rejected)
            return

        _record_invalid(disp, status, "generator", f"Malformed {role} at {disp} ({status}).")
        generator_status = "invalid_or_inconclusive"
        generator_detail = (
            f"Malformed {role} at {disp} ({status})"
            + ("; refusing to treat vendor zram-generator as available." if is_admin else ".")
        )

    if not admin_root_ok:
        generator_status = "invalid_or_inconclusive"
        generator_detail = (
            f"Admin directory /etc/systemd is invalid/inconclusive ({etc_systemd_status}); "
            "refusing to treat vendor zram-generator as available."
        )
    elif admin_gen_dir_status not in ("ok", "absent"):
        _record_invalid(
            "/" + admin_gen_dir_rel,
            admin_gen_dir_status,
            "generator",
            f"Admin directory /{admin_gen_dir_rel} is invalid/inconclusive ({admin_gen_dir_status}).",
        )
        generator_status = "invalid_or_inconclusive"
        generator_detail = (
            f"Admin directory /{admin_gen_dir_rel} is invalid/inconclusive ({admin_gen_dir_status}); "
            "refusing to treat vendor zram-generator as available."
        )
    else:
        ag_status, ag_path = (
            _resolve_in_root_status(root_real, admin_gen_rel, rejected, expect_dir=False, detect_devnull_mask=True)
            if admin_gen_dir_status == "ok"
            else ("absent", None)
        )
        if ag_status != "absent":
            _classify_generator_entry(admin_gen_rel, ag_status, ag_path, is_admin=True)
        elif not vendor_root_ok:
            generator_status = "invalid_or_inconclusive"
            generator_detail = f"Vendor directory /usr/lib/systemd is invalid/inconclusive ({usr_systemd_status})."
        elif vendor_gen_dir_status not in ("ok", "absent"):
            _record_invalid(
                "/" + vendor_gen_dir_rel,
                vendor_gen_dir_status,
                "generator",
                f"Vendor directory /{vendor_gen_dir_rel} is invalid/inconclusive ({vendor_gen_dir_status}).",
            )
            generator_status = "invalid_or_inconclusive"
            generator_detail = f"Vendor directory /{vendor_gen_dir_rel} is invalid/inconclusive ({vendor_gen_dir_status})."
        elif vendor_gen_dir_status == "ok":
            vg_status, vg_path = _resolve_in_root_status(
                root_real, vendor_gen_rel, rejected, expect_dir=False, detect_devnull_mask=True
            )
            if vg_status != "absent":
                _classify_generator_entry(vendor_gen_rel, vg_status, vg_path, is_admin=False)

    # 4. Emit clear, non-redundant warnings
    if config_status == "invalid_or_inconclusive":
        bad_desc = ", ".join(f"{e['path']} ({e['status']})" for e in config_invalids)
        warnings.append(
            f"Static zram-generator configuration is invalid or inconclusive ({bad_desc}); "
            "refusing to treat vendor zram configuration as effective."
        )
    elif config_status == "masked_or_empty":
        suppressed_configs = sorted(set(config_masked_paths + empty_config_paths))
        warnings.append(
            f"No effective static zram-generator configuration found (masked or empty: {', '.join(suppressed_configs)}; "
            "recommended for documented 8 GB RAM PICO 4)."
        )
    elif config_status == "absent":
        warnings.append(
            "No static zram-generator configuration found under /etc/systemd/ or /usr/lib/systemd/ "
            "(recommended for documented 8 GB RAM PICO 4)."
        )

    if config_status == "present" and not generator_available:
        cfg_desc = ", ".join(effective_config_paths)
        if generator_status == "missing":
            warnings.append(
                f"Static zram-generator configuration is present ({cfg_desc}), but "
                "/usr/lib/systemd/system-generators/zram-generator is absent; static configuration alone does not activate zram swap."
            )
        else:
            warnings.append(
                f"Static zram-generator configuration is present ({cfg_desc}), but {generator_detail.rstrip('.')}; "
                "static configuration alone does not activate zram swap."
            )
    elif generator_status == "invalid_or_inconclusive" and any(e["scope"] == "generator" for e in invalid_paths):
        warnings.append(f"zram-generator override or binary is invalid or inconclusive: {generator_detail.rstrip('.')}.")

    zram_audit: dict[str, Any] = {
        "config_present": config_present,
        "config_status": config_status,
        "effective_config_paths": effective_config_paths,
        "admin_config_paths": sorted(admin_config_paths),
        "vendor_config_paths": sorted(vendor_config_paths),
        "shadowed_vendor_paths": sorted(set(shadowed_vendor_paths)),
        "masked_paths": sorted(set(masked_paths)),
        "empty_config_paths": sorted(empty_config_paths),
        "invalid_paths": invalid_paths,
        "generator_path": generator_path,
        "generator_present": generator_present,
        "generator_masked": generator_masked,
        "generator_available": generator_available,
        "generator_status": generator_status,
        "generator_detail": generator_detail,
        "generator_interpreter": generator_interpreter,
        "generator_interpreter_status": generator_interpreter_status,
        "generator_dt_needed_verified": False,
        "runtime_swap_activation_verified": False,
        "runtime_note": (
            "Offline rootfs audit checks static zram-generator configuration and executable AArch64 ELF "
            "candidate/PT_INTERP availability only; DT_NEEDED shared-library resolution, runtime execution, "
            "kernel zram/zstd support, and active swap are never verified or inferred."
        ),
    }
    return config_present, zram_audit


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

    # Static zram-generator configuration & generator binary availability check (never infers active swap)
    has_zram, zram_audit = _audit_zram_generator(root_real, rejected_symlinks, warnings)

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
        zram_audit=zram_audit,
    )
