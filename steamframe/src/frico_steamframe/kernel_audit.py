# SPDX-License-Identifier: MIT
"""Offline Linux kernel .config prerequisite auditor for Steam Frame OS userspace on PICO 4.

Evaluates kernel version baselines against version-specific upstream systemd
README requirements:
  - systemd v257 (Steam Frame 0.5.x): min 3.15, recommended 5.4
  - systemd v258 (Holo Core aarch64 preview): min 5.4, recommended 5.7
  - systemd v260+ / v262.1 (Steam Frame 0.6.x): min 5.10, recommended 5.14
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import os
from pathlib import Path
import re
import stat
from typing import Any

from .catalog import REMAINING_HARD_BLOCKERS

MAX_CONFIG_BYTES = 8 * 1024 * 1024


class KernelAuditError(ValueError):
    """Raised when a kernel .config file cannot be safely read."""


@dataclass
class KernelCheckResult:
    id: str
    subsystem: str
    severity: str  # "hard_blocker", "required", "recommended", "policy"
    status: str  # "pass", "fail", "warn"
    observed: str
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class KernelAuditReport:
    source: str
    detected_arch: str | None
    detected_version: str | None
    userspace_prereqs_met: bool
    hard_failures: int
    warnings: int
    checks: list[KernelCheckResult]
    boot_ready: bool = False
    remaining_hard_blockers: list[str] = field(
        default_factory=lambda: list(REMAINING_HARD_BLOCKERS)
    )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _read_bounded_config(path: Path) -> str:
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError as exc:
        raise KernelAuditError(f"Cannot open kernel config {path}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            os.close(fd)
            raise KernelAuditError(f"Kernel config path is not a regular file: {path}")
        fh = os.fdopen(fd, "rb")
    except KernelAuditError:
        raise
    except OSError as exc:
        try:
            os.close(fd)
        except OSError:
            pass
        raise KernelAuditError(f"Cannot inspect kernel config {path}: {exc}") from exc

    with fh:
        try:
            raw = fh.read(MAX_CONFIG_BYTES + 1)
        except OSError as exc:
            raise KernelAuditError(
                f"I/O error reading kernel config {path}: {exc}"
            ) from exc

    if len(raw) == 0:
        raise KernelAuditError(f"Kernel config is empty: {path}")
    if len(raw) > MAX_CONFIG_BYTES:
        raise KernelAuditError(
            f"Kernel config exceeds safety cap ({MAX_CONFIG_BYTES} bytes): {path}"
        )
    return raw.decode("utf-8", errors="replace")


def parse_kernel_config(text: str) -> tuple[str | None, str | None, dict[str, str]]:
    """Parse Linux .config header (arch, version) and CONFIG_* assignments."""
    arch: str | None = None
    version: str | None = None
    symbols: dict[str, str] = {}

    header_re = re.compile(
        r"^#\s*Linux/([A-Za-z0-9_+-]+)\s+(\d+\.\d+(?:\.\d+)?[^\s]*)\s+Kernel Configuration"
    )
    set_re = re.compile(r"^(CONFIG_[A-Za-z0-9_]+)=(.+)$")
    unset_re = re.compile(r"^#\s*(CONFIG_[A-Za-z0-9_]+)\s+is not set$")

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if arch is None:
            m_hdr = header_re.match(line)
            if m_hdr:
                matched_arch = m_hdr.group(1)
                matched_version = m_hdr.group(2)
                if isinstance(matched_arch, str) and isinstance(matched_version, str):
                    arch = matched_arch
                    version = matched_version
                    continue
        m_set = set_re.match(line)
        if m_set:
            symbols[m_set.group(1)] = m_set.group(2).strip()
            continue
        m_unset = unset_re.match(line)
        if m_unset:
            symbols[m_unset.group(1)] = "n"

    return arch, version, symbols


def _parse_ver(version: str | None) -> tuple[int, int, int] | None:
    if not version:
        return None
    m = re.match(r"^(\d+)\.(\d+)(?:\.(\d+))?", version)
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)


def _enabled(symbols: dict[str, str], key: str, *, allow_module: bool = True) -> bool:
    val = symbols.get(key)
    if val == "y":
        return True
    return bool(allow_module and val == "m")


def audit_kernel_config(path: Path) -> KernelAuditReport:
    """Validate whether a Linux .config meets real Steam Frame OS userspace prerequisites."""
    text = _read_bounded_config(path)
    arch, version, syms = parse_kernel_config(text)
    if not syms:
        raise KernelAuditError(
            f"No CONFIG_* entries found in {path}; not a Linux kernel .config."
        )

    checks: list[KernelCheckResult] = []

    # 1. Architecture: ARM64 Little Endian
    is_arm64 = _enabled(syms, "CONFIG_ARM64", allow_module=False) or (arch == "arm64")
    is_be = _enabled(syms, "CONFIG_CPU_BIG_ENDIAN", allow_module=False)
    checks.append(
        KernelCheckResult(
            id="arch_arm64_le",
            subsystem="cpu_abi",
            severity="hard_blocker",
            status="pass" if (is_arm64 and not is_be) else "fail",
            observed=f"arch={arch}, CONFIG_ARM64={syms.get('CONFIG_ARM64', 'n')}, BIG_ENDIAN={syms.get('CONFIG_CPU_BIG_ENDIAN', 'n')}",
            detail=(
                "ARM64 little-endian matches documented PICO 4 SM8250 and Steam Frame OS aarch64 userspace."
                if (is_arm64 and not is_be)
                else "Steam Frame OS on PICO 4 requires ARM64 little-endian (CONFIG_ARM64=y, no BIG_ENDIAN)."
            ),
        )
    )

    # 2. Version-specific systemd & subsystem kernel floor
    ver_t = _parse_ver(version)
    if ver_t is None:
        checks.append(
            KernelCheckResult(
                id="kernel_version_baseline",
                subsystem="init_abi",
                severity="required",
                status="warn",
                observed="unknown (no '# Linux/arm64 X.Y.Z Kernel Configuration' header)",
                detail=(
                    "Could not verify kernel version. Reference floors: binderfs >= 5.0; "
                    "systemd v257 (Frame 0.5.x) min 3.15 / rec 5.4; systemd v258 (Holo Core preview) "
                    "min 5.4 / rec 5.7; systemd v260+/v262.1 (Frame 0.6.x) min 5.10 / rec 5.14; "
                    "CONFIG_RUST >= 6.1."
                ),
            )
        )
    elif ver_t < (5, 4, 0):
        checks.append(
            KernelCheckResult(
                id="kernel_version_baseline",
                subsystem="init_abi",
                severity="hard_blocker",
                status="fail",
                observed=version or "",
                detail=(
                    f"Kernel {version} fails systemd v258+ minimum baseline (5.4, Holo Core preview) and "
                    "systemd v260+/v262.1 minimum baseline (5.10, Steam Frame 0.6.x), falls below "
                    "systemd v257 recommended baseline (5.4, Steam Frame 0.5.x), and predates "
                    "CONFIG_RUST (6.1+)"
                    + (" and binderfs (5.0+)." if ver_t < (5, 0, 0) else ".")
                ),
            )
        )
    elif ver_t < (5, 10, 0):
        checks.append(
            KernelCheckResult(
                id="kernel_version_baseline",
                subsystem="init_abi",
                severity="required",
                status="warn",
                observed=version or "",
                detail=(
                    f"Kernel {version} meets systemd v257 recommended (5.4) and v258 minimum (5.4), "
                    "but fails systemd v260+/v262.1 minimum baseline (5.10, Steam Frame 0.6.x) and "
                    "predates CONFIG_RUST (6.1+)."
                ),
            )
        )
    elif ver_t < (6, 1, 0):
        checks.append(
            KernelCheckResult(
                id="kernel_version_baseline",
                subsystem="init_abi",
                severity="recommended",
                status="warn",
                observed=version or "",
                detail=(
                    f"Kernel {version} meets systemd v260+/v262.1 minimum baseline (5.10)"
                    + (" (below v262.1 recommended 5.14)" if ver_t < (5, 14, 0) else "")
                    + ", but predates CONFIG_RUST (6.1+) and modern SM8250 DRM msm support."
                ),
            )
        )
    else:
        checks.append(
            KernelCheckResult(
                id="kernel_version_baseline",
                subsystem="init_abi",
                severity="hard_blocker",
                status="pass",
                observed=version or "",
                detail=(
                    f"Kernel {version} meets systemd v257 (min 3.15/rec 5.4), v258 (min 5.4/rec 5.7), "
                    "v262.1 (min 5.10/rec 5.14), binderfs (5.0+), and CONFIG_RUST (6.1+) version floors."
                ),
            )
        )

    # 3. 4 KiB page size
    p4k = _enabled(syms, "CONFIG_ARM64_4K_PAGES", allow_module=False)
    p16k = _enabled(syms, "CONFIG_ARM64_16K_PAGES", allow_module=False)
    p64k = _enabled(syms, "CONFIG_ARM64_64K_PAGES", allow_module=False)
    if p4k and not p16k and not p64k:
        checks.append(
            KernelCheckResult(
                id="arm64_4k_pages",
                subsystem="cpu_abi",
                severity="hard_blocker",
                status="pass",
                observed="CONFIG_ARM64_4K_PAGES=y",
                detail="4 KiB pages align with x86/FEX memory mapping assumptions and Steam Frame ABI.",
            )
        )
    else:
        obs = (
            "16K"
            if p16k
            else "64K"
            if p64k
            else f"CONFIG_ARM64_4K_PAGES={syms.get('CONFIG_ARM64_4K_PAGES', 'unset')}"
        )
        checks.append(
            KernelCheckResult(
                id="arm64_4k_pages",
                subsystem="cpu_abi",
                severity="hard_blocker",
                status="fail",
                observed=obs,
                detail="CONFIG_ARM64_4K_PAGES=y is required for FEX x86 emulation and Steam Frame userspace.",
            )
        )

    # 4. Containers / namespaces / cgroup v2 / overlayfs
    ns_syms = [
        "CONFIG_CGROUPS",
        "CONFIG_CGROUP_BPF",
        "CONFIG_BPF_SYSCALL",
        "CONFIG_NAMESPACES",
        "CONFIG_USER_NS",
        "CONFIG_OVERLAY_FS",
        "CONFIG_SECCOMP",
    ]
    missing_ns = [
        k
        for k in ns_syms
        if not _enabled(syms, k, allow_module=(k == "CONFIG_OVERLAY_FS"))
    ]
    checks.append(
        KernelCheckResult(
            id="containers_cgroups_namespaces",
            subsystem="runtime",
            severity="hard_blocker",
            status="pass" if not missing_ns else "fail",
            observed="all enabled"
            if not missing_ns
            else "missing: " + ", ".join(missing_ns),
            detail="Required by systemd, Steam Linux Runtime 4.0 (pressure-vessel), and non-root Lepton containers.",
        )
    )

    # 5. Lepton Android container binderfs
    binder_ok = _enabled(
        syms, "CONFIG_ANDROID_BINDER_IPC", allow_module=False
    ) and _enabled(syms, "CONFIG_ANDROID_BINDERFS", allow_module=False)
    checks.append(
        KernelCheckResult(
            id="lepton_binderfs",
            subsystem="runtime_lepton",
            severity="required",
            status="pass" if binder_ok else "fail",
            observed=(
                f"BINDER_IPC={syms.get('CONFIG_ANDROID_BINDER_IPC', 'n')}, "
                f"BINDERFS={syms.get('CONFIG_ANDROID_BINDERFS', 'n')}"
            ),
            detail=(
                "Valve Lepton's binderctl mounts /dev/binderfs and calls BINDER_CTL_ADD for non-root "
                "Android VR container IPC."
            ),
        )
    )

    # 6. Graphics: mainline DRM msm + DSI + sync_file vs downstream KGSL
    drm_msm_ok = (
        _enabled(syms, "CONFIG_DRM")
        and _enabled(syms, "CONFIG_DRM_MSM")
        and _enabled(syms, "CONFIG_DRM_MSM_DSI", allow_module=False)
        and _enabled(syms, "CONFIG_SYNC_FILE", allow_module=False)
    )
    has_kgsl = _enabled(syms, "CONFIG_QCOM_KGSL") or _enabled(syms, "CONFIG_MSM_KGSL")
    if drm_msm_ok:
        detail = "Mainline DRM msm + DSI + SYNC_FILE enabled for Mesa Turnip Adreno 650 and DRM lease."
        if has_kgsl:
            detail += " Warning: downstream KGSL is also enabled; avoid conflicting GPU ownership."
        checks.append(
            KernelCheckResult(
                id="graphics_drm_msm_turnip",
                subsystem="graphics",
                severity="hard_blocker",
                status="warn" if has_kgsl else "pass",
                observed=f"DRM={syms.get('CONFIG_DRM', 'n')}, DRM_MSM={syms.get('CONFIG_DRM_MSM', 'n')}, DSI={syms.get('CONFIG_DRM_MSM_DSI', 'n')}, KGSL={has_kgsl}",
                detail=detail,
            )
        )
    else:
        extra = (
            " Downstream Android KGSL detected; Mesa Turnip + SteamVR DRM direct mode require mainline DRM msm."
            if has_kgsl
            else ""
        )
        checks.append(
            KernelCheckResult(
                id="graphics_drm_msm_turnip",
                subsystem="graphics",
                severity="hard_blocker",
                status="fail",
                observed=f"DRM={syms.get('CONFIG_DRM', 'n')}, DRM_MSM={syms.get('CONFIG_DRM_MSM', 'n')}, DSI={syms.get('CONFIG_DRM_MSM_DSI', 'n')}, SYNC_FILE={syms.get('CONFIG_SYNC_FILE', 'n')}, KGSL={has_kgsl}",
                detail=f"Missing mainline DRM msm / DSI / SYNC_FILE needed by Mesa Turnip on Adreno 650.{extra}",
            )
        )

    # 7. SM8250 / Qualcomm SoC basics
    qcom_syms = ["CONFIG_ARCH_QCOM", "CONFIG_QCOM_RPMH", "CONFIG_QCOM_Q6V5_PAS"]
    missing_qcom = [k for k in qcom_syms if not _enabled(syms, k)]
    checks.append(
        KernelCheckResult(
            id="soc_qcom_sm8250",
            subsystem="soc",
            severity="required",
            status="pass" if not missing_qcom else "fail",
            observed="all enabled"
            if not missing_qcom
            else "missing: " + ", ".join(missing_qcom),
            detail="Mainline Qualcomm SM8250 platform + PAS remoteproc (ADSP/CDSP/SLPI) support.",
        )
    )

    # 8. ZRAM support (recommended given 8 GB documented PICO 4 RAM vs 16 GB Steam Frame)
    zram_ok = _enabled(syms, "CONFIG_ZRAM") and _enabled(syms, "CONFIG_ZSMALLOC")
    checks.append(
        KernelCheckResult(
            id="memory_zram_support",
            subsystem="memory",
            severity="recommended",
            status="pass" if zram_ok else "warn",
            observed=f"ZRAM={syms.get('CONFIG_ZRAM', 'n')}, ZSMALLOC={syms.get('CONFIG_ZSMALLOC', 'n')}",
            detail="Recommended swap backend for memory-constrained 8 GB RAM configurations.",
        )
    )

    # 9. Frico Rust-only kernel module policy readiness
    rust_ok = _enabled(syms, "CONFIG_RUST", allow_module=False)
    checks.append(
        KernelCheckResult(
            id="frico_rust_module_policy",
            subsystem="policy",
            severity="policy",
            status="pass" if rust_ok else "warn",
            observed=f"CONFIG_RUST={syms.get('CONFIG_RUST', 'n')}",
            detail=(
                "Frico requires any new Linux kernel module to be written in Rust under GPL-2.0 "
                "(see board/docs/enablement-report.md for Linux 7.2 LLVM=1 Kconfig gates)."
            ),
        )
    )

    hard_failures = sum(1 for c in checks if c.status == "fail")
    warnings = sum(1 for c in checks if c.status == "warn")

    return KernelAuditReport(
        source=str(path),
        detected_arch=arch,
        detected_version=version,
        userspace_prereqs_met=(hard_failures == 0),
        hard_failures=hard_failures,
        warnings=warnings,
        checks=checks,
    )
