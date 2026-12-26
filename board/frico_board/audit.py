# SPDX-License-Identifier: MIT
"""Offline PICO 4 (A8110 / SM8250) Linux board enablement & Rust-7.2 auditor."""

from __future__ import annotations

from typing import Any

from .catalog import load_board_catalog
from .fdt import DeviceTreeDocument, ReservedRegion
from .kconfig import KernelConfig, summarize_config_evidence


def _fmt_hex(val: int | None) -> str | None:
    return f"0x{val:x}" if val is not None else None


def audit_rust_readiness(
    config: KernelConfig,
    catalog: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate a Linux .config against Linux 7.2 ARM64 CONFIG_RUST & licensing gates.

    Explicitly separates:
      - `blockers`: confirmed conflicting evidence or violated hard requirements
      - `missing_evidence`: required resolved-`.config` facts absent/unknown
      - `warnings`: non-fatal mismatches (e.g. GCC vs recommended LLVM=1)
      - `notes`: security/operational facts (e.g. trusted module signing)
    """
    cat = catalog or load_board_catalog()
    cfg_ev = summarize_config_evidence(config)
    ver_tuple = config.version_tuple()
    blockers: list[str] = []
    missing_evidence: list[str] = []
    warnings: list[str] = []
    notes: list[str] = []

    # 1. Kernel version check (>= 6.1 required for mainline CONFIG_RUST)
    if ver_tuple is not None:
        if ver_tuple < (6, 1):
            blockers.append(
                f"Kernel version {config.kernel_version} predates mainline Rust support "
                "(CONFIG_RUST entered Linux 6.1)."
            )
    else:
        missing_evidence.append(
            "Kernel version is unknown (missing `# Linux/<arch> <ver> Kernel Configuration` header); "
            "cannot verify Linux >= 6.1."
        )

    # 2. Target architecture check (arm64)
    if config.arch and config.arch != "arm64":
        blockers.append(
            f"Kernel arch is '{config.arch}', expected 'arm64' for PICO 4 (SXR2130P/SM8250)."
        )
    elif config.is_explicitly_disabled("CONFIG_ARM64"):
        blockers.append("CONFIG_ARM64 is explicitly disabled; expected arm64.")
    elif config.arch != "arm64" and not config.is_builtin("CONFIG_ARM64"):
        missing_evidence.append(
            "Target architecture is unverified (neither `# Linux/arm64` header nor CONFIG_ARM64=y present)."
        )

    # 3. Endianness check (Linux 7.2 arch-support.rst: arm64 Little Endian only)
    if config.is_builtin("CONFIG_CPU_BIG_ENDIAN"):
        blockers.append(
            "CONFIG_CPU_BIG_ENDIAN=y conflicts with Linux 7.2 Rust support "
            "(Documentation/rust/arch-support.rst supports arm64 Little Endian only)."
        )
    elif not (
        config.is_explicitly_disabled("CONFIG_CPU_BIG_ENDIAN")
        or config.is_builtin("CONFIG_CPU_LITTLE_ENDIAN")
    ):
        missing_evidence.append(
            "ARM64 endianness is unverified (expected `# CONFIG_CPU_BIG_ENDIAN is not set` "
            "or CONFIG_CPU_LITTLE_ENDIAN=y; Rust supports arm64 Little Endian only)."
        )

    # 4. HAVE_RUST / RUSTC_SUPPORTS_ARM64 / RUST_IS_AVAILABLE
    if config.is_explicitly_disabled("CONFIG_HAVE_RUST"):
        blockers.append(
            "CONFIG_HAVE_RUST is explicitly disabled (`# CONFIG_HAVE_RUST is not set`); "
            "this kernel configuration cannot enable CONFIG_RUST."
        )
    elif not config.is_builtin("CONFIG_HAVE_RUST"):
        missing_evidence.append(
            "CONFIG_HAVE_RUST=y is not confirmed in the supplied config."
        )

    if config.is_explicitly_disabled("CONFIG_RUSTC_SUPPORTS_ARM64"):
        blockers.append("CONFIG_RUSTC_SUPPORTS_ARM64 is explicitly disabled.")
    if config.is_explicitly_disabled("CONFIG_RUST_IS_AVAILABLE"):
        blockers.append("CONFIG_RUST_IS_AVAILABLE is explicitly disabled.")

    # 5. Loadable kernel module support (CONFIG_MODULES)
    if config.is_explicitly_disabled("CONFIG_MODULES"):
        blockers.append(
            "CONFIG_MODULES is explicitly disabled (`# CONFIG_MODULES is not set`); "
            "loadable Rust kernel modules (.ko) cannot be built or loaded (only built-in `=y` code is possible)."
        )
    elif not config.is_builtin("CONFIG_MODULES"):
        missing_evidence.append(
            "CONFIG_MODULES=y is not confirmed; loadable kernel module (.ko) support is unknown."
        )

    # 6. Toolchain & resolved .config evidence
    rust_enabled = config.is_builtin("CONFIG_RUST")
    rustc_ver = config.get_int("CONFIG_RUSTC_VERSION")
    if rust_enabled and rustc_ver == 0:
        blockers.append(
            "Conflicting evidence: CONFIG_RUST=y is set alongside CONFIG_RUSTC_VERSION=0 "
            "(indicates a non-Rust Kbuild output or an unresolved fragment merged onto a non-Rust .config)."
        )
    elif rustc_ver is None:
        missing_evidence.append(
            "CONFIG_RUSTC_VERSION is absent; rustc/bindgen availability is unverified "
            "(verify inside the target tree with `make LLVM=1 ARCH=arm64 rustavailable`)."
        )

    if config.is_builtin("CONFIG_CC_IS_GCC"):
        warnings.append(
            "CONFIG_CC_IS_GCC=y detected. Per Linux 7.2 Documentation/rust/quick-start.rst, "
            "LLVM=1 (Clang/LLVM) is the supported Rust kernel build setup; GCC Rust builds are experimental."
        )
    elif not config.is_builtin("CONFIG_CC_IS_CLANG"):
        missing_evidence.append(
            "C compiler toolchain is unverified (neither CONFIG_CC_IS_CLANG=y nor CONFIG_CC_IS_GCC=y present)."
        )

    if not cfg_ev["is_resolved_dotconfig"]:
        missing_evidence.append(cfg_ev["note"])

    # 7. Linux 7.2 init/Kconfig `config RUST` dependency gates
    if config.is_builtin("CONFIG_MODVERSIONS") and not config.is_builtin(
        "CONFIG_GENDWARFKSYMS"
    ):
        blockers.append(
            "Linux 7.2 init/Kconfig gate failed: CONFIG_MODVERSIONS=y requires CONFIG_GENDWARFKSYMS=y "
            "when enabling CONFIG_RUST."
        )

    if config.is_builtin("CONFIG_DEBUG_INFO_BTF"):
        if config.is_builtin("CONFIG_LTO_CLANG_THIN") or config.is_builtin(
            "CONFIG_LTO_CLANG_FULL"
        ):
            blockers.append(
                "Linux 7.2 init/Kconfig gate failed: CONFIG_DEBUG_INFO_BTF=y with LTO is incompatible with CONFIG_RUST "
                "(depends on !DEBUG_INFO_BTF || (PAHOLE_HAS_LANG_EXCLUDE && !LTO))."
            )
        if config.is_explicitly_disabled("CONFIG_PAHOLE_HAS_LANG_EXCLUDE"):
            blockers.append(
                "Linux 7.2 init/Kconfig gate failed: CONFIG_DEBUG_INFO_BTF=y with CONFIG_RUST "
                "requires PAHOLE_HAS_LANG_EXCLUDE."
            )
        elif not config.is_builtin("CONFIG_PAHOLE_HAS_LANG_EXCLUDE"):
            missing_evidence.append(
                "CONFIG_DEBUG_INFO_BTF=y is set, but CONFIG_PAHOLE_HAS_LANG_EXCLUDE=y is not confirmed "
                "(pahole >= 1.29 with --lang_exclude=rust is required for BTF + CONFIG_RUST)."
            )

    if config.is_builtin("CONFIG_RANDSTRUCT") or config.is_builtin(
        "CONFIG_GCC_PLUGIN_RANDSTRUCT"
    ):
        blockers.append(
            "Linux 7.2 init/Kconfig gate failed: CONFIG_RUST requires !RANDSTRUCT and !GCC_PLUGIN_RANDSTRUCT."
        )

    if config.is_builtin("CONFIG_KASAN"):
        if config.is_builtin("CONFIG_CC_IS_GCC") or config.is_explicitly_disabled(
            "CONFIG_CC_IS_CLANG"
        ):
            blockers.append(
                "Linux 7.2 init/Kconfig gate failed: CONFIG_KASAN with CONFIG_RUST requires CC_IS_CLANG."
            )
        elif not config.is_builtin("CONFIG_CC_IS_CLANG"):
            missing_evidence.append(
                "CONFIG_KASAN=y requires CONFIG_CC_IS_CLANG=y with CONFIG_RUST, but compiler is unverified."
            )

    if config.is_builtin("CONFIG_CFI") and not config.is_builtin(
        "CONFIG_HAVE_CFI_ICALL_NORMALIZE_INTEGERS_RUSTC"
    ):
        blockers.append(
            "Linux 7.2 init/Kconfig gate failed: CONFIG_CFI with CONFIG_RUST requires "
            "HAVE_CFI_ICALL_NORMALIZE_INTEGERS_RUSTC."
        )

    # 8. Module signature enforcement (security-preserving guidance; no weakening instructions)
    if config.is_builtin("CONFIG_MODULE_SIG_FORCE"):
        notes.append(
            "CONFIG_MODULE_SIG_FORCE=y is enabled: the kernel enforces cryptographic module signature "
            "verification against a key trusted by the kernel's keyring. Any loadable module must be "
            "signed with an authorized trusted signing key (do not weaken signature enforcement)."
        )
    elif config.is_builtin("CONFIG_MODULE_SIG_ALL"):
        notes.append(
            "CONFIG_MODULE_SIG_ALL=y signs in-tree modules during kernel builds while enforcing "
            "module signing policies configured in the kernel keyring."
        )

    if not rust_enabled and not blockers:
        warnings.append(
            "CONFIG_RUST is not enabled (=y). Rust kernel modules require CONFIG_RUST=y in a "
            "Kbuild-resolved .config built with a verified Rust toolchain (`make LLVM=1 ARCH=arm64 rustavailable`)."
        )

    # 9. PICO 4 board drivers vs Linux 7.2 rust/kernel/lib.rs
    board_drivers: list[dict[str, Any]] = []
    for sub in cat["subsystems"]:
        if sub.get("custom_kernel_module_needed"):
            board_drivers.append(
                {
                    "subsystem_id": sub["id"],
                    "name": sub["name"],
                    "rust_72_status": sub["rust_72_status"],
                    "missing_rust_abstractions": sub.get(
                        "rust_missing_abstractions", []
                    ),
                }
            )

    if blockers:
        status = "blocked"
    elif not rust_enabled:
        status = "disabled-in-config"
    elif missing_evidence:
        status = "unverified-incomplete-config"
    elif warnings:
        status = "resolved-config-with-warnings"
    else:
        status = "resolved-config-ready-subject-to-subsystem-abstractions"

    return {
        "status": status,
        "config_evidence": cfg_ev,
        "kernel_arch": config.arch,
        "kernel_version": config.kernel_version,
        "config_rust": config.get("CONFIG_RUST"),
        "config_have_rust": config.get("CONFIG_HAVE_RUST"),
        "config_modules": config.get("CONFIG_MODULES"),
        "config_cpu_big_endian": config.get("CONFIG_CPU_BIG_ENDIAN"),
        "config_rustc_version": rustc_ver,
        "config_rustc_supports_arm64": config.get("CONFIG_RUSTC_SUPPORTS_ARM64"),
        "config_rust_fw_loader_abstractions": config.get(
            "CONFIG_RUST_FW_LOADER_ABSTRACTIONS"
        ),
        "config_rust_pwm_abstractions": config.get("CONFIG_RUST_PWM_ABSTRACTIONS"),
        "blockers": blockers,
        "missing_evidence": missing_evidence,
        "warnings": warnings,
        "notes": notes,
        "linux_72_rust_abstractions_present_count": len(
            cat["linux_72_rust_kernel_modules_present"]
        ),
        "linux_72_rust_abstractions_missing_for_pico4": cat[
            "linux_72_rust_subsystems_missing_for_pico4"
        ],
        "pico4_board_drivers_rust_audit": board_drivers,
        "licensing_constraints": {
            "kernel_license": "GPL-2.0-only (with Linux-syscall-note for UAPI)",
            "required_rust_module_spdx": "GPL-2.0 or (GPL-2.0 OR MIT)",
            "required_module_macro_license": '"GPL" or "Dual MIT/GPL"',
            "existing_upstream_modules_policy": (
                "Using already-existing upstream Linux or community GPL-2.0 kernel modules/drivers "
                "under their upstream licenses is allowed. Frico's Rust-only policy applies "
                "specifically to NEW kernel modules authored by Frico."
            ),
            "mit_project_rule": (
                "Frico host tooling, board analyzers, and userspace services across the Linux syscall "
                "boundary remain MIT-licensed. Any newly authored Frico Rust kernel module must live "
                "in a segregated GPL-2.0-compatible subtree and must never claim MIT-only licensing "
                "when linking EXPORT_SYMBOL_GPL kernel crate abstractions."
            ),
        },
    }


def audit_abl_dtbo_safety(
    base_doc: DeviceTreeDocument,
    overlay_doc: DeviceTreeDocument | None = None,
    catalog: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Audit Qualcomm ABL DTB selection IDs, board identity, and DTBO overlay symbol collisions."""
    cat = catalog or load_board_catalog()
    hazards = cat["abl_overlay_hazards"]
    colliding_labels: list[str] = list(hazards["colliding_labels"])
    sink_prefix: str = hazards["sink_node_prefix"]

    findings: list[dict[str, str]] = []

    # 1. Check qcom,msm-id and qcom,board-id
    expected_soc = cat["target_board"]["qcom_msm_id"]
    expected_rev = int(cat["target_board"]["qcom_soc_rev_hex"], 16)
    msm_id_match = (expected_soc, expected_rev) in base_doc.qcom_msm_id
    if not base_doc.qcom_msm_id:
        findings.append(
            {
                "severity": "warning",
                "code": "MISSING_MSM_ID",
                "message": (
                    f"Root node omits qcom,msm-id (PICO 4 ABL selects base DTB using "
                    f"qcom,msm-id = <{expected_soc} 0x{expected_rev:x}> for SM8250 v2.1)."
                ),
            }
        )
    elif not msm_id_match:
        formatted = [f"<{soc} 0x{rev:x}>" for soc, rev in base_doc.qcom_msm_id]
        findings.append(
            {
                "severity": "warning",
                "code": "MSM_ID_MISMATCH",
                "message": (
                    f"qcom,msm-id {', '.join(formatted)} does not match PICO 4 SM8250 v2.1 "
                    f"(<{expected_soc} 0x{expected_rev:x}>)."
                ),
            }
        )

    board_id_ok = True
    if not base_doc.qcom_board_id:
        board_id_ok = False
        findings.append(
            {
                "severity": "warning",
                "code": "MISSING_BOARD_ID",
                "message": (
                    "Root node omits qcom,board-id (PICO 4 base DTB carries qcom,board-id = <0 0>; "
                    "ABL matches board-id 0x10008 from dtbo)."
                ),
            }
        )
    elif (0, 0) not in base_doc.qcom_board_id:
        board_id_ok = False
        formatted_bid = [f"<0x{b:x} 0x{r:x}>" for b, r in base_doc.qcom_board_id]
        findings.append(
            {
                "severity": "warning",
                "code": "BOARD_ID_MISMATCH",
                "message": (
                    f"qcom,board-id {', '.join(formatted_bid)} differs from PICO 4 base DTB expectation (<0x0 0x0>)."
                ),
            }
        )

    # 2. Check root compatibles (mainline vs downstream vs mismatched board)
    downstream_roots = [
        c
        for c in base_doc.root_compatibles
        if c in hazards["downstream_root_compatibles"]
    ]
    has_pico_compat = "pico,phoenix" in base_doc.root_compatibles
    has_sm8250_compat = "qcom,sm8250" in base_doc.root_compatibles
    if downstream_roots:
        findings.append(
            {
                "severity": "critical",
                "code": "DOWNSTREAM_ROOT_COMPATIBLE",
                "message": (
                    f"Root compatible uses downstream Android/Kona identifier(s) {downstream_roots}; "
                    "mainline Linux 7.2 / linux-valve expects 'pico,phoenix', 'qcom,sm8250'."
                ),
            }
        )
    elif not (has_pico_compat and has_sm8250_compat):
        findings.append(
            {
                "severity": "warning",
                "code": "ROOT_IDENTITY_MISMATCH",
                "message": (
                    f"Root compatible {base_doc.root_compatibles} does not declare both "
                    "'pico,phoenix' and 'qcom,sm8250'."
                ),
            }
        )

    # Phoenix restore_root_identity() replaces each present pair independently,
    # including when no overlay was supplied to this audit.
    matching: set[str] = set()
    conflicts = set(base_doc.invalid_backups)
    for key, primary, saved in (
        ("compatible", base_doc.root_compatibles, base_doc.backup_compatibles),
        ("model", base_doc.root_model, base_doc.backup_model),
    ):
        if primary and saved:
            if primary != saved:
                conflicts.add(key)
            elif key not in conflicts:
                matching.add(key)
    has_backup_identity = len(matching) == 2
    if conflicts:
        findings.append(
            {
                "severity": "critical",
                "code": "ABL_ROOT_IDENTITY_BACKUP_CONFLICT",
                "message": f"Invalid or contradictory saved root identity: {sorted(conflicts)}. "
                "Phoenix Linux copies each saved value over its corresponding primary at unflattening.",
            }
        )
    elif not has_backup_identity and has_sm8250_compat:
        findings.append(
            {
                "severity": "warning",
                "code": "NO_ABL_ROOT_IDENTITY_BACKUP",
                "message": (
                    "Base tree lacks a complete matching pair of pico4,compatible and pico4,model backups."
                ),
            }
        )

    # 3. Check __symbols__ collisions on base DTB or dtbo-sink include in DTS
    has_sink_include = any("dtbo-sink" in inc for inc in base_doc.includes)
    live_collisions: dict[str, str] = {}
    sunk_labels: dict[str, str] = {}

    def in_sink(path: str) -> bool:
        return path == sink_prefix or path.startswith(sink_prefix + "/")

    for lbl in colliding_labels:
        target = base_doc.symbols.get(lbl)
        if target is None:
            continue
        if in_sink(target):
            sunk_labels[lbl] = target
        else:
            live_collisions[lbl] = target

    if live_collisions:
        findings.append(
            {
                "severity": "critical",
                "code": "LIVE_DTBO_SYMBOL_COLLISION",
                "message": (
                    "Base DTB exports live /__symbols__ entries that collide with PICO 4 ABL's "
                    f"kona MTP overlay labels: {live_collisions}. Applying the stock dtbo will "
                    "inject downstream nodes into live mainline nodes unless sunk."
                ),
            }
        )
    elif base_doc.source_kind == "dtb" and not base_doc.symbols:
        findings.append(
            {
                "severity": "warning",
                "code": "NO_DTBO_SINK_SYMBOLS",
                "message": (
                    "Compiled DTB has no /__symbols__ table. PICO 4 ABL expects 222 downstream labels "
                    "from its kona MTP overlay; without a dtbo-sink symbol table, ABL overlay application may fail."
                ),
            }
        )
    elif base_doc.source_kind == "dts" and not has_sink_include and not sunk_labels:
        findings.append(
            {
                "severity": "warning",
                "code": "NO_DTBO_SINK_INCLUDE",
                "message": (
                    "DTS does not include a DTBO sink (such as sm8250-pico4-phoenix-dtbo-sink.dtsi) to isolate "
                    "PICO 4 ABL's 635-fragment kona MTP overlay."
                ),
            }
        )

    # 4. If an overlay (.dtbo / .dtso) was provided, inspect its fixups & root writes directly
    overlay_report: dict[str, Any] | None = None
    if overlay_doc is not None:
        ov_fixups = sorted(overlay_doc.fixups.keys())
        ov_colliding = [lbl for lbl in ov_fixups if lbl in colliding_labels]
        ov_live_hits = {
            lbl: base_doc.symbols[lbl]
            for lbl in ov_fixups
            if lbl in base_doc.symbols and not in_sink(base_doc.symbols[lbl])
        }
        ov_sunk_hits = {
            lbl: base_doc.symbols[lbl]
            for lbl in ov_fixups
            if lbl in base_doc.symbols and in_sink(base_doc.symbols[lbl])
        }
        ov_unresolved = [lbl for lbl in ov_fixups if lbl not in base_doc.symbols]

        if ov_live_hits:
            findings.append(
                {
                    "severity": "critical",
                    "code": "OVERLAY_TARGETS_LIVE_MAINLINE_LABELS",
                    "message": (
                        f"Supplied overlay references base symbols outside the sink: {ov_live_hits}."
                    ),
                }
            )
        if ov_unresolved:
            findings.append(
                {
                    "severity": "error",
                    "code": "OVERLAY_UNRESOLVED_FIXUPS",
                    "message": (
                        f"Supplied overlay references {len(ov_unresolved)} label(s) unresolved in "
                        f"base /__symbols__: {ov_unresolved[:10]}"
                        + (" ..." if len(ov_unresolved) > 10 else "")
                    ),
                }
            )
        writes = set(overlay_doc.overlay_root_writes)
        identity = writes & {"compatible", "model"}
        saved_writes = writes & {"pico4,compatible", "pico4,model"}
        covered = {key for key in identity & matching if f"pico4,{key}" not in writes}
        unprotected = identity - covered
        other = writes - identity - saved_writes
        if unprotected or saved_writes:
            findings.append(
                {
                    "severity": "critical",
                    "code": "OVERLAY_OVERWRITES_ROOT_IDENTITY",
                    "message": (
                        f"Root writes without reliable restoration: {sorted(unprotected | saved_writes)}."
                    ),
                }
            )
        if other:
            findings.append(
                {
                    "severity": "warning",
                    "code": "OVERLAY_OTHER_ROOT_WRITES",
                    "message": f"Root writes outside Phoenix identity restoration: {sorted(other)}.",
                }
            )
        if writes and writes == covered:
            findings.append(
                {
                    "severity": "info",
                    "code": "OVERLAY_ROOT_OVERWRITE_MITIGATED",
                    "message": (
                        f"Matching base backups cover direct root writes {sorted(covered)} "
                        "under Phoenix Linux's per-property restoration."
                    ),
                }
            )

        overlay_report = {
            "source_path": overlay_doc.source_path,
            "is_overlay": overlay_doc.is_overlay,
            "fixup_labels": ov_fixups,
            "colliding_known_labels": ov_colliding,
            "live_base_symbol_hits": ov_live_hits,
            "safely_sunk_hits": ov_sunk_hits,
            "unresolved_in_base_symbols": ov_unresolved,
            "root_properties_overwritten": overlay_doc.overlay_root_writes,
            "root_identity_writes_with_matching_backup": sorted(covered),
        }

    identity_verified = bool(
        msm_id_match
        and board_id_ok
        and has_pico_compat
        and has_sm8250_compat
        and not downstream_roots
    )

    return {
        "identity_verified": identity_verified,
        "qcom_msm_id": [[s, f"0x{r:x}"] for s, r in base_doc.qcom_msm_id],
        "qcom_msm_id_matches_pico4": msm_id_match,
        "qcom_board_id": [[f"0x{b:x}", f"0x{r:x}"] for b, r in base_doc.qcom_board_id],
        "qcom_board_id_matches_base": board_id_ok,
        "has_backup_root_identity": has_backup_identity,
        "has_dtbo_sink_include": has_sink_include,
        "symbol_count": len(base_doc.symbols),
        "live_colliding_symbols": live_collisions,
        "sunk_colliding_symbols": sunk_labels,
        "overlay_analysis": overlay_report,
        "findings": findings,
    }


def _is_valid_pico4_adsp_rpc_heap(
    region: ReservedRegion, min_bytes: int
) -> tuple[bool, str | None]:
    """Verify a reserved-memory region specifically matches PICO 4's FastRPC ADSP CMA heap."""
    ident = f"{region.name} {region.path}".lower()
    is_named_adsp_rpc = ("adsp" in ident) and (
        "rpc" in ident or "adsp-rpc-heap" in ident or "adsp_rpc_heap" in ident
    )
    if not is_named_adsp_rpc:
        return False, None
    eff_size = region.dynamic_size if region.dynamic_size is not None else region.size
    reasons: list[str] = []
    if "shared-dma-pool" not in region.compatibles:
        reasons.append("missing compatible 'shared-dma-pool'")
    if not region.reusable:
        reasons.append("missing 'reusable' property")
    if eff_size is None or eff_size < min_bytes:
        reasons.append(
            f"size {_fmt_hex(eff_size) or 'unset'} < required 0x{min_bytes:x} ({min_bytes // (1024 * 1024)} MiB)"
        )
    if reasons:
        return (
            False,
            f"Region '{region.name}' fails ADSP-RPC heap contract: {', '.join(reasons)}.",
        )
    return True, None


def audit_reserved_memory(
    doc: DeviceTreeDocument,
    catalog: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Check reserved-memory regions for address overlaps and PICO 4 carve-out constraints."""
    cat = catalog or load_board_catalog()
    rules = cat["reserved_memory_rules"]
    findings: list[dict[str, str]] = []

    static_regions: list[ReservedRegion] = [
        r
        for r in doc.reserved_regions
        if r.base is not None and r.size is not None and r.size > 0
    ]
    static_sorted = sorted(static_regions, key=lambda r: (r.base or 0, r.size or 0))

    overlaps: list[dict[str, Any]] = []
    for idx in range(len(static_sorted)):
        a = static_sorted[idx]
        assert a.base is not None and a.end is not None
        for jdx in range(idx + 1, len(static_sorted)):
            b = static_sorted[jdx]
            assert b.base is not None and b.end is not None
            if b.base < a.end:
                overlaps.append(
                    {
                        "region_a": a.name,
                        "range_a": [_fmt_hex(a.base), _fmt_hex(a.end)],
                        "region_b": b.name,
                        "range_b": [_fmt_hex(b.base), _fmt_hex(b.end)],
                    }
                )
                findings.append(
                    {
                        "severity": "critical",
                        "code": "RESERVED_MEMORY_OVERLAP",
                        "message": (
                            f"Reserved memory overlap between '{a.name}' "
                            f"[0x{a.base:x}, 0x{a.end:x}) and '{b.name}' [0x{b.base:x}, 0x{b.end:x})."
                        ),
                    }
                )
            else:
                break

    # PICO 4 ADSP carve-out check (match by name/label OR SM8250 ADSP base 0x8a100000)
    adsp_regions = [
        r
        for r in doc.reserved_regions
        if (
            ("adsp" in r.name.lower() and "rpc" not in r.name.lower())
            or r.base == 0x8A100000
        )
    ]
    if not adsp_regions:
        findings.append(
            {
                "severity": "warning",
                "code": "MISSING_ADSP_CARVEOUT",
                "message": (
                    "No ADSP reserved-memory carve-out found (PICO 4 stock adsp.mdt requires "
                    "40 MiB at 0x8a100000; mainline sm8250.dtsi defaults to 29 MiB)."
                ),
            }
        )
    else:
        for r in adsp_regions:
            if r.size is not None and r.size < rules["expected_adsp_min_bytes"]:
                findings.append(
                    {
                        "severity": "warning",
                        "code": "ADSP_CARVEOUT_TOO_SMALL",
                        "message": (
                            f"ADSP reserved region '{r.name}' is {r.size // (1024 * 1024)} MiB "
                            f"(0x{r.size:x}); PICO 4 stock adsp.mdt requires 40 MiB (0x2800000), "
                            "whereas mainline sm8250.dtsi defaults to 29 MiB."
                        ),
                    }
                )

    ramoops_regions = [
        r
        for r in doc.reserved_regions
        if "ramoops" in r.compatibles or "ramoops" in r.name.lower()
    ]
    if not ramoops_regions:
        findings.append(
            {
                "severity": "warning",
                "code": "MISSING_RAMOOPS",
                "message": (
                    "No ramoops pstore region found (PICO 4 warm-reboot log preservation uses "
                    "2 MiB at 0xb0000000 with 1 MiB console + 1 MiB pmsg)."
                ),
            }
        )
    else:
        for r in ramoops_regions:
            if (
                r.base != rules["expected_ramoops_base"]
                or r.size != rules["expected_ramoops_size"]
            ):
                findings.append(
                    {
                        "severity": "info",
                        "code": "NON_STOCK_RAMOOPS_WINDOW",
                        "message": (
                            f"ramoops region '{r.name}' is at {_fmt_hex(r.base)} size {_fmt_hex(r.size)} "
                            "(community maintenance recovery inspects 0xb0000000 size 0x200000)."
                        ),
                    }
                )

    # Specific PICO 4 FastRPC ADSP CMA heap check (generic shared-dma-pool is NOT sufficient)
    min_rpc_bytes = rules["expected_adsp_rpc_heap_bytes"]
    valid_rpc_heaps: list[ReservedRegion] = []
    invalid_rpc_reasons: list[str] = []
    generic_dma_pools: list[str] = []
    for r in doc.reserved_regions:
        ok, err_reason = _is_valid_pico4_adsp_rpc_heap(r, min_rpc_bytes)
        if ok:
            valid_rpc_heaps.append(r)
        elif err_reason is not None:
            invalid_rpc_reasons.append(err_reason)
        elif "shared-dma-pool" in r.compatibles:
            generic_dma_pools.append(r.name)

    if invalid_rpc_reasons:
        for reason in invalid_rpc_reasons:
            findings.append(
                {
                    "severity": "warning",
                    "code": "INVALID_ADSP_RPC_HEAP",
                    "message": reason,
                }
            )
    if not valid_rpc_heaps:
        generic_note = (
            f" Generic shared-dma-pool region(s) {generic_dma_pools} do not establish the specific "
            "PICO 4 ADSP-RPC FastRPC CMA heap."
            if generic_dma_pools
            else ""
        )
        findings.append(
            {
                "severity": "warning",
                "code": "MISSING_ADSP_RPC_HEAP",
                "message": (
                    "No valid PICO 4 ADSP-RPC FastRPC CMA heap found (requires an adsp-rpc-heap "
                    "node with compatible='shared-dma-pool', reusable, size >= 0xc00000 / 12 MiB)."
                    + generic_note
                ),
            }
        )

    # Check absent PMIC include trap (pm8009 is on Qualcomm SM8250 MTP, absent on PICO 4)
    if any("pm8009" in inc.lower() for inc in doc.includes):
        findings.append(
            {
                "severity": "warning",
                "code": "PM8009_INCLUDED",
                "message": (
                    "DTS includes pm8009.dtsi (present on Qualcomm SM8250 MTP reference board, "
                    "absent on production PICO 4 per community hardware DTS which uses PM8150 + PM8150B + PM8150L)."
                ),
            }
        )

    return {
        "region_count": len(doc.reserved_regions),
        "valid_adsp_rpc_heap_regions": [r.name for r in valid_rpc_heaps],
        "regions": [
            {
                "name": r.name,
                "path": r.path,
                "base": _fmt_hex(r.base),
                "size": _fmt_hex(r.size),
                "dynamic_size": _fmt_hex(r.dynamic_size),
                "no_map": r.no_map,
                "reusable": r.reusable,
                "compatibles": r.compatibles,
            }
            for r in doc.reserved_regions
        ],
        "overlaps": overlaps,
        "findings": findings,
    }


def _collect_node_signals(
    doc: DeviceTreeDocument,
) -> tuple[set[str], set[str], set[str], list[str]]:
    enabled_compatibles: set[str] = set()
    disabled_compatibles: set[str] = set()
    enabled_refs: set[str] = set()
    firmware_names: list[str] = []

    for node in doc.nodes:
        target_set = enabled_compatibles if node.is_enabled else disabled_compatibles
        for c in node.compatibles:
            target_set.add(c)
        if node.is_enabled:
            if node.label:
                enabled_refs.add(node.label)
            if node.name:
                enabled_refs.add(node.name.split("@", 1)[0])
            for fw in node.firmware_names:
                if fw not in firmware_names:
                    firmware_names.append(fw)

    for c in doc.root_compatibles:
        enabled_compatibles.add(c)

    return enabled_compatibles, disabled_compatibles, enabled_refs, firmware_names


def audit_board(
    doc: DeviceTreeDocument,
    config: KernelConfig | None = None,
    overlay_doc: DeviceTreeDocument | None = None,
    catalog: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run a complete offline PICO 4 board compatibility audit on a DTB/DTS (+ optional .config & .dtbo)."""
    cat = catalog or load_board_catalog()
    enabled_compats, disabled_compats, enabled_refs, declared_firmware = (
        _collect_node_signals(doc)
    )

    # Detect downstream vendor bindings
    downstream_hits: list[dict[str, str]] = []
    for compat, reason in cat["downstream_compatibles"].items():
        if compat in enabled_compats:
            downstream_hits.append({"compatible": compat, "detail": reason})

    known_catalog_compats: set[str] = set(cat["downstream_compatibles"].keys())
    subsystem_results: list[dict[str, Any]] = []
    required_firmware_all: list[str] = []
    missing_required_subsystems: list[str] = []
    disabled_required_subsystems: list[str] = []
    kconfig_missing_total = 0
    kconfig_conflicts_total = 0

    includes_sm8250_base = any("sm8250.dtsi" in inc for inc in doc.includes)

    for sub in cat["subsystems"]:
        sub_compats: list[str] = sub.get("dts_compatibles", [])
        sub_refs: list[str] = sub.get("dts_node_refs", [])
        known_catalog_compats.update(sub_compats)

        matched_enabled = [c for c in sub_compats if c in enabled_compats]
        matched_disabled = [
            c for c in sub_compats if c in disabled_compats and c not in enabled_compats
        ]
        matched_refs = [r for r in sub_refs if r in enabled_refs]

        if matched_enabled or matched_refs:
            dt_status = "present-enabled"
        elif matched_disabled:
            dt_status = "present-disabled"
            if sub["criticality"] == "required":
                disabled_required_subsystems.append(sub["id"])
        elif sub["id"] == "soc-core" and includes_sm8250_base:
            dt_status = "inferred-via-sm8250-dtsi"
        else:
            dt_status = "missing"
            if sub["criticality"] == "required":
                missing_required_subsystems.append(sub["id"])

        kconfig_report: dict[str, Any] | None = None
        if config is not None:
            present_y: list[str] = []
            present_m: list[str] = []
            missing_k: list[str] = []
            conflicts_k: list[str] = []
            for sym in sub["required_kconfigs"]:
                if config.is_builtin(sym):
                    present_y.append(sym)
                elif config.is_module(sym):
                    present_m.append(sym)
                else:
                    missing_k.append(sym)
            for sym in sub.get("conflicting_kconfigs", []):
                if config.is_enabled(sym):
                    conflicts_k.append(sym)

            kconfig_missing_total += len(missing_k)
            kconfig_conflicts_total += len(conflicts_k)

            if conflicts_k:
                k_status = "conflict"
            elif not missing_k:
                k_status = "satisfied"
            elif present_y or present_m:
                k_status = "partial"
            else:
                k_status = "missing"

            kconfig_report = {
                "status": k_status,
                "builtin": present_y,
                "module": present_m,
                "missing": missing_k,
                "conflicts": conflicts_k,
            }

        for fw in sub.get("firmware_files", []):
            if fw not in required_firmware_all:
                required_firmware_all.append(fw)

        subsystem_results.append(
            {
                "id": sub["id"],
                "name": sub["name"],
                "criticality": sub["criticality"],
                "driver_origin": sub["driver_origin"],
                "dt_status": dt_status,
                "matched_compatibles": matched_enabled,
                "matched_disabled_compatibles": matched_disabled,
                "matched_node_refs": matched_refs,
                "kconfig": kconfig_report,
                "custom_kernel_module_needed": sub["custom_kernel_module_needed"],
                "rust_72_status": sub["rust_72_status"],
                "rust_missing_abstractions": sub.get("rust_missing_abstractions", []),
                "firmware_files": sub.get("firmware_files", []),
                "notes": sub["notes"],
            }
        )

    # Track non-catalog compatibles present in the DTB/DTS for transparency
    unmapped_compatibles = sorted(
        c for c in enabled_compats if c not in known_catalog_compats
    )

    abl_report = audit_abl_dtbo_safety(doc, overlay_doc=overlay_doc, catalog=cat)
    rsv_report = audit_reserved_memory(doc, catalog=cat)
    rust_report = (
        audit_rust_readiness(config, catalog=cat) if config is not None else None
    )
    cfg_ev = summarize_config_evidence(config)

    # Real-compiled-DTB hardware-contract checks (only asserted on compiled .dtb where includes are expanded)
    dtb_contract_findings: list[dict[str, str]] = []
    if doc.source_kind == "dtb":
        panel_nodes = [
            n
            for n in doc.nodes
            if n.is_enabled and "pico,phoenix-ls026b3sa" in n.compatibles
        ]
        for pn in panel_nodes:
            if (
                "pico4,on-command" not in pn.properties
                or "pico4,off-command" not in pn.properties
            ):
                dtb_contract_findings.append(
                    {
                        "severity": "warning",
                        "code": "PANEL_MISSING_COMMAND_SEQUENCE",
                        "message": (
                            f"Enabled panel node '{pn.path}' omits pico4,on-command and/or pico4,off-command "
                            "(panel-pico4-ls026b3sa probe returns -EINVAL without both sequences)."
                        ),
                    }
                )
        ov_nodes = [
            n
            for n in doc.nodes
            if n.is_enabled and "pico,phoenix-ov7251" in n.compatibles
        ]
        if 0 < len(ov_nodes) < 4:
            dtb_contract_findings.append(
                {
                    "severity": "warning",
                    "code": "OV7251_CAMERA_COUNT_LOW",
                    "message": (
                        f"Only {len(ov_nodes)} enabled pico,phoenix-ov7251 node(s) found; "
                        "PICO 4 uses 4 monochrome tracking cameras."
                    ),
                }
            )
        nodes_by_path = {n.path: n for n in doc.nodes}
        for alias_name, expected_desc in (
            ("serial1", "GD32 MCU UART (/dev/ttyHS1)"),
            ("spi0", "nRF52832 controller station SPI bus (/dev/spidev0.0)"),
        ):
            target = doc.aliases.get(alias_name)
            if not target:
                dtb_contract_findings.append(
                    {
                        "severity": "warning",
                        "code": f"MISSING_ALIAS_{alias_name.upper()}",
                        "message": f"DTB /aliases omits '{alias_name}' expected for {expected_desc}.",
                    }
                )
            elif target in nodes_by_path and not nodes_by_path[target].is_enabled:
                dtb_contract_findings.append(
                    {
                        "severity": "warning",
                        "code": f"DISABLED_ALIAS_{alias_name.upper()}",
                        "message": (
                            f"DTB alias '{alias_name}' -> '{target}' points to a disabled node "
                            f"(expected enabled for {expected_desc})."
                        ),
                    }
                )

    all_dt_findings = (
        abl_report["findings"] + rsv_report["findings"] + dtb_contract_findings
    )
    critical_or_error_findings = [
        f for f in all_dt_findings if f["severity"] in ("critical", "error")
    ]
    non_info_dt_findings = [f for f in all_dt_findings if f["severity"] != "info"]

    dt_evidence = (
        {
            "kind": "compiled-fdt-binary",
            "note": (
                "Compiled FDT binary (.dtb) parsed directly from flattened nodes, properties, "
                "and /__symbols__ (effective Devicetree image; does not prove physical boot)."
            ),
        }
        if doc.source_kind == "dtb"
        else {
            "kind": "unpreprocessed-dts-source",
            "note": (
                "Unpreprocessed .dts source strings only (#include .dtsi files are not expanded). "
                "Compile with `frico_board build-dtb` using cpp+dtc on a local kernel tree for effective DTB evidence."
            ),
        }
    )

    if downstream_hits:
        overall_status = "downstream-stock-incompatible"
    elif critical_or_error_findings or kconfig_conflicts_total > 0:
        overall_status = "blocked-critical-hazards"
    elif (
        missing_required_subsystems
        or disabled_required_subsystems
        or not abl_report["identity_verified"]
        or non_info_dt_findings
    ):
        overall_status = "partial-board-enablement"
    elif config is None:
        overall_status = "devicetree-only-config-unverified"
    elif kconfig_missing_total > 0:
        overall_status = "partial-board-enablement"
    elif not cfg_ev["is_resolved_dotconfig"]:
        overall_status = "unverified-config-fragment-request"
    elif doc.source_kind != "dtb":
        overall_status = "dts-source-aligned-compile-dtb-to-verify"
    else:
        overall_status = "board-artifacts-aligned-pending-hardware-gates"

    return {
        "schema_version": cat["schema_version"],
        "overall_status": overall_status,
        "evidence_levels": {
            "devicetree": dt_evidence,
            "config": cfg_ev,
        },
        "target_board": cat["target_board"],
        "input_summary": {
            "devicetree_path": doc.source_path,
            "devicetree_kind": doc.source_kind,
            "is_overlay": doc.is_overlay,
            "fdt_version": doc.fdt_version,
            "root_model": doc.root_model,
            "root_compatibles": doc.root_compatibles,
            "node_count": len(doc.nodes),
            "symbol_count": len(doc.symbols),
            "includes": doc.includes,
            "declared_firmware_names": declared_firmware,
            "config_sources": config.sources if config is not None else [],
            "config_evidence_kind": cfg_ev["evidence_kind"],
            "config_kernel_version": config.kernel_version
            if config is not None
            else None,
        },
        "downstream_vendor_bindings_detected": downstream_hits,
        "abl_dtbo_safety": abl_report,
        "reserved_memory": rsv_report,
        "dtb_contract_findings": dtb_contract_findings,
        "subsystems": subsystem_results,
        "rust_readiness": rust_report,
        "summary_counts": {
            "subsystems_total": len(subsystem_results),
            "subsystems_dt_present": sum(
                1
                for s in subsystem_results
                if s["dt_status"] in ("present-enabled", "inferred-via-sm8250-dtsi")
            ),
            "missing_required_subsystems": missing_required_subsystems,
            "disabled_required_subsystems": disabled_required_subsystems,
            "kconfig_missing_symbols": kconfig_missing_total
            if config is not None
            else None,
            "kconfig_conflicts": kconfig_conflicts_total
            if config is not None
            else None,
            "critical_or_error_dt_hazards": len(critical_or_error_findings),
            "non_info_dt_findings": len(non_info_dt_findings),
            "downstream_bindings_count": len(downstream_hits),
        },
        "unmapped_compatibles": unmapped_compatibles,
        "non_redistributable_device_firmware_prerequisites": required_firmware_all,
        "remaining_hardware_prerequisites": [
            "Verified owner-authorized bootloader unlock / custom boot path on target PICO 4 unit (no official consumer unlock or rollback documented); Frico does not claim a completed boot.",
            "Confirmed target unit board revision, LPDDR4X memory type, panel revision & DTBO command sequence (pico4,on-command / pico4,off-command), and factory optical/IMU calibration.",
            "Device-owned vendor firmware blobs (a650 GPU, adsp/cdsp/slpi/venus DSPs, QCA6390 Wi-Fi/BT, IMX471 register table, ADSP audio calibration) obtained lawfully from the owner's own unit.",
            "Using already-existing upstream/community GPL-2.0 drivers in a kernel build is allowed under their upstream licenses; any NEW Frico-authored kernel module must be written in Rust against a Kbuild-resolved LLVM=1 CONFIG_RUST=y Linux 7.2+ tree with required subsystem abstractions under a segregated GPL-2.0-compatible subtree.",
        ],
    }
