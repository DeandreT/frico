// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Offline Linux 7.2+ ARM64 Little-Endian Kconfig parser, Rust/module gate validator,
//! and PICO 4 (`A8110` / `SM8250`) board driver coverage analyzer.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::common::FricoError;

/// Maximum accepted `.config` line count.
pub const MAX_CONFIG_LINES: usize = 50_000;

const MIN_TARGET_KERNEL_VERSION: (u32, u32) = (7, 2);
const MAX_SYMBOL_LEN: usize = 128;

const NON_ARM64_ARCH_SYMBOLS: &[&str] = &[
    "CONFIG_X86",
    "CONFIG_X86_64",
    "CONFIG_X86_32",
    "CONFIG_ARM",
    "CONFIG_RISCV",
    "CONFIG_PPC",
    "CONFIG_PPC64",
    "CONFIG_MIPS",
    "CONFIG_S390",
    "CONFIG_LOONGARCH",
];

const ARM64_PAGE_SIZE_SYMBOLS: &[&str] = &[
    "CONFIG_ARM64_4K_PAGES",
    "CONFIG_ARM64_16K_PAGES",
    "CONFIG_ARM64_64K_PAGES",
];

/// Sanitized, static advisory warning or informational note.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckNote {
    pub code: &'static str,
    pub message: &'static str,
}

/// Sanitized classification of a Kconfig symbol's value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigState {
    Builtin,
    Module,
    Disabled,
    Unset,
    Other,
}

impl ConfigState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Builtin => "builtin",
            Self::Module => "module",
            Self::Disabled => "disabled",
            Self::Unset => "unset",
            Self::Other => "other",
        }
    }

    #[must_use]
    pub const fn is_enabled(self) -> bool {
        matches!(self, Self::Builtin | Self::Module)
    }
}

/// Sanitized kernel header architecture classification (never echoes untrusted tokens).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KernelArch {
    Arm64,
    X86_64,
    X86,
    Arm,
    Riscv,
    Other,
    Unknown,
}

impl KernelArch {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Arm64 => "arm64",
            Self::X86_64 => "x86_64",
            Self::X86 => "x86",
            Self::Arm => "arm",
            Self::Riscv => "riscv",
            Self::Other => "other",
            Self::Unknown => "unknown",
        }
    }
}

/// Parsed numeric kernel version extracted from `# Linux/<arch> <ver> Kernel Configuration`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct KernelVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: Option<u32>,
}

impl KernelVersion {
    #[must_use]
    pub const fn meets_min(self, min_major: u32, min_minor: u32) -> bool {
        self.major > min_major || (self.major == min_major && self.minor >= min_minor)
    }
}

/// Sanitized C compiler identity detected in `.config`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolchainKind {
    Clang,
    Gcc,
    Conflicting,
    Unknown,
}

impl ToolchainKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Clang => "clang",
            Self::Gcc => "gcc",
            Self::Conflicting => "conflicting",
            Self::Unknown => "unknown",
        }
    }
}

/// Criticality of a PICO 4 board subsystem in Frico's board catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SubsystemCriticality {
    Required,
    Recommended,
}

/// Driver provenance category for a PICO 4 board subsystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SubsystemDriverOrigin {
    UpstreamMainline,
    BoardOutOfTreeCommunity,
}

/// Kconfig satisfaction status for a single PICO 4 board subsystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SubsystemKconfigStatus {
    Satisfied,
    Partial,
    Missing,
    Conflict,
}

impl SubsystemKconfigStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Satisfied => "satisfied",
            Self::Partial => "partial",
            Self::Missing => "missing",
            Self::Conflict => "conflict",
        }
    }
}

/// Per-subsystem board driver Kconfig coverage entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SubsystemDriverCoverage {
    pub id: &'static str,
    pub criticality: SubsystemCriticality,
    pub driver_origin: SubsystemDriverOrigin,
    pub status: SubsystemKconfigStatus,
    pub builtin: Vec<&'static str>,
    pub module: Vec<&'static str>,
    pub missing: Vec<&'static str>,
    pub conflicts: Vec<&'static str>,
    pub rust_72_status: &'static str,
}

/// Separate PICO 4 (`A8110` / `SM8250`) board driver Kconfig coverage summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DriverCoverageSummary {
    pub all_required_satisfied: bool,
    pub all_required_builtin: bool,
    pub all_recommended_satisfied: bool,
    pub required_subsystems_total: usize,
    pub required_subsystems_satisfied: usize,
    pub recommended_subsystems_total: usize,
    pub recommended_subsystems_satisfied: usize,
    pub required_symbols_builtin: usize,
    pub required_symbols_module: usize,
    pub required_symbols_missing: usize,
    pub conflicting_symbols_enabled: usize,
    pub custom_frico_driver_gap_count: usize,
    pub subsystems: Vec<SubsystemDriverCoverage>,
}

/// Static `.config` validation summary (never emits raw paths or untrusted config strings).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConfigReport {
    pub passed: bool,
    pub bytes: u64,
    pub sha256: String,
    pub symbol_count: usize,
    pub resolved_dotconfig: bool,
    pub header_arch: KernelArch,
    pub kernel_version: Option<KernelVersion>,
    pub toolchain: ToolchainKind,
    pub config_arm64: ConfigState,
    pub config_arm64_4k_pages: ConfigState,
    pub config_cpu_big_endian: ConfigState,
    pub config_cpu_little_endian: ConfigState,
    pub config_have_rust: ConfigState,
    pub config_rust: ConfigState,
    pub config_rustc_version: Option<u64>,
    pub config_bindgen_version: Option<u64>,
    pub config_modules: ConfigState,
    pub config_module_sig: ConfigState,
    pub config_module_sig_all: ConfigState,
    pub config_module_sig_force: ConfigState,
    pub config_rust_fw_loader_abstractions: ConfigState,
    pub config_rust_pwm_abstractions: ConfigState,
    pub duplicate_keys: usize,
    pub conflicting_duplicate_keys: usize,
    pub failed_checks: Vec<&'static str>,
    pub warnings: Vec<CheckNote>,
    pub notes: Vec<CheckNote>,
}

/// Internal cross-check facts extracted from `.config` for optional `.ko` module verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ModuleConfigPolicy {
    pub(crate) config_module_sig: ConfigState,
    pub(crate) config_module_sig_all: ConfigState,
    pub(crate) config_module_sig_force: ConfigState,
    pub(crate) config_smp: ConfigState,
    pub(crate) config_module_unload: ConfigState,
    pub(crate) config_modversions: ConfigState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RawConfigValue {
    NotSet,
    Assigned(String),
}

struct ParsedKconfig {
    entries: BTreeMap<String, RawConfigValue>,
    header_arch: KernelArch,
    header_version: Option<KernelVersion>,
    header_count: usize,
    conflicting_headers: bool,
    unresolved_merge_header: bool,
    duplicate_keys: usize,
    conflicting_duplicate_keys: usize,
}

impl ParsedKconfig {
    fn raw(&self, sym: &str) -> Option<&RawConfigValue> {
        self.entries.get(sym)
    }

    fn state(&self, sym: &str) -> ConfigState {
        match self.raw(sym) {
            None => ConfigState::Unset,
            Some(RawConfigValue::NotSet) => ConfigState::Disabled,
            Some(RawConfigValue::Assigned(v)) => match v.as_str() {
                "y" => ConfigState::Builtin,
                "m" => ConfigState::Module,
                "n" => ConfigState::Disabled,
                _ => ConfigState::Other,
            },
        }
    }

    fn is_builtin(&self, sym: &str) -> bool {
        self.state(sym) == ConfigState::Builtin
    }

    fn is_disabled(&self, sym: &str) -> bool {
        self.state(sym) == ConfigState::Disabled
    }

    fn has_symbol(&self, sym: &str) -> bool {
        self.entries.contains_key(sym)
    }

    /// Parse a non-negative integer Kconfig value (`CONFIG_RUSTC_VERSION`, `CONFIG_BINDGEN_VERSION`).
    /// Returns `None` if unset/disabled, `Some(Ok(n))` if valid integer, `Some(Err(()))` if invalid.
    fn get_u64(&self, sym: &str) -> Option<Result<u64, ()>> {
        match self.raw(sym) {
            None | Some(RawConfigValue::NotSet) => None,
            Some(RawConfigValue::Assigned(raw)) => {
                if let Some(hex_body) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
                    if hex_body.is_empty() {
                        Some(Err(()))
                    } else {
                        Some(u64::from_str_radix(hex_body, 16).map_err(|_| ()))
                    }
                } else if !raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit()) {
                    Some(raw.parse::<u64>().map_err(|_| ()))
                } else {
                    Some(Err(()))
                }
            }
        }
    }

    /// Linux 7.2 records bindgen's version output as a quoted Kconfig string.
    fn bindgen_version_text(&self) -> Option<u64> {
        let RawConfigValue::Assigned(raw) = self.raw("CONFIG_BINDGEN_VERSION_TEXT")? else {
            return None;
        };
        let version = raw.strip_prefix("\"bindgen ")?.strip_suffix('"')?;
        let (major, rest) = version.split_once('.')?;
        let (minor, patch) = rest.split_once('.')?;
        let decimal = |part: &str| {
            part.bytes()
                .all(|byte| byte.is_ascii_digit())
                .then(|| part.parse::<u64>().ok())
                .flatten()
        };
        let (major, minor, patch) = (decimal(major)?, decimal(minor)?, decimal(patch)?);
        if minor > 99 || patch > 99 {
            return None;
        }
        major.checked_mul(10_000)?.checked_add(minor * 100 + patch)
    }
}

struct SubsystemSpec {
    id: &'static str,
    criticality: SubsystemCriticality,
    driver_origin: SubsystemDriverOrigin,
    required_kconfigs: &'static [&'static str],
    conflicting_kconfigs: &'static [&'static str],
    rust_72_status: &'static str,
}

/// PICO 4 (`A8110` / `SM8250`) Linux 7.2 board subsystem Kconfig catalog.
/// Mirrors `board/data/pico4_board_catalog.json` and `board/configs/*.fragment`.
const PICO4_SUBSYSTEMS: &[SubsystemSpec] = &[
    SubsystemSpec {
        id: "soc-core",
        criticality: SubsystemCriticality::Required,
        driver_origin: SubsystemDriverOrigin::UpstreamMainline,
        required_kconfigs: &[
            "CONFIG_ARCH_QCOM",
            "CONFIG_PINCTRL_SM8250",
            "CONFIG_INTERCONNECT_QCOM_SM8250",
            "CONFIG_INTERCONNECT_QCOM_OSM_L3",
            "CONFIG_PHY_QCOM_QMP_UFS",
            "CONFIG_SCSI_UFS_QCOM",
            "CONFIG_QCOM_LLCC",
            "CONFIG_ARM_QCOM_CPUFREQ_HW",
            "CONFIG_NVMEM_QCOM_QFPROM",
            "CONFIG_POWER_RESET_QCOM_PON",
            "CONFIG_REBOOT_MODE",
        ],
        conflicting_kconfigs: &[],
        rust_72_status: "not-needed-mainline",
    },
    SubsystemSpec {
        id: "gpu-adreno650",
        criticality: SubsystemCriticality::Required,
        driver_origin: SubsystemDriverOrigin::UpstreamMainline,
        required_kconfigs: &[
            "CONFIG_DRM_MSM",
            "CONFIG_SM_DISPCC_8250",
            "CONFIG_SM_GPUCC_8250",
            "CONFIG_REGULATOR_QCOM_REFGEN",
        ],
        conflicting_kconfigs: &[],
        rust_72_status: "not-needed-mainline",
    },
    SubsystemSpec {
        id: "display-panel",
        criticality: SubsystemCriticality::Required,
        driver_origin: SubsystemDriverOrigin::BoardOutOfTreeCommunity,
        required_kconfigs: &["CONFIG_DRM_PANEL_PICO4_LS026B3SA"],
        conflicting_kconfigs: &[],
        rust_72_status: "blocked-missing-abstractions",
    },
    SubsystemSpec {
        id: "dsp-remoteproc-imu",
        criticality: SubsystemCriticality::Required,
        driver_origin: SubsystemDriverOrigin::UpstreamMainline,
        required_kconfigs: &[
            "CONFIG_QCOM_Q6V5_PAS",
            "CONFIG_QCOM_FASTRPC",
            "CONFIG_QRTR_SMD",
        ],
        conflicting_kconfigs: &[],
        rust_72_status: "not-needed-userspace-over-syscall",
    },
    SubsystemSpec {
        id: "tracking-cameras-ov7251",
        criticality: SubsystemCriticality::Required,
        driver_origin: SubsystemDriverOrigin::BoardOutOfTreeCommunity,
        required_kconfigs: &[
            "CONFIG_SM_CAMCC_8250",
            "CONFIG_VIDEO_QCOM_CAMSS",
            "CONFIG_VIDEO_PICO4_OV7251",
        ],
        conflicting_kconfigs: &[],
        rust_72_status: "blocked-missing-abstractions",
    },
    SubsystemSpec {
        id: "passthrough-camera-imx471",
        criticality: SubsystemCriticality::Recommended,
        driver_origin: SubsystemDriverOrigin::BoardOutOfTreeCommunity,
        required_kconfigs: &[
            "CONFIG_SM_CAMCC_8250",
            "CONFIG_VIDEO_QCOM_CAMSS",
            "CONFIG_VIDEO_PICO4_IMX471",
        ],
        conflicting_kconfigs: &[],
        rust_72_status: "blocked-missing-abstractions",
    },
    SubsystemSpec {
        id: "controllers-nrf52832-station",
        criticality: SubsystemCriticality::Required,
        driver_origin: SubsystemDriverOrigin::UpstreamMainline,
        required_kconfigs: &["CONFIG_SPI_SPIDEV", "CONFIG_REGULATOR_USERSPACE_CONSUMER"],
        conflicting_kconfigs: &[],
        rust_72_status: "not-needed-userspace-over-syscall",
    },
    SubsystemSpec {
        id: "mcu-gd32-ipd-fan-backlight",
        criticality: SubsystemCriticality::Required,
        driver_origin: SubsystemDriverOrigin::UpstreamMainline,
        required_kconfigs: &["CONFIG_SERIAL_QCOM_GENI"],
        conflicting_kconfigs: &[],
        rust_72_status: "not-needed-userspace-over-syscall",
    },
    SubsystemSpec {
        id: "wifi-bt-qca6390",
        criticality: SubsystemCriticality::Required,
        driver_origin: SubsystemDriverOrigin::UpstreamMainline,
        required_kconfigs: &[
            "CONFIG_ATH11K",
            "CONFIG_ATH11K_PCI",
            "CONFIG_PCI_PWRCTRL_PWRSEQ",
            "CONFIG_BT_HCIUART_QCA",
        ],
        conflicting_kconfigs: &[],
        rust_72_status: "not-needed-mainline",
    },
    SubsystemSpec {
        id: "audio-sm8250-wcd9380-wsa8810",
        criticality: SubsystemCriticality::Required,
        driver_origin: SubsystemDriverOrigin::UpstreamMainline,
        required_kconfigs: &[
            "CONFIG_SND_SOC_SM8250",
            "CONFIG_SND_SOC_WSA881X",
            "CONFIG_SND_SOC_WCD938X_SDW",
            "CONFIG_PINCTRL_SM8250_LPASS_LPI",
        ],
        conflicting_kconfigs: &[],
        rust_72_status: "not-needed-mainline",
    },
    SubsystemSpec {
        id: "audio-q6-calibration",
        criticality: SubsystemCriticality::Recommended,
        driver_origin: SubsystemDriverOrigin::BoardOutOfTreeCommunity,
        required_kconfigs: &["CONFIG_SND_SOC_QDSP6_ROUTING"],
        conflicting_kconfigs: &[],
        rust_72_status: "blocked-missing-abstractions",
    },
    SubsystemSpec {
        id: "battery-pm8150b",
        criticality: SubsystemCriticality::Required,
        driver_origin: SubsystemDriverOrigin::BoardOutOfTreeCommunity,
        required_kconfigs: &["CONFIG_BATTERY_PICO4_PM8150B"],
        conflicting_kconfigs: &[],
        rust_72_status: "blocked-missing-abstractions",
    },
    SubsystemSpec {
        id: "video-codec-venus",
        criticality: SubsystemCriticality::Recommended,
        driver_origin: SubsystemDriverOrigin::UpstreamMainline,
        required_kconfigs: &[
            "CONFIG_SM_VIDEOCC_8250",
            "CONFIG_V4L_MEM2MEM_DRIVERS",
            "CONFIG_VIDEO_QCOM_VENUS",
        ],
        conflicting_kconfigs: &["CONFIG_VIDEO_QCOM_IRIS"],
        rust_72_status: "not-needed-mainline",
    },
    SubsystemSpec {
        id: "usbc-pd-dp-gadget",
        criticality: SubsystemCriticality::Required,
        driver_origin: SubsystemDriverOrigin::UpstreamMainline,
        required_kconfigs: &[
            "CONFIG_USB_DWC3_QCOM",
            "CONFIG_PHY_QCOM_USB_SNPS_FEMTO_V2",
            "CONFIG_PHY_QCOM_QMP_COMBO",
            "CONFIG_TYPEC_MUX_FSA4480",
            "CONFIG_USB_CONFIGFS_NCM",
            "CONFIG_USB_CONFIGFS_ACM",
        ],
        conflicting_kconfigs: &[],
        rust_72_status: "not-needed-mainline",
    },
    SubsystemSpec {
        id: "diagnostics-pstore-watchdog",
        criticality: SubsystemCriticality::Recommended,
        driver_origin: SubsystemDriverOrigin::UpstreamMainline,
        required_kconfigs: &[
            "CONFIG_PSTORE",
            "CONFIG_PSTORE_RAM",
            "CONFIG_PSTORE_CONSOLE",
            "CONFIG_PSTORE_PMSG",
            "CONFIG_WATCHDOG_PRETIMEOUT_GOV",
            "CONFIG_WATCHDOG_PRETIMEOUT_GOV_PANIC",
            "CONFIG_WATCHDOG_PRETIMEOUT_DEFAULT_GOV_PANIC",
        ],
        conflicting_kconfigs: &[],
        rust_72_status: "not-needed-mainline",
    },
];

pub(crate) fn evaluate_kconfig_bytes(
    raw: &[u8],
    sha256: String,
) -> Result<(ConfigReport, DriverCoverageSummary, ModuleConfigPolicy), FricoError> {
    let parsed = parse_kconfig_bytes(raw)?;

    let mut failed_checks: Vec<&'static str> = Vec::new();
    let mut warnings: Vec<CheckNote> = Vec::new();
    let mut notes: Vec<CheckNote> = Vec::new();

    // 1. Structural integrity & resolved .config evidence (reject fragments & conflicting keys)
    if parsed.conflicting_headers {
        failed_checks.push("conflicting_config_headers");
    }
    if parsed.unresolved_merge_header {
        failed_checks.push("unresolved_textual_merge_config");
    }
    if parsed.conflicting_duplicate_keys > 0 {
        failed_checks.push("conflicting_duplicate_kconfig_keys");
    } else if parsed.duplicate_keys > 0 {
        warnings.push(CheckNote {
            code: "duplicate_identical_kconfig_keys",
            message: "One or more Kconfig symbols appeared multiple times with identical values.",
        });
    }

    let has_toolchain_meta = [
        "CONFIG_CC_VERSION_TEXT",
        "CONFIG_CC_IS_GCC",
        "CONFIG_CC_IS_CLANG",
        "CONFIG_GCC_VERSION",
        "CONFIG_CLANG_VERSION",
    ]
    .iter()
    .any(|sym| parsed.has_symbol(sym));

    let has_core_arch_meta = parsed.has_symbol("CONFIG_ARM64")
        || parsed.header_arch != KernelArch::Unknown
        || parsed.has_symbol("CONFIG_64BIT");

    let resolved_dotconfig = !parsed.unresolved_merge_header
        && !parsed.conflicting_headers
        && parsed.header_arch != KernelArch::Unknown
        && parsed.header_version.is_some()
        && has_toolchain_meta
        && has_core_arch_meta;

    if !resolved_dotconfig {
        failed_checks.push("not_resolved_dotconfig");
    }

    // 2. Kernel version gate: require Linux 7.2+ for Frico Steam Frame / PICO 4 baseline.
    match parsed.header_version {
        Some(ver) => {
            if !ver.meets_min(MIN_TARGET_KERNEL_VERSION.0, MIN_TARGET_KERNEL_VERSION.1) {
                failed_checks.push("kernel_version_below_7_2");
            }
        }
        None => {
            failed_checks.push("kernel_version_missing");
        }
    }

    // 3. Target architecture (ARM64) & conflicting architecture checks.
    let config_arm64 = parsed.state("CONFIG_ARM64");
    let has_conflicting_arch_sym = NON_ARM64_ARCH_SYMBOLS
        .iter()
        .any(|sym| parsed.is_builtin(sym));

    if has_conflicting_arch_sym {
        failed_checks.push("conflicting_architecture_keys");
    }
    if parsed.header_arch != KernelArch::Arm64 || config_arm64 != ConfigState::Builtin {
        failed_checks.push("target_arch_not_arm64");
    }
    if parsed.is_disabled("CONFIG_64BIT") {
        failed_checks.push("config_64bit_disabled");
    }

    let config_arm64_4k_pages = parsed.state("CONFIG_ARM64_4K_PAGES");
    let config_arm64_16k_pages = parsed.state("CONFIG_ARM64_16K_PAGES");
    let config_arm64_64k_pages = parsed.state("CONFIG_ARM64_64K_PAGES");
    let enabled_page_sizes = ARM64_PAGE_SIZE_SYMBOLS
        .iter()
        .filter(|sym| parsed.is_builtin(sym))
        .count();
    if enabled_page_sizes > 1 {
        failed_checks.push("conflicting_arm64_page_size_keys");
    }
    if config_arm64_16k_pages == ConfigState::Builtin
        || config_arm64_64k_pages == ConfigState::Builtin
    {
        failed_checks.push("unsupported_arm64_page_size_not_4k");
    }
    if config_arm64_4k_pages != ConfigState::Builtin {
        failed_checks.push("config_arm64_4k_pages_not_enabled");
    }

    // 4. Endianness gate: Linux 7.2 Rust supports arm64 Little Endian only.
    let config_cpu_big_endian = parsed.state("CONFIG_CPU_BIG_ENDIAN");
    let config_cpu_little_endian = parsed.state("CONFIG_CPU_LITTLE_ENDIAN");
    if config_cpu_big_endian == ConfigState::Builtin
        && config_cpu_little_endian == ConfigState::Builtin
    {
        failed_checks.push("conflicting_endianness_keys");
    }
    if config_cpu_big_endian == ConfigState::Builtin {
        failed_checks.push("big_endian_unsupported_for_rust");
    } else if config_cpu_big_endian != ConfigState::Disabled
        && config_cpu_little_endian != ConfigState::Builtin
    {
        failed_checks.push("little_endian_unverified");
    }

    // 5. Toolchain identity (Clang/LLVM=1 supported; GCC experimental warning; both = conflict).
    let cc_is_clang = parsed.is_builtin("CONFIG_CC_IS_CLANG");
    let cc_is_gcc = parsed.is_builtin("CONFIG_CC_IS_GCC");
    let toolchain = match (cc_is_clang, cc_is_gcc) {
        (true, true) => {
            failed_checks.push("conflicting_compiler_keys");
            ToolchainKind::Conflicting
        }
        (true, false) => ToolchainKind::Clang,
        (false, true) => {
            warnings.push(CheckNote {
                code: "gcc_rust_experimental",
                message: "CONFIG_CC_IS_GCC=y detected; Linux 7.2 Rust kernel builds recommend LLVM=1 (Clang/LLVM).",
            });
            ToolchainKind::Gcc
        }
        (false, false) => {
            failed_checks.push("compiler_toolchain_unverified");
            ToolchainKind::Unknown
        }
    };

    // 6. Rust capability & loadable module gates (aligned with Linux 7.2 init/Kconfig & board/audit.py).
    let config_have_rust = parsed.state("CONFIG_HAVE_RUST");
    if config_have_rust != ConfigState::Builtin {
        failed_checks.push("config_have_rust_missing_or_disabled");
    }
    if parsed.is_disabled("CONFIG_RUSTC_SUPPORTS_ARM64") {
        failed_checks.push("config_rustc_supports_arm64_disabled");
    }
    if parsed.is_disabled("CONFIG_RUST_IS_AVAILABLE") {
        failed_checks.push("config_rust_is_available_disabled");
    }

    let config_rust = parsed.state("CONFIG_RUST");
    if config_rust != ConfigState::Builtin {
        failed_checks.push("config_rust_not_enabled");
    }

    let config_rustc_version = match parsed.get_u64("CONFIG_RUSTC_VERSION") {
        Some(Ok(0)) => {
            failed_checks.push("config_rustc_version_zero_or_unavailable");
            Some(0)
        }
        Some(Ok(ver)) => Some(ver),
        Some(Err(())) => {
            failed_checks.push("config_rustc_version_invalid");
            None
        }
        None => {
            failed_checks.push("config_rustc_version_missing");
            None
        }
    };

    let config_bindgen_version = match parsed
        .get_u64("CONFIG_BINDGEN_VERSION")
        .or_else(|| parsed.bindgen_version_text().map(Ok))
    {
        Some(Ok(0)) => {
            failed_checks.push("config_bindgen_version_zero_or_unavailable");
            Some(0)
        }
        Some(Ok(ver)) => Some(ver),
        Some(Err(())) => {
            failed_checks.push("config_bindgen_version_invalid");
            None
        }
        None => None,
    };

    let config_modules = parsed.state("CONFIG_MODULES");
    if config_modules != ConfigState::Builtin {
        failed_checks.push("config_modules_not_enabled");
    }

    // 7. Linux 7.2 init/Kconfig `config RUST` dependency gates (evaluated only when parent option is active).
    if parsed.is_builtin("CONFIG_MODVERSIONS") && !parsed.is_builtin("CONFIG_GENDWARFKSYMS") {
        failed_checks.push("rust_gate_modversions_requires_gendwarfksyms");
    }
    if parsed.is_builtin("CONFIG_DEBUG_INFO_BTF") {
        if parsed.is_builtin("CONFIG_LTO_CLANG_THIN")
            || parsed.is_builtin("CONFIG_LTO_CLANG_FULL")
            || parsed.is_builtin("CONFIG_LTO")
        {
            failed_checks.push("rust_gate_btf_incompatible_with_lto");
        }
        if !parsed.is_builtin("CONFIG_PAHOLE_HAS_LANG_EXCLUDE") {
            failed_checks.push("rust_gate_btf_requires_pahole_lang_exclude");
        }
    }
    if parsed.is_builtin("CONFIG_RANDSTRUCT") || parsed.is_builtin("CONFIG_GCC_PLUGIN_RANDSTRUCT") {
        failed_checks.push("rust_gate_randstruct_incompatible");
    }
    if parsed.is_builtin("CONFIG_KASAN") && !cc_is_clang {
        failed_checks.push("rust_gate_kasan_requires_clang");
    }
    if parsed.is_builtin("CONFIG_CFI")
        && !parsed.is_builtin("CONFIG_HAVE_CFI_ICALL_NORMALIZE_INTEGERS_RUSTC")
    {
        failed_checks.push("rust_gate_cfi_requires_rustc_normalize");
    }

    // 8. Module signing policy notes (security-preserving; never recommends disabling signing).
    let config_module_sig = parsed.state("CONFIG_MODULE_SIG");
    let config_module_sig_all = parsed.state("CONFIG_MODULE_SIG_ALL");
    let config_module_sig_force = parsed.state("CONFIG_MODULE_SIG_FORCE");
    if config_module_sig_force == ConfigState::Builtin {
        notes.push(CheckNote {
            code: "module_sig_force_enabled",
            message: "CONFIG_MODULE_SIG_FORCE=y enforces kernel keyring signature verification on loadable modules; do not weaken signature enforcement.",
        });
    } else if config_module_sig_all == ConfigState::Builtin {
        notes.push(CheckNote {
            code: "module_sig_all_enabled",
            message: "CONFIG_MODULE_SIG_ALL=y signs in-tree modules during Kbuild while preserving kernel signing configuration.",
        });
    }

    // 9. Separate PICO 4 board driver coverage evaluation.
    let driver_coverage = evaluate_driver_coverage(&parsed);
    if !driver_coverage.all_required_satisfied {
        failed_checks.push("missing_required_board_drivers");
    }
    if driver_coverage.conflicting_symbols_enabled > 0 {
        failed_checks.push("conflicting_board_drivers");
    }
    if !driver_coverage.all_recommended_satisfied {
        warnings.push(CheckNote {
            code: "recommended_board_drivers_incomplete",
            message: "One or more recommended PICO 4 board subsystems (passthrough camera, Q6 audio calibration, Venus codec, or pstore/watchdog) have disabled or missing Kconfig symbols.",
        });
    }

    let config_report = ConfigReport {
        passed: failed_checks.is_empty(),
        bytes: raw.len() as u64,
        sha256,
        symbol_count: parsed.entries.len(),
        resolved_dotconfig,
        header_arch: parsed.header_arch,
        kernel_version: parsed.header_version,
        toolchain,
        config_arm64,
        config_arm64_4k_pages,
        config_cpu_big_endian,
        config_cpu_little_endian,
        config_have_rust,
        config_rust,
        config_rustc_version,
        config_bindgen_version,
        config_modules,
        config_module_sig,
        config_module_sig_all,
        config_module_sig_force,
        config_rust_fw_loader_abstractions: parsed.state("CONFIG_RUST_FW_LOADER_ABSTRACTIONS"),
        config_rust_pwm_abstractions: parsed.state("CONFIG_RUST_PWM_ABSTRACTIONS"),
        duplicate_keys: parsed.duplicate_keys,
        conflicting_duplicate_keys: parsed.conflicting_duplicate_keys,
        failed_checks,
        warnings,
        notes,
    };

    let module_policy = ModuleConfigPolicy {
        config_module_sig,
        config_module_sig_all,
        config_module_sig_force,
        config_smp: parsed.state("CONFIG_SMP"),
        config_module_unload: parsed.state("CONFIG_MODULE_UNLOAD"),
        config_modversions: parsed.state("CONFIG_MODVERSIONS"),
    };

    Ok((config_report, driver_coverage, module_policy))
}

fn evaluate_driver_coverage(parsed: &ParsedKconfig) -> DriverCoverageSummary {
    let mut subsystems = Vec::with_capacity(PICO4_SUBSYSTEMS.len());
    let mut required_subsystems_total = 0usize;
    let mut required_subsystems_satisfied = 0usize;
    let mut recommended_subsystems_total = 0usize;
    let mut recommended_subsystems_satisfied = 0usize;

    let mut unique_req_builtin: BTreeSet<&'static str> = BTreeSet::new();
    let mut unique_req_module: BTreeSet<&'static str> = BTreeSet::new();
    let mut unique_req_missing: BTreeSet<&'static str> = BTreeSet::new();
    let mut unique_conflicts: BTreeSet<&'static str> = BTreeSet::new();

    for spec in PICO4_SUBSYSTEMS {
        let mut builtin = Vec::new();
        let mut module = Vec::new();
        let mut missing = Vec::new();
        let mut conflicts = Vec::new();

        for &sym in spec.required_kconfigs {
            match parsed.state(sym) {
                ConfigState::Builtin => {
                    builtin.push(sym);
                    if spec.criticality == SubsystemCriticality::Required {
                        unique_req_builtin.insert(sym);
                    }
                }
                ConfigState::Module => {
                    module.push(sym);
                    if spec.criticality == SubsystemCriticality::Required {
                        unique_req_module.insert(sym);
                    }
                }
                ConfigState::Disabled | ConfigState::Unset | ConfigState::Other => {
                    missing.push(sym);
                    if spec.criticality == SubsystemCriticality::Required {
                        unique_req_missing.insert(sym);
                    }
                }
            }
        }

        for &sym in spec.conflicting_kconfigs {
            if parsed.state(sym).is_enabled() {
                conflicts.push(sym);
                unique_conflicts.insert(sym);
            }
        }

        let status = if !conflicts.is_empty() {
            SubsystemKconfigStatus::Conflict
        } else if missing.is_empty() {
            SubsystemKconfigStatus::Satisfied
        } else if !builtin.is_empty() || !module.is_empty() {
            SubsystemKconfigStatus::Partial
        } else {
            SubsystemKconfigStatus::Missing
        };

        match spec.criticality {
            SubsystemCriticality::Required => {
                required_subsystems_total += 1;
                if status == SubsystemKconfigStatus::Satisfied {
                    required_subsystems_satisfied += 1;
                }
            }
            SubsystemCriticality::Recommended => {
                recommended_subsystems_total += 1;
                if status == SubsystemKconfigStatus::Satisfied {
                    recommended_subsystems_satisfied += 1;
                }
            }
        }

        subsystems.push(SubsystemDriverCoverage {
            id: spec.id,
            criticality: spec.criticality,
            driver_origin: spec.driver_origin,
            status,
            builtin,
            module,
            missing,
            conflicts,
            rust_72_status: spec.rust_72_status,
        });
    }

    let all_required_satisfied = required_subsystems_satisfied == required_subsystems_total;
    let all_required_builtin = all_required_satisfied && unique_req_module.is_empty();
    let all_recommended_satisfied =
        recommended_subsystems_satisfied == recommended_subsystems_total;

    DriverCoverageSummary {
        all_required_satisfied,
        all_required_builtin,
        all_recommended_satisfied,
        required_subsystems_total,
        required_subsystems_satisfied,
        recommended_subsystems_total,
        recommended_subsystems_satisfied,
        required_symbols_builtin: unique_req_builtin.len(),
        required_symbols_module: unique_req_module.len(),
        required_symbols_missing: unique_req_missing.len(),
        conflicting_symbols_enabled: unique_conflicts.len(),
        custom_frico_driver_gap_count: 0,
        subsystems,
    }
}

fn parse_kconfig_bytes(raw: &[u8]) -> Result<ParsedKconfig, FricoError> {
    if raw.is_empty() {
        return Err(FricoError::new(
            "kernel_empty_config",
            "Kernel configuration file is empty.",
        ));
    }
    if raw.contains(&0) {
        return Err(FricoError::new(
            "kernel_malformed_config",
            "Kernel configuration file contains NUL bytes.",
        ));
    }
    let text = std::str::from_utf8(raw).map_err(|_| {
        FricoError::new(
            "kernel_invalid_utf8",
            "Kernel configuration file is not valid UTF-8.",
        )
    })?;

    let mut parsed = ParsedKconfig {
        entries: BTreeMap::new(),
        header_arch: KernelArch::Unknown,
        header_version: None,
        header_count: 0,
        conflicting_headers: false,
        unresolved_merge_header: false,
        duplicate_keys: 0,
        conflicting_duplicate_keys: 0,
    };

    for (idx, raw_line) in text.lines().enumerate() {
        if idx >= MAX_CONFIG_LINES {
            return Err(FricoError::new(
                "kernel_config_too_many_lines",
                "Kernel configuration file exceeds maximum supported line limit.",
            ));
        }
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(comment_body) = line.strip_prefix('#') {
            let trimmed = comment_body.trim();
            if let Some((arch, version, is_unresolved_merge)) = parse_kernel_header(trimmed) {
                parsed.header_count += 1;
                if is_unresolved_merge {
                    parsed.unresolved_merge_header = true;
                }
                if parsed.header_count == 1 {
                    parsed.header_arch = arch;
                    parsed.header_version = Some(version);
                } else if parsed.header_arch != arch || parsed.header_version != Some(version) {
                    parsed.conflicting_headers = true;
                }
                continue;
            }
            if let Some(sym) = parse_not_set_comment(trimmed) {
                insert_kconfig_entry(&mut parsed, sym, RawConfigValue::NotSet);
            }
            continue;
        }

        let (sym, val) = parse_assignment_line(line)?;
        insert_kconfig_entry(&mut parsed, sym, RawConfigValue::Assigned(val.to_owned()));
    }

    if parsed.entries.is_empty() {
        return Err(FricoError::new(
            "kernel_malformed_config",
            "Kernel configuration file contains no Kconfig symbol entries.",
        ));
    }

    Ok(parsed)
}

fn insert_kconfig_entry(parsed: &mut ParsedKconfig, sym: &str, value: RawConfigValue) {
    if let Some(existing) = parsed.entries.get(sym) {
        parsed.duplicate_keys += 1;
        if existing != &value {
            parsed.conflicting_duplicate_keys += 1;
        }
        return;
    }
    parsed.entries.insert(sym.to_owned(), value);
}

fn is_valid_kconfig_symbol(sym: &str) -> bool {
    let Some(rest) = sym.strip_prefix("CONFIG_") else {
        return false;
    };
    !rest.is_empty()
        && sym.len() <= MAX_SYMBOL_LEN
        && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn parse_not_set_comment(trimmed_comment: &str) -> Option<&str> {
    let sym = trimmed_comment.strip_suffix(" is not set")?.trim_end();
    if is_valid_kconfig_symbol(sym) {
        Some(sym)
    } else {
        None
    }
}

fn parse_assignment_line(line: &str) -> Result<(&str, &str), FricoError> {
    let Some((sym, rhs)) = line.split_once('=') else {
        return Err(FricoError::new(
            "kernel_malformed_config",
            "Kernel configuration contains a non-comment line without a valid CONFIG_* assignment.",
        ));
    };
    if !is_valid_kconfig_symbol(sym) {
        return Err(FricoError::new(
            "kernel_malformed_config",
            "Kernel configuration contains an invalid Kconfig symbol name.",
        ));
    }
    let val = rhs.trim();
    if val.is_empty() {
        return Err(FricoError::new(
            "kernel_malformed_config",
            "Kernel configuration contains an empty Kconfig assignment value.",
        ));
    }
    if val.starts_with('"') && (val.len() < 2 || !val.ends_with('"')) {
        return Err(FricoError::new(
            "kernel_malformed_config",
            "Kernel configuration contains an unterminated quoted string value.",
        ));
    }
    Ok((sym, val))
}

fn parse_kernel_header(trimmed_comment: &str) -> Option<(KernelArch, KernelVersion, bool)> {
    let rest = trimmed_comment.strip_prefix("Linux/")?;
    let mut parts = rest.split_whitespace();
    let raw_arch = parts.next()?;
    let raw_ver = parts.next()?;
    let kw1 = parts.next()?;
    let kw2 = parts.next()?;
    if kw1 != "Kernel" || kw2 != "Configuration" {
        return None;
    }

    let trailing: Vec<&str> = parts.collect();
    let is_unresolved_merge = if trailing.is_empty() {
        false
    } else if trailing.join(" ").contains("unresolved") {
        true
    } else {
        return None;
    };

    let version = parse_kernel_version_prefix(raw_ver)?;
    let arch = classify_arch(raw_arch);
    Some((arch, version, is_unresolved_merge))
}

fn classify_arch(raw: &str) -> KernelArch {
    match raw {
        "arm64" => KernelArch::Arm64,
        "x86_64" => KernelArch::X86_64,
        "x86" | "i386" => KernelArch::X86,
        "arm" => KernelArch::Arm,
        "riscv" | "riscv64" => KernelArch::Riscv,
        _ => KernelArch::Other,
    }
}

fn parse_kernel_version_prefix(raw: &str) -> Option<KernelVersion> {
    let mut segments = raw.split('.');
    let major_str = segments.next()?;
    let minor_raw = segments.next()?;

    if major_str.is_empty() || !major_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let major = major_str.parse::<u32>().ok()?;

    let minor_digits: String = minor_raw
        .bytes()
        .take_while(u8::is_ascii_digit)
        .map(char::from)
        .collect();
    if minor_digits.is_empty() {
        return None;
    }
    let minor = minor_digits.parse::<u32>().ok()?;

    // If minor had a trailing non-digit suffix (e.g. "7.2-rc1"), there is no patch component.
    let patch = if minor_digits.len() == minor_raw.len() {
        segments.next().and_then(|patch_raw| {
            let patch_digits: String = patch_raw
                .bytes()
                .take_while(u8::is_ascii_digit)
                .map(char::from)
                .collect();
            if patch_digits.is_empty() {
                None
            } else {
                patch_digits.parse::<u32>().ok()
            }
        })
    } else {
        None
    };

    Some(KernelVersion {
        major,
        minor,
        patch,
    })
}
