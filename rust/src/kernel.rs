// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Offline ARM64 Linux 7.2+ Rust kernel configuration and optional `.ko` module metadata checker.
//!
//! Performs bounded, strictly read-only static metadata inspection without invoking shells,
//! Kbuild, compilers, crypto verifiers, or kernel module loaders. Never emits raw paths or
//! untrusted file strings, never authenticates module signatures, never authorizes module
//! loading, and never claims Rust source authorship from ELF/modinfo metadata alone.

mod kconfig;
mod module_elf;

use std::ffi::OsStr;
use std::fmt::Write as _;
use std::os::fd::AsFd;
use std::path::{Component, Path, PathBuf};

use clap::Args;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::common::{self, FricoError, TextRender};

pub use self::kconfig::{
    CheckNote, ConfigReport, ConfigState, DriverCoverageSummary, KernelArch, KernelVersion,
    MAX_CONFIG_LINES, SubsystemCriticality, SubsystemDriverCoverage, SubsystemDriverOrigin,
    SubsystemKconfigStatus, ToolchainKind,
};
pub use self::module_elf::{
    ElfClass, ElfEndianness, ElfKind, ElfMachine, LicenseStatus, MAX_MODINFO_BYTES,
    MAX_MODINFO_ENTRIES, ModinfoFieldStatus, ModuleLicenseClass, ModuleReport,
    ModuleSignatureStatus, SignatureTrustState, VermagicStatus,
};

/// Schema identifier for serialized `frico-rs kernel check` reports.
pub const KERNEL_CHECK_SCHEMA_VERSION: &str = "frico.kernel_check.v1";

/// Explicit static scope marker emitted in every report.
pub const KERNEL_CHECK_SCOPE: &str = "offline_static_kconfig_and_elf_modinfo_metadata_only";

/// Maximum accepted resolved `.config` byte size (8 MiB).
pub const MAX_CONFIG_BYTES: u64 = 8 * 1024 * 1024;

/// Maximum accepted uncompressed `.ko` ELF byte size (32 MiB).
pub const MAX_MODULE_BYTES: u64 = 32 * 1024 * 1024;

const STATIC_LIMITATIONS: &[&str] = &[
    "Offline static metadata check only; does not run Kbuild, rustc/bindgen, or kernel module loaders.",
    "Does not perform cryptographic module signature verification or authorize module loading.",
    "ELF and .modinfo metadata cannot prove that a module was authored in Rust or verify source provenance.",
    "Existing upstream mainline and community PICO 4 GPL-2.0 drivers cover all cataloged board subsystems; no new Frico board module is authored here.",
];

/// CLI arguments for `frico-rs kernel check --config <RESOLVED_.CONFIG> [--module <KO> --release <KERNEL_RELEASE>]`.
#[derive(Debug, Clone, Args)]
pub struct CheckArgs {
    /// Path to a Kbuild-resolved Linux 7.2+ ARM64 .config file.
    #[arg(long)]
    pub config: PathBuf,
    /// Optional path to an uncompressed AArch64 LE relocatable kernel module (.ko).
    #[arg(long, requires = "release")]
    pub module: Option<PathBuf>,
    /// Target kernel release prefix expected as the exact first token of .modinfo vermagic.
    #[arg(long, requires = "module")]
    pub release: Option<String>,
}

/// Structured offline Linux 7.2+ ARM64 Rust kernel configuration and optional module metadata report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KernelReport {
    pub schema_version: &'static str,
    pub passed: bool,
    pub scope: &'static str,
    pub module_loading_authorized: bool,
    pub signature_authenticated: bool,
    pub rust_authorship_proven: bool,
    pub config: ConfigReport,
    pub driver_coverage: DriverCoverageSummary,
    pub module: Option<ModuleReport>,
    pub failed_checks: Vec<&'static str>,
    pub warnings: Vec<CheckNote>,
    pub notes: Vec<CheckNote>,
    pub limitations: Vec<&'static str>,
}

impl TextRender for KernelReport {
    fn render_text(&self) -> String {
        let status = if self.passed { "PASS" } else { "FAIL" };
        let mut out = String::new();
        let _ = writeln!(
            out,
            "kernel check: {status} (scope={}, module_loading_authorized={}, signature_authenticated={}, rust_authorship_proven={})",
            self.scope,
            self.module_loading_authorized,
            self.signature_authenticated,
            self.rust_authorship_proven
        );

        let ver_str = match self.config.kernel_version {
            Some(KernelVersion {
                major,
                minor,
                patch: Some(patch),
            }) => format!("{major}.{minor}.{patch}"),
            Some(KernelVersion {
                major,
                minor,
                patch: None,
            }) => format!("{major}.{minor}"),
            None => "unknown".to_owned(),
        };
        let rustc_str = match self.config.config_rustc_version {
            Some(v) => format!("{v}"),
            None => "unset".to_owned(),
        };
        let _ = writeln!(
            out,
            "  config: passed={} resolved={} arch={} version={} toolchain={} rust={} have_rust={} rustc_version={} modules={} symbols={} bytes={} sha256={}",
            self.config.passed,
            self.config.resolved_dotconfig,
            self.config.header_arch.as_str(),
            ver_str,
            self.config.toolchain.as_str(),
            self.config.config_rust.as_str(),
            self.config.config_have_rust.as_str(),
            rustc_str,
            self.config.config_modules.as_str(),
            self.config.symbol_count,
            self.config.bytes,
            self.config.sha256
        );

        let dc = &self.driver_coverage;
        let _ = writeln!(
            out,
            "  drivers: required={}/{} (builtin_all={}, symbols builtin={} module={} missing={} conflicts={}) recommended={}/{} custom_gap={}",
            dc.required_subsystems_satisfied,
            dc.required_subsystems_total,
            dc.all_required_builtin,
            dc.required_symbols_builtin,
            dc.required_symbols_module,
            dc.required_symbols_missing,
            dc.conflicting_symbols_enabled,
            dc.recommended_subsystems_satisfied,
            dc.recommended_subsystems_total,
            dc.custom_frico_driver_gap_count
        );

        if let Some(m) = &self.module {
            let _ = writeln!(
                out,
                "  module: passed={} elf={}/{}/{}/{} modinfo_present={} entries={} name={} vermagic={} license={} sig_marker={} sig_trust={} sig_auth={} rust_proven={} bytes={} sha256={}",
                m.passed,
                m.elf_class.as_str(),
                m.elf_endianness.as_str(),
                m.elf_type.as_str(),
                m.elf_machine.as_str(),
                m.modinfo_present,
                m.modinfo_entry_count,
                m.module_name_status.as_str(),
                m.vermagic_status.as_str(),
                m.license_status.as_str(),
                m.signature.appended_signature_marker_present,
                m.signature.trust_state.as_str(),
                m.signature.signature_authenticated,
                m.rust_authorship_proven,
                m.bytes,
                m.sha256
            );
        }

        if !self.failed_checks.is_empty() {
            let _ = writeln!(out, "  failed_checks: {}", self.failed_checks.join(", "));
        }
        for warn in &self.warnings {
            let _ = writeln!(out, "  warning [{}]: {}", warn.code, warn.message);
        }
        for note in &self.notes {
            let _ = writeln!(out, "  note [{}]: {}", note.code, note.message);
        }
        let _ = write!(
            out,
            "  limitations: offline metadata only; no cryptographic signature verification, module loading authorization, or Rust authorship proof"
        );
        out
    }

    fn exit_code(&self) -> u8 {
        if self.passed { 0 } else { 2 }
    }
}

/// Evaluate a resolved Linux 7.2+ ARM64 `.config` and optional uncompressed `.ko` ELF module offline.
pub fn check(args: &CheckArgs) -> Result<KernelReport, FricoError> {
    if args.module.is_some() != args.release.is_some() {
        return Err(FricoError::new(
            "kernel_invalid_args",
            "Options --module and --release must be supplied together.",
        ));
    }
    if let Some(release) = args.release.as_deref() {
        module_elf::validate_release_arg(release)?;
    }

    let config_bytes = read_standalone_regular_ro(
        &args.config,
        MAX_CONFIG_BYTES,
        "kernel_invalid_config_path",
        "kernel_config_too_large",
    )?;
    let config_sha256 = hex::encode(Sha256::digest(&config_bytes));
    let (config_report, driver_coverage, module_policy) =
        kconfig::evaluate_kconfig_bytes(&config_bytes, config_sha256)?;

    let module_report = match (args.module.as_deref(), args.release.as_deref()) {
        (Some(mod_path), Some(release)) => {
            let mod_bytes = read_standalone_regular_ro(
                mod_path,
                MAX_MODULE_BYTES,
                "kernel_invalid_module_path",
                "kernel_module_too_large",
            )?;
            let mod_sha256 = hex::encode(Sha256::digest(&mod_bytes));
            Some(module_elf::inspect_module_bytes(
                &mod_bytes,
                mod_sha256,
                release,
                module_policy,
            )?)
        }
        (None, None) => None,
        _ => {
            return Err(FricoError::new(
                "kernel_invalid_args",
                "Options --module and --release must be supplied together.",
            ));
        }
    };

    let mut failed_checks = config_report.failed_checks.clone();
    let mut warnings = config_report.warnings.clone();
    let mut notes = config_report.notes.clone();

    if let Some(ref m) = module_report {
        failed_checks.extend(m.failed_checks.iter().copied());
        warnings.extend(m.warnings.iter().cloned());
        notes.extend(m.notes.iter().cloned());
    }

    let passed = config_report.passed && module_report.as_ref().is_none_or(|m| m.passed);

    Ok(KernelReport {
        schema_version: KERNEL_CHECK_SCHEMA_VERSION,
        passed,
        scope: KERNEL_CHECK_SCOPE,
        module_loading_authorized: false,
        signature_authenticated: false,
        rust_authorship_proven: false,
        config: config_report,
        driver_coverage,
        module: module_report,
        failed_checks,
        warnings,
        notes,
        limitations: STATIC_LIMITATIONS.to_vec(),
    })
}

fn read_standalone_regular_ro(
    path: &Path,
    max_bytes: u64,
    invalid_path_code: &'static str,
    too_large_code: &'static str,
) -> Result<Vec<u8>, FricoError> {
    let raw = path.as_os_str().as_encoded_bytes();
    if raw.is_empty()
        || raw.contains(&0)
        || raw.starts_with(b"//")
        || raw.ends_with(b"/")
        || raw == b"."
        || raw == b".."
        || raw.ends_with(b"/.")
        || raw.ends_with(b"/..")
    {
        return Err(FricoError::new(
            invalid_path_code,
            "Input file path is empty, invalid, or refers to a directory.",
        ));
    }
    if path
        .components()
        .any(|comp| matches!(comp, Component::ParentDir))
    {
        return Err(FricoError::new(
            invalid_path_code,
            "Input file path must not contain '..' traversal segments.",
        ));
    }

    let leaf = path.file_name().and_then(OsStr::to_str).ok_or_else(|| {
        FricoError::new(
            invalid_path_code,
            "Input file path must end in valid UTF-8.",
        )
    })?;
    let leaf_parts = common::validate_posix_relpath(leaf, 1, invalid_path_code)?;
    if leaf_parts.len() != 1 {
        return Err(FricoError::new(
            invalid_path_code,
            "Input file path must end in a single filename component.",
        ));
    }

    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let parent_fd = common::open_confined_dir(parent)?;
    let (file_fd, _) =
        common::open_confined_regular_ro(parent_fd.as_fd(), &leaf_parts[0], false, false)?;
    common::read_bounded_bytes(file_fd.as_fd(), max_bytes, too_large_code)
}
