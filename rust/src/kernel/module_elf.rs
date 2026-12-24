// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Offline uncompressed AArch64 LE relocatable ELF (`.ko`) and `.modinfo` metadata inspector.
//!
//! Performs bounded static inspection only via `object` (`read_core`, `elf`, `std`).
//! Never loads modules, executes code, performs cryptographic signature verification,
//! emits raw untrusted `.modinfo` strings, or claims Rust authorship from metadata alone.

use std::mem::size_of;

use object::Endianness;
use object::elf;
use object::read::elf::{FileHeader, SectionHeader};
use serde::Serialize;

use crate::common::FricoError;
use crate::kernel::kconfig::{CheckNote, ConfigState, ModuleConfigPolicy};

/// Maximum accepted `.modinfo` section byte size (256 KiB).
pub const MAX_MODINFO_BYTES: usize = 256 * 1024;

/// Maximum accepted `.modinfo` NUL-delimited entry count.
pub const MAX_MODINFO_ENTRIES: usize = 2_048;

const MAX_ELF_SECTIONS: usize = 4_096;
const MAX_RELEASE_LEN: usize = 64;
const MAX_MODULE_NAME_LEN: usize = 56;

const ELF64_HEADER_SIZE: usize = size_of::<elf::FileHeader64<Endianness>>();
const ELF32_HEADER_SIZE: usize = size_of::<elf::FileHeader32<Endianness>>();

const GZIP_MAGIC: &[u8; 2] = &[0x1F, 0x8B];
const XZ_MAGIC: &[u8; 6] = &[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00];
const ZSTD_MAGIC: &[u8; 4] = &[0x28, 0xB5, 0x2F, 0xFD];

/// Linux kernel appended module signature EOF marker (`include/linux/module_signature.h`).
const MODULE_SIG_MAGIC: &[u8; 28] = b"~Module signature appended~\n";
const MODULE_SIG_HEADER_BYTES: usize = 12;
const MODULE_SIG_TRAILER_FIXED_BYTES: usize = MODULE_SIG_HEADER_BYTES + MODULE_SIG_MAGIC.len();

const CONFLICTING_VERMAGIC_ARCH_TOKENS: &[&str] = &[
    "aarch64be",
    "x86_64",
    "i386",
    "i686",
    "arm",
    "armv7",
    "ARMv7",
    "ARMv6",
    "riscv64",
    "riscv32",
    "ppc64",
    "ppc64le",
    "s390x",
    "loongarch64",
];

/// Classified ELF bit-width class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ElfClass {
    Elf64,
    Elf32,
}

impl ElfClass {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Elf64 => "elf64",
            Self::Elf32 => "elf32",
        }
    }
}

/// Classified ELF byte-order endianness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ElfEndianness {
    Little,
    Big,
}

impl ElfEndianness {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Little => "little",
            Self::Big => "big",
        }
    }
}

/// Classified ELF object type (`e_type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ElfKind {
    Relocatable,
    Executable,
    SharedObject,
    Core,
    Other,
}

impl ElfKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Relocatable => "relocatable",
            Self::Executable => "executable",
            Self::SharedObject => "shared_object",
            Self::Core => "core",
            Self::Other => "other",
        }
    }
}

/// Classified ELF target CPU machine (`e_machine`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ElfMachine {
    Aarch64,
    X86_64,
    Arm,
    Riscv,
    Other,
}

impl ElfMachine {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Aarch64 => "aarch64",
            Self::X86_64 => "x86_64",
            Self::Arm => "arm",
            Self::Riscv => "riscv",
            Self::Other => "other",
        }
    }
}

/// Status of a validated `.modinfo` field such as `name`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ModinfoFieldStatus {
    Valid,
    Missing,
    Invalid,
    DuplicateConflict,
}

impl ModinfoFieldStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Missing => "missing",
            Self::Invalid => "invalid",
            Self::DuplicateConflict => "duplicate_conflict",
        }
    }
}

/// Status of `.modinfo` `vermagic` kernel release matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VermagicStatus {
    MatchesRelease,
    ReleaseMismatch,
    Missing,
    Malformed,
    DuplicateConflict,
}

impl VermagicStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MatchesRelease => "matches_release",
            Self::ReleaseMismatch => "release_mismatch",
            Self::Missing => "missing",
            Self::Malformed => "malformed",
            Self::DuplicateConflict => "duplicate_conflict",
        }
    }
}

/// GPL-compatibility verdict for `.modinfo` `license` per Linux `include/linux/license.h`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LicenseStatus {
    GplCompatible,
    Incompatible,
    Missing,
    DuplicateConflict,
}

impl LicenseStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GplCompatible => "gpl_compatible",
            Self::Incompatible => "incompatible",
            Self::Missing => "missing",
            Self::DuplicateConflict => "duplicate_conflict",
        }
    }
}

/// Closed allowlist classification of standard Linux `MODULE_LICENSE()` values.
/// Never echoes raw untrusted license text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ModuleLicenseClass {
    Gpl,
    GplV2,
    GplAndAdditionalRights,
    DualBsdGpl,
    DualMitGpl,
    DualMplGpl,
    OtherIncompatible,
}

/// Explicit distinction between static appended signature marker presence and cryptographic trust.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureTrustState {
    NotRequiredNoMarker,
    MarkerPresentTrustUnevaluated,
    RequiredByConfigMarkerPresentTrustUnevaluated,
    RequiredByConfigMarkerMissing,
    MalformedTrailer,
}

impl SignatureTrustState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotRequiredNoMarker => "not_required_no_marker",
            Self::MarkerPresentTrustUnevaluated => "marker_present_trust_unevaluated",
            Self::RequiredByConfigMarkerPresentTrustUnevaluated => {
                "required_by_config_marker_present_trust_unevaluated"
            }
            Self::RequiredByConfigMarkerMissing => "required_by_config_marker_missing",
            Self::MalformedTrailer => "malformed_trailer",
        }
    }
}

/// Module signature policy and marker-presence report (always `signature_authenticated = false`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ModuleSignatureStatus {
    pub config_module_sig: ConfigState,
    pub config_module_sig_all: ConfigState,
    pub config_module_sig_force: ConfigState,
    pub appended_signature_marker_present: bool,
    pub signature_authenticated: bool,
    pub trust_state: SignatureTrustState,
}

/// Static ELF and `.modinfo` metadata report for an optional `.ko` kernel module.
/// Never emits raw paths, raw module strings, or claims of Rust source authorship.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ModuleReport {
    pub passed: bool,
    pub bytes: u64,
    pub sha256: String,
    pub elf_class: ElfClass,
    pub elf_endianness: ElfEndianness,
    pub elf_type: ElfKind,
    pub elf_machine: ElfMachine,
    pub section_count: usize,
    pub modinfo_present: bool,
    pub modinfo_compressed: bool,
    pub modinfo_entry_count: usize,
    pub module_name_status: ModinfoFieldStatus,
    pub module_name_length: Option<usize>,
    pub vermagic_status: VermagicStatus,
    pub vermagic_has_aarch64_token: Option<bool>,
    pub license_status: LicenseStatus,
    pub license_class: Option<ModuleLicenseClass>,
    pub signature: ModuleSignatureStatus,
    pub rust_authorship_proven: bool,
    pub failed_checks: Vec<&'static str>,
    pub warnings: Vec<CheckNote>,
    pub notes: Vec<CheckNote>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SignatureMarkerCheck {
    Absent,
    Present,
    Malformed,
}

pub(crate) fn validate_release_arg(release: &str) -> Result<(), FricoError> {
    if release.is_empty() || release.len() > MAX_RELEASE_LEN {
        return Err(FricoError::new(
            "kernel_invalid_release",
            "Kernel release string must be 1 to 64 ASCII characters.",
        ));
    }
    if !release
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
    {
        return Err(FricoError::new(
            "kernel_invalid_release",
            "Kernel release string contains disallowed whitespace or non-UTS characters.",
        ));
    }
    Ok(())
}

pub(crate) fn inspect_module_bytes(
    data: &[u8],
    sha256: String,
    expected_release: &str,
    policy: ModuleConfigPolicy,
) -> Result<ModuleReport, FricoError> {
    validate_release_arg(expected_release)?;

    if data.is_empty() {
        return Err(FricoError::new(
            "kernel_empty_module",
            "Kernel module file is empty.",
        ));
    }
    if data.starts_with(GZIP_MAGIC) || data.starts_with(XZ_MAGIC) || data.starts_with(ZSTD_MAGIC) {
        return Err(FricoError::new(
            "kernel_compressed_module_unsupported",
            "Compressed kernel module containers (.ko.gz/.ko.xz/.ko.zst) are not supported; supply an uncompressed ELF .ko file.",
        ));
    }
    if data.len() < 16 || data[..4] != elf::ELFMAG {
        return Err(FricoError::new(
            "kernel_invalid_elf",
            "Module file is not a valid uncompressed ELF object.",
        ));
    }

    match data[4] {
        elf::ELFCLASS64 => inspect_elf64_module(data, sha256, expected_release, policy),
        elf::ELFCLASS32 => inspect_elf32_rejection(data, sha256, policy),
        _ => Err(FricoError::new(
            "kernel_invalid_elf",
            "Module ELF header specifies an unrecognized ELF class.",
        )),
    }
}

fn inspect_elf32_rejection(
    data: &[u8],
    sha256: String,
    policy: ModuleConfigPolicy,
) -> Result<ModuleReport, FricoError> {
    let header = elf::FileHeader32::<Endianness>::parse(data).map_err(|_| {
        FricoError::new(
            "kernel_invalid_elf",
            "Malformed or truncated 32-bit ELF header.",
        )
    })?;
    let endian = header
        .endian()
        .map_err(|_| FricoError::new("kernel_invalid_elf", "Invalid 32-bit ELF endianness."))?;
    if header.e_version(endian) != u32::from(elf::EV_CURRENT)
        || usize::from(header.e_ehsize(endian)) != ELF32_HEADER_SIZE
    {
        return Err(FricoError::new(
            "kernel_invalid_elf",
            "Invalid 32-bit ELF version or header size.",
        ));
    }
    let sections = header.sections(endian, data).map_err(|_| {
        FricoError::new(
            "kernel_invalid_elf",
            "Malformed or out-of-bounds 32-bit ELF section table.",
        )
    })?;
    if sections.len() > MAX_ELF_SECTIONS {
        return Err(FricoError::new(
            "kernel_invalid_elf",
            "ELF section table exceeds bounded maximum section count.",
        ));
    }

    let elf_endianness = if header.is_little_endian() {
        ElfEndianness::Little
    } else {
        ElfEndianness::Big
    };
    let elf_type = classify_elf_type(header.e_type(endian));
    let elf_machine = classify_elf_machine(header.e_machine(endian));

    let mut failed_checks = vec!["module_elf_class_64"];
    if elf_endianness != ElfEndianness::Little {
        failed_checks.push("module_elf_little_endian");
    }
    if elf_type != ElfKind::Relocatable {
        failed_checks.push("module_elf_type_relocatable");
    }
    if elf_machine != ElfMachine::Aarch64 {
        failed_checks.push("module_elf_machine_aarch64");
    }

    let sig_marker = detect_signature_marker(data, ELF32_HEADER_SIZE as u64);
    let mut warnings = Vec::new();
    let mut notes = Vec::new();
    let signature = evaluate_signature_policy(
        policy,
        sig_marker,
        &mut failed_checks,
        &mut warnings,
        &mut notes,
    );

    Ok(ModuleReport {
        passed: false,
        bytes: data.len() as u64,
        sha256,
        elf_class: ElfClass::Elf32,
        elf_endianness,
        elf_type,
        elf_machine,
        section_count: sections.len(),
        modinfo_present: false,
        modinfo_compressed: false,
        modinfo_entry_count: 0,
        module_name_status: ModinfoFieldStatus::Missing,
        module_name_length: None,
        vermagic_status: VermagicStatus::Missing,
        vermagic_has_aarch64_token: None,
        license_status: LicenseStatus::Missing,
        license_class: None,
        signature,
        rust_authorship_proven: false,
        failed_checks,
        warnings,
        notes,
    })
}

fn inspect_elf64_module(
    data: &[u8],
    sha256: String,
    expected_release: &str,
    policy: ModuleConfigPolicy,
) -> Result<ModuleReport, FricoError> {
    let header = elf::FileHeader64::<Endianness>::parse(data).map_err(|_| {
        FricoError::new(
            "kernel_invalid_elf",
            "Malformed or truncated 64-bit ELF header.",
        )
    })?;
    let endian = header
        .endian()
        .map_err(|_| FricoError::new("kernel_invalid_elf", "Invalid 64-bit ELF endianness."))?;
    if header.e_version(endian) != u32::from(elf::EV_CURRENT)
        || usize::from(header.e_ehsize(endian)) != ELF64_HEADER_SIZE
    {
        return Err(FricoError::new(
            "kernel_invalid_elf",
            "Invalid 64-bit ELF version or header size.",
        ));
    }
    let sections = header.sections(endian, data).map_err(|_| {
        FricoError::new(
            "kernel_invalid_elf",
            "Malformed or out-of-bounds 64-bit ELF section table.",
        )
    })?;
    if sections.len() > MAX_ELF_SECTIONS {
        return Err(FricoError::new(
            "kernel_invalid_elf",
            "ELF section table exceeds bounded maximum section count.",
        ));
    }

    let elf_endianness = if header.is_little_endian() {
        ElfEndianness::Little
    } else {
        ElfEndianness::Big
    };
    let elf_type = classify_elf_type(header.e_type(endian));
    let elf_machine = classify_elf_machine(header.e_machine(endian));

    let mut failed_checks: Vec<&'static str> = Vec::new();
    let mut warnings: Vec<CheckNote> = Vec::new();
    let mut notes: Vec<CheckNote> = Vec::new();

    if elf_endianness != ElfEndianness::Little {
        failed_checks.push("module_elf_little_endian");
    }
    if elf_type != ElfKind::Relocatable {
        failed_checks.push("module_elf_type_relocatable");
    }
    if elf_machine != ElfMachine::Aarch64 {
        failed_checks.push("module_elf_machine_aarch64");
    }

    // Track the highest byte offset occupied by ELF headers/sections to ensure any
    // appended signature trailer sits strictly after the ELF payload.
    let mut elf_body_end: u64 = ELF64_HEADER_SIZE as u64;
    if !sections.is_empty() {
        let shoff = header.e_shoff(endian);
        let sh_table_bytes = (sections.len() as u64)
            .checked_mul(u64::from(header.e_shentsize(endian)))
            .ok_or_else(|| {
                FricoError::new("kernel_invalid_elf", "ELF section table size overflowed.")
            })?;
        let sh_end = shoff.checked_add(sh_table_bytes).ok_or_else(|| {
            FricoError::new("kernel_invalid_elf", "ELF section table offset overflowed.")
        })?;
        elf_body_end = elf_body_end.max(sh_end);
    }

    let mut modinfo_sections = Vec::new();
    for (idx, sh) in sections.enumerate() {
        if idx.0 == 0 {
            continue;
        }
        let sec_name = sections.section_name(endian, sh).map_err(|_| {
            FricoError::new(
                "kernel_invalid_elf",
                "ELF section header references an invalid section name offset.",
            )
        })?;
        if let Some((off, sz)) = sh.file_range(endian) {
            let end = off.checked_add(sz).ok_or_else(|| {
                FricoError::new("kernel_invalid_elf", "ELF section offset/size overflowed.")
            })?;
            if end > data.len() as u64 {
                return Err(FricoError::new(
                    "kernel_invalid_elf",
                    "ELF section data extends past end of file.",
                ));
            }
            elf_body_end = elf_body_end.max(end);
        }
        if sec_name == b".modinfo" {
            modinfo_sections.push(sh);
        }
    }

    let mut modinfo_present = false;
    let mut modinfo_compressed = false;
    let mut modinfo_entry_count = 0usize;
    let mut module_name_status = ModinfoFieldStatus::Missing;
    let mut module_name_length = None;
    let mut vermagic_status = VermagicStatus::Missing;
    let mut vermagic_has_aarch64_token = None;
    let mut license_status = LicenseStatus::Missing;
    let mut license_class = None;

    if modinfo_sections.is_empty() {
        failed_checks.push("module_modinfo_missing");
    } else if modinfo_sections.len() > 1 {
        modinfo_present = true;
        failed_checks.push("module_duplicate_modinfo_section");
    } else {
        modinfo_present = true;
        let sh = modinfo_sections[0];
        let sh_flags = sh.sh_flags(endian);
        if (sh_flags & u64::from(elf::SHF_COMPRESSED)) != 0 {
            modinfo_compressed = true;
            failed_checks.push("module_compressed_modinfo_unsupported");
        } else if sh.sh_type(endian) != elf::SHT_PROGBITS {
            failed_checks.push("module_modinfo_invalid_section_type");
        } else {
            let sz = sh.sh_size(endian);
            if sz == 0 {
                failed_checks.push("module_modinfo_empty");
            } else if sz > MAX_MODINFO_BYTES as u64 {
                return Err(FricoError::new(
                    "kernel_modinfo_too_large",
                    "Module .modinfo section exceeds bounded byte limit.",
                ));
            } else {
                let raw_modinfo = sh.data(endian, data).map_err(|_| {
                    FricoError::new(
                        "kernel_invalid_elf",
                        "Unable to slice ELF .modinfo section bytes.",
                    )
                })?;
                let parsed = parse_modinfo(
                    raw_modinfo,
                    expected_release,
                    policy,
                    &mut failed_checks,
                    &mut warnings,
                )?;
                modinfo_entry_count = parsed.entry_count;
                module_name_status = parsed.name_status;
                module_name_length = parsed.name_length;
                vermagic_status = parsed.vermagic_status;
                vermagic_has_aarch64_token = parsed.vermagic_has_aarch64_token;
                license_status = parsed.license_status;
                license_class = parsed.license_class;
            }
        }
    }

    let sig_marker = detect_signature_marker(data, elf_body_end);
    let signature = evaluate_signature_policy(
        policy,
        sig_marker,
        &mut failed_checks,
        &mut warnings,
        &mut notes,
    );

    notes.push(CheckNote {
        code: "rust_authorship_not_proven_by_metadata",
        message: "Static ELF and .modinfo inspection cannot verify whether this module was authored in Rust or authenticate source provenance.",
    });

    Ok(ModuleReport {
        passed: failed_checks.is_empty(),
        bytes: data.len() as u64,
        sha256,
        elf_class: ElfClass::Elf64,
        elf_endianness,
        elf_type,
        elf_machine,
        section_count: sections.len(),
        modinfo_present,
        modinfo_compressed,
        modinfo_entry_count,
        module_name_status,
        module_name_length,
        vermagic_status,
        vermagic_has_aarch64_token,
        license_status,
        license_class,
        signature,
        rust_authorship_proven: false,
        failed_checks,
        warnings,
        notes,
    })
}

struct ParsedModinfoOutcome {
    entry_count: usize,
    name_status: ModinfoFieldStatus,
    name_length: Option<usize>,
    vermagic_status: VermagicStatus,
    vermagic_has_aarch64_token: Option<bool>,
    license_status: LicenseStatus,
    license_class: Option<ModuleLicenseClass>,
}

fn parse_modinfo(
    raw: &[u8],
    expected_release: &str,
    policy: ModuleConfigPolicy,
    failed_checks: &mut Vec<&'static str>,
    warnings: &mut Vec<CheckNote>,
) -> Result<ParsedModinfoOutcome, FricoError> {
    let mut entry_count = 0usize;
    let mut malformed_entries = 0usize;

    let mut name_values: Vec<&str> = Vec::new();
    let mut vermagic_values: Vec<&str> = Vec::new();
    let mut license_values: Vec<&str> = Vec::new();

    for slice in raw.split(|&b| b == 0) {
        if slice.is_empty() {
            continue;
        }
        entry_count += 1;
        if entry_count > MAX_MODINFO_ENTRIES {
            return Err(FricoError::new(
                "kernel_modinfo_too_many_entries",
                "Module .modinfo exceeds bounded entry count limit.",
            ));
        }
        let Ok(entry_str) = std::str::from_utf8(slice) else {
            malformed_entries += 1;
            continue;
        };
        if entry_str.chars().any(is_disallowed_modinfo_char) {
            malformed_entries += 1;
            continue;
        }
        let Some((key, val)) = entry_str.split_once('=') else {
            malformed_entries += 1;
            continue;
        };
        if key.is_empty()
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            malformed_entries += 1;
            continue;
        }

        match key {
            "name" => name_values.push(val),
            "vermagic" => vermagic_values.push(val),
            "license" => license_values.push(val),
            _ => {}
        }
    }

    if entry_count == 0 {
        failed_checks.push("module_modinfo_empty");
    }
    if malformed_entries > 0 {
        failed_checks.push("module_modinfo_malformed_entry");
    }

    // 1. Validate `.modinfo` `name=` field (never echoed raw).
    let (name_status, name_length) = match unique_field_value(&name_values) {
        UniqueField::Missing => {
            failed_checks.push("module_name_missing");
            (ModinfoFieldStatus::Missing, None)
        }
        UniqueField::Conflicting => {
            failed_checks.push("module_name_conflict");
            (ModinfoFieldStatus::DuplicateConflict, None)
        }
        UniqueField::Single(name) => {
            if is_valid_module_name(name) {
                (ModinfoFieldStatus::Valid, Some(name.len()))
            } else {
                failed_checks.push("module_name_invalid");
                (ModinfoFieldStatus::Invalid, None)
            }
        }
    };

    // 2. Validate `.modinfo` `vermagic=` exact first token against `--release`.
    let mut vermagic_has_aarch64_token = None;
    let vermagic_status = match unique_field_value(&vermagic_values) {
        UniqueField::Missing => {
            failed_checks.push("module_vermagic_missing");
            VermagicStatus::Missing
        }
        UniqueField::Conflicting => {
            failed_checks.push("module_vermagic_conflict");
            VermagicStatus::DuplicateConflict
        }
        UniqueField::Single(vermagic) => {
            if vermagic.is_empty()
                || vermagic.starts_with(char::is_whitespace)
                || vermagic
                    .bytes()
                    .any(|b| b == b'\t' || b == b'\n' || b == b'\r')
            {
                failed_checks.push("module_vermagic_malformed");
                VermagicStatus::Malformed
            } else {
                let mut tokens = vermagic
                    .trim_end_matches(' ')
                    .split(' ')
                    .filter(|t| !t.is_empty());
                match tokens.next() {
                    None => {
                        failed_checks.push("module_vermagic_malformed");
                        VermagicStatus::Malformed
                    }
                    Some(first_token) => {
                        let rest: Vec<&str> = tokens.collect();
                        let has_aarch64 = rest.contains(&"aarch64");
                        vermagic_has_aarch64_token = Some(has_aarch64);

                        if rest
                            .iter()
                            .any(|t| CONFLICTING_VERMAGIC_ARCH_TOKENS.contains(t))
                        {
                            failed_checks.push("module_vermagic_arch_mismatch");
                        }

                        if !rest.is_empty() {
                            if policy.config_modversions == ConfigState::Builtin
                                && !rest.contains(&"modversions")
                            {
                                warnings.push(CheckNote {
                                    code: "vermagic_missing_modversions_token",
                                    message: "Config enables CONFIG_MODVERSIONS=y, but module vermagic does not list modversions.",
                                });
                            }
                            if policy.config_module_unload == ConfigState::Builtin
                                && !rest.contains(&"mod_unload")
                            {
                                warnings.push(CheckNote {
                                    code: "vermagic_missing_mod_unload_token",
                                    message: "Config enables CONFIG_MODULE_UNLOAD=y, but module vermagic does not list mod_unload.",
                                });
                            }
                            if policy.config_smp == ConfigState::Builtin && !rest.contains(&"SMP") {
                                warnings.push(CheckNote {
                                    code: "vermagic_missing_smp_token",
                                    message: "Config enables CONFIG_SMP=y, but module vermagic does not list SMP.",
                                });
                            }
                        }

                        if first_token == expected_release {
                            VermagicStatus::MatchesRelease
                        } else {
                            failed_checks.push("module_vermagic_release_mismatch");
                            VermagicStatus::ReleaseMismatch
                        }
                    }
                }
            }
        }
    };

    // 3. Validate `.modinfo` `license=` GPL-compatibility per Linux `include/linux/license.h`.
    let (license_status, license_class) = match unique_field_value(&license_values) {
        UniqueField::Missing => {
            failed_checks.push("module_license_missing");
            (LicenseStatus::Missing, None)
        }
        UniqueField::Conflicting => {
            failed_checks.push("module_license_conflict");
            (LicenseStatus::DuplicateConflict, None)
        }
        UniqueField::Single(raw_lic) => {
            let class = classify_module_license(raw_lic);
            if class == ModuleLicenseClass::OtherIncompatible {
                failed_checks.push("module_license_not_gpl_compatible");
                (LicenseStatus::Incompatible, Some(class))
            } else {
                (LicenseStatus::GplCompatible, Some(class))
            }
        }
    };

    Ok(ParsedModinfoOutcome {
        entry_count,
        name_status,
        name_length,
        vermagic_status,
        vermagic_has_aarch64_token,
        license_status,
        license_class,
    })
}

enum UniqueField<'a> {
    Missing,
    Single(&'a str),
    Conflicting,
}

fn unique_field_value<'a>(values: &[&'a str]) -> UniqueField<'a> {
    let Some(&first) = values.first() else {
        return UniqueField::Missing;
    };
    if values.iter().all(|&v| v == first) {
        UniqueField::Single(first)
    } else {
        UniqueField::Conflicting
    }
}

fn is_valid_module_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_MODULE_NAME_LEN {
        return false;
    }
    let first_ok = bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_';
    first_ok
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn is_disallowed_modinfo_char(ch: char) -> bool {
    if matches!(ch, '\t' | '\n') {
        return false;
    }
    let cp = ch as u32;
    cp < 0x20
        || cp == 0x7F
        || matches!(
            ch,
            '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
}

/// Exact Linux kernel `license_is_gpl_compatible()` allowlist (`include/linux/license.h`).
fn classify_module_license(raw: &str) -> ModuleLicenseClass {
    match raw {
        "GPL" => ModuleLicenseClass::Gpl,
        "GPL v2" => ModuleLicenseClass::GplV2,
        "GPL and additional rights" => ModuleLicenseClass::GplAndAdditionalRights,
        "Dual BSD/GPL" => ModuleLicenseClass::DualBsdGpl,
        "Dual MIT/GPL" => ModuleLicenseClass::DualMitGpl,
        "Dual MPL/GPL" => ModuleLicenseClass::DualMplGpl,
        _ => ModuleLicenseClass::OtherIncompatible,
    }
}

fn classify_elf_type(e_type: u16) -> ElfKind {
    match e_type {
        elf::ET_REL => ElfKind::Relocatable,
        elf::ET_EXEC => ElfKind::Executable,
        elf::ET_DYN => ElfKind::SharedObject,
        elf::ET_CORE => ElfKind::Core,
        _ => ElfKind::Other,
    }
}

fn classify_elf_machine(e_machine: u16) -> ElfMachine {
    match e_machine {
        elf::EM_AARCH64 => ElfMachine::Aarch64,
        elf::EM_X86_64 => ElfMachine::X86_64,
        elf::EM_ARM => ElfMachine::Arm,
        elf::EM_RISCV => ElfMachine::Riscv,
        _ => ElfMachine::Other,
    }
}

fn detect_signature_marker(data: &[u8], min_elf_end: u64) -> SignatureMarkerCheck {
    if !data.ends_with(MODULE_SIG_MAGIC) {
        return SignatureMarkerCheck::Absent;
    }
    let Some(hdr_start) = data.len().checked_sub(MODULE_SIG_TRAILER_FIXED_BYTES) else {
        return SignatureMarkerCheck::Malformed;
    };
    let hdr_end = hdr_start + MODULE_SIG_HEADER_BYTES;
    let hdr = &data[hdr_start..hdr_end];

    let signer_len = usize::from(hdr[3]);
    let key_id_len = usize::from(hdr[4]);
    let pad = &hdr[5..8];
    let sig_len = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);

    if pad != [0, 0, 0] || sig_len == 0 {
        return SignatureMarkerCheck::Malformed;
    }

    let Ok(sig_len_usize) = usize::try_from(sig_len) else {
        return SignatureMarkerCheck::Malformed;
    };
    let Some(payload_len) = signer_len
        .checked_add(key_id_len)
        .and_then(|v| v.checked_add(sig_len_usize))
    else {
        return SignatureMarkerCheck::Malformed;
    };
    let Some(total_trailer_len) = payload_len.checked_add(MODULE_SIG_TRAILER_FIXED_BYTES) else {
        return SignatureMarkerCheck::Malformed;
    };
    let Some(trailer_start) = data.len().checked_sub(total_trailer_len) else {
        return SignatureMarkerCheck::Malformed;
    };
    if (trailer_start as u64) < min_elf_end {
        return SignatureMarkerCheck::Malformed;
    }

    SignatureMarkerCheck::Present
}

fn evaluate_signature_policy(
    policy: ModuleConfigPolicy,
    marker: SignatureMarkerCheck,
    failed_checks: &mut Vec<&'static str>,
    warnings: &mut Vec<CheckNote>,
    notes: &mut Vec<CheckNote>,
) -> ModuleSignatureStatus {
    let sig_force = policy.config_module_sig_force == ConfigState::Builtin;
    let (marker_present, trust_state) = match marker {
        SignatureMarkerCheck::Malformed => {
            failed_checks.push("module_signature_trailer_malformed");
            (false, SignatureTrustState::MalformedTrailer)
        }
        SignatureMarkerCheck::Present if sig_force => {
            warnings.push(CheckNote {
                code: "module_signature_trust_unevaluated",
                message: "Appended signature marker is present under CONFIG_MODULE_SIG_FORCE=y, but cryptographic trust against the kernel keyring is NOT evaluated offline.",
            });
            notes.push(CheckNote {
                code: "module_signature_marker_only",
                message: "Signature marker presence does not authenticate the signature or authorize module loading.",
            });
            (
                true,
                SignatureTrustState::RequiredByConfigMarkerPresentTrustUnevaluated,
            )
        }
        SignatureMarkerCheck::Present => {
            notes.push(CheckNote {
                code: "module_signature_marker_only",
                message: "Appended signature marker is present, but cryptographic verification is not performed offline (signature_authenticated=false).",
            });
            (true, SignatureTrustState::MarkerPresentTrustUnevaluated)
        }
        SignatureMarkerCheck::Absent if sig_force => {
            failed_checks.push("module_signature_marker_missing_under_sig_force");
            (false, SignatureTrustState::RequiredByConfigMarkerMissing)
        }
        SignatureMarkerCheck::Absent => {
            if policy.config_module_sig_all == ConfigState::Builtin {
                notes.push(CheckNote {
                    code: "module_unsigned_under_sig_all",
                    message: "No appended signature marker found; CONFIG_MODULE_SIG_FORCE is not enabled, though CONFIG_MODULE_SIG_ALL=y signs in-tree modules during Kbuild.",
                });
            }
            (false, SignatureTrustState::NotRequiredNoMarker)
        }
    };

    ModuleSignatureStatus {
        config_module_sig: policy.config_module_sig,
        config_module_sig_all: policy.config_module_sig_all,
        config_module_sig_force: policy.config_module_sig_force,
        appended_signature_marker_present: marker_present,
        signature_authenticated: false,
        trust_state,
    }
}
