// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Offline synthetic integration tests for `device_tools::kernel`.

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use clap::Parser;
use device_tools::common::TextRender;
use device_tools::kernel::{
    self, CheckArgs, ConfigState, ElfClass, ElfEndianness, ElfKind, ElfMachine,
    KERNEL_CHECK_SCHEMA_VERSION, KERNEL_CHECK_SCOPE, KernelArch, KernelVersion, LicenseStatus,
    MAX_CONFIG_BYTES, MAX_MODULE_BYTES, ModinfoFieldStatus, ModuleLicenseClass,
    SignatureTrustState, SubsystemKconfigStatus, ToolchainKind, VermagicStatus,
};
use sha2::{Digest, Sha256};
use tempfile::{TempDir as RawTempDir, tempdir as raw_tempdir};

struct CanonicalTempDir {
    _inner: RawTempDir,
    path: PathBuf,
}

impl CanonicalTempDir {
    fn path(&self) -> &Path {
        &self.path
    }
}

fn tempdir() -> std::io::Result<CanonicalTempDir> {
    let inner = raw_tempdir()?;
    let path = inner.path().canonicalize()?;
    Ok(CanonicalTempDir {
        _inner: inner,
        path,
    })
}

#[derive(Debug, Parser)]
struct TestKernelCli {
    #[command(flatten)]
    args: CheckArgs,
}

const REQUIRED_PICO4_SYMBOLS: &[&str] = &[
    // soc-core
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
    // gpu-adreno650
    "CONFIG_DRM_MSM",
    "CONFIG_SM_DISPCC_8250",
    "CONFIG_SM_GPUCC_8250",
    "CONFIG_REGULATOR_QCOM_REFGEN",
    // display-panel
    "CONFIG_DRM_PANEL_PICO4_LS026B3SA",
    // dsp-remoteproc-imu
    "CONFIG_QCOM_Q6V5_PAS",
    "CONFIG_QCOM_FASTRPC",
    "CONFIG_QRTR_SMD",
    // tracking-cameras-ov7251
    "CONFIG_SM_CAMCC_8250",
    "CONFIG_VIDEO_QCOM_CAMSS",
    "CONFIG_VIDEO_PICO4_OV7251",
    // controllers-nrf52832-station
    "CONFIG_SPI_SPIDEV",
    "CONFIG_REGULATOR_USERSPACE_CONSUMER",
    // mcu-gd32-ipd-fan-backlight
    "CONFIG_SERIAL_QCOM_GENI",
    // wifi-bt-qca6390
    "CONFIG_ATH11K",
    "CONFIG_ATH11K_PCI",
    "CONFIG_PCI_PWRCTRL_PWRSEQ",
    "CONFIG_BT_HCIUART_QCA",
    // audio-sm8250-wcd9380-wsa8810
    "CONFIG_SND_SOC_SM8250",
    "CONFIG_SND_SOC_WSA881X",
    "CONFIG_SND_SOC_WCD938X_SDW",
    "CONFIG_PINCTRL_SM8250_LPASS_LPI",
    // battery-pm8150b
    "CONFIG_BATTERY_PICO4_PM8150B",
    // usbc-pd-dp-gadget
    "CONFIG_USB_DWC3_QCOM",
    "CONFIG_PHY_QCOM_USB_SNPS_FEMTO_V2",
    "CONFIG_PHY_QCOM_QMP_COMBO",
    "CONFIG_TYPEC_MUX_FSA4480",
    "CONFIG_USB_CONFIGFS_NCM",
    "CONFIG_USB_CONFIGFS_ACM",
];

const RECOMMENDED_PICO4_SYMBOLS: &[&str] = &[
    "CONFIG_VIDEO_PICO4_IMX471",
    "CONFIG_SND_SOC_QDSP6_ROUTING",
    "CONFIG_SM_VIDEOCC_8250",
    "CONFIG_V4L_MEM2MEM_DRIVERS",
    "CONFIG_VIDEO_QCOM_VENUS",
    "CONFIG_PSTORE",
    "CONFIG_PSTORE_RAM",
    "CONFIG_PSTORE_CONSOLE",
    "CONFIG_PSTORE_PMSG",
    "CONFIG_WATCHDOG_PRETIMEOUT_GOV",
    "CONFIG_WATCHDOG_PRETIMEOUT_GOV_PANIC",
    "CONFIG_WATCHDOG_PRETIMEOUT_DEFAULT_GOV_PANIC",
];

fn write_file(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent directories");
    }
    fs::write(path, bytes).expect("write synthetic fixture");
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn build_resolved_pico4_rust_config(extra_lines: &[&str], drop_symbols: &[&str]) -> String {
    let mut lines: Vec<String> = vec![
        "#".to_owned(),
        "# Automatically generated file; DO NOT EDIT.".to_owned(),
        "# Linux/arm64 7.2.0 Kernel Configuration".to_owned(),
        "#".to_owned(),
        "CONFIG_CC_VERSION_TEXT=\"clang version 19.1.7\"".to_owned(),
        "CONFIG_CC_IS_CLANG=y".to_owned(),
        "CONFIG_CLANG_VERSION=190107".to_owned(),
        "CONFIG_ARM64=y".to_owned(),
        "CONFIG_64BIT=y".to_owned(),
        "# CONFIG_CPU_BIG_ENDIAN is not set".to_owned(),
        "CONFIG_ARM64_4K_PAGES=y".to_owned(),
        "CONFIG_SMP=y".to_owned(),
        "CONFIG_HAVE_RUST=y".to_owned(),
        "CONFIG_RUST_IS_AVAILABLE=y".to_owned(),
        "CONFIG_RUSTC_SUPPORTS_ARM64=y".to_owned(),
        "CONFIG_RUST=y".to_owned(),
        "CONFIG_RUSTC_VERSION=109200".to_owned(),
        "CONFIG_BINDGEN_VERSION=100700".to_owned(),
        "CONFIG_MODULES=y".to_owned(),
        "CONFIG_MODULE_UNLOAD=y".to_owned(),
        "CONFIG_MODULE_SIG=y".to_owned(),
        "CONFIG_MODULE_SIG_ALL=y".to_owned(),
        "# CONFIG_MODULE_SIG_FORCE is not set".to_owned(),
        "CONFIG_DEBUG_INFO_BTF=y".to_owned(),
        "CONFIG_PAHOLE_HAS_LANG_EXCLUDE=y".to_owned(),
        "# CONFIG_LTO_CLANG_THIN is not set".to_owned(),
        "# CONFIG_LTO_CLANG_FULL is not set".to_owned(),
        "# CONFIG_RANDSTRUCT is not set".to_owned(),
        "# CONFIG_GCC_PLUGIN_RANDSTRUCT is not set".to_owned(),
        "# CONFIG_VIDEO_QCOM_IRIS is not set".to_owned(),
    ];

    for &sym in REQUIRED_PICO4_SYMBOLS
        .iter()
        .chain(RECOMMENDED_PICO4_SYMBOLS.iter())
    {
        lines.push(format!("{sym}=y"));
    }

    lines.retain(|line| {
        !drop_symbols.iter().any(|drop| {
            line.starts_with(&format!("{drop}=")) || line == &format!("# {drop} is not set")
        })
    });

    for &extra in extra_lines {
        lines.push(extra.to_owned());
    }

    lines.join("\n") + "\n"
}

#[test]
fn reads_linux_7_2_bindgen_version_text_without_weakening_numeric_checks() {
    let tmp = tempdir().expect("create test directory");
    let path = tmp.path().join("kernel.config");
    let args = CheckArgs {
        config: path.clone(),
        module: None,
        release: None,
    };
    let version_text = "CONFIG_BINDGEN_VERSION_TEXT=\"bindgen 0.71.1\"";
    let config = build_resolved_pico4_rust_config(&[version_text], &["CONFIG_BINDGEN_VERSION"]);
    write_file(&path, config.as_bytes());
    let report = kernel::check(&args).expect("resolved config");
    assert!(report.passed, "{:?}", report.failed_checks);
    assert_eq!(report.config.config_bindgen_version, Some(7101));

    let config = build_resolved_pico4_rust_config(
        &[version_text, "CONFIG_BINDGEN_VERSION=0"],
        &["CONFIG_BINDGEN_VERSION"],
    );
    write_file(&path, config.as_bytes());
    let report = kernel::check(&args).expect("resolved config with unusable numeric version");
    assert!(!report.passed);
    assert!(
        report
            .failed_checks
            .contains(&"config_bindgen_version_zero_or_unavailable")
    );
}

fn push_u16(buf: &mut Vec<u8>, val: u16, little_endian: bool) {
    if little_endian {
        buf.extend_from_slice(&val.to_le_bytes());
    } else {
        buf.extend_from_slice(&val.to_be_bytes());
    }
}

fn push_u32(buf: &mut Vec<u8>, val: u32, little_endian: bool) {
    if little_endian {
        buf.extend_from_slice(&val.to_le_bytes());
    } else {
        buf.extend_from_slice(&val.to_be_bytes());
    }
}

fn push_u64(buf: &mut Vec<u8>, val: u64, little_endian: bool) {
    if little_endian {
        buf.extend_from_slice(&val.to_le_bytes());
    } else {
        buf.extend_from_slice(&val.to_be_bytes());
    }
}

struct Elf64SectionSpec<'a> {
    name: &'a str,
    sh_type: u32,
    sh_flags: u64,
    data: &'a [u8],
}

fn build_synthetic_elf64(
    little_endian: bool,
    e_type: u16,
    e_machine: u16,
    extra_sections: &[Elf64SectionSpec<'_>],
) -> Vec<u8> {
    let mut shstrtab = Vec::new();
    shstrtab.push(0);
    let shstrtab_name_off = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".shstrtab\0");

    let mut section_name_offs = Vec::with_capacity(extra_sections.len());
    for sec in extra_sections {
        section_name_offs.push(shstrtab.len() as u32);
        shstrtab.extend_from_slice(sec.name.as_bytes());
        shstrtab.push(0);
    }

    let mut body = vec![0u8; 64];
    let shstrtab_off = body.len() as u64;
    body.extend_from_slice(&shstrtab);

    let mut section_offs = Vec::with_capacity(extra_sections.len());
    for sec in extra_sections {
        body.resize((body.len() + 7) & !7, 0);
        section_offs.push(body.len() as u64);
        body.extend_from_slice(sec.data);
    }

    body.resize((body.len() + 7) & !7, 0);
    let shoff = body.len() as u64;
    let shnum = (2 + extra_sections.len()) as u16;

    // [0] SHT_NULL
    body.extend_from_slice(&[0u8; 64]);

    // [1] .shstrtab (SHT_STRTAB = 3)
    push_elf64_shdr(
        &mut body,
        little_endian,
        shstrtab_name_off,
        3,
        0,
        shstrtab_off,
        shstrtab.len() as u64,
    );

    // [2..] caller-defined sections
    for (idx, sec) in extra_sections.iter().enumerate() {
        push_elf64_shdr(
            &mut body,
            little_endian,
            section_name_offs[idx],
            sec.sh_type,
            sec.sh_flags,
            section_offs[idx],
            sec.data.len() as u64,
        );
    }

    // Write Elf64_Ehdr at offset 0.
    let mut ehdr = Vec::with_capacity(64);
    ehdr.extend_from_slice(&[0x7F, b'E', b'L', b'F']);
    ehdr.push(2); // ELFCLASS64
    ehdr.push(if little_endian { 1 } else { 2 });
    ehdr.push(1); // EV_CURRENT
    ehdr.push(0); // EI_OSABI
    ehdr.extend_from_slice(&[0u8; 8]);
    push_u16(&mut ehdr, e_type, little_endian);
    push_u16(&mut ehdr, e_machine, little_endian);
    push_u32(&mut ehdr, 1, little_endian); // e_version
    push_u64(&mut ehdr, 0, little_endian); // e_entry
    push_u64(&mut ehdr, 0, little_endian); // e_phoff
    push_u64(&mut ehdr, shoff, little_endian); // e_shoff
    push_u32(&mut ehdr, 0, little_endian); // e_flags
    push_u16(&mut ehdr, 64, little_endian); // e_ehsize
    push_u16(&mut ehdr, 0, little_endian); // e_phentsize
    push_u16(&mut ehdr, 0, little_endian); // e_phnum
    push_u16(&mut ehdr, 64, little_endian); // e_shentsize
    push_u16(&mut ehdr, shnum, little_endian); // e_shnum
    push_u16(&mut ehdr, 1, little_endian); // e_shstrndx = .shstrtab
    assert_eq!(ehdr.len(), 64);
    body[..64].copy_from_slice(&ehdr);
    body
}

fn push_elf64_shdr(
    buf: &mut Vec<u8>,
    little_endian: bool,
    sh_name: u32,
    sh_type: u32,
    sh_flags: u64,
    sh_offset: u64,
    sh_size: u64,
) {
    push_u32(buf, sh_name, little_endian);
    push_u32(buf, sh_type, little_endian);
    push_u64(buf, sh_flags, little_endian);
    push_u64(buf, 0, little_endian); // sh_addr
    push_u64(buf, sh_offset, little_endian);
    push_u64(buf, sh_size, little_endian);
    push_u32(buf, 0, little_endian); // sh_link
    push_u32(buf, 0, little_endian); // sh_info
    push_u64(buf, 1, little_endian); // sh_addralign
    push_u64(buf, 0, little_endian); // sh_entsize
}

fn build_synthetic_elf32_arm() -> Vec<u8> {
    let shstrtab = b"\0.shstrtab\0";
    let mut body = vec![0u8; 52];
    let shstrtab_off = body.len() as u32;
    body.extend_from_slice(shstrtab);
    body.resize((body.len() + 3) & !3, 0);
    let shoff = body.len() as u32;

    // [0] SHT_NULL (40 bytes)
    body.extend_from_slice(&[0u8; 40]);
    // [1] .shstrtab (SHT_STRTAB = 3)
    for word in [
        1u32,
        3,
        0,
        0,
        shstrtab_off,
        shstrtab.len() as u32,
        0,
        0,
        1,
        0,
    ] {
        body.extend_from_slice(&word.to_le_bytes());
    }

    let mut ehdr = Vec::with_capacity(52);
    ehdr.extend_from_slice(&[0x7F, b'E', b'L', b'F', 1, 1, 1, 0]);
    ehdr.extend_from_slice(&[0u8; 8]);
    ehdr.extend_from_slice(&1u16.to_le_bytes()); // ET_REL
    ehdr.extend_from_slice(&40u16.to_le_bytes()); // EM_ARM
    ehdr.extend_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    ehdr.extend_from_slice(&0u32.to_le_bytes()); // e_entry
    ehdr.extend_from_slice(&0u32.to_le_bytes()); // e_phoff
    ehdr.extend_from_slice(&shoff.to_le_bytes()); // e_shoff
    ehdr.extend_from_slice(&0u32.to_le_bytes()); // e_flags
    ehdr.extend_from_slice(&52u16.to_le_bytes()); // e_ehsize
    ehdr.extend_from_slice(&0u16.to_le_bytes()); // e_phentsize
    ehdr.extend_from_slice(&0u16.to_le_bytes()); // e_phnum
    ehdr.extend_from_slice(&40u16.to_le_bytes()); // e_shentsize
    ehdr.extend_from_slice(&2u16.to_le_bytes()); // e_shnum
    ehdr.extend_from_slice(&1u16.to_le_bytes()); // e_shstrndx
    assert_eq!(ehdr.len(), 52);
    body[..52].copy_from_slice(&ehdr);
    body
}

fn build_modinfo_bytes(entries: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for entry in entries {
        out.extend_from_slice(entry.as_bytes());
        out.push(0);
        // Simulate compiler NUL alignment padding between .modinfo records.
        out.push(0);
    }
    out
}

fn build_valid_aarch64_ko(modinfo_entries: &[&str]) -> Vec<u8> {
    let modinfo = build_modinfo_bytes(modinfo_entries);
    let sec = Elf64SectionSpec {
        name: ".modinfo",
        sh_type: 1, // SHT_PROGBITS
        sh_flags: 0,
        data: &modinfo,
    };
    build_synthetic_elf64(true, 1, 183, &[sec])
}

fn append_synthetic_signature_trailer(elf: &mut Vec<u8>, sig_bytes_len: u32) {
    // Opaque synthetic bytes only; never cryptographic keys or real signatures.
    elf.extend(std::iter::repeat_n(0xA5u8, sig_bytes_len as usize));
    let mut hdr = [0u8; 12];
    hdr[2] = 2; // PKEY_ID_PKCS7
    hdr[8..12].copy_from_slice(&sig_bytes_len.to_be_bytes());
    elf.extend_from_slice(&hdr);
    elf.extend_from_slice(b"~Module signature appended~\n");
}

#[test]
fn clap_args_enforce_paired_module_and_release_and_direct_call_guard() {
    let parsed_cfg_only =
        TestKernelCli::try_parse_from(["test", "--config", "/tmp/resolved.config"])
            .expect("--config alone should parse");
    assert_eq!(
        parsed_cfg_only.args.config,
        PathBuf::from("/tmp/resolved.config")
    );
    assert!(parsed_cfg_only.args.module.is_none());
    assert!(parsed_cfg_only.args.release.is_none());

    let parsed_full = TestKernelCli::try_parse_from([
        "test",
        "--config",
        "/tmp/resolved.config",
        "--module",
        "/tmp/sample.ko",
        "--release",
        "7.2.0-pico4",
    ])
    .expect("--config + --module + --release should parse");
    assert_eq!(
        parsed_full.args.module,
        Some(PathBuf::from("/tmp/sample.ko"))
    );
    assert_eq!(parsed_full.args.release.as_deref(), Some("7.2.0-pico4"));

    assert!(
        TestKernelCli::try_parse_from([
            "test",
            "--config",
            "/tmp/resolved.config",
            "--module",
            "/tmp/sample.ko",
        ])
        .is_err(),
        "--module without --release must be rejected by clap"
    );
    assert!(
        TestKernelCli::try_parse_from([
            "test",
            "--config",
            "/tmp/resolved.config",
            "--release",
            "7.2.0-pico4",
        ])
        .is_err(),
        "--release without --module must be rejected by clap"
    );

    // Direct Rust library callers bypassing clap must also be rejected cleanly.
    let tmp = tempdir().expect("tempdir");
    let cfg = tmp.path().join("resolved.config");
    write_file(&cfg, build_resolved_pico4_rust_config(&[], &[]).as_bytes());

    let err_mod_only = kernel::check(&CheckArgs {
        config: cfg.clone(),
        module: Some(tmp.path().join("sample.ko")),
        release: None,
    })
    .expect_err("module without release must error");
    assert_eq!(err_mod_only.code(), "kernel_invalid_args");

    let err_rel_only = kernel::check(&CheckArgs {
        config: cfg,
        module: None,
        release: Some("7.2.0-pico4".to_owned()),
    })
    .expect_err("release without module must error");
    assert_eq!(err_rel_only.code(), "kernel_invalid_args");
}

#[test]
fn resolved_linux_72_arm64_rust_config_passes_and_summarizes_drivers() {
    let tmp = tempdir().expect("tempdir");
    let cfg_text = build_resolved_pico4_rust_config(&[], &[]);
    let cfg_path = tmp.path().join("resolved.config");
    write_file(&cfg_path, cfg_text.as_bytes());

    let report = kernel::check(&CheckArgs {
        config: cfg_path,
        module: None,
        release: None,
    })
    .expect("resolved config check succeeds");

    assert!(report.passed);
    assert_eq!(report.exit_code(), 0);
    assert_eq!(report.schema_version, KERNEL_CHECK_SCHEMA_VERSION);
    assert_eq!(report.scope, KERNEL_CHECK_SCOPE);
    assert!(!report.module_loading_authorized);
    assert!(!report.signature_authenticated);
    assert!(!report.rust_authorship_proven);
    assert!(report.failed_checks.is_empty());
    assert!(report.module.is_none());

    assert!(report.config.passed);
    assert!(report.config.resolved_dotconfig);
    assert_eq!(report.config.header_arch, KernelArch::Arm64);
    assert_eq!(
        report.config.kernel_version,
        Some(KernelVersion {
            major: 7,
            minor: 2,
            patch: Some(0),
        })
    );
    assert_eq!(report.config.toolchain, ToolchainKind::Clang);
    assert_eq!(report.config.config_rust, ConfigState::Builtin);
    assert_eq!(report.config.config_have_rust, ConfigState::Builtin);
    assert_eq!(report.config.config_rustc_version, Some(109_200));
    assert_eq!(report.config.config_modules, ConfigState::Builtin);
    assert_eq!(report.config.sha256, sha256_hex(cfg_text.as_bytes()));

    let dc = &report.driver_coverage;
    assert!(dc.all_required_satisfied);
    assert!(dc.all_required_builtin);
    assert!(dc.all_recommended_satisfied);
    assert_eq!(dc.required_subsystems_total, 11);
    assert_eq!(dc.required_subsystems_satisfied, 11);
    assert_eq!(dc.recommended_subsystems_total, 4);
    assert_eq!(dc.recommended_subsystems_satisfied, 4);
    assert_eq!(dc.required_symbols_missing, 0);
    assert_eq!(dc.conflicting_symbols_enabled, 0);
    assert_eq!(dc.custom_frico_driver_gap_count, 0);

    let text = report.render_text();
    assert!(text.contains("kernel check: PASS"));
    assert!(text.contains("module_loading_authorized=false"));
    assert!(text.contains("signature_authenticated=false"));
    assert!(text.contains("rust_authorship_proven=false"));

    let json_val = serde_json::to_value(&report).expect("serialize report");
    assert_eq!(json_val["passed"], serde_json::Value::Bool(true));
    assert_eq!(
        json_val["module_loading_authorized"],
        serde_json::Value::Bool(false)
    );

    // Modular (=m) board driver satisfies driver coverage while distinguishing builtin_all=false,
    // and optional Rust abstractions / BTF-off configs do not require impossible conditional flags.
    let mod_cfg = build_resolved_pico4_rust_config(
        &[
            "CONFIG_ATH11K=m",
            "CONFIG_ATH11K_PCI=m",
            "# CONFIG_DEBUG_INFO_BTF is not set",
        ],
        &[
            "CONFIG_ATH11K",
            "CONFIG_ATH11K_PCI",
            "CONFIG_DEBUG_INFO_BTF",
            "CONFIG_PAHOLE_HAS_LANG_EXCLUDE",
            "CONFIG_RUST_IS_AVAILABLE",
            "CONFIG_RUSTC_SUPPORTS_ARM64",
            "CONFIG_BINDGEN_VERSION",
        ],
    );
    let mod_cfg_path = tmp.path().join("modular.config");
    write_file(&mod_cfg_path, mod_cfg.as_bytes());
    let mod_rep = kernel::check(&CheckArgs {
        config: mod_cfg_path,
        module: None,
        release: None,
    })
    .expect("modular resolved config succeeds");
    assert!(mod_rep.passed);
    assert!(mod_rep.driver_coverage.all_required_satisfied);
    assert!(!mod_rep.driver_coverage.all_required_builtin);
    assert_eq!(mod_rep.driver_coverage.required_symbols_module, 2);
}

#[test]
fn rejects_fragments_unresolved_merges_wrong_arch_old_kernels_and_rust_gates() {
    let tmp = tempdir().expect("tempdir");

    // 1. Bare Kconfig fragment request (CONFIG_RUST=y alone) must fail.
    let frag_path = tmp.path().join("rust.fragment");
    write_file(&frag_path, b"CONFIG_RUST=y\nCONFIG_MODULES=y\n");
    let frag_rep = kernel::check(&CheckArgs {
        config: frag_path,
        module: None,
        release: None,
    })
    .expect("fragment returns failed report");
    assert!(!frag_rep.passed);
    assert_eq!(frag_rep.exit_code(), 2);
    assert!(!frag_rep.config.resolved_dotconfig);
    assert!(frag_rep.failed_checks.contains(&"not_resolved_dotconfig"));
    assert!(frag_rep.failed_checks.contains(&"kernel_version_missing"));

    // 2. Unresolved textual merge header (as produced by merge-config) must fail.
    let merge_cfg = build_resolved_pico4_rust_config(&[], &[]).replace(
        "# Linux/arm64 7.2.0 Kernel Configuration",
        "# Linux/arm64 7.2.0 Kernel Configuration (unresolved textual merge)",
    );
    let merge_path = tmp.path().join("merged.config");
    write_file(&merge_path, merge_cfg.as_bytes());
    let merge_rep = kernel::check(&CheckArgs {
        config: merge_path,
        module: None,
        release: None,
    })
    .expect("unresolved merge returns failed report");
    assert!(!merge_rep.passed);
    assert!(
        merge_rep
            .failed_checks
            .contains(&"unresolved_textual_merge_config")
    );
    assert!(!merge_rep.config.resolved_dotconfig);

    // 3. Kernel version below 7.2 (both 4.19.81 and 6.12.0) must fail.
    for old_ver in ["4.19.81", "6.12.0"] {
        let old_cfg = build_resolved_pico4_rust_config(&[], &[]).replace("7.2.0", old_ver);
        let p = tmp.path().join(format!("old-{old_ver}.config"));
        write_file(&p, old_cfg.as_bytes());
        let rep = kernel::check(&CheckArgs {
            config: p,
            module: None,
            release: None,
        })
        .expect("old version returns failed report");
        assert!(!rep.passed);
        assert!(rep.failed_checks.contains(&"kernel_version_below_7_2"));
    }

    // 4. Wrong architecture (x86_64) & big endian ARM64 must fail.
    let x86_cfg = build_resolved_pico4_rust_config(&["CONFIG_X86_64=y"], &["CONFIG_ARM64"])
        .replace("Linux/arm64", "Linux/x86_64");
    let x86_path = tmp.path().join("x86.config");
    write_file(&x86_path, x86_cfg.as_bytes());
    let x86_rep = kernel::check(&CheckArgs {
        config: x86_path,
        module: None,
        release: None,
    })
    .expect("x86 config returns failed report");
    assert!(!x86_rep.passed);
    assert_eq!(x86_rep.config.header_arch, KernelArch::X86_64);
    assert!(x86_rep.failed_checks.contains(&"target_arch_not_arm64"));
    assert!(
        x86_rep
            .failed_checks
            .contains(&"conflicting_architecture_keys")
    );

    let be_cfg =
        build_resolved_pico4_rust_config(&["CONFIG_CPU_BIG_ENDIAN=y"], &["CONFIG_CPU_BIG_ENDIAN"]);
    let be_path = tmp.path().join("be.config");
    write_file(&be_path, be_cfg.as_bytes());
    let be_rep = kernel::check(&CheckArgs {
        config: be_path,
        module: None,
        release: None,
    })
    .expect("big-endian config returns failed report");
    assert!(!be_rep.passed);
    assert!(
        be_rep
            .failed_checks
            .contains(&"big_endian_unsupported_for_rust")
    );

    // 5. Rust unavailable / disabled / conflicting Linux 7.2 init/Kconfig gates must fail.
    let bad_gates_cfg = build_resolved_pico4_rust_config(
        &[
            "# CONFIG_HAVE_RUST is not set",
            "# CONFIG_RUST is not set",
            "CONFIG_RUSTC_VERSION=0",
            "CONFIG_BINDGEN_VERSION=0",
            "# CONFIG_MODULES is not set",
            "CONFIG_MODVERSIONS=y",
            "CONFIG_LTO_CLANG_THIN=y",
            "# CONFIG_PAHOLE_HAS_LANG_EXCLUDE is not set",
            "CONFIG_RANDSTRUCT=y",
            "CONFIG_CFI=y",
            "CONFIG_KASAN=y",
            "CONFIG_CC_IS_GCC=y",
        ],
        &[
            "CONFIG_HAVE_RUST",
            "CONFIG_RUST",
            "CONFIG_RUSTC_VERSION",
            "CONFIG_BINDGEN_VERSION",
            "CONFIG_MODULES",
            "CONFIG_LTO_CLANG_THIN",
            "CONFIG_PAHOLE_HAS_LANG_EXCLUDE",
            "CONFIG_RANDSTRUCT",
            "CONFIG_CC_IS_CLANG",
        ],
    );
    let bad_gates_path = tmp.path().join("bad-gates.config");
    write_file(&bad_gates_path, bad_gates_cfg.as_bytes());
    let bg = kernel::check(&CheckArgs {
        config: bad_gates_path,
        module: None,
        release: None,
    })
    .expect("bad gates config returns failed report");
    assert!(!bg.passed);
    for expected_fail in [
        "config_have_rust_missing_or_disabled",
        "config_rust_not_enabled",
        "config_rustc_version_zero_or_unavailable",
        "config_bindgen_version_zero_or_unavailable",
        "config_modules_not_enabled",
        "rust_gate_modversions_requires_gendwarfksyms",
        "rust_gate_btf_incompatible_with_lto",
        "rust_gate_btf_requires_pahole_lang_exclude",
        "rust_gate_randstruct_incompatible",
        "rust_gate_kasan_requires_clang",
        "rust_gate_cfi_requires_rustc_normalize",
    ] {
        assert!(
            bg.failed_checks.contains(&expected_fail),
            "expected failure {expected_fail}, got {:?}",
            bg.failed_checks
        );
    }

    // 6. Conflicting duplicate keys, conflicting IRIS driver, and missing required board driver must fail.
    let conflict_cfg = build_resolved_pico4_rust_config(
        &["# CONFIG_RUST is not set", "CONFIG_VIDEO_QCOM_IRIS=y"],
        &["CONFIG_VIDEO_QCOM_IRIS", "CONFIG_DRM_PANEL_PICO4_LS026B3SA"],
    );
    let conflict_path = tmp.path().join("conflict.config");
    write_file(&conflict_path, conflict_cfg.as_bytes());
    let conf_rep = kernel::check(&CheckArgs {
        config: conflict_path,
        module: None,
        release: None,
    })
    .expect("conflicting config returns failed report");
    assert!(!conf_rep.passed);
    assert_eq!(conf_rep.config.conflicting_duplicate_keys, 1);
    assert!(
        conf_rep
            .failed_checks
            .contains(&"conflicting_duplicate_kconfig_keys")
    );
    assert!(
        conf_rep
            .failed_checks
            .contains(&"missing_required_board_drivers")
    );
    assert!(
        conf_rep
            .failed_checks
            .contains(&"conflicting_board_drivers")
    );
    let venus = conf_rep
        .driver_coverage
        .subsystems
        .iter()
        .find(|s| s.id == "video-codec-venus")
        .expect("venus subsystem");
    assert_eq!(venus.status, SubsystemKconfigStatus::Conflict);

    // 8. PICO 4 requires positive CONFIG_ARM64_4K_PAGES=y; refuse 16K, 64K, missing, disabled, and conflicting page sizes.
    for (fname, extra, drop, expected_check) in [
        (
            "page-16k.config",
            &["CONFIG_ARM64_16K_PAGES=y"][..],
            &["CONFIG_ARM64_4K_PAGES"][..],
            "unsupported_arm64_page_size_not_4k",
        ),
        (
            "page-64k.config",
            &["CONFIG_ARM64_64K_PAGES=y"][..],
            &["CONFIG_ARM64_4K_PAGES"][..],
            "unsupported_arm64_page_size_not_4k",
        ),
        (
            "page-missing-4k.config",
            &[][..],
            &["CONFIG_ARM64_4K_PAGES"][..],
            "config_arm64_4k_pages_not_enabled",
        ),
        (
            "page-disabled-4k.config",
            &["# CONFIG_ARM64_4K_PAGES is not set"][..],
            &["CONFIG_ARM64_4K_PAGES"][..],
            "config_arm64_4k_pages_not_enabled",
        ),
        (
            "page-conflict-4k-16k.config",
            &["CONFIG_ARM64_16K_PAGES=y"][..],
            &[][..],
            "conflicting_arm64_page_size_keys",
        ),
    ] {
        let p = tmp.path().join(fname);
        write_file(&p, build_resolved_pico4_rust_config(extra, drop).as_bytes());
        let rep = kernel::check(&CheckArgs {
            config: p,
            module: None,
            release: None,
        })
        .expect("invalid page size config returns failed report");
        assert!(!rep.passed, "{fname} must fail");
        assert_eq!(rep.exit_code(), 2, "{fname} must exit 2");
        assert!(
            rep.failed_checks.contains(&expected_check),
            "{fname} missing {expected_check}: {:?}",
            rep.failed_checks
        );
    }

    // 7. Missing recommended driver only warns (does not fail required gate).
    let rec_drop_cfg = build_resolved_pico4_rust_config(&[], &["CONFIG_VIDEO_PICO4_IMX471"]);
    let rec_drop_path = tmp.path().join("drop-recommended.config");
    write_file(&rec_drop_path, rec_drop_cfg.as_bytes());
    let rec_rep = kernel::check(&CheckArgs {
        config: rec_drop_path,
        module: None,
        release: None,
    })
    .expect("missing recommended driver still passes required gate");
    assert!(rec_rep.passed);
    assert!(!rec_rep.driver_coverage.all_recommended_satisfied);
    assert!(
        rec_rep
            .warnings
            .iter()
            .any(|w| w.code == "recommended_board_drivers_incomplete")
    );
}

#[test]
fn valid_aarch64_ko_and_signature_marker_vs_trust_policy() {
    let tmp = tempdir().expect("tempdir");
    let cfg_path = tmp.path().join("resolved.config");
    write_file(
        &cfg_path,
        build_resolved_pico4_rust_config(&[], &[]).as_bytes(),
    );

    let ko_bytes = build_valid_aarch64_ko(&[
        "name=rust_sample_mod",
        "vermagic=7.2.0-pico4 SMP preempt mod_unload aarch64 ",
        "license=Dual MIT/GPL",
        "depends=",
        "description=Synthetic line 1\nline 2",
    ]);
    let ko_path = tmp.path().join("rust_sample_mod.ko");
    write_file(&ko_path, &ko_bytes);

    let rep = kernel::check(&CheckArgs {
        config: cfg_path,
        module: Some(ko_path.clone()),
        release: Some("7.2.0-pico4".to_owned()),
    })
    .expect("valid aarch64 .ko check succeeds");

    assert!(rep.passed);
    assert_eq!(rep.exit_code(), 0);
    assert!(!rep.module_loading_authorized);
    assert!(!rep.signature_authenticated);
    assert!(!rep.rust_authorship_proven);

    let m = rep.module.as_ref().expect("module report present");
    assert!(m.passed);
    assert_eq!(m.elf_class, ElfClass::Elf64);
    assert_eq!(m.elf_endianness, ElfEndianness::Little);
    assert_eq!(m.elf_type, ElfKind::Relocatable);
    assert_eq!(m.elf_machine, ElfMachine::Aarch64);
    assert!(m.modinfo_present);
    assert!(!m.modinfo_compressed);
    assert_eq!(m.modinfo_entry_count, 5);
    assert_eq!(m.module_name_status, ModinfoFieldStatus::Valid);
    assert_eq!(m.module_name_length, Some("rust_sample_mod".len()));
    assert_eq!(m.vermagic_status, VermagicStatus::MatchesRelease);
    assert_eq!(m.vermagic_has_aarch64_token, Some(true));
    assert_eq!(m.license_status, LicenseStatus::GplCompatible);
    assert_eq!(m.license_class, Some(ModuleLicenseClass::DualMitGpl));
    assert!(!m.signature.appended_signature_marker_present);
    assert!(!m.signature.signature_authenticated);
    assert_eq!(
        m.signature.trust_state,
        SignatureTrustState::NotRequiredNoMarker
    );
    assert!(!m.rust_authorship_proven);
    assert_eq!(m.sha256, sha256_hex(&ko_bytes));

    // Under CONFIG_MODULE_SIG_FORCE=y: unsigned .ko MUST fail; marker-present .ko passes static
    // check while explicitly reporting unevaluated trust (signature_authenticated=false).
    let sig_force_cfg = build_resolved_pico4_rust_config(
        &["CONFIG_MODULE_SIG_FORCE=y"],
        &["CONFIG_MODULE_SIG_FORCE"],
    );
    let sig_force_path = tmp.path().join("sig-force.config");
    write_file(&sig_force_path, sig_force_cfg.as_bytes());

    let unsigned_rep = kernel::check(&CheckArgs {
        config: sig_force_path.clone(),
        module: Some(ko_path),
        release: Some("7.2.0-pico4".to_owned()),
    })
    .expect("unsigned module under sig_force returns failed report");
    assert!(!unsigned_rep.passed);
    assert_eq!(unsigned_rep.exit_code(), 2);
    assert!(
        unsigned_rep
            .failed_checks
            .contains(&"module_signature_marker_missing_under_sig_force")
    );
    let um = unsigned_rep.module.as_ref().expect("module report");
    assert_eq!(
        um.signature.trust_state,
        SignatureTrustState::RequiredByConfigMarkerMissing
    );
    assert!(!um.signature.signature_authenticated);

    let mut signed_bytes = ko_bytes;
    append_synthetic_signature_trailer(&mut signed_bytes, 64);
    let signed_ko_path = tmp.path().join("signed_marker.ko");
    write_file(&signed_ko_path, &signed_bytes);

    let signed_rep = kernel::check(&CheckArgs {
        config: sig_force_path,
        module: Some(signed_ko_path),
        release: Some("7.2.0-pico4".to_owned()),
    })
    .expect("marker-present module under sig_force succeeds statically");
    assert!(signed_rep.passed);
    assert!(!signed_rep.signature_authenticated);
    assert!(!signed_rep.module_loading_authorized);
    let sm = signed_rep.module.as_ref().expect("module report");
    assert!(sm.signature.appended_signature_marker_present);
    assert!(!sm.signature.signature_authenticated);
    assert_eq!(
        sm.signature.trust_state,
        SignatureTrustState::RequiredByConfigMarkerPresentTrustUnevaluated
    );
    assert!(
        signed_rep
            .warnings
            .iter()
            .any(|w| w.code == "module_signature_trust_unevaluated")
    );
}

#[test]
fn rejects_malformed_compressed_wrong_cpu_release_license_and_trailer_modules() {
    let tmp = tempdir().expect("tempdir");
    let cfg_path = tmp.path().join("resolved.config");
    write_file(
        &cfg_path,
        build_resolved_pico4_rust_config(&[], &[]).as_bytes(),
    );

    // 1. Compressed containers (.ko.gz, .ko.xz, .ko.zst) rejected with explicit error.
    for (fname, magic) in [
        ("mod.ko.gz", &[0x1Fu8, 0x8B, 0x08, 0x00][..]),
        ("mod.ko.xz", &[0xFDu8, 0x37, 0x7A, 0x58, 0x5A, 0x00][..]),
        ("mod.ko.zst", &[0x28u8, 0xB5, 0x2F, 0xFD, 0x00, 0x00][..]),
    ] {
        let p = tmp.path().join(fname);
        write_file(&p, magic);
        let err = kernel::check(&CheckArgs {
            config: cfg_path.clone(),
            module: Some(p),
            release: Some("7.2.0-pico4".to_owned()),
        })
        .expect_err("compressed module must fail");
        assert_eq!(err.code(), "kernel_compressed_module_unsupported");
    }

    // 2. Non-ELF / truncated ELF rejected with kernel_invalid_elf.
    for (fname, payload) in [
        ("junk.ko", b"not an elf binary at all".as_slice()),
        ("trunc.ko", &[0x7F, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0][..]),
    ] {
        let p = tmp.path().join(fname);
        write_file(&p, payload);
        let err = kernel::check(&CheckArgs {
            config: cfg_path.clone(),
            module: Some(p),
            release: Some("7.2.0-pico4".to_owned()),
        })
        .expect_err("malformed elf must fail");
        assert_eq!(err.code(), "kernel_invalid_elf");
    }

    // 3. ELF32 ARM, ELF64 Big Endian, ELF64 x86_64, ELF64 ET_EXEC, compressed .modinfo, missing .modinfo.
    let valid_modinfo = build_modinfo_bytes(&[
        "name=sample",
        "vermagic=7.2.0-pico4 SMP preempt mod_unload aarch64",
        "license=GPL",
    ]);
    let cases: Vec<(&str, Vec<u8>, &str)> = vec![
        (
            "arm32.ko",
            build_synthetic_elf32_arm(),
            "module_elf_class_64",
        ),
        (
            "be64.ko",
            build_synthetic_elf64(
                false,
                1,
                183,
                &[Elf64SectionSpec {
                    name: ".modinfo",
                    sh_type: 1,
                    sh_flags: 0,
                    data: &valid_modinfo,
                }],
            ),
            "module_elf_little_endian",
        ),
        (
            "x86_64.ko",
            build_synthetic_elf64(
                true,
                1,
                62,
                &[Elf64SectionSpec {
                    name: ".modinfo",
                    sh_type: 1,
                    sh_flags: 0,
                    data: &valid_modinfo,
                }],
            ),
            "module_elf_machine_aarch64",
        ),
        (
            "exec.ko",
            build_synthetic_elf64(
                true,
                2,
                183,
                &[Elf64SectionSpec {
                    name: ".modinfo",
                    sh_type: 1,
                    sh_flags: 0,
                    data: &valid_modinfo,
                }],
            ),
            "module_elf_type_relocatable",
        ),
        (
            "compressed_modinfo.ko",
            build_synthetic_elf64(
                true,
                1,
                183,
                &[Elf64SectionSpec {
                    name: ".modinfo",
                    sh_type: 1,
                    sh_flags: 1 << 11, // SHF_COMPRESSED
                    data: &valid_modinfo,
                }],
            ),
            "module_compressed_modinfo_unsupported",
        ),
        (
            "no_modinfo.ko",
            build_synthetic_elf64(true, 1, 183, &[]),
            "module_modinfo_missing",
        ),
        (
            "dup_modinfo.ko",
            build_synthetic_elf64(
                true,
                1,
                183,
                &[
                    Elf64SectionSpec {
                        name: ".modinfo",
                        sh_type: 1,
                        sh_flags: 0,
                        data: &valid_modinfo,
                    },
                    Elf64SectionSpec {
                        name: ".modinfo",
                        sh_type: 1,
                        sh_flags: 0,
                        data: &valid_modinfo,
                    },
                ],
            ),
            "module_duplicate_modinfo_section",
        ),
    ];

    for (fname, bytes, expected_check) in cases {
        let p = tmp.path().join(fname);
        write_file(&p, &bytes);
        let rep = kernel::check(&CheckArgs {
            config: cfg_path.clone(),
            module: Some(p),
            release: Some("7.2.0-pico4".to_owned()),
        })
        .expect("structural elf mismatch returns failed report");
        assert!(!rep.passed, "expected {fname} to fail");
        assert_eq!(rep.exit_code(), 2);
        assert!(
            rep.failed_checks.contains(&expected_check),
            "case {fname}: expected {expected_check}, got {:?}",
            rep.failed_checks
        );
    }

    // 4. Exact vermagic first-token release mismatch (prefix trap 7.2.0-pico40 vs 7.2.0-pico4),
    //    conflicting arch token, MIT-only license, Proprietary license, invalid/missing name, malformed sig.
    let modinfo_negatives: &[(&str, &[&str], &str)] = &[
        (
            "prefix_trap.ko",
            &[
                "name=sample",
                "vermagic=7.2.0-pico40 SMP preempt mod_unload aarch64",
                "license=GPL",
            ],
            "module_vermagic_release_mismatch",
        ),
        (
            "leading_ws_vermagic.ko",
            &[
                "name=sample",
                "vermagic= 7.2.0-pico4 SMP aarch64",
                "license=GPL",
            ],
            "module_vermagic_malformed",
        ),
        (
            "x86_vermagic_token.ko",
            &[
                "name=sample",
                "vermagic=7.2.0-pico4 SMP x86_64",
                "license=GPL",
            ],
            "module_vermagic_arch_mismatch",
        ),
        (
            "mit_only_license.ko",
            &[
                "name=sample",
                "vermagic=7.2.0-pico4 SMP mod_unload aarch64",
                "license=MIT",
            ],
            "module_license_not_gpl_compatible",
        ),
        (
            "proprietary_license.ko",
            &[
                "name=sample",
                "vermagic=7.2.0-pico4 SMP mod_unload aarch64",
                "license=Proprietary",
            ],
            "module_license_not_gpl_compatible",
        ),
        (
            "missing_name.ko",
            &["vermagic=7.2.0-pico4 SMP mod_unload aarch64", "license=GPL"],
            "module_name_missing",
        ),
        (
            "bad_name.ko",
            &[
                "name=../escape",
                "vermagic=7.2.0-pico4 SMP mod_unload aarch64",
                "license=GPL",
            ],
            "module_name_invalid",
        ),
    ];

    for (fname, entries, expected_check) in modinfo_negatives {
        let p = tmp.path().join(fname);
        write_file(&p, &build_valid_aarch64_ko(entries));
        let rep = kernel::check(&CheckArgs {
            config: cfg_path.clone(),
            module: Some(p),
            release: Some("7.2.0-pico4".to_owned()),
        })
        .expect("modinfo mismatch returns failed report");
        assert!(!rep.passed, "expected {fname} to fail");
        assert!(
            rep.failed_checks.contains(expected_check),
            "case {fname}: expected {expected_check}, got {:?}",
            rep.failed_checks
        );
    }

    // 5. Malformed appended signature trailer (sig_len=0 with EOF magic) fails closed.
    let mut bad_sig_ko = build_valid_aarch64_ko(&[
        "name=sample",
        "vermagic=7.2.0-pico4 SMP mod_unload aarch64",
        "license=GPL",
    ]);
    bad_sig_ko.extend_from_slice(&[0u8; 12]);
    bad_sig_ko.extend_from_slice(b"~Module signature appended~\n");
    let bad_sig_path = tmp.path().join("bad_sig.ko");
    write_file(&bad_sig_path, &bad_sig_ko);
    let bad_sig_rep = kernel::check(&CheckArgs {
        config: cfg_path,
        module: Some(bad_sig_path),
        release: Some("7.2.0-pico4".to_owned()),
    })
    .expect("malformed signature trailer returns failed report");
    assert!(!bad_sig_rep.passed);
    assert!(
        bad_sig_rep
            .failed_checks
            .contains(&"module_signature_trailer_malformed")
    );
}

#[test]
fn confined_io_bounds_and_privacy_never_leak_paths_or_raw_data() {
    let tmp = tempdir().expect("tempdir");
    let secret_dir = tmp.path().join("SECRET_OWNER_KERNEL_DIR_991");
    fs::create_dir_all(&secret_dir).expect("mkdir secret dir");

    let cfg_text = build_resolved_pico4_rust_config(
        &[
            "# Comment with SECRET_CONFIG_COMMENT_777",
            "CONFIG_LOCALVERSION=\"-SECRET_LOCALVER_888\"",
        ],
        &[],
    );
    let cfg_path = secret_dir.join("PRIVATE_CONFIG_FILE_111.config");
    write_file(&cfg_path, cfg_text.as_bytes());

    let ko_bytes = build_valid_aarch64_ko(&[
        "name=SECRET_MODNAME_222",
        "vermagic=7.2.0-SECRET_REL_333 SMP mod_unload aarch64",
        "license=SECRET_PROPRIETARY_444",
        "author=Alice <alice@SECRET_DOMAIN_555.invalid>",
        "description=SECRET_DESCRIPTION_666",
    ]);
    let ko_path = secret_dir.join("PRIVATE_MODULE_FILE_444.ko");
    write_file(&ko_path, &ko_bytes);

    let sentinels = [
        "SECRET_OWNER_KERNEL_DIR_991",
        "PRIVATE_CONFIG_FILE_111",
        "PRIVATE_MODULE_FILE_444",
        "SECRET_CONFIG_COMMENT_777",
        "SECRET_LOCALVER_888",
        "SECRET_MODNAME_222",
        "SECRET_REL_333",
        "SECRET_PROPRIETARY_444",
        "SECRET_DOMAIN_555",
        "SECRET_DESCRIPTION_666",
    ];
    let assert_no_leak = |label: &str, text: &str| {
        for sentinel in sentinels {
            assert!(
                !text.contains(sentinel),
                "{label} leaked sentinel {sentinel}: {text}"
            );
        }
    };

    // Report JSON and text output must never leak any sentinel (even on failed checks).
    let rep = kernel::check(&CheckArgs {
        config: cfg_path.clone(),
        module: Some(ko_path.clone()),
        release: Some("7.2.0-OTHER_SENTINEL".to_owned()),
    })
    .expect("privacy check produces structured report");
    assert!(!rep.passed);
    let rep_json = serde_json::to_string_pretty(&rep).expect("serialize report");
    let rep_text = rep.render_text();
    assert_no_leak("report json", &rep_json);
    assert_no_leak("report text", &rep_text);
    assert!(!rep_json.contains("OTHER_SENTINEL"));
    assert!(!rep_text.contains("OTHER_SENTINEL"));

    // Error paths (missing file, symlink leaf, symlink parent, traversal, empty, bad release)
    // must never leak host paths or raw input text.
    let missing_err = kernel::check(&CheckArgs {
        config: secret_dir.join("MISSING_SECRET_FILE.config"),
        module: None,
        release: None,
    })
    .expect_err("missing config must error");
    assert_no_leak("missing error", &missing_err.to_string());
    assert!(!missing_err.to_string().contains("MISSING_SECRET_FILE"));

    let sym_cfg = secret_dir.join("sym.config");
    symlink(&cfg_path, &sym_cfg).expect("symlink config");
    let sym_err = kernel::check(&CheckArgs {
        config: sym_cfg,
        module: None,
        release: None,
    })
    .expect_err("symlink config must be refused");
    assert_eq!(sym_err.code(), "SYMLINK_PATH_REFUSED");
    assert_no_leak("symlink error", &sym_err.to_string());

    let sym_parent = tmp.path().join("sym_parent_dir");
    symlink(&secret_dir, &sym_parent).expect("symlink parent");
    assert!(
        kernel::check(&CheckArgs {
            config: sym_parent.join("PRIVATE_CONFIG_FILE_111.config"),
            module: None,
            release: None,
        })
        .is_err(),
        "symlink parent directory must be refused"
    );

    assert!(
        kernel::check(&CheckArgs {
            config: secret_dir
                .join("../SECRET_OWNER_KERNEL_DIR_991/PRIVATE_CONFIG_FILE_111.config"),
            module: None,
            release: None,
        })
        .is_err(),
        "path traversal must be refused"
    );

    let empty_cfg = secret_dir.join("empty.config");
    write_file(&empty_cfg, b"");
    let empty_err = kernel::check(&CheckArgs {
        config: empty_cfg,
        module: None,
        release: None,
    })
    .expect_err("empty config must fail");
    assert_eq!(empty_err.code(), "kernel_empty_config");

    let bad_rel_err = kernel::check(&CheckArgs {
        config: cfg_path,
        module: Some(ko_path),
        release: Some("7.2.0 SECRET_BAD_REL".to_owned()),
    })
    .expect_err("whitespace in release must fail");
    assert_eq!(bad_rel_err.code(), "kernel_invalid_release");
    assert!(!bad_rel_err.to_string().contains("SECRET_BAD_REL"));

    // Verify documented static bounds are non-zero and reasonable.
    assert_eq!(MAX_CONFIG_BYTES, 8 * 1024 * 1024);
    assert_eq!(MAX_MODULE_BYTES, 32 * 1024 * 1024);
}
