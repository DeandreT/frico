// SPDX-License-Identifier: MIT
//! Synthetic ELF and module metadata, license, and signing policy checks.

use device_tools::common::TextRender;
use device_tools::kernel::{
    self, CheckArgs, ElfClass, ElfEndianness, ElfKind, ElfMachine, LicenseStatus,
    ModinfoFieldStatus, ModuleLicenseClass, SignatureTrustState, VermagicStatus,
};

use super::{build_resolved_pico4_rust_config, sha256_hex, tempdir, write_file};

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

pub(super) fn build_valid_aarch64_ko(modinfo_entries: &[&str]) -> Vec<u8> {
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
