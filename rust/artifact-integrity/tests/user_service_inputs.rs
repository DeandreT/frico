// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Public API, standalone `#[path]` guest policy reuse, real 5-archive
//! acceptance, 16-ELF closure, and fail-closed refusal tests for
//! `artifact_integrity::user_service_inputs`.

#[allow(dead_code)]
#[path = "../src/user_service_inputs_policy.rs"]
mod standalone_guest_policy;

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, File};
use std::os::fd::AsFd;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
use std::process::Command;

use artifact_integrity::elf::{
    DT_NEEDED, DT_RPATH, DT_RUNPATH, DynamicEntry, EM_AARCH64, Header, PT_INTERP, Section, Segment,
    file_range, string_bytes,
};
use artifact_integrity::user_service_inputs::policy::{
    AGGREGATE_PAYLOAD_BYTES, AGGREGATE_PAYLOAD_SHA256, ARCHIVE_COUNT, ARCHIVE_PINS,
    BASE_PROFILE_REQUIRED, ELF_COUNT, MAX_PAYLOAD_BYTES, PayloadVerifyError, REGULAR_FILE_COUNT,
    REGULAR_FILES, ROLE_ID, SPEC_IDENTITY_SHA256, SYMLINK_COUNT, SYMLINKS, TOTAL_ENTRY_COUNT,
    compute_spec_identity_sha256, hex_encode, split_verified_payload, validate_policy_invariants,
    verify_concatenated_payload,
};
use artifact_integrity::user_service_inputs::{UserServiceInputError, collect_verified_payload};
use tempfile::tempdir;

const ET_DYN: u16 = 3;
const SHT_STRTAB: u32 = 3;
const SHT_DYNAMIC: u32 = 6;
const DT_SONAME: i64 = 14;

const ALLOWED_FOSS_LICENSES: &[&str] = &[
    "BSD-3-Clause",
    "CC0-1.0",
    "GPL-2.0-only",
    "GPL-2.0-or-later",
    "GPL-3.0-or-later",
    "LGPL-2.1-only",
    "LGPL-2.1-or-later",
    "MIT-0",
    "SISSL",
];

const PICO4_RUNTIME_BASE_SONAMES: &[&str] = &[
    "ld-linux-aarch64.so.1",
    "libaudit.so.1",
    "libblkid.so.1",
    "libc.so.6",
    "libcap.so.2",
    "libcrypt.so.2",
    "libcrypto.so.3",
    "libgcc_s.so.1",
    "libgssapi_krb5.so.2",
    "libm.so.6",
    "libmount.so.1",
    "libpam.so.0",
    "libsystemd.so.0",
];

const STOCK_EMPTY_PAM_CONFIGS: &[&str] = &[
    "etc/environment",
    "etc/security/access.conf",
    "etc/security/limits.conf",
    "etc/security/pam_env.conf",
    "etc/security/time.conf",
];

#[test]
fn compiled_policy_and_standalone_guest_path_module_agree_and_satisfy_invariants() {
    assert!(validate_policy_invariants());
    assert!(standalone_guest_policy::validate_policy_invariants());

    assert_eq!(ROLE_ID, "frico-user-service-foss-inputs-v1");
    assert_eq!(BASE_PROFILE_REQUIRED, "pico4-runtime");
    assert_eq!(ARCHIVE_COUNT, 5);
    assert_eq!(REGULAR_FILE_COUNT, 40);
    assert_eq!(SYMLINK_COUNT, 3);
    assert_eq!(TOTAL_ENTRY_COUNT, 43);
    assert_eq!(ELF_COUNT, 16);
    assert_eq!(AGGREGATE_PAYLOAD_BYTES, 1_781_734);
    assert_eq!(MAX_PAYLOAD_BYTES, AGGREGATE_PAYLOAD_BYTES);

    let computed_hex = hex_encode(&compute_spec_identity_sha256());
    assert_eq!(computed_hex, SPEC_IDENTITY_SHA256);
    assert_eq!(
        standalone_guest_policy::hex_encode(
            &standalone_guest_policy::compute_spec_identity_sha256()
        ),
        SPEC_IDENTITY_SHA256
    );
    assert_eq!(
        standalone_guest_policy::AGGREGATE_PAYLOAD_SHA256,
        AGGREGATE_PAYLOAD_SHA256
    );
    assert_eq!(
        standalone_guest_policy::SPEC_IDENTITY_SHA256,
        SPEC_IDENTITY_SHA256
    );

    // Confirm all 5 archive licenses are public FOSS licenses and exact per-archive counts match.
    let allowed: BTreeSet<&str> = ALLOWED_FOSS_LICENSES.iter().copied().collect();
    for pin in &ARCHIVE_PINS {
        assert!(!pin.licenses.is_empty());
        for &lic in pin.licenses {
            assert!(allowed.contains(lic), "unexpected license {lic}");
        }
    }

    let mut per_archive_counts = [0usize; ARCHIVE_COUNT];
    let mut roles = BTreeSet::new();
    for file in &REGULAR_FILES {
        per_archive_counts[file.archive_index] += 1;
        roles.insert(file.role);
        assert_ne!(file.path, "etc/shadow");
        assert!(!file.path.starts_with("home/"));
        assert!(!file.path.ends_with("unix_chkpwd"));
    }
    for link in &SYMLINKS {
        per_archive_counts[link.archive_index] += 1;
        roles.insert(link.role);
    }
    // systemd=16, pam=19, pambase=3, libnsl=2, libtirpc=3 -> 43 total.
    assert_eq!(per_archive_counts, [16, 19, 3, 2, 3]);
    assert!(roles.contains("system_user_manager_unit"));
    assert!(roles.contains("system_user_runtime_dir_unit"));
    assert!(roles.contains("pam_config_systemd_user"));
    assert!(roles.contains("pam_fail_closed_default_fallback"));
    assert!(roles.contains("user_broker_slice_required_by_dbus_broker"));
    assert!(roles.contains("license_notice_libtirpc"));
}

#[test]
fn payload_verifier_rejects_wrong_length_and_tampered_buffers() {
    assert_eq!(
        verify_concatenated_payload(&[]),
        Err(PayloadVerifyError::SizeMismatch {
            expected: AGGREGATE_PAYLOAD_BYTES,
            actual: 0,
        })
    );
    assert_eq!(
        standalone_guest_policy::verify_concatenated_payload(&vec![
            0u8;
            AGGREGATE_PAYLOAD_BYTES - 1
        ]),
        Err(standalone_guest_policy::PayloadVerifyError::SizeMismatch {
            expected: AGGREGATE_PAYLOAD_BYTES,
            actual: AGGREGATE_PAYLOAD_BYTES - 1,
        })
    );
    assert_eq!(
        verify_concatenated_payload(&vec![0u8; AGGREGATE_PAYLOAD_BYTES + 1]),
        Err(PayloadVerifyError::SizeMismatch {
            expected: AGGREGATE_PAYLOAD_BYTES,
            actual: AGGREGATE_PAYLOAD_BYTES + 1,
        })
    );
    assert_eq!(
        split_verified_payload(&vec![0u8; AGGREGATE_PAYLOAD_BYTES]),
        Err(PayloadVerifyError::AggregateDigestMismatch)
    );
}

#[test]
fn public_collector_refuses_non_dir_fd_missing_special_symlink_size_and_digest_errors() {
    let dir = tempdir().unwrap();

    // Non-directory BorrowedFd (regular file) -> InvalidDirectory.
    let reg_path = dir.path().join("not-a-dir");
    fs::write(&reg_path, b"x").unwrap();
    let reg_fd = File::open(&reg_path).unwrap();
    assert_eq!(
        collect_verified_payload(reg_fd.as_fd()),
        Err(UserServiceInputError::InvalidDirectory)
    );

    // Empty directory -> MissingArchive { archive_index: 0 }.
    let dir_fd = File::open(dir.path()).unwrap();
    assert_eq!(
        collect_verified_payload(dir_fd.as_fd()),
        Err(UserServiceInputError::MissingArchive { archive_index: 0 })
    );

    let first_archive = dir.path().join(ARCHIVE_PINS[0].filename);

    // Symlink at archive 0 -> UnsafeArchiveInput.
    symlink(&reg_path, &first_archive).unwrap();
    assert_eq!(
        collect_verified_payload(dir_fd.as_fd()),
        Err(UserServiceInputError::UnsafeArchiveInput { archive_index: 0 })
    );
    fs::remove_file(&first_archive).unwrap();

    // Directory at archive 0 -> UnsafeArchiveInput.
    fs::create_dir(&first_archive).unwrap();
    assert_eq!(
        collect_verified_payload(dir_fd.as_fd()),
        Err(UserServiceInputError::UnsafeArchiveInput { archive_index: 0 })
    );
    fs::remove_dir(&first_archive).unwrap();

    // FIFO special file at archive 0 -> UnsafeArchiveInput.
    let status = Command::new("/usr/bin/mkfifo")
        .arg(&first_archive)
        .status()
        .expect("mkfifo");
    assert!(status.success());
    assert_eq!(
        collect_verified_payload(dir_fd.as_fd()),
        Err(UserServiceInputError::UnsafeArchiveInput { archive_index: 0 })
    );
    fs::remove_file(&first_archive).unwrap();

    // Wrong size at archive 0 -> ArchiveSizeMismatch.
    fs::write(&first_archive, b"short").unwrap();
    assert_eq!(
        collect_verified_payload(dir_fd.as_fd()),
        Err(UserServiceInputError::ArchiveSizeMismatch { archive_index: 0 })
    );

    // Exact size but wrong bytes at archive 0 -> ArchiveDigestMismatch.
    let wrong = File::create(&first_archive).unwrap();
    wrong.set_len(ARCHIVE_PINS[0].size_bytes).unwrap();
    drop(wrong);
    assert_eq!(
        collect_verified_payload(dir_fd.as_fd()),
        Err(UserServiceInputError::ArchiveDigestMismatch { archive_index: 0 })
    );
}

fn inspect_aarch64_elf(bytes: &[u8]) -> (Option<String>, Vec<String>) {
    let header = Header::decode(bytes).expect("valid ELF64 header");
    assert_eq!(header.ident_version, 1);
    assert_eq!(header.version, 1);
    assert_eq!(header.machine, EM_AARCH64);
    assert_eq!(header.kind, ET_DYN);

    let ph_range = header
        .programs
        .range(bytes.len())
        .expect("program header table in bounds");
    let ph_stride = usize::from(header.programs.stride);
    assert!(ph_stride >= Segment::SIZE);
    for chunk in bytes[ph_range].chunks_exact(ph_stride) {
        let seg = Segment::decode(chunk).expect("valid program header");
        assert_ne!(seg.kind, PT_INTERP, "shared module must not set PT_INTERP");
    }

    let sh_range = header
        .sections
        .range(bytes.len())
        .expect("section header table in bounds");
    let sh_stride = usize::from(header.sections.stride);
    assert!(sh_stride >= Section::SIZE);
    let sections: Vec<Section> = bytes[sh_range]
        .chunks_exact(sh_stride)
        .map(|chunk| Section::decode(chunk).expect("valid section header"))
        .collect();

    let dyn_sec = sections
        .iter()
        .find(|s| s.kind == SHT_DYNAMIC)
        .expect("SHT_DYNAMIC section");
    let str_sec = sections
        .get(usize::try_from(dyn_sec.link).unwrap())
        .expect("linked strtab section");
    assert_eq!(str_sec.kind, SHT_STRTAB);

    let dyn_bytes = &bytes[file_range(dyn_sec.offset, dyn_sec.size, bytes.len()).unwrap()];
    let str_bytes = &bytes[file_range(str_sec.offset, str_sec.size, bytes.len()).unwrap()];
    let dyn_stride = usize::try_from(dyn_sec.entry_size).unwrap_or(DynamicEntry::SIZE);

    let mut soname = None;
    let mut needed = Vec::new();
    for entry in DynamicEntry::entries(dyn_bytes, dyn_stride) {
        assert_ne!(entry.tag, DT_RPATH, "unexpected DT_RPATH");
        assert_ne!(entry.tag, DT_RUNPATH, "unexpected DT_RUNPATH");
        if entry.tag == DT_SONAME || entry.tag == DT_NEEDED {
            let raw = string_bytes(str_bytes, entry.value, 256).expect("valid strtab string");
            let name = std::str::from_utf8(raw).expect("UTF-8 SONAME/DT_NEEDED");
            if entry.tag == DT_SONAME {
                soname = Some(name.to_owned());
            } else {
                needed.push(name.to_owned());
            }
        }
    }
    (soname, needed)
}

fn require_real_archives_dir() -> PathBuf {
    let raw = env::var_os("FRICO_USER_SERVICE_TEST_ARCHIVES_DIR").expect(
        "FRICO_USER_SERVICE_TEST_ARCHIVES_DIR must point to the directory holding the 5 pinned FOSS archives",
    );
    let path = PathBuf::from(raw);
    assert!(path.is_dir(), "archive directory missing: {path:?}");
    path
}

#[test]
#[ignore = "requires FRICO_USER_SERVICE_TEST_ARCHIVES_DIR with the 5 pinned FOSS archives"]
fn real_five_archives_produce_frozen_payload_and_verified_16_elf_closure() {
    let dir_path = require_real_archives_dir();
    let dir_fd = File::open(&dir_path).unwrap();

    let first = collect_verified_payload(dir_fd.as_fd()).expect("real 5 archives must pass");
    let second = collect_verified_payload(dir_fd.as_fd()).expect("second run must be identical");
    assert_eq!(first, second);
    assert_eq!(first.as_bytes().len(), AGGREGATE_PAYLOAD_BYTES);
    assert_eq!(first.payload_sha256().to_hex(), AGGREGATE_PAYLOAD_SHA256);
    assert_eq!(first.spec_identity_sha256().to_hex(), SPEC_IDENTITY_SHA256);
    assert_eq!(first.regular_file_count(), REGULAR_FILE_COUNT);
    assert_eq!(first.symlink_count(), SYMLINK_COUNT);

    // Guest-reusable #[path] module verifies and splits all 40 regular files with std + sha2 only.
    let slices = standalone_guest_policy::split_verified_payload(first.as_bytes())
        .expect("guest policy split must succeed");
    assert_eq!(slices.len(), REGULAR_FILE_COUNT);

    // Confirm single-bit tamper in the real payload is refused by the guest policy verifier.
    let mut tampered = first.as_bytes().to_vec();
    tampered[0] ^= 0x01;
    assert_eq!(
        standalone_guest_policy::verify_concatenated_payload(&tampered),
        Err(standalone_guest_policy::PayloadVerifyError::AggregateDigestMismatch)
    );

    // Verify all 16 AArch64 ELFs, 24 non-ELFs, empty stock PAM defaults, license file, and DT_NEEDED closure.
    let ram_sonames: BTreeSet<&str> = SYMLINKS
        .iter()
        .map(|link| link.path.rsplit_once('/').unwrap().1)
        .collect();
    let base_sonames: BTreeSet<&str> = PICO4_RUNTIME_BASE_SONAMES.iter().copied().collect();
    let mut elf_sonames: BTreeMap<&str, Option<String>> = BTreeMap::new();
    let mut non_elf_count = 0usize;

    for (spec, data) in &slices {
        if spec.mode == 0o755 {
            let (soname, needed) = inspect_aarch64_elf(data);
            for dep in &needed {
                assert!(
                    ram_sonames.contains(dep.as_str()) || base_sonames.contains(dep.as_str()),
                    "unresolved DT_NEEDED {dep} in {}",
                    spec.path
                );
            }
            elf_sonames.insert(spec.path, soname);
        } else {
            assert_eq!(spec.mode, 0o644);
            assert!(
                !data.starts_with(b"\x7fELF"),
                "unexpected ELF at {}",
                spec.path
            );
            non_elf_count += 1;
            if STOCK_EMPTY_PAM_CONFIGS.contains(&spec.path) {
                let text = std::str::from_utf8(data).expect("UTF-8 stock PAM config");
                let active_lines: Vec<&str> = text
                    .lines()
                    .map(str::trim)
                    .filter(|line| !line.is_empty() && !line.starts_with('#'))
                    .collect();
                assert!(
                    active_lines.is_empty(),
                    "unexpected active lines in {}: {active_lines:?}",
                    spec.path
                );
            }
            if spec.path == "usr/share/licenses/libtirpc/LICENSE" {
                let text = std::str::from_utf8(data).expect("UTF-8 libtirpc LICENSE");
                assert!(!text.trim().is_empty());
            }
        }
    }

    assert_eq!(elf_sonames.len(), ELF_COUNT);
    assert_eq!(non_elf_count, REGULAR_FILE_COUNT - ELF_COUNT);
    assert_eq!(
        elf_sonames["usr/lib/libnsl.so.3.0.0"].as_deref(),
        Some("libnsl.so.3")
    );
    assert_eq!(
        elf_sonames["usr/lib/libpam_misc.so.0.82.1"].as_deref(),
        Some("libpam_misc.so.0")
    );
    assert_eq!(
        elf_sonames["usr/lib/libtirpc.so.3.0.0"].as_deref(),
        Some("libtirpc.so.3")
    );
    assert_eq!(
        elf_sonames["usr/lib/security/pam_systemd.so"].as_deref(),
        Some("pam_systemd.so")
    );
    for link in &SYMLINKS {
        let expected_soname = link.path.rsplit_once('/').unwrap().1;
        assert_eq!(
            elf_sonames[link.resolved_target].as_deref(),
            Some(expected_soname)
        );
    }
}

#[test]
#[ignore = "requires FRICO_USER_SERVICE_TEST_ARCHIVES_DIR with the 5 pinned FOSS archives"]
fn real_five_archives_refuse_tamper_truncation_symlink_and_missing() {
    let source = require_real_archives_dir();
    let scratch = tempdir().unwrap();
    for pin in &ARCHIVE_PINS {
        let dst = scratch.path().join(pin.filename);
        fs::copy(source.join(pin.filename), &dst).unwrap();
        fs::set_permissions(&dst, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let scratch_fd = File::open(scratch.path()).unwrap();
    assert!(collect_verified_payload(scratch_fd.as_fd()).is_ok());

    // 1. Flip 1 byte in pambase (index 2) -> ArchiveDigestMismatch.
    let pambase = scratch.path().join(ARCHIVE_PINS[2].filename);
    let orig_pambase = fs::read(&pambase).unwrap();
    let mut flipped = orig_pambase.clone();
    flipped[10] ^= 0xff;
    fs::write(&pambase, &flipped).unwrap();
    assert_eq!(
        collect_verified_payload(scratch_fd.as_fd()),
        Err(UserServiceInputError::ArchiveDigestMismatch { archive_index: 2 })
    );
    fs::write(&pambase, &orig_pambase).unwrap();

    // 2. Truncate 1 byte from libnsl (index 3) -> ArchiveSizeMismatch.
    let libnsl = scratch.path().join(ARCHIVE_PINS[3].filename);
    let orig_libnsl = fs::read(&libnsl).unwrap();
    fs::write(&libnsl, &orig_libnsl[..orig_libnsl.len() - 1]).unwrap();
    assert_eq!(
        collect_verified_payload(scratch_fd.as_fd()),
        Err(UserServiceInputError::ArchiveSizeMismatch { archive_index: 3 })
    );
    fs::write(&libnsl, &orig_libnsl).unwrap();

    // 3. Replace libtirpc (index 4) with symlink to real archive -> UnsafeArchiveInput.
    let libtirpc = scratch.path().join(ARCHIVE_PINS[4].filename);
    fs::remove_file(&libtirpc).unwrap();
    symlink(source.join(ARCHIVE_PINS[4].filename), &libtirpc).unwrap();
    assert_eq!(
        collect_verified_payload(scratch_fd.as_fd()),
        Err(UserServiceInputError::UnsafeArchiveInput { archive_index: 4 })
    );
    fs::remove_file(&libtirpc).unwrap();
    fs::copy(source.join(ARCHIVE_PINS[4].filename), &libtirpc).unwrap();

    // 4. Remove pam (index 1) -> MissingArchive.
    let pam = scratch.path().join(ARCHIVE_PINS[1].filename);
    fs::remove_file(&pam).unwrap();
    assert_eq!(
        collect_verified_payload(scratch_fd.as_fd()),
        Err(UserServiceInputError::MissingArchive { archive_index: 1 })
    );
}
