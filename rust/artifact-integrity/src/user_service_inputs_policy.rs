// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Fixed public FOSS input policy for the unprivileged ARM64 `systemd --user`
//! and private user `dbus-broker` proof layered over unmodified `pico4-runtime`.
//!
//! This file is deliberately self-contained (`std` + `sha2` only, zero crate
//! imports, zero embedded package payloads) so a static ARM64 guest binary can
//! include it verbatim via `#[path = ".../user_service_inputs_policy.rs"]`.

use std::fmt;

use sha2::{Digest as _, Sha256};

pub const ROLE_ID: &str = "frico-user-service-foss-inputs-v1";
pub const BASE_PROFILE_REQUIRED: &str = "pico4-runtime";

pub const ARCHIVE_COUNT: usize = 5;
pub const REGULAR_FILE_COUNT: usize = 40;
pub const SYMLINK_COUNT: usize = 3;
pub const TOTAL_ENTRY_COUNT: usize = REGULAR_FILE_COUNT + SYMLINK_COUNT;
pub const ELF_COUNT: usize = 16;

/// Exact aggregate byte length of the 40 regular files concatenated in fixed
/// bytewise `REGULAR_FILES` path order (no path/mode headers, no symlinks).
pub const AGGREGATE_PAYLOAD_BYTES: usize = 1_781_734;
pub const MAX_PAYLOAD_BYTES: usize = AGGREGATE_PAYLOAD_BYTES;

/// Frozen SHA-256 of the deterministic concatenation of the 40 regular files
/// in fixed bytewise path order (`REGULAR_FILES[0..40]`).
pub const AGGREGATE_PAYLOAD_SHA256: &str =
    "c5393eb2611558e2024617afef836c0be4aa873e53902d08138b8b1339bd0140";

/// Frozen SHA-256 identity covering the complete policy specification:
/// all 5 archive pins (names, versions, arch, sizes, decoded bounds, digests,
/// licenses), all 40 regular file specs (paths, modes, sizes, digests, roles),
/// all 3 symlink specs (paths, modes, linknames, resolved targets, target
/// digests, roles), and the frozen aggregate payload size and digest.
pub const SPEC_IDENTITY_SHA256: &str =
    "582f7de2d20f87ac747f84d70f2c3fc09cbdd070cd2124c6fbbdbc9ff4d9f1cb";

const SPEC_IDENTITY_DOMAIN: &[u8] = b"frico-user-service-foss-spec-v1\0";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArchivePin {
    pub filename: &'static str,
    pub pkgname: &'static str,
    pub pkgver: &'static str,
    pub arch: &'static str,
    pub size_bytes: u64,
    pub max_decoded_bytes: u64,
    pub sha256: &'static str,
    pub licenses: &'static [&'static str],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegularFileSpec {
    pub path: &'static str,
    pub mode: u16,
    pub size_bytes: usize,
    pub sha256: &'static str,
    pub archive_index: usize,
    pub role: &'static str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SymlinkSpec {
    pub path: &'static str,
    pub mode: u16,
    pub linkname: &'static str,
    pub resolved_target: &'static str,
    pub resolved_target_sha256: &'static str,
    pub archive_index: usize,
    pub role: &'static str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PayloadVerifyError {
    InvalidCompiledPolicy,
    SizeMismatch { expected: usize, actual: usize },
    AggregateDigestMismatch,
    MemberDigestMismatch { index: usize },
}

impl fmt::Display for PayloadVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCompiledPolicy => f.write_str("invalid_compiled_policy"),
            Self::SizeMismatch { expected, actual } => {
                write!(f, "payload_size_mismatch:{actual}!={expected}")
            }
            Self::AggregateDigestMismatch => f.write_str("payload_aggregate_digest_mismatch"),
            Self::MemberDigestMismatch { index } => {
                write!(f, "payload_member_digest_mismatch:{index}")
            }
        }
    }
}

impl std::error::Error for PayloadVerifyError {}

pub const ARCHIVE_PINS: [ArchivePin; ARCHIVE_COUNT] = [
    ArchivePin {
        filename: "systemd-257.7-2.2-aarch64.pkg.tar.zst",
        pkgname: "systemd",
        pkgver: "257.7-2.2",
        arch: "aarch64",
        size_bytes: 9_161_289,
        max_decoded_bytes: 40 * 1024 * 1024,
        sha256: "18b6453d3d7eb8b46e5f1b78dc75cf41a37acd98dfb10eb4039f210119b8f12f",
        licenses: &["LGPL-2.1-or-later", "CC0-1.0", "GPL-2.0-or-later", "MIT-0"],
    },
    ArchivePin {
        filename: "pam-1.7.1-1-aarch64.pkg.tar.zst",
        pkgname: "pam",
        pkgver: "1.7.1-1",
        arch: "aarch64",
        size_bytes: 745_032,
        max_decoded_bytes: 8 * 1024 * 1024,
        sha256: "153fe6598398c981aaa0ea22f1fde7b09c7c228a005741c3f286ddbd3d52d2ad",
        licenses: &["GPL-2.0-only"],
    },
    ArchivePin {
        filename: "pambase-20250719-1-any.pkg.tar.zst",
        pkgname: "pambase",
        pkgver: "20250719-1",
        arch: "any",
        size_bytes: 3_233,
        max_decoded_bytes: 128 * 1024,
        sha256: "30c95795caf0c17f98897f96e96a03c6999f2682c160c13a0d6e82d768938c22",
        licenses: &["GPL-3.0-or-later"],
    },
    ArchivePin {
        filename: "libnsl-2.0.1-1-aarch64.pkg.tar.zst",
        pkgname: "libnsl",
        pkgver: "2.0.1-1",
        arch: "aarch64",
        size_bytes: 22_516,
        max_decoded_bytes: 512 * 1024,
        sha256: "b25e52fda0d05348e5f7655825bfe9476b47e37b4fbd92f6e0badec8fcf31888",
        licenses: &["LGPL-2.1-only"],
    },
    ArchivePin {
        filename: "libtirpc-1.3.7-1-aarch64.pkg.tar.zst",
        pkgname: "libtirpc",
        pkgver: "1.3.7-1",
        arch: "aarch64",
        size_bytes: 201_300,
        max_decoded_bytes: 1024 * 1024,
        sha256: "b1a0dde910f94ebb37d6df988257432f24cb691282609edd8bae00dbf7166d1c",
        licenses: &["SISSL", "BSD-3-Clause"],
    },
];

/// All 40 regular file entries in strictly increasing bytewise path order.
pub const REGULAR_FILES: [RegularFileSpec; REGULAR_FILE_COUNT] = [
    RegularFileSpec {
        path: "etc/environment",
        mode: 0o644,
        size_bytes: 97,
        sha256: "7097db24de0df95dac470c94631b9966388e44029a3f22ac2442f8c01b152bc1",
        archive_index: 1,
        role: "pam_env_stock_empty_default",
    },
    RegularFileSpec {
        path: "etc/pam.d/other",
        mode: 0o644,
        size_bytes: 274,
        sha256: "d5ed59ec2157c19c87964a162f7ca84d53c19fb2bd68d3fbc1671ba8d906346f",
        archive_index: 2,
        role: "pam_fail_closed_default_fallback",
    },
    RegularFileSpec {
        path: "etc/pam.d/system-auth",
        mode: 0o644,
        size_bytes: 1_317,
        sha256: "2bb19ead55a7b9014d107eec63cc015426c39d93ddc8af3322649ff5f8b45d5b",
        archive_index: 2,
        role: "pam_include_from_system_login_and_systemd_user",
    },
    RegularFileSpec {
        path: "etc/pam.d/system-login",
        mode: 0o644,
        size_bytes: 657,
        sha256: "7272120f0ee937cbe6ba0a6e748ea234ab6799e1e2966c83ee85f97d9f254fd9",
        archive_index: 2,
        role: "pam_include_from_systemd_user_account",
    },
    RegularFileSpec {
        path: "etc/security/access.conf",
        mode: 0o644,
        size_bytes: 4_671,
        sha256: "1e143ba21c3a41e8ec55b862907cdb42f330c46c8562d1f421a4ad9a94fcd525",
        archive_index: 1,
        role: "pam_access_stock_empty_default",
    },
    RegularFileSpec {
        path: "etc/security/limits.conf",
        mode: 0o644,
        size_bytes: 2_473,
        sha256: "3219740266b47c9822b9a05ab8fa3c510c33b613aace2203b9684b0b6da56b95",
        archive_index: 1,
        role: "pam_limits_stock_empty_default",
    },
    RegularFileSpec {
        path: "etc/security/pam_env.conf",
        mode: 0o644,
        size_bytes: 2_971,
        sha256: "7038e2676178dcda6a9bdd6b8948af8206af56f5291cb2cda7f563a9904c15bd",
        archive_index: 1,
        role: "pam_env_stock_empty_default",
    },
    RegularFileSpec {
        path: "etc/security/time.conf",
        mode: 0o644,
        size_bytes: 2_179,
        sha256: "6802adfc8efc6168f87e98e960fa7d15e516a295fef7a6472ef5359527e886ff",
        archive_index: 1,
        role: "pam_time_stock_empty_default",
    },
    RegularFileSpec {
        path: "usr/lib/libnsl.so.3.0.0",
        mode: 0o755,
        size_bytes: 67_576,
        sha256: "d2e034f7d4aeaacb1dcd7ebf76420dacec541d0da716521d3cb2472585c881cf",
        archive_index: 3,
        role: "elf_dep_of_pam_unix",
    },
    RegularFileSpec {
        path: "usr/lib/libpam_misc.so.0.82.1",
        mode: 0o755,
        size_bytes: 67_536,
        sha256: "cb6ce7aa0fa390ba695f0ff2bb430d1cfcd28d8f1932fde3399341a979c1e180",
        archive_index: 1,
        role: "elf_dep_of_pam_systemd",
    },
    RegularFileSpec {
        path: "usr/lib/libtirpc.so.3.0.0",
        mode: 0o755,
        size_bytes: 199_032,
        sha256: "c6feb2eefb1552bdc361999a16112e0f6b6d29e6e70967e43928db5b6cecac94",
        archive_index: 4,
        role: "elf_dep_of_pam_unix_and_libnsl",
    },
    RegularFileSpec {
        path: "usr/lib/pam.d/systemd-user",
        mode: 0o644,
        size_bytes: 306,
        sha256: "d89d4a651a0ade67be200b05ddb622b57bc15027bb27a534f719c6274f680673",
        archive_index: 0,
        role: "pam_config_systemd_user",
    },
    RegularFileSpec {
        path: "usr/lib/security/pam_access.so",
        mode: 0o755,
        size_bytes: 67_424,
        sha256: "90ef3f2b633998ff12ab9c66c2d7f83ff17b88b9a360108df6689884c253cf3f",
        archive_index: 1,
        role: "pam_account_module_system_login",
    },
    RegularFileSpec {
        path: "usr/lib/security/pam_deny.so",
        mode: 0o755,
        size_bytes: 67_200,
        sha256: "9d2327ee5325171484867283c6c1f37fd00d0ae444eae926e501d1b2ae23fa65",
        archive_index: 1,
        role: "pam_fail_closed_other_fallback",
    },
    RegularFileSpec {
        path: "usr/lib/security/pam_env.so",
        mode: 0o755,
        size_bytes: 67_424,
        sha256: "c1e70b1b705aa949899cc5cb5cce7b053104679be09eef222d7a0d5f338c01ba",
        archive_index: 1,
        role: "pam_session_module_systemd_user",
    },
    RegularFileSpec {
        path: "usr/lib/security/pam_keyinit.so",
        mode: 0o755,
        size_bytes: 67_504,
        sha256: "a0626f95fa8059604a52a9ad27685314a67a2fd24fd1dee10f9214b735225875",
        archive_index: 1,
        role: "pam_session_module_systemd_user",
    },
    RegularFileSpec {
        path: "usr/lib/security/pam_limits.so",
        mode: 0o755,
        size_bytes: 67_504,
        sha256: "8fbfaa4465df0906a9aa7d1ce618eaa58731ebe059a3466e615d7cec558ab529",
        archive_index: 1,
        role: "pam_session_module_system_auth",
    },
    RegularFileSpec {
        path: "usr/lib/security/pam_loginuid.so",
        mode: 0o755,
        size_bytes: 67_432,
        sha256: "aabb054cdc55471babaca616d08e335dd57e77d0c0979c61846fb7cc3a9cbbee",
        archive_index: 1,
        role: "pam_session_module_systemd_user",
    },
    RegularFileSpec {
        path: "usr/lib/security/pam_nologin.so",
        mode: 0o755,
        size_bytes: 67_432,
        sha256: "7077b7a70d76f9152aba194f7c27d29fc84b87398e1ee31d5c1d0ea194fb374f",
        archive_index: 1,
        role: "pam_account_module_system_login",
    },
    RegularFileSpec {
        path: "usr/lib/security/pam_permit.so",
        mode: 0o755,
        size_bytes: 67_424,
        sha256: "b78af4b2b18cbf99a62656c8bbe82a0590c7381493db0833bda5dfab07add43d",
        archive_index: 1,
        role: "pam_account_session_module_system_auth",
    },
    RegularFileSpec {
        path: "usr/lib/security/pam_systemd.so",
        mode: 0o755,
        size_bytes: 614_672,
        sha256: "b9a4bd2208c90237ce78b37bbbb55034fcea0c8c36856713a60842f80fdf3370",
        archive_index: 0,
        role: "pam_session_logind_module",
    },
    RegularFileSpec {
        path: "usr/lib/security/pam_time.so",
        mode: 0o755,
        size_bytes: 67_504,
        sha256: "b7ed845d420077207ca0988d0d4c6ab990d79f52fa012c228529e446cfbe6fdb",
        archive_index: 1,
        role: "pam_account_module_system_auth",
    },
    RegularFileSpec {
        path: "usr/lib/security/pam_umask.so",
        mode: 0o755,
        size_bytes: 67_424,
        sha256: "c0fd84c543c2312bef49e58fd25bf6b534f9e21df658427d15517294292fc8a9",
        archive_index: 1,
        role: "pam_session_module_systemd_user",
    },
    RegularFileSpec {
        path: "usr/lib/security/pam_unix.so",
        mode: 0o755,
        size_bytes: 67_504,
        sha256: "7abe801d978d01e98ad4f4ce089ce0e73bae0d245c415beff3f540a39090b3d8",
        archive_index: 1,
        role: "pam_account_session_module_system_auth",
    },
    RegularFileSpec {
        path: "usr/lib/security/pam_warn.so",
        mode: 0o755,
        size_bytes: 67_424,
        sha256: "fe36a5efed0c23ab1965641731e86ab846e7a0a27ddf90f567f771f0f62a7073",
        archive_index: 1,
        role: "pam_fail_closed_other_fallback",
    },
    RegularFileSpec {
        path: "usr/lib/systemd/system/user-.slice.d/10-defaults.conf",
        mode: 0o644,
        size_bytes: 458,
        sha256: "f8779864a6741f9a80eb803a651c38914a002330dcc17f048716f1d6f0cab983",
        archive_index: 0,
        role: "system_user_slice_defaults",
    },
    RegularFileSpec {
        path: "usr/lib/systemd/system/user-runtime-dir@.service",
        mode: 0o644,
        size_bytes: 676,
        sha256: "bf3702919c8dc87f5e2da18aa393a53a71275ef8a7813c43287af36d6dfe7bb6",
        archive_index: 0,
        role: "system_user_runtime_dir_unit",
    },
    RegularFileSpec {
        path: "usr/lib/systemd/system/user@.service",
        mode: 0o644,
        size_bytes: 1_039,
        sha256: "3e64dd11e1f9f5b39e31b689adecebf6f2e79153d271acd4c55172002e468236",
        archive_index: 0,
        role: "system_user_manager_unit",
    },
    RegularFileSpec {
        path: "usr/lib/systemd/user/app.slice",
        mode: 0o644,
        size_bytes: 442,
        sha256: "2f692ece5b1dd36e8a09cb2cca022ce68cca75bda22a1503c2e98ebd6584001e",
        archive_index: 0,
        role: "user_default_service_slice",
    },
    RegularFileSpec {
        path: "usr/lib/systemd/user/background.slice",
        mode: 0o644,
        size_bytes: 446,
        sha256: "64352a7d8e99827974ac7c51fb1672cfa00b90a0498e49bcf8db212efa2e861e",
        archive_index: 0,
        role: "user_standard_slice",
    },
    RegularFileSpec {
        path: "usr/lib/systemd/user/basic.target",
        mode: 0o644,
        size_bytes: 505,
        sha256: "0e24f3f2aba65c96ed47f17b50f8a338d840fc5314dc2f8f4d931ed2423bbdef",
        archive_index: 0,
        role: "user_boot_target",
    },
    RegularFileSpec {
        path: "usr/lib/systemd/user/default.target",
        mode: 0o644,
        size_bytes: 471,
        sha256: "64cd66152e3e1307bd80162c690a14fe32b98498588ebd6a642888b23e8307c3",
        archive_index: 0,
        role: "user_boot_target",
    },
    RegularFileSpec {
        path: "usr/lib/systemd/user/exit.target",
        mode: 0o644,
        size_bytes: 510,
        sha256: "ea3a61bbc985ccef387f841c24aeb3b7bb137405c3bb7a3edbfdfa254d900004",
        archive_index: 0,
        role: "user_clean_exit_target",
    },
    RegularFileSpec {
        path: "usr/lib/systemd/user/paths.target",
        mode: 0o644,
        size_bytes: 402,
        sha256: "5d1426401aa2b79ff4a9bb711ab781a5e70894a9da985e0a8b389121ecc8a0ce",
        archive_index: 0,
        role: "user_boot_target",
    },
    RegularFileSpec {
        path: "usr/lib/systemd/user/session.slice",
        mode: 0o644,
        size_bytes: 443,
        sha256: "bdc0526c3ea8634e7a22410ba70a7f4a9dc51a41a8bb7ed943c9bedd3c7069ae",
        archive_index: 0,
        role: "user_broker_slice_required_by_dbus_broker",
    },
    RegularFileSpec {
        path: "usr/lib/systemd/user/shutdown.target",
        mode: 0o644,
        size_bytes: 450,
        sha256: "7d5236aa278c5f97c505d944c28d36ca8bbab2df92d21681f81c916eea2665dd",
        archive_index: 0,
        role: "user_clean_exit_target",
    },
    RegularFileSpec {
        path: "usr/lib/systemd/user/sockets.target",
        mode: 0o644,
        size_bytes: 404,
        sha256: "7b922fd160bf0d353c07f162ce1a889ba05bfeb34d51f315c7a7059dbacd6928",
        archive_index: 0,
        role: "user_socket_activation_target",
    },
    RegularFileSpec {
        path: "usr/lib/systemd/user/systemd-exit.service",
        mode: 0o644,
        size_bytes: 598,
        sha256: "b57f8eed3e3415326a82bdf839ad1b08ca5961c672b10de43d905c86abb6a2c8",
        archive_index: 0,
        role: "user_clean_exit_service",
    },
    RegularFileSpec {
        path: "usr/lib/systemd/user/timers.target",
        mode: 0o644,
        size_bytes: 453,
        sha256: "664a530864df1f13f13b6a7faf556e7b421b808a9c6c8038fcb31158024b2a14",
        archive_index: 0,
        role: "user_boot_target",
    },
    RegularFileSpec {
        path: "usr/share/licenses/libtirpc/LICENSE",
        mode: 0o644,
        size_bytes: 1_476,
        sha256: "17cf6098f95bdbb269f0bbc68e76c88fe20487ca7ec53f454923ab4256ecd2e7",
        archive_index: 4,
        role: "license_notice_libtirpc",
    },
];

/// Compiled, checked symlink table in strictly increasing bytewise path order.
/// Symlinks are never transmitted as headers or payload bytes; consumers create
/// them solely from this table after verifying the concatenated regular payload.
pub const SYMLINKS: [SymlinkSpec; SYMLINK_COUNT] = [
    SymlinkSpec {
        path: "usr/lib/libnsl.so.3",
        mode: 0o777,
        linkname: "libnsl.so.3.0.0",
        resolved_target: "usr/lib/libnsl.so.3.0.0",
        resolved_target_sha256: "d2e034f7d4aeaacb1dcd7ebf76420dacec541d0da716521d3cb2472585c881cf",
        archive_index: 3,
        role: "elf_dep_of_pam_unix",
    },
    SymlinkSpec {
        path: "usr/lib/libpam_misc.so.0",
        mode: 0o777,
        linkname: "libpam_misc.so.0.82.1",
        resolved_target: "usr/lib/libpam_misc.so.0.82.1",
        resolved_target_sha256: "cb6ce7aa0fa390ba695f0ff2bb430d1cfcd28d8f1932fde3399341a979c1e180",
        archive_index: 1,
        role: "elf_dep_of_pam_systemd",
    },
    SymlinkSpec {
        path: "usr/lib/libtirpc.so.3",
        mode: 0o777,
        linkname: "libtirpc.so.3.0.0",
        resolved_target: "usr/lib/libtirpc.so.3.0.0",
        resolved_target_sha256: "c6feb2eefb1552bdc361999a16112e0f6b6d29e6e70967e43928db5b6cecac94",
        archive_index: 4,
        role: "elf_dep_of_pam_unix_and_libnsl",
    },
];

/// Strictly parse 64 lowercase ASCII hex characters into a 32-byte digest.
#[must_use]
pub fn parse_hex32(value: &str) -> Option<[u8; 32]> {
    let bytes = value.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (slot, pair) in out.iter_mut().zip(bytes.as_chunks::<2>().0) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

/// Encode a 32-byte SHA-256 digest as 64 lowercase ASCII hex characters.
#[must_use]
pub fn hex_encode(bytes: &[u8; 32]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Constant-time equality over two 32-byte SHA-256 digests.
#[must_use]
pub fn ct_eq_32(left: &[u8; 32], right: &[u8; 32]) -> bool {
    left.iter()
        .zip(right.iter())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}

fn update_str(hash: &mut Sha256, value: &str) {
    let bytes = value.as_bytes();
    hash.update((bytes.len() as u64).to_be_bytes());
    hash.update(bytes);
}

/// Compute the deterministic SHA-256 identity of the complete compiled policy
/// specification (archive pins, regular file specs, symlink specs, and
/// aggregate payload size and digest).
#[must_use]
pub fn compute_spec_identity_sha256() -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(SPEC_IDENTITY_DOMAIN);
    update_str(&mut hash, ROLE_ID);
    update_str(&mut hash, BASE_PROFILE_REQUIRED);

    hash.update((ARCHIVE_PINS.len() as u64).to_be_bytes());
    for pin in &ARCHIVE_PINS {
        update_str(&mut hash, pin.filename);
        update_str(&mut hash, pin.pkgname);
        update_str(&mut hash, pin.pkgver);
        update_str(&mut hash, pin.arch);
        hash.update(pin.size_bytes.to_be_bytes());
        hash.update(pin.max_decoded_bytes.to_be_bytes());
        update_str(&mut hash, pin.sha256);
        hash.update((pin.licenses.len() as u64).to_be_bytes());
        for license in pin.licenses {
            update_str(&mut hash, license);
        }
    }

    hash.update((REGULAR_FILES.len() as u64).to_be_bytes());
    for file in &REGULAR_FILES {
        update_str(&mut hash, file.path);
        hash.update(file.mode.to_be_bytes());
        hash.update((file.size_bytes as u64).to_be_bytes());
        update_str(&mut hash, file.sha256);
        hash.update((file.archive_index as u64).to_be_bytes());
        update_str(&mut hash, file.role);
    }

    hash.update((SYMLINKS.len() as u64).to_be_bytes());
    for link in &SYMLINKS {
        update_str(&mut hash, link.path);
        hash.update(link.mode.to_be_bytes());
        update_str(&mut hash, link.linkname);
        update_str(&mut hash, link.resolved_target);
        update_str(&mut hash, link.resolved_target_sha256);
        hash.update((link.archive_index as u64).to_be_bytes());
        update_str(&mut hash, link.role);
    }

    hash.update((AGGREGATE_PAYLOAD_BYTES as u64).to_be_bytes());
    update_str(&mut hash, AGGREGATE_PAYLOAD_SHA256);
    hash.finalize().into()
}

fn is_canonical_relpath(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && !path.ends_with('/')
        && !path.contains(['\0', '\r', '\n', '\\'])
        && path
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

/// Self-check all compiled policy invariants (ordering, bounds, modes,
/// symlink targets, forbidden paths, digests, and spec identity).
#[must_use]
pub fn validate_policy_invariants() -> bool {
    let Some(expected_spec) = parse_hex32(SPEC_IDENTITY_SHA256) else {
        return false;
    };
    if !ct_eq_32(&compute_spec_identity_sha256(), &expected_spec) {
        return false;
    }
    if parse_hex32(AGGREGATE_PAYLOAD_SHA256).is_none() {
        return false;
    }
    for pin in &ARCHIVE_PINS {
        if pin.filename.is_empty()
            || pin.filename.contains(['/', '\\', '\0'])
            || pin.pkgname.is_empty()
            || pin.pkgver.is_empty()
            || pin.arch.is_empty()
            || pin.size_bytes == 0
            || pin.max_decoded_bytes == 0
            || pin.licenses.is_empty()
            || parse_hex32(pin.sha256).is_none()
        {
            return false;
        }
    }

    let mut total_bytes: usize = 0;
    let mut prev_file: Option<&[u8]> = None;
    for file in &REGULAR_FILES {
        if !is_canonical_relpath(file.path)
            || file.archive_index >= ARCHIVE_COUNT
            || file.role.is_empty()
            || file.size_bytes == 0
            || (file.mode & 0o6000) != 0
            || (file.mode & 0o0002) != 0
            || !matches!(file.mode, 0o644 | 0o755)
            || parse_hex32(file.sha256).is_none()
            || file.path == "etc/shadow"
            || file.path.starts_with("home/")
            || file.path.ends_with("unix_chkpwd")
        {
            return false;
        }
        if let Some(prev) = prev_file
            && prev >= file.path.as_bytes()
        {
            return false;
        }
        prev_file = Some(file.path.as_bytes());
        let Some(next) = total_bytes.checked_add(file.size_bytes) else {
            return false;
        };
        total_bytes = next;
    }
    if total_bytes != AGGREGATE_PAYLOAD_BYTES {
        return false;
    }

    let mut prev_link: Option<&[u8]> = None;
    for link in &SYMLINKS {
        if !is_canonical_relpath(link.path)
            || !is_canonical_relpath(link.resolved_target)
            || link.archive_index >= ARCHIVE_COUNT
            || link.role.is_empty()
            || link.mode != 0o777
            || link.linkname.is_empty()
            || link.linkname.starts_with('/')
            || link.linkname.contains(['/', '\\', '\0', '\r', '\n'])
            || matches!(link.linkname, "." | "..")
            || parse_hex32(link.resolved_target_sha256).is_none()
        {
            return false;
        }
        if let Some(prev) = prev_link
            && prev >= link.path.as_bytes()
        {
            return false;
        }
        prev_link = Some(link.path.as_bytes());
        if REGULAR_FILES.iter().any(|file| file.path == link.path) {
            return false;
        }
        let Some((dir, _)) = link.path.rsplit_once('/') else {
            return false;
        };
        let resolved = format!("{dir}/{}", link.linkname);
        if resolved != link.resolved_target {
            return false;
        }
        let target_matches = REGULAR_FILES.iter().any(|file| {
            file.path == link.resolved_target && file.sha256 == link.resolved_target_sha256
        });
        if !target_matches {
            return false;
        }
    }
    true
}

/// Verify an already-assembled deterministic concatenation against the frozen
/// aggregate size, aggregate SHA-256, and every per-file SHA-256 in `REGULAR_FILES`.
pub fn verify_concatenated_payload(payload: &[u8]) -> Result<(), PayloadVerifyError> {
    split_verified_payload(payload).map(|_| ())
}

/// Verify and slice the deterministic regular-file concatenation into the 40
/// `(RegularFileSpec, &[u8])` entries in fixed bytewise path order.
pub fn split_verified_payload(
    payload: &[u8],
) -> Result<Vec<(&'static RegularFileSpec, &[u8])>, PayloadVerifyError> {
    let expected_aggregate =
        parse_hex32(AGGREGATE_PAYLOAD_SHA256).ok_or(PayloadVerifyError::InvalidCompiledPolicy)?;
    if payload.len() != AGGREGATE_PAYLOAD_BYTES {
        return Err(PayloadVerifyError::SizeMismatch {
            expected: AGGREGATE_PAYLOAD_BYTES,
            actual: payload.len(),
        });
    }
    let actual_aggregate: [u8; 32] = Sha256::digest(payload).into();
    if !ct_eq_32(&actual_aggregate, &expected_aggregate) {
        return Err(PayloadVerifyError::AggregateDigestMismatch);
    }

    let mut slices = Vec::with_capacity(REGULAR_FILE_COUNT);
    let mut offset = 0usize;
    for (index, spec) in REGULAR_FILES.iter().enumerate() {
        let expected_member =
            parse_hex32(spec.sha256).ok_or(PayloadVerifyError::InvalidCompiledPolicy)?;
        let end = offset
            .checked_add(spec.size_bytes)
            .filter(|&end| end <= payload.len())
            .ok_or(PayloadVerifyError::InvalidCompiledPolicy)?;
        let chunk = &payload[offset..end];
        let actual_member: [u8; 32] = Sha256::digest(chunk).into();
        if !ct_eq_32(&actual_member, &expected_member) {
            return Err(PayloadVerifyError::MemberDigestMismatch { index });
        }
        slices.push((spec, chunk));
        offset = end;
    }
    if offset != payload.len() {
        return Err(PayloadVerifyError::InvalidCompiledPolicy);
    }
    Ok(slices)
}
