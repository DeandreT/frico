// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

use std::fs::{self, File};
use std::io::Write;
use std::os::fd::AsFd;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::process::{Command, Stdio};

use tempfile::tempdir;

use super::*;

const BLOCK: usize = 512;

enum SyntheticEntry<'a> {
    File {
        path: &'a str,
        mode: u32,
        data: &'a [u8],
    },
    Symlink {
        path: &'a str,
        mode: u32,
        target: &'a str,
    },
    Dir {
        path: &'a str,
        mode: u32,
    },
    Hardlink {
        path: &'a str,
        target: &'a str,
    },
    Fifo {
        path: &'a str,
        mode: u32,
    },
}

fn tar_header(name: &str, kind: u8, mode: u32, size: u64, link: Option<&str>) -> [u8; BLOCK] {
    let mut block = [0u8; BLOCK];
    assert!(name.len() <= 100);
    block[..name.len()].copy_from_slice(name.as_bytes());
    block[100..108].copy_from_slice(format!("{mode:07o}\0").as_bytes());
    block[108..116].copy_from_slice(b"0000000\0");
    block[116..124].copy_from_slice(b"0000000\0");
    block[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
    block[136..148].copy_from_slice(b"00000000000\0");
    block[148..156].fill(b' ');
    block[156] = kind;
    if let Some(target) = link {
        assert!(target.len() <= 100);
        block[157..157 + target.len()].copy_from_slice(target.as_bytes());
    }
    block[257..265].copy_from_slice(b"ustar\0\x30\x30");
    let sum: u32 = block.iter().map(|&b| u32::from(b)).sum();
    block[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    block
}

fn build_tar(entries: &[SyntheticEntry<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    for entry in entries {
        match *entry {
            SyntheticEntry::File { path, mode, data } => {
                out.extend_from_slice(&tar_header(path, b'0', mode, data.len() as u64, None));
                out.extend_from_slice(data);
                let pad = (BLOCK - (data.len() % BLOCK)) % BLOCK;
                out.resize(out.len() + pad, 0);
            }
            SyntheticEntry::Symlink { path, mode, target } => {
                out.extend_from_slice(&tar_header(path, b'2', mode, 0, Some(target)));
            }
            SyntheticEntry::Dir { path, mode } => {
                out.extend_from_slice(&tar_header(path, b'5', mode, 0, None));
            }
            SyntheticEntry::Hardlink { path, target } => {
                out.extend_from_slice(&tar_header(path, b'1', 0o644, 0, Some(target)));
            }
            SyntheticEntry::Fifo { path, mode } => {
                out.extend_from_slice(&tar_header(path, b'6', mode, 0, None));
            }
        }
    }
    out.resize(out.len() + 2 * BLOCK, 0);
    out
}

fn compress_zstd(raw: &[u8]) -> Vec<u8> {
    let mut child = Command::new(ZSTD_BINARY)
        .args(["-q", "-1", "-c"])
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn /usr/bin/zstd");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(raw)
        .expect("write zstd input");
    let output = child.wait_with_output().expect("wait zstd");
    assert!(output.status.success(), "zstd compress failed");
    output.stdout
}

fn pkginfo_bytes(pkgname: &str, pkgver: &str, arch: &str, licenses: &[&str]) -> Vec<u8> {
    let mut text = format!("pkgname = {pkgname}\npkgver = {pkgver}\narch = {arch}\n");
    for lic in licenses {
        text.push_str(&format!("license = {lic}\n"));
    }
    text.into_bytes()
}

fn leak_str(value: String) -> &'static str {
    Box::leak(value.into_boxed_str())
}

struct SyntheticFixture {
    _dir: tempfile::TempDir,
    dir_fd: File,
    archives: Vec<ArchivePin>,
    files: Vec<RegularFileSpec>,
    symlinks: Vec<SymlinkSpec>,
    expected_payload: Vec<u8>,
    expected_sha: &'static str,
}

impl SyntheticFixture {
    fn build(
        entries_a: &[SyntheticEntry<'_>],
        entries_b: &[SyntheticEntry<'_>],
        max_decoded_a: u64,
    ) -> Self {
        let dir = tempdir().unwrap();
        let tar_a = build_tar(entries_a);
        let zst_a = compress_zstd(&tar_a);
        let tar_b = build_tar(entries_b);
        let zst_b = compress_zstd(&tar_b);
        fs::write(dir.path().join("pkg-a.pkg.tar.zst"), &zst_a).unwrap();
        fs::write(dir.path().join("pkg-b.pkg.tar.zst"), &zst_b).unwrap();

        let file0_data = b"alpha-config\n";
        let file1_data = b"beta-lib-bytes";
        let mut expected_payload = Vec::new();
        expected_payload.extend_from_slice(file0_data);
        expected_payload.extend_from_slice(file1_data);
        let expected_sha = leak_str(Sha256Digest::of(&expected_payload).to_hex());

        let archives = vec![
            ArchivePin {
                filename: "pkg-a.pkg.tar.zst",
                pkgname: "pkg-a",
                pkgver: "1.0-1",
                arch: "aarch64",
                size_bytes: zst_a.len() as u64,
                max_decoded_bytes: max_decoded_a,
                sha256: leak_str(Sha256Digest::of(&zst_a).to_hex()),
                licenses: &["MIT"],
            },
            ArchivePin {
                filename: "pkg-b.pkg.tar.zst",
                pkgname: "pkg-b",
                pkgver: "2.0-1",
                arch: "any",
                size_bytes: zst_b.len() as u64,
                max_decoded_bytes: 256 * 1024,
                sha256: leak_str(Sha256Digest::of(&zst_b).to_hex()),
                licenses: &["GPL-3.0-or-later"],
            },
        ];
        let file0_sha = leak_str(Sha256Digest::of(file0_data).to_hex());
        let file1_sha = leak_str(Sha256Digest::of(file1_data).to_hex());
        // Fixed bytewise path order: etc/alpha.conf (from archive 1) before usr/lib/libbeta.so.1.0 (from archive 0).
        let files = vec![
            RegularFileSpec {
                path: "etc/alpha.conf",
                mode: 0o644,
                size_bytes: file0_data.len(),
                sha256: file0_sha,
                archive_index: 1,
                role: "synthetic_config",
            },
            RegularFileSpec {
                path: "usr/lib/libbeta.so.1.0",
                mode: 0o755,
                size_bytes: file1_data.len(),
                sha256: file1_sha,
                archive_index: 0,
                role: "synthetic_lib",
            },
        ];
        let symlinks = vec![SymlinkSpec {
            path: "usr/lib/libbeta.so.1",
            mode: 0o777,
            linkname: "libbeta.so.1.0",
            resolved_target: "usr/lib/libbeta.so.1.0",
            resolved_target_sha256: file1_sha,
            archive_index: 0,
            role: "synthetic_lib_link",
        }];
        let dir_fd = File::open(dir.path()).unwrap();
        Self {
            _dir: dir,
            dir_fd,
            archives,
            files,
            symlinks,
            expected_payload,
            expected_sha,
        }
    }

    fn spec(&self) -> CollectionSpec<'_> {
        CollectionSpec {
            archives: &self.archives,
            files: &self.files,
            symlinks: &self.symlinks,
            aggregate_payload_bytes: self.expected_payload.len(),
            max_payload_bytes: self.expected_payload.len(),
            aggregate_payload_sha256: self.expected_sha,
            spec_identity_sha256: Sha256Digest::of(b"synthetic-spec"),
            verify_compiled_policy: false,
        }
    }
}

fn base_entries_a(pkginfo: &[u8]) -> Vec<SyntheticEntry<'_>> {
    vec![
        SyntheticEntry::File {
            path: ".PKGINFO",
            mode: 0o644,
            data: pkginfo,
        },
        SyntheticEntry::Dir {
            path: "usr/",
            mode: 0o755,
        },
        SyntheticEntry::File {
            path: "usr/lib/libbeta.so.1.0",
            mode: 0o755,
            data: b"beta-lib-bytes",
        },
        SyntheticEntry::Symlink {
            path: "usr/lib/libbeta.so.1",
            mode: 0o777,
            target: "libbeta.so.1.0",
        },
    ]
}

fn base_entries_b(pkginfo: &[u8]) -> Vec<SyntheticEntry<'_>> {
    vec![
        SyntheticEntry::File {
            path: ".PKGINFO",
            mode: 0o644,
            data: pkginfo,
        },
        SyntheticEntry::File {
            path: "etc/alpha.conf",
            mode: 0o644,
            data: b"alpha-config\n",
        },
    ]
}

#[test]
fn synthetic_happy_path_concatenates_in_bytewise_order_without_headers() {
    let info_a = pkginfo_bytes("pkg-a", "1.0-1", "aarch64", &["MIT"]);
    let info_b = pkginfo_bytes("pkg-b", "2.0-1", "any", &["GPL-3.0-or-later"]);
    let fixture = SyntheticFixture::build(
        &base_entries_a(&info_a),
        &base_entries_b(&info_b),
        256 * 1024,
    );
    let verified = collect_with_spec(fixture.dir_fd.as_fd(), &fixture.spec()).unwrap();
    // Even though archive 0 holds usr/lib/libbeta.so.1.0 and archive 1 holds etc/alpha.conf,
    // bytewise path order places etc/alpha.conf first with zero path/mode headers or symlink bytes.
    assert_eq!(verified.as_bytes(), b"alpha-config\nbeta-lib-bytes");
    assert_eq!(verified.regular_file_count(), 2);
    assert_eq!(verified.symlink_count(), 1);
    assert_eq!(verified.payload_sha256().to_hex(), fixture.expected_sha);
}

#[test]
fn synthetic_refuses_pkginfo_metadata_and_license_mismatches() {
    let bad_license = pkginfo_bytes("pkg-a", "1.0-1", "aarch64", &["Proprietary"]);
    let info_b = pkginfo_bytes("pkg-b", "2.0-1", "any", &["GPL-3.0-or-later"]);
    let fixture = SyntheticFixture::build(
        &base_entries_a(&bad_license),
        &base_entries_b(&info_b),
        256 * 1024,
    );
    assert_eq!(
        collect_with_spec(fixture.dir_fd.as_fd(), &fixture.spec()),
        Err(UserServiceInputError::PackageMetadataMismatch { archive_index: 0 })
    );

    let bad_arch = pkginfo_bytes("pkg-a", "1.0-1", "x86_64", &["MIT"]);
    let fixture = SyntheticFixture::build(
        &base_entries_a(&bad_arch),
        &base_entries_b(&info_b),
        256 * 1024,
    );
    assert_eq!(
        collect_with_spec(fixture.dir_fd.as_fd(), &fixture.spec()),
        Err(UserServiceInputError::PackageMetadataMismatch { archive_index: 0 })
    );

    let missing_pkginfo = vec![
        SyntheticEntry::File {
            path: "usr/lib/libbeta.so.1.0",
            mode: 0o755,
            data: b"beta-lib-bytes",
        },
        SyntheticEntry::Symlink {
            path: "usr/lib/libbeta.so.1",
            mode: 0o777,
            target: "libbeta.so.1.0",
        },
    ];
    let fixture = SyntheticFixture::build(&missing_pkginfo, &base_entries_b(&info_b), 256 * 1024);
    assert_eq!(
        collect_with_spec(fixture.dir_fd.as_fd(), &fixture.spec()),
        Err(UserServiceInputError::PackageMetadataMismatch { archive_index: 0 })
    );
}

#[test]
fn synthetic_refuses_duplicate_alias_special_and_cross_archive_members() {
    let info_a = pkginfo_bytes("pkg-a", "1.0-1", "aarch64", &["MIT"]);
    let info_b = pkginfo_bytes("pkg-b", "2.0-1", "any", &["GPL-3.0-or-later"]);

    // Duplicate regular file.
    let mut dup_file = base_entries_b(&info_b);
    dup_file.push(SyntheticEntry::File {
        path: "etc/alpha.conf",
        mode: 0o644,
        data: b"alpha-config\n",
    });
    let fixture = SyntheticFixture::build(&base_entries_a(&info_a), &dup_file, 256 * 1024);
    assert_eq!(
        collect_with_spec(fixture.dir_fd.as_fd(), &fixture.spec()),
        Err(UserServiceInputError::DuplicateMember { archive_index: 1 })
    );

    // Duplicate symlink.
    let mut dup_link = base_entries_a(&info_a);
    dup_link.push(SyntheticEntry::Symlink {
        path: "usr/lib/libbeta.so.1",
        mode: 0o777,
        target: "libbeta.so.1.0",
    });
    let fixture = SyntheticFixture::build(&dup_link, &base_entries_b(&info_b), 256 * 1024);
    assert_eq!(
        collect_with_spec(fixture.dir_fd.as_fd(), &fixture.spec()),
        Err(UserServiceInputError::DuplicateMember { archive_index: 0 })
    );

    // Non-canonical path alias ./etc/alpha.conf.
    let alias_b = vec![
        SyntheticEntry::File {
            path: ".PKGINFO",
            mode: 0o644,
            data: &info_b,
        },
        SyntheticEntry::File {
            path: "./etc/alpha.conf",
            mode: 0o644,
            data: b"alpha-config\n",
        },
    ];
    let fixture = SyntheticFixture::build(&base_entries_a(&info_a), &alias_b, 256 * 1024);
    assert_eq!(
        collect_with_spec(fixture.dir_fd.as_fd(), &fixture.spec()),
        Err(UserServiceInputError::UnsafeTarMember { archive_index: 1 })
    );

    // Backslash alias spoofing a selected path (etc\alpha.conf) is refused,
    // while an unrelated non-selected systemd-escaped unit filename is ignored.
    let backslash_alias_b = vec![
        SyntheticEntry::File {
            path: ".PKGINFO",
            mode: 0o644,
            data: &info_b,
        },
        SyntheticEntry::File {
            path: "etc\\alpha.conf",
            mode: 0o644,
            data: b"alpha-config\n",
        },
    ];
    let fixture = SyntheticFixture::build(&base_entries_a(&info_a), &backslash_alias_b, 256 * 1024);
    assert_eq!(
        collect_with_spec(fixture.dir_fd.as_fd(), &fixture.spec()),
        Err(UserServiceInputError::UnsafeTarMember { archive_index: 1 })
    );

    let mut systemd_escaped_a = base_entries_a(&info_a);
    systemd_escaped_a.push(SyntheticEntry::File {
        path: "usr/lib/systemd/system/system-systemd\\x2dcryptsetup.slice",
        mode: 0o644,
        data: b"[Unit]\n",
    });
    let fixture = SyntheticFixture::build(&systemd_escaped_a, &base_entries_b(&info_b), 256 * 1024);
    assert!(collect_with_spec(fixture.dir_fd.as_fd(), &fixture.spec()).is_ok());

    // Cross-archive shadowing: archive 0 ships a path owned by archive 1.
    let mut cross_a = base_entries_a(&info_a);
    cross_a.push(SyntheticEntry::File {
        path: "etc/alpha.conf",
        mode: 0o644,
        data: b"alpha-config\n",
    });
    let fixture = SyntheticFixture::build(&cross_a, &base_entries_b(&info_b), 256 * 1024);
    assert_eq!(
        collect_with_spec(fixture.dir_fd.as_fd(), &fixture.spec()),
        Err(UserServiceInputError::UnsafeTarMember { archive_index: 0 })
    );

    // Special member (FIFO) and hardlink anywhere in archive are refused.
    let mut fifo_a = base_entries_a(&info_a);
    fifo_a.push(SyntheticEntry::Fifo {
        path: "tmp/bad.fifo",
        mode: 0o644,
    });
    let fixture = SyntheticFixture::build(&fifo_a, &base_entries_b(&info_b), 256 * 1024);
    assert_eq!(
        collect_with_spec(fixture.dir_fd.as_fd(), &fixture.spec()),
        Err(UserServiceInputError::UnsafeTarMember { archive_index: 0 })
    );

    let mut hardlink_a = base_entries_a(&info_a);
    hardlink_a.push(SyntheticEntry::Hardlink {
        path: "usr/lib/alias",
        target: "usr/lib/libbeta.so.1.0",
    });
    let fixture = SyntheticFixture::build(&hardlink_a, &base_entries_b(&info_b), 256 * 1024);
    assert_eq!(
        collect_with_spec(fixture.dir_fd.as_fd(), &fixture.spec()),
        Err(UserServiceInputError::UnsafeTarMember { archive_index: 0 })
    );
}

#[test]
fn synthetic_refuses_mode_suid_symlink_digest_missing_and_bounds() {
    let info_a = pkginfo_bytes("pkg-a", "1.0-1", "aarch64", &["MIT"]);
    let info_b = pkginfo_bytes("pkg-b", "2.0-1", "any", &["GPL-3.0-or-later"]);

    // SUID bit on selected regular file -> UnsafeTarMember.
    let suid_b = vec![
        SyntheticEntry::File {
            path: ".PKGINFO",
            mode: 0o644,
            data: &info_b,
        },
        SyntheticEntry::File {
            path: "etc/alpha.conf",
            mode: 0o4644,
            data: b"alpha-config\n",
        },
    ];
    let fixture = SyntheticFixture::build(&base_entries_a(&info_a), &suid_b, 256 * 1024);
    assert_eq!(
        collect_with_spec(fixture.dir_fd.as_fd(), &fixture.spec()),
        Err(UserServiceInputError::UnsafeTarMember { archive_index: 1 })
    );

    // Wrong regular mode (0755 instead of 0644) -> MemberMetadataMismatch.
    let bad_mode_b = vec![
        SyntheticEntry::File {
            path: ".PKGINFO",
            mode: 0o644,
            data: &info_b,
        },
        SyntheticEntry::File {
            path: "etc/alpha.conf",
            mode: 0o755,
            data: b"alpha-config\n",
        },
    ];
    let fixture = SyntheticFixture::build(&base_entries_a(&info_a), &bad_mode_b, 256 * 1024);
    assert_eq!(
        collect_with_spec(fixture.dir_fd.as_fd(), &fixture.spec()),
        Err(UserServiceInputError::MemberMetadataMismatch { archive_index: 1 })
    );

    // Wrong symlink target (relative) -> MemberMetadataMismatch.
    let bad_link_a = vec![
        SyntheticEntry::File {
            path: ".PKGINFO",
            mode: 0o644,
            data: &info_a,
        },
        SyntheticEntry::File {
            path: "usr/lib/libbeta.so.1.0",
            mode: 0o755,
            data: b"beta-lib-bytes",
        },
        SyntheticEntry::Symlink {
            path: "usr/lib/libbeta.so.1",
            mode: 0o777,
            target: "libother.so.1.0",
        },
    ];
    let fixture = SyntheticFixture::build(&bad_link_a, &base_entries_b(&info_b), 256 * 1024);
    assert_eq!(
        collect_with_spec(fixture.dir_fd.as_fd(), &fixture.spec()),
        Err(UserServiceInputError::MemberMetadataMismatch { archive_index: 0 })
    );

    // Absolute symlink target -> UnsafeTarMember.
    let abs_link_a = vec![
        SyntheticEntry::File {
            path: ".PKGINFO",
            mode: 0o644,
            data: &info_a,
        },
        SyntheticEntry::File {
            path: "usr/lib/libbeta.so.1.0",
            mode: 0o755,
            data: b"beta-lib-bytes",
        },
        SyntheticEntry::Symlink {
            path: "usr/lib/libbeta.so.1",
            mode: 0o777,
            target: "/usr/lib/libbeta.so.1.0",
        },
    ];
    let fixture = SyntheticFixture::build(&abs_link_a, &base_entries_b(&info_b), 256 * 1024);
    assert_eq!(
        collect_with_spec(fixture.dir_fd.as_fd(), &fixture.spec()),
        Err(UserServiceInputError::UnsafeTarMember { archive_index: 0 })
    );

    // Regular file content mismatch (same length, different byte) -> MemberDigestMismatch.
    let bad_data_b = vec![
        SyntheticEntry::File {
            path: ".PKGINFO",
            mode: 0o644,
            data: &info_b,
        },
        SyntheticEntry::File {
            path: "etc/alpha.conf",
            mode: 0o644,
            data: b"alpha-confiX\n",
        },
    ];
    let fixture = SyntheticFixture::build(&base_entries_a(&info_a), &bad_data_b, 256 * 1024);
    assert_eq!(
        collect_with_spec(fixture.dir_fd.as_fd(), &fixture.spec()),
        Err(UserServiceInputError::MemberDigestMismatch { archive_index: 1 })
    );

    // Missing required symlink -> MissingMember.
    let no_link_a = vec![
        SyntheticEntry::File {
            path: ".PKGINFO",
            mode: 0o644,
            data: &info_a,
        },
        SyntheticEntry::File {
            path: "usr/lib/libbeta.so.1.0",
            mode: 0o755,
            data: b"beta-lib-bytes",
        },
    ];
    let fixture = SyntheticFixture::build(&no_link_a, &base_entries_b(&info_b), 256 * 1024);
    assert_eq!(
        collect_with_spec(fixture.dir_fd.as_fd(), &fixture.spec()),
        Err(UserServiceInputError::MissingMember { archive_index: 0 })
    );

    // Decoded TAR size bound exceeded -> DecodedSizeLimitExceeded.
    let fixture = SyntheticFixture::build(
        &base_entries_a(&info_a),
        &base_entries_b(&info_b),
        1024, // smaller than the 5*512+ byte TAR
    );
    assert_eq!(
        collect_with_spec(fixture.dir_fd.as_fd(), &fixture.spec()),
        Err(UserServiceInputError::DecodedSizeLimitExceeded { archive_index: 0 })
    );

    // Output payload bound exceeded -> PayloadBoundExceeded.
    let fixture = SyntheticFixture::build(
        &base_entries_a(&info_a),
        &base_entries_b(&info_b),
        256 * 1024,
    );
    let mut bounded_spec = fixture.spec();
    bounded_spec.max_payload_bytes = fixture.expected_payload.len() - 1;
    assert_eq!(
        collect_with_spec(fixture.dir_fd.as_fd(), &bounded_spec),
        Err(UserServiceInputError::PayloadBoundExceeded)
    );

    // Aggregate digest mismatch -> AggregateDigestMismatch.
    let mut wrong_agg_spec = fixture.spec();
    wrong_agg_spec.aggregate_payload_sha256 =
        "0000000000000000000000000000000000000000000000000000000000000000";
    assert_eq!(
        collect_with_spec(fixture.dir_fd.as_fd(), &wrong_agg_spec),
        Err(UserServiceInputError::AggregateDigestMismatch)
    );
}

#[test]
fn synthetic_refuses_suid_archive_hardlink_alias_and_non_zstd() {
    let info_a = pkginfo_bytes("pkg-a", "1.0-1", "aarch64", &["MIT"]);
    let info_b = pkginfo_bytes("pkg-b", "2.0-1", "any", &["GPL-3.0-or-later"]);

    // Non-zstd bytes whose archive SHA matches -> DecompressionFailed.
    let dir = tempdir().unwrap();
    let plain = b"not-a-zstd-frame-at-all";
    fs::write(dir.path().join("bad.pkg.tar.zst"), plain).unwrap();
    let archives = [ArchivePin {
        filename: "bad.pkg.tar.zst",
        pkgname: "pkg-a",
        pkgver: "1.0-1",
        arch: "aarch64",
        size_bytes: plain.len() as u64,
        max_decoded_bytes: 16 * 1024,
        sha256: leak_str(Sha256Digest::of(plain).to_hex()),
        licenses: &["MIT"],
    }];
    let spec = CollectionSpec {
        archives: &archives,
        files: &[],
        symlinks: &[],
        aggregate_payload_bytes: 0,
        max_payload_bytes: 0,
        aggregate_payload_sha256: leak_str(Sha256Digest::of(b"").to_hex()),
        spec_identity_sha256: Sha256Digest::of(b"empty"),
        verify_compiled_policy: false,
    };
    let dir_fd = File::open(dir.path()).unwrap();
    assert_eq!(
        collect_with_spec(dir_fd.as_fd(), &spec),
        Err(UserServiceInputError::DecompressionFailed { archive_index: 0 })
    );

    // Inter-archive hardlink alias (two archive slots pointing at same inode).
    let tar = build_tar(&base_entries_a(&info_a));
    let zst = compress_zstd(&tar);
    let zst_sha = leak_str(Sha256Digest::of(&zst).to_hex());
    let dir = tempdir().unwrap();
    let p0 = dir.path().join("a.pkg.tar.zst");
    let p1 = dir.path().join("b.pkg.tar.zst");
    fs::write(&p0, &zst).unwrap();
    fs::hard_link(&p0, &p1).unwrap();
    let archives = [
        ArchivePin {
            filename: "a.pkg.tar.zst",
            pkgname: "pkg-a",
            pkgver: "1.0-1",
            arch: "aarch64",
            size_bytes: zst.len() as u64,
            max_decoded_bytes: 256 * 1024,
            sha256: zst_sha,
            licenses: &["MIT"],
        },
        ArchivePin {
            filename: "b.pkg.tar.zst",
            pkgname: "pkg-a",
            pkgver: "1.0-1",
            arch: "aarch64",
            size_bytes: zst.len() as u64,
            max_decoded_bytes: 256 * 1024,
            sha256: zst_sha,
            licenses: &["MIT"],
        },
    ];
    let spec = CollectionSpec {
        archives: &archives,
        files: &[],
        symlinks: &[],
        aggregate_payload_bytes: 0,
        max_payload_bytes: 0,
        aggregate_payload_sha256: leak_str(Sha256Digest::of(b"").to_hex()),
        spec_identity_sha256: Sha256Digest::of(b"alias"),
        verify_compiled_policy: false,
    };
    let dir_fd = File::open(dir.path()).unwrap();
    assert_eq!(
        collect_with_spec(dir_fd.as_fd(), &spec),
        Err(UserServiceInputError::UnsafeArchiveInput { archive_index: 1 })
    );

    // Symlink archive input -> UnsafeArchiveInput.
    let fixture = SyntheticFixture::build(
        &base_entries_a(&info_a),
        &base_entries_b(&info_b),
        256 * 1024,
    );
    let dir = tempdir().unwrap();
    let real = dir.path().join("real-a");
    fs::copy(fixture._dir.path().join("pkg-a.pkg.tar.zst"), &real).unwrap();
    symlink(&real, dir.path().join("pkg-a.pkg.tar.zst")).unwrap();
    fs::copy(
        fixture._dir.path().join("pkg-b.pkg.tar.zst"),
        dir.path().join("pkg-b.pkg.tar.zst"),
    )
    .unwrap();
    let sym_fd = File::open(dir.path()).unwrap();
    assert_eq!(
        collect_with_spec(sym_fd.as_fd(), &fixture.spec()),
        Err(UserServiceInputError::UnsafeArchiveInput { archive_index: 0 })
    );

    // SUID bit on archive file -> UnsafeArchiveInput.
    let dir = tempdir().unwrap();
    let p = dir.path().join("pkg-a.pkg.tar.zst");
    fs::copy(fixture._dir.path().join("pkg-a.pkg.tar.zst"), &p).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o4644)).unwrap();
    let suid_fd = File::open(dir.path()).unwrap();
    assert_eq!(
        collect_with_spec(suid_fd.as_fd(), &fixture.spec()),
        Err(UserServiceInputError::UnsafeArchiveInput { archive_index: 0 })
    );
}
