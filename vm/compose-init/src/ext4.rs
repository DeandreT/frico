// SPDX-License-Identifier: MIT
//! Ext4-specific lower validation, fixture xattr verification, and inspection flow.

use std::ffi::CString;
use std::fs::{self, Metadata, OpenOptions};
use std::io::{self, Read};
use std::os::unix::{
    ffi::OsStrExt,
    fs::{MetadataExt, OpenOptionsExt},
};
use std::path::{Path, PathBuf};

use crate::mounts::{Ext4Options, LOWER, MERGED, Mounts};
use crate::tree::{Counts, Index};
use crate::{Check, bounded_read, refuse_write};

const MAX_LOWER_ENTRIES: usize = 1_000_000;
const MAX_DEPTH: usize = 128;
const XATTR_LIST_MAX: usize = 64 * 1024;
const XATTR_VALUE_MAX: usize = 4096;
const MAX_FIXTURE_XATTRS: usize = 64;

const FIXTURE_DATA: &[u8] = b"Frico guest compose synthetic fixture\n";
const FIXTURE_USR_XATTR: &[u8] = b"frico-fixture:usr\0\x01";
const FIXTURE_DATA_XATTR: &[u8] = b"frico-fixture:data\0\x02";
// Linux POSIX ACL xattr wire format matching vm/tests/guest_compose_fixtures.py (uid 2345, gid 2346).
const EXT4_ACCESS_ACL: &[u8] = &[
    2, 0, 0, 0, 1, 0, 7, 0, 255, 255, 255, 255, 2, 0, 5, 0, 0x29, 0x09, 0, 0, 4, 0, 4, 0, 255, 255,
    255, 255, 8, 0, 1, 0, 0x2a, 0x09, 0, 0, 16, 0, 5, 0, 255, 255, 255, 255, 32, 0, 1, 0, 255, 255,
    255, 255,
];
const EXT4_DEFAULT_ACL: &[u8] = &[
    2, 0, 0, 0, 1, 0, 7, 0, 255, 255, 255, 255, 2, 0, 5, 0, 0x29, 0x09, 0, 0, 4, 0, 4, 0, 255, 255,
    255, 255, 8, 0, 4, 0, 0x2a, 0x09, 0, 0, 16, 0, 5, 0, 255, 255, 255, 255, 32, 0, 0, 0, 255, 255,
    255, 255,
];
const ZERO_CAPS: &[u8] = &[0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

struct FixtureContract<'a> {
    uid: u32,
    gid: u32,
    usr_attrs: &'a [(&'a [u8], &'a [u8])],
    data_attrs: &'a [(&'a [u8], &'a [u8])],
}

const EXT4_FIXTURE: FixtureContract<'static> = FixtureContract {
    uid: 123,
    gid: 456,
    usr_attrs: &[
        (b"system.posix_acl_access", EXT4_ACCESS_ACL),
        (b"system.posix_acl_default", EXT4_DEFAULT_ACL),
        (b"user.frico", FIXTURE_USR_XATTR),
    ],
    data_attrs: &[
        (b"user.frico", FIXTURE_DATA_XATTR),
        (b"security.capability", ZERO_CAPS),
    ],
};

fn check_overlay_xattrs(path: &Path, buffer: &mut [u8]) -> Check<()> {
    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| "unsupported_lower")?;
    // SAFETY: c_path is NUL-terminated and buffer is writable for its entire length.
    let size = unsafe {
        libc::llistxattr(c_path.as_ptr(), buffer.as_mut_ptr().cast(), buffer.len())
    };
    let length = usize::try_from(size).map_err(|_| "unsupported_lower")?;
    if buffer[..length]
        .split(|&byte| byte == 0)
        .any(|name| name.starts_with(b"trusted.overlay.") || name.starts_with(b"user.overlay."))
    {
        return Err("unsupported_lower");
    }
    Ok(())
}

pub fn check_lower(lower: &Path) -> Check<()> {
    let st = fs::symlink_metadata(lower).map_err(|_| "unsupported_lower")?;
    if !st.is_dir() {
        return Err("unsupported_lower");
    }
    let device = st.dev();
    let mut stack = Vec::new();
    let mut buffer = vec![0u8; XATTR_LIST_MAX];
    let open = |path: &Path| fs::read_dir(path).map_err(|_| "unsupported_lower");
    stack.push(open(lower)?);
    check_overlay_xattrs(lower, &mut buffer)?;
    let mut visited = 0usize;
    while let Some(directory) = stack.last_mut() {
        let Some(entry) = directory.next() else {
            stack.pop();
            continue;
        };
        visited += 1;
        if visited > MAX_LOWER_ENTRIES {
            return Err("unsupported_lower");
        }
        let path: PathBuf = entry.map_err(|_| "unsupported_lower")?.path();
        let st = fs::symlink_metadata(&path).map_err(|_| "unsupported_lower")?;
        // Stay on the lower ext4 filesystem (-xdev) and refuse special inodes/whiteouts.
        if st.dev() != device || !(st.is_file() || st.is_dir() || st.is_symlink()) {
            return Err("unsupported_lower");
        }
        check_overlay_xattrs(&path, &mut buffer)?;
        if st.is_dir() {
            if stack.len() >= MAX_DEPTH {
                return Err("unsupported_lower");
            }
            stack.push(open(&path)?);
        }
    }
    Ok(())
}

fn fixture_meta(path: &Path) -> Check<Metadata> {
    fs::symlink_metadata(path).map_err(|_| "fixture_metadata")
}

fn read_regular_nofollow(path: &Path, limit: u64) -> Check<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| "fixture_metadata")?;
    let st = file.metadata().map_err(|_| "fixture_metadata")?;
    if !st.is_file() {
        return Err("fixture_metadata");
    }
    let mut data = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut data)
        .map_err(|_| "fixture_metadata")?;
    if data.len() as u64 > limit {
        return Err("fixture_metadata");
    }
    Ok(data)
}

fn read_all_xattrs(path: &Path) -> Check<Vec<(Vec<u8>, Vec<u8>)>> {
    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| "fixture_metadata")?;
    let mut list_buf = vec![0u8; XATTR_LIST_MAX];
    // SAFETY: c_path is NUL-terminated and list_buf is writable for its entire length.
    let list_size = unsafe {
        libc::llistxattr(c_path.as_ptr(), list_buf.as_mut_ptr().cast(), list_buf.len())
    };
    let list_len = usize::try_from(list_size).map_err(|_| "fixture_metadata")?;
    if list_len == 0 {
        return Ok(Vec::new());
    }
    if list_buf[list_len - 1] != 0 {
        return Err("fixture_metadata");
    }
    let mut names: Vec<&[u8]> = list_buf[..list_len - 1].split(|&byte| byte == 0).collect();
    if names.len() > MAX_FIXTURE_XATTRS || names.iter().any(|name| name.is_empty()) {
        return Err("fixture_metadata");
    }
    names.sort_unstable();
    let mut value_buf = vec![0u8; XATTR_VALUE_MAX];
    let mut attrs = Vec::with_capacity(names.len());
    for name in names {
        let c_name = CString::new(name).map_err(|_| "fixture_metadata")?;
        // SAFETY: c_path and c_name are NUL-terminated; value_buf is writable for its entire length.
        let value_size = unsafe {
            libc::lgetxattr(
                c_path.as_ptr(),
                c_name.as_ptr(),
                value_buf.as_mut_ptr().cast(),
                value_buf.len(),
            )
        };
        let value_len = usize::try_from(value_size).map_err(|_| "fixture_metadata")?;
        attrs.push((name.to_vec(), value_buf[..value_len].to_vec()));
    }
    Ok(attrs)
}

fn verify_fixture_tree(root: &Path, contract: &FixtureContract<'_>) -> Check<()> {
    let usr = root.join("usr");
    let directory = usr.join("frico-fixture");
    let usr_st = fixture_meta(&usr)?;
    if !usr_st.is_dir()
        || (usr_st.mode() & 0o7777, usr_st.uid(), usr_st.gid())
            != (0o751, contract.uid, contract.gid)
        || !fixture_meta(&directory)?.is_dir()
    {
        return Err("fixture_metadata");
    }
    let data = directory.join("data");
    let data_st = fixture_meta(&data)?;
    let hard_st = fixture_meta(&directory.join("hard"))?;
    let link = directory.join("link");
    let link_st = fixture_meta(&link)?;
    if !data_st.is_file()
        || (
            data_st.mode() & 0o7777,
            data_st.uid(),
            data_st.gid(),
            data_st.nlink(),
        ) != (0o640, contract.uid, contract.gid, 2)
        || !hard_st.is_file()
        || (data_st.dev(), data_st.ino()) != (hard_st.dev(), hard_st.ino())
        || !link_st.is_symlink()
        || link_st.mode() & 0o7777 != 0o777
        || fs::read_link(link).map_err(|_| "fixture_metadata")? != Path::new("data")
    {
        return Err("fixture_metadata");
    }
    if read_regular_nofollow(&data, FIXTURE_DATA.len() as u64)? != FIXTURE_DATA {
        return Err("fixture_metadata");
    }
    Ok(())
}

fn require_xattrs(actual: &[(Vec<u8>, Vec<u8>)], expected: &[(&[u8], &[u8])]) -> Check<()> {
    for &(name, value) in expected {
        match actual.binary_search_by(|(key, _)| key.as_slice().cmp(name)) {
            Ok(index) if actual[index].1.as_slice() == value => {}
            _ => return Err("fixture_metadata"),
        }
    }
    Ok(())
}

fn verify_fixture_with(lower: &Path, merged: &Path, contract: &FixtureContract<'_>) -> Check<()> {
    verify_fixture_tree(lower, contract)?;
    verify_fixture_tree(merged, contract)?;
    let lower_usr = read_all_xattrs(&lower.join("usr"))?;
    let merged_usr = read_all_xattrs(&merged.join("usr"))?;
    if lower_usr != merged_usr {
        return Err("fixture_metadata");
    }
    let lower_data = read_all_xattrs(&lower.join("usr/frico-fixture/data"))?;
    let merged_data = read_all_xattrs(&merged.join("usr/frico-fixture/data"))?;
    if lower_data != merged_data {
        return Err("fixture_metadata");
    }
    require_xattrs(&lower_usr, contract.usr_attrs)?;
    require_xattrs(&lower_data, contract.data_attrs)?;
    Ok(())
}

pub fn verify_fixture(lower: &Path, merged: &Path) -> Check<()> {
    verify_fixture_with(lower, merged, &EXT4_FIXTURE)
}

fn reject_btrfs_only_files() -> Check<()> {
    crate::board::reject_board_control_files()?;
    for path in ["/session-binding", "/system-observation"] {
        match fs::symlink_metadata(path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            _ => return Err("setup"),
        }
    }
    Ok(())
}

pub fn inspect(mounts: &mut Mounts, options: Ext4Options<'_>) -> Check<Counts> {
    reject_btrfs_only_files()?;
    let raw_index = bounded_read("/target-index", 2 * 1024 * 1024).map_err(|_| "setup")?;
    let index = Index::parse(&raw_index).map_err(|_| "target_mismatch")?;
    let lower = Path::new(LOWER);
    let merged = Path::new(MERGED);
    mounts.prepare_ext4()?;
    index.check_conflicts(lower)?;
    check_lower(lower)?;
    mounts.compose_ext4()?;
    let counts = index.verify(lower, merged)?;
    refuse_write(LOWER)?;
    refuse_write(MERGED)?;
    if options.metadata_fixture {
        verify_fixture(lower, merged)?;
    }
    Ok(counts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::sync::atomic::{AtomicU64, Ordering};
    use sha2::{Digest, Sha256};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "compose-init-ext4-{label}-{}-{id}",
                std::process::id()
            ));
            fs::create_dir(&path).expect("create test tempdir");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn set_xattr(path: &Path, name: &str, value: &[u8]) {
        let c_path = CString::new(path.as_os_str().as_bytes()).expect("c path");
        let c_name = CString::new(name).expect("c name");
        // SAFETY: pointers reference live NUL-terminated strings and valid byte slice.
        let rc = unsafe {
            libc::lsetxattr(
                c_path.as_ptr(),
                c_name.as_ptr(),
                value.as_ptr().cast(),
                value.len(),
                0,
            )
        };
        assert_eq!(
            rc,
            0,
            "lsetxattr({name}) failed on {:?}: {}",
            path,
            io::Error::last_os_error()
        );
    }

    fn hex(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            use std::fmt::Write;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        hex(&Sha256::digest(bytes))
    }

    fn posix_acl(uid: u32, gid: u32, group_perm: u16, other_perm: u16) -> [u8; 52] {
        let mut out = [0u8; 52];
        out[0..4].copy_from_slice(&2u32.to_le_bytes());
        let entries: [(u16, u16, u32); 6] = [
            (1, 7, u32::MAX),
            (2, 5, uid),
            (4, 4, u32::MAX),
            (8, group_perm, gid),
            (16, 5, u32::MAX),
            (32, other_perm, u32::MAX),
        ];
        for (idx, (tag, perm, id)) in entries.into_iter().enumerate() {
            let off = 4 + idx * 8;
            out[off..off + 2].copy_from_slice(&tag.to_le_bytes());
            out[off + 2..off + 4].copy_from_slice(&perm.to_le_bytes());
            out[off + 4..off + 8].copy_from_slice(&id.to_le_bytes());
        }
        out
    }

    fn build_synthetic_fixture(root: &Path, access_acl: &[u8], default_acl: &[u8]) {
        let usr = root.join("usr");
        let inner = usr.join("frico-fixture");
        fs::create_dir_all(&inner).unwrap();
        let data = inner.join("data");
        fs::write(&data, FIXTURE_DATA).unwrap();
        fs::set_permissions(&data, fs::Permissions::from_mode(0o640)).unwrap();
        fs::hard_link(&data, inner.join("hard")).unwrap();
        symlink("data", inner.join("link")).unwrap();
        // Set directory mode after creating children so ACL mask matches 0751.
        fs::set_permissions(&usr, fs::Permissions::from_mode(0o751)).unwrap();
        set_xattr(&usr, "system.posix_acl_access", access_acl);
        set_xattr(&usr, "system.posix_acl_default", default_acl);
        set_xattr(&usr, "user.frico", FIXTURE_USR_XATTR);
        set_xattr(&data, "user.frico", FIXTURE_DATA_XATTR);
    }

    #[test]
    fn ext4_fixture_wire_bytes_match_published_fixture_generator() {
        assert_eq!(
            hex(EXT4_ACCESS_ACL),
            "0200000001000700ffffffff020005002909000004000400ffffffff080001002a09000010000500ffffffff20000100ffffffff"
        );
        assert_eq!(
            hex(EXT4_DEFAULT_ACL),
            "0200000001000700ffffffff020005002909000004000400ffffffff080004002a09000010000500ffffffff20000000ffffffff"
        );
        assert_eq!(
            hex(FIXTURE_USR_XATTR),
            "667269636f2d666978747572653a7573720001"
        );
        assert_eq!(
            hex(FIXTURE_DATA_XATTR),
            "667269636f2d666978747572653a646174610002"
        );
        assert_eq!(
            hex(ZERO_CAPS),
            "0000000200000000000000000000000000000000"
        );
    }

    #[test]
    fn lower_check_accepts_regular_tree_and_refuses_overlay_xattrs_and_special_inodes() {
        let dir = TempDir::new("lower");
        let sub = dir.path().join("usr/share");
        fs::create_dir_all(&sub).unwrap();
        let file = sub.join("note");
        fs::write(&file, b"ok").unwrap();
        symlink("missing-target", sub.join("dangling")).unwrap();
        set_xattr(&file, "user.frico", b"benign");
        assert_eq!(check_lower(dir.path()), Ok(()));

        // Genuine Linux overlay control xattr must fail closed.
        let bad_xattr = TempDir::new("overlay-xattr");
        fs::create_dir(bad_xattr.path().join("dir")).unwrap();
        set_xattr(&bad_xattr.path().join("dir"), "user.overlay.opaque", b"y");
        assert_eq!(check_lower(bad_xattr.path()), Err("unsupported_lower"));

        let bad_redirect = TempDir::new("overlay-redirect");
        let target_file = bad_redirect.path().join("file");
        fs::write(&target_file, b"x").unwrap();
        set_xattr(&target_file, "user.overlay.redirect", b"/elsewhere");
        assert_eq!(check_lower(bad_redirect.path()), Err("unsupported_lower"));

        // Special inode (FIFO) must be refused without opening it.
        let bad_fifo = TempDir::new("fifo");
        let fifo = CString::new(bad_fifo.path().join("pipe").as_os_str().as_bytes()).unwrap();
        // SAFETY: fifo is a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert_eq!(check_lower(bad_fifo.path()), Err("unsupported_lower"));
    }

    #[test]
    fn target_index_conflicts_and_merged_verification_preserve_ext4_semantics() {
        let dir = TempDir::new("compose");
        let lower = dir.path().join("lower");
        let merged = dir.path().join("merged");
        fs::create_dir_all(lower.join("usr")).unwrap();
        fs::set_permissions(&lower, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(lower.join("usr"), fs::Permissions::from_mode(0o751)).unwrap();

        fs::create_dir_all(merged.join("usr/bin")).unwrap();
        fs::set_permissions(&merged, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(merged.join("usr"), fs::Permissions::from_mode(0o751)).unwrap();
        fs::set_permissions(merged.join("usr/bin"), fs::Permissions::from_mode(0o755)).unwrap();
        let payload = b"synthetic target binary";
        fs::write(merged.join("usr/bin/app"), payload).unwrap();
        fs::set_permissions(merged.join("usr/bin/app"), fs::Permissions::from_mode(0o755)).unwrap();
        symlink("app", merged.join("usr/bin/app-link")).unwrap();

        let digest = sha256_hex(payload);
        let raw = format!(
            "dir\t755\t-\tusr\n\
             dir\t755\t-\tusr/bin\n\
             file\t755\t{digest}\tusr/bin/app\n\
             symlink\t777\tapp\tusr/bin/app-link\n"
        );
        let index = Index::parse(raw.as_bytes()).unwrap();
        assert_eq!(index.check_conflicts(&lower), Ok(()));
        let counts = index.verify(&lower, &merged).unwrap();
        assert_eq!((counts.leaves, counts.shared), (2, 2));

        // Shared directory metadata drift -> system_metadata.
        fs::set_permissions(merged.join("usr"), fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(index.verify(&lower, &merged).err(), Some("system_metadata"));
        fs::set_permissions(merged.join("usr"), fs::Permissions::from_mode(0o751)).unwrap();

        // Target file content or mode mismatch -> target_mismatch.
        fs::set_permissions(merged.join("usr/bin/app"), fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(index.verify(&lower, &merged).err(), Some("target_mismatch"));
        fs::set_permissions(merged.join("usr/bin/app"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(merged.join("usr/bin/app"), b"tampered").unwrap();
        assert_eq!(index.verify(&lower, &merged).err(), Some("target_mismatch"));

        // Lower conflicts: leaf_overlap, structure, symlink_ancestor.
        fs::create_dir_all(lower.join("usr/bin")).unwrap();
        fs::write(lower.join("usr/bin/app"), b"existing").unwrap();
        assert_eq!(index.check_conflicts(&lower), Err("leaf_overlap"));
        fs::remove_dir_all(lower.join("usr/bin")).unwrap();
        fs::write(lower.join("usr/bin"), b"not-a-dir").unwrap();
        assert_eq!(index.check_conflicts(&lower), Err("structure"));
        fs::remove_file(lower.join("usr/bin")).unwrap();
        symlink("somewhere", lower.join("usr/bin")).unwrap();
        assert_eq!(index.check_conflicts(&lower), Err("symlink_ancestor"));
    }

    #[test]
    fn genuine_linux_xattrs_acls_hardlinks_and_lower_merged_equality_are_enforced() {
        let dir = TempDir::new("fixture");
        let owner = fs::symlink_metadata(dir.path()).unwrap();
        let access_acl = posix_acl(owner.uid(), owner.gid(), 1, 1);
        let default_acl = posix_acl(owner.uid(), owner.gid(), 4, 0);
        // Verify helper matches the exact production ext4 wire bytes for (2345, 2346).
        assert_eq!(posix_acl(2345, 2346, 1, 1).as_slice(), EXT4_ACCESS_ACL);
        assert_eq!(posix_acl(2345, 2346, 4, 0).as_slice(), EXT4_DEFAULT_ACL);

        let lower = dir.path().join("lower");
        let merged = dir.path().join("merged");
        build_synthetic_fixture(&lower, &access_acl, &default_acl);
        build_synthetic_fixture(&merged, &access_acl, &default_acl);

        // Production contract requires uid 123, gid 456, and security.capability -> refuses unprivileged fixture.
        assert_eq!(verify_fixture(&lower, &merged), Err("fixture_metadata"));

        let host_contract = FixtureContract {
            uid: owner.uid(),
            gid: owner.gid(),
            usr_attrs: &[
                (b"system.posix_acl_access", &access_acl),
                (b"system.posix_acl_default", &default_acl),
                (b"user.frico", FIXTURE_USR_XATTR),
            ],
            data_attrs: &[(b"user.frico", FIXTURE_DATA_XATTR)],
        };
        assert_eq!(verify_fixture_with(&lower, &merged, &host_contract), Ok(()));

        // Extra xattr present only on merged must break exact lower==merged xattr equality.
        set_xattr(&merged.join("usr/frico-fixture/data"), "user.extra", b"1");
        assert_eq!(
            verify_fixture_with(&lower, &merged, &host_contract),
            Err("fixture_metadata")
        );
        // Matching extra xattr on both still succeeds if required attrs match, while tampering user.frico fails.
        set_xattr(&lower.join("usr/frico-fixture/data"), "user.extra", b"1");
        assert_eq!(verify_fixture_with(&lower, &merged, &host_contract), Ok(()));
        set_xattr(&lower.join("usr/frico-fixture/data"), "user.frico", b"wrong");
        set_xattr(&merged.join("usr/frico-fixture/data"), "user.frico", b"wrong");
        assert_eq!(
            verify_fixture_with(&lower, &merged, &host_contract),
            Err("fixture_metadata")
        );

        // Broken hardlink (distinct inodes) must be refused.
        let broken = TempDir::new("broken-link");
        let b_lower = broken.path().join("lower");
        let b_merged = broken.path().join("merged");
        build_synthetic_fixture(&b_lower, &access_acl, &default_acl);
        build_synthetic_fixture(&b_merged, &access_acl, &default_acl);
        fs::remove_file(b_merged.join("usr/frico-fixture/hard")).unwrap();
        fs::write(b_merged.join("usr/frico-fixture/hard"), FIXTURE_DATA).unwrap();
        assert_eq!(
            verify_fixture_with(&b_lower, &b_merged, &host_contract),
            Err("fixture_metadata")
        );

        // Wrong symlink target must be refused.
        let bad_sym = TempDir::new("bad-symlink");
        let s_lower = bad_sym.path().join("lower");
        let s_merged = bad_sym.path().join("merged");
        build_synthetic_fixture(&s_lower, &access_acl, &default_acl);
        build_synthetic_fixture(&s_merged, &access_acl, &default_acl);
        fs::remove_file(s_merged.join("usr/frico-fixture/link")).unwrap();
        symlink("hard", s_merged.join("usr/frico-fixture/link")).unwrap();
        assert_eq!(
            verify_fixture_with(&s_lower, &s_merged, &host_contract),
            Err("fixture_metadata")
        );

        // Tampered data contents must be refused.
        let bad_data = TempDir::new("bad-data");
        let d_lower = bad_data.path().join("lower");
        let d_merged = bad_data.path().join("merged");
        build_synthetic_fixture(&d_lower, &access_acl, &default_acl);
        build_synthetic_fixture(&d_merged, &access_acl, &default_acl);
        fs::write(d_merged.join("usr/frico-fixture/data"), b"tampered\n").unwrap();
        assert_eq!(
            verify_fixture_with(&d_lower, &d_merged, &host_contract),
            Err("fixture_metadata")
        );
    }

    #[test]
    fn write_probe_rejects_writable_dir_and_preexisting_probe() {
        let dir = TempDir::new("write-probe");
        let tree = dir.path().to_str().unwrap();
        assert_eq!(refuse_write(tree), Err("write_probe"));
        // Probe dir was created on writable tree; calling again sees existing entry -> write_probe.
        assert_eq!(refuse_write(tree), Err("write_probe"));
    }
}
