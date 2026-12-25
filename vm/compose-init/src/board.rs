// SPDX-License-Identifier: MIT
//! Isolated `btrfs-board` mode: board ext4 verification, overlay checks, and receipt hashing.

use std::ffi::CString;
use std::fs::{self, Metadata, OpenOptions};
use std::io::{self, Read};
use std::os::unix::{
    ffi::OsStrExt,
    fs::{MetadataExt, OpenOptionsExt},
};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::board_index::{
    BoardContext, BoardFeatures, BoardIndex, CONTEXT_HEADER, Kind, MAX_BOARD_CONTEXT_BYTES,
    MAX_BOARD_ENTRIES, MAX_BOARD_INDEX_BYTES,
};
use crate::board_prereqs;
use crate::fixture;
use crate::mounts::{BOARD, BOARD_FS, BoardOptions, LOWER, MERGED, Mounts};
use crate::tree::{self, Counts};
use crate::{Check, bounded_read_nofollow, refuse_write, same_directory, sha256_hex};

const MAX_DEPTH: usize = 128;

pub(crate) struct BoardReport {
    pub counts: Counts,
    pub receipt_sha256: String,
}

fn lookup(path: &Path) -> Check<Option<Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(st) => Ok(Some(st)),
        Err(exc) if exc.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err("structure"),
    }
}

fn require_zero_xattrs(path: &Path) -> Check<()> {
    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| "board_xattr")?;
    // SAFETY: `c_path` is NUL-terminated; null buffer with size 0 queries total xattr list length.
    let size = unsafe { libc::llistxattr(c_path.as_ptr(), std::ptr::null_mut(), 0) };
    if size != 0 {
        return Err("board_xattr");
    }
    Ok(())
}

fn file_matches_exact(
    path: &Path,
    expected_st: &Metadata,
    expected_size: u64,
    expected_sha256: &str,
    err_code: &'static str,
) -> Check<()> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| err_code)?;
    let fst = file.metadata().map_err(|_| err_code)?;
    if !fst.is_file()
        || (fst.dev(), fst.ino()) != (expected_st.dev(), expected_st.ino())
        || fst.size() != expected_size
    {
        return Err(err_code);
    }
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let len = file.read(&mut buf).map_err(|_| err_code)?;
        if len == 0 {
            break;
        }
        total = total.checked_add(len as u64).ok_or(err_code)?;
        if total > expected_size {
            return Err(err_code);
        }
        hasher.update(&buf[..len]);
    }
    if total != expected_size {
        return Err(err_code);
    }
    let digest = hasher.finalize();
    let hex = b"0123456789abcdef";
    let (pairs, rem) = expected_sha256.as_bytes().as_chunks::<2>();
    if pairs.len() != 32 || !rem.is_empty() {
        return Err(err_code);
    }
    if !digest
        .iter()
        .zip(pairs)
        .all(|(&b, p)| *p == [hex[usize::from(b >> 4)], hex[usize::from(b & 15)]])
    {
        return Err(err_code);
    }
    Ok(())
}

pub(crate) fn check_conflicts(index: &BoardIndex<'_>, lower: &Path) -> Check<()> {
    for entry in index.entries() {
        let Some(st) = lookup(&lower.join(entry.relative))? else {
            continue;
        };
        if entry.kind != Kind::Dir {
            return Err("leaf_overlap");
        }
        if st.is_symlink() {
            return Err("symlink_ancestor");
        }
        if !st.is_dir() {
            return Err("structure");
        }
    }
    Ok(())
}

pub(crate) fn verify_merged(index: &BoardIndex<'_>, lower: &Path, merged: &Path) -> Check<Counts> {
    verify_merged_with_owner(index, lower, merged, 0, 0)
}

fn verify_merged_with_owner(
    index: &BoardIndex<'_>,
    lower: &Path,
    merged: &Path,
    expected_uid: u32,
    expected_gid: u32,
) -> Check<Counts> {
    same_directory(lower, merged)?;
    let mut counts = Counts {
        leaves: 0,
        shared: 1,
    };
    for entry in index.entries() {
        let item = merged.join(entry.relative);
        let st = fs::symlink_metadata(&item).map_err(|_| "target_mismatch")?;
        match entry.kind {
            Kind::Dir if st.is_dir() => {
                let system = lower.join(entry.relative);
                if lookup(&system)?.is_some() {
                    same_directory(&system, &item)?;
                    counts.shared += 1;
                    continue;
                }
                if (st.mode() & 0o7777, st.uid(), st.gid())
                    != (entry.mode, expected_uid, expected_gid)
                {
                    return Err("target_mismatch");
                }
            }
            Kind::File if st.is_file() => {
                if (st.mode() & 0o7777, st.uid(), st.gid(), st.size())
                    != (entry.mode, expected_uid, expected_gid, entry.size)
                {
                    return Err("target_mismatch");
                }
                file_matches_exact(&item, &st, entry.size, entry.expected, "target_mismatch")?;
                counts.leaves += 1;
            }
            Kind::Symlink if st.is_symlink() => {
                if (st.mode() & 0o7777, st.uid(), st.gid()) != (0o777, expected_uid, expected_gid) {
                    return Err("target_mismatch");
                }
                let target = fs::read_link(&item).map_err(|_| "target_mismatch")?;
                if target.as_os_str().as_bytes() != entry.expected.as_bytes() {
                    return Err("target_mismatch");
                }
                counts.leaves += 1;
            }
            _ => return Err("target_mismatch"),
        }
    }
    Ok(counts)
}

pub(crate) fn verify_board_fs(board_fs: &Path, index: &BoardIndex<'_>) -> Check<()> {
    verify_board_fs_with_owner(board_fs, index, 0, 0)
}

fn verify_board_fs_with_owner(
    board_fs: &Path,
    index: &BoardIndex<'_>,
    expected_uid: u32,
    expected_gid: u32,
) -> Check<()> {
    let root_st = fs::symlink_metadata(board_fs).map_err(|_| "board_root")?;
    if !root_st.is_dir()
        || (root_st.mode() & 0o7777, root_st.uid(), root_st.gid())
            != (0o755, expected_uid, expected_gid)
    {
        return Err("board_root");
    }
    require_zero_xattrs(board_fs)?;
    let root_dev = root_st.dev();

    let mut saw_lost_found = false;
    let mut saw_overlay = false;
    for entry in fs::read_dir(board_fs).map_err(|_| "board_root")? {
        let entry = entry.map_err(|_| "board_root")?;
        let name = entry.file_name();
        if name.as_bytes() == b"lost+found" {
            saw_lost_found = true;
        } else if name.as_bytes() == b"overlay" {
            saw_overlay = true;
        } else {
            return Err("board_root");
        }
    }
    if !saw_lost_found || !saw_overlay {
        return Err("board_root");
    }

    let lost_found = board_fs.join("lost+found");
    let lf_st = fs::symlink_metadata(&lost_found).map_err(|_| "board_root")?;
    if !lf_st.is_dir()
        || lf_st.dev() != root_dev
        || (lf_st.mode() & 0o7777, lf_st.uid(), lf_st.gid()) != (0o700, expected_uid, expected_gid)
    {
        return Err("board_root");
    }
    require_zero_xattrs(&lost_found)?;
    if fs::read_dir(&lost_found)
        .map_err(|_| "board_root")?
        .next()
        .is_some()
    {
        return Err("board_root");
    }

    let overlay = board_fs.join("overlay");
    let ov_st = fs::symlink_metadata(&overlay).map_err(|_| "board_root")?;
    if !ov_st.is_dir()
        || ov_st.dev() != root_dev
        || (ov_st.mode() & 0o7777, ov_st.uid(), ov_st.gid()) != (0o755, expected_uid, expected_gid)
    {
        return Err("board_root");
    }
    require_zero_xattrs(&overlay)?;

    let mut stack: Vec<(String, fs::ReadDir)> = Vec::new();
    stack.push((
        String::new(),
        fs::read_dir(&overlay).map_err(|_| "board_root")?,
    ));
    let mut visited = 0usize;

    while let Some((prefix, dir)) = stack.last_mut() {
        let Some(item) = dir.next() else {
            stack.pop();
            continue;
        };
        let item = item.map_err(|_| "board_extra_entry")?;
        let name_os = item.file_name();
        let name = name_os.to_str().ok_or("board_extra_entry")?;
        let rel = if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}/{name}")
        };
        let child_path: PathBuf = item.path();
        let st = fs::symlink_metadata(&child_path).map_err(|_| "board_extra_entry")?;
        if st.dev() != root_dev || !(st.is_dir() || st.is_file() || st.is_symlink()) {
            return Err("board_extra_entry");
        }
        let entry = index.get(&rel).ok_or("board_extra_entry")?;
        require_zero_xattrs(&child_path)?;
        if (st.uid(), st.gid()) != (expected_uid, expected_gid) || (st.mode() & 0o7777) > 0o0777 {
            return Err("board_metadata");
        }
        visited += 1;
        if visited > MAX_BOARD_ENTRIES {
            return Err("board_extra_entry");
        }
        match entry.kind {
            Kind::Dir => {
                if !st.is_dir() || (st.mode() & 0o7777) != entry.mode {
                    return Err("board_metadata");
                }
                if stack.len() >= MAX_DEPTH {
                    return Err("board_extra_entry");
                }
                let child_dir = fs::read_dir(&child_path).map_err(|_| "board_metadata")?;
                stack.push((rel, child_dir));
            }
            Kind::File => {
                if !st.is_file()
                    || st.nlink() != 1
                    || (st.mode() & 0o7777) != entry.mode
                    || st.size() != entry.size
                {
                    return Err("board_metadata");
                }
                file_matches_exact(
                    &child_path,
                    &st,
                    entry.size,
                    entry.expected,
                    "board_metadata",
                )?;
            }
            Kind::Symlink => {
                if !st.is_symlink() || (st.mode() & 0o7777) != 0o777 {
                    return Err("board_metadata");
                }
                let target = fs::read_link(&child_path).map_err(|_| "board_metadata")?;
                if target.as_os_str().as_bytes() != entry.expected.as_bytes() {
                    return Err("board_metadata");
                }
            }
        }
    }

    if visited != index.entries().len() {
        return Err("board_metadata");
    }
    Ok(())
}

pub(crate) fn receipt_sha256(
    context: &BoardContext<'_>,
    features: BoardFeatures,
    counts: &Counts,
    metadata_fixture: bool,
) -> String {
    let payload = format!(
        "{CONTEXT_HEADER}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
        context.nonce,
        context.subvolid,
        context.volume_sha256,
        context.board_image_bytes,
        context.board_image_sha256,
        context.board_index_sha256,
        features.canonical_string(),
        counts.leaves,
        counts.shared,
        u8::from(metadata_fixture),
    );
    sha256_hex(payload.as_bytes())
}

pub(crate) fn reject_board_control_files() -> Check<()> {
    for path in ["/board-layer-context", "/board-index"] {
        match fs::symlink_metadata(path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            _ => return Err("setup"),
        }
    }
    Ok(())
}

fn reject_board_conflicting_files() -> Check<()> {
    for path in [
        "/target",
        "/target-index",
        "/session-binding",
        "/system-observation",
    ] {
        match fs::symlink_metadata(path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            _ => return Err("setup"),
        }
    }
    Ok(())
}

pub(crate) fn inspect(mounts: &mut Mounts, options: BoardOptions<'_>) -> Check<BoardReport> {
    reject_board_conflicting_files()?;
    let raw_context = bounded_read_nofollow("/board-layer-context", MAX_BOARD_CONTEXT_BYTES)
        .map_err(|_| "setup")?;
    let context = BoardContext::parse(&raw_context, options.nonce, options.subvolid)?;
    let raw_index =
        bounded_read_nofollow("/board-index", MAX_BOARD_INDEX_BYTES).map_err(|_| "board_index")?;
    let index = BoardIndex::parse(&raw_index, context.board_index_sha256)?;

    mounts.prepare_btrfs_board(
        options.subvolid,
        context.board_image_bytes,
        context.board_image_sha256,
    )?;

    let lower = Path::new(LOWER);
    let board_fs = Path::new(BOARD_FS);
    let board = Path::new(BOARD);
    let merged = Path::new(MERGED);

    verify_board_fs(board_fs, &index)?;
    check_conflicts(&index, lower)?;
    tree::check_lower(lower)?;
    board_prereqs::check_lower_prerequisites(lower, board, &index)?;

    mounts.compose_btrfs_board(options.subvolid)?;
    let counts = verify_merged(&index, lower, merged)?;
    refuse_write(LOWER)?;
    refuse_write(BOARD_FS)?;
    refuse_write(BOARD)?;
    refuse_write(MERGED)?;

    if options.metadata_fixture {
        fixture::verify(lower)?;
        fixture::verify(merged)?;
    }

    let receipt = receipt_sha256(
        &context,
        index.features(),
        &counts,
        options.metadata_fixture,
    );
    Ok(BoardReport {
        counts,
        receipt_sha256: receipt,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::board_index::build_index_bytes;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "compose-init-board-{label}-{}-{id}",
                std::process::id()
            ));
            fs::create_dir(&path).unwrap();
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
        let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
        let c_name = CString::new(name).unwrap();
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
        assert_eq!(rc, 0, "lsetxattr({name}) failed");
    }

    #[test]
    fn board_fs_and_merged_checks_catch_tamper_xattrs_hardlinks_owner_and_extras() {
        let dir = TempDir::new("fs");
        let owner = fs::symlink_metadata(dir.path()).unwrap();
        let (uid, gid) = (owner.uid(), owner.gid());

        let board_fs = dir.path().join("board-fs");
        let lost_found = board_fs.join("lost+found");
        let overlay = board_fs.join("overlay");
        fs::create_dir_all(&lost_found).unwrap();
        fs::create_dir_all(overlay.join("usr/lib")).unwrap();
        fs::set_permissions(&board_fs, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&lost_found, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&overlay, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(overlay.join("usr"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(overlay.join("usr/lib"), fs::Permissions::from_mode(0o755)).unwrap();

        let payload = b"board-layer-binary";
        let sha = sha256_hex(payload);
        let file_path = overlay.join("usr/lib/libpico.so.1");
        fs::write(&file_path, payload).unwrap();
        fs::set_permissions(&file_path, fs::Permissions::from_mode(0o644)).unwrap();
        symlink("libpico.so.1", overlay.join("usr/lib/libpico.so")).unwrap();

        let rows = vec![
            "dir\t0755\t0:0\t0\t-\tusr".to_owned(),
            "dir\t0755\t0:0\t0\t-\tusr/lib".to_owned(),
            "symlink\t0777\t0:0\t0\tlibpico.so.1\tusr/lib/libpico.so".to_owned(),
            format!(
                "file\t0644\t0:0\t{}\t{sha}\tusr/lib/libpico.so.1",
                payload.len()
            ),
        ];
        let raw = build_index_bytes("none", "none", &rows);
        let index = BoardIndex::parse(&raw, &sha256_hex(&raw)).unwrap();

        if uid != 0 || gid != 0 {
            assert_eq!(verify_board_fs(&board_fs, &index), Err("board_root"));
        }
        assert_eq!(
            verify_board_fs_with_owner(&board_fs, &index, uid, gid),
            Ok(())
        );

        fs::write(lost_found.join("stray"), b"x").unwrap();
        assert_eq!(
            verify_board_fs_with_owner(&board_fs, &index, uid, gid),
            Err("board_root")
        );
        fs::remove_file(lost_found.join("stray")).unwrap();

        fs::write(board_fs.join("extra"), b"x").unwrap();
        assert_eq!(
            verify_board_fs_with_owner(&board_fs, &index, uid, gid),
            Err("board_root")
        );
        fs::remove_file(board_fs.join("extra")).unwrap();

        fs::write(overlay.join("usr/lib/hidden"), b"x").unwrap();
        assert_eq!(
            verify_board_fs_with_owner(&board_fs, &index, uid, gid),
            Err("board_extra_entry")
        );
        fs::remove_file(overlay.join("usr/lib/hidden")).unwrap();

        let fifo = CString::new(overlay.join("usr/pipe").as_os_str().as_bytes()).unwrap();
        // SAFETY: `fifo` is NUL-terminated.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert_eq!(
            verify_board_fs_with_owner(&board_fs, &index, uid, gid),
            Err("board_extra_entry")
        );
        fs::remove_file(overlay.join("usr/pipe")).unwrap();

        set_xattr(&file_path, "user.evil", b"1");
        assert_eq!(
            verify_board_fs_with_owner(&board_fs, &index, uid, gid),
            Err("board_xattr")
        );
        let c_file = CString::new(file_path.as_os_str().as_bytes()).unwrap();
        let c_attr = CString::new("user.evil").unwrap();
        // SAFETY: valid NUL-terminated strings.
        assert_eq!(
            unsafe { libc::lremovexattr(c_file.as_ptr(), c_attr.as_ptr()) },
            0
        );

        let outside_link = dir.path().join("outside-hardlink");
        fs::hard_link(&file_path, &outside_link).unwrap();
        assert_eq!(
            verify_board_fs_with_owner(&board_fs, &index, uid, gid),
            Err("board_metadata")
        );
        fs::remove_file(&outside_link).unwrap();

        fs::write(&file_path, b"BOARD-layer-binary").unwrap();
        assert_eq!(
            verify_board_fs_with_owner(&board_fs, &index, uid, gid),
            Err("board_metadata")
        );
        fs::write(&file_path, payload).unwrap();

        fs::remove_file(&file_path).unwrap();
        assert_eq!(
            verify_board_fs_with_owner(&board_fs, &index, uid, gid),
            Err("board_metadata")
        );
        fs::write(&file_path, payload).unwrap();
        fs::set_permissions(&file_path, fs::Permissions::from_mode(0o644)).unwrap();

        let lower = dir.path().join("lower");
        let merged = dir.path().join("merged");
        fs::create_dir_all(lower.join("usr")).unwrap();
        fs::set_permissions(&lower, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(lower.join("usr"), fs::Permissions::from_mode(0o751)).unwrap();

        fs::create_dir_all(merged.join("usr/lib")).unwrap();
        fs::set_permissions(&merged, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(merged.join("usr"), fs::Permissions::from_mode(0o751)).unwrap();
        fs::set_permissions(merged.join("usr/lib"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(merged.join("usr/lib/libpico.so.1"), payload).unwrap();
        fs::set_permissions(
            merged.join("usr/lib/libpico.so.1"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        symlink("libpico.so.1", merged.join("usr/lib/libpico.so")).unwrap();

        assert_eq!(check_conflicts(&index, &lower), Ok(()));
        let counts = verify_merged_with_owner(&index, &lower, &merged, uid, gid).unwrap();
        assert_eq!((counts.leaves, counts.shared), (2, 2));

        fs::set_permissions(merged.join("usr"), fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            verify_merged_with_owner(&index, &lower, &merged, uid, gid).err(),
            Some("system_metadata")
        );
        fs::set_permissions(merged.join("usr"), fs::Permissions::from_mode(0o751)).unwrap();

        fs::create_dir_all(lower.join("usr/lib")).unwrap();
        fs::write(lower.join("usr/lib/libpico.so.1"), b"conflict").unwrap();
        assert_eq!(check_conflicts(&index, &lower), Err("leaf_overlap"));
    }

    #[test]
    fn receipt_sha256_matches_exact_contract_wire_formula() {
        let ctx = BoardContext {
            nonce: "0123456789abcdef0123456789abcdef",
            subvolid: 256,
            volume_sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            board_image_bytes: 8_388_608,
            board_image_sha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            board_index_sha256: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        };
        let features = BoardFeatures {
            audio: true,
            manager: true,
            standalone: false,
            wifi: true,
        };
        let counts = Counts {
            leaves: 17,
            shared: 4,
        };
        let expected_text = concat!(
            "frico-board-layer-compose-v1\n",
            "0123456789abcdef0123456789abcdef\n",
            "256\n",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
            "8388608\n",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n",
            "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\n",
            "audio,manager,wifi\n",
            "17\n",
            "4\n",
            "1\n",
        );
        assert_eq!(
            receipt_sha256(&ctx, features, &counts, true),
            sha256_hex(expected_text.as_bytes())
        );
    }
}
