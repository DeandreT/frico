// SPDX-License-Identifier: MIT

use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::{self, Metadata};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use crate::mounts::{INSPECT, LOWER, TARGET};
use crate::pins::{ROOT_INDEX, SUBVOL, TARGET_INDEX, TARGET_TREE};
use crate::{
    Check, TARGET_FILE, TARGET_FILE_SHA, WRITE_PROBE, bounded_read, digest, file_digest, is_hex,
    relative,
};
use crate::{mounts, tree};

const ROOT_PREFIX: &str = "frico-system-base-v1\nprofile=pico4-runtime\n";
const MAX_INDEX: u64 = 2 * 1024 * 1024;
const MAX_FILE: u64 = 64 * 1024 * 1024;

struct Entry<'a> {
    kind: &'a str,
    mode: u32,
    size: u64,
    sha: &'a str,
    link: &'a str,
}

fn root_index(raw: &[u8]) -> Check<BTreeMap<&str, Entry<'_>>> {
    let text = std::str::from_utf8(raw).map_err(|_| "root_index")?;
    let rows = text
        .strip_prefix(ROOT_PREFIX)
        .and_then(|text| text.strip_suffix('\n'))
        .ok_or("root_index")?;
    let mut inventory = BTreeMap::new();
    let mut previous = "";
    for row in rows.split('\n') {
        let mut columns = row.split('\t');
        let mut next = || columns.next().ok_or("root_index");
        let (path, kind, mode, length, sha, link) =
            (next()?, next()?, next()?, next()?, next()?, next()?);
        let size: u64 = length.parse().map_err(|_| "root_index")?;
        let permissions = u32::from_str_radix(mode, 8).map_err(|_| "root_index")?;
        let valid_kind = match kind {
            "dir" => size == 0 && sha.is_empty() && link.is_empty(),
            "file" => size <= MAX_FILE && is_hex(sha, 64) && link.is_empty(),
            "symlink" => {
                size == 0
                    && sha.is_empty()
                    && permissions == 0o777
                    && !link.is_empty()
                    && !link.bytes().any(|byte| byte.is_ascii_control())
            }
            _ => false,
        };
        if columns.next().is_some()
            || !relative(path)
            || path <= previous
            || size.to_string() != length
            || format!("{permissions:04o}") != mode
            || permissions > 0o1777
            || !valid_kind
        {
            return Err("root_index");
        }
        inventory.insert(
            path,
            Entry {
                kind,
                mode: permissions,
                size,
                sha,
                link,
            },
        );
        previous = path;
    }
    Ok(inventory)
}

fn metadata(path: &Path, st: &Metadata, device: u64, owners: (u32, u32)) -> Check {
    if st.dev() != device || (st.uid(), st.gid()) != owners || st.mode() & 0o6000 != 0 {
        return Err("inventory_metadata");
    }
    let raw = CString::new(path.as_os_str().as_bytes()).map_err(|_| "inventory_metadata")?;
    // SAFETY: llistxattr with null/zero returns the byte count without following links.
    if unsafe { libc::llistxattr(raw.as_ptr(), std::ptr::null_mut(), 0) } != 0 {
        return Err("inventory_xattrs");
    }
    Ok(())
}

fn walk(
    root: &Path,
    limit: usize,
    owners: (u32, u32),
    mut visit: impl FnMut(&str, &Path, &Metadata) -> Check,
) -> Check<usize> {
    let st = fs::symlink_metadata(root).map_err(|_| "inventory_tree")?;
    if !st.is_dir() || st.mode() & 0o7777 != 0o755 {
        return Err("inventory_root");
    }
    let device = st.dev();
    metadata(root, &st, device, owners)?;
    let open = |path: &Path| fs::read_dir(path).map_err(|_| "inventory_tree");
    let mut stack = vec![open(root)?];
    let mut count = 0;
    while let Some(dir) = stack.last_mut() {
        let Some(child) = dir.next() else {
            stack.pop();
            continue;
        };
        let path = child.map_err(|_| "inventory_tree")?.path();
        let relative_path = path
            .strip_prefix(root)
            .ok()
            .and_then(Path::to_str)
            .ok_or("inventory_path")?;
        count += 1;
        if count > limit || !relative(relative_path) {
            return Err("inventory_path");
        }
        let st = fs::symlink_metadata(&path).map_err(|_| "inventory_tree")?;
        metadata(&path, &st, device, owners)?;
        if !st.is_file() && !st.is_dir() && !st.is_symlink() {
            return Err("inventory_kind");
        }
        visit(relative_path, &path, &st)?;
        if st.is_dir() {
            if stack.len() >= 128 {
                return Err("inventory_depth");
            }
            stack.push(open(&path)?);
        }
    }
    Ok(count)
}

fn verify_root(root: &Path, raw: &[u8], count: usize, owners: (u32, u32)) -> Check {
    let mut entries = root_index(raw)?;
    if entries.len() != count {
        return Err("root_index");
    }
    walk(root, count, owners, |relative, path, st| {
        let entry = entries.remove(relative).ok_or("root_unlisted")?;
        let check = match entry.kind {
            "dir" => st.is_dir(),
            "symlink" => {
                st.is_symlink()
                    && fs::read_link(path)
                        .is_ok_and(|link| link.as_os_str().as_bytes() == entry.link.as_bytes())
            }
            "file" => {
                st.is_file()
                    && st.len() == entry.size
                    && file_digest(path, MAX_FILE).is_ok_and(|sha| sha == entry.sha)
            }
            _ => false,
        };
        if !check || st.mode() & 0o7777 != entry.mode {
            return Err("root_mismatch");
        }
        Ok(())
    })?;
    entries.is_empty().then_some(()).ok_or("root_missing")
}

fn refuse_write(root: &Path) -> Check {
    let probe = root.join(WRITE_PROBE);
    if !fs::symlink_metadata(&probe)
        .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        || !fs::create_dir(&probe).is_err_and(|error| error.raw_os_error() == Some(libc::EROFS))
    {
        return Err("write_refusal");
    }
    Ok(())
}

fn verify_target_tree(
    target_root: &Path,
    expected_nodes: usize,
    expected_leaves: usize,
    expected_tree: &str,
    owners: (u32, u32),
) -> Check {
    let mut leaves = BTreeMap::<String, String>::new();
    let nodes = walk(target_root, expected_nodes, owners, |relative, path, st| {
        if st.is_dir() {
            return Ok(());
        }
        let mode = st.mode() & 0o7777;
        let row = if st.is_file() {
            let sha = file_digest(path, MAX_FILE).map_err(|_| "target_tree")?;
            format!("{relative}\tfile\t{mode:04o}\t{sha}\n")
        } else if st.is_symlink() {
            if mode != 0o777 {
                return Err("target_tree");
            }
            let target = fs::read_link(path).map_err(|_| "target_tree")?;
            let target = target.to_str().ok_or("target_tree")?;
            if target.is_empty() || target.bytes().any(|b| b.is_ascii_control()) {
                return Err("target_tree");
            }
            format!("{relative}\tsymlink\t0777\t{target}\n")
        } else {
            return Err("inventory_kind");
        };
        if leaves.insert(relative.to_owned(), row).is_some() {
            return Err("target_inventory");
        }
        Ok(())
    })?;
    if nodes != expected_nodes || leaves.len() != expected_leaves {
        return Err("target_inventory");
    }
    let mut canonical = Vec::new();
    for row in leaves.values() {
        canonical.extend_from_slice(row.as_bytes());
    }
    if digest(&canonical) != expected_tree {
        return Err("target_tree");
    }
    Ok(())
}

pub fn verify() -> Check {
    let root = bounded_read("/foss-root-index", MAX_INDEX).map_err(|_| "root_index")?;
    let target = bounded_read("/target-index", MAX_INDEX).map_err(|_| "target_index")?;
    if digest(&root) != ROOT_INDEX || digest(&target) != TARGET_INDEX {
        return Err("inventory_pin");
    }
    let lower = Path::new(LOWER);
    let target_root = Path::new(TARGET);
    let index = tree::Index::parse(&target)?;
    tree::check_lower(lower)?;
    verify_root(lower, &root, 2883, (0, 0))?;
    // Verify total target nodes and recompute Frico's canonical overlay_tree_sha256
    // directly from the 137 live target leaves in addition to the #106 index checks.
    verify_target_tree(target_root, 190, 137, TARGET_TREE, (0, 0))?;
    let empty = Path::new("/work/empty");
    fs::create_dir(empty)
        .and_then(|()| fs::set_permissions(empty, fs::Permissions::from_mode(0o755)))
        .map_err(|_| "target_inventory")?;
    let counts = index.verify(empty, target_root)?;
    let _ = fs::remove_dir(empty);
    if counts.leaves != 137 || counts.shared != 1 {
        return Err("target_inventory");
    }
    index.check_conflicts(lower)?;
    mounts::inspect(SUBVOL)?;
    let merged = Path::new(INSPECT);
    let counts = index.verify(lower, merged)?;
    if counts.leaves != 137
        || counts.shared != 19
        || file_digest(merged.join(TARGET_FILE), MAX_FILE).map_err(|_| "target_witness")?
            != TARGET_FILE_SHA
    {
        return Err("target_inventory");
    }
    for path in [lower, target_root, merged] {
        refuse_write(path)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempRoot(PathBuf);

    impl TempRoot {
        fn new(tag: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "frico-compose-boot-inv-{tag}-{}-{n}",
                std::process::id()
            ));
            fs::create_dir_all(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
            Self(path)
        }
    }

    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn root_index_rejects_unsorted_duplicate_and_malformed_records() {
        let row = "usr\tdir\t0755\t0\t\t\n";
        assert!(root_index(format!("{ROOT_PREFIX}{row}").as_bytes()).is_ok());
        for rows in [
            format!("{row}{row}"),
            row.replace("usr", "../usr"),
            row.replace("0755", "4755"),
            row.replace("\t0\t", "\t00\t"),
        ] {
            assert!(root_index(format!("{ROOT_PREFIX}{rows}").as_bytes()).is_err());
        }
    }

    #[test]
    fn verify_root_and_conflicts_fail_closed_on_tampering() {
        let root = TempRoot::new("root");
        let usr = root.0.join("usr");
        let lib = root.0.join("lib");
        let file = usr.join("data");
        fs::create_dir(&usr).unwrap();
        fs::set_permissions(&usr, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(&file, b"hello").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        symlink("usr", &lib).unwrap();

        let file_sha = digest(b"hello");
        let raw = format!(
            "{ROOT_PREFIX}lib\tsymlink\t0777\t0\t\tusr\nusr\tdir\t0755\t0\t\t\nusr/data\tfile\t0644\t5\t{file_sha}\t\n"
        );
        // SAFETY: geteuid and getegid have no pointer arguments.
        let owners = unsafe { (libc::geteuid(), libc::getegid()) };
        assert_eq!(verify_root(&root.0, raw.as_bytes(), 3, owners), Ok(()));

        // Target index collision controls: leaf overlap and symlink ancestor.
        let overlap_raw = format!("dir\t755\t-\tusr\nfile\t644\t{file_sha}\tusr/data\n");
        let overlap = tree::Index::parse(overlap_raw.as_bytes()).unwrap();
        assert_eq!(overlap.check_conflicts(&root.0), Err("leaf_overlap"));

        let link_anc_raw = format!("dir\t755\t-\tlib\nfile\t644\t{file_sha}\tlib/other\n");
        let link_anc = tree::Index::parse(link_anc_raw.as_bytes()).unwrap();
        assert_eq!(link_anc.check_conflicts(&root.0), Err("symlink_ancestor"));

        // Extra unlisted file fails closed (order-independent across filesystems).
        let extra = usr.join("extra");
        fs::write(&extra, b"x").unwrap();
        assert!(matches!(
            verify_root(&root.0, raw.as_bytes(), 3, owners),
            Err("root_unlisted" | "inventory_path")
        ));
        fs::remove_file(&extra).unwrap();

        // Modified file content fails closed.
        fs::write(&file, b"hell0").unwrap();
        assert_eq!(
            verify_root(&root.0, raw.as_bytes(), 3, owners),
            Err("root_mismatch")
        );
        fs::write(&file, b"hello").unwrap();

        // Wrong mode fails closed.
        fs::set_permissions(&file, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            verify_root(&root.0, raw.as_bytes(), 3, owners),
            Err("root_mismatch")
        );
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();

        // Missing indexed entry fails closed.
        fs::remove_file(&file).unwrap();
        assert_eq!(
            verify_root(&root.0, raw.as_bytes(), 3, owners),
            Err("root_missing")
        );
    }

    #[test]
    fn verify_target_tree_matches_canonical_digest_and_rejects_changes() {
        let target = TempRoot::new("target-tree");
        let bin = target.0.join("usr/bin");
        let share = target.0.join("usr/share/pico4");
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(&share).unwrap();
        for dir in [
            target.0.join("usr"),
            bin.clone(),
            target.0.join("usr/share"),
            share.clone(),
        ] {
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let tool = bin.join("tool");
        let cfg = share.join("cfg.json");
        let link = bin.join("alias");
        fs::write(&tool, b"tool-bytes").unwrap();
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(&cfg, b"{}\n").unwrap();
        fs::set_permissions(&cfg, fs::Permissions::from_mode(0o644)).unwrap();
        symlink("tool", &link).unwrap();

        // Exact Frico compute_overlay_tree_sha256: sorted by relative_path, leaves only,
        // 4-digit octal mode, sha256 for files and linkname for symlinks.
        let tool_sha = digest(b"tool-bytes");
        let cfg_sha = digest(b"{}\n");
        let expected_tree = digest(
            format!(
                "usr/bin/alias\tsymlink\t0777\ttool\nusr/bin/tool\tfile\t0755\t{tool_sha}\nusr/share/pico4/cfg.json\tfile\t0644\t{cfg_sha}\n"
            )
            .as_bytes(),
        );
        // SAFETY: geteuid and getegid have no pointer arguments.
        let owners = unsafe { (libc::geteuid(), libc::getegid()) };
        assert_eq!(
            verify_target_tree(&target.0, 7, 3, &expected_tree, owners),
            Ok(())
        );

        // Wrong tree pin fails closed.
        assert_eq!(
            verify_target_tree(&target.0, 7, 3, &"0".repeat(64), owners),
            Err("target_tree")
        );

        // Wrong leaf count fails closed even with same total nodes.
        assert_eq!(
            verify_target_tree(&target.0, 7, 2, &expected_tree, owners),
            Err("target_inventory")
        );

        // Modified file content fails closed.
        fs::write(&cfg, b"{\"a\":1}\n").unwrap();
        assert_eq!(
            verify_target_tree(&target.0, 7, 3, &expected_tree, owners),
            Err("target_tree")
        );
        fs::write(&cfg, b"{}\n").unwrap();

        // Modified mode fails closed.
        fs::set_permissions(&cfg, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            verify_target_tree(&target.0, 7, 3, &expected_tree, owners),
            Err("target_tree")
        );
        fs::set_permissions(&cfg, fs::Permissions::from_mode(0o644)).unwrap();

        // Modified symlink target fails closed.
        fs::remove_file(&link).unwrap();
        symlink("other", &link).unwrap();
        assert_eq!(
            verify_target_tree(&target.0, 7, 3, &expected_tree, owners),
            Err("target_tree")
        );
        fs::remove_file(&link).unwrap();
        symlink("tool", &link).unwrap();

        // Extra unlisted file fails closed.
        let extra = bin.join("extra");
        fs::write(&extra, b"x").unwrap();
        assert_eq!(
            verify_target_tree(&target.0, 7, 3, &expected_tree, owners),
            Err("inventory_path")
        );
    }
}
