// SPDX-License-Identifier: MIT
//! Combined `foss-compose-user-xr-audio-v1` admission, verified directory-fd
//! barrier-file validation, atomic non-replacing publication, and final
//! summary-line emission.
//!
//! Strictly opt-in on top of `user-services` + `graphics` + `xr` + `audio`.
//! Never allows partial or accidental combinations without the explicit root
//! `0400` `/boot-user-xr-audio` marker.

use std::{
    ffi::{CStr, CString},
    fs::{self, File},
    io::{self, Read, Write},
    mem::MaybeUninit,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::Path,
};

use crate::{Check, is_hex, open_regular, read_marker};

pub const POLICY: &str = "foss-compose-user-xr-audio-v1";
pub const FLAG: &str = "/boot-user-xr-audio";
pub const SUBMITTED_NAME: &CStr = c"submitted";
pub const SUBMITTED_TMP_NAME: &CStr = c".submitted.tmp";
pub const RESUME_NAME: &CStr = c"resume";
pub const RESUME_TMP_NAME: &CStr = c".resume.tmp";
pub const SUBMITTED_BYTES: &[u8] = b"submitted\n";
pub const RESUME_BYTES: &[u8] = b"resume\n";

// Linux UAPI <linux/fs.h>: refuse to overwrite an existing destination leaf.
const RENAME_NOREPLACE: libc::c_uint = 1;

#[derive(Clone, Copy, Debug)]
pub struct DirStep<'a> {
    pub name: &'a CStr,
    pub owner: (u32, u32),
    pub exact_mode: Option<u32>,
}

/// Read the optional explicit combined XR+audio marker.
pub fn read_flag(path: &Path, owners: (u32, u32)) -> Check<bool> {
    if !read_marker(path, owners, POLICY, "av_input")? {
        return Ok(false);
    }
    let meta = fs::symlink_metadata(path).map_err(|_| "av_input")?;
    if meta.nlink() != 1 {
        return Err("av_input");
    }
    Ok(true)
}

/// Enforce strict all-or-nothing admission for combined XR+audio vs standalone modes.
pub fn validate_admission(
    combined_flag: bool,
    user: bool,
    graphics: bool,
    xr: bool,
    audio: bool,
) -> Check {
    if combined_flag {
        if !(user && graphics && xr && audio) {
            return Err("av_input");
        }
    } else if audio && (graphics || xr) {
        return Err("av_input");
    }
    Ok(())
}

/// Require a path to be completely absent (not even a dangling symlink).
pub fn require_absent(path: &Path, fail: &'static str) -> Check {
    match fs::symlink_metadata(path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        _ => Err(fail),
    }
}

fn fstat_fd(fd: RawFd, fail: &'static str) -> Check<libc::stat> {
    let mut st = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: fstat initializes st on success for a live fd.
    if unsafe { libc::fstat(fd, st.as_mut_ptr()) } != 0 {
        return Err(fail);
    }
    // SAFETY: fstat returned 0.
    Ok(unsafe { st.assume_init() })
}

fn open_dir_nofollow(parent: Option<RawFd>, name: &CStr, fail: &'static str) -> Check<OwnedFd> {
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: name is a valid NUL-terminated CStr; parent is a live dir fd when Some.
    let raw = unsafe {
        match parent {
            Some(dir_fd) => libc::openat(dir_fd, name.as_ptr(), flags),
            None => libc::open(name.as_ptr(), flags),
        }
    };
    if raw < 0 {
        return Err(fail);
    }
    // SAFETY: raw is a newly opened owned file descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

/// Walk a directory chain without following any symlink at any component, verifying
/// directory ownership and restrictive permissions at every hop.
pub fn open_verified_dir_chain(
    root: &Path,
    steps: &[DirStep<'_>],
    fail: &'static str,
) -> Check<OwnedFd> {
    let root_c = CString::new(root.as_os_str().as_bytes()).map_err(|_| fail)?;
    let mut cur = open_dir_nofollow(None, &root_c, fail)?;
    let root_st = fstat_fd(cur.as_raw_fd(), fail)?;
    if (root_st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return Err(fail);
    }
    for step in steps {
        let next = open_dir_nofollow(Some(cur.as_raw_fd()), step.name, fail)?;
        let st = fstat_fd(next.as_raw_fd(), fail)?;
        let perms = st.st_mode & 0o7777;
        if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR
            || (st.st_uid, st.st_gid) != step.owner
            || (perms & 0o022) != 0
        {
            return Err(fail);
        }
        if let Some(exact) = step.exact_mode
            && perms != exact
        {
            return Err(fail);
        }
        cur = next;
    }
    Ok(cur)
}

/// Open `/run/user/1000/frico-xr` without following any ancestor or leaf symlink.
pub fn open_xr_barrier_dir(fail: &'static str) -> Check<OwnedFd> {
    const STEPS: [DirStep<'static>; 4] = [
        DirStep {
            name: c"run",
            owner: (0, 0),
            exact_mode: None,
        },
        DirStep {
            name: c"user",
            owner: (0, 0),
            exact_mode: None,
        },
        DirStep {
            name: c"1000",
            owner: (1000, 1000),
            exact_mode: Some(0o700),
        },
        DirStep {
            name: c"frico-xr",
            owner: (1000, 1000),
            exact_mode: Some(0o700),
        },
    ];
    open_verified_dir_chain(Path::new("/"), &STEPS, fail)
}

/// Verify two opened directory descriptors reference the exact same directory inode.
pub fn same_dir_fd(a: RawFd, b: RawFd, fail: &'static str) -> Check {
    let sa = fstat_fd(a, fail)?;
    let sb = fstat_fd(b, fail)?;
    if (sa.st_dev, sa.st_ino, sa.st_uid, sa.st_gid, sa.st_mode)
        != (sb.st_dev, sb.st_ino, sb.st_uid, sb.st_gid, sb.st_mode)
    {
        return Err(fail);
    }
    Ok(())
}

/// Require a leaf entry inside a verified directory fd to be completely absent.
pub fn require_absent_in_dir(dir_fd: RawFd, name: &CStr, fail: &'static str) -> Check {
    let mut st = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: dir_fd is live and name is a valid CStr.
    let rc = unsafe {
        libc::fstatat(
            dir_fd,
            name.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT) {
        Ok(())
    } else {
        Err(fail)
    }
}

/// Validate a fixed marker entry inside a verified directory fd without following symlinks.
///
/// When `allow_empty_pending` is false (atomically renamed markers such as `submitted`
/// and `resume`), a 0-byte file fails closed immediately.
pub fn check_marker_in_dir(
    dir_fd: RawFd,
    name: &CStr,
    expected_owner: (u32, u32),
    expected_mode: u32,
    expected_bytes: &[u8],
    allow_empty_pending: bool,
    fail: &'static str,
) -> Check<bool> {
    let mut st = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: dir_fd is live and name is a valid CStr.
    let rc = unsafe {
        libc::fstatat(
            dir_fd,
            name.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        return if io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT) {
            Ok(false)
        } else {
            Err(fail)
        };
    }
    // SAFETY: fstatat succeeded.
    let st = unsafe { st.assume_init() };
    let want_len = expected_bytes.len() as u64;
    let Ok(size) = u64::try_from(st.st_size) else {
        return Err(fail);
    };
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG
        || (st.st_uid, st.st_gid) != expected_owner
        || (st.st_mode & 0o7777) != expected_mode
        || st.st_nlink != 1
        || size > want_len
    {
        return Err(fail);
    }
    if size == 0 {
        return if allow_empty_pending {
            Ok(false)
        } else {
            Err(fail)
        };
    }
    if size != want_len {
        return Err(fail);
    }
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
    // SAFETY: dir_fd is live and name is a valid CStr.
    let raw = unsafe { libc::openat(dir_fd, name.as_ptr(), flags) };
    if raw < 0 {
        return Err(fail);
    }
    // SAFETY: raw is a newly opened owned descriptor.
    let file = unsafe { File::from_raw_fd(raw) };
    let opened = fstat_fd(file.as_raw_fd(), fail)?;
    if (
        opened.st_dev,
        opened.st_ino,
        opened.st_mode,
        opened.st_uid,
        opened.st_gid,
        opened.st_size,
        opened.st_nlink,
    ) != (
        st.st_dev,
        st.st_ino,
        st.st_mode,
        st.st_uid,
        st.st_gid,
        st.st_size,
        st.st_nlink,
    ) {
        return Err(fail);
    }
    let mut data = Vec::with_capacity(expected_bytes.len() + 1);
    file.take(want_len + 1)
        .read_to_end(&mut data)
        .map_err(|_| fail)?;
    if data == expected_bytes {
        Ok(true)
    } else {
        Err(fail)
    }
}

/// Validate a fixed barrier marker file by path without following the final symlink.
///
/// Used for non-atomically written audio worker markers (`ready`, `c-verified`)
/// where a 0-byte file may briefly appear before `write_all` finishes.
pub fn check_marker_file(
    path: &Path,
    expected_owner: (u32, u32),
    expected_mode: u32,
    expected_bytes: &[u8],
    fail: &'static str,
) -> Check<bool> {
    let st = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err(fail),
    };
    let want_len = expected_bytes.len() as u64;
    if !st.is_file()
        || (st.uid(), st.gid()) != expected_owner
        || (st.mode() & 0o7777) != expected_mode
        || st.nlink() != 1
        || st.len() > want_len
    {
        return Err(fail);
    }
    if st.len() == 0 {
        return Ok(false);
    }
    if st.len() != want_len {
        return Err(fail);
    }
    let file = open_regular(path).map_err(|_| fail)?;
    let opened = file.metadata().map_err(|_| fail)?;
    if (
        opened.dev(),
        opened.ino(),
        opened.mode(),
        opened.uid(),
        opened.gid(),
        opened.len(),
        opened.nlink(),
    ) != (
        st.dev(),
        st.ino(),
        st.mode(),
        st.uid(),
        st.gid(),
        st.len(),
        st.nlink(),
    ) {
        return Err(fail);
    }
    let mut data = Vec::with_capacity(expected_bytes.len() + 1);
    file.take(want_len + 1)
        .read_to_end(&mut data)
        .map_err(|_| fail)?;
    if data == expected_bytes {
        Ok(true)
    } else {
        Err(fail)
    }
}

fn renameat2_noreplace(dir_fd: RawFd, from: &CStr, to: &CStr) -> io::Result<()> {
    // SAFETY: dir_fd is live; from and to are valid CStr pointers; RENAME_NOREPLACE is Linux UAPI.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            dir_fd,
            from.as_ptr(),
            dir_fd,
            to.as_ptr(),
            RENAME_NOREPLACE,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Atomically publish a root marker inside an already-verified directory fd:
/// create `tmp_name` exclusively (`0600`), write full bytes, `fchmod` to exact
/// `mode` (immune to `umask 0077`), verify `fstat`, and publish via
/// `renameat2(RENAME_NOREPLACE)` so pre-existing leaves are never overwritten
/// and readers never observe a partial or wrongly-moded file.
pub fn publish_root_marker_in_dir(
    dir_fd: RawFd,
    tmp_name: &CStr,
    final_name: &CStr,
    bytes: &[u8],
    mode: u32,
    fail: &'static str,
) -> Check {
    require_absent_in_dir(dir_fd, final_name, fail)?;
    require_absent_in_dir(dir_fd, tmp_name, fail)?;

    // SAFETY: dir_fd is live and tmp_name is a valid CStr.
    let raw = unsafe {
        libc::openat(
            dir_fd,
            tmp_name.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if raw < 0 {
        return Err(fail);
    }
    // SAFETY: raw is a newly created owned descriptor.
    let mut file = unsafe { File::from_raw_fd(raw) };

    // SAFETY: geteuid/getegid take no pointers.
    let expected_owner = unsafe { (libc::geteuid(), libc::getegid()) };
    let stage = (|| -> Check {
        file.write_all(bytes).map_err(|_| fail)?;
        // SAFETY: file descriptor is open and owned by this function.
        if unsafe { libc::fchmod(file.as_raw_fd(), mode as libc::mode_t) } != 0 {
            return Err(fail);
        }
        let st = fstat_fd(file.as_raw_fd(), fail)?;
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG
            || (st.st_mode & 0o7777) != mode
            || st.st_nlink != 1
            || (st.st_uid, st.st_gid) != expected_owner
            || u64::try_from(st.st_size).ok() != Some(bytes.len() as u64)
        {
            return Err(fail);
        }
        Ok(())
    })();
    drop(file);
    if let Err(err) = stage {
        // SAFETY: dir_fd is live and tmp_name is a valid CStr.
        unsafe { libc::unlinkat(dir_fd, tmp_name.as_ptr(), 0) };
        return Err(err);
    }

    if renameat2_noreplace(dir_fd, tmp_name, final_name).is_err() {
        // SAFETY: dir_fd is live and tmp_name is a valid CStr.
        unsafe { libc::unlinkat(dir_fd, tmp_name.as_ptr(), 0) };
        return Err(fail);
    }

    require_absent_in_dir(dir_fd, tmp_name, fail)?;
    if !check_marker_in_dir(dir_fd, final_name, expected_owner, mode, bytes, false, fail)? {
        return Err(fail);
    }
    Ok(())
}

/// Emit the single final combined summary line after GRAPHICS, XR, and AUDIO packets.
pub fn emit_av_line(
    out: &mut impl Write,
    nonce: &str,
    context: &str,
    graphics_manifest: &str,
    xr_manifest: &str,
    audio_client_sha: &str,
    audio_negative: bool,
) -> Check {
    const FAIL: &str = "av_console";
    if !is_hex(nonce, 32)
        || !is_hex(context, 64)
        || !is_hex(graphics_manifest, 64)
        || !is_hex(xr_manifest, 64)
        || !is_hex(audio_client_sha, 64)
    {
        return Err(FAIL);
    }
    let mode = if audio_negative {
        "no-wireplumber"
    } else {
        "routed"
    };
    writeln!(
        out,
        "FRICO_USER_AV {nonce} {POLICY} {context} {graphics_manifest} {xr_manifest} {audio_client_sha} {mode}"
    )
    .map_err(|_| FAIL)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::Permissions;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn owners() -> (u32, u32) {
        // SAFETY: geteuid/getegid take no pointers.
        unsafe { (libc::geteuid(), libc::getegid()) }
    }

    fn temp_dir(tag: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("frico-av-{tag}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, Permissions::from_mode(0o700)).unwrap();
        dir
    }

    struct UmaskGuard(libc::mode_t);
    impl UmaskGuard {
        fn set(mask: libc::mode_t) -> Self {
            // SAFETY: umask takes a single mode value.
            Self(unsafe { libc::umask(mask) })
        }
    }
    impl Drop for UmaskGuard {
        fn drop(&mut self) {
            // SAFETY: restoring previous process umask.
            unsafe { libc::umask(self.0) };
        }
    }

    #[test]
    fn admission_matrix_accepts_only_explicit_combined_or_standalone() {
        assert_eq!(
            validate_admission(false, false, false, false, false),
            Ok(())
        );
        assert_eq!(validate_admission(false, true, false, false, false), Ok(()));
        assert_eq!(validate_admission(false, true, true, false, false), Ok(()));
        assert_eq!(validate_admission(false, true, true, true, false), Ok(()));
        assert_eq!(validate_admission(false, true, false, false, true), Ok(()));

        for (gfx, xr) in [(true, false), (false, true), (true, true)] {
            assert_eq!(
                validate_admission(false, true, gfx, xr, true),
                Err("av_input")
            );
        }

        assert_eq!(validate_admission(true, true, true, true, true), Ok(()));
        for (user, gfx, xr, audio) in [
            (false, true, true, true),
            (true, false, true, true),
            (true, true, false, true),
            (true, true, true, false),
            (true, false, false, true),
            (true, false, false, false),
            (false, false, false, false),
        ] {
            assert_eq!(
                validate_admission(true, user, gfx, xr, audio),
                Err("av_input")
            );
        }
    }

    #[test]
    fn combined_flag_checks_exact_bytes_mode_owner_and_type() {
        let dir = temp_dir("flag");
        let me = owners();
        let flag = dir.join("boot-user-xr-audio");
        assert_eq!(read_flag(&flag, me), Ok(false));

        fs::write(&flag, format!("{POLICY}\n")).unwrap();
        fs::set_permissions(&flag, Permissions::from_mode(0o400)).unwrap();
        assert_eq!(read_flag(&flag, me), Ok(true));
        assert_eq!(read_flag(&flag, (me.0 + 1, me.1)), Err("av_input"));

        let hard = dir.join("hard");
        fs::hard_link(&flag, &hard).unwrap();
        assert_eq!(read_flag(&flag, me), Err("av_input"));
        fs::remove_file(&hard).unwrap();

        fs::set_permissions(&flag, Permissions::from_mode(0o444)).unwrap();
        assert_eq!(read_flag(&flag, me), Err("av_input"));

        fs::set_permissions(&flag, Permissions::from_mode(0o600)).unwrap();
        fs::write(&flag, b"").unwrap();
        fs::set_permissions(&flag, Permissions::from_mode(0o400)).unwrap();
        assert_eq!(read_flag(&flag, me), Err("av_input"));

        fs::set_permissions(&flag, Permissions::from_mode(0o600)).unwrap();
        fs::write(&flag, format!("{POLICY}\nextra\n")).unwrap();
        fs::set_permissions(&flag, Permissions::from_mode(0o400)).unwrap();
        assert_eq!(read_flag(&flag, me), Err("av_input"));

        fs::set_permissions(&flag, Permissions::from_mode(0o600)).unwrap();
        fs::remove_file(&flag).unwrap();
        let target = dir.join("target");
        fs::write(&target, format!("{POLICY}\n")).unwrap();
        fs::set_permissions(&target, Permissions::from_mode(0o400)).unwrap();
        symlink(&target, &flag).unwrap();
        assert_eq!(read_flag(&flag, me), Err("av_input"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dirfd_chain_refuses_symlinks_permissive_modes_and_directory_swaps() {
        let root = temp_dir("chain");
        let me = owners();
        let parent = root.join("parent");
        let leaf = parent.join("frico-xr");
        fs::create_dir(&parent).unwrap();
        fs::set_permissions(&parent, Permissions::from_mode(0o700)).unwrap();
        fs::create_dir(&leaf).unwrap();
        fs::set_permissions(&leaf, Permissions::from_mode(0o700)).unwrap();

        let steps = [
            DirStep {
                name: c"parent",
                owner: me,
                exact_mode: Some(0o700),
            },
            DirStep {
                name: c"frico-xr",
                owner: me,
                exact_mode: Some(0o700),
            },
        ];

        let fd1 = open_verified_dir_chain(&root, &steps, "dir_fail").unwrap();
        let fd2 = open_verified_dir_chain(&root, &steps, "dir_fail").unwrap();
        assert_eq!(
            same_dir_fd(fd1.as_raw_fd(), fd2.as_raw_fd(), "swap"),
            Ok(())
        );

        // Permissive leaf mode (0755) fails closed.
        fs::set_permissions(&leaf, Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            open_verified_dir_chain(&root, &steps, "dir_fail").err(),
            Some("dir_fail")
        );
        fs::set_permissions(&leaf, Permissions::from_mode(0o700)).unwrap();

        // Permissive parent mode (group-writable 0770) fails closed even without exact_mode.
        let loose_parent = [
            DirStep {
                name: c"parent",
                owner: me,
                exact_mode: None,
            },
            DirStep {
                name: c"frico-xr",
                owner: me,
                exact_mode: Some(0o700),
            },
        ];
        fs::set_permissions(&parent, Permissions::from_mode(0o770)).unwrap();
        assert_eq!(
            open_verified_dir_chain(&root, &loose_parent, "dir_fail").err(),
            Some("dir_fail")
        );
        fs::set_permissions(&parent, Permissions::from_mode(0o700)).unwrap();

        // Wrong owner fails closed.
        let wrong_owner = [
            DirStep {
                name: c"parent",
                owner: (me.0 + 1, me.1),
                exact_mode: None,
            },
            steps[1],
        ];
        assert_eq!(
            open_verified_dir_chain(&root, &wrong_owner, "dir_fail").err(),
            Some("dir_fail")
        );

        // Directory swap detected by same_dir_fd.
        let moved = root.join("moved-xr");
        fs::rename(&leaf, &moved).unwrap();
        fs::create_dir(&leaf).unwrap();
        fs::set_permissions(&leaf, Permissions::from_mode(0o700)).unwrap();
        let fd_swapped = open_verified_dir_chain(&root, &steps, "dir_fail").unwrap();
        assert_eq!(
            same_dir_fd(fd1.as_raw_fd(), fd_swapped.as_raw_fd(), "swap"),
            Err("swap")
        );

        // Symlink leaf refused.
        fs::remove_dir(&leaf).unwrap();
        symlink(&moved, &leaf).unwrap();
        assert_eq!(
            open_verified_dir_chain(&root, &steps, "dir_fail").err(),
            Some("dir_fail")
        );

        // Symlink ancestor refused.
        fs::remove_file(&leaf).unwrap();
        fs::remove_dir(&parent).unwrap();
        let real_parent = root.join("real-parent");
        fs::create_dir(&real_parent).unwrap();
        fs::set_permissions(&real_parent, Permissions::from_mode(0o700)).unwrap();
        fs::rename(&moved, real_parent.join("frico-xr")).unwrap();
        symlink(&real_parent, &parent).unwrap();
        assert_eq!(
            open_verified_dir_chain(&root, &steps, "dir_fail").err(),
            Some("dir_fail")
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn atomic_resume_publish_survives_umask_077_and_refuses_existing_or_stray_temps() {
        let _umask = UmaskGuard::set(0o077);
        let root = temp_dir("atomic");
        let me = owners();
        let xr = root.join("frico-xr");
        fs::create_dir(&xr).unwrap();
        fs::set_permissions(&xr, Permissions::from_mode(0o700)).unwrap();
        let steps = [DirStep {
            name: c"frico-xr",
            owner: me,
            exact_mode: Some(0o700),
        }];
        let dir_fd = open_verified_dir_chain(&root, &steps, "dir_fail").unwrap();

        // Empty atomic submitted marker is rejected immediately when allow_empty_pending == false.
        let submitted = xr.join("submitted");
        fs::write(&submitted, b"").unwrap();
        fs::set_permissions(&submitted, Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            check_marker_in_dir(
                dir_fd.as_raw_fd(),
                SUBMITTED_NAME,
                me,
                0o600,
                SUBMITTED_BYTES,
                false,
                "bad_sub",
            ),
            Err("bad_sub")
        );
        // Same 0-byte file is pending only when allow_empty_pending == true (audio markers).
        assert_eq!(
            check_marker_file(&submitted, me, 0o600, SUBMITTED_BYTES, "bad_sub"),
            Ok(false)
        );
        fs::write(&submitted, SUBMITTED_BYTES).unwrap();
        fs::set_permissions(&submitted, Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            check_marker_in_dir(
                dir_fd.as_raw_fd(),
                SUBMITTED_NAME,
                me,
                0o600,
                SUBMITTED_BYTES,
                false,
                "bad_sub",
            ),
            Ok(true)
        );

        // Stray .submitted.tmp is detected and rejected.
        fs::write(xr.join(".submitted.tmp"), SUBMITTED_BYTES).unwrap();
        assert_eq!(
            require_absent_in_dir(dir_fd.as_raw_fd(), SUBMITTED_TMP_NAME, "stray_tmp"),
            Err("stray_tmp")
        );
        fs::remove_file(xr.join(".submitted.tmp")).unwrap();
        assert_eq!(
            require_absent_in_dir(dir_fd.as_raw_fd(), SUBMITTED_TMP_NAME, "stray_tmp"),
            Ok(())
        );

        // Stray .resume.tmp blocks publication.
        fs::write(xr.join(".resume.tmp"), b"planted").unwrap();
        assert_eq!(
            publish_root_marker_in_dir(
                dir_fd.as_raw_fd(),
                RESUME_TMP_NAME,
                RESUME_NAME,
                RESUME_BYTES,
                0o644,
                "bad_resume",
            ),
            Err("bad_resume")
        );
        fs::remove_file(xr.join(".resume.tmp")).unwrap();

        // Atomic publish under umask 0077 produces exact mode 0644 and leaves no temp file.
        assert_eq!(
            publish_root_marker_in_dir(
                dir_fd.as_raw_fd(),
                RESUME_TMP_NAME,
                RESUME_NAME,
                RESUME_BYTES,
                0o644,
                "bad_resume",
            ),
            Ok(())
        );
        assert_eq!(
            require_absent_in_dir(dir_fd.as_raw_fd(), RESUME_TMP_NAME, "stray_tmp"),
            Ok(())
        );
        let resume_meta = fs::symlink_metadata(xr.join("resume")).unwrap();
        assert_eq!(resume_meta.mode() & 0o7777, 0o644);
        assert_eq!(fs::read(xr.join("resume")).unwrap(), RESUME_BYTES);

        // Second publication refused without overwriting existing leaf or leaking temp.
        assert_eq!(
            publish_root_marker_in_dir(
                dir_fd.as_raw_fd(),
                RESUME_TMP_NAME,
                RESUME_NAME,
                RESUME_BYTES,
                0o644,
                "bad_resume",
            ),
            Err("bad_resume")
        );
        assert_eq!(
            require_absent_in_dir(dir_fd.as_raw_fd(), RESUME_TMP_NAME, "stray_tmp"),
            Ok(())
        );

        // Direct RENAME_NOREPLACE refuses overwrite on an existing destination leaf.
        fs::write(xr.join(".race.tmp"), b"new\n").unwrap();
        let err = renameat2_noreplace(dir_fd.as_raw_fd(), c".race.tmp", RESUME_NAME).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EEXIST));
        assert_eq!(fs::read(xr.join("resume")).unwrap(), RESUME_BYTES);
        fs::remove_file(xr.join(".race.tmp")).unwrap();

        // Pre-existing dangling symlink at resume refused.
        fs::remove_file(xr.join("resume")).unwrap();
        symlink(xr.join("nowhere"), xr.join("resume")).unwrap();
        assert_eq!(
            publish_root_marker_in_dir(
                dir_fd.as_raw_fd(),
                RESUME_TMP_NAME,
                RESUME_NAME,
                RESUME_BYTES,
                0o644,
                "bad_resume",
            ),
            Err("bad_resume")
        );
        assert_eq!(
            require_absent_in_dir(dir_fd.as_raw_fd(), RESUME_TMP_NAME, "stray_tmp"),
            Ok(())
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn emit_av_line_formats_exact_schema_and_rejects_bad_pins() {
        let nonce = "a".repeat(32);
        let ctx = "b".repeat(64);
        let gfx = "c".repeat(64);
        let xr = "d".repeat(64);
        let audio = "e".repeat(64);

        let mut routed = Vec::new();
        assert_eq!(
            emit_av_line(&mut routed, &nonce, &ctx, &gfx, &xr, &audio, false),
            Ok(())
        );
        assert_eq!(
            String::from_utf8(routed).unwrap(),
            format!("FRICO_USER_AV {nonce} {POLICY} {ctx} {gfx} {xr} {audio} routed\n")
        );

        let mut withheld = Vec::new();
        assert_eq!(
            emit_av_line(&mut withheld, &nonce, &ctx, &gfx, &xr, &audio, true),
            Ok(())
        );
        assert_eq!(
            String::from_utf8(withheld).unwrap(),
            format!("FRICO_USER_AV {nonce} {POLICY} {ctx} {gfx} {xr} {audio} no-wireplumber\n")
        );

        let mut bad = Vec::new();
        assert_eq!(
            emit_av_line(
                &mut bad,
                &nonce.to_uppercase(),
                &ctx,
                &gfx,
                &xr,
                &audio,
                false
            ),
            Err("av_console")
        );
        assert_eq!(
            emit_av_line(&mut bad, &nonce, &ctx, &gfx, &xr, "short", false),
            Err("av_console")
        );
        assert!(bad.is_empty());
    }
}
