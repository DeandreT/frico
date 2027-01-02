// SPDX-License-Identifier: MIT
//! Select the paired ext4 partition and mount the Valve image on demand.
use super::measured_root::{
    BLOCK, CAPABILITY, LEGACY_MAX_ROOT_BYTES, MeasuredRoot,
};
use crate::{hex, mount, require};
use std::ffi::{CStr, CString};
use std::fs::{self, File};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{FileExt, FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatePaths {
    pub upper: String,
    pub work: String,
    pub home: String,
}

impl StatePaths {
    pub fn legacy() -> Self {
        Self {
            upper: "/ram/upper".to_owned(),
            work: "/ram/work".to_owned(),
            home: "/ram/home".to_owned(),
        }
    }
}

fn matches(file: &File, uuid: &str) -> io::Result<bool> {
    let mut sb = [0; 120];
    file.read_exact_at(&mut sb, 1024)?;
    Ok(sb[56..58] == [0x53, 0xef] && hex(&sb[104..120]) == uuid)
}

fn partition(uuid: &str) -> io::Result<String> {
    let start = Instant::now();
    loop {
        let mut found = None;
        for entry in fs::read_dir("/sys/class/block")? {
            let entry = entry?;
            if !entry.path().join("partition").exists() {
                continue;
            }
            let path = format!("/dev/{}", entry.file_name().to_string_lossy());
            let Ok(file) = File::open(&path) else {
                continue;
            };
            if file.metadata()?.file_type().is_block_device()
                && matches(&file, uuid).unwrap_or(false)
            {
                require(found.is_none(), "duplicate state UUID")?;
                found = Some(path);
            }
        }
        if let Some(path) = found {
            return Ok(path);
        }
        require(
            start.elapsed().as_secs() < 60,
            "state partition unavailable",
        )?;
        std::thread::sleep(Duration::from_millis(200));
    }
}

// Linux UAPI linux/fsverity.h. For /frame.btrfs, enable once on first use, then
// measure the descriptor on each boot. Selected measured roots must already have
// kernel fs-verity enabled and never trigger an enable write at boot.
fn measure(file: &File, expected: &str, allow_enable: bool) -> io::Result<()> {
    #[repr(C)]
    struct Digest {
        algorithm: u16,
        size: u16,
        bytes: [u8; 32],
    }
    let mut digest = Digest {
        algorithm: 0,
        size: 32,
        bytes: [0; 32],
    };
    let fd = file.as_raw_fd();
    let read = |digest: &mut Digest| {
        // SAFETY: the header advertises the size of the live trailing buffer.
        if unsafe { libc::ioctl(fd, 0xc0046686u32 as _, digest) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    };
    if let Err(err) = read(&mut digest) {
        if !allow_enable || err.raw_os_error() != Some(libc::ENODATA) {
            return Err(err);
        }
        eprintln!("phoenix-root: building first-boot verity tree");
        // fsverity_enable_arg: version, algorithm, block size, all other
        // fields (including both optional pointers) zero.
        let mut arg = [0u32; 32];
        arg[..3].copy_from_slice(&[1, 1, 4096]);
        // SAFETY: the kernel reads a 128-byte argument without nested data.
        if unsafe { libc::ioctl(fd, 0x40806685, arg.as_ptr()) } < 0 {
            return Err(io::Error::last_os_error());
        }
        read(&mut digest)?;
    }
    require(
        digest.algorithm == 1 && digest.size == 32 && hex(&digest.bytes) == expected,
        "Frame verity digest",
    )
}

fn open_dir_at(parent_fd: libc::c_int, name: &str) -> io::Result<File> {
    require(
        !name.is_empty() && !name.contains('/') && !name.contains('\0'),
        "invalid measured state directory",
    )?;
    let cname = CString::new(name).map_err(|_| io::Error::other("invalid measured state directory"))?;
    // SAFETY: live directory fd, NUL-terminated flat basename, read-only O_DIRECTORY|O_NOFOLLOW.
    let fd = unsafe {
        libc::openat(
            parent_fd,
            cname.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat returned a new owned directory descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn list_dir_entries(dir: &File) -> io::Result<Vec<Vec<u8>>> {
    struct DirGuard(*mut libc::DIR);
    impl Drop for DirGuard {
        fn drop(&mut self) {
            // SAFETY: self.0 is a live DIR* returned by fdopendir.
            unsafe {
                libc::closedir(self.0);
            }
        }
    }

    // SAFETY: live directory fd; F_DUPFD_CLOEXEC returns a new owned fd.
    let dup_fd = unsafe { libc::fcntl(dir.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: dup_fd is an owned directory descriptor; fdopendir takes ownership on success.
    let raw = unsafe { libc::fdopendir(dup_fd) };
    if raw.is_null() {
        let err = io::Error::last_os_error();
        // SAFETY: fdopendir failed, so dup_fd is still owned here.
        unsafe {
            libc::close(dup_fd);
        }
        return Err(err);
    }
    let _guard = DirGuard(raw);
    let mut names = Vec::new();
    loop {
        // SAFETY: errno location is thread-local; raw is a live DIR*.
        unsafe {
            *libc::__errno_location() = 0;
            let ent = libc::readdir(raw);
            if ent.is_null() {
                let err = *libc::__errno_location();
                if err != 0 {
                    return Err(io::Error::from_raw_os_error(err));
                }
                break;
            }
            let name = CStr::from_ptr((*ent).d_name.as_ptr()).to_bytes();
            if name != b"." && name != b".." {
                names.push(name.to_vec());
            }
        }
    }
    names.sort();
    Ok(names)
}

fn entry_stat_nofollow(parent_fd: libc::c_int, name: &str) -> io::Result<Option<libc::stat>> {
    let cname = CString::new(name).map_err(|_| io::Error::other("invalid measured state directory"))?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: live directory fd, NUL-terminated basename, valid stat buffer, AT_SYMLINK_NOFOLLOW.
    let rc = unsafe {
        libc::fstatat(
            parent_fd,
            cname.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc == 0 {
        return Ok(Some(st));
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ENOENT) {
        Ok(None)
    } else {
        Err(err)
    }
}

pub(crate) fn validate_measured_state_in(
    dir: &Path,
    measured: &MeasuredRoot<'_>,
) -> io::Result<StatePaths> {
    require(measured.is_valid(), "invalid measured root specification")?;
    let dir_file = File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dir)?;
    let dir_meta = dir_file.metadata()?;
    if entry_stat_nofollow(dir_file.as_raw_fd(), &measured.partial_state_dir())?.is_some() {
        return Err(io::Error::other("ambiguous measured state"));
    }
    let mut reserved_inos = vec![dir_meta.ino()];
    for legacy in ["home", "upper", "work"] {
        if let Some(st) = entry_stat_nofollow(dir_file.as_raw_fd(), legacy)?
            && st.st_dev as u64 == dir_meta.dev()
        {
            reserved_inos.push(st.st_ino as u64);
        }
    }
    let state_name = measured.state_dir();
    let state_dir = open_dir_at(dir_file.as_raw_fd(), &state_name)?;
    let state_meta = state_dir.metadata()?;
    require(
        state_meta.is_dir()
            && state_meta.dev() == dir_meta.dev()
            && !reserved_inos.contains(&state_meta.ino()),
        "invalid measured state directory",
    )?;
    reserved_inos.push(state_meta.ino());
    let entries = list_dir_entries(&state_dir)?;
    let expected: [&[u8]; 3] = [b"home", b"upper", b"work"];
    if entries.len() < expected.len()
        || !expected.iter().all(|name| entries.iter().any(|e| e.as_slice() == *name))
    {
        return Err(io::Error::other("missing measured state directory"));
    }
    if entries.len() != expected.len() {
        return Err(io::Error::other("ambiguous measured state"));
    }
    for child in ["home", "upper", "work"] {
        let child_dir = open_dir_at(state_dir.as_raw_fd(), child)?;
        let meta = child_dir.metadata()?;
        require(
            meta.is_dir()
                && meta.dev() == dir_meta.dev()
                && !reserved_inos.contains(&meta.ino()),
            "invalid measured state directory",
        )?;
        reserved_inos.push(meta.ino());
    }
    let base = dir.join(&state_name);
    Ok(StatePaths {
        upper: format!("{}/upper", base.display()),
        work: format!("{}/work", base.display()),
        home: format!("{}/home", base.display()),
    })
}

fn open_measured_in(dir: &Path, measured: &MeasuredRoot<'_>) -> io::Result<File> {
    require(measured.is_valid(), "invalid measured root specification")?;
    let dir_file = File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dir)?;
    let name = CString::new(measured.name)
        .map_err(|_| io::Error::other("invalid measured root specification"))?;
    // SAFETY: live directory fd, NUL-terminated flat basename, read-only O_NOFOLLOW.
    let fd = unsafe {
        libc::openat(
            dir_file.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat returned a new owned file descriptor.
    let image = unsafe { File::from_raw_fd(fd) };
    let dir_meta = dir_file.metadata()?;
    let meta = image.metadata()?;
    require(
        meta.is_file() && meta.nlink() == 1 && meta.dev() == dir_meta.dev(),
        "Frame image type",
    )?;
    require(meta.len() == measured.length, "Frame image length")?;
    measure(&image, measured.measurement, false)?;
    Ok(image)
}

fn open_root(
    spec: &str,
    length: u64,
    measured: Option<&MeasuredRoot<'_>>,
) -> io::Result<(String, StatePaths)> {
    let state = super::state_spec::parse(spec.as_bytes())?;
    if let Some(selected) = measured {
        require(state.prefix.is_some(), "measured root requires guarded state")?;
        require(
            state.measurement == selected.measurement && selected.length == length,
            "measured root state mismatch",
        )?;
        require(selected.is_valid(), "invalid measured root specification")?;
    } else {
        require(
            length > 0 && length.is_multiple_of(BLOCK) && length <= LEGACY_MAX_ROOT_BYTES,
            "root size",
        )?;
    }
    let disk = partition(state.identity)?;
    if state.prefix.is_some() {
        state.check_guard(&File::open(&disk)?)?;
        eprintln!("FRICO_STATE_V2 guard verified");
    }
    mount(
        &disk,
        "/ram",
        "ext4",
        libc::MS_NODEV | libc::MS_NOSUID,
        "errors=remount-ro",
    )?;
    let opened = (|| {
        #[cfg(feature = "installed-trial")]
        {
            require(
                fs::metadata("/ram")?.dev() == fs::metadata(&disk)?.rdev(),
                "trial state mount mismatch",
            )?;
        }
        let (image, state_paths) = if let Some(selected) = measured {
            let file = open_measured_in(Path::new("/ram"), selected)?;
            let paths = validate_measured_state_in(Path::new("/ram"), selected)?;
            eprintln!("{CAPABILITY} {} {}", selected.name, selected.state_dir());
            (file, paths)
        } else {
            let file = File::options()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open("/ram/frame.btrfs")?;
            let meta = file.metadata()?;
            require(meta.is_file() && meta.len() == length, "Frame image length")?;
            measure(&file, state.measurement, true)?;
            (file, StatePaths::legacy())
        };
        let ctl = File::open("/dev/loop-control")?;
        // SAFETY: LOOP_CTL_GET_FREE has no pointer argument.
        let id = unsafe { libc::ioctl(ctl.as_raw_fd(), 0x4c82, 0) };
        if id < 0 {
            return Err(io::Error::last_os_error());
        }
        let path = format!("/dev/loop{id}");
        let device = File::open(&path)?;
        // SAFETY: LOOP_SET_FD takes a live backing fd. The read-only file makes
        // the loop read-only; the kernel holds its own reference until detach.
        if unsafe { libc::ioctl(device.as_raw_fd(), 0x4c00, image.as_raw_fd()) } < 0 {
            return Err(io::Error::last_os_error());
        }
        eprintln!("phoenix-root: persistent Frame root measured");
        Ok((path, state_paths))
    })();
    if opened.is_err() {
        // SAFETY: static NUL-terminated mountpoint; best-effort clean unmount on error.
        let _ = unsafe { libc::umount2(c"/ram".as_ptr(), 0) };
    }
    opened
}

pub fn open(spec: &str, length: u64) -> io::Result<String> {
    open_root(spec, length, None).map(|(dev, _)| dev)
}

pub fn open_measured(spec: &str, measured: &MeasuredRoot<'_>) -> io::Result<(String, StatePaths)> {
    open_root(spec, measured.length, Some(measured))
}

pub fn directory(path: &str) -> io::Result<()> {
    fs::create_dir_all(path)?;
    require(
        fs::symlink_metadata(path)?.is_dir(),
        "invalid state directory",
    )
}

#[cfg(test)]
mod tests {
    use super::super::measured_root::MEASURED_MAX_ROOT_BYTES;
    use super::*;
    use std::os::unix::fs::symlink;

    const GUARD: &str = "4f936eee8955a5e746d06143545f337bdc303a4b18b48220e3934c65e0c1c019";

    #[test]
    fn reject_invalid_spec_before_discovery() {
        for bad in [
            "",
            "wrong\n",
            &format!("{}\n{}\nextra", "a".repeat(32), "b".repeat(64)),
        ] {
            assert_eq!(
                open(bad, 4096).unwrap_err().to_string(),
                "invalid state specification"
            );
        }
        let valid = format!("{}\n{}\n", "a".repeat(32), "b".repeat(64));
        for oversize in [LEGACY_MAX_ROOT_BYTES + 4096, MEASURED_MAX_ROOT_BYTES] {
            assert_eq!(open(&valid, oversize).unwrap_err().to_string(), "root size");
        }
    }

    #[test]
    fn reject_invalid_measured_selection_before_discovery() {
        let id = "1".repeat(32);
        let sha = "a".repeat(64);
        let verity = "b".repeat(64);
        let other = "c".repeat(64);
        let name = format!("frame-{verity}.btrfs");
        let legacy = format!("{id}\n{verity}\n");
        let guarded = format!("FRICO_STATE_V2\n{id}\n{verity}\n67108864 67104768 4096\n{GUARD}\n");
        let stale = format!("FRICO_STATE_V2\n{id}\n{other}\n67108864 67104768 4096\n{GUARD}\n");
        let selected = MeasuredRoot {
            name: &name,
            length: MEASURED_MAX_ROOT_BYTES,
            sha256: &sha,
            measurement: &verity,
        };
        assert_eq!(
            open_measured(&legacy, &selected).unwrap_err().to_string(),
            "measured root requires guarded state"
        );
        assert_eq!(
            open_measured(&stale, &selected).unwrap_err().to_string(),
            "measured root state mismatch"
        );
        let oversize = MeasuredRoot {
            length: MEASURED_MAX_ROOT_BYTES + 4096,
            ..selected
        };
        assert_eq!(
            open_measured(&guarded, &oversize).unwrap_err().to_string(),
            "invalid measured root specification"
        );
        let indistinct = MeasuredRoot {
            sha256: &verity,
            ..selected
        };
        assert_eq!(
            open_measured(&guarded, &indistinct)
                .unwrap_err()
                .to_string(),
            "invalid measured root specification"
        );
        let arbitrary = MeasuredRoot {
            name: "frame.btrfs",
            ..selected
        };
        assert_eq!(
            open_measured(&guarded, &arbitrary).unwrap_err().to_string(),
            "invalid measured root specification"
        );
    }

    #[test]
    fn measured_file_rejects_missing_alias_links_wrong_length_and_unverified() {
        let dir = std::env::temp_dir().join(format!("frico-measured-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        let sha = "a".repeat(64);
        let verity = "b".repeat(64);
        let name = format!("frame-{verity}.btrfs");
        let base = MeasuredRoot {
            name: &name,
            length: 4096,
            sha256: &sha,
            measurement: &verity,
        };

        // Never fall back to frame.btrfs when the selected measured file is absent.
        fs::write(dir.join("frame.btrfs"), [0u8; 4096]).unwrap();
        assert_eq!(
            open_measured_in(&dir, &base).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );

        // Symlink to frame.btrfs must fail with ELOOP.
        symlink("frame.btrfs", dir.join(&name)).unwrap();
        assert_eq!(
            open_measured_in(&dir, &base).unwrap_err().raw_os_error(),
            Some(libc::ELOOP)
        );
        fs::remove_file(dir.join(&name)).unwrap();

        // Directory at the target name must fail as wrong type.
        fs::create_dir(dir.join(&name)).unwrap();
        assert_eq!(
            open_measured_in(&dir, &base).unwrap_err().to_string(),
            "Frame image type"
        );
        fs::remove_dir(dir.join(&name)).unwrap();

        // Hardlink to frame.btrfs (nlink == 2) must fail as wrong type.
        fs::hard_link(dir.join("frame.btrfs"), dir.join(&name)).unwrap();
        assert_eq!(
            open_measured_in(&dir, &base).unwrap_err().to_string(),
            "Frame image type"
        );
        fs::remove_file(dir.join(&name)).unwrap();

        // 32-bit length truncation alias ((4 GiB) + 4096 vs 4096) and 10 GiB mismatch.
        fs::write(dir.join(&name), [0u8; 4096]).unwrap();
        for expected_len in [8192u64, (4 << 30) + 4096, MEASURED_MAX_ROOT_BYTES] {
            let err = open_measured_in(
                &dir,
                &MeasuredRoot {
                    length: expected_len,
                    ..base
                },
            )
            .unwrap_err();
            assert_eq!(err.to_string(), "Frame image length");
        }

        // Exact sparse 10 GiB regular file without fs-verity must fail at verity measure,
        // NOT at length check and NOT by enabling verity.
        let ten_gib = File::options().write(true).open(dir.join(&name)).unwrap();
        ten_gib.set_len(MEASURED_MAX_ROOT_BYTES).unwrap();
        drop(ten_gib);
        let err = open_measured_in(
            &dir,
            &MeasuredRoot {
                length: MEASURED_MAX_ROOT_BYTES,
                ..base
            },
        )
        .unwrap_err();
        assert!(
            matches!(
                err.raw_os_error(),
                Some(libc::ENODATA | libc::EOPNOTSUPP | libc::ENOTTY)
            ),
            "unexpected error for unverified 10 GiB file: {err}"
        );

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn measured_state_requires_exact_matching_tree_without_fallback() {
        let dir = std::env::temp_dir().join(format!("frico-measured-state-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        let sha = "a".repeat(64);
        let verity = "b".repeat(64);
        let other = "c".repeat(64);
        let name = format!("frame-{verity}.btrfs");
        let selected = MeasuredRoot {
            name: &name,
            length: 4096,
            sha256: &sha,
            measurement: &verity,
        };

        // Original three directories and an unrelated state-<other> must never satisfy selection.
        for legacy in ["home", "upper", "work"] {
            fs::create_dir(dir.join(legacy)).unwrap();
        }
        for child in ["home", "upper", "work"] {
            fs::create_dir_all(dir.join(format!("state-{other}")).join(child)).unwrap();
        }
        assert_eq!(
            validate_measured_state_in(&dir, &selected)
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );

        // Partial staging directory alone must be rejected as ambiguous.
        let partial = dir.join(format!(".state-{verity}.partial"));
        fs::create_dir(&partial).unwrap();
        assert_eq!(
            validate_measured_state_in(&dir, &selected)
                .unwrap_err()
                .to_string(),
            "ambiguous measured state"
        );
        fs::remove_dir(&partial).unwrap();

        // Symlinked state-<verity> pointing to legacy root or other state must fail.
        let state_dir = dir.join(format!("state-{verity}"));
        symlink(format!("state-{other}"), &state_dir).unwrap();
        assert!(validate_measured_state_in(&dir, &selected).is_err());
        fs::remove_file(&state_dir).unwrap();

        // Missing any one of home/upper/work must fail without creating it.
        fs::create_dir(&state_dir).unwrap();
        for present in [["home", "upper"], ["home", "work"], ["upper", "work"]] {
            for child in present {
                fs::create_dir(state_dir.join(child)).unwrap();
            }
            assert_eq!(
                validate_measured_state_in(&dir, &selected)
                    .unwrap_err()
                    .to_string(),
                "missing measured state directory"
            );
            for child in ["home", "upper", "work"] {
                let _ = fs::remove_dir(state_dir.join(child));
            }
        }

        // Complete valid tree succeeds and returns only state-<verity>/{home,upper,work}.
        for child in ["home", "upper", "work"] {
            fs::create_dir(state_dir.join(child)).unwrap();
        }
        let paths = validate_measured_state_in(&dir, &selected).unwrap();
        assert_eq!(paths.upper, format!("{}/state-{verity}/upper", dir.display()));
        assert_eq!(paths.work, format!("{}/state-{verity}/work", dir.display()));
        assert_eq!(paths.home, format!("{}/state-{verity}/home", dir.display()));

        // Partial alongside complete tree must fail as ambiguous.
        fs::create_dir(&partial).unwrap();
        assert_eq!(
            validate_measured_state_in(&dir, &selected)
                .unwrap_err()
                .to_string(),
            "ambiguous measured state"
        );
        fs::remove_dir(&partial).unwrap();

        // Unexpected extra entry inside state-<verity> must fail as ambiguous.
        let extra = state_dir.join("extra");
        fs::write(&extra, b"stray").unwrap();
        assert_eq!(
            validate_measured_state_in(&dir, &selected)
                .unwrap_err()
                .to_string(),
            "ambiguous measured state"
        );
        fs::remove_file(&extra).unwrap();

        // Replacing any child with a symlink or regular file must fail.
        for child in ["home", "upper", "work"] {
            let p = state_dir.join(child);
            fs::remove_dir(&p).unwrap();
            symlink(format!("../{child}"), &p).unwrap();
            assert!(validate_measured_state_in(&dir, &selected).is_err());
            fs::remove_file(&p).unwrap();
            fs::write(&p, b"not a dir").unwrap();
            assert!(validate_measured_state_in(&dir, &selected).is_err());
            fs::remove_file(&p).unwrap();
            fs::create_dir(&p).unwrap();
        }

        fs::remove_dir_all(&dir).unwrap();
    }
}
