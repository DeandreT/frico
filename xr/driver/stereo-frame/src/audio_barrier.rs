// SPDX-License-Identifier: MIT
//! Fixed first-frame barrier for combined user-XR and audio qualification.

use core::{ffi::CStr, mem::MaybeUninit};
use std::{
    io,
    os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd},
    thread,
    time::{Duration, Instant},
};

const USER_UID: libc::uid_t = 1000;
const USER_GID: libc::gid_t = 1000;
const RESUME_UID: libc::uid_t = 0;
const RESUME_GID: libc::gid_t = 0;
const SUBMITTED_MODE: libc::mode_t = 0o600;
const RESUME_MODE: libc::mode_t = 0o644;
const SUBMITTED_BYTES: &[u8] = b"submitted\n";
const RESUME_BYTES: &[u8] = b"resume\n";
const SUBMITTED_NAME: &CStr = c"submitted";
const SUBMITTED_TMP_NAME: &CStr = c".submitted.tmp";
const RESUME_NAME: &CStr = c"resume";
const WAIT_TIMEOUT: Duration = Duration::from_secs(90);
const POLL_INTERVAL: Duration = Duration::from_millis(25);

#[derive(Clone, Copy)]
struct BarrierPolicy {
    submitted_uid: libc::uid_t,
    submitted_gid: libc::gid_t,
    resume_uid: libc::uid_t,
    resume_gid: libc::gid_t,
    timeout: Duration,
    poll_interval: Duration,
}

const PROD_POLICY: BarrierPolicy = BarrierPolicy {
    submitted_uid: USER_UID,
    submitted_gid: USER_GID,
    resume_uid: RESUME_UID,
    resume_gid: RESUME_GID,
    timeout: WAIT_TIMEOUT,
    poll_interval: POLL_INTERVAL,
};

#[derive(Clone, Copy)]
struct DirChainPolicy {
    system_uid: libc::uid_t,
    user_uid: libc::uid_t,
    user_gid: libc::gid_t,
    require_tmpfs: bool,
}

const PROD_DIR_POLICY: DirChainPolicy = DirChainPolicy {
    system_uid: 0,
    user_uid: USER_UID,
    user_gid: USER_GID,
    require_tmpfs: true,
};

enum ResumeState {
    Missing,
    Incomplete,
    Ready,
}

struct TempGuard {
    dir_fd: RawFd,
    armed: bool,
}

impl TempGuard {
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempGuard {
    fn drop(&mut self) {
        if self.armed {
            // SAFETY: dir_fd remains open for the lifetime of this guard and SUBMITTED_TMP_NAME is a valid C string.
            let _ = unsafe { libc::unlinkat(self.dir_fd, SUBMITTED_TMP_NAME.as_ptr(), 0) };
        }
    }
}

/// Publish `/run/user/1000/frico-xr/submitted` after frame 1 and wait for a verified root resume marker.
pub(crate) fn wait_after_first_frame() -> Result<(), &'static str> {
    // SAFETY: geteuid and getegid have no preconditions.
    let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
    if euid != USER_UID || egid != USER_GID {
        return Err("audio barrier requires uid/gid 1000");
    }
    let root = open_root_dir(c"/")?;
    let (dir, dir_dev) = open_dir_chain(root.as_raw_fd(), &PROD_DIR_POLICY)?;
    run_barrier(dir.as_raw_fd(), dir_dev, &PROD_POLICY)
}

fn open_root_dir(path: &CStr) -> Result<OwnedFd, &'static str> {
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    loop {
        // SAFETY: path is a valid NUL-terminated C string and O_CREAT is not set.
        let fd = unsafe { libc::open(path.as_ptr(), flags) };
        if fd >= 0 {
            // SAFETY: open returned a fresh owned file descriptor.
            return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
        }
        if last_errno() == Some(libc::EINTR) {
            continue;
        }
        return Err("audio barrier root directory unavailable");
    }
}

fn open_subdir(parent_fd: RawFd, name: &CStr) -> Result<OwnedFd, &'static str> {
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    loop {
        // SAFETY: parent_fd is an open directory fd, name is a valid C string, and O_CREAT is not set.
        let fd = unsafe { libc::openat(parent_fd, name.as_ptr(), flags) };
        if fd >= 0 {
            // SAFETY: openat returned a fresh owned file descriptor.
            return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
        }
        if last_errno() == Some(libc::EINTR) {
            continue;
        }
        return Err("audio barrier directory unavailable or symlinked");
    }
}

fn open_dir_chain(
    base_fd: RawFd,
    policy: &DirChainPolicy,
) -> Result<(OwnedFd, libc::dev_t), &'static str> {
    let base_stat = fstat_fd(base_fd)?;
    check_system_dir(&base_stat, policy.system_uid)?;

    let run = open_subdir(base_fd, c"run")?;
    check_system_dir(&fstat_fd(run.as_raw_fd())?, policy.system_uid)?;

    let user = open_subdir(run.as_raw_fd(), c"user")?;
    check_system_dir(&fstat_fd(user.as_raw_fd())?, policy.system_uid)?;

    let runtime = open_subdir(user.as_raw_fd(), c"1000")?;
    let runtime_stat = fstat_fd(runtime.as_raw_fd())?;
    check_private_dir(&runtime_stat, policy.user_uid, policy.user_gid)?;

    let xr_dir = open_subdir(runtime.as_raw_fd(), c"frico-xr")?;
    let xr_stat = fstat_fd(xr_dir.as_raw_fd())?;
    check_private_dir(&xr_stat, policy.user_uid, policy.user_gid)?;
    if xr_stat.st_dev != runtime_stat.st_dev {
        return Err("audio barrier directory crossed mount boundary");
    }
    if policy.require_tmpfs && !is_tmpfs(xr_dir.as_raw_fd())? {
        return Err("audio barrier directory must reside on tmpfs");
    }
    Ok((xr_dir, xr_stat.st_dev))
}

fn check_system_dir(st: &libc::stat, expected_uid: libc::uid_t) -> Result<(), &'static str> {
    if !is_dir(st) || st.st_uid != expected_uid || (st.st_mode & 0o6022) != 0 {
        return Err("audio barrier parent directory failed ownership/mode check");
    }
    Ok(())
}

fn check_private_dir(
    st: &libc::stat,
    expected_uid: libc::uid_t,
    expected_gid: libc::gid_t,
) -> Result<(), &'static str> {
    if !is_dir(st)
        || st.st_uid != expected_uid
        || st.st_gid != expected_gid
        || (st.st_mode & 0o7777) != 0o700
    {
        return Err("audio barrier directory failed ownership/mode check");
    }
    Ok(())
}

fn run_barrier(
    dir_fd: RawFd,
    dir_dev: libc::dev_t,
    policy: &BarrierPolicy,
) -> Result<(), &'static str> {
    require_absent(
        dir_fd,
        SUBMITTED_NAME,
        "audio barrier stale submitted marker",
    )?;
    require_absent(
        dir_fd,
        SUBMITTED_TMP_NAME,
        "audio barrier stale temporary marker",
    )?;
    require_absent(dir_fd, RESUME_NAME, "audio barrier stale resume marker")?;
    publish_submitted(dir_fd, dir_dev, policy)?;
    wait_for_resume(dir_fd, dir_dev, policy)
}

fn require_absent(
    dir_fd: RawFd,
    name: &CStr,
    stale_error: &'static str,
) -> Result<(), &'static str> {
    match fstatat_nofollow(dir_fd, name) {
        Ok(_) => Err(stale_error),
        Err(Some(libc::ENOENT)) => Ok(()),
        Err(_) => Err("audio barrier directory check failed"),
    }
}

fn publish_submitted(
    dir_fd: RawFd,
    dir_dev: libc::dev_t,
    policy: &BarrierPolicy,
) -> Result<(), &'static str> {
    let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let tmp = loop {
        // SAFETY: dir_fd is open, SUBMITTED_TMP_NAME is a valid C string, and mode is passed as c_uint for O_CREAT.
        let fd = unsafe {
            libc::openat(
                dir_fd,
                SUBMITTED_TMP_NAME.as_ptr(),
                flags,
                SUBMITTED_MODE as libc::c_uint,
            )
        };
        if fd >= 0 {
            // SAFETY: openat returned a fresh owned file descriptor.
            break unsafe { OwnedFd::from_raw_fd(fd) };
        }
        if last_errno() == Some(libc::EINTR) {
            continue;
        }
        if last_errno() == Some(libc::EEXIST) {
            return Err("audio barrier stale temporary marker");
        }
        return Err("audio barrier failed creating submitted marker");
    };
    let mut guard = TempGuard {
        dir_fd,
        armed: true,
    };

    // SAFETY: tmp is an open regular file descriptor.
    if unsafe { libc::fchmod(tmp.as_raw_fd(), SUBMITTED_MODE) } != 0 {
        return Err("audio barrier failed setting submitted marker mode");
    }
    write_all_fd(tmp.as_raw_fd(), SUBMITTED_BYTES)?;
    let st = fstat_fd(tmp.as_raw_fd())?;
    if !is_regular(&st)
        || (st.st_mode & 0o7777) != SUBMITTED_MODE
        || st.st_uid != policy.submitted_uid
        || st.st_gid != policy.submitted_gid
        || st.st_size != SUBMITTED_BYTES.len() as libc::off_t
        || st.st_nlink != 1
        || st.st_dev != dir_dev
    {
        return Err("audio barrier submitted marker verification failed");
    }
    close_checked(tmp, "audio barrier failed closing submitted marker")?;

    // SAFETY: dir_fd is open and both names are valid C strings; RENAME_NOREPLACE refuses clobbering.
    let renamed = unsafe {
        libc::renameat2(
            dir_fd,
            SUBMITTED_TMP_NAME.as_ptr(),
            dir_fd,
            SUBMITTED_NAME.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if renamed != 0 {
        return Err(if last_errno() == Some(libc::EEXIST) {
            "audio barrier stale submitted marker"
        } else {
            "audio barrier failed publishing submitted marker"
        });
    }
    guard.disarm();
    Ok(())
}

fn wait_for_resume(
    dir_fd: RawFd,
    dir_dev: libc::dev_t,
    policy: &BarrierPolicy,
) -> Result<(), &'static str> {
    let deadline = Instant::now() + policy.timeout;
    let mut saw_incomplete = false;
    loop {
        match poll_resume(dir_fd, dir_dev, policy)? {
            ResumeState::Ready => return Ok(()),
            ResumeState::Incomplete => saw_incomplete = true,
            ResumeState::Missing => {}
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(if saw_incomplete {
                "audio barrier incomplete resume marker"
            } else {
                "audio barrier resume timed out"
            });
        }
        let remaining = deadline.saturating_duration_since(now);
        thread::sleep(remaining.min(policy.poll_interval));
    }
}

fn poll_resume(
    dir_fd: RawFd,
    dir_dev: libc::dev_t,
    policy: &BarrierPolicy,
) -> Result<ResumeState, &'static str> {
    let st_before = match fstatat_nofollow(dir_fd, RESUME_NAME) {
        Ok(st) => st,
        Err(Some(libc::ENOENT)) => return Ok(ResumeState::Missing),
        Err(_) => return Err("audio barrier resume stat failed"),
    };
    validate_resume_stat(&st_before, dir_dev, policy)?;

    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    let file = loop {
        // SAFETY: dir_fd is open, RESUME_NAME is a valid C string, and O_CREAT is not set.
        let fd = unsafe { libc::openat(dir_fd, RESUME_NAME.as_ptr(), flags) };
        if fd >= 0 {
            // SAFETY: openat returned a fresh owned file descriptor.
            break unsafe { OwnedFd::from_raw_fd(fd) };
        }
        if last_errno() == Some(libc::EINTR) {
            continue;
        }
        if last_errno() == Some(libc::ELOOP) {
            return Err("audio barrier resume must be regular file");
        }
        return Err("audio barrier failed opening resume marker");
    };

    let st_fd = fstat_fd(file.as_raw_fd())?;
    validate_resume_stat(&st_fd, dir_dev, policy)?;
    if st_fd.st_dev != st_before.st_dev || st_fd.st_ino != st_before.st_ino {
        return Err("audio barrier resume marker changed during open");
    }

    let mut buf = [0u8; RESUME_BYTES.len() + 1];
    let len = read_bounded(file.as_raw_fd(), &mut buf)?;
    if len > RESUME_BYTES.len() || !RESUME_BYTES.starts_with(&buf[..len]) {
        return Err("audio barrier invalid resume content");
    }
    if len < RESUME_BYTES.len() {
        return Ok(ResumeState::Incomplete);
    }

    let st_after = fstat_fd(file.as_raw_fd())?;
    validate_resume_stat(&st_after, dir_dev, policy)?;
    if st_after.st_dev != st_fd.st_dev
        || st_after.st_ino != st_fd.st_ino
        || st_after.st_size != RESUME_BYTES.len() as libc::off_t
    {
        return Err("audio barrier resume marker mutated during read");
    }

    let st_dir =
        fstatat_nofollow(dir_fd, RESUME_NAME).map_err(|_| "audio barrier resume disappeared")?;
    validate_resume_stat(&st_dir, dir_dev, policy)?;
    if st_dir.st_dev != st_fd.st_dev
        || st_dir.st_ino != st_fd.st_ino
        || st_dir.st_size != RESUME_BYTES.len() as libc::off_t
    {
        return Err("audio barrier resume marker replaced during verification");
    }

    Ok(ResumeState::Ready)
}

fn validate_resume_stat(
    st: &libc::stat,
    dir_dev: libc::dev_t,
    policy: &BarrierPolicy,
) -> Result<(), &'static str> {
    if !is_regular(st) {
        return Err("audio barrier resume must be regular file");
    }
    if st.st_dev != dir_dev {
        return Err("audio barrier resume crossed filesystem");
    }
    if st.st_uid != policy.resume_uid || st.st_gid != policy.resume_gid {
        return Err("audio barrier untrusted resume owner");
    }
    if (st.st_mode & 0o7777) != RESUME_MODE {
        return Err("audio barrier invalid resume mode");
    }
    if st.st_nlink != 1 {
        return Err("audio barrier linked resume marker");
    }
    if !(0..=RESUME_BYTES.len() as libc::off_t).contains(&st.st_size) {
        return Err("audio barrier invalid resume size");
    }
    Ok(())
}

fn write_all_fd(fd: RawFd, mut bytes: &[u8]) -> Result<(), &'static str> {
    while !bytes.is_empty() {
        // SAFETY: fd is open and bytes points to a valid readable buffer of length bytes.len().
        let written = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
        if written > 0 {
            bytes = &bytes[written as usize..];
            continue;
        }
        if written < 0 && last_errno() == Some(libc::EINTR) {
            continue;
        }
        return Err("audio barrier failed writing submitted marker");
    }
    Ok(())
}

fn read_bounded(fd: RawFd, buf: &mut [u8]) -> Result<usize, &'static str> {
    let mut total = 0;
    while total < buf.len() {
        let slice = &mut buf[total..];
        // SAFETY: fd is open and slice points to a valid writable buffer of length slice.len().
        let read = unsafe { libc::read(fd, slice.as_mut_ptr().cast(), slice.len()) };
        if read == 0 {
            break;
        }
        if read > 0 {
            total += read as usize;
            continue;
        }
        if last_errno() == Some(libc::EINTR) {
            continue;
        }
        return Err("audio barrier failed reading resume marker");
    }
    Ok(total)
}

fn close_checked(fd: OwnedFd, error: &'static str) -> Result<(), &'static str> {
    let raw = fd.into_raw_fd();
    // SAFETY: raw was uniquely owned by fd and is closed once here.
    if unsafe { libc::close(raw) } == 0 {
        Ok(())
    } else {
        Err(error)
    }
}

fn fstat_fd(fd: RawFd) -> Result<libc::stat, &'static str> {
    let mut st = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: fd is open and fstat initializes st on success.
    if unsafe { libc::fstat(fd, st.as_mut_ptr()) } != 0 {
        return Err("audio barrier fstat failed");
    }
    // SAFETY: fstat returned 0.
    Ok(unsafe { st.assume_init() })
}

fn fstatat_nofollow(dir_fd: RawFd, name: &CStr) -> Result<libc::stat, Option<i32>> {
    let mut st = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: dir_fd is open, name is a valid C string, and fstatat initializes st on success.
    if unsafe {
        libc::fstatat(
            dir_fd,
            name.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(last_errno());
    }
    // SAFETY: fstatat returned 0.
    Ok(unsafe { st.assume_init() })
}

fn is_tmpfs(fd: RawFd) -> Result<bool, &'static str> {
    let mut vfs = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: fd is open and fstatfs initializes vfs on success.
    if unsafe { libc::fstatfs(fd, vfs.as_mut_ptr()) } != 0 {
        return Err("audio barrier fstatfs failed");
    }
    // SAFETY: fstatfs returned 0.
    Ok(unsafe { vfs.assume_init() }.f_type == libc::TMPFS_MAGIC)
}

fn is_dir(st: &libc::stat) -> bool {
    (st.st_mode & libc::S_IFMT) == libc::S_IFDIR
}

fn is_regular(st: &libc::stat) -> bool {
    (st.st_mode & libc::S_IFMT) == libc::S_IFREG
}

fn last_errno() -> Option<i32> {
    io::Error::last_os_error().raw_os_error()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        ffi::CString,
        fs::{self, DirBuilder, File, Permissions},
        io::Write,
        os::unix::{
            ffi::OsStrExt,
            fs::{DirBuilderExt, MetadataExt, PermissionsExt, symlink},
        },
        path::{Path, PathBuf},
        sync::atomic::{AtomicU64, Ordering},
    };

    struct TestDir {
        path: PathBuf,
    }

    impl TestDir {
        fn new(label: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "frico-audio-barrier-test-{}-{}-{id}",
                std::process::id(),
                label
            ));
            DirBuilder::new().mode(0o700).create(&path).unwrap();
            fs::set_permissions(&path, Permissions::from_mode(0o700)).unwrap();
            Self { path }
        }

        fn open_dir(&self) -> (OwnedFd, libc::dev_t) {
            let cpath = CString::new(self.path.as_os_str().as_bytes()).unwrap();
            let fd = open_root_dir(&cpath).unwrap();
            let st = fstat_fd(fd.as_raw_fd()).unwrap();
            (fd, st.st_dev)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn current_ids() -> (libc::uid_t, libc::gid_t) {
        // SAFETY: geteuid and getegid have no preconditions.
        unsafe { (libc::geteuid(), libc::getegid()) }
    }

    fn test_policy(timeout_ms: u64) -> BarrierPolicy {
        let (uid, gid) = current_ids();
        BarrierPolicy {
            submitted_uid: uid,
            submitted_gid: gid,
            resume_uid: uid,
            resume_gid: gid,
            timeout: Duration::from_millis(timeout_ms),
            poll_interval: Duration::from_millis(5),
        }
    }

    fn write_file_mode(path: &Path, bytes: &[u8], mode: u32) {
        let mut f = File::create(path).unwrap();
        f.write_all(bytes).unwrap();
        f.set_permissions(Permissions::from_mode(mode)).unwrap();
    }

    fn publish_file_mode(dir: &Path, name: &str, bytes: &[u8], mode: u32) {
        let stage = dir.join(format!(".{name}.stage"));
        write_file_mode(&stage, bytes, mode);
        fs::rename(&stage, dir.join(name)).unwrap();
    }

    fn wait_until_submitted(dir: &Path) {
        let submitted = dir.join("submitted");
        let deadline = Instant::now() + Duration::from_secs(2);
        while !submitted.exists() {
            assert!(Instant::now() < deadline, "submitted marker did not appear");
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn create_fifo(path: &Path, mode: libc::mode_t) {
        let cpath = CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: cpath is a valid NUL-terminated path inside our private test directory.
        assert_eq!(unsafe { libc::mkfifo(cpath.as_ptr(), mode) }, 0);
        fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn production_contract_constants_stay_pinned() {
        assert_eq!(PROD_POLICY.submitted_uid, 1000);
        assert_eq!(PROD_POLICY.submitted_gid, 1000);
        assert_eq!(PROD_POLICY.resume_uid, 0);
        assert_eq!(PROD_POLICY.resume_gid, 0);
        assert_eq!(PROD_POLICY.timeout, Duration::from_secs(90));
        assert_eq!(SUBMITTED_MODE, 0o600);
        assert_eq!(RESUME_MODE, 0o644);
        assert_eq!(SUBMITTED_BYTES, b"submitted\n");
        assert_eq!(RESUME_BYTES, b"resume\n");
        const { assert!(PROD_DIR_POLICY.require_tmpfs) };
    }

    #[test]
    fn publishes_fresh_submitted_and_resumes_on_verified_marker() {
        let dir = TestDir::new("positive");
        let (fd, dev) = dir.open_dir();
        let path = dir.path.clone();

        let witness = thread::spawn(move || {
            wait_until_submitted(&path);
            assert!(!path.join(".submitted.tmp").exists());
            let meta = fs::symlink_metadata(path.join("submitted")).unwrap();
            assert!(meta.file_type().is_file());
            assert_eq!(meta.mode() & 0o7777, 0o600);
            assert_eq!(meta.nlink(), 1);
            assert_eq!(fs::read(path.join("submitted")).unwrap(), b"submitted\n");

            let tmp = path.join(".resume.tmp");
            write_file_mode(&tmp, b"resume\n", 0o644);
            fs::rename(&tmp, path.join("resume")).unwrap();
        });

        run_barrier(fd.as_raw_fd(), dev, &test_policy(2_000)).unwrap();
        witness.join().unwrap();

        assert!(!dir.path.join(".submitted.tmp").exists());
        assert_eq!(
            fs::read(dir.path.join("submitted")).unwrap(),
            b"submitted\n"
        );
    }

    #[test]
    fn waits_through_incremental_resume_write_then_resumes() {
        let dir = TestDir::new("incremental");
        let (fd, dev) = dir.open_dir();
        let path = dir.path.clone();

        let witness = thread::spawn(move || {
            wait_until_submitted(&path);
            let stage = path.join(".resume.stage");
            let mut file = File::create(&stage).unwrap();
            file.set_permissions(Permissions::from_mode(0o644)).unwrap();
            fs::rename(&stage, path.join("resume")).unwrap();
            thread::sleep(Duration::from_millis(25));
            file.write_all(b"res").unwrap();
            file.flush().unwrap();
            thread::sleep(Duration::from_millis(25));
            file.write_all(b"ume\n").unwrap();
            file.flush().unwrap();
        });

        run_barrier(fd.as_raw_fd(), dev, &test_policy(2_000)).unwrap();
        witness.join().unwrap();
    }

    #[test]
    fn partial_resume_writes_never_succeed() {
        for partial in [&b""[..], &b"res"[..], &b"resume"[..]] {
            let dir = TestDir::new("partial");
            let (fd, dev) = dir.open_dir();
            let path = dir.path.clone();
            let bytes = partial.to_vec();

            let witness = thread::spawn(move || {
                wait_until_submitted(&path);
                publish_file_mode(&path, "resume", &bytes, 0o644);
            });

            let err = run_barrier(fd.as_raw_fd(), dev, &test_policy(120)).unwrap_err();
            witness.join().unwrap();
            assert_eq!(err, "audio barrier incomplete resume marker");
        }
    }

    #[test]
    fn times_out_when_resume_is_missing() {
        let dir = TestDir::new("timeout");
        let (fd, dev) = dir.open_dir();

        let err = run_barrier(fd.as_raw_fd(), dev, &test_policy(80)).unwrap_err();
        assert_eq!(err, "audio barrier resume timed out");
        assert_eq!(
            fs::read(dir.path.join("submitted")).unwrap(),
            b"submitted\n"
        );
    }

    #[test]
    fn refuses_stale_files_and_symlinks_without_clobbering() {
        let dir = TestDir::new("stale-submitted");
        let (fd, dev) = dir.open_dir();
        write_file_mode(&dir.path.join("submitted"), b"keep\n", 0o600);
        let err = run_barrier(fd.as_raw_fd(), dev, &test_policy(200)).unwrap_err();
        assert_eq!(err, "audio barrier stale submitted marker");
        assert_eq!(fs::read(dir.path.join("submitted")).unwrap(), b"keep\n");

        let dir_link = TestDir::new("stale-submitted-link");
        let (fd, dev) = dir_link.open_dir();
        symlink(
            dir_link.path.join("nowhere"),
            dir_link.path.join("submitted"),
        )
        .unwrap();
        let err = run_barrier(fd.as_raw_fd(), dev, &test_policy(200)).unwrap_err();
        assert_eq!(err, "audio barrier stale submitted marker");
        assert!(
            fs::symlink_metadata(dir_link.path.join("submitted"))
                .unwrap()
                .file_type()
                .is_symlink()
        );

        let dir_tmp = TestDir::new("stale-tmp");
        let (fd, dev) = dir_tmp.open_dir();
        write_file_mode(&dir_tmp.path.join(".submitted.tmp"), b"keep\n", 0o600);
        let err = run_barrier(fd.as_raw_fd(), dev, &test_policy(200)).unwrap_err();
        assert_eq!(err, "audio barrier stale temporary marker");
        assert_eq!(
            fs::read(dir_tmp.path.join(".submitted.tmp")).unwrap(),
            b"keep\n"
        );
        assert!(!dir_tmp.path.join("submitted").exists());

        let dir_resume = TestDir::new("stale-resume");
        let (fd, dev) = dir_resume.open_dir();
        write_file_mode(&dir_resume.path.join("resume"), b"resume\n", 0o644);
        let err = run_barrier(fd.as_raw_fd(), dev, &test_policy(200)).unwrap_err();
        assert_eq!(err, "audio barrier stale resume marker");
        assert!(!dir_resume.path.join("submitted").exists());
    }

    #[test]
    fn refuses_symlink_hardlink_fifo_and_directory_resume() {
        // Symlink to valid file
        let dir = TestDir::new("resume-symlink");
        let (fd, dev) = dir.open_dir();
        let path = dir.path.clone();
        let witness = thread::spawn(move || {
            wait_until_submitted(&path);
            write_file_mode(&path.join("target"), b"resume\n", 0o644);
            symlink(path.join("target"), path.join("resume")).unwrap();
        });
        let err = run_barrier(fd.as_raw_fd(), dev, &test_policy(2_000)).unwrap_err();
        witness.join().unwrap();
        assert_eq!(err, "audio barrier resume must be regular file");

        // Dangling symlink
        let dir = TestDir::new("resume-dangling");
        let (fd, dev) = dir.open_dir();
        let path = dir.path.clone();
        let witness = thread::spawn(move || {
            wait_until_submitted(&path);
            symlink(path.join("missing"), path.join("resume")).unwrap();
        });
        let err = run_barrier(fd.as_raw_fd(), dev, &test_policy(2_000)).unwrap_err();
        witness.join().unwrap();
        assert_eq!(err, "audio barrier resume must be regular file");

        // Hardlink (nlink == 2)
        let dir = TestDir::new("resume-hardlink");
        let (fd, dev) = dir.open_dir();
        let path = dir.path.clone();
        let witness = thread::spawn(move || {
            wait_until_submitted(&path);
            write_file_mode(&path.join("target"), b"resume\n", 0o644);
            fs::hard_link(path.join("target"), path.join("resume")).unwrap();
        });
        let err = run_barrier(fd.as_raw_fd(), dev, &test_policy(2_000)).unwrap_err();
        witness.join().unwrap();
        assert_eq!(err, "audio barrier linked resume marker");

        // FIFO special file (must fail without blocking)
        let dir = TestDir::new("resume-fifo");
        let (fd, dev) = dir.open_dir();
        let path = dir.path.clone();
        let witness = thread::spawn(move || {
            wait_until_submitted(&path);
            create_fifo(&path.join("resume"), 0o644);
        });
        let err = run_barrier(fd.as_raw_fd(), dev, &test_policy(2_000)).unwrap_err();
        witness.join().unwrap();
        assert_eq!(err, "audio barrier resume must be regular file");

        // Directory at resume path
        let dir = TestDir::new("resume-dir");
        let (fd, dev) = dir.open_dir();
        let path = dir.path.clone();
        let witness = thread::spawn(move || {
            wait_until_submitted(&path);
            fs::create_dir(path.join("resume")).unwrap();
        });
        let err = run_barrier(fd.as_raw_fd(), dev, &test_policy(2_000)).unwrap_err();
        witness.join().unwrap();
        assert_eq!(err, "audio barrier resume must be regular file");
    }

    #[test]
    fn refuses_untrusted_owner_wrong_mode_and_wrong_content() {
        let (uid, gid) = current_ids();

        // Wrong owner UID
        let dir = TestDir::new("resume-uid");
        let (fd, dev) = dir.open_dir();
        let path = dir.path.clone();
        let witness = thread::spawn(move || {
            wait_until_submitted(&path);
            publish_file_mode(&path, "resume", b"resume\n", 0o644);
        });
        let mut policy = test_policy(2_000);
        policy.resume_uid = uid.wrapping_add(1);
        let err = run_barrier(fd.as_raw_fd(), dev, &policy).unwrap_err();
        witness.join().unwrap();
        assert_eq!(err, "audio barrier untrusted resume owner");

        // Wrong owner GID
        let dir = TestDir::new("resume-gid");
        let (fd, dev) = dir.open_dir();
        let path = dir.path.clone();
        let witness = thread::spawn(move || {
            wait_until_submitted(&path);
            publish_file_mode(&path, "resume", b"resume\n", 0o644);
        });
        let mut policy = test_policy(2_000);
        policy.resume_gid = gid.wrapping_add(1);
        let err = run_barrier(fd.as_raw_fd(), dev, &policy).unwrap_err();
        witness.join().unwrap();
        assert_eq!(err, "audio barrier untrusted resume owner");

        // Wrong modes
        for mode in [0o600, 0o640, 0o664, 0o666, 0o755] {
            let dir = TestDir::new("resume-mode");
            let (fd, dev) = dir.open_dir();
            let path = dir.path.clone();
            let witness = thread::spawn(move || {
                wait_until_submitted(&path);
                publish_file_mode(&path, "resume", b"resume\n", mode);
            });
            let err = run_barrier(fd.as_raw_fd(), dev, &test_policy(2_000)).unwrap_err();
            witness.join().unwrap();
            assert_eq!(err, "audio barrier invalid resume mode");
        }

        // Wrong content and oversized files
        for bad in [
            &b"RESUME\n"[..],
            &b"resume "[..],
            &b"resume\n!"[..],
            &b"resume\r\n"[..],
        ] {
            let dir = TestDir::new("resume-content");
            let (fd, dev) = dir.open_dir();
            let path = dir.path.clone();
            let payload = bad.to_vec();
            let witness = thread::spawn(move || {
                wait_until_submitted(&path);
                publish_file_mode(&path, "resume", &payload, 0o644);
            });
            let err = run_barrier(fd.as_raw_fd(), dev, &test_policy(2_000)).unwrap_err();
            witness.join().unwrap();
            assert!(
                matches!(
                    err,
                    "audio barrier invalid resume content" | "audio barrier invalid resume size"
                ),
                "unexpected error: {err}"
            );
        }
    }

    #[test]
    fn confined_directory_walk_refuses_symlinks_and_unsafe_modes() {
        let (uid, gid) = current_ids();
        let chain_policy = DirChainPolicy {
            system_uid: uid,
            user_uid: uid,
            user_gid: gid,
            require_tmpfs: false,
        };

        let dir = TestDir::new("chain");
        fs::set_permissions(&dir.path, Permissions::from_mode(0o755)).unwrap();
        for (rel, mode) in [
            ("run", 0o755),
            ("run/user", 0o755),
            ("run/user/1000", 0o700),
            ("run/user/1000/frico-xr", 0o700),
        ] {
            let p = dir.path.join(rel);
            fs::create_dir(&p).unwrap();
            fs::set_permissions(&p, Permissions::from_mode(mode)).unwrap();
        }
        let (base_fd, _) = dir.open_dir();
        assert!(open_dir_chain(base_fd.as_raw_fd(), &chain_policy).is_ok());

        // Group-writable ancestor refused
        fs::set_permissions(dir.path.join("run/user"), Permissions::from_mode(0o775)).unwrap();
        assert_eq!(
            open_dir_chain(base_fd.as_raw_fd(), &chain_policy).unwrap_err(),
            "audio barrier parent directory failed ownership/mode check"
        );
        fs::set_permissions(dir.path.join("run/user"), Permissions::from_mode(0o755)).unwrap();

        // Loose mode on frico-xr refused
        fs::set_permissions(
            dir.path.join("run/user/1000/frico-xr"),
            Permissions::from_mode(0o755),
        )
        .unwrap();
        assert_eq!(
            open_dir_chain(base_fd.as_raw_fd(), &chain_policy).unwrap_err(),
            "audio barrier directory failed ownership/mode check"
        );
        fs::set_permissions(
            dir.path.join("run/user/1000/frico-xr"),
            Permissions::from_mode(0o700),
        )
        .unwrap();

        // Symlink at frico-xr refused
        fs::remove_dir(dir.path.join("run/user/1000/frico-xr")).unwrap();
        let decoy = dir.path.join("decoy");
        fs::create_dir(&decoy).unwrap();
        fs::set_permissions(&decoy, Permissions::from_mode(0o700)).unwrap();
        symlink(&decoy, dir.path.join("run/user/1000/frico-xr")).unwrap();
        assert_eq!(
            open_dir_chain(base_fd.as_raw_fd(), &chain_policy).unwrap_err(),
            "audio barrier directory unavailable or symlinked"
        );

        // Symlink at 1000 ancestor refused
        fs::remove_file(dir.path.join("run/user/1000/frico-xr")).unwrap();
        fs::remove_dir(dir.path.join("run/user/1000")).unwrap();
        symlink(&decoy, dir.path.join("run/user/1000")).unwrap();
        assert_eq!(
            open_dir_chain(base_fd.as_raw_fd(), &chain_policy).unwrap_err(),
            "audio barrier directory unavailable or symlinked"
        );
    }
}
