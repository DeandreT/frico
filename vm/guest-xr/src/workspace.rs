// SPDX-License-Identifier: MIT

use std::{
    env,
    ffi::{CStr, CString, OsStr},
    fs::{self, File, OpenOptions},
    io,
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};

pub fn uid() -> u32 {
    // SAFETY: These queries take no pointers and have no side effects.
    let (real, effective) = unsafe { (libc::getuid(), libc::geteuid()) };
    if real == effective { real } else { 0 }
}

fn private_metadata(path: &Path, uid: u32) -> io::Result<()> {
    let stat = fs::metadata(path)?;
    if stat.is_dir() && stat.uid() == uid && stat.mode() & 0o7777 == 0o700 {
        Ok(())
    } else {
        Err(io::Error::other(
            "expected an ordinary-user mode-0700 runtime directory",
        ))
    }
}

pub fn runtime(uid: u32) -> io::Result<PathBuf> {
    let dir = env::var_os("RUNTIME_DIRECTORY")
        .ok_or_else(|| io::Error::other("missing RUNTIME_DIRECTORY"))?;
    if uid == 0 || !Path::new(&dir).is_absolute() {
        return Err(io::Error::other(
            "guest supervisor requires an ordinary user and absolute RUNTIME_DIRECTORY",
        ));
    }
    let dir = fs::canonicalize(dir)?;
    private_metadata(&dir, uid)?;
    Ok(dir)
}

pub struct CaseDir(PathBuf);

impl CaseDir {
    pub fn create(runtime: &Path, prefix: &str, uid: u32) -> io::Result<Self> {
        let template = runtime.join(format!("{prefix}.XXXXXX"));
        let mut bytes = template.as_os_str().as_bytes().to_vec();
        bytes.push(0);
        // SAFETY: This owned buffer ends in six Xs and a NUL; mkdtemp
        // replaces the Xs in place and creates that directory atomically.
        if unsafe { libc::mkdtemp(bytes.as_mut_ptr().cast()) }.is_null() {
            return Err(io::Error::last_os_error());
        }
        let path = CStr::from_bytes_with_nul(&bytes).map_err(io::Error::other)?;
        let dir = Self(PathBuf::from(OsStr::from_bytes(path.to_bytes())));
        private_metadata(dir.path(), uid)?;
        Ok(dir)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    pub fn fifo(&self) -> io::Result<File> {
        let path = self.0.join("service.stdin");
        let raw = CString::new(path.as_os_str().as_bytes())?;
        // SAFETY: raw is a NUL-terminated pathname in our freshly created
        // private directory. The FIFO is accessible only to this user.
        if unsafe { libc::mkfifo(raw.as_ptr(), 0o600) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // Linux permits RDWR on a FIFO without another opener. Keeping this
        // endpoint open gives Monado idle, epoll-compatible stdin without EOF.
        OpenOptions::new().read(true).write(true).open(path)
    }

    pub fn file(&self, name: &str) -> io::Result<File> {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.0.join(name))
    }
}

impl Drop for CaseDir {
    fn drop(&mut self) {
        // remove_dir_all does not follow symlinks. Systemd also owns cleanup
        // of the entire RuntimeDirectory if the service itself is killed.
        let _ = fs::remove_dir_all(&self.0);
    }
}
