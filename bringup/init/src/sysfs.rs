// SPDX-License-Identifier: MIT
//! Descriptor-relative sysfs access. PID 1 has no mounted procfs.

use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};
use std::path::Path;

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

/// Follow ordinary relative sysfs links within the mounted tree; never resolve magic
/// links or descend into a different mount (such as writable configfs).
pub fn open_sys(root: &File, path: &Path, directory: bool) -> io::Result<File> {
    open(root, path, directory, 0)
}

pub(crate) fn direct(root: &File, path: &str, directory: bool) -> io::Result<File> {
    open(root, Path::new(path), directory, 0x04) // RESOLVE_NO_SYMLINKS
}

fn open(root: &File, path: &Path, directory: bool, extra: u64) -> io::Result<File> {
    let path = CString::new(path.as_os_str().as_encoded_bytes())?;
    let flags = libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK;
    let how = OpenHow {
        flags: (flags | if directory { libc::O_DIRECTORY } else { 0 }) as u64,
        mode: 0,
        // RESOLVE_NO_XDEV | RESOLVE_NO_MAGICLINKS | RESOLVE_BENEATH from linux/openat2.h.
        resolve: 0x01 | 0x02 | 0x08 | extra,
    };
    // SAFETY: valid root descriptor, path, and Linux UAPI open_how layout.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root.as_raw_fd(),
            path.as_ptr(),
            &raw const how,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        // SAFETY: a successful syscall returned an owned descriptor.
        Ok(unsafe { File::from_raw_fd(fd as libc::c_int) })
    }
}

pub fn read_small(file: File, max: usize) -> io::Result<Vec<u8>> {
    if !file.metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut data = Vec::new();
    file.take((max + 1) as u64).read_to_end(&mut data)?;
    if data.len() > max {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(data)
}

pub fn read_sys(root: &File, path: impl AsRef<Path>, max: usize) -> io::Result<Vec<u8>> {
    read_small(open_sys(root, path.as_ref(), false)?, max)
}

/// Enumerate the opened directory itself, independent of any later link changes.
pub(crate) fn entries(dir: File, limit: usize) -> io::Result<Vec<(String, u8)>> {
    struct Stream(*mut libc::DIR);
    impl Drop for Stream {
        fn drop(&mut self) {
            // SAFETY: the stream owns the descriptor and is closed exactly once.
            unsafe { libc::closedir(self.0) };
        }
    }
    // SAFETY: dir is live; ownership transfers only on success.
    let stream = unsafe { libc::fdopendir(dir.as_raw_fd()) };
    if stream.is_null() {
        return Err(io::Error::last_os_error());
    }
    let _ = dir.into_raw_fd();
    let stream = Stream(stream);
    let mut result = Vec::new();
    loop {
        // SAFETY: exclusive access to the stream and this thread's errno.
        let entry = unsafe {
            *libc::__errno_location() = 0;
            libc::readdir(stream.0)
        };
        if entry.is_null() {
            let error = io::Error::last_os_error();
            return if error.raw_os_error() == Some(0) {
                Ok(result)
            } else {
                Err(error)
            };
        }
        // SAFETY: Linux returns a NUL-terminated name valid until the next call.
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }
            .to_str()
            .map_err(|_| io::ErrorKind::InvalidData)?;
        if matches!(name, "." | "..") {
            continue;
        }
        if result.len() == limit {
            return Err(io::ErrorKind::InvalidData.into());
        }
        // SAFETY: same live directory entry.
        result.push((name.to_owned(), unsafe { (*entry).d_type }));
    }
}

pub(crate) fn relative_link(dir: &File, name: &str) -> io::Result<String> {
    let name = CString::new(name)?;
    let mut buf = [0u8; 4096];
    // SAFETY: the directory, name and writable buffer are valid for this call.
    let len = unsafe {
        libc::readlinkat(
            dir.as_raw_fd(),
            name.as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    if len < 0 {
        return Err(io::Error::last_os_error());
    }
    if len as usize == buf.len() || buf[0] == b'/' {
        return Err(io::ErrorKind::InvalidData.into());
    }
    String::from_utf8(buf[..len as usize].to_vec()).map_err(|_| io::ErrorKind::InvalidData.into())
}
