// SPDX-License-Identifier: MIT
//! Only for the fixed, single-process initramfs. O_EXCL is not a lease
//! across mount(2), nor does it exclude ordinary raw block readers.
use super::{Partition, inventory, open_checked, require, state_spec::StateSpec};
use std::ffi::CString;
use std::fs::{self, File};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::Path;

pub struct Volume<'a> {
    pub host: &'a Path,
    pub rows: &'a [Partition],
    pub target: &'a Partition,
    pub spec: StateSpec<'a>,
    pub size: u64,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

impl Volume<'_> {
    pub fn offline(&self) -> io::Result<()> {
        let p = self.target;
        require(
            p.role == "userdata"
                && self.rows.contains(p)
                && inventory::partitions(Path::new("/sys"), self.host)? == self.rows
                && self.spec.prefix.is_some_and(|n| n <= p.sectors * 512),
            "wrong storage",
        )?;
        for entry in fs::read_dir("/proc/self/fd")? {
            let meta = fs::metadata(entry?.path())?;
            require(!meta.file_type().is_block_device(), "live block descriptor")?;
        }
        // Check the target last so no other block opens intervene before mount.
        for row in self.rows.iter().filter(|row| *row != p) {
            let file = open_checked(row, File::options().read(true))?;
            let mut uuid = [0; 16];
            file.read_exact_at(&mut uuid, 1128)?;
            require(hex(&uuid) != self.spec.identity, "duplicate UUID")?;
        }
        let file = open_checked(p, File::options().read(true))?;
        self.spec.check_guard(&file)?;
        let mut sb = [0; 1024];
        file.read_exact_at(&mut sb, 1024)?;
        // VALID_FS alone isn't enough: a journaled mount can keep it
        // set while RECOVER requests journal replay. Reject orphans too.
        require(
            sb[58..60] == [1, 0] && sb[96] & 4 == 0 && sb[102] & 1 == 0 && sb[232..236] == [0; 4],
            "unclean ext4",
        )?;
        require(
            sb[92] & 4 != 0 && sb[101] & 0x80 != 0,
            "journal or verity missing",
        )?;
        Ok(())
    }

    pub fn original(&self) -> io::Result<()> {
        Self::measured(
            Path::new("/state/frame.btrfs"),
            self.size,
            self.spec.measurement,
        )
    }

    pub fn measured(path: &Path, length: u64, expected: &str) -> io::Result<()> {
        let file = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOATIME)
            .open(path)?;
        let meta = file.metadata()?;
        require(
            meta.is_file() && meta.len() == length && meta.nlink() == 1,
            "root attributes",
        )?;
        // FS_IOC_MEASURE_VERITY: two native u16s followed by 32 digest bytes.
        let mut digest = [0u16; 18];
        digest[1] = 32;
        // SAFETY: the advertised trailing capacity is backed by the live array.
        if unsafe { libc::ioctl(file.as_raw_fd(), 0xc0046686u32 as _, digest.as_mut_ptr()) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let bytes = digest[2..]
            .iter()
            .flat_map(|v| v.to_ne_bytes())
            .collect::<Vec<_>>();
        require(
            digest[..2] == [1, 32] && hex(&bytes) == expected,
            "root measurement",
        )
    }

    pub fn mounted(
        &self,
        writable: bool,
        action: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        let node = CString::new(format!("/dev/{}", self.target.node))?;
        let flags = libc::MS_NODEV | libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NOATIME;
        let (flags, opts) = if writable {
            (flags, c"")
        } else {
            (flags | libc::MS_RDONLY, c"noload")
        };
        self.offline()?;
        // No child, hotplug, udev or other userspace between close and mount.
        // SAFETY: all arguments remain live and NUL-terminated.
        if unsafe {
            libc::mount(
                node.as_ptr(),
                c"/state".as_ptr(),
                c"ext4".as_ptr(),
                flags,
                opts.as_ptr().cast(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        let result = (|| {
            let dir = File::open("/state")?;
            let dev = dir.metadata()?.dev();
            require(
                format!("{}:{}", libc::major(dev), libc::minor(dev)) == self.target.dev,
                "mounted device",
            )?;
            let result = action();
            // SAFETY: dir owns a live descriptor on the mounted filesystem.
            if writable && unsafe { libc::syncfs(dir.as_raw_fd()) } != 0 {
                return Err(io::Error::last_os_error());
            }
            result
        })();
        // SAFETY: fixed mountpoint. Never detach lazily, even on rejection.
        if unsafe { libc::umount(c"/state".as_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        self.offline()?;
        result
    }

    pub fn update(&self, action: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
        self.checked_update(|| Ok(()), action)
    }

    pub fn checked_update(
        &self,
        admit: impl Fn() -> io::Result<()>,
        action: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        self.mounted(false, || {
            self.original()?;
            admit()
        })?;
        self.mounted(true, || {
            self.original()?;
            admit()?;
            action()?;
            self.original()
        })
    }
}
