// SPDX-License-Identifier: MIT
use crate::{Invocation, Refusal, Series, Site, Summary, UNIT, leaf, perf, records, snapshot};
use std::fs::{File, Metadata};
use std::ops::Range;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::time::Duration;

/// An independent, live observation before replacement. Keep the original
/// pidfd and executable open; a later occupant of the PID cannot qualify.
pub struct LauncherPin {
    pid: u32,
    fd: File,
    first: File,
    at: Range<u64>,
}

pub struct Replacement {
    pin: LauncherPin,
    second: File,
    at: Range<u64>,
}

fn ready(fd: &File) -> Option<bool> {
    let mut p = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one initialized pollfd, valid for this call.
    match unsafe { libc::poll(&mut p, 1, 0) } {
        0 => Some(false),
        1 if p.revents & libc::POLLIN != 0 => Some(true),
        _ => None,
    }
}

fn image(pid: u32, fd: &File) -> Option<(File, Range<u64>)> {
    if ready(fd)? {
        return None;
    }
    let start = perf::clock()?;
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_PATH)
        .open(format!("/proc/{pid}/exe"))
        .ok()?;
    if std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()? != format!("0::{UNIT}\n")
        || ready(fd)?
    {
        return None;
    }
    Some((file, start..perf::clock()?))
}

impl LauncherPin {
    /// Call while the launcher is live. Never pause the task to obtain a pin.
    pub fn new(pid: u32) -> Option<Self> {
        // SAFETY: pidfd_open accepts only integer arguments.
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        if raw < 0 {
            return None;
        }
        // SAFETY: the successful syscall returned a new owned descriptor.
        let fd = unsafe { File::from_raw_fd(raw as i32) };
        let (first, at) = image(pid, &fd)?;
        Some(Self { pid, fd, first, at })
    }

    /// Consume the pin while the compositor is live.
    pub fn replaced(self) -> Option<Replacement> {
        let (second, at) = image(self.pid, &self.fd)?;
        Some(Replacement {
            pin: self,
            second,
            at,
        })
    }
}

fn id(m: &Metadata) -> (u64, u64) {
    (m.dev(), m.ino())
}

impl Series {
    /// Require exactly one launcher replacement. Supply independently verified
    /// immutable files and the page-rounded executable file offsets of their
    /// single RX loads, launcher first. `proof` consumes the live observations
    /// after capture. A direct exec cannot qualify through this method.
    pub fn diagnose_replacement(
        &mut self,
        site: &Site,
        launcher: &File,
        loads: [Range<u64>; 2],
        manager: impl FnMut() -> Option<Invocation>,
        mut exited: impl FnMut() -> bool,
        proof: impl FnOnce() -> Option<Replacement>,
    ) -> Result<Summary, Refusal> {
        use Refusal::{Lifetime, Mapping, Setup};
        if self.done || !cfg!(target_arch = "aarch64") {
            return Err(Setup);
        }
        let first = launcher.metadata().map_err(|_| Setup)?;
        let second = site.file.metadata().map_err(|_| Setup)?;
        if id(&first) == id(&second)
            || loads[1].start > site.range.start
            || loads[1].end < site.range.end
        {
            return Err(Setup);
        }
        for (load, file) in loads.iter().zip([&first, &second]) {
            if !file.is_file()
                || load.is_empty()
                || load.start % 4096 != 0
                || load.end % 4096 != 0
                || load.end > file.len().checked_next_multiple_of(4096).ok_or(Setup)?
            {
                return Err(Setup);
            }
        }
        let leaf = leaf::Leaf::open().ok_or(Setup)?;
        self.bracket(
            manager,
            || {
                let mut stopped = false;
                let (events, window) = snapshot(
                    &leaf,
                    site,
                    Duration::from_secs(60),
                    || {
                        stopped = exited();
                        stopped
                    },
                    Some(&first),
                )?;
                if !stopped {
                    return Err(Lifetime);
                }
                let Replacement {
                    pin,
                    second: live,
                    at,
                } = proof().ok_or(Lifetime)?;
                if ready(&pin.fd) != Some(true) {
                    return Err(Lifetime);
                }
                if id(&pin.first.metadata().map_err(|_| Mapping)?) != id(&first)
                    || id(&live.metadata().map_err(|_| Mapping)?) != id(&second)
                {
                    return Err(Mapping);
                }
                records::resolve_replacement(
                    events,
                    window,
                    &site.range,
                    pin.pid,
                    [pin.at, at],
                    loads,
                )
            },
            || leaf.current(),
        )
    }
}
