// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

//! Owned child process-group management, subreaper reaping, and bounded pipe logs.

use std::{
    collections::HashSet,
    fs,
    io::{self, PipeReader, PipeWriter, Read, pipe},
    mem::MaybeUninit,
    os::{
        fd::AsRawFd,
        unix::process::{CommandExt, ExitStatusExt},
    },
    path::PathBuf,
    process::{Child, Command, ExitStatus},
    ptr,
    sync::atomic::{AtomicI32, Ordering},
    thread,
    time::{Duration, Instant},
};

use crate::wire::read_proc_bounded;

pub const POLL: Duration = Duration::from_millis(50);
pub const TERM_GRACE: Duration = Duration::from_secs(2);
const MAX_TREE: usize = 1024;
const MAX_LINE_BYTES: usize = 4096;

static SIGNAL: AtomicI32 = AtomicI32::new(0);

extern "C" fn note_signal(signal: libc::c_int) {
    let _ = SIGNAL.compare_exchange(0, signal, Ordering::Relaxed, Ordering::Relaxed);
}

pub fn handle_signals() -> io::Result<()> {
    // SAFETY: sigaction is fully zero-initialized; the handler only updates an
    // atomic integer and returns.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = note_signal as *const () as usize;
        if libc::sigemptyset(&mut action.sa_mask) != 0 {
            return Err(io::Error::last_os_error());
        }
        for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
            if libc::sigaction(signal, &action, ptr::null_mut()) != 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }
    Ok(())
}

pub fn interrupted_by() -> Option<i32> {
    let signal = SIGNAL.load(Ordering::Relaxed);
    (signal != 0).then_some(signal)
}

pub fn check_interrupted() -> io::Result<()> {
    if interrupted_by().is_some() {
        return Err(io::ErrorKind::Interrupted.into());
    }
    Ok(())
}

pub fn pause_until(deadline: Instant) {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if !remaining.is_zero() {
        thread::sleep(POLL.min(remaining));
    }
}

pub fn exit_code(status: ExitStatus) -> i32 {
    status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0))
}

pub fn enable_subreaper() -> io::Result<()> {
    // SAFETY: updates only this process's SIGCHLD disposition and subreaper
    // adoption flag prior to spawning child processes.
    if unsafe { libc::signal(libc::SIGCHLD, libc::SIG_DFL) } == libc::SIG_ERR
        || unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Owns a child process group, keeping its leader unreaped while alive so the
/// kernel cannot recycle the group ID before final teardown.
pub struct Process {
    child: Child,
    reaped: bool,
}

impl Process {
    pub fn spawn(command: &mut Command) -> io::Result<Self> {
        check_interrupted()?;
        let child = command.process_group(0).spawn()?;
        Ok(Self {
            child,
            reaped: false,
        })
    }

    /// Spawn a child without checking worker interrupt flags (used by PID 1).
    pub fn spawn_direct(command: &mut Command) -> io::Result<Self> {
        let child = command.process_group(0).spawn()?;
        Ok(Self {
            child,
            reaped: false,
        })
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn exited(&self) -> io::Result<bool> {
        debug_assert!(!self.reaped);
        loop {
            let mut info = MaybeUninit::<libc::siginfo_t>::zeroed();
            // SAFETY: P_PID selects only our direct child and WNOWAIT retains
            // waitable state so the PGID remains reserved until finish().
            let result = unsafe {
                libc::waitid(
                    libc::P_PID,
                    self.pid(),
                    info.as_mut_ptr(),
                    libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                )
            };
            if result == 0 {
                // SAFETY: waitid succeeded; si_pid is 0 when child has not exited.
                return Ok(unsafe { info.assume_init().si_pid() } != 0);
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }

    pub fn signal_group(&self, signal: i32) -> io::Result<()> {
        debug_assert!(!self.reaped);
        // SAFETY: positive child PID was placed in its own process group before
        // exec and stays unreaped until finish().
        if unsafe { libc::kill(-(self.pid() as i32), signal) } == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ESRCH) {
            return Ok(());
        }
        Err(error)
    }

    pub fn finish(&mut self) -> io::Result<i32> {
        debug_assert!(!self.reaped);
        self.signal_group(libc::SIGKILL)?;
        let status = self.child.wait()?;
        self.reaped = true;
        Ok(exit_code(status))
    }

    /// Wait up to `grace` after sending `SIGTERM` to the group, then `SIGKILL`.
    /// Returns `(exit_code, forced_kill)`.
    pub fn terminate(&mut self, grace: Duration) -> io::Result<(i32, bool)> {
        if self.exited()? {
            return Ok((self.finish()?, false));
        }
        self.signal_group(libc::SIGTERM)?;
        let deadline = Instant::now() + grace;
        loop {
            if self.exited()? {
                return Ok((self.finish()?, false));
            }
            if Instant::now() >= deadline {
                return Ok((self.finish()?, true));
            }
            pause_until(deadline);
        }
    }

    /// Wait for a child up to `duration`, invoking `tick` on each poll; on
    /// timeout or interruption terminate with `SIGTERM` + `grace` + `SIGKILL`.
    pub fn wait_bounded_with<F>(
        &mut self,
        duration: Duration,
        grace: Duration,
        mut tick: F,
    ) -> io::Result<i32>
    where
        F: FnMut() -> io::Result<()>,
    {
        let deadline = Instant::now() + duration;
        loop {
            tick()?;
            if interrupted_by().is_some() {
                self.terminate(grace)?;
                return Err(io::ErrorKind::Interrupted.into());
            }
            if self.exited()? {
                return self.finish();
            }
            if Instant::now() >= deadline {
                let (_, forced) = self.terminate(grace)?;
                return Ok(if forced { 137 } else { 124 });
            }
            pause_until(deadline);
        }
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        if !self.reaped {
            let _ = self.finish();
        }
    }
}

fn direct_children(pid: u32) -> io::Result<Vec<u32>> {
    let mut out = Vec::new();
    let task_dir = PathBuf::from(format!("/proc/{pid}/task"));
    for (index, entry) in fs::read_dir(&task_dir)?.enumerate() {
        if index >= MAX_TREE {
            return Err(io::Error::other("thread limit"));
        }
        let entry = entry?;
        let raw = match read_proc_bounded(&entry.path().join("children"), 16 * 1024) {
            Ok(raw) => raw,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        for field in String::from_utf8_lossy(&raw).split_ascii_whitespace() {
            match field.parse::<u32>() {
                Ok(child) if child > 0 && child <= i32::MAX as u32 => out.push(child),
                _ => return Err(io::Error::other("invalid child pid")),
            }
            if out.len() > MAX_TREE {
                return Err(io::Error::other("child limit"));
            }
        }
    }
    Ok(out)
}

/// Reap any adopted descendants after all direct `Process` guards have finished.
/// Returns `Ok(true)` if any adopted descendant required `SIGKILL`.
pub fn reap_adopted(grace: Duration) -> io::Result<bool> {
    let term_deadline = Instant::now() + grace;
    let kill_deadline = term_deadline + grace;
    let mut forced = false;
    let mut signalled = HashSet::new();

    loop {
        // SAFETY: no live Process guards exist when reap_adopted is called.
        let waited = unsafe { libc::waitpid(-1, ptr::null_mut(), libc::WNOHANG) };
        if waited < 0 {
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::ECHILD) => return Ok(forced),
                Some(libc::EINTR) => continue,
                _ => return Err(err),
            }
        }
        if Instant::now() >= kill_deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if waited > 0 {
            signalled.remove(&(waited as u32));
            continue;
        }
        for child in direct_children(std::process::id())? {
            let signal = if Instant::now() >= term_deadline {
                forced = true;
                libc::SIGKILL
            } else if signalled.insert(child) {
                libc::SIGTERM
            } else {
                continue;
            };
            // SAFETY: child PID is a direct adopted child reserved until reaped.
            if unsafe { libc::kill(child as i32, signal) } != 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::ESRCH) {
                    return Err(err);
                }
            }
        }
        pause_until(if Instant::now() < term_deadline {
            term_deadline
        } else {
            kill_deadline
        });
    }
}

/// Nonblocking bounded pipe drainer that inspects lines incrementally for fixed
/// markers without buffering unbounded logs or stalling verbose child processes.
pub struct BoundedLog {
    reader: PipeReader,
    eof: bool,
    max_total_bytes: usize,
    total_bytes: usize,
    partial_line: Vec<u8>,
    saw_llvmpipe: bool,
    saw_xcb_init: bool,
    #[cfg(feature = "wine-visible")]
    pub xr_warnings: [usize; 3],
}

impl BoundedLog {
    pub fn open(max_total_bytes: usize) -> io::Result<(Self, PipeWriter)> {
        let (reader, writer) = pipe()?;
        // SAFETY: valid newly created read end; O_NONBLOCK affects only this pipe read end.
        if unsafe { libc::fcntl(reader.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((
            Self {
                reader,
                eof: false,
                max_total_bytes,
                total_bytes: 0,
                partial_line: Vec::new(),
                saw_llvmpipe: false,
                saw_xcb_init: false,
                #[cfg(feature = "wine-visible")]
                xr_warnings: [0; 3],
            },
            writer,
        ))
    }

    pub fn drain(&mut self) -> io::Result<()> {
        if self.eof {
            return Ok(());
        }
        let mut buf = [0u8; 8192];
        loop {
            match self.reader.read(&mut buf) {
                Ok(0) => {
                    self.eof = true;
                    if !self.partial_line.is_empty() {
                        let line = std::mem::take(&mut self.partial_line);
                        self.inspect_line(&line);
                    }
                    return Ok(());
                }
                Ok(n) => {
                    self.total_bytes = self.total_bytes.saturating_add(n);
                    if self.total_bytes > self.max_total_bytes {
                        return Err(io::Error::other("child log byte limit exceeded"));
                    }
                    self.feed(&buf[..n]);
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }
    }

    fn feed(&mut self, chunk: &[u8]) {
        for &byte in chunk {
            if byte == b'\n' {
                let line = std::mem::take(&mut self.partial_line);
                self.inspect_line(&line);
            } else if self.partial_line.len() < MAX_LINE_BYTES {
                self.partial_line.push(byte);
            }
        }
    }

    fn inspect_line(&mut self, line: &[u8]) {
        let text = String::from_utf8_lossy(line);
        #[cfg(feature = "wine-visible")]
        {
            let lower = text.to_ascii_lowercase();
            self.xr_warnings[0] += usize::from(lower.contains("missed") && lower.contains("frame"));
            self.xr_warnings[1] += usize::from(
                (lower.contains("dropped") || lower.contains("dropping"))
                    && lower.contains("frame"),
            );
            self.xr_warnings[2] += usize::from(lower.contains("visible but not active"));
        }
        if !self.saw_llvmpipe
            && text.contains("selecting physical device")
            && text.to_ascii_lowercase().contains("llvmpipe")
        {
            self.saw_llvmpipe = true;
        }
        if !self.saw_xcb_init && text.contains("Target backend xcb initialized!") {
            self.saw_xcb_init = true;
        }
    }

    pub fn saw_llvmpipe(&self) -> bool {
        self.saw_llvmpipe
    }

    pub fn saw_xcb_init(&self) -> bool {
        self.saw_xcb_init
    }
}
