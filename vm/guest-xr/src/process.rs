// SPDX-License-Identifier: MIT

use std::{
    io,
    mem::MaybeUninit,
    os::unix::process::{CommandExt, ExitStatusExt},
    process::{Child, Command, ExitStatus},
    ptr,
    sync::atomic::{AtomicI32, Ordering},
    thread,
    time::{Duration, Instant},
};

pub const POLL: Duration = Duration::from_millis(100);
pub const TERM_GRACE: Duration = Duration::from_secs(2);

static SIGNAL: AtomicI32 = AtomicI32::new(0);

extern "C" fn note_signal(signal: libc::c_int) {
    let _ = SIGNAL.compare_exchange(0, signal, Ordering::Relaxed, Ordering::Relaxed);
}

pub fn handle_signals() -> io::Result<()> {
    // SAFETY: The action is fully initialized; the handler only stores to an
    // atomic and returns. No old action is requested.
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
    thread::sleep(POLL.min(deadline.saturating_duration_since(Instant::now())));
}

pub fn exit_code(status: ExitStatus) -> i32 {
    status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0))
}

/// Owns a child process group, leaving its leader unreaped until the last
/// group signal so the kernel cannot recycle the group ID in the meantime.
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

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn exited(&self) -> io::Result<bool> {
        debug_assert!(!self.reaped);
        loop {
            let mut info = MaybeUninit::<libc::siginfo_t>::zeroed();
            // SAFETY: waitid writes into a correctly sized siginfo_t. P_PID
            // selects only our child and WNOWAIT retains its waitable state.
            let result = unsafe {
                libc::waitid(
                    libc::P_PID,
                    self.pid(),
                    info.as_mut_ptr(),
                    libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                )
            };
            if result == 0 {
                // SAFETY: The successful waitid result is initialized (and
                // si_pid remains zero when WNOHANG finds no exited child).
                return Ok(unsafe { info.assume_init().si_pid() } != 0);
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }

    fn signal_group(&self, signal: i32) -> io::Result<()> {
        debug_assert!(!self.reaped);
        // SAFETY: Child IDs are positive Linux PIDs and process_group(0)
        // placed this unreaped child in its own group before exec.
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
        // Even a normally exited leader can have left group members behind.
        self.signal_group(libc::SIGKILL)?;
        let status = self.child.wait()?;
        self.reaped = true;
        Ok(exit_code(status))
    }

    /// TERM first, then KILL at the same grace deadline used by the shell.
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

    pub fn wait_bounded(&mut self, duration: Duration, grace: Duration) -> io::Result<i32> {
        let deadline = Instant::now() + duration;
        loop {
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
            // Stop and reap on output, proof, spawn-of-next-child, and other
            // error paths. The enclosing unit retains its cgroup kill policy.
            let _ = self.finish();
        }
    }
}
