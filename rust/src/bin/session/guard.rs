// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Supervise only the manually started user unit's foreground wrapper.

use std::ffi::OsStr;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::os::unix::process::ExitStatusExt;
use std::process::Stdio;
use std::process::{Child, Command, ExitCode};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustix::process::{Pid, Signal, kill_process};

use super::power::{self, Sample};
use super::{Root, services::Source};

const PERIOD: Duration = Duration::from_secs(5);
// Two bounded 2 s service queries plus one second for the small file reads.
const READ_LIMIT: Duration = Duration::from_secs(5);
// Allow a fault just after a poll, restart (2 s), RPM refresh (10 s)
// and the next full observation. A reply at the deadline is too late.
const LOSS: Duration = Duration::from_secs(25);
const TICK: Duration = Duration::from_millis(200);
const STARTUP: Duration = Duration::from_secs(60);

struct Startup {
    checker: Command,
    notify: Option<std::ffi::OsString>,
    deadline: Instant,
}

fn notify_ready(name: &OsStr) -> std::io::Result<()> {
    let addr = if let Some(bytes) = name.as_bytes().strip_prefix(b"@") {
        SocketAddr::from_abstract_name(bytes)?
    } else if name.as_bytes().starts_with(b"/") {
        SocketAddr::from_pathname(name)?
    } else {
        return Err(std::io::ErrorKind::InvalidInput.into());
    };
    let socket = UnixDatagram::unbound()?;
    socket.set_nonblocking(true)?;
    socket.send_to_addr(b"READY=1", &addr)?;
    Ok(())
}

pub(super) fn in_unit(root: &Root) -> Option<bool> {
    let groups = root.text("/proc/self/cgroup", 4096, false)?;
    // Before any hierarchy is mounted (e.g. a direct initramfs launch)
    // procfs can return an empty membership list. No user unit exists there.
    if groups.is_empty() {
        return Some(false);
    }
    let path = groups.lines().find_map(|line| line.strip_prefix("0::/"))?;
    Some(path.split('/').any(|s| s == "frico-pico4-monado.service"))
}

fn wall() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(f64::NAN, |d| d.as_secs_f64())
}

pub(super) fn launch(root: Root, mut command: Command) -> ExitCode {
    let mut checker = Command::new("/usr/libexec/frico/pico4-xr-identity");
    checker
        .env_clear()
        .envs(command.get_envs().filter_map(|(k, v)| {
            matches!(
                k.to_str(),
                Some("XDG_RUNTIME_DIR" | "XR_RUNTIME_JSON" | "VK_DRIVER_FILES")
            )
            .then_some((k, v?))
        }))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(err) => {
            eprintln!("ERROR: failed to exec {}: {err}", super::WRAPPER);
            return ExitCode::from(126);
        }
    };
    let deadline = Instant::now() + STARTUP;
    checker.env("FRICO_SERVICE_PID", child.id().to_string());
    match supervise(
        &mut child,
        move || {
            let before = wall();
            let sample = power::sample(&root, Source::Installed, wall);
            // A wake can split the battery and fan reads across suspend.
            if matches!(sample, Sample::Protected(_)) && (wall() - before).abs() > 5.0 {
                Sample::Unavailable
            } else {
                sample
            }
        },
        READ_LIMIT,
        Some(Startup {
            checker,
            deadline,
            notify: std::env::var_os("NOTIFY_SOCKET"),
        }),
    ) {
        Ok(code) => ExitCode::from(code),
        Err(reason) => {
            eprintln!("Standalone session stopped: {reason}");
            ExitCode::from(2)
        }
    }
}

struct Health {
    last_good: Instant,
    stamp: Option<f64>,
}

impl Health {
    fn record(&mut self, sample: Sample, started: Instant, now: f64) -> Result<(), &'static str> {
        match sample {
            Sample::Dangerous => return Err("battery empty or above 59 C"),
            // Check again at delivery: a sample can straddle suspend. Only a
            // new daemon publication renews the monotonic protection lease.
            Sample::Protected(stamp) if (now - stamp).abs() <= 5.0 && self.stamp != Some(stamp) => {
                self.stamp = Some(stamp);
                self.last_good = started;
            }
            _ => {}
        }
        Ok(())
    }

    fn expired(&self, now: Instant) -> bool {
        now.duration_since(self.last_good) >= LOSS
    }
}

fn supervise(
    child: &mut Child,
    sample: impl Fn() -> Sample + Send + 'static,
    limit: Duration,
    startup: Option<Startup>,
) -> Result<u8, &'static str> {
    let mut checker = None;
    let result = watch(child, sample, limit, startup, &mut checker);
    if result.is_err() && !stop(child, checker.as_mut()) {
        return Err("could not confirm child cleanup");
    }
    result
}

fn watch(
    child: &mut Child,
    sample: impl Fn() -> Sample + Send + 'static,
    limit: Duration,
    mut startup: Option<Startup>,
    checker: &mut Option<Child>,
) -> Result<u8, &'static str> {
    // A sysfs read can block in the kernel. Never join a stuck reader or
    // replace it with another. The installed process exits after cleanup.
    let (request, requests) = mpsc::sync_channel(1);
    let (reply, replies) = mpsc::sync_channel(0);
    thread::Builder::new()
        .spawn(move || {
            while requests.recv().is_ok() {
                if reply.send(sample()).is_err() {
                    break;
                }
            }
        })
        .map_err(|_| "cannot start protection reader")?;
    let mut next = Instant::now();
    let mut health = Health {
        last_good: next,
        stamp: None,
    };
    let mut pending = false;
    loop {
        if let Some(status) = child.try_wait().map_err(|_| "cannot observe child")? {
            if startup.is_some() {
                return Err("Monado exited before readiness");
            }
            return Ok(status
                .code()
                .unwrap_or_else(|| 128 + status.signal().unwrap_or(0))
                as u8);
        }
        let now = Instant::now();
        if health.expired(now) {
            return Err("cooling or battery protection unavailable");
        }
        if !pending && now >= next {
            next = now;
            request
                .try_send(())
                .map_err(|_| "protection reader unavailable")?;
            pending = true;
        }
        let mut deadline = if pending { next + limit } else { next }.min(health.last_good + LOSS);
        if let Some(start) = &mut startup {
            if now >= start.deadline {
                return Err("Monado identity timed out");
            }
            deadline = deadline.min(start.deadline);
            // Start protection first. Never wait synchronously for IPC or OpenXR.
            if checker.is_none() {
                *checker = Some(
                    start
                        .checker
                        .spawn()
                        .map_err(|_| "cannot launch identity client")?,
                );
            }
            if let Some(status) = checker
                .as_mut()
                .unwrap()
                .try_wait()
                .map_err(|_| "cannot observe identity client")?
            {
                if !status.success() {
                    return Err("PICO 4 identity unavailable or rejected");
                }
                if health.stamp.is_some() && !pending {
                    if child
                        .try_wait()
                        .map_err(|_| "cannot observe child")?
                        .is_some()
                    {
                        return Err("Monado exited before readiness");
                    }
                    if Instant::now() >= start.deadline {
                        return Err("Monado identity timed out");
                    }
                    notify_ready(start.notify.as_deref().ok_or("missing readiness socket")?)
                        .map_err(|_| "cannot notify readiness")?;
                    startup = None;
                    *checker = None;
                }
            }
        }
        match replies.recv_timeout(TICK.min(deadline.saturating_duration_since(now))) {
            Err(RecvTimeoutError::Disconnected) => return Err("protection reader exited"),
            _ if health.expired(Instant::now()) => {
                return Err("cooling or battery protection unavailable");
            }
            _ if pending && next.elapsed() >= limit => return Err("protection read timed out"),
            Ok(sample) => {
                health.record(sample, next, wall())?;
                pending = false;
                next += PERIOD;
            }
            Err(RecvTimeoutError::Timeout) => {}
        }
    }
}

fn stop(child: &mut Child, checker: Option<&mut Child>) -> bool {
    // Only this thread waits on the child. Its PID cannot be recycled until
    // reaped. Leave margin inside the user unit's 10 s stop timeout.
    let start = Instant::now();
    let mut children = [Some(child), checker];
    let mut sent = false;
    let mut killed = false;
    while start.elapsed() < Duration::from_secs(8) {
        let escalate = !killed && start.elapsed() >= Duration::from_secs(3);
        for slot in &mut children {
            let Some(child) = slot else { continue };
            match child.try_wait() {
                Ok(Some(_)) => *slot = None,
                Ok(None) if !sent => {
                    let _ = kill_process(Pid::from_child(child), Signal::TERM);
                }
                Ok(None) if escalate => {
                    let _ = child.kill();
                }
                _ => {}
            }
        }
        if children.iter().all(Option::is_none) {
            return true;
        }
        sent = true;
        killed |= escalate;
        thread::sleep(TICK.min(Duration::from_secs(8).saturating_sub(start.elapsed())));
    }
    children
        .into_iter()
        .flatten()
        .all(|c| matches!(c.try_wait(), Ok(Some(_))))
}

#[cfg(test)]
mod tests;
