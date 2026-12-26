// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

//! PID 1 visible XR orchestration, coordination, reaping, and final shutdown.

use std::{
    io::{self, Write},
    os::unix::process::CommandExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    ptr,
    time::{Duration, Instant},
};

use crate::{
    isolation::{GUEST_GID, GUEST_UID, has_lingering_guest_process, setup_pid1_environment},
    process::{Process, pause_until},
    wire::{
        CONTINUED_INTERVAL, CONTINUED_POLLS, MAX_CLIENT_JSON_BYTES, atomic_write,
        continued_submission, emit_packet, is_valid_display, non_empty_regular,
        read_regular_bounded, read_u64_file,
    },
};

pub struct InitConfig {
    pub gfx_dir: PathBuf,
    pub xr_dir: PathBuf,
    pub proc_root: PathBuf,
    pub baseline_timeout: Duration,
    pub inspect_timeout: Duration,
    pub capture_timeout: Duration,
    pub capture_poll: Duration,
    pub continued_polls: usize,
    pub continued_interval: Duration,
    pub transfer_timeout: Duration,
    pub transfer_poll: Duration,
    pub xr_wait_timeout: Duration,
    pub gamescope_wait_timeout: Duration,
    pub worker_reap_grace: Duration,
    pub check_lingering: bool,
}

impl InitConfig {
    pub fn production() -> Self {
        Self {
            gfx_dir: PathBuf::from("/run/gfx"),
            xr_dir: PathBuf::from("/xr/run/xr"),
            proc_root: PathBuf::from("/proc"),
            baseline_timeout: Duration::from_secs(125),
            inspect_timeout: Duration::from_secs(if cfg!(feature = "wine-visible") {
                430
            } else if cfg!(feature = "fex-visible") {
                85
            } else {
                65
            }),
            capture_timeout: Duration::from_millis(600 * 40),
            capture_poll: Duration::from_millis(40),
            continued_polls: if cfg!(feature = "fex-visible") {
                400
            } else {
                CONTINUED_POLLS
            },
            continued_interval: CONTINUED_INTERVAL,
            transfer_timeout: Duration::from_millis(120 * 40),
            transfer_poll: Duration::from_millis(40),
            xr_wait_timeout: Duration::from_secs(90),
            gamescope_wait_timeout: Duration::from_secs(45),
            worker_reap_grace: Duration::from_secs(12),
            check_lingering: true,
        }
    }
}

pub fn run_pid1() {
    let mut out = io::stdout().lock();
    if let Err(reason) = setup_pid1_environment() {
        let _ = writeln!(out, "FRICO_VISIBLE_ERROR={reason}");
        let _ = writeln!(out, "FRICO_VISIBLE_ERROR=guest_shutdown_failure");
        let _ = out.flush();
        return;
    }

    let cfg = InitConfig::production();
    let _ = orchestrate(
        &cfg,
        &mut out,
        || spawn_unprivileged_gamescope(),
        |display| spawn_chrooted_monado(display),
    );
}

fn spawn_unprivileged_gamescope() -> io::Result<Process> {
    let mut cmd = Command::new("/guest-run");
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null());
    // SAFETY: pre_exec executes only async-signal-safe credential syscalls
    // before execve.
    unsafe {
        cmd.pre_exec(|| drop_privileges());
    }
    Process::spawn_direct(&mut cmd)
}

fn spawn_chrooted_monado(display: &str) -> io::Result<Process> {
    let mut cmd = Command::new("/opt/xr-run");
    cmd.arg(display)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null());
    // SAFETY: pre_exec executes only async-signal-safe chroot/chdir/credential
    // syscalls using static NUL-terminated literals before execve.
    unsafe {
        cmd.pre_exec(|| {
            if libc::chroot(c"/xr".as_ptr()) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::chdir(c"/".as_ptr()) != 0 {
                return Err(io::Error::last_os_error());
            }
            drop_privileges()
        });
    }
    Process::spawn_direct(&mut cmd)
}

fn drop_privileges() -> io::Result<()> {
    let groups: [libc::gid_t; 1] = [GUEST_GID];
    // SAFETY: groups is a valid 1-element slice of GIDs; order is strictly
    // setgroups -> setgid -> setuid while still UID 0.
    unsafe {
        if libc::setgroups(groups.len() as _, groups.as_ptr()) != 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::setgid(GUEST_GID) != 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::setuid(GUEST_UID) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Core visible XR orchestration logic; testable with synthetic worker commands.
pub fn orchestrate<FG, FM>(
    cfg: &InitConfig,
    out: &mut impl Write,
    spawn_gamescope: FG,
    spawn_monado: FM,
) -> bool
where
    FG: FnOnce() -> io::Result<Process>,
    FM: FnOnce(&str) -> io::Result<Process>,
{
    let mut gp: Option<Process> = None;
    let mut xp: Option<Process> = None;

    let result = drive_orchestration(cfg, out, spawn_gamescope, spawn_monado, &mut gp, &mut xp);

    let mut ok = match &result {
        Ok(_) => true,
        Err(reason) => {
            let _ = writeln!(out, "FRICO_VISIBLE_ERROR={reason}");
            let _ = out.flush();
            false
        }
    };

    // Match init.sh finish(): terminate remaining xp then gp with 12s grace.
    for worker in [&mut xp, &mut gp] {
        if let Some(mut proc) = worker.take() {
            match proc.terminate(cfg.worker_reap_grace) {
                Ok((_, true)) => {
                    let _ = writeln!(out, "FRICO_VISIBLE_ERROR=forced_worker_kill");
                    let _ = out.flush();
                    ok = false;
                }
                Ok((_, false)) => {}
                Err(_) => ok = false,
            }
        }
    }

    // Drain any zombies adopted by PID 1 without blocking.
    reap_nonblocking_zombies();

    if ok {
        let client_json = cfg.xr_dir.join("client.json");
        if emit_packet(out, "CLIENT", &client_json, MAX_CLIENT_JSON_BYTES).is_err() {
            ok = false;
        }
    }

    if let (true, Ok(gamescope_status)) = (ok, result) {
        let _ = writeln!(
            out,
            "FRICO_VISIBLE_CLEAN monado 0 gamescope {gamescope_status}"
        );
        let _ = writeln!(out, "FRICO_VISIBLE_SHUTDOWN poweroff");
        let _ = out.flush();
        true
    } else {
        let _ = writeln!(out, "FRICO_VISIBLE_ERROR=guest_shutdown_failure");
        let _ = out.flush();
        false
    }
}

fn drive_orchestration<FG, FM>(
    cfg: &InitConfig,
    out: &mut impl Write,
    spawn_gamescope: FG,
    spawn_monado: FM,
    gp: &mut Option<Process>,
    xp: &mut Option<Process>,
) -> Result<i32, &'static str>
where
    FG: FnOnce() -> io::Result<Process>,
    FM: FnOnce(&str) -> io::Result<Process>,
{
    *gp = Some(spawn_gamescope().map_err(|_| "gamescope_before_baseline")?);

    // 1. Wait up to 125s for baseline-ready.
    let baseline_ready = cfg.gfx_dir.join("baseline-ready");
    let baseline_deadline = Instant::now() + cfg.baseline_timeout;
    loop {
        if gp.as_ref().is_none_or(|p| p.exited().unwrap_or(true)) {
            return Err("gamescope_before_baseline");
        }
        if non_empty_regular(&baseline_ready) {
            break;
        }
        if Instant::now() >= baseline_deadline {
            return Err("baseline_timeout");
        }
        pause_until(baseline_deadline);
    }

    // 2. Validate guest X11 DISPLAY string (`:[0-9]` or `:[0-9][0-9]`).
    let display_raw = read_regular_bounded(&cfg.gfx_dir.join("display"), 16)
        .map_err(|_| "unexpected_guest_display")?;
    let display = std::str::from_utf8(&display_raw)
        .map_err(|_| "unexpected_guest_display")?
        .trim()
        .to_string();
    if !is_valid_display(&display) {
        return Err("unexpected_guest_display");
    }

    // 3. Launch the chrooted Monado worker and wait for each inspection.
    *xp = Some(spawn_monado(&display).map_err(|_| "xr_exited_before_capture")?);
    // An independent second request can only follow transfer of the first image.
    for &suffix in crate::wire::CAPTURE_SUFFIXES {
        let inspect_ready = cfg.xr_dir.join(format!("inspect-ready{suffix}"));
        let inspect_deadline = Instant::now() + cfg.inspect_timeout;
        loop {
            if xp.as_ref().is_none_or(|p| p.exited().unwrap_or(true)) {
                return Err("xr_exited_before_capture");
            }
            if non_empty_regular(&inspect_ready) {
                break;
            }
            if Instant::now() >= inspect_deadline {
                return Err("initial_projection_timeout");
            }
            pause_until(inspect_deadline);
        }

        let front = read_u64_file(&inspect_ready).map_err(|_| "window_evidence")?;
        if xp.as_ref().is_none_or(|p| p.exited().unwrap_or(true)) {
            return Err("xr_exited_before_capture");
        }
        let count_path = cfg.xr_dir.join("count");
        let before = read_u64_file(&count_path).map_err(|_| "window_evidence")?;
        if front < 8 || before < front {
            return Err("window_evidence");
        }

        writeln!(out, "FRICO_VISIBLE_FRONT {front}").map_err(|_| "capture_timeout")?;
        out.flush().map_err(|_| "capture_timeout")?;

        // 4. Request the single visible screenshot and wait up to 24s for capture-complete.
        atomic_write(
            &cfg.gfx_dir.join(format!("capture-request{suffix}")),
            format!("{before}\n").as_bytes(),
        )
        .map_err(|_| "capture_timeout")?;

        let capture_complete = cfg.gfx_dir.join(format!("capture-complete{suffix}"));
        let capture_deadline = Instant::now() + cfg.capture_timeout;
        loop {
            if gp.as_ref().is_none_or(|p| p.exited().unwrap_or(true)) {
                return Err("gamescope_during_capture");
            }
            if xp.as_ref().is_none_or(|p| p.exited().unwrap_or(true)) {
                return Err("xr_exited_during_capture");
            }
            if non_empty_regular(&capture_complete) {
                break;
            }
            if Instant::now() >= capture_deadline {
                return Err("capture_timeout");
            }
            let step = cfg
                .capture_poll
                .min(capture_deadline.saturating_duration_since(Instant::now()));
            if !step.is_zero() {
                std::thread::sleep(step);
            }
        }

        let complete = read_u64_file(&count_path).map_err(|_| "window_evidence")?;
        if complete < before {
            return Err("window_evidence");
        }

        // 5. Require continued submission after capture completed (`> complete` and `>= before + 3`).
        let continued = continued_submission(
            || xp.as_ref().is_some_and(|p| !p.exited().unwrap_or(true)),
            before,
            complete,
            &count_path,
            cfg.continued_polls,
            cfg.continued_interval,
            std::thread::sleep,
        )
        .ok_or("no_post_capture_submission")?;

        // 6. Wait up to 4.8s for Gamescope worker to finish streaming CAPTURE packet.
        let visible_ready = cfg.gfx_dir.join(format!("visible-ready{suffix}"));
        let transfer_deadline = Instant::now() + cfg.transfer_timeout;
        loop {
            if non_empty_regular(&visible_ready) {
                break;
            }
            if Instant::now() >= transfer_deadline {
                return Err("capture_transfer_timeout");
            }
            let step = cfg
                .transfer_poll
                .min(transfer_deadline.saturating_duration_since(Instant::now()));
            if !step.is_zero() {
                std::thread::sleep(step);
            }
        }

        writeln!(
            out,
            "FRICO_VISIBLE_PROGRESS {before} {complete} {continued}"
        )
        .map_err(|_| "capture_transfer_timeout")?;
        out.flush().map_err(|_| "capture_transfer_timeout")?;

        if suffix == "-first" {
            atomic_write(&cfg.xr_dir.join("advance"), b"yes\n").map_err(|_| "capture_timeout")?;
        }
    }
    // 7. Acknowledge capture to stereo client and wait for Monado worker exit.
    atomic_write(&cfg.xr_dir.join("captured"), b"yes\n").map_err(|_| "xr_teardown")?;
    wait_worker_clean(xp, cfg.xr_wait_timeout, "xr_teardown")?;

    // 8. Request Gamescope worker shutdown and wait for clean exit.
    atomic_write(&cfg.gfx_dir.join("stop"), b"yes\n").map_err(|_| "gamescope_teardown")?;
    wait_worker_clean(gp, cfg.gamescope_wait_timeout, "gamescope_teardown")?;

    let status_val =
        read_u64_file(&cfg.gfx_dir.join("exit-status")).map_err(|_| "gamescope_teardown")?;
    let gamescope_status = match status_val {
        0 => 0,
        143 => 143,
        _ => return Err("gamescope_teardown"),
    };

    reap_nonblocking_zombies();
    if cfg.check_lingering && has_lingering_guest_process(&cfg.proc_root).unwrap_or(true) {
        return Err("lingering_guest_process");
    }

    Ok(gamescope_status)
}

fn wait_worker_clean(
    slot: &mut Option<Process>,
    timeout: Duration,
    failure: &'static str,
) -> Result<(), &'static str> {
    let deadline = Instant::now() + timeout;
    loop {
        let Some(proc) = slot.as_ref() else {
            return Err(failure);
        };
        if proc.exited().map_err(|_| failure)? {
            let mut proc = slot.take().ok_or(failure)?;
            let rc = proc.finish().map_err(|_| failure)?;
            return if rc == 0 { Ok(()) } else { Err(failure) };
        }
        if Instant::now() >= deadline {
            return Err(failure);
        }
        pause_until(deadline);
    }
}

fn reap_nonblocking_zombies() {
    if std::process::id() != 1 {
        return;
    }
    loop {
        // SAFETY: only called in PID 1 when no active Process guards need wait state.
        let pid = unsafe { libc::waitpid(-1, ptr::null_mut(), libc::WNOHANG) };
        if pid <= 0 {
            break;
        }
    }
}

pub fn check_path_is_pid1_safe(root: &Path) -> bool {
    let _ = root;
    cfg!(target_arch = "aarch64") && std::process::id() == 1 && unsafe { libc::geteuid() } == 0
}
