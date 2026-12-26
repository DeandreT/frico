// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

//! Unprivileged Gamescope compositor supervisor and PNG screenshot transfer.

use std::{
    fs,
    io::{self, Write},
    os::unix::fs::FileTypeExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use crate::{
    checksum::verify_manifest,
    isolation::{
        GUEST_GID, GUEST_UID, check_udmabuf_rw, process_maps_contain_all, verify_process_identity,
        verify_unprivileged_self,
    },
    process::{
        BoundedLog, Process, TERM_GRACE, check_interrupted, enable_subreaper, handle_signals,
        pause_until, reap_adopted,
    },
    wire::{
        GAMESCOPE_REAP_GRACE, MAX_PNG_BYTES, atomic_write, emit_packet, is_complete_png,
        non_empty_regular, reap_gamescope,
    },
};

const BASE: &str = "/run/gfx";
const GAMESCOPE: &str = "/usr/bin/gamescope";
const GAMESCOPECTL: &str = "/usr/bin/gamescopectl";
const LVP_ICD: &str = "/usr/share/vulkan/icd.d/lvp_icd.json";
const LVP_SO: &str = "/usr/lib/libvulkan_lvp.so";
const MAX_GAMESCOPE_LOG_BYTES: usize = 4 * 1024 * 1024;

pub struct GamescopeConfig {
    pub base: PathBuf,
    pub socket: PathBuf,
    pub ready_timeout: Duration,
    pub settle: Duration,
    pub capture_cmd_timeout: Duration,
    pub png_polls: usize,
    pub png_poll_interval: Duration,
    pub request_timeout: Duration,
    pub stop_timeout: Duration,
    pub reap_grace: Duration,
    pub verify_stock_renderer: bool,
}

fn gamescope_env() -> [(&'static str, &'static str); 9] {
    [
        ("PATH", "/usr/bin:/bin"),
        ("HOME", "/run/gfx/home"),
        ("XDG_RUNTIME_DIR", "/run/gfx/runtime"),
        ("XDG_CACHE_HOME", "/run/gfx/home/.cache"),
        ("LC_ALL", "C"),
        ("VK_DRIVER_FILES", LVP_ICD),
        ("VK_ICD_FILENAMES", LVP_ICD),
        ("LP_NUM_THREADS", "2"),
        ("GAMESCOPE_WAYLAND_DISPLAY", "gamescope-0"),
    ]
}

pub fn run() -> io::Result<()> {
    handle_signals()?;
    enable_subreaper()?;
    if !verify_unprivileged_self(GUEST_UID, GUEST_GID) {
        return Err(io::Error::other("wrong gamescope worker identity"));
    }
    if !check_udmabuf_rw() {
        return Err(io::Error::other("udmabuf not read-write"));
    }
    verify_manifest(Path::new("/check.sha256"))?;

    let mut out = io::stdout().lock();
    writeln!(out, "FRICO_VISIBLE_IDENTITY 12345 992 0 0660")?;
    out.flush()?;

    let cfg = GamescopeConfig {
        base: PathBuf::from(BASE),
        socket: PathBuf::from(BASE).join("runtime/gamescope-0"),
        ready_timeout: Duration::from_secs(115),
        settle: Duration::from_secs(3),
        capture_cmd_timeout: Duration::from_secs(12),
        png_polls: 14,
        png_poll_interval: Duration::from_millis(400),
        request_timeout: Duration::from_secs(if cfg!(feature = "wine-visible") {
            440
        } else {
            90
        }),
        stop_timeout: Duration::from_secs(if cfg!(feature = "fex-visible") {
            60
        } else {
            30
        }),
        reap_grace: GAMESCOPE_REAP_GRACE,
        verify_stock_renderer: true,
    };

    let mut game_cmd = Command::new(GAMESCOPE);
    game_cmd
        .env_clear()
        .envs(gamescope_env())
        .args([
            "--backend",
            "headless",
            "-W",
            "640",
            "-H",
            "240",
            "-w",
            "640",
            "-h",
            "240",
            "-r",
            "30",
            "--",
            "/guest-run",
            "display",
        ])
        .stdin(Stdio::null());

    #[cfg(feature = "fex-visible")]
    game_cmd.env("WLR_XWAYLAND", "/guest-run");
    run_session(&cfg, &mut game_cmd, &mut out, |image| {
        let mut cmd = Command::new(GAMESCOPECTL);
        cmd.env_clear()
            .envs(gamescope_env())
            .arg("screenshot")
            .arg(image)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        cmd
    })
}

pub fn run_session<F>(
    cfg: &GamescopeConfig,
    game_cmd: &mut Command,
    out: &mut impl Write,
    mut build_capture_cmd: F,
) -> io::Result<()>
where
    F: FnMut(&Path) -> Command,
{
    let (mut log, writer) = BoundedLog::open(MAX_GAMESCOPE_LOG_BYTES)?;
    let stderr_writer = writer.try_clone()?;
    game_cmd.stdout(writer).stderr(stderr_writer);
    let mut game = Process::spawn(game_cmd)?;
    // Close our parent copy of the pipe write ends by dropping the command's stdio handles.
    game_cmd.stdout(Stdio::null()).stderr(Stdio::null());

    let outcome = drive_session(cfg, &mut game, &mut log, out, &mut build_capture_cmd);
    let cleanup = finish_gamescope(&cfg.base, &mut game, cfg.reap_grace, out);
    outcome.and(cleanup)
}

fn drive_session<F>(
    cfg: &GamescopeConfig,
    game: &mut Process,
    log: &mut BoundedLog,
    out: &mut impl Write,
    build_capture_cmd: &mut F,
) -> io::Result<()>
where
    F: FnMut(&Path) -> Command,
{
    // Wait for the neutral client PID file, Gamescope socket, and Lavapipe selection.
    let ready_deadline = Instant::now() + cfg.ready_timeout;
    let neutral_pid = cfg.base.join("neutral-pid");
    loop {
        check_alive(game, log)?;
        if non_empty_regular(&neutral_pid)
            && fs::symlink_metadata(&cfg.socket).is_ok_and(|m| m.file_type().is_socket())
            && log.saw_llvmpipe()
        {
            break;
        }
        if Instant::now() >= ready_deadline {
            return Err(io::Error::other("gamescope never became ready"));
        }
        pause_until(ready_deadline);
    }

    check_alive(game, log)?;
    if cfg.verify_stock_renderer {
        if !verify_process_identity(game.pid(), GUEST_UID, GUEST_GID, Path::new(GAMESCOPE))
            || !process_maps_contain_all(game.pid(), &[LVP_SO])
        {
            return Err(io::Error::other("gamescope renderer or identity invalid"));
        }
    }
    if !log.saw_llvmpipe() {
        return Err(io::Error::other("gamescope did not select llvmpipe"));
    }

    // Settle before baseline capture.
    let settle_deadline = Instant::now() + cfg.settle;
    while Instant::now() < settle_deadline {
        check_alive(game, log)?;
        pause_until(settle_deadline);
    }

    capture_frame(
        cfg,
        game,
        log,
        out,
        build_capture_cmd,
        "baseline",
        "BASELINE",
    )?;
    atomic_write(&cfg.base.join("baseline-taken"), b"yes\n")?;

    for &suffix in crate::wire::CAPTURE_SUFFIXES {
        let req_path = cfg.base.join(format!("capture-request{suffix}"));
        let req_deadline = Instant::now() + cfg.request_timeout;
        loop {
            check_alive(game, log)?;
            if non_empty_regular(&req_path) {
                break;
            }
            if Instant::now() >= req_deadline {
                return Err(io::Error::other("capture request timeout"));
            }
            pause_until(req_deadline);
        }

        #[cfg(feature = "fex-visible")]
        if cfg.verify_stock_renderer {
            let xwayland = fs::read_dir("/proc")?
                .flatten()
                .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
                .any(|pid| {
                    verify_process_identity(
                        pid,
                        GUEST_UID,
                        GUEST_GID,
                        Path::new("/usr/bin/Xwayland"),
                    )
                });
            if !xwayland
                || !verify_process_identity(game.pid(), GUEST_UID, GUEST_GID, Path::new(GAMESCOPE))
                || !process_maps_contain_all(
                    game.pid(),
                    &[
                        LVP_SO,
                        "/usr/lib/libLLVM.so.23.1",
                        "/usr/lib/libvulkan.so.1.4.370",
                    ],
                )
            {
                return Err(io::Error::other("outer graphics identity"));
            }
        }
        capture_frame(
            cfg,
            game,
            log,
            out,
            build_capture_cmd,
            &format!("visible{suffix}"),
            "CAPTURE",
        )?;
        atomic_write(&cfg.base.join(format!("visible-ready{suffix}")), b"yes\n")?;
    }
    // Wait for PID 1 to request Gamescope teardown.
    let stop_path = cfg.base.join("stop");
    let stop_deadline = Instant::now() + cfg.stop_timeout;
    loop {
        if fs::symlink_metadata(&stop_path).is_ok_and(|m| m.is_file()) {
            break;
        }
        check_alive(game, log)?;
        if Instant::now() >= stop_deadline {
            return Err(io::Error::other("stop signal timeout"));
        }
        pause_until(stop_deadline);
    }
    Ok(())
}

fn capture_frame<F>(
    cfg: &GamescopeConfig,
    game: &mut Process,
    log: &mut BoundedLog,
    out: &mut impl Write,
    build_capture_cmd: &mut F,
    kind: &str,
    tag: &str,
) -> io::Result<()>
where
    F: FnMut(&Path) -> Command,
{
    let image = cfg.base.join(format!("{kind}.png"));
    let mut cmd = build_capture_cmd(&image);
    let mut ctl = Process::spawn(&mut cmd)?;
    let rc = ctl.wait_bounded_with(cfg.capture_cmd_timeout, TERM_GRACE, || {
        check_alive(game, log)
    })?;
    if rc != 0 {
        return Err(io::Error::other("gamescopectl screenshot failed"));
    }

    let mut ready = false;
    for attempt in 0..=cfg.png_polls {
        check_alive(game, log)?;
        if is_complete_png(&image, MAX_PNG_BYTES) {
            ready = true;
            break;
        }
        if attempt == cfg.png_polls {
            break;
        }
        let step_deadline = Instant::now() + cfg.png_poll_interval;
        while Instant::now() < step_deadline {
            check_alive(game, log)?;
            pause_until(step_deadline);
        }
    }
    if !ready {
        return Err(io::Error::other("screenshot incomplete or oversize"));
    }
    if let Some(suffix) = kind.strip_prefix("visible") {
        // Publish capture-complete BEFORE serial transfer so PID 1 samples the
        // live post-image submission count while the PNG streams over serial.
        atomic_write(
            &cfg.base.join(format!("capture-complete{suffix}")),
            b"yes\n",
        )?;
    }
    emit_packet(out, tag, &image, MAX_PNG_BYTES)
}

fn check_alive(game: &Process, log: &mut BoundedLog) -> io::Result<()> {
    check_interrupted()?;
    log.drain()?;
    if game.exited()? {
        return Err(io::Error::other("gamescope exited unexpectedly"));
    }
    Ok(())
}

fn finish_gamescope(
    base: &Path,
    game: &mut Process,
    grace: Duration,
    out: &mut impl Write,
) -> io::Result<()> {
    let reaped = reap_gamescope(game, grace, out)?;
    let adopted_forced = reap_adopted(Duration::from_secs(3)).unwrap_or(true);
    if !reaped.accepted || adopted_forced {
        if adopted_forced && !reaped.forced_kill {
            let _ = writeln!(out, "FRICO_VISIBLE_ERROR=gamescope_forced_kill");
        }
        let _ = writeln!(out, "FRICO_VISIBLE_ERROR=gamescope_exit");
        let _ = out.flush();
        return Err(io::Error::other("gamescope teardown failed"));
    }
    atomic_write(
        &base.join("exit-status"),
        format!("{}\n", reaped.status).as_bytes(),
    )?;
    Ok(())
}
