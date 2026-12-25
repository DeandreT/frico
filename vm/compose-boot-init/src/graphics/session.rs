// SPDX-License-Identifier: MIT

use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    os::unix::{
        fs::{FileTypeExt, MetadataExt},
        process::CommandExt,
    },
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

#[allow(dead_code)]
#[path = "../../../guest-xr/src/process.rs"]
mod process;
use process::{Process, TERM_GRACE, check_interrupted, handle_signals, pause_until};

use super::{CGROUP, Coexist, FRAME_LIMIT, OUTPUT, POLICY, PREFIX, SESSION, UNIT};
use crate::{
    Check, SYSTEMCTL, bounded_read, digest,
    services::{parse::parse_proc_status_uid_gid, run_bounded},
    user_services::parse::caps_unprivileged,
};

const READY: &str = "FRICO_GRAPHICS_CLIENT_READY ";
const REPAINTED: &str = "FRICO_GRAPHICS_CLIENT_REPAINTED";
const PNG_HEAD: &[u8] = b"\x89PNG\r\n\x1a\n";
const PNG_TAIL: &[u8] = b"\0\0\0\0IEND\xaeB`\x82";
const LOG_LIMIT: u64 = 256 * 1024;
const START_TIME: Duration = Duration::from_secs(85);
const TOOL_TIME: Duration = Duration::from_secs(12);
const XR_POST_REPAINT_WAIT: Duration = Duration::from_secs(90);
pub(crate) const XR_AUDIO_POST_REPAINT_WAIT: Duration = Duration::from_secs(195);
const USER_RUNTIME: &str = "/run/user/1000";
const CLIENT: &str = "/run/frico-gfx/bin/client";

fn path(name: &str) -> String {
    format!("{OUTPUT}/{name}")
}

fn official_process(pid: u32) -> Check {
    const FAIL: &str = "graphics_identity";
    let status = bounded_read(&format!("/proc/{pid}/status"), 8192).map_err(|_| FAIL)?;
    let cgroup = bounded_read(&format!("/proc/{pid}/cgroup"), 4096).map_err(|_| FAIL)?;
    if parse_proc_status_uid_gid(&status) != Some((1000, 1000))
        || !caps_unprivileged(&status, false)
        || !status
            .split(|&b| b == b'\n')
            .any(|line| line == b"NoNewPrivs:\t1")
        || cgroup != format!("0::{CGROUP}\n").as_bytes()
    {
        return Err(FAIL);
    }
    Ok(())
}

fn pids() -> Check<Vec<u32>> {
    const FAIL: &str = "graphics_identity";
    let data = match bounded_read(&format!("/sys/fs/cgroup{CGROUP}/cgroup.procs"), 512) {
        Ok(data) => data,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err(FAIL),
    };
    std::str::from_utf8(&data)
        .map_err(|_| FAIL)?
        .lines()
        .map(|value| value.parse().ok().filter(|&pid| pid > 1).ok_or(FAIL))
        .collect()
}

fn mapped(pid: u32, binary: &str, renderer: bool) -> Check<bool> {
    let Ok(raw) = bounded_read(&format!("/proc/{pid}/maps"), 1024 * 1024) else {
        return Ok(false);
    };
    let maps = |path: &str| {
        raw.split(|&b| b == b'\n').any(|line| {
            line.strip_suffix(path.as_bytes())
                .is_some_and(|head| head.ends_with(b" "))
                && line
                    .split(|&b| b == b' ')
                    .nth(1)
                    .is_some_and(|mode| mode == b"r-xp")
        })
    };
    if !maps(binary) {
        return Ok(false);
    }
    const FAIL: &str = "graphics_private_loader";
    let exe = fs::metadata(format!("/proc/{pid}/exe")).map_err(|_| FAIL)?;
    let loader = fs::metadata("/run/frico-gfx/usr/lib/ld-linux-aarch64.so.1").map_err(|_| FAIL)?;
    if (exe.dev(), exe.ino()) != (loader.dev(), loader.ino())
        || !maps("/run/frico-gfx/usr/lib/libc.so.6")
    {
        return Err(FAIL);
    }
    if renderer && !maps("/run/frico-gfx/usr/lib/libvulkan_lvp.so") {
        return Err("graphics_renderer");
    }
    Ok(true)
}

fn verify_stack(compositor: Option<u32>) -> Check {
    const FAIL: &str = "graphics_identity";
    let mut compositor_count = 0;
    let mut server_count = 0;
    let mut client_count = 0;
    for pid in pids()? {
        if compositor.is_none_or(|expected| expected == pid)
            && mapped(pid, "/run/frico-gfx/usr/bin/gamescope", true)?
        {
            official_process(pid)?;
            compositor_count += 1;
        } else if mapped(pid, "/run/frico-gfx/usr/bin/Xwayland", false)? {
            official_process(pid)?;
            server_count += 1;
        } else if fs::read_link(format!("/proc/{pid}/exe")).is_ok_and(|p| p == Path::new(CLIENT)) {
            official_process(pid)?;
            client_count += 1;
        }
    }
    (compositor_count == 1 && server_count == 1 && client_count == 1)
        .then_some(())
        .ok_or(FAIL)
}

fn tool(name: &str) -> Command {
    let mut command = Command::new(format!("{PREFIX}/bin/{name}"));
    command
        .env_clear()
        .env("LANG", "C")
        .env("HOME", "/run/frico-user")
        .env("XDG_RUNTIME_DIR", USER_RUNTIME)
        .env("GAMESCOPE_WAYLAND_DISPLAY", "gamescope-0")
        .stdin(Stdio::null());
    command
}

fn graphics_log() -> Check<String> {
    let data = bounded_read(&path("gamescope.log"), LOG_LIMIT).map_err(|_| "graphics_log")?;
    Ok(String::from_utf8_lossy(&data).into_owned())
}

fn wait_for<T>(
    game: &Process,
    duration: Duration,
    fail: &'static str,
    mut test: impl FnMut() -> Check<Option<T>>,
) -> Check<T> {
    let deadline = Instant::now() + duration;
    loop {
        check_interrupted().map_err(|_| fail)?;
        if game.exited().map_err(|_| fail)? || Instant::now() >= deadline {
            return Err(fail);
        }
        if let Some(value) = test()? {
            return Ok(value);
        }
        pause_until(deadline);
    }
}

fn command_ok(command: &mut Command, fail: &'static str) -> Check {
    let mut child = Process::spawn(command).map_err(|_| fail)?;
    (child
        .wait_bounded(TOOL_TIME, TERM_GRACE)
        .map_err(|_| fail)?
        == 0)
        .then_some(())
        .ok_or(fail)
}

fn capture(game: &Process, filename: &str) -> Check {
    const FAIL: &str = "graphics_capture";
    let destination = path(filename);
    if !fs::symlink_metadata(&destination).is_err_and(|e| e.kind() == io::ErrorKind::NotFound) {
        return Err(FAIL);
    }
    command_ok(
        tool("gamescopectl").args(["screenshot", &destination]),
        FAIL,
    )?;
    wait_for(game, TOOL_TIME, FAIL, || {
        match bounded_read(&destination, FRAME_LIMIT) {
            Ok(bytes) if bytes.starts_with(PNG_HEAD) && bytes.ends_with(PNG_TAIL) => Ok(Some(())),
            Ok(_) => Ok(None),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(FAIL),
        }
    })
}

fn run_worker(coexist: Coexist) -> Check {
    handle_signals().map_err(|_| "graphics_worker")?;
    official_process(std::process::id())?;
    OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/udmabuf")
        .map_err(|_| "graphics_runtime")?;
    let log = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path("gamescope.log"))
        .map_err(|_| "graphics_log")?;
    let log_err = log.try_clone().map_err(|_| "graphics_log")?;
    let mut gamescope = tool("gamescope");
    if coexist == Coexist::XrAudio {
        // Keep Gamescope's optional capture client away from the PAM session's
        // socket. Only the audio probe should activate the stock PipeWire service.
        gamescope.env("PIPEWIRE_RUNTIME_DIR", PREFIX);
    }
    let mut game = Process::spawn(
        gamescope
            .args([
                "--backend",
                "headless",
                "-W",
                "320",
                "-H",
                "240",
                "-w",
                "320",
                "-h",
                "240",
                "-r",
                "30",
                "--hide-cursor-delay",
                "100",
                "--",
                CLIENT,
            ])
            .stdout(log)
            .stderr(log_err),
    )
    .map_err(|_| "graphics_launch")?;
    let flow = (|| {
        let (display, window) = wait_for(&game, START_TIME, "graphics_ready", || {
            let log = graphics_log()?;
            let Some(ready) = log.lines().find_map(|line| line.strip_prefix(READY)) else {
                return Ok(None);
            };
            let (display, window) = ready.split_once(' ').ok_or("graphics_ready")?;
            let digits = display.strip_prefix(':').ok_or("graphics_ready")?;
            if digits.is_empty()
                || digits.len() > 2
                || !digits.bytes().all(|ch| ch.is_ascii_digit())
                || window.parse::<u32>().ok().is_none_or(|id| id <= 1)
                || !log.contains("selecting physical device 'llvmpipe (")
                || !fs::symlink_metadata(format!("{USER_RUNTIME}/gamescope-0"))
                    .is_ok_and(|m| m.file_type().is_socket())
            {
                return Err("graphics_ready");
            }
            verify_stack(Some(game.pid()))?;
            Ok(Some((display.to_owned(), window.to_owned())))
        })?;
        capture(&game, "before.png")?;
        let mut key = Command::new(CLIENT);
        key.env_clear()
            .env("DISPLAY", display)
            .args(["key", &window]);
        command_ok(&mut key, "graphics_input_event")?;
        wait_for(&game, TOOL_TIME, "graphics_repaint", || {
            let log = graphics_log()?;
            let count = log.lines().filter(|line| *line == REPAINTED).count();
            match count {
                0 => Ok(None),
                1 => Ok(Some(())),
                _ => Err("graphics_repaint"),
            }
        })?;
        // XSync in the client ordered the X requests. Wait one bounded
        // compositor interval before asking for the single second image.
        thread::sleep(Duration::from_millis(500));
        capture(&game, "after.png")?;
        verify_stack(Some(game.pid()))?;
        fs::write(path("ready"), b"frames\n").map_err(|_| "graphics_worker")?;
        let post_wait = match coexist {
            Coexist::None => TOOL_TIME,
            Coexist::Xr => XR_POST_REPAINT_WAIT,
            Coexist::XrAudio => XR_AUDIO_POST_REPAINT_WAIT,
        };
        let keep_socket = coexist != Coexist::None;
        wait_for(&game, post_wait, "graphics_worker", || {
            if keep_socket
                && !fs::symlink_metadata(format!("{USER_RUNTIME}/gamescope-0"))
                    .is_ok_and(|m| m.file_type().is_socket())
            {
                return Err("graphics_ready");
            }
            let stop = fs::symlink_metadata(path("stop")).is_ok();
            Ok(stop.then_some(()))
        })
    })();
    let stopped = game
        .terminate(Duration::from_secs(6))
        .map_err(|_| "graphics_teardown");
    flow?;
    if !matches!(stopped?, (0 | 143, false)) {
        return Err("graphics_teardown");
    }
    let deadline = Instant::now() + TERM_GRACE;
    while pids()?.as_slice() != [std::process::id()] {
        if Instant::now() >= deadline {
            return Err("graphics_teardown");
        }
        pause_until(deadline);
    }
    fs::write(path("done"), b"stopped\n").map_err(|_| "graphics_worker")?;
    Ok(())
}

pub fn worker(coexist: Coexist) -> Check {
    let result = run_worker(coexist);
    if let Err(reason) = result {
        let _ = fs::write(path("failed"), reason);
    }
    result
}

fn systemctl(action: &str) -> Check {
    const FAIL: &str = "graphics_user_unit";
    let mut command = Command::new(SYSTEMCTL);
    command
        .uid(1000)
        .gid(1000)
        .env_clear()
        .env("XDG_RUNTIME_DIR", USER_RUNTIME)
        .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus")
        .args(["--user", action, UNIT]);
    let out = run_bounded(command, 4096, 4096, Instant::now() + TOOL_TIME, FAIL)?;
    (out.code == 0).then_some(()).ok_or(FAIL)
}

fn wait_marker(name: &str, expected: &[u8], duration: Duration) -> Check {
    let deadline = Instant::now() + duration;
    loop {
        if let Ok(raw) = bounded_read(&path("failed"), 64) {
            return match raw.as_slice() {
                b"graphics_launch" => Err("graphics_launch"),
                b"graphics_ready" => Err("graphics_ready"),
                b"graphics_input_event" => Err("graphics_input_event"),
                b"graphics_capture" => Err("graphics_capture"),
                b"graphics_repaint" => Err("graphics_repaint"),
                b"graphics_teardown" => Err("graphics_teardown"),
                b"graphics_identity" => Err("graphics_identity"),
                b"graphics_private_loader" => Err("graphics_private_loader"),
                b"graphics_renderer" => Err("graphics_renderer"),
                _ => Err("graphics_worker"),
            };
        }
        if bounded_read(&path(name), 16).is_ok_and(|content| content == expected) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err("graphics_timeout");
        }
        pause_until(deadline);
    }
}

fn verify_graphics_live(expected_worker: u32) -> Check {
    let workers: Vec<_> = pids()?
        .into_iter()
        .filter(|pid| {
            fs::read_link(format!("/proc/{pid}/exe")).is_ok_and(|p| p == Path::new(SESSION))
        })
        .collect();
    if workers.as_slice() != [expected_worker] {
        return Err("graphics_identity");
    }
    official_process(expected_worker)?;
    verify_stack(None)?;
    if !fs::symlink_metadata(format!("{USER_RUNTIME}/gamescope-0"))
        .is_ok_and(|m| m.file_type().is_socket())
    {
        return Err("graphics_ready");
    }
    Ok(())
}

enum NestedOutcome {
    None,
    Xr(Vec<u8>),
    XrAudio(Box<crate::xr::CombinedXrAudioOutcome>),
}

pub fn run(
    nonce: &str,
    context: &str,
    manifest: &str,
    xr_manifest: Option<&str>,
    audio: Option<(&str, bool)>,
) -> Check {
    if let Some((audio_client_sha, audio_negative)) = audio {
        if xr_manifest.is_none() {
            return Err("av_input");
        }
        crate::audio::verify_static_and_pre_activation(
            audio_client_sha,
            audio_negative,
            "audio_pre_activation_before_gamescope",
        )?;
    }
    systemctl("start")?;
    let flow = (|| {
        wait_marker("ready", b"frames\n", Duration::from_secs(125))?;
        let workers: Vec<_> = pids()?
            .into_iter()
            .filter(|pid| {
                fs::read_link(format!("/proc/{pid}/exe")).is_ok_and(|p| p == Path::new(SESSION))
            })
            .collect();
        let [pid] = workers.as_slice() else {
            return Err("graphics_identity");
        };
        let worker_pid = *pid;
        verify_graphics_live(worker_pid)?;
        let before =
            bounded_read(&path("before.png"), FRAME_LIMIT).map_err(|_| "graphics_capture")?;
        let after =
            bounded_read(&path("after.png"), FRAME_LIMIT).map_err(|_| "graphics_capture")?;
        let nested = match (xr_manifest, audio) {
            (Some(_), Some((audio_client_sha, audio_negative))) => {
                crate::audio::verify_pre_activation(
                    audio_negative,
                    "audio_pre_activation_after_gamescope",
                )?;
                NestedOutcome::XrAudio(Box::new(crate::xr::run_with_audio(
                    audio_client_sha,
                    audio_negative,
                    || verify_graphics_live(worker_pid),
                )?))
            }
            (Some(_), None) => {
                NestedOutcome::Xr(crate::xr::run(|| verify_graphics_live(worker_pid))?)
            }
            (None, None) => NestedOutcome::None,
            (None, Some(_)) => return Err("av_input"),
        };
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path("stop"))
            .map_err(|_| "graphics_teardown")?;
        wait_marker("done", b"stopped\n", TOOL_TIME)?;
        Ok((before, after, nested))
    })();
    let stopped = systemctl("stop");
    let (before, after, nested) = flow?;
    stopped?;
    if !pids()?.is_empty() {
        return Err("graphics_teardown");
    }
    for name in [
        "gamescope.log",
        "before.png",
        "after.png",
        "ready",
        "stop",
        "done",
    ] {
        fs::remove_file(path(name)).map_err(|_| "graphics_teardown")?;
    }
    fs::remove_dir(OUTPUT).map_err(|_| "graphics_teardown")?;
    if audio.is_some() {
        crate::audio::verify_no_leftover_workers_and_zero_failed_units(SESSION)?;
    } else if xr_manifest.is_some() {
        crate::xr::verify_no_failed_user_units()?;
    }
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "FRICO_USER_GRAPHICS {nonce} {POLICY} {context} {manifest}"
    )
    .map_err(|_| "graphics_console")?;
    emit(&mut out, &before)
        .and_then(|()| emit(&mut out, &after))
        .map_err(|_| "graphics_console")?;
    match (xr_manifest, audio, nested) {
        (Some(xr_pin), None, NestedOutcome::Xr(report)) => {
            crate::xr::emit_packet(&mut out, nonce, context, xr_pin, &report)?;
        }
        (
            Some(xr_pin),
            Some((audio_client_sha, audio_negative)),
            NestedOutcome::XrAudio(outcome),
        ) => {
            crate::xr::emit_packet(&mut out, nonce, context, xr_pin, &outcome.xr_report)?;
            crate::audio::emit_packet(
                &mut out,
                nonce,
                context,
                audio_client_sha,
                audio_negative,
                &outcome.audio_graph,
                outcome.audio_receipts.as_ref(),
            )?;
            crate::av::emit_av_line(
                &mut out,
                nonce,
                context,
                manifest,
                xr_pin,
                audio_client_sha,
                audio_negative,
            )?;
        }
        (None, None, NestedOutcome::None) => {}
        _ => return Err("av_input"),
    }
    Ok(())
}

// Console uses hex and the independently checked digest of the exact bytes.
// Two fixed 64 KiB frames are further constrained by the existing host cap.
fn emit(out: &mut impl Write, frame: &[u8]) -> io::Result<()> {
    writeln!(
        out,
        "FRICO_USER_GRAPHICS_FRAME {} {}",
        frame.len(),
        digest(frame)
    )?;
    let mut line = [0; 129];
    const HEX: &[u8] = b"0123456789abcdef";
    for row in frame.chunks(64) {
        for (pair, value) in line.as_chunks_mut::<2>().0.iter_mut().zip(row) {
            *pair = [HEX[usize::from(value >> 4)], HEX[usize::from(value & 15)]];
        }
        line[row.len() * 2] = b'\n';
        out.write_all(&line[..=row.len() * 2])?;
    }
    writeln!(out, "FRICO_USER_GRAPHICS_END")
}
