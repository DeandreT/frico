// SPDX-License-Identifier: MIT

mod evidence;
mod ownership;
// Reuse the pinned Xwayland SHM lifetime adapter only for the changing
// D3D11 fixture. Supply its two checks from this supervisor's environment.
#[cfg(feature = "wine-d3d11")]
#[path = "../../guest-xr-visible/src/renew.rs"]
mod renew;
#[cfg(feature = "wine-d3d11")]
mod isolation {
    pub fn verify_unprivileged_self(uid: u32, gid: u32) -> bool {
        // SAFETY: both credential getters have no pointer arguments.
        let group_matches = unsafe { libc::getgid() == gid && libc::getegid() == gid };
        group_matches && super::unprivileged(std::path::Path::new("/proc/self/status"), uid)
    }
}
#[cfg(feature = "wine-d3d11")]
mod wire {
    pub fn is_valid_display(display: &str) -> bool {
        display
            .strip_prefix(':')
            .is_some_and(|n| (1..=2).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()))
    }
}
#[cfg(all(feature = "fex-present", not(feature = "wine-desktop")))]
#[path = "../../guest-fex-present/session.rs"]
mod session;
#[cfg(feature = "wine-desktop")]
#[path = "../../guest-wine-desktop/session.rs"]
mod session;
// Share the proven waitid/owned process-group handling without coupling the
// Gamescope entry point or its package to any XR case or service configuration.
#[path = "../../guest-xr/src/process.rs"]
mod process;

#[cfg(test)]
mod tests;

use std::{
    fs::{self, OpenOptions},
    io::{self, PipeReader, PipeWriter, Read, Write, pipe},
    os::{
        fd::AsRawFd,
        unix::fs::{FileTypeExt, OpenOptionsExt},
    },
    path::Path,
    process::{Command, ExitCode, Stdio},
    time::{Duration, Instant},
};

use ownership::{Task, bounded, named_children, owns_xwayland, still_owned, unprivileged};
use process::{Process, TERM_GRACE, check_interrupted, pause_until};

type Check<T> = Result<T, &'static str>;
const BASE: &str = "/run/gfx";
const UID: u32 = 12345;
const GID: u32 = 992;
const MAX_LOG: usize = 512 * 1024;
const GAMESCOPE: &str = "/usr/bin/gamescope";
const XWAYLAND: &str = "/usr/bin/Xwayland";
#[cfg(not(feature = "fex-present"))]
const XLOGO: &str = "/usr/bin/xlogo";
#[cfg(not(feature = "fex-present"))]
const CLIENT_ARGUMENTS: &[&str] = &["-geometry", "320x240", "-fg", "#ff0000", "-bg", "#0000ff"];

fn command(program: &str) -> Command {
    let mut cmd = Command::new(program);
    cmd.env_clear()
        .envs([
            ("PATH", "/usr/bin:/bin"),
            ("HOME", "/run/gfx/home"),
            ("LANG", "C"),
            ("LC_ALL", "C"),
            ("XDG_RUNTIME_DIR", "/run/gfx/runtime"),
            ("XDG_CACHE_HOME", "/run/gfx/xdg-cache"),
            ("XDG_CONFIG_HOME", "/run/gfx/home/.config"),
            ("XDG_DATA_HOME", "/run/gfx/home/.local/share"),
            ("VK_DRIVER_FILES", "/usr/share/vulkan/icd.d/lvp_icd.json"),
            ("VK_ICD_FILENAMES", "/usr/share/vulkan/icd.d/lvp_icd.json"),
            ("LP_NUM_THREADS", "2"),
        ])
        .stdin(Stdio::null());
    cmd
}

struct Log {
    reader: PipeReader,
    bytes: Vec<u8>,
}

impl Log {
    fn open() -> io::Result<(Self, PipeWriter)> {
        let (reader, writer) = pipe()?;
        // SAFETY: the newly owned read endpoint is valid. Changing its open
        // description leaves the compositor's write endpoint blocking.
        if unsafe { libc::fcntl(reader.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((
            Self {
                reader,
                bytes: Vec::new(),
            },
            writer,
        ))
    }

    fn drain(&mut self) -> io::Result<()> {
        let mut buffer = [0; 8192];
        loop {
            let room = buffer.len().min(MAX_LOG + 1 - self.bytes.len());
            match self.reader.read(&mut buffer[..room]) {
                Ok(0) => return Ok(()),
                Ok(count) => {
                    self.bytes.extend_from_slice(&buffer[..count]);
                    if self.bytes.len() > MAX_LOG {
                        return Err(io::Error::other("compositor log limit"));
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                Err(err) => return Err(err),
            }
        }
    }

    fn contains(&self, text: &str) -> bool {
        self.bytes
            .windows(text.len())
            .any(|window| window == text.as_bytes())
    }
}

fn running(game: &Process, log: &mut Log, failure: &'static str) -> Check<()> {
    check_interrupted().map_err(|_| failure)?;
    log.drain().map_err(|_| failure)?;
    if game.exited().map_err(|_| failure)? {
        if failure == "gamescope_exited" && log.contains("Missing required extension") {
            return Err("gamescope_required_extension");
        }
        return Err(failure);
    }
    Ok(())
}

#[cfg(any(test, not(feature = "fex-present")))]
fn ready_pair(leader: u32) -> Check<Option<(Task, Task)>> {
    let mut client = None;
    let mut xwayland = None;
    for task in named_children(leader).map_err(|_| "wrong_process_identity")? {
        let slot = if task.name == "xlogo" {
            &mut client
        } else {
            &mut xwayland
        };
        if slot.replace(task).is_some() {
            return Err("wrong_process_identity");
        }
    }
    Ok(client.zip(xwayland))
}

#[cfg(any(test, not(feature = "fex-present")))]
fn await_ready(
    game: &Process,
    log: &mut Log,
    socket: &Path,
    timeout: Duration,
) -> Check<(Task, Task)> {
    let deadline = Instant::now() + timeout;
    loop {
        running(game, log, "gamescope_exited")?;
        if Instant::now() >= deadline {
            return Err("xwayland_or_client_never_ready");
        }
        if log.contains("Starting Xwayland")
            && fs::symlink_metadata(socket).is_ok_and(|meta| meta.file_type().is_socket())
            && let Some(pair) = ready_pair(game.pid())?
        {
            return Ok(pair);
        }
        pause_until(deadline);
    }
}

#[cfg(not(feature = "fex-present"))]
fn verify_renderer(game: &Process, log: &Log, client: &Task, xwayland: &Task) -> Check<()> {
    let pid = game.pid();
    if !Task::read(pid).is_some_and(|task| task.proves(UID, Path::new(GAMESCOPE)))
        || !client.proves(UID, Path::new(XLOGO))
        || !still_owned(client, pid)
        || !xwayland.proves(UID, Path::new(XWAYLAND))
        || !owns_xwayland(xwayland, pid)
    {
        return Err("wrong_process_identity");
    }
    let argv: Vec<u8> = [XLOGO]
        .into_iter()
        .chain(CLIENT_ARGUMENTS.iter().copied())
        .flat_map(|arg| arg.bytes().chain([0]))
        .collect();
    if !client.argv_matches(&argv) {
        return Err("wrong_client_command");
    }
    if !log.contains("gamescope version 3.16.28-43-gea3579ed+") {
        return Err("wrong_gamescope_version");
    }
    if !log.contains("selecting physical device 'llvmpipe (") {
        return Err("non_lavapipe_device");
    }
    let maps = bounded(Path::new(&format!("/proc/{pid}/maps")), 1024 * 1024)
        .map_err(|_| "pinned_icd_not_mapped")?;
    if !maps
        .split(|byte| *byte == b'\n')
        .any(|line| line.ends_with(b" /usr/lib/libvulkan_lvp.so"))
    {
        return Err("pinned_icd_not_mapped");
    }
    Ok(())
}

fn await_frame(game: &Process, log: &mut Log, image: &Path, timeout: Duration) -> Check<Vec<u8>> {
    let expected = format!("Screenshot saved to {}", image.display());
    let deadline = Instant::now() + timeout;
    loop {
        running(game, log, "gamescope_exited_during_capture")?;
        if Instant::now() >= deadline {
            return Err("no_screenshot");
        }
        if log.contains(&expected) && fs::symlink_metadata(image).is_ok_and(|meta| meta.len() != 0)
        {
            return evidence::read_frame(image);
        }
        pause_until(deadline);
    }
}

fn take_screenshot(
    mut cmd: Command,
    game: &Process,
    log: &mut Log,
    timeout: Duration,
) -> Check<()> {
    let mut child = Process::spawn(&mut cmd).map_err(|_| "gamescopectl_failure")?;
    let deadline = Instant::now() + timeout;
    let error = loop {
        if let Err(reason) = running(game, log, "gamescope_exited_during_capture") {
            break reason;
        }
        match child.exited() {
            Ok(true) => {
                return match child.finish() {
                    Ok(0) => Ok(()),
                    _ => Err("gamescopectl_failure"),
                };
            }
            Ok(false) if Instant::now() < deadline => pause_until(deadline),
            _ => break "gamescopectl_failure",
        }
    };
    let _ = child.terminate(TERM_GRACE);
    Err(error)
}

fn frame_session(game: &Process, log: &mut Log, out: &mut impl Write) -> Check<()> {
    let base = Path::new(BASE);
    let socket = base.join("runtime/gamescope-0");
    #[cfg(feature = "fex-present")]
    let live = session::ready(game, log, &socket, out)?;
    #[cfg(not(feature = "fex-present"))]
    {
        let (client, xwayland) = await_ready(game, log, &socket, Duration::from_secs(130))?;
        verify_renderer(game, log, &client, &xwayland)?;
        writeln!(
            out,
            "FRICO_SOFTWARE_BACKEND=llvmpipe\nFRICO_XWAYLAND_AND_XLOGO=ready"
        )
        .map_err(|_| "capture_transfer")?;
    }
    let settle = Instant::now() + Duration::from_secs(4);
    while Instant::now() < settle {
        running(game, log, "gamescope_exited_during_capture")?;
        pause_until(settle);
    }
    let image = base.join("frame.png");
    let mut capture = command("/usr/bin/gamescopectl");
    capture
        .env("GAMESCOPE_WAYLAND_DISPLAY", "gamescope-0")
        .arg("screenshot")
        .arg(&image)
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    take_screenshot(capture, game, log, Duration::from_secs(20))?;
    let bytes = await_frame(game, log, &image, Duration::from_secs(45))?;
    #[cfg(feature = "fex-present")]
    live.finish(game, log, out)?;
    let mut hash = command("/usr/bin/busybox");
    hash.arg("sha256sum");
    let digest = evidence::hash_frame(hash, base, &bytes).map_err(|_| "capture_transfer")?;
    running(game, log, "gamescope_exited_during_capture")?;
    evidence::write_frame(out, &bytes, &digest).map_err(|_| "capture_transfer")
}

fn supervise(
    mut cmd: Command,
    grace: Duration,
    session: impl FnOnce(&Process, &mut Log) -> Check<()>,
) -> Check<()> {
    let (mut log, writer) = Log::open().map_err(|_| "gamescope_exited")?;
    cmd.stdout(writer.try_clone().map_err(|_| "gamescope_exited")?)
        .stderr(writer);
    let mut game = Process::spawn(&mut cmd).map_err(|_| "gamescope_exited")?;
    drop(cmd);
    let result = session(&game, &mut log);
    #[cfg(feature = "fex-present")]
    if result.is_err() {
        let _ = log.drain();
        eprintln!(
            "session error: {}",
            String::from_utf8_lossy(&log.bytes[log.bytes.len().saturating_sub(1600)..])
        );
    }
    let stopped = game.terminate(grace);
    drop(game);
    let reaped = ownership::reap_adopted();
    result?;
    if !matches!(stopped, Ok((0 | 143, false)))
        || !matches!(reaped, Ok(false))
        || check_interrupted().is_err()
    {
        return Err("compositor_shutdown");
    }
    Ok(())
}

fn run(out: &mut impl Write) -> Check<()> {
    // SAFETY: getuid/getgid take no pointers and report this process's IDs.
    if unsafe { (libc::getuid(), libc::getgid()) } != (UID, GID)
        || !unprivileged(Path::new("/proc/self/status"), UID)
    {
        return Err("wrong_identity");
    }
    writeln!(out, "FRICO_IDENTITY=12345:992:0000000000000000").map_err(|_| "wrong_identity")?;
    OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open("/dev/udmabuf")
        .map_err(|_| "udmabuf_open_as_test_user")?;
    writeln!(out, "FRICO_UDMABUF_RW=yes").map_err(|_| "udmabuf_open_as_test_user")?;
    let mut hashes = command("/usr/bin/busybox");
    hashes
        .args(["sha256sum", "-c", "/check.sha256"])
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let status = Process::spawn(&mut hashes)
        .and_then(|mut child| child.wait_bounded(Duration::from_secs(30), TERM_GRACE))
        .map_err(|_| "stock_member_hash")?;
    if status != 0 {
        return Err("stock_member_hash");
    }
    writeln!(out, "FRICO_STOCK_MEMBERS=yes").map_err(|_| "stock_member_hash")?;

    let mut game = command(GAMESCOPE);
    #[cfg(feature = "wine-d3d11")]
    game.env("WLR_XWAYLAND", "/guest-run");
    game.args([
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
        "--",
    ]);
    #[cfg(not(feature = "fex-present"))]
    game.arg(XLOGO).args(CLIENT_ARGUMENTS);
    #[cfg(feature = "fex-present")]
    game.args(["/guest-run", "--xcb"]);
    supervise(game, Duration::from_secs(10), |game, log| {
        frame_session(game, log, out)
    })?;
    writeln!(out, "FRICO_GAMESCOPE_REAPED=yes\nFRICO_GUEST_SUCCESS=yes")
        .map_err(|_| "capture_transfer")
}

fn main() -> ExitCode {
    #[cfg(feature = "wine-d3d11")]
    {
        let args: Vec<_> = std::env::args().collect();
        if args
            .first()
            .is_some_and(|s| Path::new(s).ends_with("Xwayland"))
        {
            return renew::exec_xwayland(&args);
        }
        if args == ["/guest-run", "shm-lifetime"] {
            return renew::worker();
        }
    }
    #[cfg(feature = "fex-present")]
    if std::env::args().nth(1).as_deref() == Some("--xcb") {
        return session::launch();
    }
    let mut out = io::stdout().lock();
    let result = process::handle_signals()
        .and_then(|()| ownership::enable_subreaper())
        .map_err(|_| "compositor_shutdown")
        .and_then(|()| run(&mut out));
    // The helper-only failure paths also drain any adopted descendants.
    if let Err(reason) = result {
        let _ = ownership::reap_adopted();
        let _ = writeln!(out, "FRICO_GUEST_ERROR={reason}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
