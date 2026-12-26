// SPDX-License-Identifier: MIT
//! Compiled only for the isolated FEX swapchain test.
use super::*;

const FEX: &str = "/usr/bin/FEX";
const CLIENT: &str = "/present";
const READY: &str = "/run/gfx/presented";
const ICD: &str = "/usr/share/vulkan/icd.d/lvp_icd.json";

fn translated(display: &str, driver: &str) -> Command {
    let mut client = command(FEX);
    client
        .arg(CLIENT)
        .env("FEX_ROOTFS", "/rootfs")
        .env("DISPLAY", display)
        .env("VK_DRIVER_FILES", driver)
        .env("VK_ICD_FILENAMES", driver)
        .env("MESA_SHADER_CACHE_DISABLE", "true");
    client
}

// Launched by Gamescope after it assigns DISPLAY. The backend is withheld
// only from the first translated client, never from Gamescope or Xwayland.
pub fn launch() -> ExitCode {
    if !unprivileged(Path::new("/proc/self/status"), UID)
        || !matches!(command(CLIENT).status(),Err(e) if e.raw_os_error()==Some(libc::ENOEXEC))
    {
        return ExitCode::FAILURE;
    }
    let Ok(display) = std::env::var("DISPLAY") else {
        return ExitCode::FAILURE;
    };
    if !display.starts_with(':') || display[1..].parse::<u16>().is_err() {
        return ExitCode::FAILURE;
    }
    let result = Process::spawn(&mut translated(&display, "/absent.json"))
        .and_then(|mut p| p.wait_bounded(Duration::from_secs(42), TERM_GRACE));
    if !matches!(result, Ok(42)) || Path::new(READY).exists() {
        eprintln!("unexpected negative result {result:?}");
        return ExitCode::FAILURE;
    }
    eprintln!("FRICO_PRESENT_DRIVER_WITHHELD=42");
    let Ok(mut child) = translated(&display, ICD).spawn() else {
        return ExitCode::FAILURE;
    };
    if fs::write("/run/gfx/positive", child.id().to_string()).is_err()
        || !child.wait().is_ok_and(|status| status.success())
        || fs::write("/run/gfx/done", b"ok").is_err()
    {
        return ExitCode::FAILURE;
    }
    std::thread::sleep(Duration::from_secs(45));
    ExitCode::SUCCESS
}

fn inspect(game: &Process, client: &Task, xwayland: &Task, display: &str) -> Check<()> {
    let leader = game.pid();
    if !Task::read(leader).is_some_and(|t| t.proves(UID, Path::new(GAMESCOPE)))
        || !client.proves(UID, Path::new(FEX))
        || !still_owned(client, leader)
        || !xwayland.proves(UID, Path::new(XWAYLAND))
        || !owns_xwayland(xwayland, leader)
    {
        return Err("present_owner");
    }
    let argv = bounded(
        &Path::new("/proc")
            .join(xwayland.pid.to_string())
            .join("cmdline"),
        8192,
    )
    .map_err(|_| "display")?;
    if !argv.split(|b| *b == 0).any(|s| s == display.as_bytes()) {
        return Err("display");
    }
    let mapped = |pid| {
        bounded(Path::new(&format!("/proc/{pid}/maps")), 1024 * 1024).map_err(|_| "present_maps")
    };
    let maps = mapped(client.pid)?;
    for path in [
        "/usr/bin/FEX",
        "/present",
        "/rootfs/lib64/libxcb.so.1",
        "/rootfs/lib64/libvulkan.so.1",
        "/usr/lib/aarch64-linux-gnu/fex-emu/HostThunks/libvulkan-host.so",
        "/usr/lib/libvulkan.so.1.4.370",
        "/usr/lib/libvulkan_lvp.so",
        "/usr/lib/libxcb.so.1.1.0",
    ] {
        if !maps
            .split(|b| *b == b'\n')
            .any(|line| line.rsplit(|b| *b == b' ').next() == Some(path.as_bytes()))
        {
            return Err(path);
        }
    }
    if !mapped(leader)?
        .split(|b| *b == b'\n')
        .any(|l| l.ends_with(b" /usr/lib/libvulkan_lvp.so"))
    {
        return Err("compositor_icd");
    }
    Ok(())
}

pub struct Live {
    client: Task,
    xwayland: Task,
    display: String,
}
impl Live {
    pub fn finish(self, game: &Process, log: &mut Log, out: &mut impl Write) -> Check<()> {
        inspect(game, &self.client, &self.xwayland, &self.display)?;
        fs::write("/run/gfx/captured", b"ok").map_err(|_| "ack")?;
        let end = Instant::now() + Duration::from_secs(20);
        while !Path::new("/run/gfx/done").exists() {
            running(game, log, "client_exit")?;
            if Instant::now() >= end {
                return Err("client_timeout");
            }
            pause_until(end);
        }
        if !owns_xwayland(&self.xwayland, game.pid()) {
            return Err("lost_session");
        }
        writeln!(out, "FRICO_PRESENT_CLIENT_EXIT=0").map_err(|_| "receipt")
    }
}
pub fn ready(game: &Process, log: &mut Log, socket: &Path, out: &mut impl Write) -> Check<Live> {
    // SAFETY: AT_PAGESZ is an integer auxiliary vector entry.
    if unsafe { libc::getauxval(libc::AT_PAGESZ) } != 4096 {
        return Err("page_size");
    }
    let base = Path::new(BASE);
    let deadline = Instant::now() + Duration::from_secs(135);
    while !Path::new(READY).exists() {
        running(game, log, "present_early_exit")?;
        if Instant::now() > deadline {
            return Err("present_timeout");
        }
        pause_until(deadline);
    }
    running(game, log, "present_exit")?;
    let record = bounded(Path::new(READY), 128).map_err(|_| "present_record")?;
    let text = std::str::from_utf8(&record).map_err(|_| "present_text")?;
    let mut fields = text.split(' ');
    let pid = fields
        .next()
        .and_then(|p| p.parse().ok())
        .ok_or("present_pid")?;
    let xid = fields
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|&v| v > 0)
        .ok_or("present_window")?;
    let display = fields.next().ok_or("display")?;
    if fields.next().is_some()
        || !display.starts_with(':')
        || display[1..].parse::<u16>().is_err()
        || !log.contains("FRICO_PRESENT_DRIVER_WITHHELD=42")
        || !log.contains("gamescope version 3.16.28-43-gea3579ed+")
        || !log.contains("selecting physical device 'llvmpipe (")
        || !log.contains("Starting Xwayland")
        || !fs::symlink_metadata(socket).is_ok_and(|m| m.file_type().is_socket())
    {
        return Err("present_session");
    }
    let client = Task::read(pid).ok_or("present_pid")?;
    let tasks = named_children(game.pid()).map_err(|_| "present_tree")?;
    let [xwayland] = tasks.as_slice() else {
        return Err("present_xwayland");
    };
    inspect(game, &client, xwayland, display)?;
    if bounded(&base.join("positive"), 16).map_err(|_| "launcher")? != pid.to_string().as_bytes()
        || base.join("frame.png").exists()
    {
        return Err("stale");
    }
    writeln!(
        out,
        "FRICO_DRIVER_WITHHELD=42\nFRICO_PRESENTED_XID={xid}\nFRICO_FEX_XCB_LAVAPIPE=live"
    )
    .map_err(|_| "receipt")?;
    let [xwayland] = tasks.try_into().map_err(|_| "server")?;
    Ok(Live {
        client,
        xwayland,
        display: display.into(),
    })
}
