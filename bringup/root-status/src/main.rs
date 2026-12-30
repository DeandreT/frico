// SPDX-License-Identifier: MIT
//! Reuse the root loader's serial function after systemd execs.
mod aborts;
#[cfg(all(feature = "bluetooth-probe", not(feature = "display-test")))]
mod bluetooth;
#[cfg(feature = "display-test")]
mod direct;
mod display;
mod evidence;
mod login;
mod panel;
#[cfg(all(feature = "persistence-probe", not(feature = "display-test")))]
mod persistence;
#[cfg(all(feature = "pico-init", not(feature = "display-test")))]
mod pico_init;
mod platform;
mod power;
#[cfg(all(
    any(feature = "present-summary", feature = "present-poll"),
    not(feature = "display-test")
))]
mod present;
mod probes;
#[cfg(all(feature = "interface-progress", not(feature = "display-test")))]
mod progress;
#[cfg(all(feature = "psi", not(feature = "display-test")))]
mod psi;
#[cfg(all(feature = "return-diagnostic", not(feature = "display-test")))]
mod return_diagnostic;
mod startup;
mod steamvr;
#[cfg(all(feature = "stock-tracking", not(feature = "display-test")))]
mod stock;
mod turnip;
#[cfg(all(feature = "updater", not(feature = "display-test")))]
#[path = "updater/trial.rs"]
mod updater;
#[cfg(all(feature = "volume-probe", not(feature = "display-test")))]
mod volume;
mod xcpu;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::process::Command;

const PORT: &str = "/sys/kernel/config/usb_gadget/frico-root/functions/acm.root/port_num";

fn endpoint(args: &[String]) -> io::Result<String> {
    match args {
        [] => {
            let port = fs::read_to_string(PORT)?
                .trim()
                .parse::<u32>()
                .map_err(io::Error::other)?;
            Ok(format!("/dev/ttyGS{port}"))
        }
        [flag, tty]
            if flag == "--guest-tty"
                && tty.starts_with("/dev/tty")
                && fs::read("/sys/firmware/devicetree/base/compatible")?
                    .split(|&b| b == 0)
                    .any(|v| v == b"linux,dummy-virt") =>
        {
            Ok(tty.clone())
        }
        _ => Err(io::Error::other("unexpected arguments")),
    }
}

fn has_bootloader(modes: &[u8]) -> bool {
    modes
        .strip_suffix(b"\0")
        .unwrap_or(modes)
        .split(u8::is_ascii_whitespace)
        .any(|mode| mode == b"bootloader")
}

#[derive(Debug, PartialEq, Eq)]
enum Reboot {
    Normal,
    Bootloader,
}

fn raw(tty: &File) -> io::Result<()> {
    let fd = tty.as_raw_fd();
    // SAFETY: live fd; tcgetattr initializes term on success.
    unsafe {
        let mut term = std::mem::MaybeUninit::uninit();
        if libc::tcgetattr(fd, term.as_mut_ptr()) != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut term = term.assume_init();
        libc::cfmakeraw(&mut term);
        term.c_cflag |= libc::CLOCAL;
        term.c_cc[libc::VMIN] = 1;
        term.c_cc[libc::VTIME] = 0;
        if libc::tcsetattr(fd, libc::TCSAFLUSH, &term) != 0 || libc::fcntl(fd, libc::F_SETFL, 0) < 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn state() -> io::Result<String> {
    let pid1 = fs::metadata("/proc/1/exe")?;
    let systemd = fs::metadata("/usr/lib/systemd/systemd")?;
    if (pid1.dev(), pid1.ino()) != (systemd.dev(), systemd.ino()) {
        return Err(io::Error::other("unexpected PID 1"));
    }
    let result = Command::new("/usr/bin/systemctl")
        .args(["show", "--property=SystemState", "--value"])
        .output()?;
    let value = result.stdout.strip_suffix(b"\n").unwrap_or_default();
    if !result.status.success()
        || !matches!(
            value,
            b"initializing"
                | b"starting"
                | b"running"
                | b"degraded"
                | b"maintenance"
                | b"stopping"
                | b"offline"
        )
    {
        return Err(io::Error::other("systemd state unavailable"));
    }
    Ok(String::from_utf8_lossy(value).into_owned())
}

fn export_ufs(tty: &mut File, paced: bool) -> io::Result<()> {
    use std::process::Stdio;
    // Only the synchronous V2 helper reads window acknowledgments.
    let mut cmd = if paced {
        Command::new("/usr/lib/frico/ufs-export-v2")
    } else {
        Command::new("/usr/lib/frico/ufs-export")
    };
    if paced {
        cmd.arg("--paced").stdin(tty.try_clone()?);
    } else {
        cmd.stdin(Stdio::null());
    }
    let result = cmd.stdout(tty.try_clone()?).stderr(Stdio::null()).status();
    if !result.is_ok_and(|s| s.success()) {
        tty.write_all(b"FRICO_UFS_NO\n")?;
    }
    Ok(())
}

fn station(op: &str) -> String {
    let Some(mut cmd) = probes::user_command() else {
        return "unavailable".into();
    };
    // Optional, fixed path. The child gets no serial descriptor or root privileges.
    let Ok(out) = cmd
        .args(["-k", "1", "105", "/usr/lib/frico/pico-station", op])
        .stdin(std::process::Stdio::null())
        .output()
    else {
        return "unavailable".into();
    };
    let text = std::str::from_utf8(&out.stdout).unwrap_or("").trim_end();
    let state = |s: &str| matches!(s, "unknown" | "away" | "connected");
    let valid = if op == "status" {
        text.split_once(' ')
            .is_some_and(|(l, r)| state(l) && state(r))
    } else {
        matches!(
            text,
            "connected"
                | "away"
                | "paired"
                | "busy"
                | "refused"
                | "noreply"
                | "timeout"
                | "stop-failed"
        )
    };
    if out.status.success() && valid {
        text.into()
    } else {
        "unavailable".into()
    }
}

#[allow(clippy::too_many_arguments)]
fn serve(
    mut tty: File,
    allow_bootloader: bool,
    observe: impl Fn() -> io::Result<String>,
    audio: fn() -> String,
    services: fn() -> String,
    login: fn() -> String,
    power: fn() -> String,
    #[cfg(all(feature = "psi", not(feature = "display-test")))] pressure: fn() -> String,
    #[cfg(all(feature = "interface-progress", not(feature = "display-test")))]
    mut interface: impl FnMut() -> String,
    export: fn(&mut File, bool) -> io::Result<()>,
    controller: fn(&str) -> String,
    graphics: fn() -> String,
    mut vkd3d: impl FnMut() -> String,
    mut dxvk: impl FnMut() -> String,
    startup: fn() -> String,
    display: fn() -> String,
    early: fn() -> String,
    #[cfg(all(feature = "startup2", not(feature = "display-test")))] early2: fn() -> String,
    tracking: fn() -> String,
    #[cfg(all(feature = "tracking2", not(feature = "display-test")))]
    mut tracking2: impl FnMut() -> String,
    #[cfg(all(feature = "tracking-detail", not(feature = "display-test")))]
    mut tracking3: impl FnMut() -> String,
    #[cfg(all(
        feature = "tracking-detail",
        feature = "stock-tracking",
        not(feature = "display-test")
    ))]
    mut stock2: impl FnMut() -> String,
    #[cfg(all(feature = "stock-tracking", not(feature = "display-test")))]
    mut stock: impl FnMut() -> String,
    panel: fn(panel::Detail) -> String,
    platform: fn() -> String,
    aborts: fn() -> String,
    xcpu: fn() -> String,
    #[cfg(all(feature = "bluetooth-probe", not(feature = "display-test")))] bluetooth: fn()
        -> String,
    #[cfg(all(feature = "pico-init", not(feature = "display-test")))] pico_init: fn() -> String,
    #[cfg(all(feature = "updater", not(feature = "display-test")))] mut update: impl FnMut(
        bool,
    )
        -> String,
    #[cfg(all(feature = "present-summary", not(feature = "display-test")))] present: fn() -> String,
    #[cfg(all(feature = "present-poll", not(feature = "display-test")))] present_poll: fn()
        -> String,
    #[cfg(all(feature = "volume-probe", not(feature = "display-test")))] volume: fn() -> String,
) -> io::Result<Reboot> {
    raw(&tty)?;
    let mut pending = None;
    let mut panel_order: Option<String> = None;
    let mut panel_detail: Option<(String, panel::Detail)> = None;
    let mut line = Vec::with_capacity(64);
    let mut buf = [0; 256];
    loop {
        let n = tty.read(&mut buf)?;
        if n == 0 {
            return Err(io::Error::other("serial disconnected"));
        }
        for &byte in &buf[..n] {
            if byte != b'\n' {
                // A truncated oversized line exceeds either valid request length.
                if line.len() < 64 {
                    line.push(byte);
                }
                continue;
            }
            let order_id = panel_order.take();
            let detail = panel_detail.take();
            if line == b"FRICO_UFS_V1" || line == b"FRICO_UFS_V2" {
                pending = None;
                export(&mut tty, line == b"FRICO_UFS_V2")?;
            } else if let Some((op, id)) = std::str::from_utf8(&line)
                .ok()
                .and_then(|s| s.split_once(' '))
                && id.len() == 16
                && id.bytes().all(|b| b.is_ascii_hexdigit())
            {
                match op {
                    #[cfg(all(feature = "updater", not(feature = "display-test")))]
                    "FRICO_OS_UPDATEBASE" | "FRICO_OS_UPDATER" if allow_bootloader => {
                        pending = None;
                        let kind = &op[9..];
                        writeln!(tty, "FRICO_{kind}_V1 {id} {}", update(kind == "UPDATEBASE"))?;
                    }
                    #[cfg(all(feature = "bluetooth-probe", not(feature = "display-test")))]
                    "FRICO_OS_BTREADY" if allow_bootloader => {
                        pending = None;
                        writeln!(tty, "FRICO_BTREADY_V1 {id} {}", bluetooth())?;
                    }
                    #[cfg(all(feature = "return-diagnostic", not(feature = "display-test")))]
                    "FRICO_OS_LATE" if allow_bootloader => {
                        pending = None;
                        let result = return_diagnostic::snapshot();
                        writeln!(tty, "FRICO_LATE_V1 {id} {result}")?;
                    }
                    #[cfg(all(feature = "pico-init", not(feature = "display-test")))]
                    "FRICO_OS_PICOINIT" if allow_bootloader => {
                        pending = None;
                        writeln!(tty, "FRICO_PICOINIT_V1 {id} {}", pico_init())?;
                    }
                    #[cfg(all(feature = "present-summary", not(feature = "display-test")))]
                    "FRICO_OS_PRESENT" if allow_bootloader => {
                        pending = None;
                        writeln!(tty, "FRICO_PRESENT_V1 {id} {}", present())?;
                    }
                    #[cfg(all(feature = "present-poll", not(feature = "display-test")))]
                    "FRICO_OS_PRESENT2" if allow_bootloader => {
                        pending = None;
                        writeln!(tty, "FRICO_PRESENT2_V1 {id} {}", present_poll())?;
                    }
                    #[cfg(all(feature = "persistence-probe", not(feature = "display-test")))]
                    "FRICO_OS_PERSISTENCE" => {
                        pending = None;
                        let result = persistence::snapshot();
                        writeln!(tty, "FRICO_PERSISTENCE_V1 {id} {result}")?;
                    }
                    #[cfg(all(feature = "volume-probe", not(feature = "display-test")))]
                    "FRICO_OS_VOLUME" => {
                        pending = None;
                        writeln!(tty, "FRICO_VOLUME_V1 {id} {}", volume())?;
                    }
                    #[cfg(feature = "display-test")]
                    "FRICO_OS_DIRECT2" => {
                        pending = None;
                        writeln!(tty, "FRICO_DIRECT2_V1 {id} {}", direct::snapshot())?;
                    }
                    "FRICO_OS_ABORTS" => {
                        pending = None;
                        writeln!(tty, "FRICO_ABORTS_V1 {id} {}", aborts())?;
                    }
                    "FRICO_OS_XCPU" => {
                        pending = None;
                        writeln!(tty, "FRICO_XCPU_V1 {id} {}", xcpu())?;
                    }
                    "FRICO_OS_PLATFORM" => {
                        pending = None;
                        writeln!(tty, "FRICO_PLATFORM_V1 {id} {}", platform())?;
                    }
                    // Each prefix applies only to the next line with the same ID.
                    "FRICO_OS_PANEL_ORDER" => {
                        pending = None;
                        panel_order = Some(id.to_owned());
                    }
                    "FRICO_OS_PANEL_REASON" => {
                        pending = None;
                        let mode = if order_id.as_deref() == Some(id) {
                            panel::Detail::Order
                        } else {
                            panel::Detail::Reason
                        };
                        panel_detail = Some((id.to_owned(), mode));
                    }
                    "FRICO_OS_PANEL" => {
                        pending = None;
                        writeln!(
                            tty,
                            "FRICO_PANEL_V1 {id} {}",
                            panel(
                                detail
                                    .filter(|(key, _)| key == id)
                                    .map_or(panel::Detail::Legacy, |(_, mode)| mode)
                            )
                        )?;
                    }
                    #[cfg(all(feature = "tracking2", not(feature = "display-test")))]
                    "FRICO_OS_TRACKING2" => {
                        pending = None;
                        writeln!(tty, "FRICO_TRACKING2_V1 {id} {}", tracking2())?;
                    }
                    #[cfg(all(feature = "tracking-detail", not(feature = "display-test")))]
                    "FRICO_OS_TRACKING3" => {
                        pending = None;
                        writeln!(tty, "FRICO_TRACKING3_V1 {id} {}", tracking3())?;
                    }
                    #[cfg(all(
                        feature = "tracking-detail",
                        feature = "stock-tracking",
                        not(feature = "display-test")
                    ))]
                    "FRICO_OS_STOCK2" => {
                        pending = None;
                        writeln!(tty, "FRICO_STOCK2_V1 {id} {}", stock2())?;
                    }
                    #[cfg(all(feature = "stock-tracking", not(feature = "display-test")))]
                    "FRICO_OS_STOCK" => {
                        pending = None;
                        writeln!(tty, "FRICO_STOCK_V1 {id} {}", stock())?;
                    }
                    "FRICO_OS_TRACKING" => {
                        pending = None;
                        writeln!(tty, "FRICO_TRACKING_V1 {id} {}", tracking())?;
                    }
                    #[cfg(all(feature = "startup2", not(feature = "display-test")))]
                    "FRICO_OS_STARTUP2" => {
                        pending = None;
                        writeln!(tty, "FRICO_STARTUP2_V1 {id} {}", early2())?;
                    }
                    "FRICO_OS_STARTUP" => {
                        pending = None;
                        writeln!(tty, "FRICO_STARTUP_V1 {id} {}", early())?;
                    }
                    "FRICO_OS_DISPLAY" => {
                        pending = None;
                        writeln!(tty, "FRICO_DISPLAY_V1 {id} {}", display())?;
                    }
                    "FRICO_OS_STEAMVR" => {
                        pending = None;
                        writeln!(tty, "FRICO_STEAMVR_V1 {id} {}", startup())?;
                    }
                    "FRICO_OS_TURNIP" => {
                        pending = None;
                        writeln!(tty, "FRICO_TURNIP_V1 {id} {}", graphics())?;
                    }
                    "FRICO_OS_DXVK" => {
                        pending = None;
                        writeln!(tty, "FRICO_DXVK_V1 {id} {}", dxvk())?;
                    }
                    "FRICO_OS_VKD3D" => {
                        pending = None;
                        writeln!(tty, "FRICO_VKD3D_V1 {id} {}", vkd3d())?;
                    }
                    "FRICO_OS_HANDS" | "FRICO_OS_PAIR_LEFT" | "FRICO_OS_PAIR_RIGHT" => {
                        pending = None;
                        let (kind, hand) = match op {
                            "FRICO_OS_PAIR_LEFT" => ("PAIR_LEFT", "left"),
                            "FRICO_OS_PAIR_RIGHT" => ("PAIR_RIGHT", "right"),
                            _ => ("HANDS", "status"),
                        };
                        writeln!(tty, "FRICO_{kind}_V1 {id} {}", controller(hand))?;
                    }
                    "FRICO_OS_LOGIN" => {
                        pending = None;
                        writeln!(tty, "FRICO_LOGIN_V1 {id} {}", login())?;
                    }
                    #[cfg(all(feature = "psi", not(feature = "display-test")))]
                    "FRICO_OS_PSI" => {
                        pending = None;
                        writeln!(tty, "FRICO_PSI_V1 {id} {}", pressure())?;
                    }
                    #[cfg(all(feature = "interface-progress", not(feature = "display-test")))]
                    "FRICO_OS_PSI2" => {
                        pending = None;
                        let totals = pressure();
                        writeln!(tty, "FRICO_PSI2_V1 {id} {totals} / {}", interface())?;
                    }
                    "FRICO_OS_POWER" => {
                        pending = None;
                        writeln!(tty, "FRICO_POWER_V1 {id} {}", power())?;
                    }
                    "FRICO_OS_AUDIO" => {
                        pending = None;
                        writeln!(tty, "FRICO_AUDIO_V1 {id} {}", audio())?;
                    }
                    "FRICO_OS_SERVICES" => {
                        pending = None;
                        writeln!(tty, "FRICO_SERVICES_V1 {id} {}", services())?;
                    }
                    "FRICO_OS_STATUS" => {
                        let value = observe()?;
                        writeln!(tty, "FRICO_OS_V1 {id} pid1=systemd state={value}")?;
                        pending = Some((id.to_owned(), Reboot::Normal));
                    }
                    "FRICO_OS_STATUS_BOOTLOADER" if allow_bootloader => {
                        let value = observe()?;
                        writeln!(
                            tty,
                            "FRICO_OS_BOOTLOADER_V1 {id} pid1=systemd state={value}"
                        )?;
                        pending = Some((id.to_owned(), Reboot::Bootloader));
                    }
                    "FRICO_OS_REBOOT_NORMAL" | "FRICO_OS_REBOOT_BOOTLOADER" => {
                        let requested = if op == "FRICO_OS_REBOOT_NORMAL" {
                            Reboot::Normal
                        } else {
                            Reboot::Bootloader
                        };
                        if let Some((challenge, mode)) = pending.take()
                            && challenge == id
                            && mode == requested
                        {
                            return Ok(mode);
                        }
                    }
                    _ => pending = None,
                }
            } else if !line.is_empty() {
                pending = None;
            }
            line.clear();
        }
    }
}

fn main() -> io::Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    #[cfg(all(feature = "volume-probe", not(feature = "display-test")))]
    if args == ["--volume-metadata"] {
        return volume::helper();
    }
    #[cfg(feature = "display-test")]
    if args == ["--display-supervisor"] {
        return direct::supervise();
    }
    if args == ["--startup-files"] || args == ["--startup-system"] {
        return startup::helper(&args[0]);
    }
    let (trial, port) = match args.as_slice() {
        [flag, rest @ ..] if flag == "--allow-bootloader" => (true, rest),
        rest => (false, rest),
    };
    let path = endpoint(port)?;
    // The only alternate endpoint is the existing QEMU-only PL011 fixture.
    let allow_bootloader = trial
        && (!port.is_empty()
            || fs::read("/sys/class/reboot-mode/qcom-pon/reboot_modes")
                .is_ok_and(|m| has_bootloader(&m)));
    let tty = File::options()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)?;
    let mode = serve(
        tty,
        allow_bootloader,
        state,
        probes::audio,
        probes::services,
        login::snapshot,
        power::snapshot,
        #[cfg(all(feature = "psi", not(feature = "display-test")))]
        psi::snapshot,
        #[cfg(all(feature = "interface-progress", not(feature = "display-test")))]
        progress::sampler(),
        export_ufs,
        station,
        turnip::snapshot,
        turnip::vkd3d,
        turnip::dxvk::snapshot,
        steamvr::snapshot,
        display::snapshot,
        startup::snapshot,
        #[cfg(all(feature = "startup2", not(feature = "display-test")))]
        startup::named::snapshot,
        startup::tracking::snapshot,
        #[cfg(all(feature = "tracking2", not(feature = "display-test")))]
        startup::tracking::interval::sampler(),
        #[cfg(all(feature = "tracking-detail", not(feature = "display-test")))]
        startup::tracking::detail::basalt(),
        #[cfg(all(
            feature = "tracking-detail",
            feature = "stock-tracking",
            not(feature = "display-test")
        ))]
        startup::tracking::detail::stock(),
        #[cfg(all(feature = "stock-tracking", not(feature = "display-test")))]
        stock::sampler(),
        panel::snapshot,
        platform::snapshot,
        aborts::snapshot,
        || {
            startup::run(&xcpu::query(), xcpu::BYTES as u64)
                .and_then(|data| xcpu::summarize_boot(&data, None))
                .map(|summary| summary.to_string())
                .unwrap_or_else(|| "unavailable".into())
        },
        #[cfg(all(feature = "bluetooth-probe", not(feature = "display-test")))]
        bluetooth::snapshot,
        #[cfg(all(feature = "pico-init", not(feature = "display-test")))]
        pico_init::snapshot,
        #[cfg(all(feature = "updater", not(feature = "display-test")))]
        updater::sampler(),
        #[cfg(all(feature = "present-summary", not(feature = "display-test")))]
        present::snapshot,
        #[cfg(all(feature = "present-poll", not(feature = "display-test")))]
        present::poll::snapshot,
        #[cfg(all(feature = "volume-probe", not(feature = "display-test")))]
        volume::snapshot,
    )?;
    #[cfg(all(feature = "return-diagnostic", not(feature = "display-test")))]
    if mode == Reboot::Bootloader {
        return_diagnostic::accepted();
    }
    let mut cmd = Command::new("/usr/bin/systemctl");
    cmd.arg("--no-block");
    if mode == Reboot::Bootloader {
        cmd.arg("--reboot-argument=bootloader");
    }
    if !cmd.arg("reboot").status()?.success() {
        return Err(io::Error::other("systemd refused reboot"));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
