// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

//! Ephemeral USB configuration only. No sockets, IP configuration or tty input.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::mem::MaybeUninit;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use diag_init::early::{Terminal, console, mount_virtual, read_sys};
use diag_init::policy::{ATTR_MAX, Charge, Stop, attribute, ncm_status};

use crate::physical::{allowed_gadget_window, summary};

mod udc;

const CONFIG: &str = "/sys/kernel/config/usb_gadget/frico";
const ACM: &str = "functions/acm.telemetry";
const NCM: &str = "functions/ncm.diagnostics";

pub fn report(
    sys: &File,
    charge: Charge,
    terminal: &Terminal,
    observer_stop: &OnceLock<Stop>,
) -> Result<(), Stop> {
    terminal.register_reporter();
    let Some(controller) = select_udc()? else {
        return Ok(());
    };
    let Some((mut acm, _binding)) =
        configure(sys, &controller, observer_stop).map_err(|_| Stop::Gadget)?
    else {
        return Ok(());
    };
    let result = report_bound(sys, charge, &controller, &mut acm);
    if let Err(stop) = result {
        // Notify before the binding guard runs: a driver stalled in detach
        // must not delay PID 1 acting on an already known gadget fault.
        let _ = observer_stop.set(stop);
    }
    result
}

fn report_bound(sys: &File, charge: Charge, controller: &str, acm: &mut File) -> Result<(), Stop> {
    let snapshot = Arc::new(OnceLock::new());
    let snapshot_worker = Arc::clone(&snapshot);
    let root = sys.try_clone().map_err(|_| Stop::Gadget)?;
    let _ = std::thread::Builder::new().spawn(move || {
        let _ = snapshot_worker.set(summary(&root, charge));
    });
    let mut last = None;
    let mut local = console().ok();
    let mut sent_snapshot = false;
    for _ in 0..75 {
        if !allowed_gadget_window() {
            break;
        }
        let link = usb_state(sys, controller);
        let ncm = ncm_state(sys);
        if ncm == "unexpected_up" {
            return Err(Stop::Gadget);
        }
        if !allowed_gadget_window() {
            break;
        }
        if last != Some((link, ncm)) {
            let line = format!(
                "FRICO_DIAG USB udc={} ncm={} carrier=unmeasured\n",
                link, ncm
            );
            if let Some(local) = &mut local {
                let _ = local.write_all(line.as_bytes());
            }
            emit(acm, &line)?;
            last = Some((link, ncm));
        }
        if let Some(line) = snapshot.get() {
            if !sent_snapshot {
                if let Some(local) = &mut local {
                    let _ = local.write_all(line.as_bytes());
                }
                sent_snapshot = true;
            }
            if link == "configured" {
                // A peer can open ACM after configuration; resend a bounded
                // snapshot until the independent deadline, with no input path.
                emit(acm, line)?;
            }
        }
        // PID 1 unparks this thread on terminal stop, including a stop racing
        // with this wait. No polling or USB cleanup ever runs on PID 1.
        std::thread::park_timeout(Duration::from_millis(200));
    }
    Ok(())
}

fn emit(acm: &mut File, line: &str) -> Result<(), Stop> {
    if !allowed_gadget_window() {
        return Ok(());
    }
    match acm.write(line.as_bytes()) {
        Ok(_) => Ok(()),
        // A CDC peer may not yet have opened the port. Drop this record; never
        // wait for a peer, retry a partial write or consume incoming bytes.
        Err(error)
            if error.kind() == io::ErrorKind::WouldBlock
                || matches!(error.raw_os_error(), Some(libc::EIO | libc::ENXIO)) =>
        {
            Ok(())
        }
        Err(_) => Err(Stop::Gadget),
    }
}

fn select_udc() -> Result<Option<String>, Stop> {
    for _ in 0..5 {
        if !allowed_gadget_window() {
            return Ok(None);
        }
        match fs::read_dir("/sys/class/udc") {
            Ok(mut entries) => {
                if let Some(entry) = entries.next() {
                    let name = entry.map_err(|_| Stop::Gadget)?.file_name();
                    let name = name.into_string().map_err(|_| Stop::Gadget)?;
                    if entries.next().is_some() || !simple_name(&name) {
                        return Err(Stop::Gadget);
                    }
                    return Ok(Some(name));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(Stop::Gadget),
        }
        std::thread::park_timeout(Duration::from_millis(100));
    }
    if allowed_gadget_window() {
        Err(Stop::NoUdc)
    } else {
        Ok(None)
    }
}

fn simple_name(value: &str) -> bool {
    !value.is_empty()
        && value != "."
        && value != ".."
        && value.len() <= 64
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

struct Binding(PathBuf);

impl Drop for Binding {
    fn drop(&mut self) {
        // An empty configfs UDC value unbinds even if a previous bind only
        // partly succeeded. This can block in a broken driver; only the
        // reporter performs it, independently of the power-off supervisor.
        let _ = write_setting(&self.0, b"\n");
    }
}

fn configure(
    sys: &File,
    controller: &str,
    observer_stop: &OnceLock<Stop>,
) -> io::Result<Option<(File, Binding)>> {
    if !allowed_gadget_window() {
        return Ok(None);
    }
    mount_virtual(c"devtmpfs", c"/dev", libc::MS_RDONLY)?;
    mount_virtual(c"configfs", c"/sys/kernel/config", libc::MS_NODEV)?;
    let config = Path::new(CONFIG);
    fs::create_dir(config)?;
    // Linux Foundation multifunction gadget test descriptors; no serial string.
    write_setting(config.join("idVendor"), b"0x1d6b\n")?;
    write_setting(config.join("idProduct"), b"0x0104\n")?;
    fs::create_dir(config.join("configs/c.1"))?;
    fs::create_dir(config.join(ACM))?;
    fs::create_dir(config.join(NCM))?;
    symlink(config.join(ACM), config.join("configs/c.1/acm.telemetry"))?;
    symlink(config.join(NCM), config.join("configs/c.1/ncm.diagnostics"))?;
    if attribute(&read_setting(config.join(ACM).join("port_num"))?) != Some("0") {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // Set raw/no-echo on the gadget tty before binding the UDC. Never open
    // ttyHS1, and never permit a host-connected line while echo is enabled.
    let acm = open_acm(sys)?;
    if !allowed_gadget_window() {
        return Ok(None);
    }
    let path = config.join("UDC");
    let binding = match udc::bind(
        || open_setting(&path),
        allowed_gadget_window,
        controller.as_bytes(),
    ) {
        Ok(true) => Binding(path),
        Ok(false) => return Ok(None),
        Err(error) => {
            let _ = observer_stop.set(Stop::Gadget);
            drop(Binding(path));
            return Err(error);
        }
    };
    if !allowed_gadget_window() {
        return Ok(None);
    }
    Ok(Some((acm, binding)))
}

fn read_setting(path: PathBuf) -> io::Result<Vec<u8>> {
    diag_init::early::read_small(
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
            .open(path)?,
        ATTR_MAX,
    )
}

fn open_setting(path: impl AsRef<Path>) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)
}

fn write_setting(path: impl AsRef<Path>, data: &[u8]) -> io::Result<()> {
    udc::write_once(open_setting(path)?, data)
}

fn open_acm(sys: &File) -> io::Result<File> {
    let dev = read_sys(sys, "class/tty/ttyGS0/dev", ATTR_MAX)?;
    let (major, minor) = attribute(&dev)
        .and_then(|text| text.split_once(':'))
        .and_then(|(major, minor)| Some((major.parse::<u32>().ok()?, minor.parse::<u32>().ok()?)))
        .ok_or(io::ErrorKind::InvalidData)?;
    let check = |meta: fs::Metadata| {
        meta.file_type().is_char_device()
            && libc::major(meta.rdev()) == major
            && libc::minor(meta.rdev()) == minor
    };
    if !check(fs::symlink_metadata("/dev/ttyGS0")?) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let acm = OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_NOFOLLOW)
        .open("/dev/ttyGS0")?;
    if !check(acm.metadata()?) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut raw = MaybeUninit::<libc::termios>::uninit();
    // SAFETY: descriptor is the verified gadget tty; tcgetattr initializes raw on success.
    unsafe {
        if libc::tcgetattr(acm.as_raw_fd(), raw.as_mut_ptr()) != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut raw = raw.assume_init();
        libc::cfmakeraw(&mut raw);
        if libc::tcsetattr(acm.as_raw_fd(), libc::TCSANOW, &raw) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(acm)
}

fn usb_state(sys: &File, controller: &str) -> &'static str {
    let path = Path::new("class/udc").join(controller).join("state");
    let raw = read_sys(sys, path, ATTR_MAX);
    match raw.as_deref().ok().and_then(attribute) {
        Some("configured") => "configured",
        Some("suspended") => "suspended",
        Some("not attached") => "not_attached",
        Some("attached" | "powered" | "default" | "addressed" | "reconnecting") => "enumerating",
        _ => "unavailable",
    }
}

fn ncm_state(sys: &File) -> &'static str {
    let Ok(raw) = read_setting(Path::new(CONFIG).join(NCM).join("ifname")) else {
        return "unavailable";
    };
    let Some(name) = attribute(&raw).filter(|name| simple_name(name)) else {
        return "not_registered";
    };
    let path = Path::new("class/net").join(name).join("flags");
    let flags = read_sys(sys, path, ATTR_MAX);
    let flags = flags.as_deref().ok().and_then(|raw| {
        let hex = attribute(raw)?.strip_prefix("0x")?;
        u32::from_str_radix(hex, 16).ok()
    });
    ncm_status(flags)
}
