// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use frico_diag_init::early::{
    ROOT_COMPATIBLE, Sampler, Terminal, boot_environment, boottime, console, mount_sys,
    mount_virtual, read_small, read_sys, refuse_environment, supervise,
};
use frico_diag_init::policy::{
    ATTR_MAX, Charge, DT_MAX, PMIC, SAMPLE_PERIOD, Stop, TSENS, Temperatures, attribute,
    compatible_tokens, gadget_window,
};

static LAST_PASS_MS: AtomicU64 = AtomicU64::new(0);
static PERMISSION_REVOKED: AtomicBool = AtomicBool::new(false);
static TERMINAL: Terminal = Terminal::new();
static OBSERVER_STOP: OnceLock<Stop> = OnceLock::new();
const DUMMY_HOST: &str = "/sys/devices/platform/dummy_hcd.0";
const DUMMY_UDC: &str = "/sys/devices/platform/dummy_udc.0";
const KNOWN_RECORD: &str = "FRICO_LOOPBACK_PAYLOAD=v1\n";
const PASS: &[u8] = b"FRICO_USB_LOOPBACK ACM=received NCM_HOST=present NCM_GADGET=present NCM_ADMIN=down IP=disabled DETACH=confirmed\n";

fn fixture_fault(code: &str) -> Stop {
    if let Ok(mut output) = console() {
        let line = format!("FRICO_USB_FAILURE={code}\n");
        let _ = output.write_all(line.as_bytes());
    }
    Stop::Gadget
}

pub fn run() -> ! {
    if !boot_environment() {
        refuse_environment();
    }
    supervise(sample, super::MARKER, &TERMINAL, &OBSERVER_STOP);
}

fn sample(sampler: &Sampler) -> Result<(), Stop> {
    let sys = mount_sys()?;
    let dt = read_sys(&sys, ROOT_COMPATIBLE, DT_MAX).map_err(|_| Stop::IncompatibleBoard)?;
    if !compatible_tokens(&dt).is_some_and(|tokens| tokens.eq(["linux,dummy-virt"])) {
        return Err(Stop::IncompatibleBoard);
    }
    dummy_only()?;
    mount_virtual(c"proc", c"/proc", libc::MS_RDONLY | libc::MS_NODEV).map_err(|_| Stop::Mount)?;
    no_ip_or_block()?;
    let mut first = true;
    loop {
        let started = boottime().map_err(|_| Stop::Clock)?;
        let mut temps = Temperatures::default();
        for name in TSENS.into_iter().chain(PMIC) {
            temps.add(name, || Some(b"33000".to_vec()))?;
        }
        temps.finish()?;
        let charge = Charge::check(Some(b"52"), Some(b"Discharging"), Some(b"330"))?;
        sampler.heartbeat(started)?;
        LAST_PASS_MS.store(started.as_millis() as u64, Ordering::Release);
        if first {
            first = false;
            start_workers(&sys, charge)?;
        }
        std::thread::sleep(SAMPLE_PERIOD);
    }
}

fn start_workers(sys: &File, charge: Charge) -> Result<(), Stop> {
    let root = sys.try_clone().map_err(|_| Stop::Gadget)?;
    std::thread::Builder::new()
        .spawn(move || {
            if let Err(stop) = crate::gadget::report(&root, charge, &TERMINAL, &OBSERVER_STOP) {
                if stop == Stop::Gadget {
                    fixture_fault("shared_gadget");
                }
                let _ = OBSERVER_STOP.set(stop);
            }
        })
        .map_err(|_| Stop::Gadget)?;
    let root = sys.try_clone().map_err(|_| Stop::Gadget)?;
    std::thread::Builder::new()
        .spawn(move || {
            if let Err(stop) = check_loopback(&root) {
                let _ = OBSERVER_STOP.set(stop);
            }
        })
        .map_err(|_| Stop::Gadget)?;
    Ok(())
}

fn dummy_only() -> Result<(), Stop> {
    let mut entries = fs::read_dir("/sys/class/udc").map_err(|_| Stop::NoUdc)?;
    let udc = entries
        .next()
        .ok_or(Stop::NoUdc)?
        .map_err(|_| Stop::Gadget)?;
    if udc.file_name() != "dummy_udc.0"
        || entries.next().is_some()
        || !udc
            .path()
            .canonicalize()
            .is_ok_and(|path| path.starts_with(DUMMY_UDC))
        || !driver_is(Path::new(DUMMY_UDC), "dummy_udc")
        || !driver_is(Path::new(DUMMY_HOST), "dummy_hcd")
    {
        return Err(Stop::Gadget);
    }
    Ok(())
}

fn no_ip_or_block() -> Result<(), Stop> {
    match fs::read_dir("/sys/class/block") {
        Ok(mut entries) => {
            if entries.next().is_some() {
                return Err(Stop::BlockDevice);
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return Err(Stop::BlockDevice),
    }
    if [
        "/proc/net/route",
        "/proc/net/ipv6_route",
        "/proc/net/if_inet6",
        "/proc/sys/net/ipv4/ip_forward",
        "/proc/sys/net/ipv6/conf/all/forwarding",
        "/sys/module/bridge",
    ]
    .iter()
    .any(|path| !matches!(fs::symlink_metadata(path), Err(error) if error.kind() == io::ErrorKind::NotFound))
    {
        return Err(Stop::Gadget);
    }
    Ok(())
}

pub fn allowed_gadget_window() -> bool {
    let last = LAST_PASS_MS.load(Ordering::Acquire);
    boottime().is_ok_and(|now| {
        gadget_window(
            now,
            (last != 0).then_some(Duration::from_millis(last)),
            TERMINAL.stopping()
                || OBSERVER_STOP.get().is_some()
                || PERMISSION_REVOKED.load(Ordering::Acquire),
        )
    })
}

pub fn summary(_sys: &File, _charge: Charge) -> String {
    KNOWN_RECORD.into()
}

fn driver_is(path: &Path, driver: &str) -> bool {
    fs::read_link(path.join("driver"))
        .is_ok_and(|path| path.file_name().is_some_and(|name| name == driver))
}

fn is_dummy_host_child(path: &Path, driver: &str) -> bool {
    path.join("device")
        .canonicalize()
        .is_ok_and(|device| device.starts_with(DUMMY_HOST) && driver_is(&device, driver))
}

fn check_loopback(sys: &File) -> Result<(), Stop> {
    let mut acm = None;
    let mut received = Vec::with_capacity(512);
    let mut record_seen = false;
    for _ in 0..100 {
        if TERMINAL.stopping() || OBSERVER_STOP.get().is_some() {
            return Ok(());
        }
        if is_dummy_host_child(Path::new("/sys/class/tty/ttyACM0"), "cdc_acm") {
            if acm.is_none() {
                acm = Some(open_reader(sys).map_err(|_| fixture_fault("acm_open"))?);
            }
            if let Some(reader) = &mut acm {
                let mut chunk = [0; 128];
                match reader.read(&mut chunk) {
                    Ok(size) => {
                        received.extend_from_slice(&chunk[..size]);
                        record_seen |= received
                            .split_inclusive(|&b| b == b'\n')
                            .any(|line| line == KNOWN_RECORD.as_bytes());
                        if received.len() > 512 {
                            return Err(fixture_fault("acm_byte_limit"));
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    Err(_) => return Err(fixture_fault("acm_read")),
                }
            }
        }
        if record_seen
            && configured(sys)
            && let Some(host_ncm) = two_ncm_links_down(sys)?
        {
            no_ip_or_block().map_err(|_| fixture_fault("ip_or_block"))?;
            drop(acm);
            confirm_detach(&host_ncm)?;
            console()
                .and_then(|mut output| output.write_all(PASS))
                .map_err(|_| fixture_fault("pass_output"))?;
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let code = if !configured(sys) {
        "udc_configuration_missing"
    } else if acm.is_none() {
        "acm_host_missing"
    } else if !record_seen {
        "acm_payload_missing"
    } else {
        "ncm_pair_missing"
    };
    Err(fixture_fault(code))
}

fn confirm_detach(host_ncm: &Path) -> Result<(), Stop> {
    PERMISSION_REVOKED.store(true, Ordering::Release);
    TERMINAL.wake_reporter();
    let mut bound = true;
    let mut tty_present = true;
    let mut ncm_present = true;
    for _ in 0..40 {
        let setting = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open("/sys/kernel/config/usb_gadget/frico/UDC")
            .and_then(|file| read_small(file, ATTR_MAX))
            .map_err(|_| fixture_fault("detach_read"))?;
        bound = !matches!(setting.as_slice(), b"" | b"\n");
        // dummy_udc can retain its last reported state after unbind. Use the
        // actual binding and removal of both verified host-side functions.
        tty_present = !missing(Path::new("/sys/class/tty/ttyACM0"));
        ncm_present = !missing(host_ncm);
        if !bound && !tty_present && !ncm_present {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    if bound {
        fixture_fault("detach_binding_set");
    }
    if tty_present {
        fixture_fault("detach_tty_present");
    }
    if ncm_present {
        fixture_fault("detach_ncm_present");
    }
    Err(fixture_fault("detach_timeout"))
}

fn missing(path: &Path) -> bool {
    matches!(fs::symlink_metadata(path), Err(error) if error.kind() == io::ErrorKind::NotFound)
}

fn configured(sys: &File) -> bool {
    read_sys(sys, "class/udc/dummy_udc.0/state", ATTR_MAX)
        .is_ok_and(|raw| attribute(&raw) == Some("configured"))
}

fn two_ncm_links_down(sys: &File) -> Result<Option<PathBuf>, Stop> {
    let ifname = "/sys/kernel/config/usb_gadget/frico/functions/ncm.diagnostics/ifname";
    let Ok(setting) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(ifname)
    else {
        return Ok(None);
    };
    let name = read_small(setting, ATTR_MAX).map_err(|_| fixture_fault("ncm_ifname"))?;
    let Some(gadget) = attribute(&name) else {
        return Ok(None);
    };
    let mut host = None;
    let mut gadget_seen = false;
    let entries = fs::read_dir("/sys/class/net").map_err(|_| fixture_fault("net_class"))?;
    for (index, entry) in entries.enumerate() {
        if index >= 3 {
            return Err(fixture_fault("net_count"));
        }
        let entry = entry.map_err(|_| fixture_fault("net_class"))?;
        let name = entry.file_name();
        let name = name.to_str().ok_or_else(|| fixture_fault("net_class"))?;
        if name == "lo" {
            continue;
        }
        let path = PathBuf::from("class/net").join(name).join("flags");
        let raw = read_sys(sys, &path, ATTR_MAX).map_err(|_| fixture_fault("net_flags"))?;
        let flags = attribute(&raw)
            .and_then(|flags| flags.strip_prefix("0x"))
            .and_then(|hex| u32::from_str_radix(hex, 16).ok())
            .ok_or_else(|| fixture_fault("net_flags"))?;
        if flags & libc::IFF_UP as u32 != 0 {
            return Err(fixture_fault("ncm_admin_up"));
        }
        if name == gadget {
            gadget_seen = true;
        } else if is_dummy_host_child(&entry.path(), "cdc_ncm") {
            host = Some(entry.path());
        } else {
            return Err(fixture_fault("unexpected_net_driver"));
        }
    }
    Ok(host.filter(|_| gadget_seen))
}

fn open_reader(sys: &File) -> io::Result<File> {
    let raw = read_sys(sys, "class/tty/ttyACM0/dev", ATTR_MAX)?;
    let (major, minor) = attribute(&raw)
        .and_then(|value| value.split_once(':'))
        .and_then(|(major, minor)| Some((major.parse::<u32>().ok()?, minor.parse::<u32>().ok()?)))
        .ok_or(io::ErrorKind::InvalidData)?;
    let verify =
        |m: fs::Metadata| m.file_type().is_char_device() && m.rdev() == libc::makedev(major, minor);
    let path = "/dev/ttyACM0";
    if !verify(fs::symlink_metadata(path)?) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let reader = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)?;
    if !verify(reader.metadata()?) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut raw = MaybeUninit::<libc::termios>::uninit();
    // SAFETY: this descriptor is the checked virtual host CDC-ACM tty; only
    // its local termios is set. The fixture never writes to the tty.
    unsafe {
        if libc::tcgetattr(reader.as_raw_fd(), raw.as_mut_ptr()) != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut raw = raw.assume_init();
        libc::cfmakeraw(&mut raw);
        if libc::tcsetattr(reader.as_raw_fd(), libc::TCSANOW, &raw) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(reader)
}
