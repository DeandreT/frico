// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::mem::MaybeUninit;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use diag_init::early::{console, read_small, read_sys};
use diag_init::policy::{ATTR_MAX, Stop, attribute};

const DUMMY_HOST: &str = "/sys/devices/platform/dummy_hcd.0";
const DUMMY_UDC: &str = "/sys/devices/platform/dummy_udc.0";

pub(crate) fn fixture_fault(code: &str) -> Stop {
    if let Ok(mut output) = console() {
        let line = format!("FRICO_USB_FAILURE={code}\n");
        let _ = output.write_all(line.as_bytes());
    }
    Stop::Gadget
}

pub(crate) fn dummy_only() -> Result<(), Stop> {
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

fn driver_is(path: &Path, driver: &str) -> bool {
    fs::read_link(path.join("driver"))
        .is_ok_and(|path| path.file_name().is_some_and(|name| name == driver))
}

pub(crate) fn is_dummy_host_child(path: &Path, driver: &str) -> bool {
    path.join("device")
        .canonicalize()
        .is_ok_and(|device| device.starts_with(DUMMY_HOST) && driver_is(&device, driver))
}

pub(crate) fn wait_detached(host_ncm: &Path) -> Result<(), Stop> {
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

pub(crate) fn configured(sys: &File) -> bool {
    read_sys(sys, "class/udc/dummy_udc.0/state", ATTR_MAX)
        .is_ok_and(|raw| attribute(&raw) == Some("configured"))
}

pub(crate) fn two_ncm_links_down(sys: &File) -> Result<Option<PathBuf>, Stop> {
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

pub(crate) fn open_host<const WRITE: bool>(sys: &File) -> io::Result<File> {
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
        .write(WRITE)
        .custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)?;
    if !verify(reader.metadata()?) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut raw = MaybeUninit::<libc::termios>::uninit();
    // SAFETY: this descriptor is the checked virtual host CDC-ACM tty; only its local termios is set.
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
