// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

use crate::usb_host::{
    configured, dummy_only, fixture_fault, is_dummy_host_child, open_host, two_ncm_links_down,
    wait_detached,
};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use diag_init::early::{
    ROOT_COMPATIBLE, Sampler, Terminal, boot_environment, boottime, console, mount_sys,
    mount_virtual, read_sys, refuse_environment, supervise,
};
use diag_init::policy::{
    Charge, DT_MAX, PMIC, SAMPLE_PERIOD, Stop, TSENS, Temperatures, compatible_tokens,
};

static PERMISSION_REVOKED: AtomicBool = AtomicBool::new(false);
static TERMINAL: Terminal = Terminal::new();
static OBSERVER_STOP: OnceLock<Stop> = OnceLock::new();
const KNOWN_RECORD: &str = "FRICO_LOOPBACK_PAYLOAD=v1\n";
pub const PRODUCT: &str = "Frico virtual loopback";
pub const LOG_USB: bool = true;
pub const RECEIPT: &str = KNOWN_RECORD;
pub const UDC_ATTEMPTS: usize = 5;

// The dummy host fixture observes only its synthetic output.
pub(crate) struct AcmInput;

impl AcmInput {
    pub const READ: bool = false;
    pub fn new() -> Self {
        Self
    }
    pub fn before_report(&mut self, _: &mut File, _: &str) -> Result<(), Stop> {
        Ok(())
    }
    pub fn beacon_sent(&mut self) {}
}
const PASS: &[u8] = b"FRICO_USB_LOOPBACK ACM=received NCM_HOST=present NCM_GADGET=present NCM_ADMIN=down IP=disabled DETACH=confirmed\n";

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
        Charge::check(Some(b"52"), Some(b"Discharging"), Some(b"330"))?;
        sampler.heartbeat(started)?;
        if first {
            first = false;
            start_workers(&sys)?;
        }
        std::thread::sleep(SAMPLE_PERIOD);
    }
}

fn start_workers(sys: &File) -> Result<(), Stop> {
    let root = sys.try_clone().map_err(|_| Stop::Gadget)?;
    std::thread::Builder::new()
        .spawn(move || {
            if let Err(stop) = crate::gadget::report(&root, &TERMINAL, &OBSERVER_STOP) {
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
    TERMINAL.allowed(&OBSERVER_STOP, boottime) && !PERMISSION_REVOKED.load(Ordering::Acquire)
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
                acm = Some(open_host::<false>(sys).map_err(|_| fixture_fault("acm_open"))?);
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
            PERMISSION_REVOKED.store(true, Ordering::Release);
            TERMINAL.wake_reporter();
            wait_detached(&host_ncm)?;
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
