// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

// Guest-only CDC ACM peer. The physical board gate is never invoked here.

#[cfg(all(target_os = "linux", target_arch = "aarch64", target_endian = "little"))]
mod gadget;
#[cfg(all(target_os = "linux", target_arch = "aarch64", target_endian = "little"))]
#[allow(dead_code)]
mod physical;
#[cfg(all(target_os = "linux", target_arch = "aarch64", target_endian = "little"))]
mod usb_host;

fn main() {
    #[cfg(all(target_os = "linux", target_arch = "aarch64", target_endian = "little"))]
    guest::run();
    #[cfg(not(all(target_os = "linux", target_arch = "aarch64", target_endian = "little")))]
    std::process::exit(126);
}

#[cfg(all(target_os = "linux", target_arch = "aarch64", target_endian = "little"))]
mod guest {
    use std::fs::File;
    use std::io::{self, BufRead, BufReader, Write};
    use std::os::fd::AsRawFd;
    use std::path::Path;
    use std::sync::OnceLock;
    use std::time::Duration;

    use super::{BOOTLOADER_TRIAL, gadget, physical, usb_host};
    use diag_init::early::{
        ROOT_COMPATIBLE, Terminal, boot_environment, console, mount_sys, read_sys,
        refuse_environment,
    };
    use diag_init::policy::{DT_MAX, Stop};

    const IMAGE: &str = if BOOTLOADER_TRIAL {
        "FRICO_ARM64_ACM_BOOTLOADER_V1"
    } else {
        "FRICO_ARM64_ACM_RETURN_V1"
    };
    // Independent wire contract: a drift in the production constant must fail.
    const BEACON: &[u8] = if BOOTLOADER_TRIAL {
        b"FRICO_TRIAL PID1 board=phoenix pid=1 udc=configured return=bootloader\n"
    } else {
        b"FRICO_DIAG PID1 board=phoenix pid=1 udc=configured telemetry=unmeasured\n"
    };
    const REQUEST: &[u8] = if BOOTLOADER_TRIAL {
        b"FRICO_PID1_REBOOT_BOOTLOADER\n"
    } else {
        b"FRICO_PID1_REBOOT_NORMAL\n"
    };

    pub fn run() -> ! {
        if !boot_environment() {
            refuse_environment();
        }
        let mut out = console().expect("fixture console");
        writeln!(out, "FRICO_DIAG IMAGE={IMAGE}").unwrap();
        if let Err(stop) = exchange() {
            let _ = writeln!(out, "FRICO_DIAG STOP={}", stop.code());
            physical::shutdown(0);
        }
        if BOOTLOADER_TRIAL {
            writeln!(
                out,
                "FRICO_ACM_TRIAL beacon=exact normal=ignored request=fragmented detach=confirmed"
            )
            .unwrap();
        } else {
            writeln!(out, "FRICO_ACM_RETURN beacon=exact invalid=ignored echo=none request=fragmented signal=SIGINT detach=confirmed").unwrap();
        }
        physical::shutdown(physical::requested_signal())
    }

    fn exchange() -> Result<(), Stop> {
        let sys = mount_sys()?;
        if read_sys(&sys, ROOT_COMPATIBLE, DT_MAX).as_deref().ok() != Some(b"linux,dummy-virt\0") {
            return Err(Stop::IncompatibleBoard);
        }
        // The dedicated virt kernel has these built in. For a modular guest
        // the runner packs only the ordered USB closure in the initramfs.
        for index in 0..32 {
            let path = format!("/usb-{index}.ko");
            let module = match File::open(&path) {
                Ok(file) => file,
                Err(e) if e.kind() == io::ErrorKind::NotFound => break,
                Err(_) => return Err(Stop::Gadget),
            };
            // SAFETY: the descriptor stays open and the parameter string is empty.
            if unsafe { libc::syscall(libc::SYS_finit_module, module.as_raw_fd(), c"".as_ptr(), 0) }
                != 0
            {
                return Err(usb_host::fixture_fault(&path));
            }
        }
        usb_host::dummy_only().map_err(|_| usb_host::fixture_fault("dummy_identity"))?;
        let root = sys.try_clone().map_err(|_| Stop::Gadget)?;
        let worker =
            std::thread::spawn(move || gadget::report(&root, &Terminal::new(), &OnceLock::new()));
        // The QEMU runner enforces a wall deadline even for a blocked tty or unbind.
        let ncm = loop {
            if worker.is_finished() {
                return Err(usb_host::fixture_fault("early_reporter_exit"));
            }
            if usb_host::configured(&sys)
                && usb_host::is_dummy_host_child(Path::new("/sys/class/tty/ttyACM0"), "cdc_acm")
                && let Some(host) = usb_host::two_ncm_links_down(&sys)?
            {
                break host;
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let mut dev = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        let required = libc::ST_RDONLY | libc::ST_NOEXEC | libc::ST_NOSUID;
        // SAFETY: statvfs initializes the output on success.
        if unsafe { libc::statvfs(c"/dev".as_ptr(), dev.as_mut_ptr()) } != 0
            || unsafe { dev.assume_init() }.f_flag & required != required
        {
            return Err(Stop::Mount);
        }
        let mut peer = BufReader::new(usb_host::open_host::<true>(&sys).map_err(|_| Stop::Gadget)?);
        beacon(&mut peer, true)?;
        let invalid: &[u8] = if BOOTLOADER_TRIAL {
            b"FRICO_PID1_REBOOT_NORMAL\nFRICO_PID1_REBOOT_BOOTLOADER\r\n"
        } else {
            b"FRICO_PID1_REBOOT_NORMAL\r\nFRICO_PID1_REBOOT_BOOTLOADER\n"
        };
        peer.get_mut()
            .write_all(invalid)
            .map_err(|_| Stop::Gadget)?;
        // Allow a full receive tick even if one beacon was already queued.
        beacon(&mut peer, false)?;
        beacon(&mut peer, false)?;
        peer.get_mut()
            .write_all(&REQUEST[..REQUEST.len() - 1])
            .map_err(|_| Stop::Gadget)?;
        beacon(&mut peer, false)?;
        beacon(&mut peer, false)?;
        if physical::requested_signal() != 0 {
            return Err(Stop::Gadget);
        }
        peer.get_mut()
            .write_all(&REQUEST[REQUEST.len() - 1..])
            .map_err(|_| Stop::Gadget)?;
        worker.join().map_err(|_| Stop::Gadget)??;
        let expected = if BOOTLOADER_TRIAL {
            physical::BOOTLOADER_REQUEST
        } else {
            libc::SIGINT
        };
        if physical::requested_signal() != expected {
            return Err(Stop::Gadget);
        }
        drop(peer);
        usb_host::wait_detached(&ncm)
    }

    fn beacon(peer: &mut BufReader<File>, initial: bool) -> Result<(), Stop> {
        let mut line = Vec::new();
        loop {
            match peer.read_until(b'\n', &mut line) {
                Ok(0) => return Err(Stop::Gadget),
                Ok(_) if line == BEACON => return Ok(()),
                Ok(_) if initial && line.starts_with(b"FRICO_DIAG USB ") => line.clear(),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && line.len() < BEACON.len() => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                _ => return Err(usb_host::fixture_fault("unexpected_acm_line")),
            }
        }
    }
}
