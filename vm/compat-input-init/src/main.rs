// SPDX-License-Identifier: MIT
//! PID 1 for the isolated ARM64 QEMU `PR_SET_COMPAT_INPUT` / `evdev` ABI probe.
//!
//! Creates a task-owned virtual `uinput` gamepad inside a network-free QEMU
//! `virt` guest and measures real `prctl` state alongside `evdev` record sizes,
//! payloads, short read/write controls, `EVIOCSFF` 44-vs-48-byte sizing, and
//! `EVIOCSMASK` alignment across `disabled -> enabled -> disabled`.

mod abi;

#[cfg(test)]
mod tests;

use abi::*;
use std::ffi::{CStr, CString};
use std::fs;
use std::io::{self, Read, Write};
use std::mem::MaybeUninit;
use std::path::Path;
use std::process::ExitCode;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const DEVICE_NAME: &str = "frico-compat-input-probe";
const DEVICE_VENDOR: u16 = 0x1234;
const DEVICE_PRODUCT: u16 = 0x5678;
const DEVICE_VERSION: u16 = 1;

fn last_errno() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn sys_prctl(option: u32, arg2: u64) -> (i64, i32) {
    // SAFETY: Direct Linux prctl syscall with scalar arguments.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_prctl,
            option as libc::c_ulong,
            arg2 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    } as i64;
    if ret < 0 {
        (-1, last_errno())
    } else {
        (ret, 0)
    }
}

fn sys_ioctl_ptr<T>(fd: libc::c_int, req: u32, arg: *mut T) -> (i64, i32) {
    // SAFETY: Caller supplies a valid fd and properly sized buffer for `req`.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_ioctl,
            fd as libc::c_long,
            req as libc::c_ulong,
            arg as libc::c_ulong,
        )
    } as i64;
    if ret < 0 {
        (-1, last_errno())
    } else {
        (ret, 0)
    }
}

fn sys_ioctl_val(fd: libc::c_int, req: u32, val: usize) -> (i64, i32) {
    // SAFETY: Direct Linux ioctl syscall with integer argument.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_ioctl,
            fd as libc::c_long,
            req as libc::c_ulong,
            val as libc::c_ulong,
        )
    } as i64;
    if ret < 0 {
        (-1, last_errno())
    } else {
        (ret, 0)
    }
}

fn raw_read(fd: libc::c_int, buf: &mut [u8]) -> (isize, i32) {
    // SAFETY: `buf` is valid for `buf.len()` writable bytes.
    let ret = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
    if ret < 0 {
        (-1, last_errno())
    } else {
        (ret, 0)
    }
}

fn raw_write(fd: libc::c_int, buf: &[u8]) -> (isize, i32) {
    // SAFETY: `buf` is valid for `buf.len()` readable bytes.
    let ret = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
    if ret < 0 {
        (-1, last_errno())
    } else {
        (ret, 0)
    }
}

struct OwnedFd(libc::c_int);

impl OwnedFd {
    fn as_raw(&self) -> libc::c_int {
        self.0
    }
}

impl Drop for OwnedFd {
    fn drop(&mut self) {
        // SAFETY: Owned valid file descriptor.
        unsafe {
            libc::close(self.0);
        }
    }
}

fn open_dev(path: &str) -> Result<OwnedFd, i32> {
    let cpath = CString::new(path).map_err(|_| libc::EINVAL)?;
    // SAFETY: Valid NUL-terminated path with O_RDWR | O_NONBLOCK | O_CLOEXEC.
    let fd = unsafe {
        libc::open(
            cpath.as_ptr(),
            libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        Err(last_errno())
    } else {
        Ok(OwnedFd(fd))
    }
}

fn poll_readable(fd: libc::c_int, timeout_ms: i32) -> Result<bool, i32> {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: Single valid pollfd entry.
    let ret = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
    if ret < 0 {
        Err(last_errno())
    } else {
        Ok(ret > 0 && (pfd.revents & libc::POLLIN) != 0)
    }
}

fn mount_ignore_err(src: &CStr, target: &CStr, fstype: &CStr) {
    let _ = fs::create_dir_all(target.to_string_lossy().as_ref());
    // SAFETY: Static NUL-terminated strings, null mount data.
    unsafe {
        libc::mount(
            src.as_ptr(),
            target.as_ptr(),
            fstype.as_ptr(),
            0,
            core::ptr::null(),
        );
    }
}

fn read_bounded(path: &Path, cap: usize) -> Option<Vec<u8>> {
    let f = fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    f.take((cap + 1) as u64).read_to_end(&mut buf).ok()?;
    (buf.len() <= cap).then_some(buf)
}

fn is_qemu_virt_guest() -> bool {
    let Some(bytes) = read_bounded(Path::new("/sys/firmware/devicetree/base/compatible"), 256)
    else {
        return false;
    };
    bytes.split(|&b| b == 0).any(|id| id == b"linux,dummy-virt")
}

fn read_nonce() -> String {
    let Some(bytes) = read_bounded(Path::new("/probe-nonce"), 64) else {
        return "none".to_string();
    };
    let text = String::from_utf8_lossy(&bytes).trim().to_string();
    if (4..=64).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        text
    } else {
        "none".to_string()
    }
}

fn sanitize_token(raw: &str) -> String {
    let s: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_graphic() && c != '=' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if s.is_empty() {
        "unknown".to_string()
    } else {
        s
    }
}

fn emit_kernel_identity(out: &mut impl Write, nonce: &str) {
    let mut uts = MaybeUninit::<libc::utsname>::zeroed();
    // SAFETY: Valid utsname pointer.
    if unsafe { libc::uname(uts.as_mut_ptr()) } != 0 {
        let _ = writeln!(out, "FRICO_COMPAT_INPUT {nonce} kernel error=uname_failed");
        return;
    }
    // SAFETY: uname succeeded.
    let uts = unsafe { uts.assume_init() };
    let field = |arr: &[libc::c_char]| -> String {
        // SAFETY: uname populates NUL-terminated strings.
        let s = unsafe { CStr::from_ptr(arr.as_ptr()) }.to_string_lossy();
        sanitize_token(&s)
    };
    let _ = writeln!(
        out,
        "FRICO_COMPAT_INPUT {nonce} kernel sys={} release={} machine={} version={}",
        field(&uts.sysname),
        field(&uts.release),
        field(&uts.machine),
        field(&uts.version),
    );
}

enum WorkerCmd {
    Inject {
        key_val: i32,
        axis_val: i32,
        ack: mpsc::Sender<Result<(usize, i64, i32), i32>>,
    },
    FinishPhase {
        ack: mpsc::Sender<Result<PhaseFfStats, i32>>,
    },
    Stop {
        ack: mpsc::Sender<WorkerStats>,
    },
}

#[derive(Clone, Copy, Debug, Default)]
struct WorkerStats {
    ff_uploads: u32,
    ff_erases: u32,
    ff_playbacks: u32,
}

struct UinputWorker {
    sysname: String,
    event_name: String,
    producer_prctl_get: i64,
    producer_prctl_errno: i32,
    cmd_tx: mpsc::Sender<WorkerCmd>,
    cmd_efd: libc::c_int,
    handle: Option<thread::JoinHandle<()>>,
}

impl UinputWorker {
    fn spawn() -> Result<Self, String> {
        let (ready_tx, ready_rx) =
            mpsc::channel::<Result<(String, String, i64, i32, libc::c_int), String>>();
        let (cmd_tx, cmd_rx) = mpsc::channel::<WorkerCmd>();

        let handle = thread::spawn(move || {
            let setup = setup_uinput_device();
            let (uinput_fd, sysname, event_name, prod_get, prod_errno, cmd_efd) = match setup {
                Ok(v) => v,
                Err(err) => {
                    let _ = ready_tx.send(Err(err));
                    return;
                }
            };
            let _ = ready_tx.send(Ok((sysname, event_name, prod_get, prod_errno, cmd_efd)));
            run_uinput_worker(uinput_fd, cmd_efd, cmd_rx);
        });

        let (sysname, event_name, producer_prctl_get, producer_prctl_errno, cmd_efd) = ready_rx
            .recv_timeout(Duration::from_secs(5))
            .map_err(|_| "uinput_worker_init_timeout".to_string())??;

        Ok(Self {
            sysname,
            event_name,
            producer_prctl_get,
            producer_prctl_errno,
            cmd_tx,
            cmd_efd,
            handle: Some(handle),
        })
    }

    fn kick(&self) {
        let one: u64 = 1;
        // SAFETY: Valid 8-byte eventfd write.
        unsafe {
            libc::write(self.cmd_efd, (&one as *const u64).cast(), 8);
        }
    }

    fn inject(&self, key_val: i32, axis_val: i32) -> Result<(usize, i64, i32), String> {
        let (ack_tx, ack_rx) = mpsc::channel();
        self.cmd_tx
            .send(WorkerCmd::Inject {
                key_val,
                axis_val,
                ack: ack_tx,
            })
            .map_err(|_| "uinput_worker_channel_closed".to_string())?;
        self.kick();
        ack_rx
            .recv_timeout(Duration::from_secs(3))
            .map_err(|_| "uinput_inject_timeout".to_string())?
            .map_err(|e| format!("uinput_inject_errno_{}", errno_name(e)))
    }

    fn finish_phase(&self) -> Result<PhaseFfStats, String> {
        let (ack_tx, ack_rx) = mpsc::channel();
        self.cmd_tx
            .send(WorkerCmd::FinishPhase { ack: ack_tx })
            .map_err(|_| "uinput_worker_gone".to_string())?;
        self.kick();
        ack_rx
            .recv_timeout(Duration::from_secs(3))
            .map_err(|_| "uinput_flush_timeout".to_string())?
            .map_err(|e| format!("uinput_flush_errno_{}", errno_name(e)))
    }

    fn stop(mut self) -> WorkerStats {
        let (ack_tx, ack_rx) = mpsc::channel();
        if self.cmd_tx.send(WorkerCmd::Stop { ack: ack_tx }).is_ok() {
            self.kick();
        }
        let stats = ack_rx
            .recv_timeout(Duration::from_secs(3))
            .unwrap_or_default();
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        stats
    }
}

fn setup_uinput_device() -> Result<(libc::c_int, String, String, i64, i32, libc::c_int), String> {
    let (prod_get, prod_errno) = sys_prctl(PR_GET_COMPAT_INPUT, 0);
    let uinput_owned =
        open_dev("/dev/uinput").map_err(|e| format!("open_uinput_{}", errno_name(e)))?;
    let uinput_fd = uinput_owned.as_raw();

    let configure = || -> Result<(String, String), String> {
        for (req, val, label) in [
            (UI_SET_EVBIT, EV_KEY as usize, "set_ev_key"),
            (UI_SET_EVBIT, EV_ABS as usize, "set_ev_abs"),
            (UI_SET_EVBIT, EV_FF as usize, "set_ev_ff"),
            (UI_SET_KEYBIT, BTN_SOUTH as usize, "set_btn_south"),
            (UI_SET_KEYBIT, BTN_EAST as usize, "set_btn_east"),
            (UI_SET_ABSBIT, ABS_X as usize, "set_abs_x"),
            (UI_SET_FFBIT, FF_RUMBLE as usize, "set_ff_rumble"),
        ] {
            let (r, e) = sys_ioctl_val(uinput_fd, req, val);
            if r < 0 {
                return Err(format!("{label}_{}", errno_name(e)));
            }
        }

        let mut abs_setup = UinputAbsSetup {
            code: ABS_X,
            _pad: 0,
            absinfo: InputAbsinfo {
                value: 0,
                minimum: -32768,
                maximum: 32767,
                fuzz: 0,
                flat: 0,
                resolution: 0,
            },
        };
        let (r, e) = sys_ioctl_ptr(uinput_fd, UI_ABS_SETUP, &mut abs_setup);
        if r < 0 {
            return Err(format!("ui_abs_setup_{}", errno_name(e)));
        }

        let mut name_buf = [0u8; 80];
        let name_bytes = DEVICE_NAME.as_bytes();
        name_buf[..name_bytes.len()].copy_from_slice(name_bytes);
        let mut dev_setup = UinputSetup {
            id: InputId {
                bustype: BUS_VIRTUAL,
                vendor: DEVICE_VENDOR,
                product: DEVICE_PRODUCT,
                version: DEVICE_VERSION,
            },
            name: name_buf,
            ff_effects_max: 2,
        };
        let (r, e) = sys_ioctl_ptr(uinput_fd, UI_DEV_SETUP, &mut dev_setup);
        if r < 0 {
            return Err(format!("ui_dev_setup_{}", errno_name(e)));
        }

        let (r, e) = sys_ioctl_val(uinput_fd, UI_DEV_CREATE, 0);
        if r < 0 {
            return Err(format!("ui_dev_create_{}", errno_name(e)));
        }

        let mut sys_buf = [0u8; 64];
        let (r, e) = sys_ioctl_ptr(
            uinput_fd,
            ui_get_sysname(sys_buf.len()),
            sys_buf.as_mut_ptr(),
        );
        if r < 0 {
            return Err(format!("ui_get_sysname_{}", errno_name(e)));
        }
        let end = sys_buf
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(sys_buf.len());
        let sysname = String::from_utf8_lossy(&sys_buf[..end]).to_string();
        if !sysname.starts_with("input") || !sysname.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(format!("unexpected_sysname_{}", sanitize_token(&sysname)));
        }

        let event_name = wait_for_event_node(&sysname)?;
        Ok((sysname, event_name))
    };

    let (sysname, event_name) = configure()?;

    // SAFETY: Standard Linux eventfd creation.
    let cmd_efd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
    if cmd_efd < 0 {
        let err = last_errno();
        let _ = sys_ioctl_val(uinput_fd, UI_DEV_DESTROY, 0);
        return Err(format!("eventfd_{}", errno_name(err)));
    }
    core::mem::forget(uinput_owned);

    Ok((
        uinput_fd, sysname, event_name, prod_get, prod_errno, cmd_efd,
    ))
}

fn wait_for_event_node(sysname: &str) -> Result<String, String> {
    let sys_dir = format!("/sys/devices/virtual/input/{sysname}");
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if let Ok(entries) = fs::read_dir(&sys_dir) {
            let mut found = Vec::new();
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if let Some(rest) = name.strip_prefix("event")
                    && !rest.is_empty()
                    && rest.bytes().all(|b| b.is_ascii_digit())
                {
                    found.push(name);
                }
            }
            if found.len() == 1 {
                let dev_path = format!("/dev/input/{}", found[0]);
                if Path::new(&dev_path).exists() {
                    return Ok(found.remove(0));
                }
            } else if found.len() > 1 {
                return Err("multiple_event_nodes".to_string());
            }
        }
        thread::sleep(Duration::from_millis(10));
    }
    Err("event_node_timeout".to_string())
}

fn drain_uinput_events(uinput_fd: libc::c_int, phase: &mut PhaseFfStats, stats: &mut WorkerStats) {
    let mut buf = [0u8; 24];
    loop {
        let (n, e) = raw_read(uinput_fd, &mut buf);
        if n != 24 {
            if n < 0 && e == libc::EAGAIN {
                break;
            }
            break;
        }
        if let Some(ev) = InputEvent64::from_le_bytes(&buf) {
            if ev.ev_type == EV_UINPUT && ev.code == UI_FF_UPLOAD {
                let mut up = UinputFfUpload {
                    request_id: ev.value as u32,
                    retval: 0,
                    effect: FfEffect64::default(),
                    old: FfEffect64::default(),
                };
                if sys_ioctl_ptr(uinput_fd, UI_BEGIN_FF_UPLOAD, &mut up).0 == 0 {
                    let matched = ff_effect64_matches_rumble(
                        &up.effect,
                        FF_TEST_STRONG,
                        FF_TEST_WEAK,
                        FF_TEST_LENGTH_MS,
                    );
                    let eff_id = i32::from(up.effect.id);
                    up.retval = 0;
                    if sys_ioctl_ptr(uinput_fd, UI_END_FF_UPLOAD, &mut up).0 == 0 {
                        phase.uploads += 1;
                        stats.ff_uploads += 1;
                        if phase.uploads == 1 {
                            phase.upload_fields_ok = matched;
                            phase.uploaded_id = eff_id;
                        } else {
                            phase.upload_fields_ok = false;
                        }
                    }
                }
            } else if ev.ev_type == EV_UINPUT && ev.code == UI_FF_ERASE {
                let mut er = UinputFfErase {
                    request_id: ev.value as u32,
                    retval: 0,
                    effect_id: 0,
                };
                if sys_ioctl_ptr(uinput_fd, UI_BEGIN_FF_ERASE, &mut er).0 == 0 {
                    let eff_id = er.effect_id as i32;
                    er.retval = 0;
                    if sys_ioctl_ptr(uinput_fd, UI_END_FF_ERASE, &mut er).0 == 0 {
                        phase.erases += 1;
                        stats.ff_erases += 1;
                        if phase.erases == 1 {
                            phase.erased_id = eff_id;
                        }
                    }
                }
            } else if ev.ev_type == EV_FF {
                stats.ff_playbacks += 1;
                if phase.uploaded_id >= 0 && i32::from(ev.code) == phase.uploaded_id {
                    if ev.value == 1 {
                        phase.play_starts += 1;
                    } else if ev.value == 0 {
                        phase.play_stops += 1;
                    } else {
                        phase.play_other += 1;
                    }
                } else {
                    phase.play_other += 1;
                }
            }
        }
    }
}

fn run_uinput_worker(
    uinput_fd: libc::c_int,
    cmd_efd: libc::c_int,
    cmd_rx: mpsc::Receiver<WorkerCmd>,
) {
    let mut stats = WorkerStats::default();
    let mut phase_ff = PhaseFfStats::default();

    let stop_ack: mpsc::Sender<WorkerStats> = 'outer: loop {
        let mut pfds = [
            libc::pollfd {
                fd: uinput_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: cmd_efd,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: Two valid pollfd entries.
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, 200) };
        if rc < 0 && last_errno() == libc::EINTR {
            continue;
        }

        if (pfds[0].revents & libc::POLLIN) != 0 {
            drain_uinput_events(uinput_fd, &mut phase_ff, &mut stats);
        }

        if (pfds[1].revents & libc::POLLIN) != 0 {
            let mut counter = [0u8; 8];
            let _ = raw_read(cmd_efd, &mut counter);
        }

        while let Ok(cmd) = cmd_rx.try_recv() {
            match cmd {
                WorkerCmd::Inject {
                    key_val,
                    axis_val,
                    ack,
                } => {
                    let (prod_get, prod_errno) = sys_prctl(PR_GET_COMPAT_INPUT, 0);
                    let mut packet = [0u8; 72];
                    packet[0..24].copy_from_slice(
                        &InputEvent64::new(EV_KEY, BTN_SOUTH, key_val).to_le_bytes(),
                    );
                    packet[24..48]
                        .copy_from_slice(&InputEvent64::new(EV_ABS, ABS_X, axis_val).to_le_bytes());
                    packet[48..72]
                        .copy_from_slice(&InputEvent64::new(EV_SYN, SYN_REPORT, 0).to_le_bytes());
                    let (n, e) = raw_write(uinput_fd, &packet);
                    let res = if n == 72 {
                        Ok((72, prod_get, prod_errno))
                    } else if n < 0 {
                        Err(e)
                    } else {
                        Err(libc::EIO)
                    };
                    let _ = ack.send(res);
                }
                WorkerCmd::FinishPhase { ack } => {
                    drain_uinput_events(uinput_fd, &mut phase_ff, &mut stats);
                    let syn = InputEvent64::new(EV_SYN, SYN_REPORT, 0).to_le_bytes();
                    let (n, e) = raw_write(uinput_fd, &syn);
                    let completed = core::mem::take(&mut phase_ff);
                    let res = if n == 24 {
                        Ok(completed)
                    } else if n < 0 {
                        Err(e)
                    } else {
                        Err(libc::EIO)
                    };
                    let _ = ack.send(res);
                }
                WorkerCmd::Stop { ack } => {
                    drain_uinput_events(uinput_fd, &mut phase_ff, &mut stats);
                    break 'outer ack;
                }
            }
        }
    };

    let _ = sys_ioctl_val(uinput_fd, UI_DEV_DESTROY, 0);
    // SAFETY: Closing owned fds.
    unsafe {
        libc::close(uinput_fd);
        libc::close(cmd_efd);
    }
    let _ = stop_ack.send(stats);
}

fn verify_evdev_identity(evdev_fd: libc::c_int) -> Result<(String, InputId), String> {
    let mut id = InputId::default();
    let (r, e) = sys_ioctl_ptr(evdev_fd, EVIOCGID, &mut id);
    if r < 0 {
        return Err(format!("eviocgid_{}", errno_name(e)));
    }
    let mut name_buf = [0u8; 64];
    let (r, e) = sys_ioctl_ptr(evdev_fd, eviocgname(name_buf.len()), name_buf.as_mut_ptr());
    if r < 0 {
        return Err(format!("eviocgname_{}", errno_name(e)));
    }
    let end = name_buf
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(name_buf.len());
    let name = String::from_utf8_lossy(&name_buf[..end]).to_string();
    if name != DEVICE_NAME
        || id.bustype != BUS_VIRTUAL
        || id.vendor != DEVICE_VENDOR
        || id.product != DEVICE_PRODUCT
        || id.version != DEVICE_VERSION
    {
        return Err(format!("evdev_identity_mismatch_{}", sanitize_token(&name)));
    }
    Ok((name, id))
}

fn drain_evdev(evdev_fd: libc::c_int) {
    let mut trash = [0u8; 512];
    loop {
        let (n, e) = raw_read(evdev_fd, &mut trash);
        if n <= 0 {
            if n < 0 && e == libc::EAGAIN {
                break;
            }
            break;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_phase(
    out: &mut impl Write,
    nonce: &str,
    phase_name: &str,
    set_arg: Option<u64>,
    key_val: i32,
    axis_val: i32,
    worker: &UinputWorker,
    evdev_path: &str,
) -> Result<PhaseOutcome, String> {
    let (prctl_set_skipped, set_ret_str, prctl_set_ok, prctl_set_errno) = match set_arg {
        None => (true, "skip".to_string(), true, 0),
        Some(v) => {
            let (r, e) = sys_prctl(PR_SET_COMPAT_INPUT, v);
            (false, r.to_string(), r == 0, e)
        }
    };
    let (prctl_get_val, prctl_get_errno) = sys_prctl(PR_GET_COMPAT_INPUT, 0);

    // Open an independent evdev descriptor for this phase so prior EV_FF writes
    // never leave an unsynced event buffered across phase boundaries.
    let evdev_owned =
        open_dev(evdev_path).map_err(|e| format!("open_evdev_{phase_name}_{}", errno_name(e)))?;
    let evdev_fd = evdev_owned.as_raw();
    let mut clk: libc::c_int = libc::CLOCK_MONOTONIC;
    let (clk_ret, clk_errno) = sys_ioctl_ptr(evdev_fd, EVIOCSCLOCKID, &mut clk);
    if clk_ret < 0 {
        return Err(format!(
            "eviocsclockid_{phase_name}_{}",
            errno_name(clk_errno)
        ));
    }
    drain_evdev(evdev_fd);

    let expected = [
        EventTriple {
            ev_type: EV_KEY,
            code: BTN_SOUTH,
            value: key_val,
        },
        EventTriple {
            ev_type: EV_ABS,
            code: ABS_X,
            value: axis_val,
        },
        EventTriple {
            ev_type: EV_SYN,
            code: SYN_REPORT,
            value: 0,
        },
    ];

    let (_, producer_prctl_get, producer_prctl_errno) = worker.inject(key_val, axis_val)?;
    if !poll_readable(evdev_fd, 2000).map_err(|e| format!("poll_{}", errno_name(e)))? {
        return Err(format!("evdev_read_timeout_{phase_name}"));
    }

    let mut raw_packet: Vec<u8> = Vec::with_capacity(128);
    let mut buf16 = [0u8; 16];
    let (short_read16_ret, short_read16_errno) = raw_read(evdev_fd, &mut buf16);
    if short_read16_ret > 0 {
        raw_packet.extend_from_slice(&buf16[..short_read16_ret as usize]);
    }

    let mut bulk_read_bytes: usize = 0;
    let mut buf512 = [0u8; 512];
    let read_deadline = Instant::now() + Duration::from_millis(250);
    loop {
        let (n, e) = raw_read(evdev_fd, &mut buf512);
        if n > 0 {
            let take = (n as usize).min(1024_usize.saturating_sub(raw_packet.len()));
            raw_packet.extend_from_slice(&buf512[..take]);
            bulk_read_bytes += n as usize;
            continue;
        }
        if n < 0 && e == libc::EAGAIN {
            if raw_packet.len() >= 48 || Instant::now() >= read_deadline {
                break;
            }
            if poll_readable(evdev_fd, 25).unwrap_or(false) {
                continue;
            }
            break;
        }
        return Err(format!("evdev_bulk_read_{phase_name}_{}", errno_name(e)));
    }

    let (event_abi, as24, rem24, as16, rem16) = classify_event_packet(&raw_packet, &expected);

    // Force-feedback upload sizing check: 44-byte i386 compat vs 48-byte arm64 native.
    let mut ff32 = FfEffect32::rumble(FF_TEST_STRONG, FF_TEST_WEAK, FF_TEST_LENGTH_MS);
    let (ff44_ret, ff44_errno) = sys_ioctl_ptr(evdev_fd, EVIOCSFF_32, &mut ff32);
    let ff44_ok = ff44_ret == 0;
    let ff44_id = ff32.id;

    let mut ff64 = FfEffect64::rumble(FF_TEST_STRONG, FF_TEST_WEAK, FF_TEST_LENGTH_MS);
    let (ff48_ret, ff48_errno) = sys_ioctl_ptr(evdev_fd, EVIOCSFF_64, &mut ff64);
    let ff48_ok = ff48_ret == 0;
    let ff48_id = ff64.id;

    let active_ff_id: Option<u16> = if ff48_ok && ff48_id >= 0 {
        Some(ff48_id as u16)
    } else if ff44_ok && ff44_id >= 0 {
        Some(ff44_id as u16)
    } else {
        None
    };

    // Write controls: 16-byte i386 input_event vs 24-byte arm64 input_event.
    let (ev_type, ev_code) = match active_ff_id {
        Some(id) => (EV_FF, id),
        None => (EV_SYN, SYN_REPORT),
    };
    let ev16_bytes = InputEvent32::new(ev_type, ev_code, 1).to_le_bytes();
    let (write16_ret, write16_errno) = raw_write(evdev_fd, &ev16_bytes);
    let ev24_bytes = InputEvent64::new(ev_type, ev_code, 1).to_le_bytes();
    let (write24_ret, write24_errno) = raw_write(evdev_fd, &ev24_bytes);

    let (ff_rm_ret_str, ff_rm_ok, ff_rm_errno) =
        match (ff44_ok && ff44_id >= 0, ff48_ok && ff48_id >= 0) {
            (true, false) => {
                let (r, e) = sys_ioctl_val(evdev_fd, EVIOCRMFF, ff44_id as usize);
                (r.to_string(), r == 0, e)
            }
            (false, true) => {
                let (r, e) = sys_ioctl_val(evdev_fd, EVIOCRMFF, ff48_id as usize);
                (r.to_string(), r == 0, e)
            }
            (true, true) => {
                let (r1, e1) = sys_ioctl_val(evdev_fd, EVIOCRMFF, ff44_id as usize);
                let (r2, e2) = sys_ioctl_val(evdev_fd, EVIOCRMFF, ff48_id as usize);
                if r1 != 0 {
                    (r1.to_string(), false, e1)
                } else {
                    (r2.to_string(), r2 == 0, e2)
                }
            }
            (false, false) => ("skip".to_string(), false, 0),
        };

    // EVIOCSMASK alignment check on an independent evdev fd targeting EV_REL.
    let mask_owned =
        open_dev(evdev_path).map_err(|e| format!("open_mask_fd_{phase_name}_{}", errno_name(e)))?;
    let mask_fd = mask_owned.as_raw();
    let mask_bytes = [0xffu8; 8];
    let mut mask4 = InputMask {
        ev_type: EV_REL as u32,
        codes_size: 4,
        codes_ptr: mask_bytes.as_ptr() as u64,
    };
    let (mask4_ret, mask4_errno) = sys_ioctl_ptr(mask_fd, EVIOCSMASK, &mut mask4);
    let mut mask8 = InputMask {
        ev_type: EV_REL as u32,
        codes_size: 8,
        codes_ptr: mask_bytes.as_ptr() as u64,
    };
    let (mask8_ret, mask8_errno) = sys_ioctl_ptr(mask_fd, EVIOCSMASK, &mut mask8);
    drop(mask_owned);
    drop(evdev_owned);
    // Drain uinput FF/playback events for this phase and flush any unsynced EV_FF entry.
    let uinput_ff = worker.finish_phase()?;

    let _ = writeln!(
        out,
        "FRICO_COMPAT_INPUT {nonce} phase name={phase_name} \
set_ret={set_ret_str} set_errno={} get_ret={prctl_get_val} get_errno={} \
producer_get_ret={producer_prctl_get} producer_get_errno={} \
expected={} short_read16_ret={short_read16_ret} short_read16_errno={} \
bulk_read_bytes={bulk_read_bytes} raw_bytes={} event_abi={} \
as24_count={} as24_rem={rem24} as24={} \
as16_count={} as16_rem={rem16} as16={} \
write16_ret={write16_ret} write16_errno={} write24_ret={write24_ret} write24_errno={} \
ff44_ret={ff44_ret} ff44_errno={} ff44_id={ff44_id} \
ff48_ret={ff48_ret} ff48_errno={} ff48_id={ff48_id} \
ff_rm_ret={ff_rm_ret_str} ff_rm_errno={} \
uinput_ff_uploads={} uinput_ff_fields_ok={} uinput_ff_upload_id={} \
uinput_ff_erases={} uinput_ff_erase_id={} \
uinput_ff_play_starts={} uinput_ff_play_stops={} uinput_ff_play_other={} \
mask4_ret={mask4_ret} mask4_errno={} mask8_ret={mask8_ret} mask8_errno={}",
        errno_name(prctl_set_errno),
        errno_name(prctl_get_errno),
        errno_name(producer_prctl_errno),
        format_triples(&expected),
        errno_name(short_read16_errno),
        raw_packet.len(),
        event_abi.as_str(),
        as24.len(),
        format_triples(&as24),
        as16.len(),
        format_triples(&as16),
        errno_name(write16_errno),
        errno_name(write24_errno),
        errno_name(ff44_errno),
        errno_name(ff48_errno),
        errno_name(ff_rm_errno),
        uinput_ff.uploads,
        u8::from(uinput_ff.upload_fields_ok),
        uinput_ff.uploaded_id,
        uinput_ff.erases,
        uinput_ff.erased_id,
        uinput_ff.play_starts,
        uinput_ff.play_stops,
        uinput_ff.play_other,
        errno_name(mask4_errno),
        errno_name(mask8_errno),
    );

    Ok(PhaseOutcome {
        prctl_set_skipped,
        prctl_set_ok,
        prctl_set_errno,
        prctl_get_val,
        prctl_get_errno,
        producer_prctl_get,
        producer_prctl_errno,
        expected_count: expected.len(),
        short_read16_ret,
        short_read16_errno,
        bulk_read_bytes,
        raw_bytes: raw_packet.len(),
        event_abi,
        write16_ret,
        write16_errno,
        write24_ret,
        write24_errno,
        ff44_ok,
        ff44_errno,
        ff44_id,
        ff48_ok,
        ff48_errno,
        ff48_id,
        ff_rm_ok,
        ff_rm_errno,
        uinput_ff,
        mask4_ok: mask4_ret == 0,
        mask4_errno,
        mask8_ok: mask8_ret == 0,
        mask8_errno,
    })
}

fn run_probe(out: &mut impl Write, nonce: &str) -> Result<(), String> {
    emit_kernel_identity(out, nonce);

    let worker = UinputWorker::spawn()?;
    let evdev_path = format!("/dev/input/{}", worker.event_name);
    let probe_fd = match open_dev(&evdev_path) {
        Ok(fd) => fd,
        Err(e) => {
            let _ = worker.stop();
            return Err(format!("open_evdev_{}", errno_name(e)));
        }
    };

    let (name, id) = match verify_evdev_identity(probe_fd.as_raw()) {
        Ok(v) => v,
        Err(err) => {
            drop(probe_fd);
            let _ = worker.stop();
            return Err(err);
        }
    };

    let mut clk: libc::c_int = libc::CLOCK_MONOTONIC;
    let (clk_ret, clk_errno) = sys_ioctl_ptr(probe_fd.as_raw(), EVIOCSCLOCKID, &mut clk);
    let mut evbits = [0u8; 8];
    let (ebit_ret, ebit_errno) = sys_ioctl_ptr(
        probe_fd.as_raw(),
        eviocgbit(0, evbits.len()),
        evbits.as_mut_ptr(),
    );
    drop(probe_fd);
    if clk_ret < 0 {
        let _ = worker.stop();
        return Err(format!("device_eviocsclockid_{}", errno_name(clk_errno)));
    }
    if ebit_ret <= 0 {
        let _ = worker.stop();
        return Err(format!("device_eviocgbit0_{}", errno_name(ebit_errno)));
    }

    let prod_init_get = worker.producer_prctl_get;
    let prod_init_errno = worker.producer_prctl_errno;

    let _ = writeln!(
        out,
        "FRICO_COMPAT_INPUT {nonce} device sysname={} event={} name={} \
id={:04x}:{:04x}:{:04x}:{:04x} clock_mono_ret={clk_ret} clock_mono_errno={} \
eviocgbit0_ret={ebit_ret} eviocgbit0_errno={} producer_prctl_get={} producer_prctl_errno={}",
        worker.sysname,
        worker.event_name,
        sanitize_token(&name),
        id.bustype,
        id.vendor,
        id.product,
        id.version,
        errno_name(clk_errno),
        errno_name(ebit_errno),
        prod_init_get,
        errno_name(prod_init_errno),
    );

    let p0 = run_phase(
        out,
        nonce,
        "disabled_initial",
        None,
        1,
        1234,
        &worker,
        &evdev_path,
    );
    let p1 = p0.and_then(|o0| {
        run_phase(
            out,
            nonce,
            "enabled",
            Some(PR_SET_COMPAT_INPUT_ENABLE),
            0,
            -4321,
            &worker,
            &evdev_path,
        )
        .map(|o1| (o0, o1))
    });
    let p2 = p1.and_then(|(o0, o1)| {
        run_phase(
            out,
            nonce,
            "disabled_restored",
            Some(PR_SET_COMPAT_INPUT_DISABLE),
            1,
            2468,
            &worker,
            &evdev_path,
        )
        .map(|o2| (o0, o1, o2))
    });

    let stats = worker.stop();

    let (o0, o1, o2) = p2?;
    let verdict = classify_overall(prod_init_get, prod_init_errno, &o0, &o1, &o2);
    let _ = writeln!(
        out,
        "FRICO_COMPAT_INPUT {nonce} summary verdict={} \
uinput_ff_uploads={} uinput_ff_erases={} uinput_ff_playbacks={}",
        verdict.as_str(),
        stats.ff_uploads,
        stats.ff_erases,
        stats.ff_playbacks,
    );
    Ok(())
}

fn poweroff_guest() -> ! {
    // SAFETY: PID 1, root, aarch64, and QEMU virt DT have been verified.
    unsafe {
        libc::sync();
        libc::reboot(libc::LINUX_REBOOT_CMD_POWER_OFF);
    }
    let _ = fs::write("/proc/sysrq-trigger", b"o");
    park_pid1()
}

fn park_pid1() -> ! {
    loop {
        thread::sleep(Duration::from_secs(60));
    }
}

fn main() -> ExitCode {
    // Refuse accidental non-PID-1, non-root, or non-ARM64 host invocation with zero side effects.
    // SAFETY: geteuid takes no arguments.
    if !cfg!(target_arch = "aarch64") || std::process::id() != 1 || unsafe { libc::geteuid() } != 0
    {
        return ExitCode::FAILURE;
    }

    mount_ignore_err(c"proc", c"/proc", c"proc");
    mount_ignore_err(c"sysfs", c"/sys", c"sysfs");
    mount_ignore_err(c"devtmpfs", c"/dev", c"devtmpfs");

    let nonce = read_nonce();
    let mut out = io::stdout().lock();

    if !is_qemu_virt_guest() {
        let _ = writeln!(out, "FRICO_COMPAT_INPUT {nonce} error=not_qemu_virt");
        let _ = out.flush();
        park_pid1();
    }

    if let Err(err) = run_probe(&mut out, &nonce) {
        let _ = writeln!(
            out,
            "FRICO_COMPAT_INPUT {nonce} error={}",
            sanitize_token(&err)
        );
    }
    let _ = writeln!(out, "FRICO_COMPAT_INPUT {nonce} shutdown");
    let _ = out.flush();

    poweroff_guest()
}
