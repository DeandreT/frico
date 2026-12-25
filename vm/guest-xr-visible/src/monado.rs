// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

//! Chrooted unprivileged Monado + stereo client + X11 pixel inspection worker.

use std::{
    ffi::CString,
    fs::{self, OpenOptions},
    io::{self, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{FileTypeExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use crate::{
    checksum::verify_manifest,
    isolation::{
        GUEST_GID, GUEST_UID, check_udmabuf_rw, path_absent, process_maps_contain_all,
        verify_process_identity, verify_unprivileged_self,
    },
    process::{
        BoundedLog, Process, TERM_GRACE, check_interrupted, enable_subreaper, handle_signals,
        pause_until, reap_adopted,
    },
    wire::is_valid_display,
};

const BASE: &str = "/run/xr";
const MONADO: &str = "/usr/bin/monado-service";
const CLIENT: &str = "/opt/xr-client";
const INSPECT_PY: &str = "/opt/xr-inspect.py";
const PYTHON3: &str = "/usr/bin/python3";
const MAX_MONADO_LOG_BYTES: usize = 4 * 1024 * 1024;

const REQUIRED_CLIENT_MAPS: &[&str] = &[
    "/opt/lvp/libvulkan_lvp.so",
    "/usr/lib/libopenxr_loader.so.1.1.53",
    "/usr/lib/libopenxr_monado.so",
];
const REQUIRED_MONADO_MAPS: &[&str] =
    &["/opt/lvp/libvulkan_lvp.so", "/usr/lib/libvulkan.so.1.4.328"];

pub struct MonadoConfig {
    pub base: PathBuf,
    pub display: String,
    pub ipc_timeout: Duration,
    pub xcb_timeout: Duration,
    pub inspect_timeout: Duration,
    pub client_finish_timeout: Duration,
    pub client_reap_grace: Duration,
    pub monado_reap_grace: Duration,
    pub verify_stock_maps: bool,
}

fn monado_env<'a>(base: &'a str, display: &'a str) -> Vec<(&'static str, String)> {
    vec![
        ("PATH", "/usr/bin:/bin".into()),
        ("HOME", format!("{base}/home")),
        ("XDG_RUNTIME_DIR", base.into()),
        ("XDG_CONFIG_HOME", format!("{base}/config")),
        ("XDG_CACHE_HOME", format!("{base}/cache")),
        ("XDG_DATA_HOME", format!("{base}/data")),
        ("XR_API_LAYER_PATH", format!("{base}/layers")),
        ("DISPLAY", display.into()),
        ("XRT_COMPOSITOR_FORCE_XCB", "1".into()),
        ("XRT_COMPOSITOR_NULL", "0".into()),
        ("SIMULATED_ENABLE", "1".into()),
        ("XRT_COMPOSITOR_XCB_FULLSCREEN", "1".into()),
        ("SIMULATED_LEFT", "simple".into()),
        ("SIMULATED_RIGHT", "simple".into()),
        (
            "XR_RUNTIME_JSON",
            "/usr/share/openxr/1/openxr_monado.json".into(),
        ),
        ("VK_DRIVER_FILES", "/opt/lvp/icd.json".into()),
        ("VK_ICD_FILENAMES", "/opt/lvp/icd.json".into()),
        ("LD_LIBRARY_PATH", "/opt/lvp".into()),
        ("LP_NUM_THREADS", "2".into()),
        ("MESA_SHADER_CACHE_DISABLE", "true".into()),
        ("DISABLE_GAMESCOPE_WSI", "1".into()),
        ("VK_LOADER_LAYERS_DISABLE", "~all~".into()),
        ("VK_LOADER_DEBUG", "error,warn".into()),
        ("XRT_COMPOSITOR_LOG", "debug".into()),
    ]
}

pub fn run(display: &str) -> io::Result<()> {
    handle_signals()?;
    enable_subreaper()?;
    if !is_valid_display(display) {
        return Err(io::Error::other("unexpected display in monado worker"));
    }
    if !verify_unprivileged_self(GUEST_UID, GUEST_GID) {
        return Err(io::Error::other("wrong monado worker identity"));
    }
    if !path_absent(Path::new("/dev/dri"))
        || !path_absent(Path::new("/dev/kvm"))
        || !check_udmabuf_rw()
    {
        return Err(io::Error::other("monado device isolation violated"));
    }

    let base = PathBuf::from(BASE);
    std::env::set_current_dir(&base)?;
    for sub in ["home", "config", "cache", "data", "layers"] {
        fs::create_dir(base.join(sub))?;
    }
    verify_manifest(Path::new("/opt/xr-sha256"))?;

    let env_pairs = monado_env(BASE, display);
    let mut monado_cmd = Command::new(MONADO);
    monado_cmd
        .env_clear()
        .envs(env_pairs.iter().map(|(k, v)| (*k, v.as_str())));

    let mut client_cmd = Command::new(CLIENT);
    client_cmd
        .env_clear()
        .envs(env_pairs.iter().map(|(k, v)| (*k, v.as_str())))
        .args([
            "--mode",
            "render",
            "--allow-software-gpu",
            "--frames",
            "96",
            "--max-wait-frames",
            "128",
        ]);

    let mut inspect_cmd = Command::new(PYTHON3);
    inspect_cmd
        .env_clear()
        .envs([
            ("PATH", "/usr/bin:/bin"),
            ("HOME", "/run/xr/home"),
            ("XDG_RUNTIME_DIR", BASE),
            ("LC_ALL", "C"),
            ("DISPLAY", display),
        ])
        .args(["-I", "-B", INSPECT_PY])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    let cfg = MonadoConfig {
        base,
        display: display.into(),
        ipc_timeout: Duration::from_secs(8),
        xcb_timeout: Duration::from_secs(15),
        inspect_timeout: Duration::from_secs(14),
        client_finish_timeout: Duration::from_secs(120),
        client_reap_grace: Duration::from_secs(2),
        monado_reap_grace: Duration::from_secs(3),
        verify_stock_maps: true,
    };

    let mut out = io::stdout().lock();
    run_session(
        &cfg,
        &mut monado_cmd,
        &mut client_cmd,
        &mut inspect_cmd,
        &mut out,
    )
}

pub fn run_session(
    cfg: &MonadoConfig,
    monado_cmd: &mut Command,
    client_cmd: &mut Command,
    inspect_cmd: &mut Command,
    out: &mut impl Write,
) -> io::Result<()> {
    if !is_valid_display(&cfg.display) {
        return Err(io::Error::other("invalid display"));
    }

    // Create private idle FIFO for monado-service stdin so it stays open without
    // reading EOF until explicit teardown.
    let fifo_path = cfg.base.join("service.stdin");
    let fifo_cstr = CString::new(fifo_path.as_os_str().as_bytes())
        .map_err(|_| io::Error::other("invalid fifo path"))?;
    // SAFETY: fifo_cstr is NUL-terminated.
    if unsafe { libc::mkfifo(fifo_cstr.as_ptr(), 0o600) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let _fifo_holder = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_CLOEXEC)
        .open(&fifo_path)?;
    let fifo_reader = OpenOptions::new().read(true).open(&fifo_path)?;

    let (mut monado_log, log_writer) = BoundedLog::open(MAX_MONADO_LOG_BYTES)?;
    let log_err = log_writer.try_clone()?;
    monado_cmd
        .current_dir(&cfg.base)
        .stdin(Stdio::from(fifo_reader))
        .stdout(log_writer)
        .stderr(log_err);
    let mut monado = Process::spawn(monado_cmd)?;
    monado_cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    let mut client: Option<Process> = None;
    let outcome = drive_monado(
        cfg,
        &mut monado,
        &mut monado_log,
        &mut client,
        client_cmd,
        inspect_cmd,
        out,
    );
    let cleanup = cleanup_monado(cfg, &mut client, &mut monado, out);
    outcome.and(cleanup)
}

fn drive_monado(
    cfg: &MonadoConfig,
    monado: &mut Process,
    monado_log: &mut BoundedLog,
    client_slot: &mut Option<Process>,
    client_cmd: &mut Command,
    inspect_cmd: &mut Command,
    out: &mut impl Write,
) -> io::Result<()> {
    // 1. Wait for Monado's IPC Unix socket.
    let ipc_socket = cfg.base.join("monado_comp_ipc");
    let ipc_deadline = Instant::now() + cfg.ipc_timeout;
    loop {
        check_interrupted()?;
        monado_log.drain()?;
        if monado.exited()? {
            return Err(io::Error::other("monado exited before ipc socket"));
        }
        if fs::symlink_metadata(&ipc_socket).is_ok_and(|m| m.file_type().is_socket()) {
            break;
        }
        if Instant::now() >= ipc_deadline {
            return Err(io::Error::other("monado ipc socket timeout"));
        }
        pause_until(ipc_deadline);
    }

    // 2. Launch the compiled stereo client writing bounded report to client.json.
    let client_json = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(cfg.base.join("client.json"))?;
    client_cmd
        .current_dir(&cfg.base)
        .stdin(Stdio::null())
        .stdout(Stdio::from(client_json))
        .stderr(Stdio::null());
    let client = Process::spawn(client_cmd)?;
    client_cmd.stdout(Stdio::null());
    *client_slot = Some(client);

    // 3. Wait for live mapped Lavapipe + OpenXR + Monado libraries and XCB init log.
    let xcb_deadline = Instant::now() + cfg.xcb_timeout;
    let mut xcb_live = false;
    loop {
        check_interrupted()?;
        monado_log.drain()?;
        let Some(ref client_proc) = *client_slot else {
            return Err(io::Error::other("missing client"));
        };
        if client_proc.exited()? || monado.exited()? {
            break;
        }
        let maps_ok = if cfg.verify_stock_maps {
            verify_process_identity(monado.pid(), GUEST_UID, GUEST_GID, Path::new(MONADO))
                && verify_process_identity(
                    client_proc.pid(),
                    GUEST_UID,
                    GUEST_GID,
                    Path::new(CLIENT),
                )
                && process_maps_contain_all(client_proc.pid(), REQUIRED_CLIENT_MAPS)
                && process_maps_contain_all(monado.pid(), REQUIRED_MONADO_MAPS)
        } else {
            true
        };
        if maps_ok && monado_log.saw_xcb_init() {
            xcb_live = true;
            break;
        }
        if Instant::now() >= xcb_deadline {
            break;
        }
        pause_until(xcb_deadline);
    }
    let Some(ref client_proc) = *client_slot else {
        return Err(io::Error::other("missing client"));
    };
    if !xcb_live || client_proc.exited()? || monado.exited()? {
        return Err(io::Error::other("xcb runtime verification failed"));
    }

    writeln!(out, "FRICO_VISIBLE_XCB verified")?;
    out.flush()?;

    // 4. Inspect focused Monado X11 window pixels (bounded 14s TERM timeout).
    inspect_cmd.current_dir(&cfg.base);
    let mut inspect = Process::spawn(inspect_cmd)?;
    let inspect_rc = inspect.wait_bounded_with(cfg.inspect_timeout, TERM_GRACE, || {
        monado_log.drain()?;
        Ok(())
    });
    if !matches!(inspect_rc, Ok(0)) {
        let _ = writeln!(out, "FRICO_VISIBLE_ERROR=window_pixels_not_ready");
        let _ = out.flush();
        return Err(io::Error::other("window_pixels_not_ready"));
    }

    // 5. Wait for stereo client to finish all submissions cleanly.
    let client_deadline = Instant::now() + cfg.client_finish_timeout;
    let Some(mut client_proc) = client_slot.take() else {
        return Err(io::Error::other("missing client"));
    };
    let rc = loop {
        if check_interrupted().is_err() {
            *client_slot = Some(client_proc);
            return Err(io::ErrorKind::Interrupted.into());
        }
        monado_log.drain()?;
        if client_proc.exited()? {
            break client_proc.finish()?;
        }
        if Instant::now() >= client_deadline {
            *client_slot = Some(client_proc);
            return Err(io::Error::other("stereo client timed out"));
        }
        pause_until(client_deadline);
    };
    if rc != 0 {
        return Err(io::Error::other("stereo client exited non-zero"));
    }
    Ok(())
}

fn cleanup_monado(
    cfg: &MonadoConfig,
    client_slot: &mut Option<Process>,
    monado: &mut Process,
    out: &mut impl Write,
) -> io::Result<()> {
    let mut ok = true;
    if let Some(mut client) = client_slot.take() {
        let (_, forced) = client.terminate(cfg.client_reap_grace)?;
        if forced {
            let _ = writeln!(out, "FRICO_VISIBLE_ERROR=client_forced_kill");
            let _ = out.flush();
            ok = false;
        }
    }
    let (monado_rc, monado_forced) = monado.terminate(cfg.monado_reap_grace)?;
    if monado_forced {
        let _ = writeln!(out, "FRICO_VISIBLE_ERROR=monado_forced_kill");
        let _ = out.flush();
        ok = false;
    } else if monado_rc != 0 {
        let _ = writeln!(out, "FRICO_VISIBLE_ERROR=monado_exit");
        let _ = out.flush();
        ok = false;
    }
    if reap_adopted(Duration::from_secs(2)).unwrap_or(true) {
        ok = false;
    }
    if ok {
        Ok(())
    } else {
        Err(io::Error::other("monado teardown failed"))
    }
}
