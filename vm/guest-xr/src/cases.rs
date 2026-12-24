// SPDX-License-Identifier: MIT

use crate::{
    evidence,
    process::{self, POLL, Process, TERM_GRACE},
    workspace::CaseDir,
};
use std::{
    fs::{self, File},
    io::{self, Write},
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const MONADO: &str = "/usr/bin/monado-service";
const TURNIP: &str = "/usr/share/vulkan/icd.d/freedreno_icd.aarch64.json";
const READY_LIMIT: Duration = Duration::from_secs(10);
const CLIENT_LIMIT: Duration = Duration::from_secs(15);
const ZINK_LIMIT: Duration = Duration::from_secs(35);

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Stereo {
    Render,
    NoService,
    NoIcd,
    NoSoftwareOptIn,
}

impl Stereo {
    pub const ALL: [Self; 4] = [
        Self::Render,
        Self::NoService,
        Self::NoIcd,
        Self::NoSoftwareOptIn,
    ];

    const fn name(self) -> &'static str {
        match self {
            Self::Render => "stereo_vulkan_render",
            Self::NoService => "stereo_negative_no_service",
            Self::NoIcd => "stereo_negative_no_icd",
            Self::NoSoftwareOptIn => "stereo_negative_software_gpu_rejected",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Zink {
    Fbo,
    Pbuffer,
    NoSoftwareOptIn,
    TurnipNoGpu,
    NoIcd,
}

impl Zink {
    pub const ALL: [Self; 5] = [
        Self::Fbo,
        Self::Pbuffer,
        Self::NoSoftwareOptIn,
        Self::TurnipNoGpu,
        Self::NoIcd,
    ];

    const fn name(self) -> &'static str {
        match self {
            Self::Fbo => "zink_egl_surfaceless_fbo",
            Self::Pbuffer => "zink_egl_pbuffer",
            Self::NoSoftwareOptIn => "zink_negative_software_disallowed",
            Self::TurnipNoGpu => "zink_negative_turnip_no_gpu",
            Self::NoIcd => "zink_negative_missing_icd",
        }
    }
}

fn child(program: &Path, dir: &Path, run: &Path, icd: &Path) -> Command {
    let mut cmd = Command::new(program);
    cmd.current_dir(dir)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", dir)
        .env("XDG_RUNTIME_DIR", dir)
        .env("XDG_CACHE_HOME", dir.join("cache"))
        .env("XDG_CONFIG_HOME", dir.join("config"))
        .env("XDG_CONFIG_DIRS", dir.join("config"))
        .env("XDG_DATA_HOME", dir.join("data"))
        .env("XDG_DATA_DIRS", dir.join("data"))
        .env("LD_LIBRARY_PATH", run.join("lib"))
        .env("VK_DRIVER_FILES", icd)
        .env("VK_ICD_FILENAMES", icd)
        .env("VK_LOADER_LAYERS_DISABLE", "~all~")
        .env("DISABLE_GAMESCOPE_WSI", "1")
        .env("MESA_SHADER_CACHE_DISABLE", "true")
        .stdin(Stdio::null());
    cmd
}

fn stereo_child(program: &Path, dir: &Path, run: &Path, icd: &Path) -> Command {
    let mut cmd = child(program, dir, run, icd);
    cmd.env("XR_API_LAYER_PATH", dir.join("layers"))
        .env("XR_RUNTIME_JSON", "/usr/share/openxr/1/openxr_monado.json")
        .env("VK_LOADER_DEBUG", "error,warn")
        .env("LP_NUM_THREADS", "2")
        .env("SIMULATED_ENABLE", "1")
        .env("SIMULATED_LEFT", "simple")
        .env("SIMULATED_RIGHT", "simple")
        .env("XRT_COMPOSITOR_NULL", "1");
    cmd
}

pub fn require_absent(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
        Ok(_) => Err(io::Error::other(format!(
            "unexpected fixture or provider: {}",
            path.display()
        ))),
    }
}

fn create_directories(dir: &CaseDir, children: &[&str]) -> io::Result<()> {
    for name in children {
        fs::create_dir(dir.path().join(name))?;
    }
    Ok(())
}

pub(crate) fn wait_ready(
    service: &Process,
    socket: &Path,
    executable: &Path,
    uid: u32,
    budget: Duration,
) -> io::Result<()> {
    let deadline = Instant::now() + budget;
    loop {
        process::check_interrupted()?;
        if service.exited()? {
            return Err(io::Error::other("Monado exited before readiness"));
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Monado readiness deadline expired",
            ));
        }
        match fs::symlink_metadata(socket) {
            Ok(stat) if stat.file_type().is_socket() => {
                let observed = fs::read_link(format!("/proc/{}/exe", service.pid()));
                if service.exited()? {
                    return Err(io::Error::other("Monado exited before readiness"));
                }
                if stat.uid() != uid || observed? != executable {
                    return Err(io::Error::other(
                        "unexpected Monado socket owner or executable",
                    ));
                }
                // Match the original settling interval, but do not count an
                // exit in that interval as readiness.
                thread::sleep(POLL);
                process::check_interrupted()?;
                if service.exited()? {
                    return Err(io::Error::other("Monado exited before the client started"));
                }
                return Ok(());
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        process::pause_until(deadline);
    }
}

pub(crate) fn run_client(
    cmd: &mut Command,
    dir: &CaseDir,
    duration: Duration,
    grace: Duration,
) -> io::Result<i32> {
    cmd.stdout(dir.file("client.json")?)
        .stderr(dir.file("client.stderr")?);
    match Process::spawn(cmd) {
        Ok(mut child) => child.wait_bounded(duration, grace),
        Err(error) if error.kind() == io::ErrorKind::Interrupted => Err(error),
        Err(error) => {
            let rc = if error.kind() == io::ErrorKind::NotFound {
                127
            } else {
                126
            };
            let mut stderr = fs::OpenOptions::new()
                .append(true)
                .open(dir.path().join("client.stderr"))?;
            writeln!(stderr, "guest XR client could not execute: {error}")?;
            Ok(rc)
        }
    }
}

pub(crate) fn start_service(cmd: &mut Command, dir: &CaseDir) -> io::Result<(Process, File)> {
    let idle = dir.fifo()?;
    let log = dir.file("service.log")?;
    cmd.stdin(idle.try_clone()?)
        .stderr(log.try_clone()?)
        .stdout(log);
    Ok((Process::spawn(cmd)?, idle))
}

pub(crate) fn stop_service(service: &mut Process, grace: Duration) -> io::Result<()> {
    let (status, forced) = service.terminate(grace)?;
    if forced || (status != 0 && status != 143) {
        return Err(io::Error::other(format!(
            "FRICO_GUEST_XR_SERVICE_EXIT status={status} forced={}",
            u8::from(forced)
        )));
    }
    Ok(())
}

pub fn stereo(
    out: &mut impl Write,
    runtime: &Path,
    run: &Path,
    uid: u32,
    case: Stereo,
) -> io::Result<()> {
    let dir = CaseDir::create(runtime, "case", uid)?;
    create_directories(&dir, &["data", "config", "cache", "layers"])?;
    let socket = dir.path().join("monado_comp_ipc");
    require_absent(&socket)?;
    let icd = if case == Stereo::NoIcd {
        let icd = run.join("absent-icd.json");
        require_absent(&icd)?;
        icd
    } else {
        run.join("lvp_icd.aarch64.json")
    };
    let mut client = stereo_child(
        &run.join("bin/frico-xr-stereo-frame"),
        dir.path(),
        run,
        &icd,
    );
    client.args(["--mode", "render", "--frames", "2"]);
    if case != Stereo::NoSoftwareOptIn {
        client.arg("--allow-software-gpu");
    }
    let debug = case == Stereo::Render;
    if debug {
        client.env("LD_DEBUG", "libs,files");
    }
    if case == Stereo::NoService {
        dir.file("service.log")?;
        let rc = run_client(&mut client, &dir, CLIENT_LIMIT, TERM_GRACE)?;
        return evidence::stereo(out, dir.path(), case.name(), false, rc, debug);
    }

    let monado = Path::new(MONADO);
    let (mut service, _idle) =
        start_service(&mut stereo_child(monado, dir.path(), run, &icd), &dir)?;
    let result: io::Result<i32> = (|| {
        wait_ready(&service, &socket, monado, uid, READY_LIMIT)?;
        let rc = run_client(&mut client, &dir, CLIENT_LIMIT, TERM_GRACE)?;
        if debug && rc == 0 {
            evidence::stereo_maps(run, service.pid(), &dir.path().join("client.stderr"))?;
            writeln!(out, "FRICO_GUEST_XR_MAPPED_RUNTIME_OK")?;
        }
        Ok(rc)
    })();
    stop_service(&mut service, TERM_GRACE)?;
    if result.is_err() {
        evidence::service_log(out, dir.path())?;
    }
    evidence::stereo(out, dir.path(), case.name(), true, result?, debug)
}

pub fn zink(
    out: &mut impl Write,
    runtime: &Path,
    run: &Path,
    uid: u32,
    case: Zink,
) -> io::Result<()> {
    let dir = CaseDir::create(runtime, "zink", uid)?;
    create_directories(&dir, &["data", "config", "cache", "tmp"])?;
    let icd = match case {
        Zink::TurnipNoGpu => {
            let path = Path::new(TURNIP);
            if !fs::metadata(path)?.is_file() {
                return Err(io::Error::other("expected a regular Turnip ICD"));
            }
            path.to_path_buf()
        }
        Zink::NoIcd => {
            let path = run.join("absent-icd.json");
            require_absent(&path)?;
            path
        }
        _ => run.join("lvp_icd.aarch64.json"),
    };
    let mut client = child(&run.join("bin/frico-zink-probe"), dir.path(), run, &icd);
    client
        .env("TMPDIR", dir.path().join("tmp"))
        .env("LP_NUM_THREADS", "1")
        .env("MESA_LOADER_DRIVER_OVERRIDE", "zink")
        .env("GALLIUM_DRIVER", "zink");
    if matches!(case, Zink::Fbo | Zink::Pbuffer) {
        client.env("LIBGL_ALWAYS_SOFTWARE", "1");
    }
    if case == Zink::Pbuffer {
        client.arg("--pbuffer");
    }
    let debug = case == Zink::Fbo;
    if debug {
        client.env("LD_DEBUG", "libs,files");
    }
    let rc = run_client(&mut client, &dir, ZINK_LIMIT, TERM_GRACE)?;
    if debug && rc == 0 {
        evidence::zink_maps(run, &dir.path().join("client.stderr"))?;
        writeln!(out, "FRICO_GUEST_XR_ZINK_MAPPED_RUNTIME_OK")?;
    }
    evidence::zink(out, dir.path(), case.name(), rc, debug)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn child_configuration_keeps_private_xdg_and_exact_driver_override() {
        let dir = Path::new("/private/case");
        let run = Path::new("/fixture");
        let icd = run.join("absent-icd.json");
        let child = stereo_child(Path::new(MONADO), dir, run, &icd);
        let env: std::collections::HashMap<_, _> = child.get_envs().collect();
        for (key, value) in [
            ("HOME", "/private/case"),
            ("XDG_RUNTIME_DIR", "/private/case"),
            ("XR_API_LAYER_PATH", "/private/case/layers"),
            ("LD_LIBRARY_PATH", "/fixture/lib"),
            ("VK_DRIVER_FILES", "/fixture/absent-icd.json"),
            ("VK_ICD_FILENAMES", "/fixture/absent-icd.json"),
            ("VK_LOADER_LAYERS_DISABLE", "~all~"),
            ("XRT_COMPOSITOR_NULL", "1"),
        ] {
            assert_eq!(env[OsStr::new(key)], Some(OsStr::new(value)));
        }
        assert_eq!(child.get_current_dir(), Some(dir));
    }
}
