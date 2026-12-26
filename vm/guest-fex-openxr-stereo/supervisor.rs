// SPDX-License-Identifier: MIT
//! Native, unprivileged observer. Never inspect FEX's virtual /proc from the client.
#[cfg(not(feature = "fex-visible"))]
use std::os::unix::process::ExitStatusExt;
use std::{
    fs,
    io::{self, Read},
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::Path,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const RUN: &str = "/run/gfx/runtime";
const SOCKET: &str = "/run/gfx/runtime/monado_comp_ipc";
const SERVICE: &str = "/usr/bin/monado-service";
const FEX: &str = "/usr/bin/FEX";
const BRIDGE: &str = "/run/gfx/bridge";
const VK: &str = "/usr/lib/libvulkan.so.1.4.328";
const ICD: &str = "/usr/lib/libvulkan_lvp.so";
#[cfg(not(feature = "fex-visible"))]
unsafe extern "C" {
    fn kill(pid: i32, signal: i32) -> i32;
    fn getpagesize() -> i32;
}

fn read(path: &str, limit: u64) -> io::Result<String> {
    let mut text = String::new();
    fs::File::open(path)?
        .take(limit + 1)
        .read_to_string(&mut text)?;
    assert!(text.len() as u64 <= limit, "oversize {path}");
    Ok(text)
}
fn command(exe: &str) -> Command {
    let mut c = Command::new(exe);
    c.env_clear()
        .env("PATH", "/usr/bin")
        .env("HOME", "/run/gfx/home")
        .env("XDG_RUNTIME_DIR", RUN)
        .env("XDG_CACHE_HOME", "/run/gfx/xdg-cache")
        .env(
            "VK_DRIVER_FILES",
            "/usr/share/vulkan/icd.d/lvp_icd.aarch64.json",
        )
        .env("VK_LOADER_LAYERS_DISABLE", "~all~")
        .env("LP_NUM_THREADS", "1")
        .env("MESA_SHADER_CACHE_DISABLE", "true")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    c
}
fn launch(phase: &'static str, cmd: &mut Command) -> io::Result<Child> {
    eprintln!("phase: {phase}");
    let mut child = cmd.stderr(Stdio::piped()).spawn()?;
    let mut pipe = child.stderr.take().unwrap();
    thread::spawn(move || {
        let mut buf = [0; 512];
        let mut remaining = 4096;
        for _ in 0..64 {
            let Ok(n @ 1..) = pipe.read(&mut buf) else {
                return;
            };
            let used = n.min(remaining);
            eprintln!("{phase}: {:?}", String::from_utf8_lossy(&buf[..used]));
            remaining -= used;
            if remaining == 0 {
                break;
            }
        }
        let _ = io::copy(&mut pipe, &mut io::sink());
    });
    Ok(child)
}
fn client(phase: &'static str) -> io::Result<Child> {
    let report = fs::File::create_new(format!("/run/gfx/{phase}"))?;
    #[cfg(feature = "fex-visible")]
    let frames = ["--frames", "96", "--max-wait-frames", "128"];
    #[cfg(not(feature = "fex-visible"))]
    let frames = ["--frames", "2"];
    launch(
        phase,
        command(FEX)
            .env("FEX_ROOTFS", "/rootfs")
            .env("XR_RUNTIME_JSON", "/runtime.json")
            .args(["/probe", "--mode", "render"])
            .args(frames)
            .arg("--allow-software-gpu")
            .stdout(Stdio::from(report)),
    )
}
fn report(phase: &str, status: i32) -> io::Result<()> {
    #[cfg(feature = "fex-visible")]
    if phase == "render" && status == 0 {
        return fs::rename("/run/gfx/render", "/run/xr/client.json");
    }
    let text = read(&format!("/run/gfx/{phase}"), 32768)?;
    println!("SX {phase} {status} {}", text.replace(['\r', '\n'], " "));
    Ok(())
}
fn until(deadline: Instant, mut ready: impl FnMut() -> io::Result<bool>) -> io::Result<()> {
    while Instant::now() < deadline {
        if ready()? {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(30));
    }
    Err(io::Error::other("phase deadline"))
}
fn after(seconds: u64) -> Instant {
    Instant::now() + Duration::from_secs(seconds)
}
fn finish(c: &mut Child, phase: &str, deadline: Instant, expected: i32) -> io::Result<()> {
    until(deadline, || Ok(c.try_wait()?.is_some()))?;
    let status = c.wait()?;
    report(phase, status.code().unwrap_or(-1))?;
    assert_eq!(status.code(), Some(expected), "{phase}");
    Ok(())
}
fn maps(pid: u32, paths: &[&str]) -> io::Result<String> {
    let root = format!("/proc/{pid}");
    let m = fs::metadata(&root)?;
    assert_eq!((m.uid(), m.gid()), (12345, 992));
    let text = read(&format!("{root}/maps"), 2 << 20)?;
    for path in paths {
        assert!(
            text.lines()
                .any(|l| l.split_whitespace().nth(5) == Some(path)),
            "{pid} missing {path}"
        );
    }
    Ok(text)
}
fn healthy(service: &mut Child) -> io::Result<String> {
    assert!(service.try_wait()?.is_none(), "service exited");
    let s = fs::symlink_metadata(SOCKET)?;
    assert!(s.file_type().is_socket() && s.uid() == 12345);
    maps(service.id(), &[SERVICE, VK, ICD])
}
// Emit independent observations, not addresses. Only writable shared objects
// mapped from offset zero can qualify. A closed import FD can still be mapped.
fn objects(text: &str) -> String {
    let mut items = std::collections::BTreeSet::new();
    for line in text.lines() {
        let mut f = line.split_whitespace();
        let range = f.next().unwrap();
        if f.next() != Some("rw-s") || f.next() != Some("00000000") {
            continue;
        }
        let dev = f.next().unwrap();
        let inode = f.next().unwrap();
        if inode == "0" {
            continue;
        }
        let (start, end) = range.split_once('-').unwrap();
        let bytes = u64::from_str_radix(end, 16).unwrap() - u64::from_str_radix(start, 16).unwrap();
        let kind = if f.next() == Some("/dev/shm/monado_shm") {
            "ipc"
        } else {
            "mem"
        };
        items.insert(format!("{kind}:{dev}:{inode}:{bytes}"));
        assert!(items.len() <= 96);
    }
    items.into_iter().collect::<Vec<_>>().join(",")
}
fn observe(step: u32, app: &mut Child, service: &mut Child, deadline: Instant) -> io::Result<()> {
    let path = format!("/run/gfx/step-{step}");
    eprintln!("phase: checkpoint {step}");
    until(deadline, || {
        if let Some(status) = app.try_wait()? {
            report("render", status.code().unwrap_or(-1))?;
            panic!("client exited before {step}: {status}");
        }
        assert!(service.try_wait()?.is_none());
        Path::new(&path).try_exists()
    })?;
    let record = read(&path, 128)?;
    let fields: Vec<u32> = record
        .split_whitespace()
        .map(|v| v.parse().unwrap())
        .collect();
    assert_eq!(fields.len(), 8);
    assert_eq!(fields[..2], [step, app.id()]);
    #[cfg(feature = "fex-visible")]
    crate::fex_visible::identities(service.id(), app.id())?;
    let native = healthy(service)?;
    let translated = maps(
        app.id(),
        &[
            FEX,
            "/probe",
            "/rootfs/lib64/libopenxr_loader.so.1",
            "/rootfs/lib64/libopenxr_monado.so",
            "/rootfs/lib64/libjsoncpp.so.27",
            "/usr/share/frico-bridge/libvulkan.so.1",
            "/usr/lib/aarch64-linux-gnu/fex-emu/HostThunks/libvulkan-host.so",
            VK,
            ICD,
        ],
    )?;
    println!(
        "SX maps {record} {} {} {}",
        service.id(),
        objects(&native),
        objects(&translated)
    );
    fs::write(format!("{path}.ack"), b"ok")
}
#[cfg(not(feature = "fex-visible"))]
fn main() -> io::Result<()> {
    let me = fs::metadata("/proc/self")?;
    assert_eq!((me.uid(), me.gid()), (12345, 992));
    let status = read("/proc/self/status", 16384)?;
    assert!(status.lines().any(|l| l == "CapEff:\t0000000000000000"));
    let dir = fs::symlink_metadata(RUN)?;
    assert!(dir.is_dir() && dir.uid() == 12345 && dir.mode() & 0o777 == 0o700);
    // SAFETY: no arguments.
    assert_eq!(unsafe { getpagesize() }, 4096);
    assert_eq!(
        command("/probe").spawn().unwrap_err().raw_os_error(),
        Some(8)
    );
    assert!(!Path::new(SOCKET).try_exists()? && !Path::new(BRIDGE).try_exists()?);
    let mut service = launch(
        "service",
        command(SERVICE)
            .env("SIMULATED_ENABLE", "1")
            .env("P_OVERRIDE_ACTIVE_CONFIG", "simulated")
            .env("XRT_COMPOSITOR_NULL", "1")
            .env("XRT_NO_STDIN", "1"),
    )?;
    until(after(50), || {
        assert!(service.try_wait()?.is_none());
        Ok(Path::new(SOCKET).try_exists()?
            && maps(service.id(), &[])?
                .lines()
                .any(|l| l.split_whitespace().nth(5) == Some(ICD)))
    })?;
    healthy(&mut service)?;
    let mut control = client("withheld")?;
    finish(&mut control, "withheld", after(35), 1)?;
    healthy(&mut service)?;
    println!("SX ENOEXEC healthy {} {}", service.id(), control.id());
    // Only the client RPATH changes visibility. The service ICD and all ELF
    // files stay root-owned and immutable throughout both launches.
    std::os::unix::fs::symlink("/usr/share/frico-bridge", BRIDGE)?;
    let mut app = client("render")?;
    let deadline = after(145);
    for step in 0..4 {
        observe(step, &mut app, &mut service, deadline)?;
    }
    finish(&mut app, "render", deadline, 0)?;
    healthy(&mut service)?;
    // SAFETY: the owned service PID has not been reaped.
    assert_eq!(unsafe { kill(service.id() as i32, 15) }, 0);
    until(after(10), || Ok(service.try_wait()?.is_some()))?;
    let status = service.wait()?;
    assert!(status.success() || status.signal() == Some(15));
    until(after(8), || {
        for e in fs::read_dir("/proc")? {
            let e = e?;
            if e.file_name()
                .as_encoded_bytes()
                .iter()
                .all(u8::is_ascii_digit)
                && fs::read_link(e.path().join("exe"))
                    .is_ok_and(|p| p == Path::new("/usr/bin/FEXServer"))
            {
                return Ok(false);
            }
        }
        Ok(true)
    })?;
    println!("SX reaped");
    Ok(())
}

#[cfg(feature = "fex-visible")]
#[path = "../guest-xr-visible/src/fex_visible.rs"]
pub(crate) mod fex_visible;
