// SPDX-License-Identifier: MIT
//! Static ARM64 guest-run, launched after the existing PID 1 privilege drop.
use std::{
    fs,
    io::{self, Read},
    os::unix::{
        fs::{FileTypeExt, MetadataExt},
        process::ExitStatusExt,
    },
    path::Path,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};
const RUN: &str = "/run/gfx/runtime";
const SOCKET: &str = "/run/gfx/runtime/monado_comp_ipc";
const READY: &str = "/run/gfx/located";
const SERVICE: &str = "/usr/bin/monado-service";
unsafe extern "C" {
    fn kill(pid: i32, signal: i32) -> i32;
    fn getpagesize() -> i32;
}

fn command(exe: &str) -> Command {
    let mut c = Command::new(exe);
    c.env_clear()
        .env("HOME", "/run/gfx/home")
        .env("PATH", "/usr/bin")
        .env("XDG_RUNTIME_DIR", RUN)
        .env("XDG_CACHE_HOME", "/run/gfx/xdg-cache")
        .env(
            "VK_DRIVER_FILES",
            "/usr/share/vulkan/icd.d/lvp_icd.aarch64.json",
        )
        .env("VK_LOADER_LAYERS_DISABLE", "~all~")
        .env("MESA_SHADER_CACHE_DISABLE", "true")
        .env("LP_NUM_THREADS", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    c
}
fn launch(phase: &'static str, cmd: &mut Command) -> io::Result<Child> {
    eprintln!("phase: {phase}");
    let mut child = cmd.stderr(Stdio::piped()).spawn()?;
    let mut pipe = child.stderr.take().unwrap();
    // Keep each child's diagnostics independent of the success protocol.
    thread::spawn(move || {
        let mut buf = [0u8; 512];
        let mut remaining = 4096;
        for _ in 0..64 {
            if remaining == 0 {
                break;
            }
            let Ok(n @ 1..) = pipe.read(&mut buf) else {
                return;
            };
            let used = n.min(remaining);
            eprintln!("{phase}: {:?}", String::from_utf8_lossy(&buf[..used]));
            remaining -= used;
        }
        let _ = io::copy(&mut pipe, &mut io::sink());
    });
    Ok(child)
}
fn probe(phase: &'static str) -> io::Result<Child> {
    launch(
        phase,
        command("/usr/bin/FEX")
            .arg("/probe")
            .env("FEX_ROOTFS", "/rootfs")
            .env("XR_RUNTIME_JSON", "/runtime.json"),
    )
}
fn until(seconds: u64, mut check: impl FnMut() -> io::Result<bool>) -> io::Result<()> {
    let end = Instant::now() + Duration::from_secs(seconds);
    while Instant::now() < end {
        if check()? {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(50));
    }
    Err(io::Error::other("guest deadline"))
}
fn finish(c: &mut Child, seconds: u64, code: i32) -> io::Result<()> {
    until(seconds, || Ok(c.try_wait()?.is_some()))?;
    assert_eq!(c.wait()?.code(), Some(code));
    Ok(())
}
fn maps(pid: u32, required: &[&str]) -> io::Result<String> {
    let base = format!("/proc/{pid}");
    assert_eq!(fs::metadata(&base)?.uid(), 12345);
    let mut data = String::new();
    fs::File::open(format!("{base}/maps"))?
        .take(2 << 20)
        .read_to_string(&mut data)?;
    assert!(data.len() < 2 << 20);
    for path in required {
        assert!(
            data.lines()
                .any(|l| l.split_whitespace().nth(5) == Some(*path)),
            "mapping {path}"
        );
    }
    Ok(data)
}
fn shared(maps: &str) -> impl Iterator<Item = (&str, &str, &str)> {
    maps.lines().filter_map(|line| {
        let mut fields = line.split_whitespace();
        let range = fields.next()?;
        let mode = fields.next()?;
        let offset = fields.next()?;
        let dev = fields.next()?;
        let inode = fields.next()?;
        let path = fields.next()?;
        (mode.ends_with('s')
            && inode != "0"
            && offset == "00000000"
            && path == "/dev/shm/monado_shm")
            .then_some((dev, inode, range))
    })
}
fn inspect(client: u32, service: u32) -> io::Result<()> {
    let mut report = String::new();
    fs::File::open(READY)?
        .take(96)
        .read_to_string(&mut report)?;
    assert!(report.len() < 96);
    let fields: Vec<u64> = report
        .split_whitespace()
        .map(|s| s.parse().unwrap())
        .collect();
    assert_eq!(fields.len(), 4);
    assert_eq!(fields[..2], [u64::from(client), 2]);
    assert!(fields[2] > 0 && (1..250000).contains(&fields[3]));
    let app = maps(
        client,
        &[
            "/usr/bin/FEX",
            "/probe",
            "/rootfs/lib64/libopenxr_loader.so.1",
            "/rootfs/lib64/libopenxr_monado.so",
            "/rootfs/lib64/libjsoncpp.so.27",
            "/rootfs/lib64/libvulkan.so.1",
            "/usr/lib/aarch64-linux-gnu/fex-emu/HostThunks/libvulkan-host.so",
        ],
    )?;
    let native = maps(
        service,
        &[
            SERVICE,
            "/usr/lib/libvulkan_lvp.so",
            "/usr/lib/libvulkan.so.1.4.328",
        ],
    )?;
    let (dev, inode, _) = shared(&native)
        .find(|(d, i, _)| shared(&app).any(|(a, b, _)| a == *d && b == *i))
        .expect("common shared memory");
    println!(
        "FXR live {client} {service} {dev} {inode} {} {}",
        fields[2], fields[3]
    );
    Ok(())
}
fn main() -> io::Result<()> {
    let identity = fs::metadata("/proc/self")?;
    assert_eq!((identity.uid(), identity.gid()), (12345, 992));
    assert!(fs::read_to_string("/proc/self/status")?
        .lines()
        .any(|l| l == "CapEff:\t0000000000000000"));
    let dir = fs::symlink_metadata(RUN)?;
    assert!(dir.is_dir() && dir.uid() == 12345 && dir.mode() & 0o777 == 0o700);
    // SAFETY: getpagesize takes no arguments.
    assert_eq!(unsafe { getpagesize() }, 4096);
    assert_eq!(
        command("/probe").spawn().unwrap_err().raw_os_error(),
        Some(8)
    );
    assert!(!Path::new(SOCKET).try_exists()?);
    finish(&mut probe("ENOEXEC confirmed; absent service")?, 60, 42)?;
    assert_eq!(
        fs::read("/run/gfx/absent")?,
        b"enumerated XR_ERROR_RUNTIME_FAILURE"
    );
    assert!(!Path::new(SOCKET).try_exists()? && !Path::new(READY).try_exists()?);
    println!("FXR ENOEXEC absent XR_ERROR_RUNTIME_FAILURE");
    let mut service = launch(
        "service startup",
        command(SERVICE)
            .env("SIMULATED_ENABLE", "1")
            .env("P_OVERRIDE_ACTIVE_CONFIG", "simulated")
            .env("XRT_COMPOSITOR_NULL", "1")
            .env("XRT_NO_STDIN", "1"),
    )?;
    until(60, || {
        assert!(service.try_wait()?.is_none());
        Path::new(SOCKET).try_exists()
    })?;
    let socket = fs::symlink_metadata(SOCKET)?;
    assert!(socket.file_type().is_socket() && socket.uid() == 12345);
    let mut client = probe("live service")?;
    until(90, || {
        if let Some(status) = client.try_wait()? {
            panic!("live client: {status}")
        }
        if let Some(status) = service.try_wait()? {
            panic!("service: {status}")
        }
        Path::new(READY).try_exists()
    })?;
    eprintln!("phase: inspect live IPC and mappings");
    inspect(client.id(), service.id())?;
    eprintln!("phase: teardown");
    fs::write("/run/gfx/ack", b"ok")?;
    finish(&mut client, 20, 0)?;
    assert!(service.try_wait()?.is_none());
    // SAFETY: this unreaped child PID is owned by the supervisor.
    assert_eq!(unsafe { kill(service.id() as i32, 15) }, 0);
    until(10, || Ok(service.try_wait()?.is_some()))?;
    let status = service.wait()?;
    assert!(status.success() || status.signal() == Some(15));
    // The stock FEXServer exits after the last connection's idle grace.
    // Let PID 1 reap it without having to signal any adopted process.
    until(8, || {
        for entry in fs::read_dir("/proc")? {
            let entry = entry?;
            if entry
                .file_name()
                .as_encoded_bytes()
                .iter()
                .all(u8::is_ascii_digit)
                && fs::read_link(entry.path().join("exe"))
                    .is_ok_and(|p| p == Path::new("/usr/bin/FEXServer"))
            {
                return Ok(false);
            }
        }
        Ok(true)
    })?;
    println!(
        "FXR Monado v25.1.0 Simulated HMD READY BEGIN LOCAL VIEW stereo STOPPING END destroyed"
    );
    Ok(())
}
