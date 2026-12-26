// SPDX-License-Identifier: MIT
//! One-shot ARM64 supervisor. Only this PID 1 sees the unvirtualized /proc maps.
use std::ffi::{CStr, c_char, c_int, c_ulong};
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};

unsafe extern "C" {
    fn mount(
        src: *const c_char,
        path: *const c_char,
        kind: *const c_char,
        flags: c_ulong,
        data: *const u8,
    ) -> c_int;
    fn getauxval(tag: c_ulong) -> c_ulong;
    fn uname(buf: *mut [[c_char; 65]; 6]) -> c_int;
    fn reboot(cmd: c_int) -> c_int;
}
const HOST: &str = "/usr/lib/aarch64-linux-gnu/fex-emu/HostThunks/libvulkan-host.so";
const ICD: &str = "/usr/lib/libvulkan_lvp.so";
fn ensure(ok: bool, stage: &'static str) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other(stage))
    }
}
fn setup() -> io::Result<()> {
    for (path, kind) in [
        (c"/proc", c"proc"),
        (c"/sys", c"sysfs"),
        (c"/dev", c"devtmpfs"),
        (c"/dev/shm", c"tmpfs"),
    ] {
        if path == c"/dev/shm" {
            fs::create_dir_all("/dev/shm")?;
        }
        // SAFETY: mounted only inside the disposable VM using static C strings.
        ensure(
            unsafe {
                mount(
                    kind.as_ptr(),
                    path.as_ptr(),
                    kind.as_ptr(),
                    0,
                    std::ptr::null(),
                )
            } == 0,
            "mount",
        )?;
    }
    for dir in ["/tmp", "/tmp/run"] {
        std::os::unix::fs::chown(dir, Some(1000), Some(1000))?;
    }
    let mut uts = [[0; 65]; 6];
    // SAFETY: Linux utsname contains six arrays of 65 bytes, terminated by NUL.
    unsafe {
        ensure(
            uname(&mut uts) == 0
                && CStr::from_ptr(uts[4].as_ptr()) == c"aarch64"
                && CStr::from_ptr(uts[2].as_ptr()) == c"7.2.0-pico4"
                && getauxval(6) == 4096
                && getauxval(16) & 0x102 == 0x102,
            "identity",
        )?;
    }
    ensure(
        matches!(Command::new("/probe").uid(1000).gid(1000).status(),Err(e) if e.raw_os_error()==Some(8)),
        "ENOEXEC",
    )?;
    println!("VK: 7.2.0-pico4 aarch64 4096 ENOEXEC");
    Ok(())
}
fn command() -> Command {
    let mut c = Command::new("/usr/bin/FEX");
    c.arg("/probe")
        .env_clear()
        .uid(1000)
        .gid(1000)
        .env("HOME", "/tmp")
        .env("XDG_RUNTIME_DIR", "/tmp/run")
        .env("PATH", "/usr/bin")
        .env("FEX_ROOTFS", "/rootfs")
        .env("FEX_OUTPUTLOG", "stderr")
        .env("FEX_SILENTLOG", "0")
        .env("VK_DRIVER_FILES", "/usr/share/vulkan/icd.d/lvp_icd.json")
        .env("MESA_SHADER_CACHE_DISABLE", "true")
        .env("LP_NUM_THREADS", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
    c
}
fn positive(challenge: &[u8]) -> io::Result<()> {
    let mut child = command().stderr(Stdio::null()).spawn()?;
    let mut input = child.stdin.take().unwrap();
    input.write_all(challenge)?;
    let mut output = child.stdout.take().unwrap();
    let mut pixels = [0u8; 512];
    output.read_exact(&mut pixels)?;
    // Probe waits for an acknowledgement while the device and image are alive.
    let maps = fs::read_to_string(format!("/proc/{}/maps", child.id()))?;
    for path in [
        "/usr/bin/FEX",
        "/probe",
        "/rootfs/lib64/libvulkan.so.1",
        HOST,
        "/usr/lib/libvulkan.so.1",
        ICD,
    ] {
        ensure(
            maps.lines()
                .any(|l| l.split_whitespace().nth(5) == Some(path)),
            path,
        )?;
    }
    input.write_all(&[1])?;
    drop(input);
    ensure(
        output.read(&mut [0])? == 0 && child.wait()?.success(),
        "completion",
    )?;
    println!("VK: mapped FEX x86-64 guest-thunk arm64-host-thunk arm64-loader arm64-lavapipe");
    print!("VK: pixels ");
    for byte in pixels {
        print!("{byte:02x}");
    }
    println!();
    Ok(())
}
fn negative(file: &'static str) -> io::Result<()> {
    fs::rename(file, "/held")?;
    let mut c = command();
    c.stdin(Stdio::from(fs::File::open("/challenge")?));
    let result = c.output();
    fs::rename("/held", file)?;
    let out = result?;
    let diagnostic = String::from_utf8_lossy(&out.stderr);
    let ok = if file == ICD {
        out.status.code() == Some(42)
    } else {
        !out.status.success()
            && diagnostic.contains("Failed to dlopen thunk library")
            && diagnostic.contains("libvulkan")
    };
    ensure(ok && out.stdout.is_empty(), file)
}
fn run() -> io::Result<()> {
    setup()?;
    let challenge = fs::read("/challenge")?;
    ensure(challenge.len() == 8, "challenge")?;
    positive(&challenge)?;
    negative(ICD)?;
    println!("VK: missing-ICD incompatible-driver");
    negative(HOST)?;
    println!("VK: missing-thunk dlopen-failed");
    Ok(())
}
fn main() {
    if std::process::id() != 1 {
        std::process::exit(1);
    }
    if let Err(e) = run() {
        println!("VK: failure {e}");
    }
    let _ = io::stdout().flush();
    // SAFETY: only the fixture's guest PID 1 powers off the virtual machine.
    unsafe {
        reboot(0x4321fedc);
    }
    loop {
        std::thread::park();
    }
}
