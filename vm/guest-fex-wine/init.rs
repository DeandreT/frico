// SPDX-License-Identifier: MIT
//! Disposable AArch64 PID 1. No command line or shell.
use std::ffi::{CStr, c_char, c_int, c_ulong};
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::thread;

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
    fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
}

const UNIX: &str = "/usr/lib/wine/x86_64-unix/ntdll.so";
const FEX: &str = "/usr/bin/FEX";
const WINE: &str = "/usr/bin/wine";
const SERVER: &str = "/usr/bin/wineserver";
const PROBE: &str = "/probe.exe";

fn check(ok: bool, reason: &'static str) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other(reason))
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
        // SAFETY: guest-only mounts with static C strings.
        check(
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
    for dir in ["/tmp", "/tmp/run", "/tmp/home"] {
        std::os::unix::fs::chown(dir, Some(1000), Some(1000))?;
    }
    let mut uts = [[0; 65]; 6];
    // SAFETY: Linux utsname has six NUL-terminated 65-byte buffers.
    unsafe {
        check(
            uname(&mut uts) == 0
                && CStr::from_ptr(uts[4].as_ptr()) == c"aarch64"
                && CStr::from_ptr(uts[2].as_ptr()) == c"7.2.0-pico4"
                && getauxval(6) == 4096
                && getauxval(16) & 0x102 == 0x102,
            "identity",
        )?;
    }
    for target in [WINE, PROBE] {
        println!("phase: direct {target}");
        check(
            matches!(Command::new(target).env_clear().uid(1000).gid(1000).status(), Err(e) if e.raw_os_error()==Some(8)),
            "direct",
        )?;
    }
    println!("PE: 7.2.0-pico4 aarch64 4096 wine=ENOEXEC pe=ENOEXEC");
    Ok(())
}

fn translated(target: &'static str) -> Command {
    let mut command = Command::new(FEX);
    command
        .arg(target)
        .env_clear()
        .gid(1000)
        .uid(1000)
        .env("PATH", "/usr/bin")
        .env("HOME", "/tmp/home")
        .env("USER", "probe")
        .env("FEX_ROOTFS", "/rootfs")
        .env("XDG_RUNTIME_DIR", "/tmp/run")
        .env("WINEPREFIX", "/tmp/home/prefix")
        .env("WINEDLLOVERRIDES", "mscoree,mshtml=")
        .env("WINEDEBUG", "-all,err+all")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    command
}

fn trace(phase: &str, data: &[u8]) {
    for line in data.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
        let safe: String = line
            .iter()
            .take(384)
            .map(|&b| {
                if b.is_ascii_graphic() || b == b' ' {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        println!("diag {phase}: {safe}");
    }
}

fn launch(phase: &'static str, cmd: &mut Command) -> io::Result<Child> {
    println!("phase: {phase}");
    let mut child = cmd.spawn()?;
    let mut errors = child.stderr.take().unwrap();
    // Drain past the diagnostic cap so an inherited pipe cannot stall Wine.
    thread::spawn(move || {
        let mut remaining = 12 * 1024;
        let mut buf = [0u8; 2048];
        while let Ok(n) = errors.read(&mut buf) {
            if n == 0 {
                break;
            }
            let take = n.min(remaining);
            if take != 0 {
                trace(phase, &buf[..take]);
            }
            remaining -= take;
        }
    });
    Ok(child)
}

fn finish(phase: &'static str, cmd: &mut Command) -> io::Result<()> {
    let status = launch(phase, cmd)?.wait()?;
    println!("phase: {phase} {status}");
    // No outstanding supervised child here; reap exited adopted grandchildren.
    // SAFETY: WNOHANG and no status buffer, only in guest PID 1.
    while unsafe { waitpid(-1, std::ptr::null_mut(), 1) } > 0 {}
    check(status.success(), phase)
}

fn control() -> io::Result<()> {
    println!("phase: missing-ntdll");
    fs::create_dir("/negative")?;
    // SAFETY: dedicated guest-only filesystem; jointly bound both output files.
    check(
        unsafe {
            mount(
                c"tmpfs".as_ptr(),
                c"/negative".as_ptr(),
                c"tmpfs".as_ptr(),
                0,
                c"size=64k,mode=0700".as_ptr().cast(),
            )
        } == 0,
        "control-tmpfs",
    )?;
    fs::rename(UNIX, "/held")?;
    // Files avoid waiting on any pipes inherited by the FEX server.
    let result = translated(WINE)
        .arg(PROBE)
        .stdout(fs::File::create("/negative/out")?)
        .stderr(fs::File::create("/negative/err")?)
        .status();
    fs::rename("/held", UNIX)?;
    let status = result?;
    let mut errors = Vec::new();
    fs::File::open("/negative/err")?
        .take(8193)
        .read_to_end(&mut errors)?;
    trace("control", &errors);
    println!("phase: control {status}");
    check(
        status.code() == Some(1)
            && fs::metadata("/negative/out")?.len() == 0
            && errors.len() <= 8192
            && String::from_utf8_lossy(&errors).contains("wine: could not load ntdll.so:")
            && String::from_utf8_lossy(&errors).contains("/wine/x86_64-unix/ntdll.so")
            && !fs::exists("/tmp/home/prefix")?,
        "missing-ntdll",
    )?;
    println!("PE: missing-ntdll=loader-refusal");
    Ok(())
}

fn live(pid: u32, paths: &[&str]) -> bool {
    let root = format!("/proc/{pid}");
    let Ok(status) = fs::read_to_string(format!("{root}/status")) else {
        return false;
    };
    let Ok(maps) = fs::read_to_string(format!("{root}/maps")) else {
        return false;
    };
    let user = status
        .lines()
        .any(|l| l.starts_with("Uid:") && l.split_whitespace().nth(2) == Some("1000"));
    let matched = paths.iter().all(|p| {
        maps.lines().any(|l| {
            let mut fields = l.split_whitespace();
            let exec = fields.nth(1).is_some_and(|s| s.contains('x'));
            (exec || *p != FEX) && fields.nth(3) == Some(*p)
        })
    });
    if !matched && maps.contains(FEX) {
        let mut names: Vec<_> = maps
            .lines()
            .filter_map(|l| l.split_whitespace().nth(5))
            .filter(|s| {
                s.contains("wine")
                    || s.contains("ntdll")
                    || s.contains("probe")
                    || s.contains("FEX")
            })
            .collect();
        names.sort_unstable();
        names.dedup();
        names.truncate(8);
        println!("diag maps: pid={pid} uid_ok={user} {names:?}");
    }
    user && matched
}

fn run() -> io::Result<()> {
    setup()?;
    control()?;
    finish(
        "wineboot",
        translated(WINE).args(["wineboot.exe", "--init"]),
    )?;
    finish("prefix-wait", translated(SERVER).arg("-w"))?;
    println!("phase: prefix-registry");
    check(
        fs::metadata("/tmp/home/prefix/system.reg")?.len() > 0
            && fs::metadata("/tmp/home/prefix/user.reg")?.len() > 0,
        "wineboot",
    )?;
    println!("PE: wineboot=initialized server=drained");
    let challenge = fs::read("/challenge")?;
    check(challenge.len() == 16, "challenge")?;
    let mut child = launch(
        "console",
        translated(WINE)
            .arg(PROBE)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped()),
    )?;
    let mut input = child.stdin.take().unwrap();
    let mut output = child.stdout.take().unwrap();
    input.write_all(&challenge)?;
    let mut response = [0; 16];
    println!("phase: response");
    if let Err(e) = output.read_exact(&mut response) {
        println!("diag console: {e} status={:?}", child.try_wait()?);
        return Err(io::Error::other("response"));
    }
    println!("phase: client-maps");
    check(live(child.id(), &[FEX, UNIX, PROBE]), "client-maps")?;
    println!("phase: server-maps");
    let found = fs::read_dir("/proc")?
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
        .any(|pid| pid != child.id() && live(pid, &[FEX, SERVER]));
    check(found, "server-maps")?;
    println!("PE: uid=1000 FEX+ntdll.so+probe.exe FEX+wineserver");
    input.write_all(&[0xa5])?;
    drop(input);
    println!("phase: exit");
    let code = child
        .wait()?
        .code()
        .ok_or_else(|| io::Error::other("signal"))?;
    println!("phase: console exit={code}");
    check((160..192).contains(&code), "exit")?;
    finish("console-wait", translated(SERVER).arg("-w"))?;
    check(output.read(&mut [0])? == 0, "trailing-output")?;
    println!(
        "PE: output={:032x} exit={code}",
        u128::from_be_bytes(response)
    );
    Ok(())
}

fn main() {
    if std::process::id() != 1 {
        std::process::exit(1);
    }
    println!("phase: setup");
    if let Err(error) = run() {
        println!("PE: failure {error}");
    }
    let _ = io::stdout().flush();
    // SAFETY: only the virtual guest PID 1 may power off the VM.
    unsafe {
        reboot(0x4321fedc);
    }
    loop {
        std::thread::park();
    }
}
