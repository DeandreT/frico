// SPDX-License-Identifier: MIT
//! Disposable AArch64 PID 1 and its fixed, unprivileged pre-exec worker.
use std::ffi::{CStr, c_char, c_int, c_ulong};
use std::fs;
use std::io::{self, Write};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
mod digest;
mod guard;
#[cfg(test)]
mod review;
mod root;
mod supervise;
use supervise::{Task, mark};

unsafe extern "C" {
    #[cfg(all(target_arch = "aarch64", not(test)))]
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

const UNIX: &str = "/usr/lib/wine/x86_64-unix/ntdll.so";
const FEX: &str = "/usr/bin/FEX";
const WINE: &str = "/usr/bin/wine";
const SERVER: &str = "/usr/bin/wineserver";
const PROBE: &str = "/probe.exe";
const HOST: &str = "/usr/lib/aarch64-linux-gnu/fex-emu/HostThunks/libvulkan-host.so";
const ICD: &str = "/usr/lib/libvulkan_lvp.so";

fn check(ok: bool, reason: &'static str) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other(reason))
    }
}

fn boot_identity() -> io::Result<()> {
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
        )
    }
}

#[cfg(all(target_arch = "aarch64", not(test)))]
fn mounts(pairs: [(&CStr, &CStr); 2]) -> io::Result<()> {
    for (path, kind) in pairs {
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
    Ok(())
}

fn setup() -> io::Result<()> {
    #[cfg(all(target_arch = "aarch64", not(test)))]
    mounts([(c"/dev", c"devtmpfs"), (c"/dev/shm", c"tmpfs")])?;
    for dir in ["/tmp", "/tmp/run", "/tmp/home"] {
        std::os::unix::fs::chown(dir, Some(1000), Some(1000))?;
    }
    for target in [WINE, PROBE] {
        println!("phase: direct {target}");
        match Command::new(target).env_clear().uid(1000).gid(1000).spawn() {
            Err(e) if e.raw_os_error() == Some(8) => (),
            Ok(mut child) => {
                let _ = child.kill();
                let _ = child.try_wait();
                return Err(io::Error::other("direct"));
            }
            Err(e) => return Err(e),
        }
    }
    println!("PE: 7.2.0-pico4 aarch64 4096 wine=ENOEXEC pe=ENOEXEC");
    Ok(())
}

fn translated(target: &'static str) -> Command {
    let mut command = runtime(target);
    command.gid(1000).uid(1000);
    command
}

fn runtime(target: &'static str) -> Command {
    let mut command = Command::new(FEX);
    command
        .arg(target)
        // FEX can fall back to ./<program>.json for a read-only AppConfig/.
        .current_dir("/")
        .env_clear()
        .env("FEX_THUNKHOSTLIBS", guard::DIR)
        .env("FEX_APP_CONFIG_LOCATION", format!("{}/", guard::DIR))
        .env("PATH", "/usr/bin")
        .env("HOME", "/tmp/home")
        .env("USER", "probe")
        .env("FEX_ROOTFS", "/rootfs")
        .env("FEX_OUTPUTLOG", "stderr")
        .env("FEX_SILENTLOG", "0")
        .env("VK_DRIVER_FILES", "/usr/share/vulkan/icd.d/lvp_icd.json")
        .env("MESA_SHADER_CACHE_DISABLE", "true")
        .env("LP_NUM_THREADS", "1")
        .env("XDG_RUNTIME_DIR", "/tmp/run")
        .env("WINEPREFIX", "/tmp/home/prefix")
        .env("WINEDLLOVERRIDES", "mscoree,mshtml=")
        .env("WINEDEBUG", "-all,err+all")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    command
}

fn withheld(file: &str, held: &str, body: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
    check(
        matches!(fs::symlink_metadata(held),Err(e) if e.raw_os_error()==Some(2)),
        "held_path",
    )?;
    fs::rename(file, held)?;
    let result = body();
    fs::rename(held, file)?;
    result
}

fn idle() -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    for entry in fs::read_dir("/proc")? {
        let p = entry?;
        if p.file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
            .is_none()
        {
            continue;
        }
        if p.metadata()?.uid() != 1000 {
            continue;
        }
        let maps = fs::read_to_string(p.path().join("maps"))?;
        for line in maps.lines() {
            if let Some(path) = line.split_whitespace().nth(5) {
                check(
                    !matches!(
                        path,
                        SERVER | WINE | PROBE | "/usr/lib/wine/x86_64-unix/wine" | UNIX
                    ) && !path.contains("/wineserver"),
                    "wine_still_live",
                )?;
            }
        }
    }
    Ok(())
}

fn negative(file: &str, phase: &'static str, end: Instant) -> io::Result<()> {
    guard::required()?;
    if file == HOST {
        idle()?;
    }
    let result = withheld(file, "/held", || {
        mark(phase, "withheld");
        check(
            !fs::exists(file)? && fs::exists(if file == ICD { HOST } else { ICD })?,
            "isolation",
        )?;
        let mut child = if file == UNIX {
            Task::spawn(phase, translated(WINE).arg(PROBE), end, 0)?
        } else {
            Task::spawn(phase, &mut guard::worker(file == ICD), end, 0)?
        };
        if file == HOST {
            // EOF, even if a regression incorrectly admits this launch.
            drop(child.input());
            child.finish(None)?;
            idle()?;
        } else if file == UNIX {
            child.finish(None)?;
            check(!fs::exists("/tmp/home/prefix")?, "unexpected_prefix")?;
        } else {
            let mut input = child.input();
            input.write_all(&[guard::GO])?;
            input.write_all(&fs::read("/challenge")?)?;
            drop(input);
            child.finish(Some(("negative-wait", translated(SERVER).arg("-w"))))?;
        }
        child.refusal()
    });
    check(fs::exists(file)? && !fs::exists("/held")?, "restore")?;
    guard::required()?;
    mark(phase, "restored");
    result?;
    check(Instant::now() < end, "negative_deadline")?;
    if file == UNIX {
        println!("PE: missing-ntdll=loader-refusal");
    } else if file == HOST {
        println!("PE: missing-bridge guard=ENOENT exit=43 permit=withheld stdout=0 restored");
    } else {
        println!("PE: {phase} refused drained");
    }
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
    let user = ["Uid:", "Gid:"].iter().all(|key| {
        status
            .lines()
            .any(|l| l.starts_with(key) && l.split_whitespace().nth(2) == Some("1000"))
    });
    let matched = paths.iter().all(|p| {
        maps.lines().any(|l| {
            let mut fields = l.split_whitespace();
            let exec = fields.nth(1).is_some_and(|s| s.contains('x'));
            let Some(path) = fields.nth(3) else {
                return false;
            };
            if *p == "loader" {
                return matches!(path, WINE | "/usr/lib/wine/x86_64-unix/wine");
            }
            if p.ends_with(".dll") {
                return [
                    "/usr/lib/wine/x86_64-windows/",
                    "/tmp/home/prefix/drive_c/windows/system32/",
                ]
                .iter()
                .any(|base| path.strip_prefix(base) == Some(*p));
            }
            (exec || *p != FEX) && path == *p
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
                    || s.contains("vulkan")
            })
            .collect();
        names.sort_unstable();
        names.dedup();
        names.truncate(20);
        println!("diag maps: pid={pid} uid_ok={user} {names:?}");
    }
    user && matched
}

fn run() -> io::Result<()> {
    let start = Instant::now();
    mark("setup", "start");
    boot_identity()?;
    root::establish()?;
    guard::required()?;
    setup()?;
    // Host wall timing includes boot. Leave five seconds to report a local deadline.
    let uptime = fs::read_to_string("/proc/uptime")?;
    let boot = uptime
        .split_whitespace()
        .next()
        .and_then(|s| s.parse::<f64>().ok())
        .ok_or_else(|| io::Error::other("uptime"))?;
    check((0.0..295.0).contains(&boot), "boot_deadline")?;
    let end = Instant::now() + Duration::from_secs_f64(295.0 - boot);
    negative(
        UNIX,
        "missing-ntdll",
        end.min(start + Duration::from_secs(45)),
    )?;
    let mut boot = Task::spawn(
        "wineboot",
        translated(WINE).args(["wineboot.exe", "--init"]),
        end,
        0,
    )?;
    check(
        boot.finish(Some(("prefix-wait", translated(SERVER).arg("-w"))))?
            .success(),
        "wineboot",
    )?;
    drop(boot);
    println!("phase: prefix-registry");
    check(
        fs::metadata("/tmp/home/prefix/system.reg")?.len() > 0
            && fs::metadata("/tmp/home/prefix/user.reg")?.len() > 0,
        "wineboot",
    )?;
    println!("PE: wineboot=initialized server=drained");
    let challenge = fs::read("/challenge")?;
    check(
        challenge.len() == 8 && challenge[..4] != challenge[4..],
        "challenge",
    )?;
    let mut child = Task::spawn("render", &mut guard::worker(false), end, 512)?;
    let mut input = child.input();
    input.write_all(&[guard::GO])?;
    input.write_all(&challenge)?;
    mark("render", "challenge");
    child.response()?;
    mark("render", "readback");
    println!("phase: client-maps");
    check(
        live(
            child.id(),
            &[
                FEX,
                "loader",
                UNIX,
                PROBE,
                "vulkan-1.dll",
                "winevulkan.dll",
                "/usr/lib/wine/x86_64-unix/winevulkan.so",
                "/usr/lib/wine/x86_64-unix/win32u.so",
                "/rootfs/usr/lib/libvulkan.so.1",
                "/rootfs/usr/lib/libstdc++.so.6",
                "/rootfs/usr/lib/libc.so.6",
                HOST,
                "/usr/lib/libvulkan.so.1",
                ICD,
            ],
        ),
        "client-maps",
    )?;
    println!("phase: server-maps");
    let found = fs::read_dir("/proc")?
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
        .any(|pid| pid != child.id() && live(pid, &[FEX, SERVER]));
    check(found, "server-maps")?;
    println!(
        "PE: uid=gid=1000 FEX+Wine+ntdll+probe+vulkan-1+winevulkan+win32u+guest+host+loader+Lavapipe FEX+wineserver"
    );
    input.write_all(&[1])?;
    drop(input);
    println!("phase: exit");
    let code = child
        .finish(Some(("console-wait", translated(SERVER).arg("-w"))))?
        .code()
        .ok_or_else(|| io::Error::other("signal"))?;
    println!("phase: console exit={code}");
    check(
        code == 160 + i32::from(challenge[0] ^ challenge[7]) % 32,
        "exit",
    )?;
    let hex: String = child.output.iter().map(|b| format!("{b:02x}")).collect();
    drop(child);
    println!("PE: output={hex} exit={code}");
    for (file, phase) in [(ICD, "missing-ICD"), (HOST, "missing-bridge")] {
        println!("window: {phase}");
        negative(file, phase, Instant::now() + Duration::from_secs(145))?;
    }
    println!("window: shutdown");
    mark("shutdown", "success");
    Ok(())
}

fn main() {
    if std::process::id() != 1 {
        std::process::exit(guard::entry());
    }
    println!("phase: setup");
    if let Err(error) = run() {
        println!("window: failure");
        println!("PE: failure {error}");
        supervise::cleanup();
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
