// SPDX-License-Identifier: MIT
//! Static AArch64 PID 1 for the two fixed Linux x86-64 workloads.
use std::ffi::{CStr, c_char, c_int, c_ulong};
use std::fs::{self, File};
use std::io::{self, Write};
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

fn check(ok: bool, what: &'static str) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other(what))
    }
}

fn mount_fs(path: &CStr, kind: &CStr) -> io::Result<()> {
    // SAFETY: Both names are live C strings; these filesystems need no data.
    if unsafe {
        mount(
            kind.as_ptr(),
            path.as_ptr(),
            kind.as_ptr(),
            0,
            std::ptr::null(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn child(path: &str) -> Command {
    let mut c = Command::new(path);
    c.env_clear()
        .env("PATH", "/usr/bin")
        .env("HOME", "/tmp")
        .env("XDG_RUNTIME_DIR", "/tmp/run")
        .env("FEX_ROOTFS", "/rootfs")
        .uid(1000)
        .gid(1000);
    c
}

fn dynamic() -> io::Result<()> {
    let target = "/dynamic";
    check(
        matches!(child(target).status(), Err(e) if e.raw_os_error()==Some(8)),
        "dynamic ENOEXEC",
    )?;
    let translate = || -> io::Result<std::process::Output> {
        child("/usr/bin/FEX")
            .arg(target)
            .stdin(Stdio::from(File::open("/challenge")?))
            .output()
    };
    // FEX returns -ENOEXEC (248) before x86 startup; ld.so returns 127
    // when the interpreter is present but the DT_NEEDED object is absent.
    for (file, code, reason) in [
        (
            "/rootfs/lib64/ld-linux-x86-64.so.2",
            248,
            "Invalid or Unsupported elf file",
        ),
        ("/rootfs/lib64/libc.so.6", 127, "libc.so.6"),
    ] {
        fs::rename(file, "/held")?;
        let attempt = translate();
        fs::rename("/held", file)?;
        let failed = attempt?;
        check(
            failed.status.code() == Some(code)
                && failed.stdout.is_empty()
                && String::from_utf8_lossy(&failed.stderr).contains(reason),
            file,
        )?;
    }
    println!("FEX: dynamic=ENOEXEC no_interp=248 no_libc=127");
    let output = translate()?;
    check(
        output.status.success() && output.stdout.len() == 16,
        "dynamic translation",
    )?;
    let result = u128::from_be_bytes(output.stdout.try_into().unwrap());
    println!("FEX: dynamic_output={result:032x} exit=0");
    Ok(())
}

fn run() -> io::Result<()> {
    mount_fs(c"/proc", c"proc")?;
    mount_fs(c"/dev", c"devtmpfs")?;
    mount_fs(c"/sys", c"sysfs")?;
    fs::create_dir_all("/dev/shm")?;
    mount_fs(c"/dev/shm", c"tmpfs")?;
    std::os::unix::fs::chown("/tmp", Some(1000), Some(1000))?;
    std::os::unix::fs::chown("/tmp/run", Some(1000), Some(1000))?;
    let mut uts = [[0; 65]; 6];
    // SAFETY: Linux utsname has six buffers of 65 chars. AT_PAGESZ and
    // AT_HWCAP are integer entries from the kernel's auxiliary vector.
    unsafe {
        check(uname(&mut uts) == 0, "uname")?;
        check(CStr::from_ptr(uts[4].as_ptr()) == c"aarch64", "machine")?;
        check(CStr::from_ptr(uts[2].as_ptr()) == c"7.2.0-pico4", "release")?;
        check(getauxval(6) == 4096, "page")?;
        let hw = getauxval(16);
        check(hw & 0x102 == 0x102, "ASIMD and atomics")?;
        println!("FEX: aarch64 7.2.0-pico4 page=4096 hwcap={hw:x}");
    }
    let target = "/workload";
    check(
        matches!(child(target).status(), Err(e) if e.raw_os_error()==Some(8)),
        "expected ENOEXEC",
    )?;
    let loader = "/lib/ld-linux-aarch64.so.1";
    fs::rename(loader, "/held")?;
    let missing = child("/usr/bin/FEX").arg(target).status();
    fs::rename("/held", loader)?;
    check(
        matches!(missing, Err(e) if e.raw_os_error()==Some(2)),
        "expected ENOENT",
    )?;
    println!("FEX: direct=ENOEXEC loader_removed=ENOENT");
    let output = child("/usr/bin/FEX")
        .arg(target)
        .stdin(Stdio::from(File::open("/challenge")?))
        .output()?;
    if output.stdout.len() != 16 || !matches!(output.status.code(), Some(64..=95)) {
        return Err(io::Error::other("translation"));
    }
    let result = u128::from_be_bytes(output.stdout.try_into().unwrap());
    println!(
        "FEX: output={result:032x} exit={}",
        output.status.code().unwrap()
    );
    dynamic()
}

fn main() {
    if std::process::id() != 1 {
        std::process::exit(1);
    }
    if let Err(e) = run() {
        println!("FEX: error {e}");
    }
    let _ = io::stdout().flush();
    // SAFETY: Linux POWER_OFF, only for this disposable virtual machine.
    unsafe {
        reboot(0x4321fedc);
    }
    loop {
        std::thread::park();
    }
}
