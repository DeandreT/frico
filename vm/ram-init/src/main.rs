// SPDX-License-Identifier: MIT
//! Three invocations of one static binary. No module loading or storage discovery.
use std::{
    ffi::CStr,
    fs,
    io::{self, Read, Write},
    os::unix::{fs::MetadataExt, process::CommandExt},
    process::Command,
};

const ARGS: &[u8] = include_bytes!("../../ram-verify/args.txt");
const SYSTEMD: &str = "/usr/lib/systemd/systemd";

fn read(path: &str) -> Option<Vec<u8>> {
    let mut b = Vec::new();
    fs::File::open(path)
        .ok()?
        .take(513)
        .read_to_end(&mut b)
        .ok()?;
    (b.len() <= 512).then_some(b)
}

fn dt(key: &str) -> Option<Vec<u8>> {
    read(&format!("/sys/firmware/devicetree/base/{key}"))
}

fn mount(kind: &CStr, path: &CStr) -> Option<()> {
    let options = if path == c"/run" {
        c"mode=0755".as_ptr().cast()
    } else {
        std::ptr::null()
    };
    // SAFETY: constant NUL-terminated strings or null mount data.
    (unsafe {
        libc::mount(
            kind.as_ptr(),
            path.as_ptr(),
            kind.as_ptr(),
            libc::MS_NOSUID,
            options,
        )
    } == 0)
        .then_some(())
}

fn fs_type(path: &CStr) -> Option<u64> {
    // SAFETY: statfs writes the initialized structure on success.
    let mut info = std::mem::MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::statfs(path.as_ptr(), info.as_mut_ptr()) } != 0 {
        return None;
    }
    Some(unsafe { info.assume_init() }.f_type as u64)
}

fn member(record: &[u8], procs: &[u8], unit: &str, pid: u32) -> bool {
    record == format!("0::/system.slice/{unit}.service\n").as_bytes()
        && procs == format!("{pid}\n").as_bytes()
}

fn unit_group(unit: &str) -> Option<()> {
    let path = format!("/sys/fs/cgroup/system.slice/{unit}.service/cgroup.procs");
    (fs_type(c"/sys/fs/cgroup")? == 0x63677270
        && read("/proc/1/cgroup")? == b"0::/init.scope\n"
        && member(
            &read("/proc/self/cgroup")?,
            &read(&path)?,
            unit,
            std::process::id(),
        ))
    .then_some(())
}

fn ram_only() -> Option<()> {
    if fs_type(c"/")? != libc::TMPFS_MAGIC as u64
        || !dt("compatible")?
            .split(|b| *b == 0)
            .any(|s| s == b"linux,dummy-virt")
        || dt("psci/method")? != b"hvc\0"
        || dt("chosen/stdout-path")? != b"/pl011@9000000\0"
        || dt("pl011@9000000/compatible")? != b"arm,pl011\0arm,primecell\0"
        || read("/sys/class/tty/console/active")? != b"ttyAMA0\n"
        || read("/proc/cmdline")? != ARGS
        || dt("chosen/bootargs")?.strip_suffix(b"\0") != ARGS.strip_suffix(b"\n")
    {
        return None;
    }
    for path in ["/sys/class/block", "/sys/block", "/proc/partitions"] {
        if fs::symlink_metadata(path).err()?.kind() != io::ErrorKind::NotFound {
            return None;
        }
    }
    Some(())
}

fn challenge(line: &str) -> Option<&str> {
    let n = line.strip_prefix("FRICO_PING ")?.strip_suffix('\n')?;
    (n.len() == 32 && n.bytes().all(|c| c.is_ascii_hexdigit())).then_some(n)
}

fn manager_witness(mut out: impl Write) -> io::Result<()> {
    // Finish any unterminated terminal reset sequence on its own line.
    out.write_all(b"\nRAM_MANAGER=systemd pid=1 init.scope ram-manager.service tmpfs noblock\n")
}

fn run() -> Option<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    // SAFETY: process identity queries take no pointers.
    let ids = unsafe {
        (
            libc::getuid(),
            libc::geteuid(),
            libc::getgid(),
            libc::getegid(),
        )
    };
    if std::process::id() == 1 && args.is_empty() && ids == (0, 0, 0, 0) {
        mount(c"sysfs", c"/sys")?;
        mount(c"proc", c"/proc")?;
        ram_only()?;
        // Initial tmpfs may default to 01777. Protect it before dropping privileges.
        // SAFETY: constant NUL-terminated path, mode has no special bits.
        if unsafe { libc::chmod(c"/".as_ptr(), 0o755) } != 0 {
            return None;
        }
        mount(c"devtmpfs", c"/dev")?;
        mount(c"tmpfs", c"/run")?;
        for path in ["/", "/run"] {
            let m = fs::metadata(path).ok()?;
            if (m.uid(), m.gid(), m.mode() & 0o7777) != (0, 0, 0o755) {
                return None;
            }
        }
        let address = |key| Some(u64::from_be_bytes(dt(key)?.try_into().ok()?));
        let a = address("chosen/linux,initrd-start")?;
        let b = address("chosen/linux,initrd-end")?;
        if a < 0x60000000
            || b > 0x70000000
            || a >= b
            || b - a > 16_416_768
            || !a.is_multiple_of(4096)
        {
            return None;
        }
        println!("\nRAM_INIT=tmpfs noblock {a:08x} {b:08x}");
        // The unpacked tmpfs is already the final root. No switch_root deletion.
        let _ = Command::new(SYSTEMD)
            .env_clear()
            .env("PATH", "/usr/bin")
            .exec();
        return None;
    }
    ram_only()?;
    // SAFETY: getppid has no arguments.
    if unsafe { libc::getppid() } != 1 || args.len() != 1 {
        return None;
    }
    match args[0].as_str() {
        "manager" if ids == (0, 0, 0, 0) => {
            unit_group("ram-manager")?;
            let actual = fs::metadata("/proc/1/exe").ok()?;
            let want = fs::metadata(SYSTEMD).ok()?;
            if (actual.dev(), actual.ino()) != (want.dev(), want.ino()) {
                return None;
            }
            manager_witness(io::stdout().lock()).ok()?;
        }
        "service" if ids == (1000, 1000, 1000, 1000) => {
            unit_group("ram-service")?;
            println!("FRICO_VM_HANDSHAKE_READY");
            io::stdout().flush().ok()?;
            let mut buf = [0; 44];
            io::stdin().read_exact(&mut buf).ok()?;
            let nonce = challenge(std::str::from_utf8(&buf).ok()?)?;
            println!(
                "RAM_SERVICE={nonce} uid=1000 gid=1000 ppid=1 cgroup2=ram-service.service noblock"
            );
        }
        _ => return None,
    }
    Some(())
}
fn main() {
    if run().is_none() {
        eprintln!("RAM_ERROR");
        std::process::exit(1)
    }
}
#[test]
fn manager_boundary() {
    let mut output = b"\x1b[!p\x1b]104\x07\x1b[?7h".to_vec();
    manager_witness(&mut output).unwrap();
    assert_eq!(
        output,
        b"\x1b[!p\x1b]104\x07\x1b[?7h\nRAM_MANAGER=systemd pid=1 init.scope ram-manager.service tmpfs noblock\n"
    );
}

#[test]
fn membership() {
    let record = b"0::/system.slice/ram-service.service\n";
    assert!(member(record, b"24\n", "ram-service", 24));
    assert!(!member(record, b"24\n", "ram-manager", 24));
    assert!(!member(record, b"124\n", "ram-service", 24));
    assert!(!member(record, b"24\n25\n", "ram-service", 24));
    assert!(!member(b"0::/\n", b"24\n", "ram-service", 24));
}
#[test]
fn framing() {
    let line = "FRICO_PING 0123456789abcdef0123456789abcdef\n";
    assert_eq!(line.len(), 44);
    assert!(challenge(line).is_some());
    for invalid in [line.trim_end(), &line[1..], "FRICO_PING \n"] {
        assert!(challenge(invalid).is_none())
    }
}
