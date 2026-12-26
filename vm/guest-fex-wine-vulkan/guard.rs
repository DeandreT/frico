// SPDX-License-Identifier: MIT
//! Trusted root-owned initramfs. PID 1 alone can change the namespace and
//! does not restore a withheld file until the supervised worker is reaped.
use super::{HOST, PROBE, WINE, digest::sha256, runtime};
use std::{
    fs,
    io::{self, Read, Write},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt},
        process::CommandExt,
    },
    path::Path,
    process::{Command, Stdio},
};

pub const DIR: &str = "/usr/lib/aarch64-linux-gnu/fex-emu/HostThunks";
pub const DENIED: &str =
    "guard: ENOENT /usr/lib/aarch64-linux-gnu/fex-emu/HostThunks/libvulkan-host.so";
pub const ENTER: &str = "guard: bridge verified, requesting permit";
pub const REFUSED: i32 = 43;
pub const GO: u8 = 0xa5;
const HASH: &str = "573cb146a12cd83f5c9d05848aeda5034e85d6cf218914b39a41a73fd6ba68af";
const SIZE: u64 = 1055424;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Fault {
    Parent,
    Absent,
    Substitution,
    Type,
    Permissions,
    RootPermissions,
    Size,
    Architecture,
    Digest,
    Io,
    Permit,
    Exec,
}
type Result<T> = std::result::Result<T, Fault>;

// Direct rustc, no libc crate. Linux arm64 overrides asm-generic/fcntl.h.
#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "aarch64", target_arch = "x86_64")
)))]
compile_error!("unverified Linux open flags");
#[cfg(target_arch = "aarch64")]
const O_NOFOLLOW: i32 = 1 << 15;
#[cfg(target_arch = "x86_64")]
const O_NOFOLLOW: i32 = 1 << 17;
const O_NONBLOCK: i32 = 1 << 11;
const OPEN_FLAGS: i32 = O_NOFOLLOW | O_NONBLOCK;
#[cfg(target_arch = "aarch64")]
const _: () = assert!(OPEN_FLAGS == 0x8800 && OPEN_FLAGS & (1 << 17) == 0);
#[cfg(target_arch = "x86_64")]
const _: () = assert!(OPEN_FLAGS == 0x20800);

fn open_bridge(path: &Path) -> io::Result<fs::File> {
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(OPEN_FLAGS)
        .open(path)
}

// Only the final lstat may return Absent. A dangling symlink is present.
fn inspect(root: &Path, owner: (u32, u32), size: u64, hash: &str) -> Result<()> {
    let mut path = root.to_owned();
    let device = fs::metadata(root).map_err(|_| Fault::Parent)?.dev();
    let trusted = |m: &fs::Metadata| {
        if m.dev() != device {
            return Err(Fault::Substitution);
        }
        if (m.uid(), m.gid()) != owner || m.mode() & 0o7777 != 0o755 {
            return Err(Fault::Permissions);
        }
        Ok(())
    };
    for part in DIR[1..].split('/') {
        path.push(part);
        let m = fs::symlink_metadata(&path).map_err(|_| Fault::Parent)?;
        if m.is_symlink() {
            return Err(Fault::Substitution);
        }
        if !m.is_dir() {
            return Err(Fault::Type);
        }
        trusted(&m)?;
    }
    path.push("libvulkan-host.so");
    let m = fs::symlink_metadata(&path).map_err(|e| {
        if e.raw_os_error() == Some(2) {
            Fault::Absent
        } else {
            Fault::Io
        }
    })?;
    if m.is_symlink() {
        return Err(Fault::Substitution);
    }
    if !m.is_file() {
        return Err(Fault::Type);
    }
    if m.nlink() != 1 {
        return Err(Fault::Substitution);
    }
    trusted(&m)?;
    if m.len() != size {
        return Err(Fault::Size);
    }
    let file = open_bridge(&path).map_err(|_| Fault::Io)?;
    let fd = file.metadata().map_err(|_| Fault::Io)?;
    if (fd.dev(), fd.ino()) != (m.dev(), m.ino()) {
        return Err(Fault::Substitution);
    }
    let mut bytes = Vec::with_capacity(size as usize);
    file.take(size + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Fault::Io)?;
    if bytes.len() as u64 != size {
        return Err(Fault::Size);
    }
    if !bytes.starts_with(b"\x7fELF\x02\x01\x01") || bytes.get(16..20) != Some(&[3, 0, 183, 0]) {
        return Err(Fault::Architecture);
    }
    if sha256(bytes) != hash {
        return Err(Fault::Digest);
    }
    Ok(())
}

fn bridge() -> Result<()> {
    let root = fs::symlink_metadata("/").map_err(|_| Fault::Parent)?;
    if !root.is_dir()
        || (root.uid(), root.gid()) != (0, 0)
        || !matches!(root.mode() & 0o7777, 0o755 | 0o1755)
    {
        return Err(Fault::RootPermissions);
    }
    inspect(Path::new("/"), (0, 0), SIZE, HASH)
}
pub fn required() -> io::Result<()> {
    bridge().map_err(|e| io::Error::other(format!("bridge prerequisite {e:?}: {HOST}")))
}

pub fn worker(icd: bool) -> Command {
    let mut cmd = Command::new("/init");
    cmd.env_clear()
        .uid(1000)
        .gid(1000)
        .arg(if icd { "--icd" } else { "--launch" })
        .stdin(Stdio::piped());
    cmd
}

pub(super) fn workload(icd: bool) -> Command {
    let mut cmd = runtime(WINE);
    cmd.arg(PROBE)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    if icd {
        cmd.env("VK_LOADER_DEBUG", "error")
            .env("WINEDEBUG", "-all,err+all,warn+vulkan,warn+d3dkmt");
    }
    cmd
}

// The worker cannot tell a withheld bridge from an ordinary render request.
// An unbuffered one-byte read leaves the eight challenge bytes for exec.
fn boundary(
    verified: Result<()>,
    mut input: impl Read,
    mut diag: impl Write,
    enter: impl FnOnce() -> Result<()>,
) -> Result<()> {
    verified?;
    writeln!(diag, "{ENTER}").map_err(|_| Fault::Io)?;
    let mut permit = [0];
    input.read_exact(&mut permit).map_err(|_| Fault::Permit)?;
    if permit != [GO] {
        return Err(Fault::Permit);
    }
    enter().map_err(|_| Fault::Exec)
}

fn status(result: Result<()>, mut diag: impl Write) -> i32 {
    match result {
        Err(Fault::Absent) if writeln!(diag, "{DENIED}").is_ok() => REFUSED,
        other => {
            let _ = writeln!(diag, "guard: failed {other:?}");
            44
        }
    }
}

pub fn entry() -> i32 {
    unsafe extern "C" {
        fn getppid() -> i32;
        fn getuid() -> u32;
        fn geteuid() -> u32;
        fn getgid() -> u32;
        fn getegid() -> u32;
    }
    // SAFETY: Linux identity queries take no pointers.
    if unsafe { (getppid(), getuid(), geteuid(), getgid(), getegid()) }
        != (1, 1000, 1000, 1000, 1000)
    {
        return 44;
    }
    let icd = match std::env::args().skip(1).collect::<Vec<_>>().as_slice() {
        [s] if s == "--launch" => false,
        [s] if s == "--icd" => true,
        _ => return 44,
    };
    use std::os::fd::AsFd;
    let Ok(input) = io::stdin().as_fd().try_clone_to_owned() else {
        return 44;
    };
    let result = boundary(bridge(), fs::File::from(input), io::stderr(), || {
        let err = workload(icd).exec();
        eprintln!("guard: FEX exec {err}");
        Err(Fault::Exec)
    });
    status(result, io::stderr())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn final_open_itself_rejects_readable_symlink() {
        let dir = std::env::temp_dir().join(format!("nofollow-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let target = dir.join("regular");
        let link = dir.join("libvulkan-host.so");
        fs::write(&target, b"synthetic").unwrap();
        symlink(&target, &link).unwrap();
        assert_eq!(fs::read(&link).unwrap(), b"synthetic");
        assert_eq!(open_bridge(&target).unwrap().metadata().unwrap().len(), 9);
        // No inspect(), symlink_metadata(), or preliminary type gate here.
        let errno = open_bridge(&link).unwrap_err().raw_os_error();
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(errno, Some(40)); // Linux ELOOP
    }

    #[test]
    fn known_digests() {
        assert_eq!(
            sha256(Vec::new()),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256(b"abc".to_vec()),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256(vec![b'a'; 1_000_000]),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn frozen_launch() {
        assert_eq!(HOST, format!("{DIR}/libvulkan-host.so"));
        assert_eq!(DENIED, format!("guard: ENOENT {HOST}"));
        for icd in [false, true] {
            let launch = worker(icd);
            assert_eq!(launch.get_program(), "/init");
            assert_eq!(launch.get_args().len(), 1);
            let cmd = workload(icd);
            assert_eq!(cmd.get_program(), "/usr/bin/FEX");
            assert_eq!(cmd.get_current_dir(), Some(Path::new("/")));
            assert!(cmd.get_args().eq(["/usr/bin/wine", "/probe.exe"]));
            let env: std::collections::BTreeMap<_, _> = cmd
                .get_envs()
                .map(|(k, v)| (k.to_str().unwrap(), v.unwrap().to_str().unwrap()))
                .collect();
            assert_eq!(env["FEX_THUNKHOSTLIBS"], DIR);
            assert_eq!(env["FEX_APP_CONFIG_LOCATION"], format!("{DIR}/"));
            assert_eq!(env["FEX_ROOTFS"], "/rootfs");
            assert_eq!(env.get("VK_LOADER_DEBUG").copied(), icd.then_some("error"));
            assert!(!env.contains_key("FEX_APP_CONFIG") && !env.contains_key("LD_PRELOAD"));
        }
    }

    #[test]
    fn permit_is_independent_and_consumes_one_byte() {
        for input in [&[][..], &[0], &[GO - 1]] {
            let mut log = vec![];
            let result = boundary(Ok(()), input, &mut log, || panic!("unpermitted exec"));
            assert_eq!(result, Err(Fault::Permit));
            assert_eq!(log, format!("{ENTER}\n").as_bytes());
            assert_eq!(status(result, &mut log), 44);
        }
        let mut input = &[GO, 1, 2, 3][..];
        let calls = Cell::new(0);
        let mut log = vec![];
        let result = boundary(Ok(()), &mut input, &mut log, || {
            calls.set(calls.get() + 1);
            Err(Fault::Exec)
        });
        assert_eq!(calls.get(), 1);
        assert_eq!(input, &[1, 2, 3]);
        assert_eq!(status(result, &mut log), 44);
        assert!(!String::from_utf8(log).unwrap().contains(DENIED));
    }

    #[test]
    fn cold_present_withheld_restored_and_corrupt() {
        let root = std::env::temp_dir().join(format!("guard-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        struct Remove(std::path::PathBuf);
        impl Drop for Remove {
            fn drop(&mut self) {
                fs::remove_dir_all(&self.0).unwrap()
            }
        }
        let _cleanup = Remove(root.clone());
        let m = fs::metadata(&root).unwrap();
        let owner = (m.uid(), m.gid());
        let dir = root.join(&DIR[1..]);
        let file = root.join(&HOST[1..]);
        let held = root.join("held");
        let mut bytes = vec![0; 128];
        bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        bytes[16..20].copy_from_slice(&[3, 0, 183, 0]);
        let h = sha256(bytes.clone());
        let inspect_now = || inspect(&root, owner, 128, &h);
        let deny = |reason| {
            let result = inspect_now();
            assert_eq!(result, Err(reason));
            let mut log = vec![];
            let mut permit = &[GO][..];
            let err = boundary(result, &mut permit, &mut log, || {
                panic!("crossed exec boundary")
            });
            assert_eq!(permit, &[GO]);
            assert!(log.is_empty());
            let code = status(err, &mut log);
            assert_eq!(code == 43, reason == Fault::Absent);
            assert_eq!(
                log == format!("{DENIED}\n").as_bytes(),
                reason == Fault::Absent
            );
        };
        deny(Fault::Parent);
        fs::create_dir_all(&dir).unwrap();
        let mode = |p: &Path, n| fs::set_permissions(p, fs::Permissions::from_mode(n)).unwrap();
        for p in dir.ancestors().take_while(|p| *p != root) {
            mode(p, 0o755)
        }
        deny(Fault::Absent);
        fs::write(&file, &bytes).unwrap();
        mode(&file, 0o755);
        inspect_now().unwrap();
        assert_eq!(inspect(&root, owner, 128, HASH), Err(Fault::Digest));
        assert_eq!(
            inspect(&root, (owner.0 + 1, owner.1), 128, &h),
            Err(Fault::Permissions)
        );
        super::super::withheld(file.to_str().unwrap(), held.to_str().unwrap(), || {
            deny(Fault::Absent);
            assert_eq!(fs::read_dir(&dir)?.count(), 0);
            assert_eq!(fs::read(&held)?, bytes);
            Ok(())
        })
        .unwrap();
        inspect_now().unwrap();
        assert!(!held.exists());
        mode(&file, 0o777);
        deny(Fault::Permissions);
        mode(&file, 0o755);
        mode(&dir, 0o775);
        deny(Fault::Permissions);
        mode(&dir, 0o755);
        fs::hard_link(&file, &held).unwrap();
        deny(Fault::Substitution);
        fs::remove_file(&held).unwrap();
        bytes[18] = 62;
        fs::write(&file, &bytes).unwrap();
        deny(Fault::Architecture);
        bytes[18] = 183;
        bytes[127] = 1;
        fs::write(&file, &bytes).unwrap();
        deny(Fault::Digest);
        fs::write(&file, b"short").unwrap();
        deny(Fault::Size);
        fs::remove_file(&file).unwrap();
        fs::create_dir(&file).unwrap();
        deny(Fault::Type);
        fs::remove_dir(&file).unwrap();
        symlink(&held, &file).unwrap();
        deny(Fault::Substitution);
        fs::rename(&dir, &held).unwrap();
        symlink(&held, &dir).unwrap();
        deny(Fault::Substitution);
    }

    // Run only in the synthetic test binary. The test harness prints its own
    // banner; delimit it before calling the shared check and exit directly.
    #[test]
    fn refusal_child() {
        let Some(expected) = std::env::var_os("SYNTHETIC_GUARD_PIN") else {
            return;
        };
        let root = std::env::current_dir().unwrap();
        let m = fs::metadata(&root).unwrap();
        println!("begin guarded request");
        io::stdout().flush().unwrap();
        let result = boundary(
            inspect(&root, (m.uid(), m.gid()), 128, expected.to_str().unwrap()),
            io::stdin(),
            io::stderr(),
            || panic!("unexpected target dispatch"),
        );
        std::process::exit(status(result, io::stderr()));
    }

    #[test]
    fn normal_refusal_process_and_independent_eof() {
        let root = std::env::temp_dir().join(format!("refusal-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        struct Fixture(std::path::PathBuf);
        impl Drop for Fixture {
            fn drop(&mut self) {
                fs::remove_dir_all(&self.0).unwrap()
            }
        }
        let _cleanup = Fixture(root.clone());
        let dir = root.join(&DIR[1..]);
        fs::create_dir_all(&dir).unwrap();
        for p in dir.ancestors().take_while(|p| *p != root) {
            fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let mut bytes = vec![0; 128];
        bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        bytes[16..20].copy_from_slice(&[3, 0, 183, 0]);
        let pin = sha256(bytes.clone());
        let run = || {
            let output = Command::new(std::env::current_exe().unwrap())
                .current_dir(&root)
                .env_clear()
                .env("SYNTHETIC_GUARD_PIN", &pin)
                .args(["--exact", "guard::tests::refusal_child", "--nocapture"])
                .stdin(Stdio::null())
                .output()
                .unwrap();
            assert!(output.stdout.ends_with(b"begin guarded request\n"));
            assert_eq!(fs::read_dir(&root).unwrap().count(), 1);
            (
                output.status.code(),
                String::from_utf8(output.stderr).unwrap(),
            )
        };
        assert_eq!(run(), (Some(43), format!("{DENIED}\n")));
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        let file = root.join(&HOST[1..]);
        fs::write(&file, &bytes).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            run(),
            (Some(44), format!("{ENTER}\nguard: failed Err(Permit)\n"))
        );
        bytes[127] = 1;
        fs::write(&file, &bytes).unwrap();
        assert_eq!(run(), (Some(44), "guard: failed Err(Digest)\n".into()));
        assert_eq!(fs::read(&file).unwrap(), bytes);
    }
}
