// SPDX-License-Identifier: MIT

mod cases;
mod evidence;
mod init;
mod process;
mod workspace;

#[cfg(test)]
#[path = "../tests/support/lifecycles.rs"]
mod lifecycles;

use std::{
    env,
    ffi::CStr,
    fs,
    io::{self, Write},
    mem::MaybeUninit,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, ExitCode, Stdio},
    time::Duration,
};

const RUN: &str = "/run/frico-native-xr";

fn verify_kernel() -> io::Result<()> {
    let mut uts = MaybeUninit::<libc::utsname>::uninit();
    // SAFETY: uname writes an entire utsname on success, including
    // NUL-terminated machine and release fields.
    let valid = unsafe {
        if libc::uname(uts.as_mut_ptr()) != 0 {
            return Err(io::Error::last_os_error());
        }
        let uts = uts.assume_init();
        CStr::from_ptr(uts.machine.as_ptr()) == c"aarch64"
            && CStr::from_ptr(uts.release.as_ptr()) == c"7.2.0-pico4"
    };
    if !valid || fs::read_to_string("/proc/1/comm")?.trim_end_matches('\n') != "systemd" {
        return Err(io::Error::other(
            "expected the pinned ARM64 kernel and systemd PID 1",
        ));
    }
    Ok(())
}

fn expected_mounts(mounts: &str) -> bool {
    let mut read_only_root = false;
    let mut payload_tmpfs = false;
    for line in mounts.lines() {
        let mut fields = line.split_ascii_whitespace();
        let (Some(disk), Some(path), Some(fs), Some(options)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        if (disk, path, fs) == ("/dev/nvme0n1", "/", "ext4") {
            read_only_root |= options.split(',').any(|option| option == "ro");
        }
        if (path, fs) == (RUN, "tmpfs") {
            payload_tmpfs |= options.split(',').any(|option| option == "size=229376k");
        }
    }
    read_only_root && payload_tmpfs
}

fn verify_payload(run: &Path) -> io::Result<()> {
    verify_kernel()?;
    if !expected_mounts(&fs::read_to_string("/proc/mounts")?) {
        return Err(io::Error::other(
            "expected read-only NVMe ext4 root and 224 MiB XR tmpfs",
        ));
    }
    let mut checksum = Command::new("/usr/bin/sha256sum");
    checksum
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null())
        .args(["--strict", "--check"])
        .arg(run.join("SHA256SUMS"));
    // The systemd service deadline still bounds the full run (95 or 155 s).
    let status = process::Process::spawn(&mut checksum)?
        .wait_bounded(Duration::from_secs(155), process::TERM_GRACE)?;
    if status != 0 {
        return Err(io::Error::other(
            "pinned disk or RAM payload checksum failed",
        ));
    }
    Ok(())
}

fn run() -> io::Result<()> {
    let uid = workspace::uid();
    let runtime = workspace::runtime(uid)?;
    let run = Path::new(RUN);
    verify_payload(run)?;
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "FRICO_GUEST_XR_DISK_AND_RAM_OK")?;
    writeln!(stdout, "FRICO_GUEST_XR_UNPRIVILEGED {uid} 700")?;
    for case in cases::Stereo::ALL {
        cases::stereo(&mut stdout, &runtime, run, uid, case)?;
    }
    if env::var_os("FRICO_GUEST_XR_CHECK_ZINK").is_some_and(|value| value == "1") {
        let probe = fs::metadata(run.join("bin/frico-zink-probe"))?;
        if !probe.is_file() || probe.permissions().mode() & 0o111 == 0 {
            return Err(io::Error::other("missing executable Zink payload"));
        }
        cases::require_absent(Path::new("/usr/lib/libvulkan_lvp.so"))?;
        cases::require_absent(Path::new("/usr/share/vulkan/icd.d/lvp_icd.aarch64.json"))?;
        for case in cases::Zink::ALL {
            cases::zink(&mut stdout, &runtime, run, uid, case)?;
        }
    }
    process::check_interrupted()?;
    writeln!(stdout, "FRICO_GUEST_XR_DONE")
}

fn main() -> ExitCode {
    if std::process::id() == 1 {
        return init::run_pid1();
    }
    let result = process::handle_signals().and_then(|()| run());
    if let Some(signal) = process::interrupted_by() {
        return ExitCode::from(128 + signal as u8);
    }
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::expected_mounts;

    #[test]
    fn mount_gate_requires_exact_root_and_tmpfs_options() {
        let root = "/dev/nvme0n1 / ext4 ro,noload 0 0\n";
        let run = "tmpfs /run/frico-native-xr tmpfs rw,size=229376k 0 0\n";
        assert!(expected_mounts(&format!("{root}{run}")));
        assert!(!expected_mounts(&format!(
            "{}{run}",
            root.replace("ro,", "rw,")
        )));
        assert!(!expected_mounts(&format!(
            "{root}{}",
            run.replace("229376k", "2293760k")
        )));
        assert!(!expected_mounts(&format!(
            "{root}{}",
            run.replace("xr ", "xr2 ")
        )));
    }
}
