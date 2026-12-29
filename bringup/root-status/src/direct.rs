// SPDX-License-Identifier: MIT
//! The unit supervises the pipe. Serial queries only read the latest projection.
use crate::probes;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::process::{Command, Stdio};

const UNIT: &str = "frico-display-test.service";
const DIR: &str = "/run/frico-display-test";
const PASS: [&str; 2] = ["10 1 ? 90 3 1 2 1", "10 1 ? 90 3 1 2 2"];

fn armed() -> bool {
    let path = "/run/frico-display-test.boot";
    fs::symlink_metadata(path).is_ok_and(|m| {
        m.is_file()
            && m.uid() == 0
            && m.gid() == 0
            && m.mode() & 0o7777 == 0o444
            && m.nlink() == 1
            && m.len() == 21
    }) && fs::read(path).is_ok_and(|b| b == b"FRICO_DISPLAY_RAM_V1\n")
}

fn reason(fields: &str) -> Option<u8> {
    let mut parts = fields.split(' ');
    let stage = parts.next()?.parse::<u8>().ok()?;
    let reason = parts.next()?.parse::<u8>().ok()?;
    let vk = parts.next()?;
    let hz = parts.next()?;
    let ack = parts.next()?.parse::<u8>().ok()?;
    let kms = parts.next()?.parse::<u8>().ok()?;
    let release = parts.next()?.parse::<u8>().ok()?;
    let legacy = parts.next()?.parse::<u8>().ok()?;
    (stage <= 10
        && reason <= 11
        && (vk == "?" || vk.parse::<i32>().is_ok_and(|n| n.to_string() == vk))
        && matches!(hz, "0" | "90")
        && ack <= 3
        && kms <= 12
        && legacy <= 2
        && (kms != 0 || legacy == 0)
        && (legacy != 0 || matches!(kms, 0 | 2 | 3))
        && (reason != 9 || (stage == 6 && kms >= 2 && ack & 1 == 1))
        && release <= 3
        && fields == format!("{stage} {reason} {vk} {hz} {ack} {kms} {release} {legacy}")
        && (reason != 1 || PASS.contains(&fields)))
    .then_some(reason)
}

fn publish(dir: &Path, fields: &str) -> io::Result<()> {
    let temp = dir.join("next");
    let mut f = File::create_new(&temp)?;
    f.write_all(fields.as_bytes())?;
    fs::rename(temp, dir.join("summary"))
}

fn consume(pipe: impl Read, dir: &Path) -> io::Result<u8> {
    let mut input = BufReader::with_capacity(64, pipe);
    let mut last = 0;
    for i in 0..=16 {
        let mut buf = Vec::new();
        if input.by_ref().take(65).read_until(b'\n', &mut buf)? == 0 {
            break;
        }
        let fields = std::str::from_utf8(&buf)
            .ok()
            .and_then(|s| s.strip_prefix("FRICO_PRESENT_V2 "))
            .and_then(|s| s.strip_suffix('\n'))
            .filter(|_| i < 16 && buf.len() <= 64 && last == 0)
            .ok_or(io::ErrorKind::InvalidData)?;
        last = reason(fields).ok_or(io::ErrorKind::InvalidData)?;
        publish(dir, fields)?;
    }
    if last == 0 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(last)
}

fn run(dir: &Path, command: &mut Command) -> io::Result<()> {
    File::create_new(dir.join("claimed"))?;
    let mut child = command
        .env_clear()
        .env("PATH", "/usr/bin")
        .env("LC_ALL", "C")
        .env("HOME", "/home/steamos")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let result = consume(child.stdout.take().unwrap(), dir);
    if result.is_err() {
        let _ = child.kill();
    }
    let status = child.wait()?;
    match (result, status.code()) {
        (Ok(1), Some(0)) => Ok(()),
        (Ok(2..=11), Some(1)) => Err(io::Error::other("display check failed")),
        _ => {
            let _ = fs::remove_file(dir.join("summary"));
            Err(io::ErrorKind::InvalidData.into())
        }
    }
}

pub(super) fn supervise() -> io::Result<()> {
    // SAFETY: credential and no-new-privileges queries have no pointer arguments.
    if !armed()
        || unsafe {
            libc::getuid() != 1000
                || libc::geteuid() != 1000
                || libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1
        }
        || !fs::read_to_string("/proc/self/cgroup")?
            .lines()
            .any(|s| s.ends_with("/frico-display-test.service"))
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    run(
        Path::new(DIR),
        Command::new("/usr/lib/frico/display-test").arg("--phoenix-ram-display-test"),
    )
}

fn read(dir: &Path) -> Option<String> {
    let meta = dir.symlink_metadata().ok()?;
    if !meta.is_dir() || meta.uid() != 1000 || meta.mode() & 0o777 != 0o700 {
        return None;
    }
    // Pin without opening a substituted device, FIFO or symlink for reading.
    let path = dir.join("summary");
    let handle = File::options()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
        .open(path)
        .ok()?;
    let m = handle.metadata().ok()?;
    if !m.is_file() || m.uid() != 1000 || m.nlink() != 1 || m.len() > 64 {
        return None;
    }
    use std::os::fd::AsRawFd;
    let mut data = String::new();
    File::open(format!("/proc/self/fd/{}", handle.as_raw_fd()))
        .ok()?
        .take(65)
        .read_to_string(&mut data)
        .ok()?;
    reason(&data)?;
    Some(data)
}

fn project(unit: &str, fields: Option<&str>) -> String {
    let has = |line| unit.lines().any(|l| l == line);
    let data = fields.unwrap_or("");
    let state = if !has("LoadState=loaded") {
        return "unavailable".into();
    } else if has("ActiveState=activating")
        || has("ActiveState=inactive")
        || has("ActiveState=deactivating")
    {
        "pending"
    } else if has("Result=timeout") {
        "timeout"
    } else if has("ActiveState=active")
        && has("Result=success")
        && has("ExecMainStatus=0")
        && PASS.contains(&data)
    {
        "passed"
    } else if has("ActiveState=failed")
        && has("Result=exit-code")
        && has("ExecMainStatus=1")
        && matches!(reason(data), Some(2..=11))
    {
        "failed"
    } else {
        return "unavailable".into();
    };
    if data.is_empty() {
        state.into()
    } else {
        format!("{state} {data}")
    }
}

pub(super) fn snapshot() -> String {
    if !armed() {
        return "unavailable".into();
    }
    let unit = probes::unit_data(&[UNIT], false);
    project(&unit, read(Path::new(DIR)).as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, symlink};

    #[test]
    fn strict_terminal_and_timeout() {
        let good = "LoadState=loaded\nActiveState=active\nExecMainStatus=0\nResult=success";
        let bad = "LoadState=loaded\nActiveState=failed\nExecMainStatus=1\nResult=exit-code";
        for pass in PASS {
            assert_eq!(project(good, Some(pass)), format!("passed {pass}"));
            assert_eq!(project(bad, Some(pass)), "unavailable");
        }
        assert_eq!(project(good, Some("10 1 ? 90 3 1 2")), "unavailable");
        for data in [
            "1 3 ? 0 0 0 0 0",
            "0 2 ? 0 0 0 0 0",
            "4 7 -1000000000 90 0 0 2 0",
            "6 9 ? 90 3 2 2 0",
            "6 9 ? 90 3 8 2 1",
        ] {
            assert_eq!(project(bad, Some(data)), format!("failed {data}"));
            assert_eq!(project(good, Some(data)), "unavailable");
        }
        assert_eq!(
            project(
                "LoadState=loaded\nActiveState=failed\nResult=timeout",
                Some("7 0 ? 90 1 1 1 1")
            ),
            "timeout 7 0 ? 90 1 1 1 1"
        );
        assert_eq!(project("", None), "unavailable");
        for data in [
            "10 1 ? 90 3 1 1 2",
            "10 1 ? 90 3 1 2 0",
            "6 9 ? 90 3 13 2 1",
            "1 3 ? 0 0 0 0 extra",
            "1 3 +1 0 0 0 0 0",
            "1 3 2147483648 0 0 0 0 0",
            "1 3 ? 0 4 0 0 0",
            "1 3 ? 0 0 3 0 3",
        ] {
            assert_eq!(reason(data), None);
        }
    }

    #[test]
    fn bounded_atomic_records() {
        let root = std::env::temp_dir().join(format!("frico-pipe-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let step = "FRICO_PRESENT_V2 7 0 ? 90 1 1 1 1\n";
        let end = format!("FRICO_PRESENT_V2 {}\n", PASS[0]);
        for data in [
            step.repeat(16) + &end,
            end.clone() + &end,
            end.trim_end().into(),
            "x".repeat(1024),
            step.into(),
            "private\n".into(),
            "FRICO_PRESENT_V1 10 1 ? 90 3 1 2\n".into(),
        ] {
            assert!(consume(data.as_bytes(), &root).is_err());
        }
        assert_eq!(
            consume((step.repeat(15) + &end).as_bytes(), &root).unwrap(),
            1
        );
        assert_eq!(fs::read_to_string(root.join("summary")).unwrap(), PASS[0]);
        symlink("summary", root.join("other")).unwrap();
        fs::rename(root.join("other"), root.join("summary")).unwrap();
        assert!(read(&root).is_none());
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn actual_user_once_and_hung_pipe() {
        // Test fixture only. No service, user manager or graphics access.
        // SAFETY: getuid has no pointer arguments.
        if unsafe { libc::getuid() } != 1000 {
            return;
        }
        for hang in [false, true] {
            let root =
                std::env::temp_dir().join(format!("frico-uid-{}-{hang}", std::process::id()));
            fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
            let mut cmd = Command::new("/usr/bin/timeout");
            cmd.args([
                "-k",
                "0.2",
                "1",
                "/usr/bin/python3",
                "-IBS",
                "-c",
                r#"
import os,sys,time
assert os.getuid()==os.geteuid()==1000
assert dict(os.environ)==dict(PATH='/usr/bin',LC_ALL='C',HOME='/home/steamos')
print('FRICO_PRESENT_V2 1 3 ? 0 0 0 0 0',flush=True)
if sys.argv[1]=='true':time.sleep(20)
sys.exit(1)
"#,
                &hang.to_string(),
            ]);
            let start = std::time::Instant::now();
            assert!(run(&root, &mut cmd).is_err());
            assert!(start.elapsed().as_secs() < 5);
            if hang {
                assert!(read(&root).is_none());
            } else {
                assert_eq!(read(&root).as_deref(), Some("1 3 ? 0 0 0 0 0"));
            }
            assert_eq!(
                run(&root, &mut cmd).unwrap_err().kind(),
                io::ErrorKind::AlreadyExists
            );
            fs::remove_dir_all(root).unwrap();
        }
    }
}
