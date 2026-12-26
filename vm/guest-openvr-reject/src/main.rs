// SPDX-License-Identifier: MIT
//! Ordinary-user supervisor for six expected OpenVR initialization refusals.

#[allow(dead_code)]
#[path = "../../guest-gamescope/src/ownership.rs"]
mod ownership;
#[path = "../../guest-xr/src/process.rs"]
mod process;
#[cfg(test)]
mod tests;

use std::{
    fs::{self, OpenOptions},
    io::{self, PipeReader, Read, Write, pipe},
    os::{
        fd::AsRawFd,
        unix::{fs::OpenOptionsExt, process::CommandExt},
    },
    path::Path,
    process::{Command, ExitCode, Stdio},
    time::{Duration, Instant},
};

use process::{Process, TERM_GRACE, check_interrupted, pause_until};

const HOME: &str = "/run/gfx/home";
const REGISTRY: &str = "/run/gfx/home/.config/openvr/openvrpaths.vrpath";
const GAME: &str = "/usr/bin/gamescope";
const DEFAULT: &str =
    include_str!("../../../xr/tests/fixtures/overpressure-2026.12.6/openvrpaths.vrpath");
const LIMIT: usize = 128 * 1024;
const REQUEST: &[u8] = b"IVRClientCore_003\0\0\0";
type Check<T> = Result<T, &'static str>;

struct Case {
    code: u16,
    description: &'static str,
    roots: Option<&'static str>,
}

const CASES: [Case; 6] = [
    Case {
        code: 110,
        description: "Installation path could not be located",
        roots: None,
    },
    Case {
        code: 100,
        description: "Installation Not Found",
        roots: Some("\"/opt/absent\", \"/opt/steamvr\""),
    },
    Case {
        code: 101,
        description: "Installation Corrupt",
        roots: Some("\"/opt/decoy\""),
    },
    Case {
        code: 102,
        description: "vrclient Shared Lib Not Found",
        roots: Some("\"/opt/no-client\""),
    },
    Case {
        code: 104,
        description: "Factory Function Not Found",
        roots: Some("\"/opt/no-export\""),
    },
    Case {
        code: 105,
        description: "Interface Not Found",
        roots: Some("\"/opt/steamvr\""),
    },
];

impl Case {
    fn registry(&self) -> Option<String> {
        self.roots
            .map(|roots| DEFAULT.replace("\"/opt/steamvr\"", roots))
    }

    fn qualify<'a>(
        &self,
        status: i32,
        stderr: &[u8],
        pid: u32,
        reply: &'a [u8],
    ) -> Check<Option<&'a str>> {
        if status != 1 {
            return Err("exit");
        }
        let log = std::str::from_utf8(stderr).map_err(|_| "encoding")?;
        let expected = format!(
            "[gamescope] [Error] openvr: Unable to init VR runtime: {} ({})",
            self.description, self.code
        );
        // Only remove the SGR escapes emitted by Gamescope's LogScope.
        let clean = log
            .replace("\x1b[0;37m", "")
            .replace("\x1b[0;31m", "")
            .replace("\x1b[0m", "");
        let mut diagnostics = clean.lines().filter(|line| {
            line.contains("Unable to init VR runtime") || line.contains("Failed to create backend")
        });
        if diagnostics.next() != Some(expected.as_str())
            || diagnostics.next() != Some("Failed to create backend.")
            || diagnostics.next().is_some()
        {
            return Err("diagnostic");
        }
        if self.code == 105 {
            if reply.len() != 24 || reply[..4] != pid.to_le_bytes() || &reply[4..] != REQUEST {
                return Err("factory_request");
            }
            // Forward the observed bytes, never a label selected by case number.
            return std::ffi::CStr::from_bytes_until_nul(&reply[4..])
                .ok()
                .and_then(|s| s.to_str().ok())
                .map(Some)
                .ok_or("factory_request");
        }
        if !reply.is_empty() {
            return Err("unexpected_factory");
        }
        Ok(None)
    }
}

fn command(path: &str) -> Command {
    let mut cmd = Command::new(path);
    cmd.current_dir("/")
        .env_clear()
        .envs([
            ("HOME", HOME),
            ("XDG_CONFIG_HOME", "/run/gfx/home/.config"),
            ("XDG_RUNTIME_DIR", "/run/gfx/runtime"),
            ("XDG_CACHE_HOME", "/run/gfx/xdg-cache"),
            ("XDG_DATA_HOME", "/run/gfx/home/.local/share"),
            ("PATH", "/usr/bin:/bin"),
            ("LANG", "C"),
            ("LC_ALL", "C"),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null());
    cmd
}

struct Channel {
    reader: PipeReader,
    bytes: Vec<u8>,
    limit: usize,
}

impl Channel {
    fn open(limit: usize) -> io::Result<(Self, io::PipeWriter)> {
        let (reader, writer) = pipe()?;
        // SAFETY: change only our read end; the child writes synchronously.
        if unsafe { libc::fcntl(reader.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((
            Self {
                reader,
                bytes: Vec::new(),
                limit,
            },
            writer,
        ))
    }

    fn drain(&mut self) -> Check<bool> {
        let mut block = [0; 8192];
        loop {
            match self.reader.read(&mut block) {
                Ok(0) => return Ok(true),
                Ok(n) if self.bytes.len() + n <= self.limit => self.bytes.extend(&block[..n]),
                Ok(_) => return Err("output_limit"),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
                Err(_) => return Err("drain"),
            }
        }
    }
}

struct Outcome {
    pid: u32,
    status: i32,
    log: Vec<u8>,
    calls: Vec<u8>,
}

fn supervise(mut cmd: Command, timeout: Duration) -> Check<Outcome> {
    let (mut log, err) = Channel::open(LIMIT).map_err(|_| "stderr")?;
    let (mut calls, writer) = Channel::open(24).map_err(|_| "pipe")?;
    let raw = writer.as_raw_fd();
    // SAFETY: the pipe writer lives through spawn. Only async-signal-safe fd
    // operations occur between fork and exec. Each launch gets a fresh pipe.
    unsafe {
        cmd.stderr(err).pre_exec(move || {
            if libc::dup2(raw, 198) < 0 || libc::fcntl(198, libc::F_SETFD, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = Process::spawn(&mut cmd).map_err(|_| "spawn")?;
    drop(cmd);
    drop(writer);
    let deadline = Instant::now() + timeout;
    loop {
        check_interrupted().map_err(|_| "interrupted")?;
        if Instant::now() >= deadline {
            let _ = child.terminate(TERM_GRACE);
            return Err("timeout");
        }
        let log_end = log.drain()?;
        let reply_end = calls.drain()?;
        if log_end && reply_end && child.exited().map_err(|_| "wait")? {
            let pid = child.pid();
            let status = child.finish().map_err(|_| "reap")?;
            return Ok(Outcome {
                pid,
                status,
                log: log.bytes,
                calls: calls.bytes,
            });
        }
        pause_until(deadline);
    }
}

fn launch(case: &Case) -> Check<Option<String>> {
    let registry = case.registry();
    if let Some(contents) = &registry {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(REGISTRY)
            .map_err(|_| "create_registry")?;
        file.write_all(contents.as_bytes())
            .map_err(|_| "write_registry")?;
    }
    let verify = || match &registry {
        Some(s) => {
            ownership::bounded(Path::new(REGISTRY), 1024).is_ok_and(|data| data == s.as_bytes())
        }
        None => fs::symlink_metadata(REGISTRY).is_err_and(|e| e.kind() == io::ErrorKind::NotFound),
    };
    if !verify() {
        return Err("registry");
    }
    let mut cmd = command(GAME);
    cmd.args(["--backend", "openvr"]);
    let result = supervise(cmd, Duration::from_secs(25));
    let cleanup = ownership::reap_adopted();
    let Outcome {
        pid,
        status,
        log,
        calls,
    } = result?;
    if !matches!(cleanup, Ok(false)) || !verify() {
        return Err("cleanup");
    }
    let request = case.qualify(status, &log, pid, &calls)?;
    if registry.is_some() {
        fs::remove_file(REGISTRY).map_err(|_| "remove_registry")?;
    }
    Ok(request.map(str::to_owned))
}

fn run(out: &mut impl Write) -> Check<()> {
    // PID 1 already guards the platform, initramfs, DT and device policy.
    // SAFETY: process identity queries do not access caller memory.
    if !cfg!(target_arch = "aarch64")
        || std::env::args_os().len() != 1
        || unsafe {
            (
                libc::getppid(),
                libc::getuid(),
                libc::getgid(),
                libc::getegid(),
            )
        } != (1, 12345, 992, 992)
        || !ownership::unprivileged(Path::new("/proc/self/status"), 12345)
        || !fs::read_link("/proc/self/exe").is_ok_and(|p| p == Path::new("/guest-run"))
    {
        return Err("identity");
    }
    let nonce = ownership::bounded(Path::new("/probe/nonce"), 32).map_err(|_| "nonce")?;
    if nonce.len() != 32 || !nonce.iter().all(u8::is_ascii_hexdigit) {
        return Err("nonce");
    }
    let token = std::str::from_utf8(&nonce).map_err(|_| "nonce")?;
    process::handle_signals()
        .and_then(|_| ownership::enable_subreaper())
        .map_err(|_| "signals")?;
    writeln!(out, "FRICO_IDENTITY=12345:992:0000000000000000").map_err(|_| "receipt")?;
    OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open("/dev/udmabuf")
        .map_err(|_| "udmabuf")?;
    writeln!(out, "FRICO_UDMABUF_RW=yes").map_err(|_| "receipt")?;
    let mut sum = command("/usr/bin/busybox");
    sum.args(["sha256sum", "-c", "/check.sha256", "/probe/helpers.sha256"])
        .stderr(Stdio::null());
    let status = Process::spawn(&mut sum)
        .and_then(|mut p| p.wait_bounded(Duration::from_secs(30), TERM_GRACE));
    if !matches!(ownership::reap_adopted(), Ok(false)) || !matches!(status, Ok(0)) {
        return Err("member_hash");
    }
    writeln!(out, "FRICO_OPENVR_INPUTS={token}").map_err(|_| "receipt")?;
    fs::create_dir(format!("{HOME}/.config")).map_err(|_| "home")?;
    fs::create_dir(format!("{HOME}/.config/openvr")).map_err(|_| "config")?;
    for case in &CASES {
        let evidence = match launch(case) {
            Ok(Some(name)) => format!("1 {name}"),
            Ok(None) => "0 -".to_owned(),
            Err(reason) => {
                writeln!(out, "FRICO_OPENVR_FAILURE={} {reason}", case.code)
                    .map_err(|_| "receipt")?;
                return Err("case");
            }
        };
        writeln!(
            out,
            "FRICO_OPENVR_REJECT={token} {} 1 {evidence}",
            case.code
        )
        .map_err(|_| "receipt")?;
    }
    check_interrupted().map_err(|_| "interrupted")?;
    writeln!(out, "FRICO_OPENVR_REAPED=yes").map_err(|_| "receipt")
}

fn main() -> ExitCode {
    let mut out = io::stdout().lock();
    if let Err(reason) = run(&mut out) {
        let _ = writeln!(out, "FRICO_GUEST_ERROR={reason}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
