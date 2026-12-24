// SPDX-License-Identifier: MIT
//! Direct service/client execution inside the caller's closed bwrap namespace.

use std::{
    env,
    ffi::{CString, OsString},
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    os::{
        fd::{AsRawFd, RawFd},
        unix::{
            ffi::OsStrExt,
            fs::{FileTypeExt, OpenOptionsExt},
            process::ExitStatusExt,
        },
    },
    path::Path,
    process::{ExitCode, ExitStatus},
    ptr::null,
    thread,
    time::{Duration, Instant},
};

const POLL: Duration = Duration::from_millis(25);
const GRACE: Duration = Duration::from_millis(1500);
const TERM: Duration = Duration::from_secs(2);

unsafe extern "C" {
    static environ: *mut *mut libc::c_char;
}

struct Child(libc::pid_t);

impl Child {
    fn spawn(
        args: &[OsString],
        stdin: RawFd,
        stdout: RawFd,
        stderr: RawFd,
        problem: &[u8],
    ) -> io::Result<Self> {
        let args = args
            .iter()
            .map(|arg| CString::new(arg.as_bytes()))
            .collect::<Result<Vec<_>, _>>()?;
        let argv: Vec<_> = args
            .iter()
            .map(|arg| arg.as_ptr())
            .chain([null()])
            .collect();
        // SAFETY: prepare all storage before forking. The child only redirects
        // its inherited fds, restores SIGPIPE, then directly execs or exits.
        unsafe {
            let pid = libc::fork();
            if pid < 0 {
                return Err(io::Error::last_os_error());
            }
            if pid == 0 {
                if libc::dup2(stdin, libc::STDIN_FILENO) < 0
                    || libc::dup2(stdout, libc::STDOUT_FILENO) < 0
                    || libc::dup2(stderr, libc::STDERR_FILENO) < 0
                {
                    libc::_exit(127);
                }
                libc::signal(libc::SIGPIPE, libc::SIG_DFL);
                libc::execve(argv[0], argv.as_ptr(), environ.cast());
                libc::write(libc::STDERR_FILENO, problem.as_ptr().cast(), problem.len());
                libc::_exit(127);
            }
            Ok(Self(pid))
        }
    }

    fn wait(&mut self, options: libc::c_int) -> io::Result<Option<i32>> {
        if self.0 <= 0 {
            return Ok(None);
        }
        loop {
            let mut status = 0;
            // SAFETY: waitpid is limited to this unreaped child and writes an int.
            let result = unsafe { libc::waitpid(self.0, &mut status, options) };
            if result > 0 {
                self.0 = 0;
                let status = ExitStatus::from_raw(status);
                return Ok(status
                    .code()
                    .or_else(|| status.signal().map(|signal| 128 + signal)));
            }
            if result == 0 {
                return Ok(None);
            }
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ECHILD) {
                self.0 = 0;
            }
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }

    fn until(&mut self, deadline: Instant) -> io::Result<Option<i32>> {
        while Instant::now() < deadline {
            if let Some(code) = self.wait(libc::WNOHANG)? {
                return Ok(Some(code));
            }
            thread::sleep(POLL.min(deadline.saturating_duration_since(Instant::now())));
        }
        Ok(None)
    }

    fn signal(&self, signal: libc::c_int) {
        if self.0 > 0 {
            // SAFETY: only signal this unreaped child, never a process group.
            unsafe { libc::kill(self.0, signal) };
        }
    }

    fn terminate(&mut self) -> io::Result<i32> {
        if let Some(code) = self.until(Instant::now() + GRACE)? {
            return Ok(code);
        }
        self.signal(libc::SIGTERM);
        if let Some(code) = self.until(Instant::now() + TERM)? {
            return Ok(code);
        }
        self.signal(libc::SIGKILL);
        Ok(self.wait(0)?.unwrap_or(-1))
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        self.signal(libc::SIGKILL);
        let _ = self.wait(0);
    }
}

fn timeout(arg: &OsString) -> Option<Duration> {
    let seconds: u64 = arg.to_str()?.parse().ok()?;
    let duration = Duration::from_secs(seconds);
    (seconds > 0 && Instant::now().checked_add(duration).is_some()).then_some(duration)
}

fn capture(path: &str) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
}

fn dump(out: &mut impl Write, file: &mut File, tag: &str) -> io::Result<()> {
    writeln!(out, "{tag}_BEGIN")?;
    let length = file.metadata()?.len();
    file.seek(SeekFrom::Start(0))?;
    io::copy(&mut file.take(length), out)?;
    writeln!(out, "\n{tag}_END")
}

fn supervise(
    socket: &Path,
    socket_timeout: Duration,
    client_timeout: Duration,
    service: &[OsString],
    client: &[OsString],
) -> io::Result<()> {
    let stdin = File::open("/dev/null")?;
    let mut service_log = capture("/tmp/frico_svc.log")?;
    let mut client_out = capture("/tmp/frico_cli.out")?;
    let mut client_err = capture("/tmp/frico_cli.err")?;
    let mut service = Child::spawn(
        service,
        stdin.as_raw_fd(),
        service_log.as_raw_fd(),
        service_log.as_raw_fd(),
        b"execve service failed\n",
    )?;
    let mut socket_ready = false;
    let mut early_exit = None;
    let deadline = Instant::now() + socket_timeout;
    while Instant::now() < deadline {
        if fs::symlink_metadata(socket).is_ok_and(|entry| entry.file_type().is_socket()) {
            socket_ready = true;
            thread::sleep(Duration::from_millis(100));
            break;
        }
        early_exit = service.wait(libc::WNOHANG)?;
        if early_exit.is_some() {
            break;
        }
        thread::sleep(POLL.min(deadline.saturating_duration_since(Instant::now())));
    }
    let mut client_code = -1;
    let mut timed_out = false;
    if socket_ready
        && let Ok(mut child) = Child::spawn(
            client,
            stdin.as_raw_fd(),
            client_out.as_raw_fd(),
            client_err.as_raw_fd(),
            b"execve client failed\n",
        )
    {
        if let Some(code) = child.until(Instant::now() + client_timeout)? {
            client_code = code;
        } else {
            timed_out = true;
            child.signal(libc::SIGKILL);
            client_code = child.wait(0)?.unwrap_or(-1);
        }
    }
    let service_code = match early_exit {
        Some(code) => code,
        None => service.terminate()?,
    };
    let mut out = io::stdout().lock();
    writeln!(out, "FRICO_SVC_SOCKET_READY={}", u8::from(socket_ready))?;
    writeln!(
        out,
        "FRICO_SVC_EXITED_EARLY={}",
        u8::from(early_exit.is_some())
    )?;
    writeln!(out, "FRICO_SVC_RC={service_code}")?;
    writeln!(out, "FRICO_CLI_RC={client_code}")?;
    writeln!(out, "FRICO_CLI_TIMED_OUT={}", u8::from(timed_out))?;
    dump(&mut out, &mut client_out, "FRICO_CLI_STDOUT")?;
    dump(&mut out, &mut client_err, "FRICO_CLI_STDERR")?;
    dump(&mut out, &mut service_log, "FRICO_SVC_LOG")?;
    out.flush()
}

fn run() -> Result<(), String> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.len() < 6 {
        return Err("invalid arguments".into());
    }
    let (Some(socket_timeout), Some(client_timeout)) = (timeout(&args[1]), timeout(&args[2]))
    else {
        return Err("timeouts must be positive".into());
    };
    let Some(separator) = args[3..]
        .iter()
        .position(|arg| arg == "--")
        .map(|n| n + 3)
        .filter(|&n| n > 3 && n + 1 < args.len())
    else {
        return Err("missing '--' separator between service and client argv".into());
    };
    supervise(
        Path::new(&args[0]),
        socket_timeout,
        client_timeout,
        &args[3..separator],
        &args[separator + 1..],
    )
    .map_err(|error| error.to_string())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("supervisor: {error}");
            ExitCode::from(2)
        }
    }
}
