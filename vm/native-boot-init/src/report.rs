// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

//! Read-only reporting from the transient service, never from PID 1.

use std::env;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, ExitCode, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const SHOW_LIMIT: usize = 2048;
const LIST_LIMIT: usize = 64 * 1024;
const QUERY_TIME: Duration = Duration::from_secs(2);
const REPORT_TIME: Duration = Duration::from_secs(8);
const POLL_DELAY: Duration = Duration::from_millis(10);

const SHOW_PROPERTIES: &str = "--property=LoadState,ActiveState,SubState,Result,ExecMainStatus";
const PROPERTY_NAMES: [&str; 5] = [
    "LoadState",
    "ActiveState",
    "SubState",
    "Result",
    "ExecMainStatus",
];
const SHOW_MARKERS: [&str; 4] = ["ACTIVE_STATE", "SUB_STATE", "RESULT", "EXIT_STATUS"];
const CORE_UNITS: [(&str, &str); 3] = [
    ("OK", "frico-native-ok.service"),
    ("FAIL", "frico-native-deliberate-fail.service"),
    ("PROBE", "frico-native-probe.service"),
];
const OVERLAY_UNITS: [(&str, &str); 6] = [
    ("SYSUSERS", "systemd-sysusers.service"),
    ("LDCONFIG", "ldconfig.service"),
    ("RANDOMSEED", "systemd-random-seed.service"),
    ("DBUSSOCK", "dbus.socket"),
    ("DBUSBROKER", "dbus-broker.service"),
    ("LOGIND", "systemd-logind.service"),
];
const UNPRIV_UNIT: (&str, &str) = ("UNPRIVSA", "frico-native-standalone-unpriv.service");
const LIST_ARGS: [&str; 5] = ["list-units", "--failed", "--no-legend", "--plain", "--full"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Mode {
    overlay: bool,
    logind_required: bool,
    standalone: bool,
}

impl Mode {
    fn parse(args: &[&str]) -> Option<Self> {
        let (overlay, logind_required, standalone) = match args {
            ["strict"] => (false, false, false),
            ["overlay"] => (true, false, false),
            ["overlay", "--logind"] => (true, true, false),
            ["overlay", "--standalone"] => (true, false, true),
            ["overlay", "--logind", "--standalone"] => (true, true, true),
            _ => return None,
        };
        Some(Self {
            overlay,
            logind_required,
            standalone,
        })
    }
}

pub fn run() -> ExitCode {
    let installed = format!("/run/{}", crate::payload::REPORT);
    if !env::current_exe().is_ok_and(|path| path == Path::new(&installed)) {
        return ExitCode::FAILURE;
    }
    // At most one scope and two fixed switches. Nothing selects a command or a file.
    let args: Vec<_> = env::args_os().skip(1).take(4).collect();
    let Some(args) = args
        .iter()
        .map(|arg| arg.to_str())
        .collect::<Option<Vec<_>>>()
    else {
        return ExitCode::FAILURE;
    };
    let Some(mode) = Mode::parse(&args) else {
        return ExitCode::FAILURE;
    };
    let deadline = Instant::now() + REPORT_TIME;
    let mut out = io::stdout().lock();
    let written = write_report(mode, &mut out, |args, limit| {
        let mut command = Command::new("/usr/bin/systemctl");
        command
            .env_clear()
            .env("LC_ALL", "C")
            .env("SYSTEMD_COLORS", "0")
            .args(["--system", "--no-pager"])
            .args(args);
        query(command, limit, deadline.min(Instant::now() + QUERY_TIME))
    });
    if written.and_then(|()| out.flush()).is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Refusal {
    Spawn,
    Read,
    Timeout,
    Limit,
    Status(i32),
    Malformed,
    Absent,
}

impl Refusal {
    fn code(&self) -> i32 {
        match self {
            Self::Spawn => 127,
            Self::Timeout => 124,
            Self::Status(code) => *code,
            _ => 1,
        }
    }

    fn name(&self) -> &'static str {
        match self {
            Self::Spawn => "spawn",
            Self::Read => "read",
            Self::Timeout => "timeout",
            Self::Limit => "output_limit",
            Self::Status(_) => "command_failed",
            Self::Malformed => "malformed",
            Self::Absent => "absent",
        }
    }
}

#[derive(Debug)]
struct Reply {
    code: i32,
    bytes: Vec<u8>,
}

fn query(mut command: Command, limit: usize, deadline: Instant) -> Result<Reply, Refusal> {
    if Instant::now() >= deadline {
        return Err(Refusal::Timeout);
    }
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .map_err(|_| Refusal::Spawn)?;
    let result = collect(&mut child, limit, deadline);
    if result.is_err() {
        // SAFETY: the spawned child leads this group and has not been reaped.
        // Including descendants also closes a pipe inherited by a child process.
        unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
        let reap_deadline = Instant::now() + Duration::from_millis(100);
        while matches!(child.try_wait(), Ok(None)) && Instant::now() < reap_deadline {
            thread::sleep(POLL_DELAY);
        }
    }
    result
}

fn collect(child: &mut Child, limit: usize, deadline: Instant) -> Result<Reply, Refusal> {
    let mut pipe = child.stdout.take().ok_or(Refusal::Read)?;
    let fd = pipe.as_raw_fd();
    // SAFETY: fd is a live pipe owned by pipe. O_NONBLOCK only affects this read end.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(Refusal::Read);
    }
    let mut output = Vec::new();
    let mut chunk = [0; 4096];
    let mut eof = false;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Refusal::Timeout);
        }
        if !eof {
            match pipe.read(&mut chunk) {
                Ok(0) => eof = true,
                Ok(size) if output.len() + size <= limit => {
                    output.extend_from_slice(&chunk[..size]);
                    continue;
                }
                Ok(_) => return Err(Refusal::Limit),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(_) => return Err(Refusal::Read),
            }
        }
        if eof && let Some(status) = child.try_wait().map_err(|_| Refusal::Read)? {
            return Ok(Reply {
                code: status.code().unwrap_or(125),
                bytes: output,
            });
        }
        thread::sleep(POLL_DELAY.min(remaining));
    }
}

fn state(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn parse_show(reply: &Reply, socket: bool, optional: bool) -> Result<[&str; 4], Refusal> {
    let text = std::str::from_utf8(&reply.bytes).map_err(|_| Refusal::Malformed)?;
    let mut values = [None; 5];
    for line in text.lines() {
        let (key, value) = line.split_once('=').ok_or(Refusal::Malformed)?;
        let index = PROPERTY_NAMES
            .iter()
            .position(|name| *name == key)
            .ok_or(Refusal::Malformed)?;
        if values[index].replace(value).is_some()
            || !(value.is_empty()
                || if index == 4 {
                    value
                        .parse::<i32>()
                        .is_ok_and(|number| number.to_string() == value)
                } else {
                    state(value)
                })
        {
            return Err(Refusal::Malformed);
        }
    }
    let [load, active, sub, result, exit] = values.map(|value| value.unwrap_or_default());
    if optional && load == "not-found" && matches!(reply.code, 0 | 1) {
        return if matches!(active, "" | "inactive") && matches!(sub, "" | "dead") {
            Ok([active, sub, "", ""])
        } else {
            Err(Refusal::Malformed)
        };
    }
    if reply.code != 0 {
        return Err(Refusal::Status(reply.code));
    }
    if load != "loaded"
        || active.is_empty()
        || sub.is_empty()
        || (!socket && (result.is_empty() || exit.is_empty()))
    {
        return Err(Refusal::Absent);
    }
    Ok([active, sub, result, exit])
}

fn failed_units(reply: &Reply) -> Result<Vec<&str>, Refusal> {
    if reply.code != 0 {
        return Err(Refusal::Status(reply.code));
    }
    let mut units = Vec::new();
    let text = std::str::from_utf8(&reply.bytes).map_err(|_| Refusal::Malformed)?;
    for line in text.lines() {
        let mut fields = line.split_ascii_whitespace();
        let Some(unit) = fields.next() else {
            continue;
        };
        let valid_name = unit.len() <= 255
            && unit.rsplit_once('.').is_some_and(|(name, suffix)| {
                !name.is_empty()
                    && !suffix.is_empty()
                    && suffix.bytes().all(|b| b.is_ascii_lowercase())
            })
            && unit
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b":_.@\\-".contains(&b));
        if !valid_name
            || !fields.next().is_some_and(state)
            || fields.next() != Some("failed")
            || !fields.next().is_some_and(state)
            || units.contains(&unit)
        {
            return Err(Refusal::Malformed);
        }
        // The host consumes the unit name only. Never print untrusted descriptions.
        units.push(unit);
    }
    Ok(units)
}

fn write_report(
    mode: Mode,
    out: &mut impl Write,
    mut request: impl FnMut(&[&str], usize) -> Result<Reply, Refusal>,
) -> io::Result<()> {
    let overlay = if mode.overlay {
        &OVERLAY_UNITS[..]
    } else {
        &[]
    };
    let units = CORE_UNITS
        .into_iter()
        .chain(overlay.iter().copied())
        .chain(mode.standalone.then_some(UNPRIV_UNIT));
    let mut complete = true;
    for (tag, unit) in units {
        let result = request(&["show", "--all", SHOW_PROPERTIES, "--", unit], SHOW_LIMIT);
        let values = match &result {
            Ok(reply) => parse_show(
                reply,
                tag == "DBUSSOCK",
                tag == "LOGIND" && !mode.logind_required,
            ),
            Err(error) => Err(*error),
        };
        match values {
            Ok(values) => {
                for (marker, value) in SHOW_MARKERS.into_iter().zip(values) {
                    writeln!(out, "FRICO_NATIVE_{tag}_{marker}={value}")?;
                }
            }
            Err(error) => {
                writeln!(out, "FRICO_NATIVE_REPORT_ERROR={tag}:{}", error.name())?;
                complete = false;
                break;
            }
        }
    }

    if complete {
        let reply = request(&LIST_ARGS, LIST_LIMIT);
        let listed = match &reply {
            Ok(reply) => failed_units(reply),
            Err(error) => Err(*error),
        };
        writeln!(out, "FRICO_NATIVE_FAILED_UNITS_BEGIN")?;
        if let Ok(units) = &listed {
            for unit in units {
                writeln!(out, "{unit}")?;
            }
        }
        writeln!(out, "FRICO_NATIVE_FAILED_UNITS_END")?;
        if mode.overlay {
            let code = listed.as_ref().err().map_or(0, Refusal::code);
            writeln!(out, "FRICO_NATIVE_FAILED_UNITS_RC={code}")?;
        }
        if let Err(error) = listed {
            writeln!(
                out,
                "FRICO_NATIVE_REPORT_ERROR=FAILED_UNITS:{}",
                error.name()
            )?;
            complete = false;
        }
    }
    // Preserve SuccessAction=poweroff even for refused evidence. The host
    // requires COMPLETE=1 and clean shutdown, so an incomplete report cannot pass.
    writeln!(out, "FRICO_NATIVE_REPORT_COMPLETE={}", u8::from(complete))?;
    writeln!(out, "FRICO_NATIVE_SHUTDOWN_REQUEST=1")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(code: i32, text: &str) -> Reply {
        Reply {
            code,
            bytes: text.as_bytes().to_vec(),
        }
    }

    fn show(active: &str, sub: &str, result: &str, exit: i32) -> Reply {
        // `systemctl show` does not promise the order of the selected properties.
        answer(
            0,
            &format!(
                "Result={result}\nExecMainStatus={exit}\nSubState={sub}\nLoadState=loaded\nActiveState={active}\n"
            ),
        )
    }

    #[test]
    fn strict_receipt_preserves_success_and_deliberate_failure() {
        let mut out = Vec::new();
        let mut queried = Vec::new();
        write_report(Mode::parse(&["strict"]).unwrap(), &mut out, |args, _| {
            if args == LIST_ARGS {
                return Ok(answer(0, "frico-native-deliberate-fail.service loaded failed failed FRICO_NATIVE_REPORT_COMPLETE=0\n"));
            }
            let unit = args[4];
            queried.push(unit.to_owned());
            Ok(if unit == CORE_UNITS[1].1 {
                show("failed", "failed", "exit-code", 42)
            } else {
                show("active", "exited", "success", 0)
            })
        }).unwrap();
        assert_eq!(queried, CORE_UNITS.map(|(_, unit)| unit));
        let receipt = String::from_utf8(out).unwrap();
        assert!(
            receipt.contains("FRICO_NATIVE_OK_RESULT=success\nFRICO_NATIVE_OK_EXIT_STATUS=0\n")
        );
        assert!(
            receipt
                .contains("FRICO_NATIVE_FAIL_RESULT=exit-code\nFRICO_NATIVE_FAIL_EXIT_STATUS=42\n")
        );
        assert!(receipt.contains("FRICO_NATIVE_FAILED_UNITS_BEGIN\nfrico-native-deliberate-fail.service\nFRICO_NATIVE_FAILED_UNITS_END\n"));
        assert!(!receipt.contains("FRICO_NATIVE_FAILED_UNITS_RC="));
        assert!(!receipt.contains("FRICO_NATIVE_REPORT_COMPLETE=0"));
        assert!(
            receipt.ends_with("FRICO_NATIVE_REPORT_COMPLETE=1\nFRICO_NATIVE_SHUTDOWN_REQUEST=1\n")
        );
    }

    #[test]
    fn overlay_preserves_socket_and_unprivileged_fields_and_optional_absence() {
        let mut out = Vec::new();
        let mut queried = Vec::new();
        write_report(Mode::parse(&["overlay", "--standalone"]).unwrap(), &mut out, |args, _| {
            if args == LIST_ARGS {
                return Ok(answer(0, ""));
            }
            queried.push(args[4].to_owned());
            Ok(match args[4] {
                "dbus.socket" => answer(0, "LoadState=loaded\nActiveState=active\nSubState=listening\nResult=success\n"),
                "systemd-logind.service" => answer(1, "LoadState=not-found\nActiveState=inactive\nSubState=dead\n"),
                _ => show("active", "exited", "success", 0),
            })
        }).unwrap();
        assert_eq!(
            queried,
            CORE_UNITS
                .into_iter()
                .chain(OVERLAY_UNITS)
                .chain([UNPRIV_UNIT])
                .map(|(_, unit)| unit)
                .collect::<Vec<_>>()
        );
        let receipt = String::from_utf8(out).unwrap();
        assert!(receipt.contains("FRICO_NATIVE_DBUSSOCK_SUB_STATE=listening\nFRICO_NATIVE_DBUSSOCK_RESULT=success\nFRICO_NATIVE_DBUSSOCK_EXIT_STATUS=\n"));
        assert!(receipt.contains(
            "FRICO_NATIVE_LOGIND_ACTIVE_STATE=inactive\nFRICO_NATIVE_LOGIND_SUB_STATE=dead\n"
        ));
        assert!(receipt.contains("FRICO_NATIVE_UNPRIVSA_EXIT_STATUS=0\n"));
        assert!(receipt.ends_with("FRICO_NATIVE_FAILED_UNITS_RC=0\nFRICO_NATIVE_REPORT_COMPLETE=1\nFRICO_NATIVE_SHUTDOWN_REQUEST=1\n"));
    }

    #[test]
    fn refused_show_cannot_certify_an_incomplete_report() {
        for (reply, logind, why) in [
            (Ok(answer(0, "")), false, "absent"),
            (
                Ok(answer(
                    0,
                    "LoadState=loaded\nActiveState=active\nFRICO_NATIVE_REPORT_COMPLETE=1\n",
                )),
                false,
                "malformed",
            ),
            (
                Ok(answer(
                    1,
                    "LoadState=not-found\nActiveState=inactive\nSubState=dead\n",
                )),
                true,
                "command_failed",
            ),
            (Err(Refusal::Timeout), false, "timeout"),
            (Err(Refusal::Spawn), false, "spawn"),
        ] {
            let mode = if logind {
                Mode::parse(&["overlay", "--logind"])
            } else {
                Mode::parse(&["strict"])
            }
            .unwrap();
            let mut failing_reply = Some(reply);
            let mut out = Vec::new();
            write_report(mode, &mut out, |args, _| {
                assert_ne!(args, LIST_ARGS);
                if !logind || args[4] == "systemd-logind.service" {
                    failing_reply.take().unwrap()
                } else {
                    Ok(show("active", "exited", "success", 0))
                }
            })
            .unwrap();
            let receipt = String::from_utf8(out).unwrap();
            assert!(receipt.contains(&format!(
                "FRICO_NATIVE_REPORT_ERROR={}:{why}\n",
                if logind { "LOGIND" } else { "OK" }
            )));
            assert!(!receipt.contains("FRICO_NATIVE_REPORT_COMPLETE=1"));
            assert!(
                receipt
                    .ends_with("FRICO_NATIVE_REPORT_COMPLETE=0\nFRICO_NATIVE_SHUTDOWN_REQUEST=1\n")
            );
        }
    }

    #[test]
    fn failed_units_query_refuses_error_malformed_and_timeout() {
        for (result, code) in [
            (
                Ok(answer(
                    7,
                    "frico-native-deliberate-fail.service loaded failed failed\n",
                )),
                7,
            ),
            (Ok(answer(0, "FRICO_NATIVE_FAILED_UNITS_END\n")), 1),
            (Err(Refusal::Timeout), 124),
        ] {
            let mut reply = Some(result);
            let mut out = Vec::new();
            write_report(Mode::parse(&["overlay"]).unwrap(), &mut out, |args, _| {
                if args == LIST_ARGS {
                    reply.take().unwrap()
                } else {
                    Ok(show("active", "exited", "success", 0))
                }
            })
            .unwrap();
            let receipt = String::from_utf8(out).unwrap();
            assert!(
                receipt
                    .contains("FRICO_NATIVE_FAILED_UNITS_BEGIN\nFRICO_NATIVE_FAILED_UNITS_END\n")
            );
            assert!(receipt.contains(&format!("FRICO_NATIVE_FAILED_UNITS_RC={code}\n")));
            assert!(
                receipt
                    .ends_with("FRICO_NATIVE_REPORT_COMPLETE=0\nFRICO_NATIVE_SHUTDOWN_REQUEST=1\n")
            );
        }
    }

    #[test]
    fn subprocess_capture_refuses_excess_output_and_expires() {
        let mut valid = Command::new("/usr/bin/printf");
        valid.arg("ok");
        let reply = query(valid, 2, Instant::now() + QUERY_TIME).unwrap();
        assert_eq!((reply.code, reply.bytes.as_slice()), (0, b"ok".as_slice()));

        let mut oversized = Command::new("/usr/bin/printf");
        oversized.arg("an oversized fixture");
        assert_eq!(
            query(oversized, 4, Instant::now() + QUERY_TIME).unwrap_err(),
            Refusal::Limit
        );

        let mut slow = Command::new("/usr/bin/sleep");
        slow.arg("10");
        assert_eq!(
            query(slow, 4, Instant::now() + Duration::from_millis(50)).unwrap_err(),
            Refusal::Timeout
        );
    }

    #[test]
    fn profiles_allow_only_fixed_options() {
        assert_eq!(Mode::parse(&["strict", "--standalone"]), None);
        assert_eq!(Mode::parse(&["overlay", "--logind", "--logind"]), None);
        assert_eq!(Mode::parse(&["overlay", "/usr/bin/other"]), None);
        assert_eq!(Mode::parse(&[]), None);
        assert_eq!(
            Mode::parse(&["overlay", "--logind", "--standalone"]),
            Some(Mode {
                overlay: true,
                logind_required: true,
                standalone: true,
            })
        );
    }
}
