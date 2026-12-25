// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

//! Guest `report` mode querying live upstream PID 1 unit states via `/usr/bin/systemctl`.

use std::io::{self, Write};
use std::time::{Duration, Instant};

use crate::command::{CommandError, Reply, run_fixed};

const REPORT_TOTAL_DEADLINE: Duration = Duration::from_secs(20);
const QUERY_DEADLINE: Duration = Duration::from_secs(5);
const STATE_LIMIT: usize = 256;
const SHOW_LIMIT: usize = 2048;

const OK_UNIT: &str = "frico-steamframe-ok.service";
const FAIL_UNIT: &str = "frico-steamframe-deliberate-fail.service";
const SHOW_PROPERTY_ARG: &str = "--property=ActiveState,SubState,Result,ExecMainStatus";
const PROPERTY_KEYS: [&str; 4] = ["ActiveState", "SubState", "Result", "ExecMainStatus"];

pub fn run_report<W: Write>(out: &mut W) -> io::Result<()> {
    let deadline = Instant::now() + REPORT_TOTAL_DEADLINE;
    write_report(out, |args, limit| {
        run_fixed(
            "/usr/bin/systemctl",
            args,
            limit,
            deadline.min(Instant::now() + QUERY_DEADLINE),
        )
    })
}

fn write_report<W, F>(out: &mut W, mut systemctl: F) -> io::Result<()>
where
    W: Write,
    F: FnMut(&[&str], usize) -> Result<Reply, CommandError>,
{
    let ok_is_active = systemctl(
        &["--system", "--no-pager", "is-active", OK_UNIT],
        STATE_LIMIT,
    )
    .ok()
    .and_then(|reply| parse_state_token(&reply))
    .unwrap_or_default();
    let [ok_active, ok_sub, ok_result, ok_status] = systemctl(
        &["--system", "--no-pager", "show", SHOW_PROPERTY_ARG, OK_UNIT],
        SHOW_LIMIT,
    )
    .ok()
    .and_then(|reply| parse_show_properties(&reply))
    .unwrap_or_default();

    let fail_is_failed = systemctl(
        &["--system", "--no-pager", "is-failed", FAIL_UNIT],
        STATE_LIMIT,
    )
    .ok()
    .and_then(|reply| parse_state_token(&reply))
    .unwrap_or_default();
    let [fail_active, fail_sub, fail_result, fail_status] = systemctl(
        &[
            "--system",
            "--no-pager",
            "show",
            SHOW_PROPERTY_ARG,
            FAIL_UNIT,
        ],
        SHOW_LIMIT,
    )
    .ok()
    .and_then(|reply| parse_show_properties(&reply))
    .unwrap_or_default();

    let sys_state = systemctl(
        &["--system", "--no-pager", "is-system-running"],
        STATE_LIMIT,
    )
    .ok()
    .and_then(|reply| parse_state_token(&reply))
    .unwrap_or_default();

    writeln!(out, "FRICO_SF_OK_IS_ACTIVE={ok_is_active}")?;
    writeln!(out, "FRICO_SF_OK_ACTIVE_STATE={ok_active}")?;
    writeln!(out, "FRICO_SF_OK_SUB_STATE={ok_sub}")?;
    writeln!(out, "FRICO_SF_OK_RESULT={ok_result}")?;
    writeln!(out, "FRICO_SF_OK_EXIT_STATUS={ok_status}")?;

    writeln!(out, "FRICO_SF_FAIL_IS_FAILED={fail_is_failed}")?;
    writeln!(out, "FRICO_SF_FAIL_ACTIVE_STATE={fail_active}")?;
    writeln!(out, "FRICO_SF_FAIL_SUB_STATE={fail_sub}")?;
    writeln!(out, "FRICO_SF_FAIL_RESULT={fail_result}")?;
    writeln!(out, "FRICO_SF_FAIL_EXIT_STATUS={fail_status}")?;

    writeln!(out, "FRICO_SF_SYSTEM_STATE={sys_state}")?;
    writeln!(out, "FRICO_SF_REPORT_COMPLETE=1")?;
    writeln!(out, "FRICO_SF_SHUTDOWN_REQUEST=1")?;
    out.flush()
}

fn is_state_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn parse_state_token(reply: &Reply) -> Option<String> {
    let text = std::str::from_utf8(&reply.bytes).ok()?;
    let trimmed = text.trim();
    if trimmed.contains('\n') || !is_state_token(trimmed) {
        return None;
    }
    Some(trimmed.to_owned())
}

fn parse_show_properties(reply: &Reply) -> Option<[String; 4]> {
    if reply.code != 0 {
        return None;
    }
    let text = std::str::from_utf8(&reply.bytes).ok()?;
    let mut values: [Option<String>; 4] = [None, None, None, None];
    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        let (key, value) = line.split_once('=')?;
        let idx = PROPERTY_KEYS.iter().position(|&name| name == key)?;
        if values[idx].is_some() {
            return None;
        }
        let valid = if idx == 3 {
            value.is_empty()
                || value
                    .parse::<i32>()
                    .is_ok_and(|num| num.to_string() == value)
        } else {
            value.is_empty() || is_state_token(value)
        };
        if !valid {
            return None;
        }
        values[idx] = Some(value.to_owned());
    }
    Some(values.map(Option::unwrap_or_default))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emits_exact_report_markers_for_ok_failed_and_degraded_states() {
        let mut out = Vec::new();
        write_report(&mut out, |args, _| match args {
            ["--system", "--no-pager", "is-active", OK_UNIT] => Ok(Reply {
                code: 0,
                bytes: b"active\n".to_vec(),
            }),
            ["--system", "--no-pager", "show", SHOW_PROPERTY_ARG, OK_UNIT] => Ok(Reply {
                code: 0,
                bytes: b"ActiveState=active\nSubState=exited\nResult=success\nExecMainStatus=0\n"
                    .to_vec(),
            }),
            ["--system", "--no-pager", "is-failed", FAIL_UNIT] => Ok(Reply {
                code: 0,
                bytes: b"failed\n".to_vec(),
            }),
            [
                "--system",
                "--no-pager",
                "show",
                SHOW_PROPERTY_ARG,
                FAIL_UNIT,
            ] => Ok(Reply {
                code: 0,
                bytes:
                    b"ActiveState=failed\nSubState=failed\nResult=exit-code\nExecMainStatus=42\n"
                        .to_vec(),
            }),
            ["--system", "--no-pager", "is-system-running"] => Ok(Reply {
                code: 1,
                bytes: b"degraded\n".to_vec(),
            }),
            _ => Err(CommandError::Spawn),
        })
        .expect("write report");

        let expected = "\
FRICO_SF_OK_IS_ACTIVE=active
FRICO_SF_OK_ACTIVE_STATE=active
FRICO_SF_OK_SUB_STATE=exited
FRICO_SF_OK_RESULT=success
FRICO_SF_OK_EXIT_STATUS=0
FRICO_SF_FAIL_IS_FAILED=failed
FRICO_SF_FAIL_ACTIVE_STATE=failed
FRICO_SF_FAIL_SUB_STATE=failed
FRICO_SF_FAIL_RESULT=exit-code
FRICO_SF_FAIL_EXIT_STATUS=42
FRICO_SF_SYSTEM_STATE=degraded
FRICO_SF_REPORT_COMPLETE=1
FRICO_SF_SHUTDOWN_REQUEST=1
";
        assert_eq!(String::from_utf8(out).expect("utf8"), expected);
    }

    #[test]
    fn malformed_or_timed_out_systemctl_still_requests_shutdown_with_empty_fields() {
        let mut out = Vec::new();
        write_report(&mut out, |args, _| match args {
            ["--system", "--no-pager", "is-active", OK_UNIT] => Err(CommandError::Timeout),
            ["--system", "--no-pager", "show", SHOW_PROPERTY_ARG, OK_UNIT] => Ok(Reply {
                code: 0,
                bytes: b"ActiveState=active\nActiveState=active\n".to_vec(),
            }),
            ["--system", "--no-pager", "is-failed", FAIL_UNIT] => Ok(Reply {
                code: 1,
                bytes: b"bad\nline\n".to_vec(),
            }),
            [
                "--system",
                "--no-pager",
                "show",
                SHOW_PROPERTY_ARG,
                FAIL_UNIT,
            ] => Ok(Reply {
                code: 1,
                bytes: b"ActiveState=failed\n".to_vec(),
            }),
            ["--system", "--no-pager", "is-system-running"] => Err(CommandError::OutputLimit),
            _ => Err(CommandError::Spawn),
        })
        .expect("write report");

        let text = String::from_utf8(out).expect("utf8");
        assert!(text.contains("FRICO_SF_OK_IS_ACTIVE=\n"));
        assert!(text.contains("FRICO_SF_OK_ACTIVE_STATE=\n"));
        assert!(text.contains("FRICO_SF_FAIL_IS_FAILED=\n"));
        assert!(text.contains("FRICO_SF_FAIL_EXIT_STATUS=\n"));
        assert!(text.contains("FRICO_SF_SYSTEM_STATE=\n"));
        assert!(text.ends_with("FRICO_SF_REPORT_COMPLETE=1\nFRICO_SF_SHUTDOWN_REQUEST=1\n"));
    }
}
