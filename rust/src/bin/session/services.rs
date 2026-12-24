// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Observe only the two required system-managed processes.

use std::collections::BTreeMap;
use std::io::{self, Read};
use std::os::fd::AsFd;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};

use super::root::{Links, Root, quote, strict_int};
use super::{FAN, GUARD};

#[derive(Clone, Copy)]
pub(super) enum Source {
    Installed,
    Blocked,
    #[cfg(test)]
    Fixture,
}

#[derive(Clone, Copy)]
pub(super) enum Service {
    Fan,
    Battery,
}

impl Service {
    pub(super) fn unit(self) -> &'static str {
        match self {
            Self::Fan => "pico4-fan.service",
            Self::Battery => "pico4-battery-guard.service",
        }
    }

    fn script(self) -> &'static str {
        match self {
            Self::Fan => FAN,
            Self::Battery => GUARD,
        }
    }

    pub(super) fn observe(self, root: &Root, source: Source) -> Result<u32, String> {
        match source {
            Source::Blocked => Err(format!(
                "skipped host {} query on non-PICO-4 or non-aarch64 host",
                self.unit()
            )),
            Source::Installed => {
                let props = query(self.unit())?;
                let pid = validate(self.unit(), &props)?;
                let argv = proc_argv(root, pid).ok_or_else(|| {
                    format!("{} MainPID {pid} cmdline unreadable in /proc", self.unit())
                })?;
                self.verify_pid(root, pid, &argv)
                    .map_err(|err| format!("{} MainPID {pid}: {err}", self.unit()))?;
                Ok(pid)
            }
            #[cfg(test)]
            Source::Fixture => self.observe_fixture_proc(root),
        }
    }

    fn verify_pid(self, root: &Root, pid: u32, argv: &[String]) -> Result<(), String> {
        let status = root.text(&format!("/proc/{pid}/status"), 4096, true);
        let state = status
            .as_deref()
            .and_then(|text| text.lines().find_map(|line| line.strip_prefix("State:")))
            .and_then(|line| line.trim().chars().next());
        match state {
            Some('Z' | 'X' | 'x') => return Err("is zombie/dead".to_owned()),
            None => return Err("process state unreadable in /proc".to_owned()),
            Some(_) => {}
        }
        self.classify(argv)?;
        let expected = format!("/system.slice/{}", self.unit());
        let cg = root
            .text(&format!("/proc/{pid}/cgroup"), 4096, true)
            .unwrap_or_default();
        if !cg
            .lines()
            .filter_map(|line| line.splitn(3, ':').nth(2))
            .map(str::trim)
            .any(|path| !path.contains("/user.slice/") && path.ends_with(&expected))
        {
            return Err(format!("is not confirmed in system.slice/{}", self.unit()));
        }
        Ok(())
    }

    #[cfg(test)]
    fn observe_fixture_proc(self, root: &Root) -> Result<u32, String> {
        let names = root
            .names("/proc")
            .map_err(|err| format!("cannot scan /proc for {}: {err}", self.unit()))?;
        let mut valid = Vec::new();
        let mut rejected = Vec::new();
        for name in names {
            let Ok(pid) = name.parse::<u32>() else {
                continue;
            };
            let Some(argv) = proc_argv(root, pid) else {
                continue;
            };
            if script_args(&argv, self.script()).is_some() {
                match self.verify_pid(root, pid, &argv) {
                    Ok(()) => valid.push(pid),
                    Err(err) => rejected.push(format!("pid {pid}: {err}")),
                }
            }
        }
        match valid.as_slice() {
            [pid] => Ok(*pid),
            [] if rejected.is_empty() => Err(format!(
                "no verified active system-managed {} main process ({}) found",
                self.unit(),
                self.script()
            )),
            [] => Err(format!(
                "{} not verified active ({})",
                self.unit(),
                rejected.join("; ")
            )),
            _ => Err(format!(
                "ambiguous multiple live processes for {}: {valid:?}",
                self.unit()
            )),
        }
    }

    fn classify(self, argv: &[String]) -> Result<(), String> {
        let args = script_args(argv, self.script())
            .ok_or_else(|| format!("cmdline does not invoke {} ({argv:?})", self.script()))?;
        match self {
            Self::Fan => classify_fan(args),
            Self::Battery => {
                if args.iter().any(|a| a == "--dry-run") {
                    Err(
                        "battery-guard is running in --dry-run mode (shutdown guard inactive)"
                            .to_owned(),
                    )
                } else if !args.is_empty() {
                    Err(format!("battery-guard has unexpected arguments ({args:?})"))
                } else {
                    Ok(())
                }
            }
        }
    }
}

fn script_args<'a>(argv: &'a [String], script: &str) -> Option<&'a [String]> {
    let (bin, rest) = argv.split_first()?;
    if bin == script {
        return Some(rest);
    }
    let base = bin.rsplit('/').next()?;
    if !matches!(base, "python" | "python3")
        && !base
            .strip_prefix("python3.")
            .is_some_and(|suffix| !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    for (i, arg) in rest.iter().enumerate() {
        if arg == script {
            return Some(&rest[i + 1..]);
        }
        if !arg.strip_prefix('-').is_some_and(|flags| {
            !flags.is_empty() && flags.chars().all(|ch| "BEIOPSsduvqx".contains(ch))
        }) {
            return None;
        }
    }
    None
}

fn classify_fan(mut args: &[String]) -> Result<(), String> {
    while let Some((first, tail)) = args.split_first() {
        let (flag, inline) = first
            .split_once('=')
            .map_or((first.as_str(), None), |(f, v)| (f, Some(v)));
        let expected = match flag {
            "--device" => "/dev/ttyHS1",
            "--thermal" => "/sys/class/thermal",
            _ => break,
        };
        let (value, remaining) = match inline {
            Some(value) => (value, tail),
            None => {
                let (value, remaining) = tail.split_first().ok_or_else(|| {
                    format!("pico4-fan global option {} missing value", quote(flag))
                })?;
                (value.as_str(), remaining)
            }
        };
        if value != expected {
            return Err(format!(
                "pico4-fan overrides {flag}={} (expected {})",
                quote(value),
                quote(expected)
            ));
        }
        args = remaining;
    }
    let (subcommand, rest) = args
        .split_first()
        .ok_or("pico4-fan cmdline missing 'run' subcommand")?;
    if subcommand != "run" {
        return Err(format!(
            "pico4-fan subcommand is {}, expected 'run'",
            quote(subcommand)
        ));
    }
    if rest.iter().any(|arg| arg == "--dry-run") {
        return Err("pico4-fan is running in --dry-run mode (MCU control inactive)".to_owned());
    }
    if rest.iter().any(|arg| arg == "--no-state") {
        return Err("pico4-fan is running with --no-state (state heartbeat disabled)".to_owned());
    }
    Ok(())
}

fn proc_argv(root: &Root, pid: u32) -> Option<Vec<String>> {
    let data = root
        .lookup(&format!("/proc/{pid}/cmdline"), Links::Reject)
        .ok()?
        .read(4096, false)
        .ok()?;
    if data.last() != Some(&0) {
        return None;
    }
    Some(
        data[..data.len() - 1]
            .split(|b| *b == 0)
            .map(|field| String::from_utf8_lossy(field).into_owned())
            .collect(),
    )
}

fn validate(unit: &str, props: &BTreeMap<String, String>) -> Result<u32, String> {
    let get = |name| props.get(name).map_or("", |value| value.trim());
    let load = get("LoadState");
    if load != "loaded" {
        return Err(format!(
            "{unit} LoadState is {} (expected 'loaded')",
            quote(load)
        ));
    }
    let active = get("ActiveState");
    let sub = get("SubState");
    if active != "active" || sub != "running" {
        return Err(format!(
            "{unit} is not active/running (ActiveState={}, SubState={})",
            quote(active),
            quote(sub)
        ));
    }
    let main = strict_int(get("MainPID"))
        .and_then(|pid| u32::try_from(pid).ok())
        .filter(|&pid| pid > 1)
        .ok_or_else(|| format!("{unit} reports invalid MainPID={}", quote(get("MainPID"))))?;
    if let Some(exec) =
        strict_int(get("ExecMainPID")).filter(|&pid| pid > 0 && pid != i64::from(main))
    {
        return Err(format!(
            "{unit} MainPID={main} mismatches ExecMainPID={exec}"
        ));
    }
    Ok(main)
}

fn query(unit: &str) -> Result<BTreeMap<String, String>, String> {
    let mut command = Command::new("/usr/bin/systemctl");
    command.args([
        "--system",
        "--no-pager",
        "show",
        unit,
        "--property=LoadState,ActiveState,SubState,MainPID,ExecMainPID",
    ]);
    query_command(command, unit)
}

fn query_command(mut command: Command, unit: &str) -> Result<BTreeMap<String, String>, String> {
    let mut child = command
        .env_clear()
        .env("PATH", "/usr/bin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("systemctl show {unit} failed: {err}"))?;
    let result = (|| {
        let mut out = child.stdout.take().ok_or("missing stdout")?;
        let mut err = child.stderr.take().ok_or("missing stderr")?;
        nonblocking(&out).map_err(|e| e.to_string())?;
        nonblocking(&err).map_err(|e| e.to_string())?;
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let done_out = drain(&mut out, &mut stdout)?;
            let done_err = drain(&mut err, &mut stderr)?;
            if let Some(status) = child.try_wait().map_err(|err| err.to_string())?
                && done_out
                && done_err
            {
                if !status.success() {
                    let output = String::from_utf8_lossy(&stderr);
                    let snippet: String = output.trim().chars().take(160).collect();
                    return Err(format!("exited {status} ({snippet})"));
                }
                let text = String::from_utf8(stdout).map_err(|err| err.to_string())?;
                let mut props = BTreeMap::new();
                for (key, val) in text.lines().filter_map(|line| line.split_once('=')) {
                    if props
                        .insert(key.trim().to_owned(), val.trim().to_owned())
                        .is_some()
                    {
                        return Err(format!("ambiguous duplicate property {key:?}"));
                    }
                }
                return Ok(props);
            }
            if Instant::now() >= deadline {
                return Err("timed out after 2 seconds".to_owned());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result.map_err(|err| format!("systemctl show {unit} failed: {err}"))
}

fn nonblocking(stream: &impl AsFd) -> Result<(), rustix::io::Errno> {
    fcntl_setfl(stream, fcntl_getfl(stream)? | OFlags::NONBLOCK)
}

fn drain(stream: &mut impl Read, output: &mut Vec<u8>) -> Result<bool, String> {
    let mut buf = [0; 1024];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => return Ok(true),
            Ok(n) if output.len() + n <= 4096 => output.extend_from_slice(&buf[..n]),
            Ok(_) => return Err("output exceeded 4096 bytes".to_owned()),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observes_bounded_properties_from_a_stub() {
        let mut stub = Command::new("/bin/sh");
        stub.args(["-c", "printf 'LoadState=loaded\\nActiveState=active\\nSubState=running\\nMainPID=201\\nExecMainPID=201\\n'"]);
        let props = query_command(stub, Service::Fan.unit()).unwrap();
        assert_eq!(validate(Service::Fan.unit(), &props), Ok(201));
        let mut bad = props;
        bad.insert("ExecMainPID".to_owned(), "202".to_owned());
        assert!(
            validate(Service::Fan.unit(), &bad)
                .unwrap_err()
                .contains("mismatches")
        );

        let mut oversized = Command::new("/bin/sh");
        oversized.args(["-c", "printf '%05000d' 0"]);
        assert!(
            query_command(oversized, Service::Fan.unit())
                .unwrap_err()
                .contains("output exceeded")
        );

        let mut duplicate = Command::new("/bin/sh");
        duplicate.args(["-c", "printf 'MainPID=201\\nMainPID=202\\n'"]);
        assert!(
            query_command(duplicate, Service::Fan.unit())
                .unwrap_err()
                .contains("duplicate property")
        );
    }
}

#[cfg(test)]
impl Service {
    pub(super) fn observe_fixture_properties(
        self,
        root: &Root,
        properties: Result<Option<BTreeMap<String, String>>, String>,
    ) -> Result<u32, String> {
        let props = properties?.ok_or("unit status unavailable or ambiguous")?;
        let pid = validate(self.unit(), &props)?;
        let argv = proc_argv(root, pid).ok_or("cmdline unreadable in /proc")?;
        self.verify_pid(root, pid, &argv)?;
        Ok(pid)
    }
}
