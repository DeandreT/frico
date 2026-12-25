// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Guest-side Rust supervisor for isolated PipeWire 1.6.8 IPC scenarios and verdicts.

use std::collections::BTreeMap;
use std::ffi::c_int;
use std::fs;
use std::io::Read;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::ipc_client::{CLIENT_ERROR_EXIT, REQUESTED_LATENCY_FRAMES};
use crate::pattern::{
    CHANNELS, FRAME_RATE, expected_window_digests, validate_target_frames,
};

const SIGKILL: c_int = 9;
const SIGUSR1: c_int = 10;
const SIGTERM: c_int = 15;
const PICO4_MIN_QUANTUM: u32 = 1024;

const QEMU_BIN: &str = "/usr/bin/qemu-aarch64";
const ARM64_SYSROOT: &str = "/arm64root";
const PIPEWIRE_BIN: &str = "/arm64root/usr/bin/pipewire";
const PW_LINK_BIN: &str = "/arm64root/usr/bin/pw-link";
const PROBE_BIN: &str = "/arm64root/usr/bin/frico-audio-probe";
const RUNTIME_DIR: &str = "/run/pw-ipc";
const EMPTY_CONFIG_DIR: &str = "/tmp/empty-xdg";
const PRODUCER_NODE: &str = "frico-ipc-producer";
const CONSUMER_NODE: &str = "frico-ipc-consumer";

unsafe extern "C" {
    fn getuid() -> u32;
    fn geteuid() -> u32;
    fn kill(pid: c_int, sig: c_int) -> c_int;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scenario {
    StereoTransfer,
    MissingServer,
    ChannelSwap,
    MissingChannel,
}

impl Scenario {
    pub(crate) fn parse(name: &str) -> Option<Self> {
        match name {
            "stereo-transfer" => Some(Self::StereoTransfer),
            "missing-server" => Some(Self::MissingServer),
            "channel-swap" => Some(Self::ChannelSwap),
            "missing-channel" => Some(Self::MissingChannel),
            _ => None,
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::StereoTransfer => "stereo-transfer",
            Self::MissingServer => "missing-server",
            Self::ChannelSwap => "channel-swap",
            Self::MissingChannel => "missing-channel",
        }
    }
}

fn check_unprivileged_and_device_free() -> Result<u32, &'static str> {
    // SAFETY: getuid/geteuid take no arguments.
    let (uid, euid) = unsafe { (getuid(), geteuid()) };
    if uid == 0 || euid == 0 || uid != euid {
        return Err("privileged_sandbox");
    }
    let status = fs::read_to_string("/proc/self/status").map_err(|_| "proc_status_unreadable")?;
    let cap_eff = status
        .lines()
        .find_map(|line| line.strip_prefix("CapEff:"))
        .map(str::trim);
    if cap_eff != Some("0000000000000000") {
        return Err("nonzero_effective_capabilities");
    }
    for forbidden in ["/dev/snd", "/dev/dri", "/dev/kvm"] {
        match fs::symlink_metadata(forbidden) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            _ => return Err("forbidden_host_device_present"),
        }
    }
    Ok(euid)
}

fn is_path_absent(path: &Path) -> bool {
    matches!(
        fs::symlink_metadata(path),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound
    )
}

fn prepare_private_dir(path: &Path, euid: u32) -> Result<(), &'static str> {
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    match builder.create(path) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err("runtime_dir_already_exists");
        }
        Err(_) => return Err("prepare_runtime_dir_failed"),
    }
    let meta = fs::symlink_metadata(path).map_err(|_| "runtime_dir_stat_failed")?;
    if !meta.file_type().is_dir()
        || meta.uid() != euid
        || (meta.permissions().mode() & 0o7777) != 0o700
    {
        return Err("invalid_runtime_dir_policy");
    }
    Ok(())
}

fn prepare_private_dirs(euid: u32) -> Result<(), &'static str> {
    prepare_private_dir(Path::new(RUNTIME_DIR), euid)?;
    prepare_private_dir(Path::new(EMPTY_CONFIG_DIR), euid)?;
    Ok(())
}

fn qemu_command(qemu_cpu: &str, guest_bin: &str, args: &[&str]) -> Command {
    let mut cmd = Command::new(QEMU_BIN);
    cmd.env_clear()
        .envs([
            ("HOME", "/tmp"),
            ("XDG_CONFIG_HOME", EMPTY_CONFIG_DIR),
            ("XDG_RUNTIME_DIR", RUNTIME_DIR),
            ("PIPEWIRE_RUNTIME_DIR", RUNTIME_DIR),
            ("LC_ALL", "C"),
        ])
        .args(["-cpu", qemu_cpu, "-L", ARM64_SYSROOT, guest_bin])
        .args(args)
        .stdin(Stdio::null());
    cmd
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChildExit {
    Exited(i32),
    Signaled(i32),
    ForcedKill,
}

impl ChildExit {
    fn from_status(status: ExitStatus) -> Self {
        if let Some(code) = status.code() {
            Self::Exited(code)
        } else if let Some(sig) = status.signal() {
            Self::Signaled(sig)
        } else {
            Self::Signaled(-1)
        }
    }

    const fn clean_zero(self) -> Option<i32> {
        match self {
            Self::Exited(0) => Some(0),
            _ => None,
        }
    }

    const fn expected_nonzero(self, expected: i32) -> Option<i32> {
        match self {
            Self::Exited(code) if expected != 0 && code == expected => Some(code),
            _ => None,
        }
    }
}

struct ManagedChild {
    child: Child,
    exit: Option<ChildExit>,
}

impl ManagedChild {
    fn spawn(mut cmd: Command, capture_stdout: bool) -> Result<Self, &'static str> {
        cmd.stdout(if capture_stdout {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stderr(Stdio::null())
        .process_group(0);
        let child = cmd.spawn().map_err(|_| "spawn_child_failed")?;
        Ok(Self { child, exit: None })
    }

    fn poll_exit(&mut self) -> Result<Option<ChildExit>, &'static str> {
        if let Some(ex) = self.exit {
            return Ok(Some(ex));
        }
        match self.child.try_wait().map_err(|_| "wait_failed")? {
            Some(status) => {
                let ex = ChildExit::from_status(status);
                self.exit = Some(ex);
                Ok(Some(ex))
            }
            None => Ok(None),
        }
    }

    fn wait_until(&mut self, deadline: Instant) -> Result<Option<ChildExit>, &'static str> {
        loop {
            if let Some(ex) = self.poll_exit()? {
                return Ok(Some(ex));
            }
            if Instant::now() >= deadline {
                return Ok(None);
            }
            thread::sleep(Duration::from_millis(25));
        }
    }

    fn terminate_graceful(&mut self, grace: Duration) -> ChildExit {
        if let Some(ex) = self.exit {
            return ex;
        }
        if let Ok(Some(ex)) = self.poll_exit() {
            return ex;
        }
        let pid = self.child.id() as c_int;
        // SAFETY: pid is the unreaped process-group leader created by process_group(0).
        unsafe {
            let _ = kill(-pid, SIGTERM);
        }
        let deadline = Instant::now() + grace;
        while Instant::now() < deadline {
            if let Ok(Some(ex)) = self.poll_exit() {
                return ex;
            }
            thread::sleep(Duration::from_millis(25));
        }
        // SAFETY: force-kill remaining group members before reaping.
        unsafe {
            let _ = kill(-pid, SIGKILL);
        }
        let _ = self.child.wait();
        self.exit = Some(ChildExit::ForcedKill);
        ChildExit::ForcedKill
    }

    fn take_stdout_string(&mut self) -> String {
        let mut out = String::new();
        if let Some(pipe) = self.child.stdout.take() {
            let _ = pipe.take(64 * 1024).read_to_string(&mut out);
        }
        out
    }
}

impl Drop for ManagedChild {
    fn drop(&mut self) {
        if self.exit.is_none() {
            let _ = self.terminate_graceful(Duration::from_millis(500));
        }
    }
}

fn run_pw_link(
    qemu_cpu: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<(ChildExit, String), &'static str> {
    let mut proc = ManagedChild::spawn(qemu_command(qemu_cpu, PW_LINK_BIN, args), true)?;
    let deadline = Instant::now() + timeout;
    let exit = match proc.wait_until(deadline)? {
        Some(ex) => ex,
        None => {
            let _ = proc.terminate_graceful(Duration::from_millis(500));
            return Err("pw_link_timeout");
        }
    };
    Ok((exit, proc.take_stdout_string()))
}

fn parse_kv(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.trim().to_owned(), v.trim().to_owned());
        }
    }
    map
}

fn wait_for_daemon_ready(
    daemon: &mut ManagedChild,
    socket_path: &Path,
    euid: u32,
    qemu_cpu: &str,
    timeout: Duration,
) -> Result<usize, &'static str> {
    let deadline = Instant::now() + timeout;
    let mut socket_seen = false;
    while Instant::now() < deadline {
        if daemon.poll_exit()?.is_some() {
            return Err("pipewire_daemon_exited_early");
        }
        if !socket_seen
            && let Ok(meta) = fs::symlink_metadata(socket_path)
            && meta.file_type().is_socket()
            && meta.uid() == euid
        {
            socket_seen = true;
        }
        if socket_seen {
            let (pre_exit, pre_inputs) = run_pw_link(qemu_cpu, &["-i"], Duration::from_secs(4))?;
            if pre_exit.clean_zero().is_some() {
                let default_sink_ports = pre_inputs
                    .lines()
                    .filter(|line| !line.trim().is_empty())
                    .count();
                return Ok(default_sink_ports);
            }
        }
        thread::sleep(Duration::from_millis(40));
    }
    if socket_seen {
        Err("pw_link_preflight_failed")
    } else {
        Err("pipewire_socket_timeout")
    }
}

fn wait_for_client_ports(qemu_cpu: &str, timeout: Duration) -> Result<(), &'static str> {
    let deadline = Instant::now() + timeout;
    let need_out = [
        format!("{PRODUCER_NODE}:output_FL"),
        format!("{PRODUCER_NODE}:output_FR"),
    ];
    let need_in = [
        format!("{CONSUMER_NODE}:input_FL"),
        format!("{CONSUMER_NODE}:input_FR"),
    ];
    while Instant::now() < deadline {
        let (out_exit, outs) = run_pw_link(qemu_cpu, &["-o"], Duration::from_secs(3))?;
        let (in_exit, ins) = run_pw_link(qemu_cpu, &["-i"], Duration::from_secs(3))?;
        if out_exit.clean_zero().is_some()
            && in_exit.clean_zero().is_some()
            && need_out.iter().all(|p| outs.lines().any(|l| l.trim() == p))
            && need_in.iter().all(|p| ins.lines().any(|l| l.trim() == p))
        {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(60));
    }
    Err("client_ports_timeout")
}

fn run_missing_server(qemu_cpu: &str) -> Result<(), u8> {
    let mut prod = ManagedChild::spawn(
        qemu_command(qemu_cpu, PROBE_BIN, &["--ipc-producer", "--timeout-ms", "5000"]),
        true,
    )
    .map_err(|code| emit_supervisor_fail(Scenario::MissingServer, code))?;
    let mut cons = ManagedChild::spawn(
        qemu_command(
            qemu_cpu,
            PROBE_BIN,
            &["--ipc-consumer", "--target-frames", "4096", "--timeout-ms", "5000"],
        ),
        true,
    )
    .map_err(|code| emit_supervisor_fail(Scenario::MissingServer, code))?;

    let deadline = Instant::now() + Duration::from_secs(8);
    let Some(prod_exit) = prod
        .wait_until(deadline)
        .map_err(|code| emit_supervisor_fail(Scenario::MissingServer, code))?
    else {
        let _ = prod.terminate_graceful(Duration::from_millis(500));
        let _ = cons.terminate_graceful(Duration::from_millis(500));
        return Err(emit_supervisor_fail(
            Scenario::MissingServer,
            "missing_server_timeout",
        ));
    };
    let Some(cons_exit) = cons
        .wait_until(deadline)
        .map_err(|code| emit_supervisor_fail(Scenario::MissingServer, code))?
    else {
        let _ = cons.terminate_graceful(Duration::from_millis(500));
        return Err(emit_supervisor_fail(
            Scenario::MissingServer,
            "missing_server_timeout",
        ));
    };
    let prod_kv = parse_kv(&prod.take_stdout_string());
    let cons_kv = parse_kv(&cons.take_stdout_string());

    let prod_err = prod_kv.get("ipc_error").map(String::as_str).unwrap_or("");
    let cons_err = cons_kv.get("ipc_error").map(String::as_str).unwrap_or("");
    let cons_frames = cons_kv
        .get("verified_frames")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(1);

    let (Some(prod_code), Some(cons_code)) = (
        prod_exit.expected_nonzero(CLIENT_ERROR_EXIT),
        cons_exit.expected_nonzero(CLIENT_ERROR_EXIT),
    ) else {
        return Err(emit_supervisor_fail(
            Scenario::MissingServer,
            "missing_server_unexpected_exit",
        ));
    };
    if prod_err != "missing_server" || cons_err != "missing_server" || cons_frames != 0 {
        return Err(emit_supervisor_fail(
            Scenario::MissingServer,
            "missing_server_not_refused",
        ));
    }

    println!("scenario=missing-server");
    println!("verdict=pass");
    println!("control_refused=true");
    println!("producer_error={prod_err}");
    println!("consumer_error={cons_err}");
    println!("producer_exit_code={prod_code}");
    println!("consumer_exit_code={cons_code}");
    println!("verified_frames=0");
    println!("clean_teardown=true");
    Ok(())
}

fn emit_supervisor_fail(scenario: Scenario, code: &str) -> u8 {
    println!("scenario={}", scenario.as_str());
    println!("verdict=fail");
    println!("error={code}");
    50
}

pub(crate) fn run_supervisor(
    scenario: Scenario,
    qemu_cpu: &str,
    target_frames: usize,
) -> Result<(), u8> {
    let target = validate_target_frames(target_frames)
        .map_err(|code| emit_supervisor_fail(scenario, code))?;
    let euid = check_unprivileged_and_device_free()
        .map_err(|code| emit_supervisor_fail(scenario, code))?;
    prepare_private_dirs(euid).map_err(|code| emit_supervisor_fail(scenario, code))?;

    if scenario == Scenario::MissingServer {
        return run_missing_server(qemu_cpu);
    }

    let mut daemon = ManagedChild::spawn(qemu_command(qemu_cpu, PIPEWIRE_BIN, &[]), false)
        .map_err(|code| emit_supervisor_fail(scenario, code))?;

    let socket_path = Path::new(RUNTIME_DIR).join("pipewire-0");
    // Wait for PipeWire socket and confirm zero default emulated audio sink ports exist.
    let default_sink_ports =
        match wait_for_daemon_ready(&mut daemon, &socket_path, euid, qemu_cpu, Duration::from_secs(10))
        {
            Ok(ports) => ports,
            Err(code) => {
                let _ = daemon.terminate_graceful(Duration::from_secs(2));
                return Err(emit_supervisor_fail(scenario, code));
            }
        };
    if default_sink_ports != 0 {
        let _ = daemon.terminate_graceful(Duration::from_secs(2));
        return Err(emit_supervisor_fail(
            scenario,
            "unexpected_default_sink_ports",
        ));
    }

    let target_str = target.to_string();
    let timeout_str = match scenario {
        Scenario::StereoTransfer => "15000",
        Scenario::ChannelSwap => "8000",
        Scenario::MissingChannel => "6000",
        Scenario::MissingServer => "5000",
    };
    let mut consumer = ManagedChild::spawn(
        qemu_command(
            qemu_cpu,
            PROBE_BIN,
            &[
                "--ipc-consumer",
                "--target-frames",
                &target_str,
                "--timeout-ms",
                timeout_str,
            ],
        ),
        true,
    )
    .map_err(|code| emit_supervisor_fail(scenario, code))?;
    let mut producer = ManagedChild::spawn(
        qemu_command(
            qemu_cpu,
            PROBE_BIN,
            &["--ipc-producer", "--wait-signal", "--timeout-ms", "18000"],
        ),
        true,
    )
    .map_err(|code| emit_supervisor_fail(scenario, code))?;

    if let Err(code) = wait_for_client_ports(qemu_cpu, Duration::from_secs(10)) {
        let _ = producer.terminate_graceful(Duration::from_secs(2));
        let _ = consumer.terminate_graceful(Duration::from_secs(2));
        let _ = daemon.terminate_graceful(Duration::from_secs(2));
        return Err(emit_supervisor_fail(scenario, code));
    }

    let links: Vec<(String, String)> = match scenario {
        Scenario::StereoTransfer => vec![
            (
                format!("{PRODUCER_NODE}:output_FL"),
                format!("{CONSUMER_NODE}:input_FL"),
            ),
            (
                format!("{PRODUCER_NODE}:output_FR"),
                format!("{CONSUMER_NODE}:input_FR"),
            ),
        ],
        Scenario::ChannelSwap => vec![
            (
                format!("{PRODUCER_NODE}:output_FL"),
                format!("{CONSUMER_NODE}:input_FR"),
            ),
            (
                format!("{PRODUCER_NODE}:output_FR"),
                format!("{CONSUMER_NODE}:input_FL"),
            ),
        ],
        Scenario::MissingChannel => vec![(
            format!("{PRODUCER_NODE}:output_FL"),
            format!("{CONSUMER_NODE}:input_FL"),
        )],
        Scenario::MissingServer => vec![],
    };

    for (src, dst) in &links {
        let (link_exit, _) = run_pw_link(qemu_cpu, &[src, dst], Duration::from_secs(4))
            .map_err(|code| emit_supervisor_fail(scenario, code))?;
        if link_exit.clean_zero().is_none() {
            let _ = producer.terminate_graceful(Duration::from_secs(2));
            let _ = consumer.terminate_graceful(Duration::from_secs(2));
            let _ = daemon.terminate_graceful(Duration::from_secs(2));
            return Err(emit_supervisor_fail(scenario, "pw_link_connect_failed"));
        }
    }

    // Release producer marker generation only after all scenario links exist simultaneously.
    let prod_pid = producer.child.id() as c_int;
    // SAFETY: prod_pid is the live producer process owned by this supervisor.
    if unsafe { kill(prod_pid, SIGUSR1) } != 0 {
        let _ = producer.terminate_graceful(Duration::from_secs(2));
        let _ = consumer.terminate_graceful(Duration::from_secs(2));
        let _ = daemon.terminate_graceful(Duration::from_secs(2));
        return Err(emit_supervisor_fail(scenario, "producer_start_signal_failed"));
    }

    let cons_deadline = Instant::now() + Duration::from_secs(20);
    let Some(cons_exit) = consumer
        .wait_until(cons_deadline)
        .map_err(|code| emit_supervisor_fail(scenario, code))?
    else {
        let _ = consumer.terminate_graceful(Duration::from_secs(2));
        let _ = producer.terminate_graceful(Duration::from_secs(3));
        let _ = daemon.terminate_graceful(Duration::from_secs(3));
        return Err(emit_supervisor_fail(scenario, "consumer_timeout"));
    };

    let daemon_exited_early = daemon.poll_exit().ok().flatten().is_some();
    let prod_exit = producer.terminate_graceful(Duration::from_secs(3));
    let daemon_exit = daemon.terminate_graceful(Duration::from_secs(3));
    let socket_cleaned = is_path_absent(&socket_path);

    let cons_kv = parse_kv(&consumer.take_stdout_string());
    let prod_kv = parse_kv(&producer.take_stdout_string());

    if daemon_exited_early {
        return Err(emit_supervisor_fail(
            scenario,
            "pipewire_daemon_exited_early",
        ));
    }
    let Some(prod_code) = prod_exit.clean_zero() else {
        return Err(emit_supervisor_fail(scenario, "producer_unclean_exit"));
    };
    if prod_kv.get("ipc_status").map(String::as_str) != Some("ok") {
        return Err(emit_supervisor_fail(scenario, "producer_failed"));
    }
    let Some(daemon_code) = daemon_exit.clean_zero() else {
        return Err(emit_supervisor_fail(scenario, "daemon_unclean_exit"));
    };
    if !socket_cleaned {
        return Err(emit_supervisor_fail(scenario, "socket_not_cleaned"));
    }

    match scenario {
        Scenario::StereoTransfer => {
            let status = cons_kv.get("ipc_status").map(String::as_str).unwrap_or("");
            let start_frame = cons_kv
                .get("start_frame")
                .and_then(|s| s.parse::<u32>().ok());
            let verified_frames = cons_kv
                .get("verified_frames")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(0);
            let left_samples = cons_kv
                .get("left_samples")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(0);
            let right_samples = cons_kv
                .get("right_samples")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(0);
            let left_sha = cons_kv.get("left_sha256").map(String::as_str).unwrap_or("");
            let right_sha = cons_kv
                .get("right_sha256")
                .map(String::as_str)
                .unwrap_or("");
            let obs_min_q = cons_kv
                .get("observed_min_quantum")
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(0);
            let obs_max_q = cons_kv
                .get("observed_max_quantum")
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(0);
            let priming = cons_kv
                .get("priming_frames")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(0);
            let prod_frames = prod_kv
                .get("frames_sent")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(0);
            let prod_min_q = prod_kv
                .get("min_quantum")
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(0);

            let Some(cons_code) = cons_exit.clean_zero() else {
                let err = cons_kv
                    .get("ipc_error")
                    .map(String::as_str)
                    .unwrap_or("consumer_unclean_exit");
                return Err(emit_supervisor_fail(scenario, err));
            };
            if status != "ok" {
                let err = cons_kv
                    .get("ipc_error")
                    .map(String::as_str)
                    .unwrap_or("consumer_failed");
                return Err(emit_supervisor_fail(scenario, err));
            }
            let cons_ver = cons_kv
                .get("pipewire_library_version")
                .map(String::as_str)
                .unwrap_or("");
            let prod_ver = prod_kv
                .get("pipewire_library_version")
                .map(String::as_str)
                .unwrap_or("");
            if cons_ver.is_empty() || cons_ver != prod_ver {
                return Err(emit_supervisor_fail(
                    scenario,
                    "client_pipewire_version_mismatch",
                ));
            }
            let Some(start_frame) = start_frame else {
                return Err(emit_supervisor_fail(scenario, "missing_start_frame"));
            };
            if verified_frames != target
                || left_samples != target
                || right_samples != target
                || prod_frames < target
            {
                return Err(emit_supervisor_fail(scenario, "insufficient_frames"));
            }
            let (exp_l, exp_r) = expected_window_digests(start_frame, verified_frames);
            if left_sha != exp_l || right_sha != exp_r || left_sha == right_sha {
                return Err(emit_supervisor_fail(scenario, "digest_verification_failed"));
            }
            let pico4_quantum_enforced =
                obs_min_q >= PICO4_MIN_QUANTUM && prod_min_q >= PICO4_MIN_QUANTUM;
            if !pico4_quantum_enforced {
                return Err(emit_supervisor_fail(scenario, "pico4_min_quantum_not_enforced"));
            }

            println!("scenario=stereo-transfer");
            println!("verdict=pass");
            println!("unprivileged_uid={euid}");
            println!("default_sink_ports={default_sink_ports}");
            println!("format=F32LE");
            println!("rate={FRAME_RATE}");
            println!("channels={CHANNELS}");
            println!("positions=FL,FR");
            println!("requested_latency_frames={REQUESTED_LATENCY_FRAMES}");
            println!("requested_target_frames={target}");
            println!("observed_min_quantum={obs_min_q}");
            println!("observed_max_quantum={obs_max_q}");
            println!("producer_min_quantum={prod_min_q}");
            println!("pico4_min_quantum_enforced=true");
            println!("start_frame={start_frame}");
            println!("priming_frames={priming}");
            println!("verified_frames={verified_frames}");
            println!("left_samples={left_samples}");
            println!("right_samples={right_samples}");
            println!("producer_frames_sent={prod_frames}");
            println!("left_sha256={left_sha}");
            println!("right_sha256={right_sha}");
            println!("independent_digests_verified=true");
            println!("consumer_exit_code={cons_code}");
            println!("producer_exit_code={prod_code}");
            println!("daemon_exit_code={daemon_code}");
            println!("daemon_clean_exit=true");
            println!("producer_clean_exit=true");
            println!("socket_cleaned=true");
            println!("clean_teardown=true");
            Ok(())
        }
        Scenario::ChannelSwap => {
            let err = cons_kv.get("ipc_error").map(String::as_str).unwrap_or("");
            let frames = cons_kv
                .get("verified_frames")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(1);
            let Some(cons_code) = cons_exit.expected_nonzero(CLIENT_ERROR_EXIT) else {
                return Err(emit_supervisor_fail(scenario, "channel_swap_unexpected_exit"));
            };
            if err != "channel_swap" || frames != 0 {
                return Err(emit_supervisor_fail(scenario, "channel_swap_not_refused"));
            }
            println!("scenario=channel-swap");
            println!("verdict=pass");
            println!("control_refused=true");
            println!("consumer_error={err}");
            println!("consumer_exit_code={cons_code}");
            println!("producer_exit_code={prod_code}");
            println!("daemon_exit_code={daemon_code}");
            println!("verified_frames=0");
            println!("daemon_clean_exit=true");
            println!("producer_clean_exit=true");
            println!("socket_cleaned=true");
            println!("clean_teardown=true");
            Ok(())
        }
        Scenario::MissingChannel => {
            let err = cons_kv.get("ipc_error").map(String::as_str).unwrap_or("");
            let frames = cons_kv
                .get("verified_frames")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(1);
            let Some(cons_code) = cons_exit.expected_nonzero(CLIENT_ERROR_EXIT) else {
                return Err(emit_supervisor_fail(
                    scenario,
                    "missing_channel_unexpected_exit",
                ));
            };
            if err != "missing_right_channel" || frames != 0 {
                return Err(emit_supervisor_fail(
                    scenario,
                    "missing_channel_not_refused",
                ));
            }
            println!("scenario=missing-channel");
            println!("verdict=pass");
            println!("control_refused=true");
            println!("consumer_error={err}");
            println!("consumer_exit_code={cons_code}");
            println!("producer_exit_code={prod_code}");
            println!("daemon_exit_code={daemon_code}");
            println!("verified_frames=0");
            println!("daemon_clean_exit=true");
            println!("producer_clean_exit=true");
            println!("socket_cleaned=true");
            println!("clean_teardown=true");
            Ok(())
        }
        Scenario::MissingServer => unreachable!(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn temp_test_dir(tag: &str) -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "frico-ipc-sup-test-{}-{tag}-{id}",
            std::process::id()
        ));
        fs::create_dir(&dir).expect("exclusively create temp test dir");
        dir
    }

    fn sh_cmd(script: &str) -> Command {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", script]).stdin(Stdio::null());
        cmd
    }

    #[test]
    fn parses_only_fixed_scenarios() {
        assert_eq!(Scenario::parse("stereo-transfer"), Some(Scenario::StereoTransfer));
        assert_eq!(Scenario::parse("missing-server"), Some(Scenario::MissingServer));
        assert_eq!(Scenario::parse("channel-swap"), Some(Scenario::ChannelSwap));
        assert_eq!(Scenario::parse("missing-channel"), Some(Scenario::MissingChannel));
        assert_eq!(Scenario::parse("arbitrary"), None);
    }

    #[test]
    fn parses_key_value_receipt_cleanly() {
        let kv = parse_kv("ipc_status=ok\nverified_frames=4096\nignored\n");
        assert_eq!(kv.get("ipc_status").map(String::as_str), Some("ok"));
        assert_eq!(kv.get("verified_frames").map(String::as_str), Some("4096"));
        assert_eq!(kv.len(), 2);
    }

    #[test]
    fn managed_child_preserves_real_exit_rejects_nonzero_signals_forced_kills_and_timeouts() {
        // 1. Clean exit 0
        let mut ok_child = ManagedChild::spawn(sh_cmd("exit 0"), false).expect("spawn");
        let ex0 = ok_child
            .wait_until(Instant::now() + Duration::from_secs(3))
            .expect("wait")
            .expect("exited");
        assert_eq!(ex0, ChildExit::Exited(0));
        assert_eq!(ex0.clean_zero(), Some(0));
        assert_eq!(ex0.expected_nonzero(CLIENT_ERROR_EXIT), None);
        assert_eq!(ok_child.terminate_graceful(Duration::from_millis(200)), ChildExit::Exited(0));

        // 2. Nonzero exit 7 remains non-clean even if terminate_graceful is called after reaping
        let mut fail_child = ManagedChild::spawn(sh_cmd("exit 7"), false).expect("spawn");
        let ex7 = fail_child
            .wait_until(Instant::now() + Duration::from_secs(3))
            .expect("wait")
            .expect("exited");
        assert_eq!(ex7, ChildExit::Exited(7));
        assert_eq!(ex7.clean_zero(), None);
        assert_eq!(ex7.expected_nonzero(CLIENT_ERROR_EXIT), None);
        assert_eq!(
            fail_child.terminate_graceful(Duration::from_millis(200)),
            ChildExit::Exited(7)
        );

        // 3. Expected client refusal exit 31 (no signal)
        let mut neg_child = ManagedChild::spawn(sh_cmd("exit 31"), false).expect("spawn");
        let ex31 = neg_child
            .wait_until(Instant::now() + Duration::from_secs(3))
            .expect("wait")
            .expect("exited");
        assert_eq!(ex31, ChildExit::Exited(31));
        assert_eq!(ex31.clean_zero(), None);
        assert_eq!(ex31.expected_nonzero(CLIENT_ERROR_EXIT), Some(31));

        // 4. Signaled child is NEVER counted as clean exit or valid negative-control refusal
        let mut sig_child = ManagedChild::spawn(sh_cmd("kill -9 $$"), false).expect("spawn");
        let ex_sig = sig_child
            .wait_until(Instant::now() + Duration::from_secs(3))
            .expect("wait")
            .expect("signaled");
        assert_eq!(ex_sig, ChildExit::Signaled(SIGKILL));
        assert_eq!(ex_sig.clean_zero(), None);
        assert_eq!(ex_sig.expected_nonzero(CLIENT_ERROR_EXIT), None);
        assert_eq!(
            sig_child.terminate_graceful(Duration::from_millis(200)),
            ChildExit::Signaled(SIGKILL)
        );

        // 5. Graceful SIGTERM handler returning 0 counts as clean exit
        let mut term_ok = ManagedChild::spawn(
            sh_cmd("trap 'exit 0' TERM; while true; do sleep 0.05; done"),
            false,
        )
        .expect("spawn");
        thread::sleep(Duration::from_millis(80));
        let ex_term_ok = term_ok.terminate_graceful(Duration::from_secs(2));
        assert_eq!(ex_term_ok, ChildExit::Exited(0));
        assert_eq!(ex_term_ok.clean_zero(), Some(0));

        // 6. Unhandled SIGTERM (killed by signal) is rejected as non-clean
        let mut term_sig = ManagedChild::spawn(sh_cmd("exec sleep 30"), false).expect("spawn");
        thread::sleep(Duration::from_millis(60));
        let ex_term_sig = term_sig.terminate_graceful(Duration::from_secs(2));
        assert_eq!(ex_term_sig, ChildExit::Signaled(SIGTERM));
        assert_eq!(ex_term_sig.clean_zero(), None);
        assert_eq!(ex_term_sig.expected_nonzero(CLIENT_ERROR_EXIT), None);

        // 7. Timeout returns None and SIGTERM-ignoring child escalates to ForcedKill
        let mut stuck = ManagedChild::spawn(
            sh_cmd("trap '' TERM; exec sleep 30"),
            false,
        )
        .expect("spawn");
        thread::sleep(Duration::from_millis(80));
        let waited = stuck
            .wait_until(Instant::now() + Duration::from_millis(80))
            .expect("wait");
        assert_eq!(waited, None);
        let forced = stuck.terminate_graceful(Duration::from_millis(120));
        assert_eq!(forced, ChildExit::ForcedKill);
        assert_eq!(forced.clean_zero(), None);
        assert_eq!(forced.expected_nonzero(CLIENT_ERROR_EXIT), None);
    }

    #[test]
    fn prepare_private_dir_refuses_occupied_paths_without_deleting_and_absence_requires_not_found() {
        // SAFETY: geteuid takes no arguments.
        let euid = unsafe { geteuid() };
        let base = temp_test_dir("dirs");

        // Fresh directory creation succeeds with exact mode 0o700
        let fresh = base.join("fresh");
        assert!(is_path_absent(&fresh));
        assert_eq!(prepare_private_dir(&fresh, euid), Ok(()));
        assert!(!is_path_absent(&fresh));
        let meta = fs::symlink_metadata(&fresh).expect("stat fresh");
        assert_eq!(meta.permissions().mode() & 0o7777, 0o700);

        // Occupied directory fails cleanly and preserves existing sentinel content
        let sentinel = fresh.join("keep.txt");
        fs::write(&sentinel, b"do-not-delete").expect("write sentinel");
        assert_eq!(
            prepare_private_dir(&fresh, euid),
            Err("runtime_dir_already_exists")
        );
        assert_eq!(fs::read(&sentinel).expect("sentinel preserved"), b"do-not-delete");

        // Occupied regular file and symlink fail cleanly without removal
        let reg = base.join("occupied-file");
        fs::write(&reg, b"file-data").expect("write reg");
        assert_eq!(
            prepare_private_dir(&reg, euid),
            Err("runtime_dir_already_exists")
        );
        assert_eq!(fs::read(&reg).expect("file preserved"), b"file-data");

        let link = base.join("occupied-link");
        symlink(&fresh, &link).expect("create symlink");
        assert_eq!(
            prepare_private_dir(&link, euid),
            Err("runtime_dir_already_exists")
        );
        assert!(fs::symlink_metadata(&link).expect("link preserved").file_type().is_symlink());

        // Path under a regular file returns ENOTDIR (not NotFound), so is_path_absent MUST be false
        assert!(!is_path_absent(&reg.join("pipewire-0")));

        let _ = fs::remove_dir_all(&base);
    }
}
