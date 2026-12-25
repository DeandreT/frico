// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Unprivileged UID/GID 1000 worker orchestration for opt-in ARM64 user-audio proofs.
//!
//! Executes inside `frico-user-audio.service` via `compose-boot-witness --audio-worker`.
//! Starts the ordinary PipeWire consumer first to trigger systemd socket activation,
//! coordinates producer startup and `--wait-signal` release in routed mode (or observes
//! non-streaming stability in withheld-WirePlumber mode), holds both clients live for
//! witness inspection, and terminates both clients cleanly.

use std::{
    fs::{self, OpenOptions, Permissions},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

#[allow(dead_code, clippy::duplicate_mod)]
#[path = "../../../guest-xr/src/process.rs"]
mod process;
use process::{Process, check_interrupted, handle_signals, pause_until};

use super::{
    CLIENT, CONSUMER_NODE_NAME, PRODUCER_NODE_NAME,
    receipts::parse_kv_receipt,
    session::{
        RECEIPT_LIMIT, USER_HOME, USER_RUNTIME, USER_UID, absent, out_path, write_output_file,
    },
    verify_no_hardware_devices_in,
};
use crate::{Check, bounded_read};

const WORKER_CONNECT_CONSUMER_TIME: Duration = Duration::from_secs(35);
const WORKER_CONNECT_PRODUCER_TIME: Duration = Duration::from_secs(20);
const WORKER_CONNECT_CONSUMER_COMBINED: Duration = Duration::from_secs(25);
const WORKER_CONNECT_PRODUCER_COMBINED: Duration = Duration::from_secs(15);
const WORKER_VERIFY_TIME: Duration = Duration::from_secs(50);
pub(crate) const WORKER_READY_TIME_COMBINED: Duration = Duration::from_secs(50);
const WORKER_NEGATIVE_OBSERVE_TIME: Duration = Duration::from_secs(5);
const WORKER_HOLD_STOP_TIME: Duration = Duration::from_secs(30);
pub(crate) const WORKER_HOLD_STOP_TIME_COMBINED: Duration = Duration::from_secs(80);
const WORKER_TERM_GRACE: Duration = Duration::from_secs(5);
const CLIENT_TIMEOUT_MS: &str = "60000";
const COMBINED_CLIENT_TIMEOUT_MS: &str = "50000";
const CLIENT_ERROR_EXIT: i32 = 31;

fn bounded_phase_timeout(cap: Duration, ready_deadline: Option<Instant>) -> Duration {
    match ready_deadline {
        Some(deadline) => cap.min(deadline.saturating_duration_since(Instant::now())),
        None => cap,
    }
}

fn open_log_file(name: &str, fail: &'static str) -> Check<fs::File> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(out_path(name))
        .map_err(|_| fail)?;
    file.set_permissions(Permissions::from_mode(0o600))
        .map_err(|_| fail)?;
    Ok(file)
}

fn spawn_probe(
    args: &[&str],
    out_name: &str,
    err_name: &str,
    fail: &'static str,
) -> Check<Process> {
    let stdout = open_log_file(out_name, fail)?;
    let stderr = open_log_file(err_name, fail)?;
    let mut cmd = Command::new(CLIENT);
    cmd.args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .env("PATH", "/usr/bin")
        .env("HOME", USER_HOME)
        .env("XDG_RUNTIME_DIR", USER_RUNTIME)
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr));
    Process::spawn(&mut cmd).map_err(|_| fail)
}

fn wait_worker_marker(
    name: &str,
    expected: &[u8],
    timeout: Duration,
    children: &[&Process],
    fail: &'static str,
) -> Check {
    let deadline = Instant::now() + timeout;
    loop {
        if check_interrupted().is_err() {
            return Err("audio_worker_interrupted");
        }
        for child in children {
            if child.exited().unwrap_or(true) {
                return Err(fail);
            }
        }
        if bounded_read(&out_path(name), 32).is_ok_and(|raw| raw == expected) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(fail);
        }
        pause_until(deadline);
    }
}

fn classify_consumer_exit() -> &'static str {
    let Ok(raw) = bounded_read(&out_path("consumer.out"), RECEIPT_LIMIT) else {
        return "audio_cons_other";
    };
    let Some(map) = parse_kv_receipt(&raw) else {
        return "audio_cons_other";
    };
    match map.get("ipc_error").map(String::as_str) {
        Some("dropped_frame") => "audio_cons_dropped",
        Some("sample_mismatch") => "audio_cons_sample",
        Some("silence_only") => "audio_cons_silence",
        Some("channel_skew") => "audio_cons_skew",
        Some("channel_swap") => "audio_cons_swap",
        Some("duplicated_channel") => "audio_cons_dup",
        Some("missing_left_channel" | "missing_right_channel") => "audio_cons_missing_ch",
        Some("start_out_of_range") => "audio_cons_start",
        Some("format_mismatch" | "format_not_negotiated") => "audio_cons_format",
        Some("stale_or_repeated_frame") => "audio_cons_stale",
        Some("reversed_frame") => "audio_cons_reversed",
        _ => "audio_cons_other",
    }
}

fn wait_worker_verify(consumer: &Process, producer: &Process, timeout: Duration) -> Check {
    let deadline = Instant::now() + timeout;
    loop {
        if check_interrupted().is_err() {
            return Err("audio_worker_interrupted");
        }
        if consumer.exited().unwrap_or(true) {
            return Err(classify_consumer_exit());
        }
        if producer.exited().unwrap_or(true) {
            return Err("audio_prod_exit");
        }
        if bounded_read(&out_path("c-verified"), 32).is_ok_and(|raw| raw == b"verified\n") {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err("audio_verify_timeout");
        }
        pause_until(deadline);
    }
}

fn worker_inner(negative: bool, xr_coexist: bool) -> Check {
    // SAFETY: geteuid/getegid take no pointers.
    if unsafe { libc::geteuid() != USER_UID || libc::getegid() != USER_UID } {
        return Err("audio_worker_uid");
    }
    verify_no_hardware_devices_in(Path::new("/dev"), "audio_hardware_device")?;
    handle_signals().map_err(|_| "audio_worker_signal")?;

    let c_conn = out_path("c-connected");
    let c_ready = out_path("c-ready");
    let c_verified = out_path("c-verified");
    let p_conn = out_path("p-connected");
    let p_ready = out_path("p-ready");
    let ready_deadline = xr_coexist.then(|| Instant::now() + WORKER_READY_TIME_COMBINED);
    let client_timeout = if xr_coexist {
        COMBINED_CLIENT_TIMEOUT_MS
    } else {
        CLIENT_TIMEOUT_MS
    };

    // Start the ordinary unprivileged consumer FIRST so its normal PipeWire
    // connection triggers systemd socket activation of pipewire.service.
    let mut consumer_args = vec![
        "--ipc-consumer",
        "--autoconnect",
        "--node-name",
        CONSUMER_NODE_NAME,
        "--target-frames",
        "4096",
        "--timeout-ms",
        client_timeout,
        "--connected-file",
        &c_conn,
        "--ready-file",
        &c_ready,
        "--verified-file",
        &c_verified,
    ];
    if !negative {
        consumer_args.push("--hold-signal");
    }
    if xr_coexist {
        consumer_args.push("--combined-hold");
    }
    let mut consumer = spawn_probe(
        &consumer_args,
        "consumer.out",
        "consumer.err",
        "audio_consumer_spawn",
    )?;
    let cons_connect_cap = if xr_coexist {
        WORKER_CONNECT_CONSUMER_COMBINED
    } else {
        WORKER_CONNECT_CONSUMER_TIME
    };
    wait_worker_marker(
        "c-connected",
        b"connected\n",
        bounded_phase_timeout(cons_connect_cap, ready_deadline),
        &[&consumer],
        "audio_consumer_connect",
    )?;

    let mut producer_args = vec![
        "--ipc-producer",
        "--autoconnect",
        "--node-name",
        PRODUCER_NODE_NAME,
        "--timeout-ms",
        client_timeout,
        "--connected-file",
        &p_conn,
        "--ready-file",
        &p_ready,
    ];
    if !negative {
        producer_args.push("--wait-signal");
    }
    if xr_coexist {
        producer_args.push("--combined-hold");
    }
    let mut producer = spawn_probe(
        &producer_args,
        "producer.out",
        "producer.err",
        "audio_producer_spawn",
    )?;
    let prod_connect_cap = if xr_coexist {
        WORKER_CONNECT_PRODUCER_COMBINED
    } else {
        WORKER_CONNECT_PRODUCER_TIME
    };
    wait_worker_marker(
        "p-connected",
        b"connected\n",
        bounded_phase_timeout(prod_connect_cap, ready_deadline),
        &[&consumer, &producer],
        "audio_producer_connect",
    )?;

    if negative {
        let deadline = Instant::now() + WORKER_NEGATIVE_OBSERVE_TIME;
        if let Some(limit) = ready_deadline
            && deadline > limit
        {
            return Err("audio_verify_timeout");
        }
        while Instant::now() < deadline {
            if check_interrupted().is_err() {
                return Err("audio_worker_interrupted");
            }
            if consumer.exited().unwrap_or(true) || producer.exited().unwrap_or(true) {
                return Err("audio_negative_client_exit");
            }
            if !absent(&c_ready) || !absent(&c_verified) || !absent(&p_ready) {
                return Err("audio_negative_unexpected_stream");
            }
            pause_until(deadline);
        }
        write_output_file("ready", b"withheld\n", 0o600, "audio_worker_ready")?;
    } else {
        wait_worker_marker(
            "c-ready",
            b"streaming\n",
            bounded_phase_timeout(WORKER_VERIFY_TIME, ready_deadline),
            &[&consumer, &producer],
            "audio_stream_markers",
        )?;
        wait_worker_marker(
            "p-ready",
            b"streaming\n",
            bounded_phase_timeout(WORKER_VERIFY_TIME, ready_deadline),
            &[&consumer, &producer],
            "audio_stream_markers",
        )?;
        // Allow stock WirePlumber to finish linking both FL and FR ports before
        // releasing the deterministic stereo pattern from frame 0.
        thread::sleep(Duration::from_millis(250));
        // SAFETY: producer is an unreaped child owned by this worker.
        if unsafe { libc::kill(producer.pid() as i32, libc::SIGUSR1) } != 0 {
            return Err("audio_producer_signal");
        }
        wait_worker_verify(
            &consumer,
            &producer,
            bounded_phase_timeout(WORKER_VERIFY_TIME, ready_deadline),
        )?;
        write_output_file("ready", b"verified\n", 0o600, "audio_worker_ready")?;
    }

    // Hold both clients live until the witness completes live identity/pw-dump
    // verification and creates the stop marker.
    let stop_budget = if xr_coexist {
        WORKER_HOLD_STOP_TIME_COMBINED
    } else {
        WORKER_HOLD_STOP_TIME
    };
    let stop_deadline = Instant::now() + stop_budget;
    loop {
        if check_interrupted().is_err() {
            return Err("audio_worker_interrupted");
        }
        if consumer.exited().unwrap_or(true) || producer.exited().unwrap_or(true) {
            return Err("audio_hold_broken");
        }
        if !absent(&out_path("stop")) {
            break;
        }
        if Instant::now() >= stop_deadline {
            return Err("audio_stop_timeout");
        }
        pause_until(stop_deadline);
    }

    let (prod_rc, prod_forced) = producer
        .terminate(WORKER_TERM_GRACE)
        .map_err(|_| "audio_teardown")?;
    let (cons_rc, cons_forced) = consumer
        .terminate(WORKER_TERM_GRACE)
        .map_err(|_| "audio_teardown")?;
    let expected_cons_rc = if negative { CLIENT_ERROR_EXIT } else { 0 };
    if prod_forced || cons_forced || prod_rc != 0 || cons_rc != expected_cons_rc {
        return Err("audio_client_exit");
    }
    write_output_file("done", b"stopped\n", 0o600, "audio_teardown")
}

/// Entrypoint executed as UID/GID 1000 inside `frico-user-audio.service`.
pub fn worker(negative: bool, xr_coexist: bool) -> Check {
    let outcome = worker_inner(negative, xr_coexist);
    if let Err(reason) = outcome {
        let _ = write_output_file("error", reason.as_bytes(), 0o600, reason);
    }
    outcome
}
