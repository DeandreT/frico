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
    time::{Duration, Instant},
};

#[allow(dead_code, clippy::duplicate_mod)]
#[path = "../../../guest-xr/src/process.rs"]
mod process;
use process::{Process, check_interrupted, handle_signals, pause_until};

use super::{
    CLIENT, CONSUMER_NODE_NAME, FALLBACK_SINK_NAME, PRODUCER_NODE_NAME, PW_DUMP_BIN,
    receipts::parse_kv_receipt,
    routing::{ExpectedRouting, GraphEvidence, MAX_DUMP_BYTES, verify_pw_dump_graph},
    session::{
        PICO4_MIN_QUANTUM, RECEIPT_LIMIT, TOOL_TIME, USER_HOME, USER_RUNTIME, USER_UID, absent,
        out_path, write_output_file,
    },
    verify_no_hardware_devices_in,
};
use crate::{Check, bounded_read, services::run_bounded};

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

const ROUTED: ExpectedRouting<'static> = ExpectedRouting {
    fallback_sink_name: FALLBACK_SINK_NAME,
    producer_node_name: PRODUCER_NODE_NAME,
    consumer_node_name: CONSUMER_NODE_NAME,
    expect_routed: true,
    min_quantum_floor: PICO4_MIN_QUANTUM,
};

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

fn wait_worker_marker<T>(
    name: &str,
    parse: impl Fn(&[u8]) -> Option<T>,
    timeout: Duration,
    consumer: &Process,
    producer: Option<&Process>,
    routed: bool,
    fail: &'static str,
) -> Check<T> {
    let deadline = Instant::now() + timeout;
    loop {
        if check_interrupted().is_err() {
            return Err("audio_worker_interrupted");
        }
        if consumer.exited().unwrap_or(true) {
            let reason = routed.then(classify_consumer_exit).flatten();
            return Err(reason.unwrap_or(fail));
        }
        if producer.is_some_and(|child| child.exited().unwrap_or(true)) {
            return Err(fail);
        }
        if Instant::now() >= deadline {
            return Err(fail);
        }
        if let Some(value) = bounded_read(&out_path(name), 32)
            .ok()
            .as_deref()
            .and_then(&parse)
        {
            return Ok(value);
        }
        pause_until(deadline);
    }
}

fn streaming_node_id(raw: &[u8]) -> Option<u32> {
    let id = std::str::from_utf8(raw.strip_prefix(b"streaming:")?.strip_suffix(b"\n")?).ok()?;
    let value: u32 = id.parse().ok()?;
    // Zero is the core object; all-ones is PipeWire's invalid ID.
    (value != 0 && value != u32::MAX && id == value.to_string()).then_some(value)
}

fn classify_consumer_exit() -> Option<&'static str> {
    let raw = bounded_read(&out_path("consumer.out"), RECEIPT_LIMIT).ok()?;
    let map = parse_kv_receipt(&raw)?;
    Some(match map.get("ipc_error").map(String::as_str) {
        Some("dropped_frame") => "audio_cons_dropped",
        Some("sample_mismatch") => "audio_cons_sample",
        Some("no_input") => "audio_cons_no_input",
        Some("priming_incomplete") => "audio_cons_priming_incomplete",
        Some("priming_limit") => "audio_cons_priming_limit",
        Some("post_lock_silence") => "audio_cons_post_lock_silence",
        Some("channel_skew") => "audio_cons_skew",
        Some("channel_swap") => "audio_cons_swap",
        Some("duplicated_channel") => "audio_cons_dup",
        Some("missing_left_channel" | "missing_right_channel") => "audio_cons_missing_ch",
        Some("start_out_of_range") => "audio_cons_start",
        Some("format_mismatch" | "format_not_negotiated") => "audio_cons_format",
        Some("stale_or_repeated_frame") => "audio_cons_stale",
        Some("reversed_frame") => "audio_cons_reversed",
        _ => return None,
    })
}

fn check_routed_clients(consumer: &Process, producer: &Process) -> Check {
    check_interrupted().map_err(|_| "audio_worker_interrupted")?;
    if consumer.exited().unwrap_or(true) {
        return Err(classify_consumer_exit().unwrap_or("audio_cons_other"));
    }
    if producer.exited().unwrap_or(true) {
        return Err("audio_prod_exit");
    }
    Ok(())
}

fn wait_worker_verify(consumer: &Process, producer: &Process, deadline: Instant) -> Check {
    loop {
        check_routed_clients(consumer, producer)?;
        if Instant::now() >= deadline {
            return Err("audio_verify_timeout");
        }
        if bounded_read(&out_path("c-verified"), 32).is_ok_and(|raw| raw == b"verified\n") {
            return Ok(());
        }
        pause_until(deadline);
    }
}

fn routed_snapshot(raw: &[u8], consumer_id: u32, producer_id: u32) -> Check<Option<GraphEvidence>> {
    match verify_pw_dump_graph(raw, &ROUTED) {
        Ok(graph) if (graph.consumer_id, graph.producer_id) == (consumer_id, producer_id) => {
            Ok(Some(graph))
        }
        // These states can occur while WirePlumber is still assembling the route.
        Err(
            "missing_default_sink"
            | "missing_playback_link"
            | "missing_monitor_link"
            | "inactive_link",
        ) => Ok(None),
        _ => Err("audio_route_invalid"),
    }
}

fn probe_routed_graph(
    consumer: &Process,
    producer: &Process,
    consumer_id: u32,
    producer_id: u32,
    deadline: Instant,
) -> Check<Option<GraphEvidence>> {
    check_routed_clients(consumer, producer)?;
    // The worker already runs as UID/GID 1000. Query its normal user socket read-only.
    let mut cmd = Command::new(PW_DUMP_BIN);
    cmd.env_clear()
        .env("LC_ALL", "C")
        .env("XDG_RUNTIME_DIR", USER_RUNTIME);
    let result = run_bounded(
        cmd,
        MAX_DUMP_BYTES,
        0,
        deadline.min(Instant::now() + TOOL_TIME),
        "audio_route_probe",
    );
    check_routed_clients(consumer, producer)?;
    let out = result?;
    if out.code != 0 {
        return Err("audio_route_probe");
    }
    routed_snapshot(&out.stdout, consumer_id, producer_id)
}

fn prove_routed_window(
    deadline: Instant,
    now: impl Fn() -> Instant,
    mut pause: impl FnMut(Instant),
    mut probe: impl FnMut(Instant) -> Check<Option<GraphEvidence>>,
    release: impl FnOnce(Instant) -> Check,
    wait_verified: impl FnOnce(Instant) -> Check,
) -> Check {
    let before = loop {
        if now() >= deadline {
            return Err("audio_route_timeout");
        }
        if let Some(graph) = probe(deadline)? {
            break graph;
        }
        pause(deadline);
    };
    if now() >= deadline {
        return Err("audio_route_timeout");
    }
    release(deadline)?;
    wait_verified(deadline)?;
    if now() >= deadline {
        return Err("audio_verify_timeout");
    }
    // Check a fresh snapshot, not a second chance to complete a changed route.
    let after = probe(deadline)?;
    if now() >= deadline {
        return Err("audio_verify_timeout");
    }
    if after != Some(before) {
        return Err("audio_route_lost");
    }
    Ok(())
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
        |raw| (raw == b"connected\n").then_some(()),
        bounded_phase_timeout(cons_connect_cap, ready_deadline),
        &consumer,
        None,
        !negative,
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
        |raw| (raw == b"connected\n").then_some(()),
        bounded_phase_timeout(prod_connect_cap, ready_deadline),
        &consumer,
        Some(&producer),
        !negative,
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
        let consumer_id = wait_worker_marker(
            "c-ready",
            streaming_node_id,
            bounded_phase_timeout(WORKER_VERIFY_TIME, ready_deadline),
            &consumer,
            Some(&producer),
            true,
            "audio_stream_markers",
        )?;
        let producer_id = wait_worker_marker(
            "p-ready",
            streaming_node_id,
            bounded_phase_timeout(WORKER_VERIFY_TIME, ready_deadline),
            &consumer,
            Some(&producer),
            true,
            "audio_stream_markers",
        )?;
        let deadline = Instant::now() + WORKER_VERIFY_TIME;
        let deadline = ready_deadline.map_or(deadline, |ready| ready.min(deadline));
        prove_routed_window(
            deadline,
            Instant::now,
            pause_until,
            |limit| probe_routed_graph(&consumer, &producer, consumer_id, producer_id, limit),
            |limit| {
                check_routed_clients(&consumer, &producer)?;
                if !absent(&c_verified) {
                    return Err("audio_worker_ready");
                }
                if Instant::now() >= limit {
                    return Err("audio_route_timeout");
                }
                // SAFETY: producer is an unreaped child owned by this worker.
                if unsafe { libc::kill(producer.pid() as i32, libc::SIGUSR1) } != 0 {
                    return Err("audio_producer_signal");
                }
                Ok(())
            },
            |limit| wait_worker_verify(&consumer, &producer, limit),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audio::routing::tests::positive_dump;
    use std::cell::Cell;

    fn without_last_link(graph: &str) -> &str {
        graph.split_once(",\n          {\"id\": 63,").unwrap().0
    }

    #[test]
    fn streaming_markers_precede_late_fourth_link_and_release_once() {
        let consumer = streaming_node_id(b"streaming:50\n").unwrap();
        let producer = streaming_node_id(b"streaming:40\n").unwrap();
        let full = positive_dump();
        let partial = format!("{}]", without_last_link(&full));
        let started = Instant::now();
        let clock = Cell::new(started);
        let deadline = started + Duration::from_secs(1);
        let fourth_link = started + Duration::from_millis(400);
        let releases = Cell::new(0);
        let verified = Cell::new(false);
        let probes = Cell::new(0);

        let outcome = prove_routed_window(
            deadline,
            || clock.get(),
            |limit| {
                assert_eq!(limit, deadline);
                clock.set(clock.get() + Duration::from_millis(100));
            },
            |limit| {
                assert_eq!(limit, deadline);
                probes.set(probes.get() + 1);
                if clock.get() < fourth_link {
                    assert_eq!(releases.get(), 0);
                    routed_snapshot(partial.as_bytes(), consumer, producer)
                } else {
                    if releases.get() != 0 {
                        assert!(verified.get());
                    }
                    routed_snapshot(full.as_bytes(), consumer, producer)
                }
            },
            |limit| {
                assert_eq!(limit, deadline);
                assert_eq!(clock.get(), fourth_link);
                releases.set(releases.get() + 1);
                Ok(())
            },
            |limit| {
                assert_eq!(limit, deadline);
                assert_eq!(releases.get(), 1);
                verified.set(true);
                Ok(())
            },
        );
        assert_eq!(outcome, Ok(()));
        assert_eq!(releases.get(), 1);
        assert_eq!(probes.get(), 6); // Five readiness snapshots and one verification snapshot.
    }

    #[test]
    fn missing_wrong_stale_and_late_graphs_never_release() {
        let full = positive_dump();
        let partial = format!("{}]", without_last_link(&full));
        let wrong = full.replace(r#""input-port-id": 52"#, r#""input-port-id": 51"#);
        for (graph, consumer, late, error) in [
            (&partial, 50, false, "audio_route_timeout"),
            (&wrong, 50, false, "audio_route_invalid"),
            (&full, 51, false, "audio_route_invalid"),
            (&full, 50, true, "audio_route_timeout"),
        ] {
            let clock = Cell::new(Instant::now());
            let deadline = clock.get() + Duration::from_secs(1);
            assert_eq!(
                prove_routed_window(
                    deadline,
                    || clock.get(),
                    |limit| clock.set(limit),
                    |limit| {
                        if late {
                            clock.set(limit);
                        }
                        routed_snapshot(graph.as_bytes(), consumer, 40)
                    },
                    |_| panic!("released without a timely valid route"),
                    |_| panic!("started verification without release"),
                ),
                Err(error)
            );
        }
        assert_eq!(streaming_node_id(b"streaming\n"), None);
        assert_eq!(streaming_node_id(b"streaming:4294967295\n"), None);
        assert_eq!(streaming_node_id(b"streaming:050\n"), None);
    }

    #[test]
    fn verified_marker_does_not_accept_lost_or_replaced_links() {
        let full = positive_dump();
        let partial = format!("{}]", without_last_link(&full));
        let replaced = full.replace(r#""id": 63"#, r#""id": 73"#);
        for changed in [&partial, &replaced] {
            let now = Instant::now();
            let verified = Cell::new(false);
            let releases = Cell::new(0);
            assert_eq!(
                prove_routed_window(
                    now + Duration::from_secs(1),
                    || now,
                    |_| panic!("the route must not be retried"),
                    |_| {
                        let raw = if verified.get() { changed } else { &full };
                        routed_snapshot(raw.as_bytes(), 50, 40)
                    },
                    |_| {
                        releases.set(releases.get() + 1);
                        Ok(())
                    },
                    |_| {
                        assert_eq!(releases.get(), 1);
                        verified.set(true);
                        Ok(())
                    },
                ),
                Err("audio_route_lost")
            );
            assert_eq!(releases.get(), 1);
        }
    }
}
