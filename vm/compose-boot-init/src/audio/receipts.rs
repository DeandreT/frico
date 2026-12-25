// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Strict key-value client receipt validation and independent `#259` pattern
//! digest verification for opt-in ARM64 user-audio proofs.

use std::collections::BTreeMap;

#[allow(
    dead_code,
    clippy::manual_is_multiple_of,
    clippy::chunks_exact_to_as_chunks,
    clippy::assertions_on_constants
)]
#[path = "../../../../system/audio/src/pattern.rs"]
mod pattern;

use super::session::{PICO4_MIN_QUANTUM, TARGET_FRAMES};
use crate::{Check, is_hex};

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct PositiveReceipts {
    pub(super) format: String,
    pub(super) rate: u32,
    pub(super) channels: u32,
    pub(super) positions: String,
    pub(super) observed_min_quantum: u32,
    pub(super) producer_min_quantum: u32,
    pub(super) start_frame: u32,
    pub(super) priming_frames: usize,
    pub(super) verified_frames: usize,
    pub(super) left_samples: usize,
    pub(super) right_samples: usize,
    pub(super) producer_frames_sent: usize,
    pub(super) left_sha256: String,
    pub(super) right_sha256: String,
}

pub(super) fn parse_kv_receipt(bytes: &[u8]) -> Option<BTreeMap<String, String>> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut map = BTreeMap::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let (key, val) = line.split_once('=')?;
        if key.is_empty() || map.insert(key.to_owned(), val.to_owned()).is_some() {
            return None;
        }
    }
    Some(map)
}

pub(super) fn verify_positive_receipts(
    consumer_raw: &[u8],
    producer_raw: &[u8],
) -> Check<PositiveReceipts> {
    const FAIL: &str = "audio_receipt";
    let c = parse_kv_receipt(consumer_raw).ok_or(FAIL)?;
    let p = parse_kv_receipt(producer_raw).ok_or(FAIL)?;

    if c.get("ipc_role").map(String::as_str) != Some("consumer")
        || c.get("ipc_status").map(String::as_str) != Some("ok")
        || c.get("autoconnect").map(String::as_str) != Some("true")
        || c.get("format").map(String::as_str) != Some("F32LE")
        || c.get("positions").map(String::as_str) != Some("FL,FR")
        || c.get("negotiated_format_ok").map(String::as_str) != Some("true")
        || c.get("streaming_seen").map(String::as_str) != Some("true")
    {
        return Err(FAIL);
    }
    let rate = c
        .get("rate")
        .and_then(|v| v.parse::<u32>().ok())
        .ok_or(FAIL)?;
    let channels = c
        .get("channels")
        .and_then(|v| v.parse::<u32>().ok())
        .ok_or(FAIL)?;
    let observed_min_quantum = c
        .get("observed_min_quantum")
        .and_then(|v| v.parse::<u32>().ok())
        .ok_or(FAIL)?;
    let start_frame = c
        .get("start_frame")
        .and_then(|v| v.parse::<u32>().ok())
        .ok_or(FAIL)?;
    let priming_frames = c
        .get("priming_frames")
        .and_then(|v| v.parse::<usize>().ok())
        .ok_or(FAIL)?;
    let verified_frames = c
        .get("verified_frames")
        .and_then(|v| v.parse::<usize>().ok())
        .ok_or(FAIL)?;
    let left_samples = c
        .get("left_samples")
        .and_then(|v| v.parse::<usize>().ok())
        .ok_or(FAIL)?;
    let right_samples = c
        .get("right_samples")
        .and_then(|v| v.parse::<usize>().ok())
        .ok_or(FAIL)?;
    let left_sha256 = c.get("left_sha256").ok_or(FAIL)?.clone();
    let right_sha256 = c.get("right_sha256").ok_or(FAIL)?.clone();

    // Enforce the exact guaranteed diagnostic frame count (4096) via pattern's
    // validator BEFORE any count-driven digest computation.
    if rate != pattern::FRAME_RATE
        || channels != pattern::CHANNELS
        || observed_min_quantum < PICO4_MIN_QUANTUM
        || pattern::validate_target_frames(verified_frames) != Ok(TARGET_FRAMES)
        || left_samples != TARGET_FRAMES
        || right_samples != TARGET_FRAMES
        || !is_hex(&left_sha256, 64)
        || !is_hex(&right_sha256, 64)
        || left_sha256 == right_sha256
    {
        return Err(FAIL);
    }

    // Independently verify both channel SHA-256 digests using #259's pattern module.
    let (expected_left, expected_right) =
        pattern::expected_window_digests(start_frame, TARGET_FRAMES);
    if left_sha256 != expected_left || right_sha256 != expected_right {
        return Err("audio_digest_mismatch");
    }

    if p.get("ipc_role").map(String::as_str) != Some("producer")
        || p.get("ipc_status").map(String::as_str) != Some("ok")
        || p.get("autoconnect").map(String::as_str) != Some("true")
        || p.get("negotiated_format_ok").map(String::as_str) != Some("true")
        || p.get("streaming_seen").map(String::as_str) != Some("true")
    {
        return Err(FAIL);
    }
    let producer_frames_sent = p
        .get("frames_sent")
        .and_then(|v| v.parse::<usize>().ok())
        .ok_or(FAIL)?;
    let producer_min_quantum = p
        .get("min_quantum")
        .and_then(|v| v.parse::<u32>().ok())
        .ok_or(FAIL)?;
    if producer_frames_sent < TARGET_FRAMES || producer_min_quantum < PICO4_MIN_QUANTUM {
        return Err(FAIL);
    }

    Ok(PositiveReceipts {
        format: "F32LE".to_owned(),
        rate,
        channels,
        positions: "FL,FR".to_owned(),
        observed_min_quantum,
        producer_min_quantum,
        start_frame,
        priming_frames,
        verified_frames,
        left_samples,
        right_samples,
        producer_frames_sent,
        left_sha256,
        right_sha256,
    })
}

pub(super) fn verify_negative_receipts(consumer_raw: &[u8], producer_raw: &[u8]) -> Check {
    const FAIL: &str = "audio_negative_receipt";
    let c = parse_kv_receipt(consumer_raw).ok_or(FAIL)?;
    let p = parse_kv_receipt(producer_raw).ok_or(FAIL)?;
    if c.get("ipc_role").map(String::as_str) != Some("consumer")
        || c.get("ipc_status").map(String::as_str) != Some("error")
        || c.get("ipc_error").map(String::as_str) != Some("format_not_negotiated")
        || c.get("verified_frames").map(String::as_str) != Some("0")
    {
        return Err(FAIL);
    }
    if p.get("ipc_role").map(String::as_str) != Some("producer")
        || p.get("ipc_status").map(String::as_str) != Some("ok")
        || p.get("autoconnect").map(String::as_str) != Some("true")
        || p.get("negotiated_format_ok").map(String::as_str) != Some("false")
        || p.get("streaming_seen").map(String::as_str) != Some("false")
        || p.get("frames_sent").map(String::as_str) != Some("0")
        || p.get("callbacks").map(String::as_str) != Some("0")
    {
        return Err(FAIL);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_positive_pair(start_frame: u32) -> (String, String, String, String) {
        let (left_sha, right_sha) = pattern::expected_window_digests(start_frame, TARGET_FRAMES);
        let consumer = format!(
            "ipc_role=consumer\n\
             ipc_status=ok\n\
             autoconnect=true\n\
             format=F32LE\n\
             rate=48000\n\
             channels=2\n\
             positions=FL,FR\n\
             negotiated_format_ok=true\n\
             streaming_seen=true\n\
             requested_latency_frames=256\n\
             observed_min_quantum=1024\n\
             observed_max_quantum=1024\n\
             callbacks=6\n\
             frames_seen=6144\n\
             start_frame={start_frame}\n\
             priming_frames=1024\n\
             verified_frames=4096\n\
             left_samples=4096\n\
             right_samples=4096\n\
             left_sha256={left_sha}\n\
             right_sha256={right_sha}\n"
        );
        let producer = "\
            ipc_role=producer\n\
            ipc_status=ok\n\
            autoconnect=true\n\
            negotiated_format_ok=true\n\
            streaming_seen=true\n\
            frames_sent=8192\n\
            callbacks=8\n\
            requested_latency_frames=256\n\
            min_quantum=1024\n\
            max_quantum=1024\n"
            .to_owned();
        (consumer, producer, left_sha, right_sha)
    }

    #[test]
    fn receipts_independently_recompute_pattern_digests_and_reject_tampering() {
        let (consumer, producer, left_sha, right_sha) = sample_positive_pair(2048);

        let verified = verify_positive_receipts(consumer.as_bytes(), producer.as_bytes()).unwrap();
        assert_eq!(verified.start_frame, 2048);
        assert_eq!(verified.verified_frames, TARGET_FRAMES);
        assert_eq!(verified.left_sha256, left_sha);
        assert_eq!(verified.right_sha256, right_sha);

        // Tampered digest rejected.
        let bad_digest = consumer.replace(&left_sha, &"0".repeat(64));
        assert_eq!(
            verify_positive_receipts(bad_digest.as_bytes(), producer.as_bytes()),
            Err("audio_digest_mismatch")
        );

        // Low quantum rejected.
        let low_q = consumer.replace("observed_min_quantum=1024", "observed_min_quantum=256");
        assert_eq!(
            verify_positive_receipts(low_q.as_bytes(), producer.as_bytes()),
            Err("audio_receipt")
        );

        // Negative receipt validation.
        let neg_consumer = "\
            ipc_role=consumer\n\
            ipc_status=error\n\
            ipc_error=format_not_negotiated\n\
            verified_frames=0\n";
        let neg_producer = "\
            ipc_role=producer\n\
            ipc_status=ok\n\
            autoconnect=true\n\
            negotiated_format_ok=false\n\
            streaming_seen=false\n\
            frames_sent=0\n\
            callbacks=0\n\
            requested_latency_frames=256\n\
            min_quantum=0\n\
            max_quantum=0\n";
        assert_eq!(
            verify_negative_receipts(neg_consumer.as_bytes(), neg_producer.as_bytes()),
            Ok(())
        );
        let leaked_neg = neg_producer.replace("frames_sent=0", "frames_sent=1024");
        assert_eq!(
            verify_negative_receipts(neg_consumer.as_bytes(), leaked_neg.as_bytes()),
            Err("audio_negative_receipt")
        );
    }

    #[test]
    fn receipts_reject_undersized_oversized_and_inconsistent_frame_counts() {
        let (consumer, producer, _, _) = sample_positive_pair(0);

        // Undersized, above-exact, max-range, and huge counts must all fail before hashing.
        for bad_count in ["4095", "4097", "65536", "65537", "999999999"] {
            let mut mutated = consumer.replace(
                "verified_frames=4096",
                &format!("verified_frames={bad_count}"),
            );
            mutated = mutated.replace("left_samples=4096", &format!("left_samples={bad_count}"));
            mutated = mutated.replace("right_samples=4096", &format!("right_samples={bad_count}"));
            assert_eq!(
                verify_positive_receipts(mutated.as_bytes(), producer.as_bytes()),
                Err("audio_receipt"),
                "expected rejection for verified_frames={bad_count}"
            );
        }

        // Inconsistent per-channel or producer frame counts rejected.
        for mutated in [
            consumer.replace("left_samples=4096", "left_samples=4095"),
            consumer.replace("right_samples=4096", "right_samples=4097"),
        ] {
            assert_eq!(
                verify_positive_receipts(mutated.as_bytes(), producer.as_bytes()),
                Err("audio_receipt")
            );
        }
        let short_prod = producer.replace("frames_sent=8192", "frames_sent=4095");
        assert_eq!(
            verify_positive_receipts(consumer.as_bytes(), short_prod.as_bytes()),
            Err("audio_receipt")
        );
    }
}
