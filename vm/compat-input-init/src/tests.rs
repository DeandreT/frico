// SPDX-License-Identifier: MIT
use crate::abi::*;

fn sample_expected() -> [EventTriple; 3] {
    [
        EventTriple {
            ev_type: EV_KEY,
            code: BTN_SOUTH,
            value: 1,
        },
        EventTriple {
            ev_type: EV_ABS,
            code: ABS_X,
            value: 1234,
        },
        EventTriple {
            ev_type: EV_SYN,
            code: SYN_REPORT,
            value: 0,
        },
    ]
}

fn valid_uinput_ff(id: i32) -> PhaseFfStats {
    PhaseFfStats {
        uploads: 1,
        upload_fields_ok: true,
        uploaded_id: id,
        erases: 1,
        erased_id: id,
        play_starts: 1,
        play_stops: 1,
        play_other: 0,
    }
}

fn native_phase(
    set_skipped: bool,
    set_ok: bool,
    set_errno: i32,
    get_val: i64,
    get_errno: i32,
    prod_get: i64,
    prod_errno: i32,
    ff44_errno: i32,
) -> PhaseOutcome {
    PhaseOutcome {
        prctl_set_skipped: set_skipped,
        prctl_set_ok: set_ok,
        prctl_set_errno: set_errno,
        prctl_get_val: get_val,
        prctl_get_errno: get_errno,
        producer_prctl_get: prod_get,
        producer_prctl_errno: prod_errno,
        expected_count: 3,
        short_read16_ret: -1,
        short_read16_errno: libc::EINVAL,
        bulk_read_bytes: 72,
        raw_bytes: 72,
        event_abi: ObservedEventAbi::Native24,
        write16_ret: -1,
        write16_errno: libc::EINVAL,
        write24_ret: 24,
        write24_errno: 0,
        ff44_ok: false,
        ff44_errno,
        ff44_id: -1,
        ff48_ok: true,
        ff48_errno: 0,
        ff48_id: 0,
        ff_rm_ok: true,
        ff_rm_errno: 0,
        uinput_ff: valid_uinput_ff(0),
        mask4_ok: false,
        mask4_errno: libc::EINVAL,
        mask8_ok: true,
        mask8_errno: 0,
    }
}

fn compat_phase(ff48_errno: i32) -> PhaseOutcome {
    PhaseOutcome {
        prctl_set_skipped: false,
        prctl_set_ok: true,
        prctl_set_errno: 0,
        prctl_get_val: 1,
        prctl_get_errno: 0,
        producer_prctl_get: 0,
        producer_prctl_errno: 0,
        expected_count: 3,
        short_read16_ret: 16,
        short_read16_errno: 0,
        bulk_read_bytes: 32,
        raw_bytes: 48,
        event_abi: ObservedEventAbi::Compat16,
        write16_ret: 16,
        write16_errno: 0,
        write24_ret: 16,
        write24_errno: 0,
        ff44_ok: true,
        ff44_errno: 0,
        ff44_id: 0,
        ff48_ok: false,
        ff48_errno,
        ff48_id: -1,
        ff_rm_ok: true,
        ff_rm_errno: 0,
        uinput_ff: valid_uinput_ff(0),
        mask4_ok: true,
        mask4_errno: 0,
        mask8_ok: true,
        mask8_errno: 0,
    }
}

#[test]
fn native24_packet_decodes_cleanly_and_misaligns_under_16byte_stride() {
    let expected = sample_expected();
    let mut raw = Vec::new();
    for (i, t) in expected.iter().enumerate() {
        let ev = InputEvent64 {
            sec: 12,
            usec: 345_678 + i as i64,
            ev_type: t.ev_type,
            code: t.code,
            value: t.value,
        };
        raw.extend_from_slice(&ev.to_le_bytes());
    }
    assert_eq!(raw.len(), 72);
    let (abi, as24, rem24, as16, rem16) = classify_event_packet(&raw, &expected);
    assert_eq!(abi, ObservedEventAbi::Native24);
    assert_eq!(rem24, 0);
    assert_eq!(as24, expected);
    assert_eq!(as16.len(), 4);
    assert_eq!(rem16, 8);
    assert_ne!(as16[..3], expected);
}

#[test]
fn compat16_packet_decodes_cleanly_and_empty_expected_is_mismatch() {
    let expected = sample_expected();
    let mut raw = Vec::new();
    for (i, t) in expected.iter().enumerate() {
        let ev = InputEvent32 {
            sec: 12,
            usec: 345_678 + i as u32,
            ev_type: t.ev_type,
            code: t.code,
            value: t.value,
        };
        raw.extend_from_slice(&ev.to_le_bytes());
    }
    assert_eq!(raw.len(), 48);
    let (abi, _as24, _rem24, as16, rem16) = classify_event_packet(&raw, &expected);
    assert_eq!(abi, ObservedEventAbi::Compat16);
    assert_eq!(rem16, 0);
    assert_eq!(as16, expected);

    let (empty_abi, ..) = classify_event_packet(&[], &[]);
    assert_eq!(empty_abi, ObservedEventAbi::Mismatch);
}

#[test]
fn ff_rumble_field_validation_checks_type_id_and_parameters() {
    let mut good = FfEffect64::rumble(FF_TEST_STRONG, FF_TEST_WEAK, FF_TEST_LENGTH_MS);
    assert!(!ff_effect64_matches_rumble(
        &good,
        FF_TEST_STRONG,
        FF_TEST_WEAK,
        FF_TEST_LENGTH_MS
    ));
    good.id = 0;
    assert!(ff_effect64_matches_rumble(
        &good,
        FF_TEST_STRONG,
        FF_TEST_WEAK,
        FF_TEST_LENGTH_MS
    ));

    let mut bad_strong = good;
    bad_strong.strong_magnitude = 0x1000;
    assert!(!ff_effect64_matches_rumble(
        &bad_strong,
        FF_TEST_STRONG,
        FF_TEST_WEAK,
        FF_TEST_LENGTH_MS
    ));

    let mut bad_len = good;
    bad_len.replay_length = 50;
    assert!(!ff_effect64_matches_rumble(
        &bad_len,
        FF_TEST_STRONG,
        FF_TEST_WEAK,
        FF_TEST_LENGTH_MS
    ));
}

#[test]
fn eviocsff_accepts_efault_and_einval_in_both_layouts_and_rejects_others() {
    for mismatch_errno in [libc::EFAULT, libc::EINVAL] {
        let d0 = native_phase(true, true, 0, 0, 0, 0, 0, mismatch_errno);
        let d2 = native_phase(false, true, 0, 0, 0, 0, 0, mismatch_errno);
        let noop_en = native_phase(false, true, 0, 1, 0, 0, 0, mismatch_errno);
        assert_eq!(
            classify_overall(0, 0, &d0, &noop_en, &d2),
            OverallVerdict::AcceptedNoop
        );

        let eff_en = compat_phase(mismatch_errno);
        assert_eq!(
            classify_overall(0, 0, &d0, &eff_en, &d2),
            OverallVerdict::Effective
        );

        let unsup_d0 = native_phase(
            true,
            true,
            0,
            -1,
            libc::EINVAL,
            -1,
            libc::EINVAL,
            mismatch_errno,
        );
        let unsup_en = native_phase(
            false,
            false,
            libc::EINVAL,
            -1,
            libc::EINVAL,
            -1,
            libc::EINVAL,
            mismatch_errno,
        );
        let unsup_d2 = native_phase(
            false,
            false,
            libc::EINVAL,
            -1,
            libc::EINVAL,
            -1,
            libc::EINVAL,
            mismatch_errno,
        );
        assert_eq!(
            classify_overall(-1, libc::EINVAL, &unsup_d0, &unsup_en, &unsup_d2),
            OverallVerdict::Unsupported
        );
    }

    // Unrelated errno on wrong-size EVIOCSFF must not classify as native24 or compat16.
    let d0 = native_phase(true, true, 0, 0, 0, 0, 0, libc::EFAULT);
    let d2 = native_phase(false, true, 0, 0, 0, 0, 0, libc::EFAULT);
    let bad_noop = native_phase(false, true, 0, 1, 0, 0, 0, libc::EIO);
    assert_eq!(
        classify_overall(0, 0, &d0, &bad_noop, &d2),
        OverallVerdict::Unexpected
    );
    let bad_eff = compat_phase(libc::ENOSPC);
    assert_eq!(
        classify_overall(0, 0, &d0, &bad_eff, &d2),
        OverallVerdict::Unexpected
    );
}

#[test]
fn partial_mask_and_event_length_mismatches_classify_as_unexpected() {
    let d0 = native_phase(true, true, 0, 0, 0, 0, 0, libc::EINVAL);
    let d2 = native_phase(false, true, 0, 0, 0, 0, 0, libc::EINVAL);

    // P1: compat16 without 4-byte EVIOCSMASK support is partial translation, not effective.
    let mut partial_mask = compat_phase(libc::EINVAL);
    partial_mask.mask4_ok = false;
    partial_mask.mask4_errno = libc::EINVAL;
    assert_eq!(
        classify_overall(0, 0, &d0, &partial_mask, &d2),
        OverallVerdict::Unexpected
    );

    let mut broken_mask8 = compat_phase(libc::EINVAL);
    broken_mask8.mask8_ok = false;
    broken_mask8.mask8_errno = libc::EINVAL;
    assert_eq!(
        classify_overall(0, 0, &d0, &broken_mask8, &d2),
        OverallVerdict::Unexpected
    );

    // Empty expected count or packet byte mismatch must fail classification.
    let mut zero_events = compat_phase(libc::EINVAL);
    zero_events.expected_count = 0;
    zero_events.raw_bytes = 0;
    zero_events.bulk_read_bytes = 0;
    assert_eq!(
        classify_overall(0, 0, &d0, &zero_events, &d2),
        OverallVerdict::Unexpected
    );

    let mut bad_bulk = compat_phase(libc::EINVAL);
    bad_bulk.bulk_read_bytes = 48;
    assert_eq!(
        classify_overall(0, 0, &d0, &bad_bulk, &d2),
        OverallVerdict::Unexpected
    );
}

#[test]
fn ff_evidence_unsupported_consistency_and_producer_isolation_are_enforced() {
    let d0 = native_phase(true, true, 0, 0, 0, 0, 0, libc::EFAULT);
    let d2 = native_phase(false, true, 0, 0, 0, 0, 0, libc::EFAULT);

    // Missing FF field match, wrong ID, missing erase, or missing playback start/stop.
    let mut bad_fields = compat_phase(libc::EINVAL);
    bad_fields.uinput_ff.upload_fields_ok = false;
    assert_eq!(
        classify_overall(0, 0, &d0, &bad_fields, &d2),
        OverallVerdict::Unexpected
    );

    let mut bad_id = compat_phase(libc::EINVAL);
    bad_id.uinput_ff.erased_id = 1;
    assert_eq!(
        classify_overall(0, 0, &d0, &bad_id, &d2),
        OverallVerdict::Unexpected
    );

    let mut bad_play = compat_phase(libc::EINVAL);
    bad_play.uinput_ff.play_starts = 0;
    assert_eq!(
        classify_overall(0, 0, &d0, &bad_play, &d2),
        OverallVerdict::Unexpected
    );

    let mut bad_rm = compat_phase(libc::EINVAL);
    bad_rm.ff_rm_ok = false;
    bad_rm.ff_rm_errno = libc::EINVAL;
    assert_eq!(
        classify_overall(0, 0, &d0, &bad_rm, &d2),
        OverallVerdict::Unexpected
    );

    // Producer drifting to compat_input=1 during enabled or startup must be unexpected.
    let mut drifted = compat_phase(libc::EINVAL);
    drifted.producer_prctl_get = 1;
    assert_eq!(
        classify_overall(0, 0, &d0, &drifted, &d2),
        OverallVerdict::Unexpected
    );
    assert_eq!(
        classify_overall(1, 0, &d0, &compat_phase(libc::EINVAL), &d2),
        OverallVerdict::Unexpected
    );

    // Inconsistent unsupported prctl across phases or producer must be unexpected.
    let unsup_d0 = native_phase(
        true,
        true,
        0,
        -1,
        libc::EINVAL,
        -1,
        libc::EINVAL,
        libc::EFAULT,
    );
    let unsup_en = native_phase(
        false,
        false,
        libc::EINVAL,
        -1,
        libc::EINVAL,
        -1,
        libc::EINVAL,
        libc::EFAULT,
    );
    let unsup_d2_ok_set = native_phase(
        false,
        true,
        0,
        -1,
        libc::EINVAL,
        -1,
        libc::EINVAL,
        libc::EFAULT,
    );
    assert_eq!(
        classify_overall(-1, libc::EINVAL, &unsup_d0, &unsup_en, &unsup_d2_ok_set),
        OverallVerdict::Unexpected
    );
    let unsup_d2 = native_phase(
        false,
        false,
        libc::EINVAL,
        -1,
        libc::EINVAL,
        -1,
        libc::EINVAL,
        libc::EFAULT,
    );
    assert_eq!(
        classify_overall(0, 0, &unsup_d0, &unsup_en, &unsup_d2),
        OverallVerdict::Unexpected
    );
}
