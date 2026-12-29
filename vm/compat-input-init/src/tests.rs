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

fn native_phase(set_ok: bool, set_errno: i32, get_val: i64, get_errno: i32) -> PhaseOutcome {
    PhaseOutcome {
        prctl_set_ok: set_ok,
        prctl_set_errno: set_errno,
        prctl_get_val: get_val,
        prctl_get_errno: get_errno,
        short_read16_ret: -1,
        short_read16_errno: libc::EINVAL,
        event_abi: ObservedEventAbi::Native24,
        write16_ret: -1,
        write16_errno: libc::EINVAL,
        write24_ret: 24,
        ff44_ok: false,
        ff44_errno: libc::EFAULT,
        ff48_ok: true,
        ff48_errno: 0,
        mask4_ok: false,
        mask4_errno: libc::EINVAL,
        mask8_ok: true,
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
fn compat16_packet_decodes_cleanly() {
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
}

#[test]
fn overall_classification_distinguishes_noop_effective_unsupported_and_unexpected() {
    let d0 = native_phase(true, 0, 0, 0);
    let d2 = native_phase(true, 0, 0, 0);

    let noop_en = native_phase(true, 0, 1, 0);
    assert_eq!(
        classify_overall(&d0, &noop_en, &d2),
        OverallVerdict::AcceptedNoop
    );

    let eff_en = PhaseOutcome {
        prctl_set_ok: true,
        prctl_set_errno: 0,
        prctl_get_val: 1,
        prctl_get_errno: 0,
        short_read16_ret: 16,
        short_read16_errno: 0,
        event_abi: ObservedEventAbi::Compat16,
        write16_ret: 16,
        write16_errno: 0,
        write24_ret: 16,
        ff44_ok: true,
        ff44_errno: 0,
        ff48_ok: false,
        ff48_errno: libc::EFAULT,
        mask4_ok: true,
        mask4_errno: 0,
        mask8_ok: true,
    };
    assert_eq!(
        classify_overall(&d0, &eff_en, &d2),
        OverallVerdict::Effective
    );

    let unsup_d0 = native_phase(true, 0, -1, libc::EINVAL);
    let unsup_en = native_phase(false, libc::EINVAL, -1, libc::EINVAL);
    let unsup_d2 = native_phase(false, libc::EINVAL, -1, libc::EINVAL);
    assert_eq!(
        classify_overall(&unsup_d0, &unsup_en, &unsup_d2),
        OverallVerdict::Unsupported
    );

    let bad_restore = native_phase(true, 0, 1, 0);
    assert_eq!(
        classify_overall(&d0, &noop_en, &bad_restore),
        OverallVerdict::Unexpected
    );
}
