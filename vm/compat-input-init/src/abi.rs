// SPDX-License-Identifier: MIT
//! Linux input/uinput/prctl ABI constants, layouts, and pure decoders.

use core::mem::{offset_of, size_of};

pub const PR_GET_COMPAT_INPUT: u32 = 0x6349_4e50;
pub const PR_SET_COMPAT_INPUT: u32 = 0x4349_4e50;
pub const PR_SET_COMPAT_INPUT_DISABLE: u64 = 0;
pub const PR_SET_COMPAT_INPUT_ENABLE: u64 = 1;

pub const EV_SYN: u16 = 0x00;
pub const EV_KEY: u16 = 0x01;
pub const EV_REL: u16 = 0x02;
pub const EV_ABS: u16 = 0x03;
pub const EV_FF: u16 = 0x15;
pub const EV_UINPUT: u16 = 0x0101;

pub const SYN_REPORT: u16 = 0x00;
pub const BTN_SOUTH: u16 = 0x130;
pub const BTN_EAST: u16 = 0x131;
pub const ABS_X: u16 = 0x00;
pub const FF_RUMBLE: u16 = 0x50;
pub const FF_TEST_STRONG: u16 = 0x4000;
pub const FF_TEST_WEAK: u16 = 0x2000;
pub const FF_TEST_LENGTH_MS: u16 = 100;
pub const BUS_VIRTUAL: u16 = 0x06;

pub const UI_FF_UPLOAD: u16 = 1;
pub const UI_FF_ERASE: u16 = 2;

pub const IOC_NONE: u32 = 0;
pub const IOC_WRITE: u32 = 1;
pub const IOC_READ: u32 = 2;

pub const fn ioc(dir: u32, ty: u8, nr: u8, size: usize) -> u32 {
    (dir << 30) | ((size as u32) << 16) | ((ty as u32) << 8) | (nr as u32)
}

pub const UI_DEV_CREATE: u32 = ioc(IOC_NONE, b'U', 1, 0);
pub const UI_DEV_DESTROY: u32 = ioc(IOC_NONE, b'U', 2, 0);
pub const UI_DEV_SETUP: u32 = ioc(IOC_WRITE, b'U', 3, size_of::<UinputSetup>());
pub const UI_ABS_SETUP: u32 = ioc(IOC_WRITE, b'U', 4, size_of::<UinputAbsSetup>());
pub const UI_SET_EVBIT: u32 = ioc(IOC_WRITE, b'U', 100, size_of::<i32>());
pub const UI_SET_KEYBIT: u32 = ioc(IOC_WRITE, b'U', 101, size_of::<i32>());
pub const UI_SET_ABSBIT: u32 = ioc(IOC_WRITE, b'U', 103, size_of::<i32>());
pub const UI_SET_FFBIT: u32 = ioc(IOC_WRITE, b'U', 107, size_of::<i32>());
pub const UI_BEGIN_FF_UPLOAD: u32 =
    ioc(IOC_READ | IOC_WRITE, b'U', 200, size_of::<UinputFfUpload>());
pub const UI_END_FF_UPLOAD: u32 = ioc(IOC_WRITE, b'U', 201, size_of::<UinputFfUpload>());
pub const UI_BEGIN_FF_ERASE: u32 = ioc(IOC_READ | IOC_WRITE, b'U', 202, size_of::<UinputFfErase>());
pub const UI_END_FF_ERASE: u32 = ioc(IOC_WRITE, b'U', 203, size_of::<UinputFfErase>());

pub const fn ui_get_sysname(len: usize) -> u32 {
    ioc(IOC_READ, b'U', 44, len)
}

pub const EVIOCGID: u32 = ioc(IOC_READ, b'E', 0x02, size_of::<InputId>());
pub const EVIOCSFF_32: u32 = ioc(IOC_WRITE, b'E', 0x80, size_of::<FfEffect32>());
pub const EVIOCSFF_64: u32 = ioc(IOC_WRITE, b'E', 0x80, size_of::<FfEffect64>());
pub const EVIOCRMFF: u32 = ioc(IOC_WRITE, b'E', 0x81, size_of::<i32>());
pub const EVIOCSMASK: u32 = ioc(IOC_WRITE, b'E', 0x93, size_of::<InputMask>());
pub const EVIOCSCLOCKID: u32 = ioc(IOC_WRITE, b'E', 0xa0, size_of::<i32>());

pub const fn eviocgname(len: usize) -> u32 {
    ioc(IOC_READ, b'E', 0x06, len)
}

pub const fn eviocgbit(ev: u8, len: usize) -> u32 {
    ioc(IOC_READ, b'E', 0x20 + ev, len)
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct InputEvent64 {
    pub sec: i64,
    pub usec: i64,
    pub ev_type: u16,
    pub code: u16,
    pub value: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct InputEvent32 {
    pub sec: u32,
    pub usec: u32,
    pub ev_type: u16,
    pub code: u16,
    pub value: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct InputId {
    pub bustype: u16,
    pub vendor: u16,
    pub product: u16,
    pub version: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct InputAbsinfo {
    pub value: i32,
    pub minimum: i32,
    pub maximum: i32,
    pub fuzz: i32,
    pub flat: i32,
    pub resolution: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct InputMask {
    pub ev_type: u32,
    pub codes_size: u32,
    pub codes_ptr: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UinputSetup {
    pub id: InputId,
    pub name: [u8; 80],
    pub ff_effects_max: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct UinputAbsSetup {
    pub code: u16,
    pub _pad: u16,
    pub absinfo: InputAbsinfo,
}

/// 64-bit Linux `struct ff_effect` layout with `FF_RUMBLE` payload at offset 16.
#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FfEffect64 {
    pub ev_type: u16,
    pub id: i16,
    pub direction: u16,
    pub trigger_button: u16,
    pub trigger_interval: u16,
    pub replay_length: u16,
    pub replay_delay: u16,
    pub _pad: u16,
    pub strong_magnitude: u16,
    pub weak_magnitude: u16,
    pub _tail: [u8; 28],
}

/// 32-bit i386 `struct ff_effect` / kernel `struct ff_effect_compat` layout.
#[repr(C, align(4))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FfEffect32 {
    pub ev_type: u16,
    pub id: i16,
    pub direction: u16,
    pub trigger_button: u16,
    pub trigger_interval: u16,
    pub replay_length: u16,
    pub replay_delay: u16,
    pub _pad: u16,
    pub strong_magnitude: u16,
    pub weak_magnitude: u16,
    pub _tail: [u8; 24],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UinputFfUpload {
    pub request_id: u32,
    pub retval: i32,
    pub effect: FfEffect64,
    pub old: FfEffect64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct UinputFfErase {
    pub request_id: u32,
    pub retval: i32,
    pub effect_id: u32,
}

const _: () = {
    assert!(size_of::<InputEvent64>() == 24);
    assert!(offset_of!(InputEvent64, ev_type) == 16);
    assert!(offset_of!(InputEvent64, code) == 18);
    assert!(offset_of!(InputEvent64, value) == 20);

    assert!(size_of::<InputEvent32>() == 16);
    assert!(offset_of!(InputEvent32, ev_type) == 8);
    assert!(offset_of!(InputEvent32, code) == 10);
    assert!(offset_of!(InputEvent32, value) == 12);

    assert!(size_of::<InputId>() == 8);
    assert!(size_of::<InputAbsinfo>() == 24);
    assert!(size_of::<InputMask>() == 16);
    assert!(size_of::<UinputSetup>() == 92);
    assert!(size_of::<UinputAbsSetup>() == 28);

    assert!(size_of::<FfEffect64>() == 48);
    assert!(offset_of!(FfEffect64, id) == 2);
    assert!(offset_of!(FfEffect64, strong_magnitude) == 16);
    assert!(offset_of!(FfEffect64, weak_magnitude) == 18);

    assert!(size_of::<FfEffect32>() == 44);
    assert!(offset_of!(FfEffect32, id) == 2);
    assert!(offset_of!(FfEffect32, strong_magnitude) == 16);
    assert!(offset_of!(FfEffect32, weak_magnitude) == 18);

    assert!(size_of::<UinputFfUpload>() == 104);
    assert!(offset_of!(UinputFfUpload, effect) == 8);
    assert!(offset_of!(UinputFfUpload, old) == 56);
    assert!(size_of::<UinputFfErase>() == 12);

    assert!(UI_BEGIN_FF_UPLOAD == 0xc068_55c8);
    assert!(UI_END_FF_UPLOAD == 0x4068_55c9);
    assert!(UI_BEGIN_FF_ERASE == 0xc00c_55ca);
    assert!(UI_END_FF_ERASE == 0x400c_55cb);
    assert!(EVIOCSFF_32 == 0x402c_4580);
    assert!(EVIOCSFF_64 == 0x4030_4580);
    assert!(EVIOCSMASK == 0x4010_4593);
};

impl FfEffect64 {
    pub const fn rumble(strong: u16, weak: u16, length_ms: u16) -> Self {
        Self {
            ev_type: FF_RUMBLE,
            id: -1,
            direction: 0,
            trigger_button: 0,
            trigger_interval: 0,
            replay_length: length_ms,
            replay_delay: 0,
            _pad: 0,
            strong_magnitude: strong,
            weak_magnitude: weak,
            _tail: [0; 28],
        }
    }
}

impl FfEffect32 {
    pub const fn rumble(strong: u16, weak: u16, length_ms: u16) -> Self {
        Self {
            ev_type: FF_RUMBLE,
            id: -1,
            direction: 0,
            trigger_button: 0,
            trigger_interval: 0,
            replay_length: length_ms,
            replay_delay: 0,
            _pad: 0,
            strong_magnitude: strong,
            weak_magnitude: weak,
            _tail: [0; 24],
        }
    }
}

impl Default for FfEffect64 {
    fn default() -> Self {
        Self::rumble(0, 0, 0)
    }
}

pub const fn ff_effect64_matches_rumble(
    effect: &FfEffect64,
    strong: u16,
    weak: u16,
    length_ms: u16,
) -> bool {
    effect.ev_type == FF_RUMBLE
        && effect.id >= 0
        && effect.direction == 0
        && effect.trigger_button == 0
        && effect.trigger_interval == 0
        && effect.replay_length == length_ms
        && effect.replay_delay == 0
        && effect.strong_magnitude == strong
        && effect.weak_magnitude == weak
}

impl InputEvent64 {
    pub const fn new(ev_type: u16, code: u16, value: i32) -> Self {
        Self {
            sec: 0,
            usec: 0,
            ev_type,
            code,
            value,
        }
    }

    pub fn to_le_bytes(self) -> [u8; 24] {
        let mut out = [0u8; 24];
        out[0..8].copy_from_slice(&self.sec.to_le_bytes());
        out[8..16].copy_from_slice(&self.usec.to_le_bytes());
        out[16..18].copy_from_slice(&self.ev_type.to_le_bytes());
        out[18..20].copy_from_slice(&self.code.to_le_bytes());
        out[20..24].copy_from_slice(&self.value.to_le_bytes());
        out
    }

    pub fn from_le_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() != 24 {
            return None;
        }
        Some(Self {
            sec: i64::from_le_bytes(buf[0..8].try_into().ok()?),
            usec: i64::from_le_bytes(buf[8..16].try_into().ok()?),
            ev_type: u16::from_le_bytes(buf[16..18].try_into().ok()?),
            code: u16::from_le_bytes(buf[18..20].try_into().ok()?),
            value: i32::from_le_bytes(buf[20..24].try_into().ok()?),
        })
    }
}

impl InputEvent32 {
    pub const fn new(ev_type: u16, code: u16, value: i32) -> Self {
        Self {
            sec: 0,
            usec: 0,
            ev_type,
            code,
            value,
        }
    }

    pub fn to_le_bytes(self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&self.sec.to_le_bytes());
        out[4..8].copy_from_slice(&self.usec.to_le_bytes());
        out[8..10].copy_from_slice(&self.ev_type.to_le_bytes());
        out[10..12].copy_from_slice(&self.code.to_le_bytes());
        out[12..16].copy_from_slice(&self.value.to_le_bytes());
        out
    }

    pub fn from_le_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() != 16 {
            return None;
        }
        Some(Self {
            sec: u32::from_le_bytes(buf[0..4].try_into().ok()?),
            usec: u32::from_le_bytes(buf[4..8].try_into().ok()?),
            ev_type: u16::from_le_bytes(buf[8..10].try_into().ok()?),
            code: u16::from_le_bytes(buf[10..12].try_into().ok()?),
            value: i32::from_le_bytes(buf[12..16].try_into().ok()?),
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EventTriple {
    pub ev_type: u16,
    pub code: u16,
    pub value: i32,
}

pub fn decode_24(bytes: &[u8]) -> (Vec<EventTriple>, usize) {
    let mut out = Vec::with_capacity(bytes.len() / 24);
    for chunk in bytes.chunks_exact(24) {
        if let Some(ev) = InputEvent64::from_le_bytes(chunk) {
            out.push(EventTriple {
                ev_type: ev.ev_type,
                code: ev.code,
                value: ev.value,
            });
        }
    }
    (out, bytes.len() % 24)
}

pub fn decode_16(bytes: &[u8]) -> (Vec<EventTriple>, usize) {
    let mut out = Vec::with_capacity(bytes.len() / 16);
    for chunk in bytes.chunks_exact(16) {
        if let Some(ev) = InputEvent32::from_le_bytes(chunk) {
            out.push(EventTriple {
                ev_type: ev.ev_type,
                code: ev.code,
                value: ev.value,
            });
        }
    }
    (out, bytes.len() % 16)
}

pub fn format_triples(triples: &[EventTriple]) -> String {
    if triples.is_empty() {
        return "none".to_string();
    }
    triples
        .iter()
        .map(|t| format!("{}:{}:{}", t.ev_type, t.code, t.value))
        .collect::<Vec<_>>()
        .join(",")
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObservedEventAbi {
    Native24,
    Compat16,
    Mismatch,
}

impl ObservedEventAbi {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Native24 => "native24",
            Self::Compat16 => "compat16",
            Self::Mismatch => "mismatch",
        }
    }
}

pub fn classify_event_packet(
    raw: &[u8],
    expected: &[EventTriple],
) -> (
    ObservedEventAbi,
    Vec<EventTriple>,
    usize,
    Vec<EventTriple>,
    usize,
) {
    let (as24, rem24) = decode_24(raw);
    let (as16, rem16) = decode_16(raw);
    let match24 =
        !expected.is_empty() && rem24 == 0 && raw.len() == expected.len() * 24 && as24 == expected;
    let match16 =
        !expected.is_empty() && rem16 == 0 && raw.len() == expected.len() * 16 && as16 == expected;
    let abi = match (match24, match16) {
        (true, false) => ObservedEventAbi::Native24,
        (false, true) => ObservedEventAbi::Compat16,
        _ => ObservedEventAbi::Mismatch,
    };
    (abi, as24, rem24, as16, rem16)
}

pub fn errno_name(errno: i32) -> &'static str {
    match errno {
        0 => "NONE",
        libc::EPERM => "EPERM",
        libc::ENOENT => "ENOENT",
        libc::EIO => "EIO",
        libc::EAGAIN => "EAGAIN",
        libc::ENOMEM => "ENOMEM",
        libc::EACCES => "EACCES",
        libc::EFAULT => "EFAULT",
        libc::EBUSY => "EBUSY",
        libc::ENODEV => "ENODEV",
        libc::EINVAL => "EINVAL",
        libc::ENOTTY => "ENOTTY",
        libc::ENOSPC => "ENOSPC",
        libc::ENOSYS => "ENOSYS",
        libc::EOPNOTSUPP => "EOPNOTSUPP",
        libc::ETIMEDOUT => "ETIMEDOUT",
        _ => "OTHER",
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OverallVerdict {
    AcceptedNoop,
    Effective,
    Unsupported,
    Unexpected,
}

impl OverallVerdict {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AcceptedNoop => "accepted_noop",
            Self::Effective => "effective",
            Self::Unsupported => "unsupported",
            Self::Unexpected => "unexpected",
        }
    }
}

/// Both pre-009e03ec8842 (`EFAULT`) and mainline (`EINVAL`) reject a wrong-size `EVIOCSFF`.
pub const fn is_ff_size_mismatch_errno(errno: i32) -> bool {
    errno == libc::EFAULT || errno == libc::EINVAL
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PhaseFfStats {
    pub uploads: u32,
    pub upload_fields_ok: bool,
    pub uploaded_id: i32,
    pub erases: u32,
    pub erased_id: i32,
    pub play_starts: u32,
    pub play_stops: u32,
    pub play_other: u32,
}

impl Default for PhaseFfStats {
    fn default() -> Self {
        Self {
            uploads: 0,
            upload_fields_ok: false,
            uploaded_id: -1,
            erases: 0,
            erased_id: -1,
            play_starts: 0,
            play_stops: 0,
            play_other: 0,
        }
    }
}

pub const fn uinput_ff_phase_ok(ff: &PhaseFfStats, expected_id: i16) -> bool {
    let expected = expected_id as i32;
    expected >= 0
        && ff.uploads == 1
        && ff.upload_fields_ok
        && ff.uploaded_id == expected
        && ff.erases == 1
        && ff.erased_id == expected
        && ff.play_starts == 1
        && ff.play_stops == 1
        && ff.play_other == 0
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PhaseOutcome {
    pub prctl_set_skipped: bool,
    pub prctl_set_ok: bool,
    pub prctl_set_errno: i32,
    pub prctl_get_val: i64,
    pub prctl_get_errno: i32,
    pub producer_prctl_get: i64,
    pub producer_prctl_errno: i32,
    pub expected_count: usize,
    pub short_read16_ret: isize,
    pub short_read16_errno: i32,
    pub bulk_read_bytes: usize,
    pub raw_bytes: usize,
    pub event_abi: ObservedEventAbi,
    pub write16_ret: isize,
    pub write16_errno: i32,
    pub write24_ret: isize,
    pub write24_errno: i32,
    pub ff44_ok: bool,
    pub ff44_errno: i32,
    pub ff44_id: i16,
    pub ff48_ok: bool,
    pub ff48_errno: i32,
    pub ff48_id: i16,
    pub ff_rm_ok: bool,
    pub ff_rm_errno: i32,
    pub uinput_ff: PhaseFfStats,
    pub mask4_ok: bool,
    pub mask4_errno: i32,
    pub mask8_ok: bool,
    pub mask8_errno: i32,
}

pub fn is_native24_phase(p: &PhaseOutcome) -> bool {
    p.expected_count > 0
        && p.short_read16_ret == -1
        && p.short_read16_errno == libc::EINVAL
        && p.raw_bytes == p.expected_count * 24
        && p.bulk_read_bytes == p.raw_bytes
        && p.event_abi == ObservedEventAbi::Native24
        && p.write16_ret == -1
        && p.write16_errno == libc::EINVAL
        && p.write24_ret == 24
        && p.write24_errno == 0
        && !p.ff44_ok
        && is_ff_size_mismatch_errno(p.ff44_errno)
        && p.ff44_id == -1
        && p.ff48_ok
        && p.ff48_errno == 0
        && p.ff48_id >= 0
        && p.ff_rm_ok
        && p.ff_rm_errno == 0
        && uinput_ff_phase_ok(&p.uinput_ff, p.ff48_id)
        && !p.mask4_ok
        && p.mask4_errno == libc::EINVAL
        && p.mask8_ok
        && p.mask8_errno == 0
}

pub fn is_compat16_phase(p: &PhaseOutcome) -> bool {
    p.expected_count > 0
        && p.short_read16_ret == 16
        && p.short_read16_errno == 0
        && p.raw_bytes == p.expected_count * 16
        && p.bulk_read_bytes == p.raw_bytes - 16
        && p.event_abi == ObservedEventAbi::Compat16
        && p.write16_ret == 16
        && p.write16_errno == 0
        && p.write24_ret == 16
        && p.write24_errno == 0
        && p.ff44_ok
        && p.ff44_errno == 0
        && p.ff44_id >= 0
        && !p.ff48_ok
        && is_ff_size_mismatch_errno(p.ff48_errno)
        && p.ff48_id == -1
        && p.ff_rm_ok
        && p.ff_rm_errno == 0
        && uinput_ff_phase_ok(&p.uinput_ff, p.ff44_id)
        && p.mask4_ok
        && p.mask4_errno == 0
        && p.mask8_ok
        && p.mask8_errno == 0
}

pub fn classify_overall(
    producer_init_get: i64,
    producer_init_errno: i32,
    disabled_initial: &PhaseOutcome,
    enabled: &PhaseOutcome,
    disabled_restored: &PhaseOutcome,
) -> OverallVerdict {
    let all_prctl_unsupported = producer_init_get == -1
        && producer_init_errno == libc::EINVAL
        && disabled_initial.prctl_set_skipped
        && disabled_initial.prctl_set_errno == 0
        && disabled_initial.prctl_get_val == -1
        && disabled_initial.prctl_get_errno == libc::EINVAL
        && disabled_initial.producer_prctl_get == -1
        && disabled_initial.producer_prctl_errno == libc::EINVAL
        && !enabled.prctl_set_skipped
        && !enabled.prctl_set_ok
        && enabled.prctl_set_errno == libc::EINVAL
        && enabled.prctl_get_val == -1
        && enabled.prctl_get_errno == libc::EINVAL
        && enabled.producer_prctl_get == -1
        && enabled.producer_prctl_errno == libc::EINVAL
        && !disabled_restored.prctl_set_skipped
        && !disabled_restored.prctl_set_ok
        && disabled_restored.prctl_set_errno == libc::EINVAL
        && disabled_restored.prctl_get_val == -1
        && disabled_restored.prctl_get_errno == libc::EINVAL
        && disabled_restored.producer_prctl_get == -1
        && disabled_restored.producer_prctl_errno == libc::EINVAL;

    if all_prctl_unsupported
        && is_native24_phase(disabled_initial)
        && is_native24_phase(enabled)
        && is_native24_phase(disabled_restored)
    {
        return OverallVerdict::Unsupported;
    }

    let prctl_roundtrip = producer_init_get == 0
        && producer_init_errno == 0
        && disabled_initial.prctl_set_skipped
        && disabled_initial.prctl_set_errno == 0
        && disabled_initial.prctl_get_val == 0
        && disabled_initial.prctl_get_errno == 0
        && disabled_initial.producer_prctl_get == 0
        && disabled_initial.producer_prctl_errno == 0
        && !enabled.prctl_set_skipped
        && enabled.prctl_set_ok
        && enabled.prctl_set_errno == 0
        && enabled.prctl_get_val == 1
        && enabled.prctl_get_errno == 0
        && enabled.producer_prctl_get == 0
        && enabled.producer_prctl_errno == 0
        && !disabled_restored.prctl_set_skipped
        && disabled_restored.prctl_set_ok
        && disabled_restored.prctl_set_errno == 0
        && disabled_restored.prctl_get_val == 0
        && disabled_restored.prctl_get_errno == 0
        && disabled_restored.producer_prctl_get == 0
        && disabled_restored.producer_prctl_errno == 0;

    if !prctl_roundtrip
        || !is_native24_phase(disabled_initial)
        || !is_native24_phase(disabled_restored)
    {
        return OverallVerdict::Unexpected;
    }

    if is_native24_phase(enabled) {
        OverallVerdict::AcceptedNoop
    } else if is_compat16_phase(enabled) {
        OverallVerdict::Effective
    } else {
        OverallVerdict::Unexpected
    }
}
