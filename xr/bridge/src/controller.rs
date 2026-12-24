// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

use crate::types::{
    BleBattery, BleImu, BleKeys, BlePacket, ControllerInput, MAX_IMUS, SampleOrder,
};
use core::ffi::c_int;

pub const HEADER_SIZE: usize = 13;
const MAGIC: u8 = 0x5a;
const LEFT: c_int = 1;
const RIGHT: c_int = 2;
pub(crate) const STALE_NS: i128 = 200_000_000;
const BATTERY_MAX_LEVEL: c_int = 5;

const BTN_HOME: u8 = 1 << 0;
const BTN_APP: u8 = 1 << 1;
const BTN_AX: u8 = 1 << 2;
const BTN_BY: u8 = 1 << 3;
const BTN_GRIP: u8 = 1 << 4;
const BTN_STICK: u8 = 1 << 5;
const BTN_TRIGGER: u8 = 1 << 7;
const TOUCH_AX: u8 = 1 << 0;
const TOUCH_BY: u8 = 1 << 1;
const TOUCH_STICK: u8 = 1 << 2;
const TOUCH_TRIGGER: u8 = 1 << 4;

pub fn records_len(header: &[u8; HEADER_SIZE]) -> Option<usize> {
    (header[0] == MAGIC).then_some(header[12] as usize)
}

pub fn parse(header: &[u8; HEADER_SIZE], mut records: &[u8]) -> BlePacket {
    let &[_, _, _, _, a, b, c, d, e, f, g, h, _] = header;
    let mut packet = BlePacket::with_station_time(u64::from_le_bytes([a, b, c, d, e, f, g, h]));

    // Outer framing is checked in the ABI shim. A malformed record terminates
    // the walk but leaves all records already decoded available to the caller.
    while let [length, kind, flags, ..] = records {
        let Some((record, following)) = records.split_at_checked(*length as usize) else {
            break;
        };
        let Some(body) = record.get(3..) else {
            break;
        };
        let device = c_int::from(flags & 0x3f);
        let (offset_us, payload) = match (flags & 0x80 != 0, flags & 0x40 != 0, body) {
            (false, _, body) => (0, body),
            (true, false, [a, b, payload @ ..]) => {
                (u32::from(u16::from_le_bytes([*a, *b])), payload)
            }
            (true, true, [a, b, c, d, payload @ ..]) => {
                (u32::from_le_bytes([*a, *b, *c, *d]), payload)
            }
            (true, _, _) => break,
        };
        if matches!(device, LEFT | RIGHT) {
            match (kind, payload) {
                (0, [a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p, ..]) => {
                    if let Some(imu) = packet.imu.get_mut(packet.imu_count as usize) {
                        *imu = BleImu {
                            device,
                            offset_us,
                            gyro: [[*a, *b], [*c, *d], [*e, *f]].map(i16::from_le_bytes),
                            accel: [[*g, *h], [*i, *j], [*k, *l]].map(i16::from_le_bytes),
                            temperature: i16::from_le_bytes([*m, *n]),
                            counter: u16::from_le_bytes([*o, *p]),
                        };
                        packet.imu_count += 1;
                    }
                }
                (1, [trigger, y, x, grip, buttons, touch, ..]) => {
                    if let Some(keys) = packet.keys.get_mut(packet.key_count as usize) {
                        *keys =
                            BleKeys::from_wire(device, [*trigger, *y, *x, *grip, *buttons, *touch]);
                        packet.key_count += 1;
                    }
                }
                (2, [level, ..]) => {
                    if let Some(battery) = packet.battery.get_mut(packet.battery_count as usize) {
                        *battery = BleBattery::new(device, *level);
                        packet.battery_count += 1;
                    }
                }
                _ => {}
            }
        }
        records = following;
    }
    packet
}

pub fn retain_past(records: &mut [BleImu], packet_ns: i64, now_ns: i64) -> c_int {
    let mut past = [BleImu::default(); MAX_IMUS];
    let in_time = records.iter().copied().filter(|sample| {
        i128::from(packet_ns) - i128::from(sample.offset_us) * 1000 < i128::from(now_ns)
    });
    let mut kept = 0;
    for (output, sample) in past.iter_mut().zip(in_time) {
        *output = sample;
        kept += 1;
    }
    // As in the C ABI, only overwrite the retained prefix.
    for (output, sample) in records.iter_mut().zip(past).take(kept) {
        *output = sample;
    }
    kept as c_int
}

impl SampleOrder {
    pub fn accept(&mut self, ts_ns: i64) -> bool {
        if self.newest_ns != 0 && ts_ns <= self.newest_ns {
            self.rejected = self.rejected.wrapping_add(1);
            return false;
        }
        self.newest_ns = ts_ns;
        true
    }

    pub fn fresh(&self, at_ns: i64) -> bool {
        self.newest_ns != 0 && i128::from(at_ns) - i128::from(self.newest_ns) < STALE_NS
    }
}

pub fn map_keys(is_left: bool, keys: Option<&BleKeys>) -> ControllerInput {
    let mut state = ControllerInput::centered(is_left);
    let Some(keys) = keys else { return state };

    let button = |mask| keys.buttons & mask != 0;
    let touch = |mask| keys.touch & mask != 0;
    let axis = |raw| (f32::from(i16::from(raw) - 128) / 127.0).clamp(-1.0, 1.0);
    state.trigger_value = f32::from(keys.trigger) / 255.0;
    state.trigger_click = button(BTN_TRIGGER);
    state.trigger_touch = touch(TOUCH_TRIGGER);
    state.grip_value = f32::from(keys.grip) / 255.0;
    state.grip_click = button(BTN_GRIP);
    state.joystick_x = axis(keys.stick_x);
    state.joystick_y = axis(keys.stick_y);
    state.joystick_click = button(BTN_STICK);
    state.joystick_touch = touch(TOUCH_STICK);
    state.menu_click = button(BTN_APP);
    state.pico_click = button(BTN_HOME);
    if is_left {
        state.x_click = button(BTN_AX);
        state.x_touch = touch(TOUCH_AX);
        state.y_click = button(BTN_BY);
        state.y_touch = touch(TOUCH_BY);
        state.system_click = state.menu_click;
    } else {
        state.a_click = button(BTN_AX);
        state.a_touch = touch(TOUCH_AX);
        state.b_click = button(BTN_BY);
        state.b_touch = touch(TOUCH_BY);
        state.system_click = state.pico_click;
    }
    state
}

pub fn battery_fraction(raw: c_int) -> Option<f32> {
    (0..=BATTERY_MAX_LEVEL)
        .contains(&raw)
        .then_some(raw as f32 / BATTERY_MAX_LEVEL as f32)
}
