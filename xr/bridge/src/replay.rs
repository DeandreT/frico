// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

//! Per-hand replay decisions for the offline OpenVR fixture.

use crate::controller::{STALE_NS, retain_past};
use crate::types::{BlePacket, SampleOrder};
use core::ffi::c_int;
use core::mem::{align_of, offset_of, size_of};

#[repr(C)]
pub struct ReplayDecision {
    pub order: SampleOrder,
    pub accepted_imu: u64,
    pub packet_ns: i64,
    pub keys: u8,
    pub battery: u8,
}

#[repr(C)]
pub struct ReplayClock {
    pub last_rx_ns: i64,
    pub last_packet_ns: i64,
    pub expired: u8,
}

const _: () = {
    assert!(size_of::<BlePacket>() == 256 && align_of::<BlePacket>() == 8);
    assert!(offset_of!(BlePacket, imu) == 12);
    assert!(offset_of!(BlePacket, keys) == 208);
    assert!(offset_of!(BlePacket, battery) == 236);
    assert!(size_of::<ReplayDecision>() == 40 && align_of::<ReplayDecision>() == 8);
    assert!(offset_of!(ReplayDecision, accepted_imu) == 16);
    assert!(offset_of!(ReplayDecision, packet_ns) == 24);
    assert!(offset_of!(ReplayDecision, keys) == 32);
    assert!(offset_of!(ReplayDecision, battery) == 33);
    assert!(size_of::<ReplayClock>() == 24 && align_of::<ReplayClock>() == 8);
    assert!(offset_of!(ReplayClock, last_packet_ns) == 8);
    assert!(offset_of!(ReplayClock, expired) == 16);
};

fn is_fresh(now_ns: i64, stamp_ns: i64) -> bool {
    stamp_ns > 0 && stamp_ns <= now_ns && i128::from(now_ns) - i128::from(stamp_ns) < STALE_NS
}

// These names deliberately stay outside fixture_exports.map's frico_pico4_* glob.
#[unsafe(no_mangle)]
pub extern "C" fn frico_fixture_replay_packet(
    mut packet: BlePacket,
    order: SampleOrder,
    accepted_imu: u64,
    device: c_int,
    last_packet_ns: i64,
    now_ns: i64,
) -> ReplayDecision {
    let mut result = ReplayDecision {
        order,
        accepted_imu,
        packet_ns: 0,
        keys: 0,
        battery: 0,
    };
    let Some(packet_ns) = i64::try_from(packet.station_time_us)
        .ok()
        .and_then(|stamp| stamp.checked_mul(1000))
        .filter(|&stamp| is_fresh(now_ns, stamp))
    else {
        return result;
    };
    let mut fresh_imu = false;
    let imu_count = (packet.imu_count.max(0) as usize).min(packet.imu.len());
    let kept = retain_past(&mut packet.imu[..imu_count], packet_ns, now_ns) as usize;
    for sample in &packet.imu[..kept] {
        let sample_ns = packet_ns - i64::from(sample.offset_us) * 1000;
        if sample.device == device && is_fresh(now_ns, sample_ns) && result.order.accept(sample_ns)
        {
            result.accepted_imu = result.accepted_imu.wrapping_add(1);
            fresh_imu = true;
        }
    }

    // Key and battery records accept equal packet times. IMU order is independent.
    if packet_ns >= last_packet_ns {
        for (index, keys) in packet
            .keys
            .iter()
            .take(packet.key_count.max(0) as usize)
            .enumerate()
        {
            if keys.device == device {
                result.keys |= 1 << index;
            }
        }
        for (index, battery) in packet
            .battery
            .iter()
            .take(packet.battery_count.max(0) as usize)
            .enumerate()
        {
            if battery.device == device {
                result.battery |= 1 << index;
            }
        }
    }
    if fresh_imu || result.keys != 0 || result.battery != 0 {
        result.packet_ns = packet_ns;
    }
    result
}

#[unsafe(no_mangle)]
pub extern "C" fn frico_fixture_replay_clock(
    last_rx_ns: i64,
    last_packet_ns: i64,
    now_ns: i64,
    packet_ns: i64,
) -> ReplayClock {
    if packet_ns > 0 {
        return ReplayClock {
            last_rx_ns: now_ns,
            last_packet_ns: last_packet_ns.max(packet_ns),
            expired: 0,
        };
    }
    ReplayClock {
        last_rx_ns,
        last_packet_ns,
        expired: u8::from(!is_fresh(now_ns, last_rx_ns) || !is_fresh(now_ns, last_packet_ns)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{BleBattery, BleImu, BleKeys};

    #[test]
    fn rejects_packet_age_and_overflow_without_consuming_order() {
        let order = SampleOrder {
            newest_ns: 3,
            rejected: 1,
        };
        for station_us in [0, 800_000, 1_000_001, u64::MAX] {
            let mut packet = BlePacket::with_station_time(station_us);
            packet.key_count = 1;
            packet.keys[0] = BleKeys::from_wire(1, [255; 6]);
            let decision = frico_fixture_replay_packet(packet, order, 4, 1, 0, 1_000_000_000);
            assert_eq!(decision.order, order);
            assert_eq!(
                (decision.accepted_imu, decision.packet_ns, decision.keys),
                (4, 0, 0)
            );
        }
    }

    #[test]
    fn older_packets_can_refresh_only_through_new_imu() {
        let mut packet = BlePacket::with_station_time(999_500);
        packet.imu_count = 1;
        packet.imu[0] = BleImu {
            device: 1,
            ..BleImu::default()
        };
        packet.key_count = 1;
        packet.keys[0] = BleKeys::from_wire(1, [255; 6]);
        packet.battery_count = 1;
        packet.battery[0] = BleBattery::new(1, 5);
        let order = SampleOrder {
            newest_ns: 999_000_000,
            rejected: 0,
        };
        let decision =
            frico_fixture_replay_packet(packet, order, 1, 1, 1_000_000_000, 1_030_000_000);
        assert_eq!(
            (decision.accepted_imu, decision.order.newest_ns),
            (2, 999_500_000)
        );
        assert_eq!(
            (decision.packet_ns, decision.keys, decision.battery),
            (999_500_000, 0, 0)
        );
        let clock = frico_fixture_replay_clock(
            1_000_000_000,
            1_000_000_000,
            1_030_000_000,
            decision.packet_ns,
        );
        assert_eq!(
            (clock.last_rx_ns, clock.last_packet_ns),
            (1_030_000_000, 1_000_000_000)
        );
        assert_eq!(
            frico_fixture_replay_clock(clock.last_rx_ns, clock.last_packet_ns, 1_199_999_999, 0)
                .expired,
            0
        );
        assert_eq!(
            frico_fixture_replay_clock(clock.last_rx_ns, clock.last_packet_ns, 1_200_000_000, 0)
                .expired,
            1
        );
        assert_eq!(
            frico_fixture_replay_clock(clock.last_rx_ns, clock.last_packet_ns, 1_029_999_999, 0)
                .expired,
            1
        );
    }
}
