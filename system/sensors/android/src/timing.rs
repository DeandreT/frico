// SPDX-License-Identifier: MIT
use std::time::Duration;

#[derive(Default)]
pub struct Stream {
    pub count: u32,
    pub nonfinite: u32,
    pub nonmonotonic: u32,
    pub max_gap: i64,
    first: i64,
    last: i64,
}

impl Stream {
    fn accept(&mut self, ns: i64, xyz: [f32; 3]) -> bool {
        self.count += 1;
        let finite = xyz.into_iter().all(f32::is_finite);
        self.nonfinite += u32::from(!finite);
        self.nonmonotonic += u32::from(ns <= self.last);
        if !finite || ns <= self.last {
            return false;
        }
        if self.last == 0 {
            self.first = ns;
        } else {
            self.max_gap = self.max_gap.max(ns - self.last);
        }
        self.last = ns;
        true
    }

    pub fn hz(&self) -> f64 {
        if self.last == self.first || self.nonmonotonic + self.nonfinite != 0 {
            return 0.0;
        }
        f64::from(self.count - 1) * 1e9 / (self.last - self.first) as f64
    }
}

#[derive(Default)]
pub struct Stats {
    pub accel: Stream,
    pub gyro: Stream,
    pub pairs: u32,
    first_pair: i64,
    pub before_accel: u32,
    pub accel_newer: u32,
    pub max_skew: u64,
    pub max_silence: Duration,
}

impl Stats {
    pub fn event(&mut self, gyro: bool, ns: i64, xyz: [f32; 3]) {
        if !gyro {
            self.accel.accept(ns, xyz);
        } else if self.gyro.accept(ns, xyz) {
            // Phoenix pairs in arrival order, reusing the latest acceleration.
            // It does not require equal times or sort the events.
            if self.accel.last == 0 {
                self.before_accel += 1;
                return;
            }
            if self.pairs == 0 {
                self.first_pair = ns;
            }
            self.pairs += 1;
            self.accel_newer += u32::from(self.accel.last > ns);
            self.max_skew = self.max_skew.max(self.accel.last.abs_diff(ns));
        }
    }

    pub fn overlap_ns(&self) -> i64 {
        if self.pairs == 0 {
            return 0;
        }
        (self.accel.last.min(self.gyro.last) - self.first_pair.max(self.accel.first)).max(0)
    }

    pub fn passes(&self) -> bool {
        self.accel.hz() > 0.0
            && self.gyro.hz() > 0.0
            && self.pairs >= 2
            && self.overlap_ns() >= 1_000_000_000
            && self.max_silence <= Duration::from_secs(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn control() -> Stats {
        let mut s = Stats::default();
        s.event(true, 1, [0.0; 3]);
        for i in 1..=203 {
            let t = 1 + i * 5_000_000;
            if i != 2 {
                s.event(false, t + 100, [1.0; 3]);
            }
            s.event(true, t, [0.0; 3]);
        }
        s
    }

    #[test]
    fn delivery_order_and_cadence() {
        let s = control();
        assert!(s.passes());
        assert_eq!(s.gyro.hz(), 200.0);
        assert_eq!((s.before_accel, s.pairs, s.accel_newer), (1, 203, 202));
        assert_eq!(s.max_skew, 4_999_900);
        assert_eq!(s.accel.max_gap, 10_000_000);
    }

    #[test]
    fn rejects_bad_time_and_vectors() {
        for gyro in [true, false] {
            for delta in [-1, 0] {
                let mut s = control();
                let last = if gyro { s.gyro.last } else { s.accel.last };
                s.event(gyro, last + delta, [0.0; 3]);
                assert!(!s.passes());
                assert_eq!(s.pairs, 203);
            }
            for invalid in [f32::NAN, f32::INFINITY] {
                let mut s = control();
                s.event(gyro, 2_000_000_000, [0.0, invalid, 0.0]);
                assert!(!s.passes());
                assert_eq!(s.pairs, 203);
            }
        }
    }

    #[test]
    fn rejects_missing_or_silent_streams() {
        let mut s = Stats::default();
        s.event(true, 1, [0.0; 3]);
        s.event(true, 1_000_000_001, [0.0; 3]);
        assert_eq!(s.pairs, 0);
        assert!(!s.passes());
        let mut s = Stats::default();
        for t in [1, 1_000_000_001] {
            s.event(false, t, [0.0; 3]);
            s.event(true, t + 2_000_000_000, [0.0; 3]);
        }
        assert_eq!(s.overlap_ns(), 0);
        assert!(!s.passes());
        let mut s = control();
        s.max_silence = Duration::from_millis(1001);
        assert!(!s.passes());
    }
}
