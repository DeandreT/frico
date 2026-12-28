// SPDX-License-Identifier: MIT
use phoenix_ram_cooling::{Controller, Fault, Link, PERIOD, consume_reports};
use std::io;
use std::time::Duration;

#[derive(Default)]
struct Mock {
    time: Duration,
    requests: Vec<[u8; 6]>,
    rpm: u16,
    delay_ms: u32,
    replies: Vec<u8>,
    silent: bool,
    corrupt: bool,
    asleep: bool,
    wake_ack: bool,
    battery: Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>,
}

impl Link for Mock {
    fn begin(&mut self, tx: [u8; 6]) -> io::Result<()> {
        self.requests.push(tx);
        assert_eq!(tx[0], 0xa0);
        assert_eq!((tx[2], tx[4]), (0, 0));
        assert_eq!(tx.iter().fold(0, |a, b| a ^ b), 0);
        self.replies.clear();
        let reply = match tx[1] {
            14 if tx[3] <= 100 => vec![0x79],
            16 if tx[3] == 0 => {
                let [lo, hi] = self.rpm.to_le_bytes();
                let mut data = vec![0x79, lo, hi, 0x79 ^ lo ^ hi];
                if self.corrupt {
                    data[3] ^= 1;
                }
                data
            }
            5 if tx[3] == 63 && self.asleep => {
                self.asleep = !self.wake_ack;
                vec![0x79]
            }
            _ => panic!("unexpected request: {tx:?}"),
        };
        if !self.silent {
            self.replies = if self.asleep { vec![0xf1] } else { reply };
        }
        Ok(())
    }

    fn receive(&mut self, out: &mut [u8; 64]) -> io::Result<usize> {
        if self.delay_ms != 0 {
            self.delay_ms -= 1;
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let len = self.replies.len();
        out[..len].copy_from_slice(&self.replies);
        self.replies.clear();
        Ok(len)
    }
    fn elapsed(&self) -> Duration {
        self.time
    }
    fn wait(&mut self, d: Duration) {
        if let Some((pending, recorded)) = self.battery.take() {
            pending.send(()).unwrap();
            recorded.recv_timeout(Duration::from_secs(5)).unwrap();
        }
        self.time += d;
    }
}

#[test]
fn independent_emergency_precedes_unanswered_link() {
    use std::sync::mpsc;
    let (pending, start) = mpsc::channel();
    let (record, recorded) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        let mut link = Mock {
            rpm: 2317,
            ..Mock::default()
        };
        let mut fan = controller();
        for i in 0..600 {
            fan.cycle(PERIOD * i, |_| Some(96_000), &mut link);
        }
        link.asleep = true;
        link.battery = Some((pending, recorded));
        fan.cycle(PERIOD * 600, |_| Some(96_000), &mut link)
    });
    start.recv_timeout(Duration::from_secs(5)).unwrap();
    // Simulate an independent battery intent during the first pending reply.
    let mut intents = vec!["battery"];
    assert!(!worker.is_finished());
    record.send(()).unwrap();
    let report = worker.join().unwrap();
    assert_eq!(report.fault, Some(Fault::Silent));
    if report.request_power_off {
        intents.push("cooling");
    }
    assert_eq!(intents, ["battery", "cooling"]);
}

fn controller() -> Controller {
    Controller::discover([(2, "cpu4-bottom-thermal")])
}

#[test]
fn dispatch_while_sender_blocked_and_status_unavailable() {
    use std::sync::mpsc::{self, TrySendError};
    let (credit, waiting) = mpsc::channel();
    let (ready, started) = mpsc::channel();
    let limit = Duration::from_secs(5);
    let sender = std::thread::spawn(move || {
        ready.send(()).unwrap();
        waiting.recv_timeout(limit).unwrap();
    });
    started.recv_timeout(limit).unwrap();
    for silent in [false, true] {
        for fail_first in [false, true] {
            let (status, receiver) = mpsc::sync_channel(1);
            status.try_send(false).unwrap();
            let mut receiver = Some(receiver);
            let mut fan = controller();
            let mut link = Mock {
                silent,
                ..Mock::default()
            };
            let mut actions = 0;
            let mut events = Vec::new();
            let mut reports = 0;
            {
                let mut consume = consume_reports(
                    |r| {
                        assert!(!sender.is_finished());
                        assert_eq!(
                            r.fault,
                            Some(if silent {
                                Fault::Silent
                            } else {
                                Fault::Stalled
                            })
                        );
                        actions += 1;
                        if fail_first && actions == 1 {
                            return Err(io::ErrorKind::WouldBlock.into());
                        }
                        Ok(())
                    },
                    |r, attempt| {
                        if r.request_power_off {
                            events.push((reports, attempt.map(|a| a.is_ok())));
                        } else {
                            assert!(attempt.is_none());
                        }
                        let expected = if reports <= 600 {
                            TrySendError::Full(r.request_power_off)
                        } else {
                            TrySendError::Disconnected(r.request_power_off)
                        };
                        assert_eq!(status.try_send(r.request_power_off), Err(expected));
                        reports += 1;
                    },
                );
                for i in 0..=900 {
                    consume(fan.cycle(PERIOD * i, |_| Some(95_100), &mut link));
                    if i == 600 {
                        drop(receiver.take());
                    }
                }
            }
            assert_eq!(reports, 901);
            assert_eq!(actions, if fail_first { 2 } else { 1 });
            assert_eq!(
                events,
                [
                    (600, Some(!fail_first)),
                    (750, fail_first.then_some(true)),
                    (900, None),
                ]
            );
        }
    }
    assert!(!sender.is_finished());
    credit.send(()).unwrap();
    sender.join().unwrap();
}

#[test]
fn dispatch_does_not_create_new_shutdown_conditions() {
    // Cold missing input, loss after one valid sample, healthy and hot healthy.
    for (initial, later) in [
        (None, None),
        (Some(62_000), None),
        (Some(62_000), Some(62_000)),
        (Some(95_100), Some(95_100)),
    ] {
        let mut link = Mock {
            rpm: 2317,
            ..Mock::default()
        };
        let mut fan = controller();
        let mut warnings = 0;
        let mut last = None;
        {
            let mut consume = consume_reports(
                |_| panic!("unexpected shutdown attempt"),
                |r, attempt| {
                    assert!(!r.request_power_off && attempt.is_none());
                    warnings += usize::from(r.hot_warning);
                    last = Some(r);
                },
            );
            for i in 0..=750 {
                consume(fan.cycle(
                    PERIOD * i,
                    |_| if i == 0 { initial } else { later },
                    &mut link,
                ));
            }
        }
        let r = last.unwrap();
        assert_eq!(r.fault, None);
        assert_eq!(r.current_zones, usize::from(later.is_some()));
        assert_eq!(r.hottest_now_mc, later);
        assert_eq!(r.hottest_mean_mc, initial);
        assert_eq!(r.target, if initial == Some(62_000) { 30 } else { 100 });
        assert_eq!(warnings, if initial == Some(95_100) { 2 } else { 0 });
    }
}

#[test]
fn discovery_and_valid_windows() {
    let mut fan = Controller::discover([
        (8, "pm8150b-thermal"),
        (15, "cpu4-thermal"),
        (17, "gpu-top-thermal\n"),
        (21, "cpu0-thermal"),
        (31, "cpu-1-7-usr"),
        (44, "gpuss-1-usr"),
        (48, "cpu-0-3-usr"),
        (53, "cpu-1-8-usr"),
        (54, "gpu-top-thermal-extra"),
    ]);
    let mut link = Mock::default();
    let mut ids = vec![];
    let r = fan.cycle(
        Duration::ZERO,
        |i| {
            ids.push(i);
            Some(if i == 17 { 85_000 } else { 62_000 })
        },
        &mut link,
    );
    assert_eq!(ids, [17, 21, 31, 44, 48]);
    assert_eq!((r.current_zones, r.target), (5, 60));
    let r = fan.cycle(PERIOD, |_| None, &mut link);
    assert_eq!(
        (r.current_zones, r.hottest_mean_mc, r.hottest_now_mc),
        (0, Some(85_000), None)
    );
    for i in 2..=51 {
        let r = fan.cycle(PERIOD * i, |_| Some(60_000), &mut link);
        if i == 50 {
            assert_eq!(r.hottest_mean_mc, Some(60_500));
        }
        if i == 51 {
            assert_eq!(r.hottest_mean_mc, Some(60_000));
        }
    }
    for t in [None, Some(0), Some(-1), Some(274_000)] {
        let r = controller().cycle(Duration::ZERO, |_| t, &mut link);
        assert_eq!(
            (r.target, r.hottest_mean_mc, r.boosting),
            (100, None, false)
        );
    }
    let r = controller().cycle(Duration::ZERO, |_| Some(115_000), &mut link);
    assert_eq!((r.target, r.hottest_mean_mc, r.boosting), (100, None, true));
    assert_eq!(
        Controller::default()
            .cycle(Duration::ZERO, |_| unreachable!(), &mut link)
            .target,
        100
    );
}

#[test]
fn early_steps_hold_and_boost() {
    let mut link = Mock::default();
    let mut fan = controller();
    let mut ticks = 0;
    for (temp, expected) in [
        (45, 30),
        (52, 30),
        (60, 30),
        (70, 45),
        (85, 60),
        (90, 75),
        (89, 75),
        (84, 60),
        (69, 45),
        (59, 30),
        (52, 30),
        (49, 30),
    ] {
        for i in 0..50 {
            let r = fan.cycle(PERIOD * ticks, |_| Some(temp * 1000), &mut link);
            ticks += 1;
            if i == 49 {
                assert_eq!(r.target, expected, "{temp}");
            }
        }
    }
    let mut fan = controller();
    for (i, (t, target)) in [(95_000, 100), (85_000, 100), (89_999, 75)]
        .into_iter()
        .enumerate()
    {
        assert_eq!(
            fan.cycle(PERIOD * i as u32, |_| Some(t), &mut link).target,
            target
        );
    }
}

#[test]
fn timed_ack_retry_and_corrupt_rpm() {
    let mut link = Mock {
        rpm: 2317,
        delay_ms: 99,
        ..Mock::default()
    };
    let mut fan = controller();
    let r = fan.cycle(Duration::ZERO, |_| Some(62_000), &mut link);
    assert_eq!(r.acknowledged, Some((30, Duration::ZERO)));
    assert_eq!(r.rpm, Some((2317, Duration::ZERO)));
    assert_eq!(link.time, Duration::from_millis(101));
    link.delay_ms = 100;
    let r = fan.cycle(PERIOD, |_| Some(95_000), &mut link);
    assert_eq!(
        (r.target, r.acknowledged, r.fault),
        (100, Some((30, Duration::ZERO)), Some(Fault::Silent))
    );
    for i in 2..6 {
        fan.cycle(PERIOD * i, |_| Some(95_000), &mut link);
    }
    assert_eq!(link.requests.len(), 3);
    let r = fan.cycle(PERIOD * 6, |_| Some(95_000), &mut link);
    assert_eq!(r.acknowledged, Some((100, PERIOD * 6)));
    assert_eq!(r.fault, None);
    link.corrupt = true;
    let r = fan.cycle(PERIOD * 50, |_| Some(95_000), &mut link);
    assert_eq!((r.rpm, r.fault), (None, Some(Fault::Silent)));
    assert_eq!(
        link.requests.iter().map(|f| f[1]).collect::<Vec<_>>(),
        [14, 16, 14, 14, 16]
    );
}

#[test]
fn asleep_wake_is_bounded() {
    for wake_ack in [false, true] {
        let mut link = Mock {
            asleep: true,
            wake_ack,
            rpm: 2317,
            ..Mock::default()
        };
        let r = controller().cycle(Duration::ZERO, |_| Some(62_000), &mut link);
        let wakes = link.requests.iter().filter(|f| f[1] == 5).count();
        if wake_ack {
            assert_eq!(wakes, 1);
            assert_eq!(link.requests[0], link.requests[2]);
            assert_eq!(r.rpm, Some((2317, Duration::ZERO)));
        } else {
            assert_eq!(wakes, 100); // 50 per failed command, duty and RPM
            assert_eq!(link.time, Duration::from_millis(11_200));
            assert_eq!(
                (r.acknowledged, r.rpm, r.fault),
                (None, None, Some(Fault::Silent))
            );
        }
    }
}

#[test]
fn long_hot_window_and_recovery() {
    for (silent, rpm, temp, expected) in [
        (true, 0, 95_100, true),
        (false, 0, 95_100, true),
        (false, 2317, 95_100, false),
        (true, 0, 95_099, false),
    ] {
        let mut link = Mock {
            silent,
            rpm,
            ..Mock::default()
        };
        let mut fan = controller();
        for i in 0..=750 {
            let r = fan.cycle(PERIOD * i, |_| Some(temp), &mut link);
            if !silent && rpm == 0 {
                assert_eq!(r.fault == Some(Fault::Stalled), i >= 100);
            }
            assert_eq!(r.hot_warning, temp >= 95_100 && matches!(i, 600 | 750));
            assert_eq!(r.request_power_off, expected && matches!(i, 600 | 750));
        }
        if !silent {
            assert_eq!(link.requests.len(), 32);
        }
    }
    let mut fan = controller();
    let mut link = Mock {
        silent: true,
        ..Mock::default()
    };
    for i in 0..=1200 {
        link.silent = i < 590;
        link.rpm = 2317;
        let temp = if i == 300 { 60_000 } else { 95_100 };
        let r = fan.cycle(PERIOD * i, |_| Some(temp), &mut link);
        assert!(!r.request_power_off);
        assert_eq!(r.hot_warning, matches!(i, 950 | 1100));
    }
}
