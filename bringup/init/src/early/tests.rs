// SPDX-License-Identifier: MIT
use super::*;

fn ms(value: u64) -> Duration {
    Duration::from_millis(value)
}

#[test]
fn fixture_and_reporter_start_only_after_acceptance() {
    for timely in [false, true] {
        let terminal = Terminal::new();
        let observer = OnceLock::new();
        let (sender, rx) = mpsc::sync_channel(1);
        let (ack, accepted) = mpsc::sync_channel(1);
        let sampler = Sampler {
            sender,
            accepted,
            terminal: &terminal,
        };
        // Both fixtures and the physical sampler use this same barrier.
        // Freeze the supervisor clock, independent of thread scheduling.
        std::thread::scope(|scope| {
            let gate = &observer;
            let worker = scope.spawn(move || {
                sampler.heartbeat_at(ms(0), ms(749))?;
                assert!(sampler.terminal.allowed(gate, || Ok(ms(749))));
                sampler.sender.send(Err(Stop::PmicHot)).unwrap();
                Ok::<_, Stop>(())
            });
            let stop = supervise_samples(rx, ms(0), &observer, &terminal, ack, || {
                Ok(if timely { ms(749) } else { ms(750) })
            });
            if timely {
                assert_eq!(stop, Stop::PmicHot);
                assert_eq!(worker.join().unwrap(), Ok(()));
            } else {
                assert_eq!(stop, Stop::SampleStalled);
                assert_eq!(worker.join().unwrap(), Err(Stop::SamplerLost));
            }
        });
        assert!(!terminal.allowed(&observer, || Ok(ms(749))));
    }
}

fn reject_first(start: u64, before: u64, received: u64, sweep: u64, expected: Stop) {
    let terminal = Terminal::new();
    let observer = OnceLock::new();
    let (tx, rx) = mpsc::sync_channel(1);
    let (ack, accepted) = mpsc::sync_channel(1);
    tx.send(Ok(ms(sweep))).unwrap();
    let mut times = [before, received].into_iter();
    let stop = supervise_samples(rx, ms(start), &observer, &terminal, ack, || {
        Ok(ms(times.next().unwrap()))
    });
    assert_eq!(stop, expected);
    assert!(accepted.try_recv().is_err());
    assert_eq!(terminal.accepted_ns.load(Ordering::Acquire), 0);
}

#[test]
fn receipt_rechecks_first_and_absolute_deadlines() {
    reject_first(100, 1099, 1100, 1000, Stop::SampleStalled);
    reject_first(14000, 14974, 14975, 14900, Stop::Deadline);
}

#[test]
fn first_sweep_must_be_fresh_and_not_future() {
    reject_first(0, 749, 750, 0, Stop::SampleStalled);
    reject_first(0, 749, 751, 0, Stop::SampleStalled);
    reject_first(0, 100, 101, 102, Stop::SampleStalled);
}

#[test]
fn prior_deadline_cannot_be_replaced_during_receive() {
    for receipt in [749, 750, 751] {
        let terminal = Terminal::new();
        let observer = OnceLock::new();
        let (tx, rx) = mpsc::sync_channel(1);
        let (ack, accepted) = mpsc::sync_channel(1);
        tx.send(Ok(ms(0))).unwrap();
        let mut step = 0;
        let stop = supervise_samples(rx, ms(0), &observer, &terminal, ack, || {
            step += 1;
            Ok(ms(match step {
                1 | 2 => {
                    assert!(!terminal.allowed(&observer, || Ok(ms(100))));
                    assert!(accepted.try_recv().is_err());
                    100
                }
                3 => {
                    accepted.try_recv().unwrap();
                    assert!(terminal.allowed(&observer, || Ok(ms(749))));
                    tx.send(Ok(ms(500))).unwrap();
                    749
                }
                4 => receipt,
                5 if receipt == 749 => {
                    accepted.try_recv().unwrap();
                    assert!(terminal.allowed(&observer, || Ok(ms(1249))));
                    assert!(!terminal.allowed(&observer, || Ok(ms(1250))));
                    1250
                }
                _ => panic!("unexpected renewal"),
            }))
        });
        assert_eq!(stop, Stop::SampleStalled);
        assert!(accepted.try_recv().is_err());
        assert!(!terminal.allowed(&observer, || Ok(ms(1250))));
        assert_eq!(step, if receipt == 749 { 5 } else { 4 });
    }
}

#[test]
fn terminal_or_observer_stop_during_receive_denies_renewal() {
    for observer_fault in [false, true] {
        let terminal = Terminal::new();
        let observer = OnceLock::new();
        let (tx, rx) = mpsc::sync_channel(1);
        let (ack, accepted) = mpsc::sync_channel(1);
        tx.send(Ok(ms(100))).unwrap();
        let mut step = 0;
        let stop = supervise_samples(rx, ms(0), &observer, &terminal, ack, || {
            step += 1;
            if step == 2 {
                if observer_fault {
                    observer.set(Stop::Gadget).unwrap();
                } else {
                    terminal.set(Stop::Gadget);
                }
            }
            Ok(ms(100))
        });
        assert_eq!(stop, Stop::Gadget);
        assert_eq!(terminal.accepted_ns.load(Ordering::Acquire), 0);
        assert!(accepted.try_recv().is_err());
    }
}

#[test]
fn lost_worker_cannot_reauthorize_a_queued_sweep() {
    let terminal = Terminal::new();
    let observer = OnceLock::new();
    let (sender, rx) = mpsc::sync_channel(1);
    let (ack, accepted) = mpsc::sync_channel(1);
    let sampler = Sampler {
        sender,
        accepted,
        terminal: &terminal,
    };
    sampler.sender.send(Ok(ms(100))).unwrap();
    let mut worker = Some(sampler);
    let mut step = 0;
    let stop = supervise_samples(rx, ms(0), &observer, &terminal, ack, || {
        step += 1;
        if step == 3 {
            let worker = worker.take().unwrap();
            worker.accepted.try_recv().unwrap();
            assert!(terminal.allowed(&observer, || Ok(ms(300))));
            worker.sender.send(Ok(ms(300))).unwrap();
            drop(worker);
            assert!(!terminal.allowed(&observer, || Ok(ms(300))));
        }
        Ok(ms(300))
    });
    assert_eq!(stop, Stop::SamplerLost);
    assert_eq!(terminal.accepted_ns.load(Ordering::Acquire), 100_000_001);
    assert!(!terminal.allowed(&observer, || Ok(ms(300))));
}
