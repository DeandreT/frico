// SPDX-License-Identifier: MIT
use super::*;
use crate::{Invocation, UNIT};

#[cfg(feature = "diagnostics")]
mod replacement {
    use super::*;
    use Kind::*;

    #[test]
    fn mmap2_requires_consistent_file_identity_and_protection() {
        let first = std::fs::metadata("Cargo.toml").unwrap();
        let second = std::fs::metadata("Cargo.lock").unwrap();
        let mut raw = [0u8; 144];
        raw[0] = 10;
        raw[6] = 144;
        raw[8] = 1;
        raw[12] = 1;
        raw[128] = 1;
        raw[132] = 1;
        raw[17] = 16;
        raw[25] = 16;
        raw[40..44].copy_from_slice(&libc::major(first.dev()).to_le_bytes());
        raw[44..48].copy_from_slice(&libc::minor(first.dev()).to_le_bytes());
        raw[48..56].copy_from_slice(&first.ino().to_le_bytes());
        raw[64] = 5;
        raw[68] = 2;
        raw[72..72 + LAUNCHER.len()].copy_from_slice(LAUNCHER);
        let decode = |data: &[u8]| {
            let mut events = Vec::new();
            super::super::read(data, false, 1, (&second, Some(&first)), None, &mut events)?;
            Ok::<_, Refusal>(events.remove(0).kind)
        };
        assert!(matches!(decode(&raw), Ok(LauncherMap { .. })));
        for i in [16, 25, 32, 40, 44, 48, 64, 68, 72] {
            let mut bad = raw;
            bad[i] ^= 1;
            assert!(matches!(decode(&bad), Ok(Conflict)), "field {i}");
        }
        raw[132] = 2;
        assert!(matches!(decode(&raw), Err(Refusal::Decode)));
    }

    fn chain() -> Vec<Record> {
        let mut e = fixture();
        for r in &mut e {
            r.at *= 10;
        }
        e[2].kind = Map {
            memory: 4096..8192,
            offset: 0,
            exact: true,
        };
        // The same virtual address is valid in two separate images.
        e.push(Record {
            pid: 1,
            tid: 1,
            at: 12,
            kind: LauncherExec,
        });
        e.push(Record {
            pid: 1,
            tid: 1,
            at: 14,
            kind: LauncherMap {
                memory: 4096..8192,
                offset: 0,
            },
        });
        e
    }

    fn run(e: Vec<Record>) -> Result<Summary, Refusal> {
        resolve_replacement(
            e,
            1..81,
            &(120..124),
            1,
            [15..17, 32..34],
            crate::replacement::Evidence::Strict([0..4096, 0..4096]),
        )
    }

    #[test]
    fn initial_reservation_never_extends_attribution() {
        use crate::replacement::{Evidence, Layout};
        let layout = Layout::synthetic();
        let fixture = || {
            let mut events = chain();
            for i in [2, 9] {
                if let Map { memory, .. } | LauncherMap { memory, .. } = &mut events[i].kind {
                    memory.end = memory.start + layout.reservation;
                }
            }
            events
        };
        let check = |events, site, bases: [u64; 2]| {
            resolve_replacement(
                events,
                1..81,
                &site,
                1,
                [15..17, 32..34],
                Evidence::Trimmed(bases.map(|base| (layout, base))),
            )
        };
        assert_eq!(run(fixture()).err(), Some(Refusal::Mapping));
        let mut good = fixture();
        if let Generate { frames, .. } = &mut good[6].kind {
            *frames = vec![4096 + 120];
        }
        assert_eq!(
            check(good, 120..124, [4096; 2]).unwrap().frame,
            crate::Frame::Pc
        );
        for i in [0, 1] {
            let mut bases = [4096; 2];
            bases[i] = 8192;
            assert_eq!(
                check(fixture(), 120..124, bases).err(),
                Some(Refusal::Mapping)
            );
        }
        for i in [2, 9] {
            for (size, off) in [(4096, 0), (16384, 0), (24576, 0), (20480, 4096)] {
                let mut e = fixture();
                if let Map { memory, offset, .. } | LauncherMap { memory, offset } = &mut e[i].kind
                {
                    memory.end = memory.start + size;
                    *offset = off;
                }
                assert_eq!(check(e, 120..124, [4096; 2]).err(), Some(Refusal::Mapping));
            }
        }
        for offset in [3000, 4096, 8192, 16384] {
            let mut e = fixture();
            if let Generate { frames, .. } = &mut e[6].kind {
                *frames = vec![4096 + offset];
            }
            assert_eq!(
                check(e, offset..offset + 4, [4096; 2]).err(),
                Some(Refusal::Mapping)
            );
        }
    }

    #[test]
    fn worker_exit_can_follow_leader_exit() {
        let mut e = chain();
        e[7].at = 81;
        e.reverse();
        let s = teardown(e).unwrap();
        let timing = s.timing_for(1, 33).unwrap();
        assert_eq!(
            (timing.delivered, timing.leader_exit, timing.closed),
            (60, 80, 82)
        );
        assert!(s.timing_for(1, 80).is_none());
    }

    fn teardown(e: Vec<Record>) -> Result<Summary, Refusal> {
        resolve_replacement(
            e,
            1..82,
            &(120..124),
            1,
            [15..17, 32..34],
            crate::replacement::Evidence::Strict([0..4096, 0..4096]),
        )
    }

    #[test]
    fn late_exit_requires_a_unique_worker_even_outside_the_signal_pair() {
        let worker = |at, kind| Record {
            pid: 1,
            tid: 3,
            at,
            kind,
        };
        let mut e = chain();
        e.extend([worker(41, Fork), worker(81, Exit)]);
        assert!(teardown(e).is_ok());
        for mut extra in [
            vec![worker(81, Exit)],
            vec![worker(30, Fork), worker(81, Exit)],
            vec![worker(80, Fork), worker(81, Exit)],
            vec![worker(41, Fork), worker(82, Exit)],
            vec![worker(41, Fork), worker(79, Exit), worker(81, Exit)],
            vec![
                worker(41, Fork),
                worker(55, Exit),
                worker(71, Fork),
                worker(81, Exit),
            ],
            vec![
                worker(41, Fork),
                Record {
                    pid: 2,
                    ..worker(81, Exit)
                },
                worker(81, Exit),
            ],
            vec![
                worker(41, Fork),
                worker(
                    81,
                    Map {
                        memory: 8192..12288,
                        offset: 0,
                        exact: false,
                    },
                ),
            ],
        ] {
            let mut e = chain();
            e.append(&mut extra);
            assert_eq!(teardown(e).err(), Some(Refusal::Lifetime));
        }
        let mut e = chain();
        e[4].at = 81; // delivery still requires a live leader
        assert_eq!(teardown(e).err(), Some(Refusal::Lifetime));
    }

    #[test]
    fn replacement_requires_both_pins_and_complete_lifetimes() {
        let mut e = chain();
        e[8].kind = Exec(false);
        refused(&e, LifetimeIssue::MultipleExecs);
        e[8].kind = LauncherExec;
        e.reverse();
        let s = run(e).unwrap();
        assert_eq!(s.timing_for(1, 33).unwrap().exec, 20);
        assert!(s.timing_for(1, 16).is_none());
        assert!(s.timing_for(2, 33).is_none());
        for i in 0..chain().len() {
            let mut e = chain();
            e.remove(i);
            assert!(run(e).is_err(), "missing {i}");
            let mut e = chain();
            e.push(chain().remove(i));
            assert!(run(e).is_err(), "duplicate {i}");
        }
        for (i, at) in [
            (0, 12),
            (8, 14),
            (9, 15),
            (1, 17),
            (1, 31),
            (2, 32),
            (3, 18),
            (3, 30),
            (6, 33),
            (4, 50),
            (5, 60),
            (7, 50),
        ] {
            let mut e = chain();
            e[i].at = at;
            assert!(run(e).is_err(), "crossed {i} at {at}");
        }
        let mut e = chain();
        e[7].at = 55;
        assert!(run(e).is_ok()); // distinct nonleader sender
    }

    #[test]
    fn refuse_foreign_exec_wrong_image_and_conflicting_maps() {
        for i in [1, 2, 8, 9] {
            let mut e = chain();
            e[i].tid = 2;
            assert!(run(e).is_err());
        }
        for (i, k) in [
            (1, Exec(false)),
            (8, Exec(true)),
            (9, Conflict),
            (2, Conflict),
            (
                2,
                Map {
                    memory: 4096..8192,
                    offset: 4096,
                    exact: true,
                },
            ),
            (
                9,
                LauncherMap {
                    memory: 4096..12288,
                    offset: 0,
                },
            ),
        ] {
            let mut e = chain();
            e[i].kind = k;
            assert!(run(e).is_err());
        }
        for at in [13, 18, 29, 41] {
            let mut e = chain();
            e.push(Record {
                pid: 1,
                tid: 1,
                at,
                kind: Map {
                    memory: 4096..8192,
                    offset: 0,
                    exact: false,
                },
            });
            assert!(run(e).is_err());
        }
        let mut e = chain();
        e[4].pid = 3;
        e[6].pid = 3;
        assert!(run(e).is_err());
    }
}

fn read(
    data: &[u8],
    delivery: bool,
    leaf: u64,
    meta: &Metadata,
    sender: Option<&RtSender>,
    events: &mut Vec<Record>,
) -> Result<(), Refusal> {
    super::read(data, delivery, leaf, (meta, None), sender, events)
}

fn resolve(events: &[Record], window: Range<u64>, site: &Range<u64>) -> Result<Summary, Refusal> {
    super::resolve(events, window, site, &mut None)
}

fn refused(events: &[Record], expected: LifetimeIssue) {
    let mut detail = None;
    let result = super::resolve(events, 0..9, &(120..124), &mut detail);
    assert_eq!(result.err(), Some(Refusal::Lifetime));
    assert_eq!(detail, Some(expected));
}

#[test]
fn launcher_exec_is_not_a_rename_or_a_distinct_parent() {
    let meta = std::fs::metadata("Cargo.toml").unwrap();
    let mut events = fixture();
    // Make room between the original birth and the compositor exec.
    events[0].at = 0;
    let mut comm = [0u8; 48];
    comm[0] = 3;
    comm[6] = 48;
    comm[8] = 1;
    comm[12] = 1;
    comm[16..24].copy_from_slice(b"launcher");
    comm[40] = 1;
    read(&comm, false, 1, &meta, None, &mut events).unwrap();
    assert_eq!(events.len(), 8);
    comm[5] = 1 << 5; // PERF_RECORD_MISC_COMM_EXEC
    read(&comm, false, 1, &meta, None, &mut events).unwrap();
    refused(&events, LifetimeIssue::MultipleExecs);
    events.reverse();
    refused(&events, LifetimeIssue::MultipleExecs);
    events[0].pid = 3;
    events[0].tid = 3;
    let mut detail = None;
    assert!(super::resolve(&events, 0..9, &(120..124), &mut detail).is_ok());
    assert_eq!(detail, None);
}

#[test]
fn lifetime_boundaries_remain_independent_refusals() {
    use LifetimeIssue::*;
    for (index, missing, repeated) in [
        (1, MissingExec, MultipleExecs),
        (0, MissingBirth, MultipleBirths),
        (3, MissingBirth, MultipleBirths),
        (5, MissingExit, MultipleExits),
        (7, MissingExit, MultipleExits),
    ] {
        let mut events = fixture();
        events.remove(index);
        refused(&events, missing);
        let mut events = fixture();
        events.push(fixture().remove(index));
        refused(&events, repeated);
    }
    for (index, at, issue) in [
        (0, 2, BirthOrder), // leader birth tied with exec
        (3, 1, ThreadBeforeExec),
        (3, 2, BirthOrder), // tied timestamps cannot establish order
        (3, 5, BirthOrder), // worker born at generation
        (5, 6, ExitOrder),  // recipient gone at delivery
        (7, 4, ExitOrder),  // sender gone before generation
        (7, 9, OutsideWindow),
    ] {
        let mut events = fixture();
        events[index].at = at;
        refused(&events, issue);
    }
    let mut events = fixture();
    events[1].kind = Kind::Exec(false);
    refused(&events, WrongLeaderExec);
    events.push(fixture().remove(1));
    events.remove(0);
    refused(&events, MultipleExecs); // first failure wins
}

fn fixture() -> Vec<Record> {
    use Kind::*;
    // Intentionally interleaved across CPUs.
    [
        (1, 1, Fork),
        (1, 2, Exec(true)),
        (
            1,
            3,
            Map {
                memory: 400..800,
                offset: 100,
                exact: true,
            },
        ),
        (2, 4, Fork),
        (1, 6, Deliver(128)),
        (1, 8, Exit),
        (
            2,
            5,
            Generate {
                code: 128,
                rt: false,
                cpu: false,
                frames: vec![900, 424],
            },
        ),
        (2, 7, Exit),
    ]
    .into_iter()
    .map(|(tid, at, kind)| Record {
        pid: 1,
        tid,
        at,
        kind,
    })
    .collect()
}

#[test]
fn private_stop_timing_requires_the_observed_lifetime() {
    let summary = resolve(&fixture(), 0..9, &(120..124)).unwrap();
    assert_eq!(
        summary.timing_for(1, 4),
        Some(&crate::Timing {
            cpu_soft: false,
            armed: 0,
            exec: 2,
            generated: 5,
            delivered: 6,
            leader_exit: 8,
            closed: 9
        })
    );
    assert!(summary.timing_for(2, 4).is_none());
    assert!(summary.timing_for(1, 1).is_none());
    assert!(summary.timing_for(1, 8).is_none());
}

#[test]
fn local_only() {
    let mut events = fixture();
    let summary = resolve(&events, 0..9, &(120..124));
    assert_eq!(
        Summary::local(summary.ok()),
        "xcpu1 invocation=first threads=different signal=kernel site=caller rt=unknown exit=unknown"
    );
    events[6].kind = Kind::Generate {
        code: 128,
        rt: false,
        cpu: false,
        frames: vec![420],
    };
    assert_eq!(
        resolve(&events, 0..9, &(120..124)).unwrap().frame,
        Frame::Pc
    );
    assert_eq!(
        resolve(&events, 0..9, &(124..128)).unwrap().frame,
        Frame::Unknown
    );
    assert_eq!(Summary::local(None), "xcpu1 unavailable");
}

#[test]
fn terminal_zero_stops_site_search_and_preserves_signal_evidence() {
    let mut events = fixture();
    // The second case would match a caller if the search skipped the zero.
    for frames in [vec![900, 0], vec![900, 0, 424]] {
        events[6].kind = Kind::Generate {
            code: 128,
            rt: true,
            cpu: false,
            frames,
        };
        assert_eq!(
            Summary::local(resolve(&events, 0..9, &(120..124)).ok()),
            "xcpu1 invocation=first threads=different signal=kernel site=unknown rt=soft exit=unknown"
        );
    }
}

#[test]
fn group_sender_can_exit_after_generation_before_delivery() {
    let mut events = fixture();
    // Leader is the recipient. The worker queues a process-directed signal.
    events[6].kind = Kind::Generate {
        code: 0,
        rt: false,
        cpu: false,
        frames: vec![900, 424],
    };
    events[4].kind = Kind::Deliver(0);
    events[4].at = 7;
    events[7].at = 6;
    assert_eq!(
        Summary::local(resolve(&events, 0..9, &(120..124)).ok()),
        "xcpu1 invocation=first threads=different signal=user site=caller rt=unknown exit=unknown"
    );
    for (index, time) in [(7, 5), (7, 4), (5, 6), (5, 7)] {
        let old = events[index].at;
        events[index].at = time;
        assert_eq!(
            resolve(&events, 0..9, &(120..124)).err(),
            Some(Refusal::Lifetime)
        );
        events[index].at = old;
    }
    events[4].tid = 2;
    assert_eq!(
        resolve(&events, 0..9, &(120..124)).err(),
        Some(Refusal::Lifetime)
    );
}

#[test]
fn ambiguous_lifetimes_and_mappings() {
    for i in 0..8 {
        let mut events = fixture();
        let missing = events.remove(i);
        let expected = match missing.kind {
            Kind::Map { .. } => Refusal::Mapping,
            Kind::Generate { .. } | Kind::Deliver(_) => Refusal::SignalPair,
            _ => Refusal::Lifetime,
        };
        let refused = resolve(&events, 0..9, &(120..124));
        assert_eq!(refused.as_ref().err(), Some(&expected));
        assert_eq!(Summary::local(refused.ok()), "xcpu1 unavailable");
        events.insert(i, missing);
        assert!(resolve(&events, 0..9, &(120..124)).is_ok());
    }
    for kind in [
        Kind::Exec(true),
        Kind::Deliver(128),
        Kind::Fork,
        Kind::Map {
            memory: 440..500,
            offset: 0,
            exact: false,
        },
    ] {
        let mut events = fixture();
        events.push(Record {
            pid: 1,
            tid: 1,
            at: 4,
            kind,
        });
        assert!(resolve(&events, 0..9, &(120..124)).is_err());
    }
    let mut events = fixture();
    assert_eq!(
        resolve(&events, 2..9, &(120..124)).err(),
        Some(Refusal::Lifetime)
    );
    events[4].at = 5;
    assert_eq!(
        resolve(&events, 0..9, &(120..124)).err(),
        Some(Refusal::SignalPair)
    );
}

#[test]
fn reject_loss_truncation_and_throttling() {
    let meta = std::fs::metadata("Cargo.toml").unwrap();
    for tag in [2u32, 5, 6, 13, 999] {
        let mut b = [0u8; 40];
        b[..4].copy_from_slice(&tag.to_le_bytes());
        b[6] = 40;
        for n in 1..40 {
            assert_eq!(
                read(&b[..n], false, 1, &meta, None, &mut Vec::new()),
                Err(Refusal::Decode)
            );
        }
        let expected = match tag {
            2 | 13 => Refusal::Loss,
            5 | 6 => Refusal::Coverage,
            _ => Refusal::Decode,
        };
        assert_eq!(
            read(&b, false, 1, &meta, None, &mut Vec::new()),
            Err(expected)
        );
    }
}

#[test]
fn record_capacity_is_distinct_from_reported_loss() {
    let meta = std::fs::metadata("Cargo.toml").unwrap();
    let mut fork = [0u8; 48];
    fork[0] = 7;
    fork[6] = 48;
    let mut events = Vec::new();
    read(&fork.repeat(4096), false, 1, &meta, None, &mut events).unwrap();
    assert_eq!(
        read(&fork, false, 1, &meta, None, &mut events),
        Err(Refusal::Capacity)
    );
}

#[test]
fn reject_other_group_and_coalescing() {
    let mut b = [0; 88];
    b[0] = 1;
    b[4] = 2;
    b[24] = 52;
    b[36] = 24;
    b[44] = 128;
    b[64] = 2;
    b[68] = 1;
    b[80] = 7;
    assert!(sample(&b, false, 7, None).is_some());
    assert!(sample(&b, false, 8, None).is_none());
    b[72] = 2;
    assert!(sample(&b, false, 7, None).is_none());
    assert!(Invocation::new(UNIT, [0; 16]).is_none());
    assert!(Invocation::new("/user.slice", [1; 16]).is_none());
}

#[test]
fn only_adjacent_verified_kernel_frames_support_rt() {
    let sender = RtSender {
        send_signal_locked: 40..60,
        soft_return: 100,
        cpu_return: Some(104),
    };
    let check = |chain: &[i64], reference, code: u8| {
        let mut b = vec![0; 88];
        b[0] = 1;
        b[4] = 1;
        b[16] = chain.len() as u8;
        b[24] = 52;
        b[36] = 24;
        b[44] = code;
        b[64] = 1;
        b[68] = 1;
        b[80] = 7;
        b.splice(24..24, chain.iter().flat_map(|x| x.to_le_bytes()));
        match sample(&b, false, 7, reference)?.kind {
            Kind::Generate { rt, cpu, .. } => Some((rt, cpu)),
            _ => None,
        }
    };
    assert_eq!(
        check(&[-128, 44, 104], Some(&sender), 128),
        Some((false, true))
    );
    assert_eq!(
        check(&[-128, 44, 104], Some(&sender), 0),
        Some((false, false))
    );
    assert_eq!(
        check(&[-128, 44, 100, 44, 104], Some(&sender), 128),
        Some((false, false))
    );
    let check =
        |chain: &[i64], reference, code| check(chain, reference, code) == Some((true, false));
    assert!(check(&[-128, 44, 100, -512, 20], Some(&sender), 128));
    assert!(!check(&[-128, 44, 100], None, 128));
    assert!(!check(&[-128, 44, 100], Some(&sender), 0));
    for chain in [
        &[-128, 44, 104][..],
        &[-128, 44, 64, 100],
        &[-512, 44, 100],
        &[-512, -128, 44, 100],
    ] {
        assert!(!check(chain, Some(&sender), 128));
    }
}
