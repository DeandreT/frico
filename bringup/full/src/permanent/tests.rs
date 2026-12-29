// SPDX-License-Identifier: MIT
use super::*;
use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};

fn run(edges: &[(u64, u16, bool)], prompts: &mut Vec<&'static str>, fail: bool) -> bool {
    let tick = Cell::new(0);
    let mut held = Some(DOWN);
    let mut edges = edges.iter().copied().peekable();
    gesture(
        || {
            let edge = edges.next_if(|e| e.0 == tick.get()).map(|(t, k, v)| {
                held = v.then_some(k);
                (k, v, t * 20_000)
            });
            Ok(Sample { held, edge })
        },
        || Ok(tick.get() * 20_000),
        || tick.set(tick.get() + 1),
        |color| {
            prompts.push(match color {
                CYAN => CYAN,
                MAGENTA => MAGENTA,
                WHITE => WHITE,
                _ => panic!(),
            });
            require(!fail)
        },
    )
    .is_ok()
}

const GOOD: [(u64, u16, bool); 3] = [(50, DOWN, false), (70, UP, true), (120, UP, false)];

#[test]
fn ordinary_boot_never_waits_or_prompts() {
    for held in [None, Some(UP), Some(POWER)] {
        assert!(
            gesture(
                || Ok(Sample { held, edge: None }),
                || panic!(),
                || panic!(),
                |_| panic!()
            )
            .is_err()
        );
    }
    assert!(checkpoint(Path::new("absent"), || false, |_| panic!()).is_none());
}

#[test]
fn cancellation_and_release_barriers() {
    for edges in [
        &GOOD[..0],
        &GOOD[..1],
        &GOOD[..2],
        &[(30, DOWN, false)],
        &[(50, DOWN, false), (51, UP, true), (120, UP, false)],
        &[(50, DOWN, false), (70, UP, true), (80, UP, false)],
        &[(50, DOWN, false), (70, POWER, true)],
        &[
            (50, DOWN, false),
            (70, UP, true),
            (120, UP, false),
            (130, DOWN, true),
        ],
    ] {
        assert!(!run(edges, &mut vec![], false));
    }
    assert!(!run(&GOOD, &mut vec![], true));
    for stamp in [1, 1_500_000] {
        let t = Cell::new(0);
        assert!(
            gesture(
                || Ok(if t.get() == 1_000_000 {
                    Sample {
                        held: None,
                        edge: Some((DOWN, false, stamp)),
                    }
                } else {
                    Sample {
                        held: Some(DOWN),
                        edge: None,
                    }
                }),
                || Ok(t.get()),
                || t.set(t.get() + 20_000),
                |_| Ok(())
            )
            .is_err()
        );
    }
}

#[test]
fn reject_lost_power_and_overlapping_events() {
    let mut s = Sample::default();
    let mut raw = [0; 24];
    raw[18] = 3;
    assert!(s.event(DOWN, &raw).is_err());
    raw[16] = 1;
    raw[18] = POWER as u8;
    assert!(s.event(POWER, &raw).is_err());
    raw[18] = UP as u8;
    raw[20] = 1;
    s.event(UP, &raw).unwrap();
    raw[18] = DOWN as u8;
    assert!(s.event(DOWN, &raw).is_err());
}

#[test]
fn led_contract() {
    let dir = std::env::temp_dir().join(format!("frico-led-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let mut touched = false;
    for (name, value) in [
        ("multi_index", "green red blue"),
        ("max_brightness", "511"),
        ("trigger", "[none] timer"),
    ] {
        fs::write(dir.join(name), value).unwrap();
    }
    assert!(show(&dir, CYAN, &mut touched).is_err());
    assert!(!touched);
    fs::write(dir.join("multi_index"), "red green blue\n").unwrap();
    show(&dir, CYAN, &mut touched).unwrap();
    assert!(touched);
    assert_eq!(
        fs::read_to_string(dir.join("multi_intensity")).unwrap(),
        "0 511 511\n"
    );
    clear(&dir).unwrap();
    assert_eq!(fs::read_to_string(dir.join("brightness")).unwrap(), "0\n");
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn confirmed_request_is_terminal() {
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    let mut prompts = vec![];
    let result = crate::installed_root(
        Path::new("absent"),
        || Err(io::ErrorKind::NotFound.into()),
        || {
            assert!(run(&GOOD, &mut prompts, false));
            Some(request(
                || true,
                |target| {
                    assert_eq!(target, c"bootloader");
                    CALLS.fetch_add(1, Ordering::SeqCst);
                    io::ErrorKind::PermissionDenied.into()
                },
            ))
        },
        || panic!("opened storage"),
    );
    assert_eq!(prompts, [CYAN, MAGENTA, WHITE]);
    assert_eq!(
        result.err().unwrap().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(CALLS.load(Ordering::SeqCst), 1);
    let _ = request(|| false, |_| panic!())();
}
