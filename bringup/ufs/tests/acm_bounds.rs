// SPDX-License-Identifier: MIT
#[path = "../src/preservation_transport.rs"]
mod acm;

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::process::Command;
use std::time::Duration;

fn limits() -> acm::Limits {
    acm::Limits {
        greeting: Duration::from_secs(1),
        total: Duration::from_secs(3),
        idle: Duration::from_millis(300),
        receipt: Duration::from_secs(1),
    }
}

#[test]
fn early_receipt() {
    let (device, mut host) = UnixStream::pair().unwrap();
    host.write_all(acm::START).unwrap();
    host.write_all(b".").unwrap();
    let (phase, error) = acm::session(
        &File::from(OwnedFd::from(device)),
        limits(),
        |_| panic!(),
        |mut port| port.write_all(b"not yet complete"),
    )
    .unwrap_err();
    assert!(matches!(phase, acm::Phase::Stream));
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
}

#[test]
fn bounded_output() {
    // Run the non-returning shutdown action only in an isolated test child.
    let Ok(case) = std::env::var("FRICO_ACM_CHILD") else {
        for mode in ["blocked", "stuck", "total"] {
            let status = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "bounded_output"])
                .env("FRICO_ACM_CHILD", mode)
                .status()
                .unwrap();
            assert_eq!(status.code(), Some(42), "{mode}");
        }
        return;
    };
    let (device, mut host) = UnixStream::pair().unwrap();
    host.write_all(acm::START).unwrap();
    let mut budget = limits();
    if case == "total" {
        budget.total = Duration::from_millis(400);
        budget.idle = Duration::from_secs(2);
    }
    let start = std::time::Instant::now();
    let outcome = acm::session(
        &File::from(OwnedFd::from(device)),
        budget,
        |phase| {
            std::process::exit(if matches!(phase, acm::Phase::Stream) {
                42
            } else {
                43
            })
        },
        |mut port| match case.as_str() {
            "blocked" => port.write_all(&vec![7; 4 << 20]),
            "stuck" => {
                std::thread::park_timeout(Duration::from_secs(2));
                panic!("watchdog did not interrupt a stuck sender");
            }
            "total" => loop {
                port.write_all(b"a")?;
                host.read_exact(&mut [0])?;
                if start.elapsed() > Duration::from_secs(1) {
                    panic!("total extended");
                }
            },
            _ => panic!("unexpected test mode"),
        },
    );
    if let Err((acm::Phase::Stream, e)) = outcome
        && e.kind() == std::io::ErrorKind::TimedOut
        && case == "total"
    {
        std::process::exit(42);
    }
    panic!("missing independent shutdown");
}
