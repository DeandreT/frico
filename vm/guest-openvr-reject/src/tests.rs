// SPDX-License-Identifier: MIT
use super::*;

fn diagnostic(case: &Case) -> Vec<u8> {
    format!(
        "No CAP_SYS_NICE\n[gamescope] [\x1b[0;31mError\x1b[0m] \x1b[0;37mopenvr:\x1b[0m Unable to init VR runtime: {} ({})\n\nFailed to create backend.\n",
        case.description, case.code
    ).into_bytes()
}

fn packet(pid: u32) -> Vec<u8> {
    let mut record = pid.to_le_bytes().to_vec();
    record.extend(b"IVRClientCore_003\0");
    record.resize(24, 0);
    record
}

#[test]
fn six_distinct_states() {
    assert_eq!(
        CASES.each_ref().map(|x| x.code),
        [110, 100, 101, 102, 104, 105]
    );
    assert_eq!(CASES[0].registry(), None);
    assert_eq!(CASES[5].registry().as_deref(), Some(DEFAULT));
    assert!(
        CASES[1]
            .registry()
            .unwrap()
            .contains("\"/opt/absent\", \"/opt/steamvr\"")
    );
    for case in &CASES {
        let calls = if case.code == 105 { packet(9) } else { vec![] };
        for other in &CASES {
            assert_eq!(
                case.qualify(1, &diagnostic(other), 9, &calls).is_ok(),
                case.code == other.code
            );
        }
        assert!(
            case.qualify(1, b"Failed to create backend.\n", 9, &calls)
                .is_err()
        );
        for bad in [0, 2, 124, 137, 139] {
            assert!(case.qualify(bad, &diagnostic(case), 9, &calls).is_err());
        }
        let log = diagnostic(case);
        assert!(case.qualify(1, &log.repeat(2), 9, &calls).is_err());
        assert!(case.qualify(1, &log[..log.len() - 3], 9, &calls).is_err());
        if case.code != 105 {
            assert!(case.qualify(1, &log, 9, &packet(9)).is_err());
        }
    }
}

#[test]
fn require_exact_request_from_this_child() {
    let case = &CASES[5];
    let log = diagnostic(case);
    let good = packet(42);
    for length in 0..good.len() {
        assert!(case.qualify(1, &log, 42, &good[..length]).is_err());
    }
    for i in 0..good.len() {
        let mut changed = good.clone();
        changed[i] ^= 1;
        assert!(case.qualify(1, &log, 42, &changed).is_err());
    }
    assert!(case.qualify(1, &log, 42, &good.repeat(2)).is_err());
}

#[test]
fn pipe_requires_eof_and_caps_output() {
    let (mut reader, mut writer) = Channel::open(24).unwrap();
    writer.write_all(&packet(9)).unwrap();
    assert!(!reader.drain().unwrap());
    writer.write_all(b"!").unwrap();
    assert_eq!(reader.drain(), Err("output_limit"));
    drop(writer);
    assert!(reader.drain().unwrap());
}

#[test]
fn synthetic_child() {
    let Ok(mode) = std::env::var("REJECTION_TEST_CHILD") else {
        return;
    };
    match mode.as_str() {
        "timeout" => std::thread::sleep(Duration::from_secs(5)),
        "flood" => io::stderr().write_all(&vec![b'x'; LIMIT + 1]).unwrap(),
        "reply" => {
            let record = packet(std::process::id());
            // SAFETY: only this synthetic child receives fd 198 from supervise.
            assert_eq!(
                unsafe { libc::write(198, record.as_ptr().cast(), record.len()) },
                24
            );
            io::stderr().write_all(&diagnostic(&CASES[5])).unwrap();
        }
        _ => panic!("unexpected synthetic mode"),
    }
    std::process::exit(1);
}

fn fixture(mode: &str) -> Command {
    let mut cmd = command(std::env::current_exe().unwrap().to_str().unwrap());
    cmd.args(["--exact", "tests::synthetic_child", "--nocapture"])
        .env("REJECTION_TEST_CHILD", mode);
    cmd
}

#[test]
fn supervise_private_fixture() {
    let reply = supervise(fixture("reply"), Duration::from_secs(3)).unwrap();
    let name = CASES[5]
        .qualify(reply.status, &reply.log, reply.pid, &reply.calls)
        .unwrap();
    assert_eq!(name, Some("IVRClientCore_003"));
    assert_eq!(name.unwrap().as_ptr(), reply.calls[4..].as_ptr());
    assert!(matches!(
        supervise(fixture("flood"), Duration::from_secs(3)),
        Err("output_limit")
    ));
    assert!(matches!(
        supervise(fixture("timeout"), Duration::from_millis(150)),
        Err("timeout")
    ));
}

#[test]
fn real_dispatch_rejects_test_context() {
    let mut out = Vec::new();
    assert_eq!(run(&mut out), Err("identity"));
    assert!(out.is_empty());
}

#[test]
fn exact_text_and_backend_scope() {
    let log = b"[gamescope] [Error] openvr: Unable to init VR runtime: Installation path could not be located (110)\nFailed to create backend.\n";
    assert_eq!(CASES[0].qualify(1, log, 9, &[]), Ok(None));
    for bad in ["another", "not-openvr", "OPENVR"] {
        let changed = String::from_utf8_lossy(log).replace("openvr", bad);
        assert_eq!(
            CASES[0].qualify(1, changed.as_bytes(), 9, &[]),
            Err("diagnostic")
        );
    }
}
