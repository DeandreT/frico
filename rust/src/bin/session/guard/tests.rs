// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

use super::*;
use std::fs;
use std::io::Read;
use std::process::Stdio;
use tempfile::tempdir;

#[test]
fn only_the_named_unit_is_supervised() {
    let tmp = tempdir().unwrap();
    let root = Root::open(tmp.path()).unwrap();
    let path = tmp.path().join("proc/self/cgroup");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    assert_eq!(in_unit(&root), None);
    for (group, expected) in [
        (
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/frico-pico4-monado.service\n",
            Some(true),
        ),
        ("0::/user.slice/session-3.scope\n", Some(false)),
        ("0::/frico-pico4-monado.service-other", Some(false)),
        ("", Some(false)),
        ("invalid", None),
    ] {
        fs::write(&path, group).unwrap();
        assert_eq!(in_unit(&root), expected);
    }
}

#[test]
fn restart_suspend_and_frozen_publication_use_awake_time() {
    let start = Instant::now();
    let at = |secs| start + Duration::from_secs(secs);
    let mut health = Health {
        last_good: start,
        stamp: None,
    };
    health.record(Sample::Protected(100.), start, 100.).unwrap();
    health.record(Sample::Unavailable, at(5), 105.).unwrap();
    // Stale pre-suspend data delivered after wake cannot renew protection.
    health
        .record(Sample::Protected(110.), at(10), 3710.)
        .unwrap();
    assert_eq!(health.last_good, start);
    health
        .record(Sample::Protected(3715.), at(15), 3715.)
        .unwrap();
    assert!(!health.expired(at(20)));
    health
        .record(Sample::Protected(3715.), at(20), 3720.)
        .unwrap();
    health.record(Sample::Unavailable, at(25), 3725.).unwrap();
    assert!(!health.expired(at(40) - Duration::from_nanos(1)));
    assert!(health.expired(at(40)));
}

#[test]
fn observes_live_fixture_services_battery_and_fan_state() {
    let tmp = tempdir().unwrap();
    let root = Root::open(tmp.path()).unwrap();
    let put = |name: &str, contents: &str| {
        let path = tmp.path().join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    };
    for (pid, unit, argv) in [
        (201, "fan", "/usr/bin/pico4-fan\0run\0"),
        (202, "battery-guard", "/usr/libexec/pico4/battery-guard\0"),
    ] {
        put(&format!("proc/{pid}/cmdline"), argv);
        put(&format!("proc/{pid}/status"), "State: S\n");
        put(
            &format!("proc/{pid}/cgroup"),
            &format!("0::/system.slice/pico4-{unit}.service"),
        );
    }
    let battery =
        |name: &str, value: &str| put(&format!("sys/class/power_supply/battery/{name}"), value);
    let fan = |fields: &str| {
        put(
            "run/pico4-fan/state.json",
            &format!(r#"{{"time":100,"pid":201,"error":null,"boost":true,{fields}}}"#),
        )
    };
    let sample = |now| power::sample(&root, Source::Fixture, || now);
    battery("capacity", "1");
    battery("temp", "590");
    fan(r#""sleep":false,"duty":100,"rpm":2900"#);
    for status in ["Charging", "Full", "Not charging", "Discharging"] {
        battery("status", status);
        assert!(matches!(sample(105.), Sample::Protected(_)));
    }
    assert!(matches!(sample(105.01), Sample::Unavailable));
    assert!(matches!(sample(94.99), Sample::Unavailable));
    for fields in [
        r#""sleep":true,"duty":0,"rpm":null"#,
        r#""sleep":false,"duty":30,"rpm":0"#,
        r#""sleep":false,"duty":30,"rpm":null"#,
    ] {
        fan(fields);
        assert!(matches!(sample(100.), Sample::Unavailable));
    }
    fan(r#""sleep":false,"duty":29,"rpm":0"#);
    battery("status", "Charging");
    assert!(matches!(sample(100.), Sample::Protected(_)));
    battery("temp", "");
    assert!(matches!(sample(100.), Sample::Unavailable));
    battery("temp", "580");
    assert!(matches!(sample(100.), Sample::Protected(_)));
    fs::remove_dir_all(tmp.path().join("proc/202")).unwrap();
    assert!(matches!(sample(100.), Sample::Unavailable));
    battery("capacity", "0");
    assert!(matches!(sample(100.), Sample::Dangerous));
    battery("capacity", "");
    battery("temp", "591");
    assert!(matches!(sample(100.), Sample::Dangerous));
}

fn sleeper() -> Child {
    Command::new("/bin/sleep").arg("20").spawn().unwrap()
}

#[test]
fn readiness_requires_live_service_identity_and_power() {
    let tmp = tempdir().unwrap();
    let path = tmp.path().join("notify");
    let socket = UnixDatagram::bind(&path).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut child = sleeper();
    let pid = Pid::from_child(&child);
    let listener = thread::spawn(move || {
        let mut buf = [0; 16];
        let n = socket.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"READY=1");
        kill_process(pid, Signal::TERM).unwrap();
    });
    let startup = Startup {
        checker: Command::new("/bin/true"),
        notify: Some(path.into_os_string()),
        deadline: Instant::now() + Duration::from_secs(4),
    };
    assert_eq!(
        supervise(
            &mut child,
            || Sample::Protected(wall()),
            READ_LIMIT,
            Some(startup)
        ),
        Ok(143)
    );
    listener.join().unwrap();
    assert_reaped(&child);
}

#[test]
fn pending_identity_never_masks_failure_or_notifies() {
    for (case, reason) in [
        ("rejected", "PICO 4 identity unavailable or rejected"),
        ("missing", "cannot launch identity client"),
        ("timeout", "Monado identity timed out"),
        ("exited", "Monado exited before readiness"),
        ("danger", "battery empty or above 59 C"),
        ("notify", "missing readiness socket"),
    ] {
        let tmp = tempdir().unwrap();
        let path = tmp.path().join("notify");
        let socket = UnixDatagram::bind(&path).unwrap();
        socket.set_nonblocking(true).unwrap();
        let mut child = if case == "exited" {
            Command::new("/bin/true").spawn().unwrap()
        } else {
            sleeper()
        };
        let mut checker = Command::new("/bin/sleep");
        checker.arg("20");
        let checker = match case {
            "rejected" => Command::new("/bin/false"),
            "missing" => Command::new(tmp.path().join("missing")),
            "notify" => Command::new("/bin/true"),
            _ => checker,
        };
        let startup = Startup {
            checker,
            notify: (case != "notify").then(|| path.into_os_string()),
            deadline: Instant::now()
                + Duration::from_millis(if case == "timeout" { 350 } else { 3000 }),
        };
        let mut checker = None;
        let result = watch(
            &mut child,
            move || {
                if case == "danger" {
                    Sample::Dangerous
                } else {
                    Sample::Protected(wall())
                }
            },
            READ_LIMIT,
            Some(startup),
            &mut checker,
        );
        assert!(stop(&mut child, checker.as_mut()));
        assert_eq!(result, Err(reason), "{case}");
        assert_reaped(&child);
        if let Some(client) = checker {
            assert_reaped(&client);
        }
        assert_eq!(
            socket.recv(&mut [0; 16]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}

fn assert_reaped(child: &Child) {
    use rustix::process::{WaitOptions, waitpid};
    assert!(matches!(
        waitpid(Some(Pid::from_child(child)), WaitOptions::NOHANG),
        Err(rustix::io::Errno::CHILD)
    ));
}

#[test]
fn foreground_exit_is_reaped_and_propagated() {
    let mut child = Command::new("/bin/sh")
        .args(["-c", "exit 73"])
        .spawn()
        .unwrap();
    assert_eq!(
        supervise(&mut child, || Sample::Unavailable, READ_LIMIT, None),
        Ok(73)
    );
    assert_reaped(&child);
    assert_eq!(child.try_wait().unwrap().unwrap().code(), Some(73));
}

#[test]
fn dangerous_sample_escalates_only_for_resistant_child() {
    let mut child = Command::new("/bin/sh")
        .args(["-c", "trap '' TERM; printf x; exec /bin/sleep 20"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdout.take().unwrap().read_exact(&mut [0]).unwrap();
    let mut unrelated = sleeper();
    let start = Instant::now();
    let result = supervise(&mut child, || Sample::Dangerous, READ_LIMIT, None);
    let survived = unrelated.try_wait().unwrap().is_none();
    let _ = unrelated.kill();
    unrelated.wait().unwrap();
    assert!(survived);
    assert!(result.is_err());
    assert!(start.elapsed() < Duration::from_secs(10));
    assert_reaped(&child);
    assert_eq!(child.try_wait().unwrap().unwrap().signal(), Some(9));
}

#[test]
fn blocked_reader_is_never_replaced_or_joined() {
    let (release, blocked) = mpsc::channel();
    let (started, calls) = mpsc::channel();
    let mut child = sleeper();
    let result = supervise(
        &mut child,
        move || {
            started.send(()).unwrap();
            let _ = blocked.recv_timeout(Duration::from_secs(5));
            Sample::Unavailable
        },
        Duration::from_millis(300),
        None,
    );
    release.send(()).unwrap();
    assert_eq!(calls.into_iter().count(), 1);
    assert_eq!(result, Err("protection read timed out"));
    assert_reaped(&child);
    assert_eq!(child.try_wait().unwrap().unwrap().signal(), Some(15));
}
