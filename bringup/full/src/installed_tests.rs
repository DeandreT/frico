// SPDX-License-Identifier: MIT
use super::{battery, installed_root};
use std::{env, fs, io, process, thread, time::Duration};

// The independent poll can fire on a worker thread. Never reboot the test host.
pub(crate) fn power_off(result: io::Result<()>) -> ! {
    eprintln!("power off: {}", result.unwrap_err());
    process::exit(85)
}

#[test]
fn installed_monitor() {
    if let Ok(case) = env::var("FRICO_TEST_INSTALLED_BATTERY") {
        let supply = std::path::Path::new("battery");
        fs::create_dir(supply).unwrap();
        if case == "early" {
            fs::write(supply.join("capacity"), "0").unwrap();
        } else if case == "boundary" {
            fs::write(supply.join("temp"), "590").unwrap();
            fs::write(supply.join("capacity"), "1").unwrap();
        }
        let result = installed_root(supply, || {
            assert_ne!(case, "early", "opened storage before initial check");
            if case == "blocked" {
                fs::write(supply.join("temp"), "591").unwrap();
                thread::sleep(Duration::from_secs(12));
                panic!("missed emergency during storage preparation");
            }
            if case == "error" {
                return Err(io::ErrorKind::InvalidData.into());
            }
            Ok("root".into())
        });
        if case == "error" {
            assert_eq!(result.err().unwrap().kind(), io::ErrorKind::InvalidData);
            return;
        }
        let (root, monitor) = result.unwrap();
        assert_eq!(root, "root");
        if case == "handoff" {
            fs::write(supply.join("capacity"), "0").unwrap();
        }
        battery::finish(Some(monitor));
        return;
    }
    let dir = env::temp_dir().join(format!("frico-battery-{}", process::id()));
    for (case, reason) in [
        ("early", "empty battery"),
        ("blocked", "battery above 59 C"),
        ("handoff", "empty battery"),
        ("missing", ""),
        ("boundary", ""),
        ("error", ""),
    ] {
        fs::create_dir(&dir).unwrap();
        let output = process::Command::new(env::current_exe().unwrap())
            .args(["installed_tests::installed_monitor", "--nocapture"])
            .env("FRICO_TEST_INSTALLED_BATTERY", case)
            .current_dir(&dir)
            .output()
            .unwrap();
        fs::remove_dir_all(&dir).unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        let code = if reason.is_empty() { 0 } else { 85 };
        assert_eq!(output.status.code(), Some(code), "{case}: {stderr}");
        if code != 0 {
            assert!(stderr.contains(&format!("power off: {reason}")), "{stderr}");
        }
    }
}
