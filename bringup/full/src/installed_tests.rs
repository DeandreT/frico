// SPDX-License-Identifier: MIT
use super::{battery, installed_cooling, installed_root};
use std::io::{Read, Write};
use std::os::fd::FromRawFd;
use std::os::unix::fs::{MetadataExt, symlink};
use std::path::Path;
use std::{env, fs, io, process, thread, time::Duration};

// The independent poll can fire on a worker thread. Never reboot the test host.
pub(crate) fn power_off(result: io::Result<()>) -> ! {
    eprintln!("power off: {}", result.unwrap_err());
    process::exit(85)
}

// Run in the private child directory. Only this PTY can pass the device check.
fn handover(supply: &'static Path) {
    let (mut master, mut slave) = (-1, -1);
    // SAFETY: openpty initializes both descriptors, each taken exactly once.
    let (mut peer, held) = unsafe {
        assert_eq!(
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null()
            ),
            0
        );
        (fs::File::from_raw_fd(master), fs::File::from_raw_fd(slave))
    };
    let node: &'static Path = fs::read_link(format!("/proc/self/fd/{slave}"))
        .unwrap()
        .leak();
    let id = held.metadata().unwrap().rdev();
    let tty = Path::new("sys/bus/platform/devices/984000.serial/tty/ttyHS1");
    fs::create_dir_all(tty).unwrap();
    fs::write(
        tty.join("dev"),
        format!("{}:{}", libc::major(id), libc::minor(id)),
    )
    .unwrap();
    fs::create_dir_all("sys/class/tty").unwrap();
    symlink(tty.canonicalize().unwrap(), "sys/class/tty/ttyHS1").unwrap();
    fs::create_dir_all("sys/firmware/devicetree/base").unwrap();
    let dt = "sys/firmware/devicetree/base/compatible";
    fs::write(dt, b"other\0").unwrap();
    let ready = |ms| {
        let mut p = libc::pollfd {
            fd: master,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: p describes one live PTY master.
        unsafe { libc::poll(&mut p, 1, ms) }
    };
    let (_, monitor, worker) = installed_root(
        supply,
        || installed_cooling(Path::new("sys"), node),
        #[cfg(feature = "permanent-return")]
        || None,
        || {
            assert_eq!(ready(350), 0, "issued a command on the wrong board");
            fs::write(dt, b"pico,phoenix\0qcom,sm8250\0").unwrap();
            assert_eq!(ready(3000), 1);
            let mut frame = [0; 6];
            peer.read_exact(&mut frame).unwrap();
            assert_eq!(frame, [0xa0, 14, 0, 100, 0, 0xa0 ^ 14 ^ 100]);
            peer.write_all(&[0x79]).unwrap();
            assert_eq!(ready(3000), 1);
            peer.read_exact(&mut frame).unwrap();
            assert_eq!(frame, [0xa0, 16, 0, 0, 0, 0xb0]);
            // Leave the RPM reply pending during handoff.
            Ok("root".into())
        },
    )
    .unwrap();
    worker.unwrap().stop().unwrap();
    held.try_lock().unwrap();
    drop(held);
    assert_eq!(ready(1000), 1, "worker still owns the UART");
    // The old slave is closed, with no queued zero duty or other command.
    assert_eq!(
        peer.read(&mut [0; 6]).unwrap_err().raw_os_error(),
        Some(libc::EIO)
    );
    let mut next = fs::File::options().write(true).open(node).unwrap();
    next.try_lock().unwrap();
    next.write_all(b"next").unwrap();
    assert_eq!(ready(1000), 1);
    let mut data = [0; 4];
    peer.read_exact(&mut data).unwrap();
    assert_eq!(&data, b"next");
    battery::finish(Some(monitor));
}

#[test]
fn installed_monitor() {
    if let Ok(case) = env::var("FRICO_TEST_INSTALLED_BATTERY") {
        let supply = std::path::Path::new("battery");
        fs::create_dir(supply).unwrap();
        if case == "uart" {
            return handover(supply);
        }
        if case == "early" {
            fs::write(supply.join("capacity"), "0").unwrap();
        } else if case == "boundary" {
            fs::write(supply.join("temp"), "590").unwrap();
            fs::write(supply.join("capacity"), "1").unwrap();
        }
        let unavailable = || {
            assert_ne!(case, "early", "started cooling before initial check");
            Err(io::ErrorKind::WouldBlock.into())
        };
        let result = installed_root(
            supply,
            unavailable,
            #[cfg(feature = "permanent-return")]
            || {
                if case == "confirmed-hot" {
                    fs::write(supply.join("temp"), "591").unwrap();
                    return Some(Box::new(|| panic!("restarted during emergency")));
                }
                None
            },
            || {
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
            },
        );
        if case == "error" {
            assert_eq!(result.err().unwrap().kind(), io::ErrorKind::InvalidData);
            return;
        }
        let (root, monitor, fan) = result.unwrap();
        assert!(fan.is_none());
        assert_eq!(root, "root");
        if case == "handoff" {
            fs::write(supply.join("capacity"), "0").unwrap();
        }
        battery::finish(Some(monitor));
        return;
    }
    let dir = env::temp_dir().join(format!("frico-battery-{}", process::id()));
    for (case, reason) in [
        #[cfg(feature = "permanent-return")]
        ("confirmed-hot", "battery above 59 C"),
        ("early", "empty battery"),
        ("blocked", "battery above 59 C"),
        ("handoff", "empty battery"),
        ("uart", ""),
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
