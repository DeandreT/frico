// SPDX-License-Identifier: MIT
//! Only used by the disposable standalone guest. No test interface in either installed ELF.
use super::{UID, assert_case, heartbeat, launcher, mount_groups};
use std::fs;
use std::io::{ErrorKind, IoSliceMut, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{AncillaryData, SocketAncillary, UnixDatagram, UnixListener};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio, id};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::sleep;
use std::time::{Duration, Instant};

const SERVICE: &str = "/usr/bin/monado-service";
const CLIENT: &str = "/usr/libexec/frico/pico4-xr-identity";
const DIR: &str = "/run/user/1000";
const NOTIFY: &str = "/run/ready.sock";
const IPC: &str = "monado_comp_ipc";
const TEMP: &str = "/sys/class/power_supply/battery/temp";
const TICK: Duration = Duration::from_millis(20);
const GOOD: &str = "pico4_monado_identity";
const CASES: &[(&str, &str, &str)] = &[
    ("ready-hot", GOOD, "11"),
    ("orientation", "pico4_orientation_only", "10"),
    ("position", "pico4_position_only", "01"),
    ("neither", "pico4_neither", "00"),
    ("simulated", "monado_simulated_hmd", "11"),
    ("missing", "monado_sys_props_error", "error"),
    ("wrong-peer", GOOD, "11"),
    ("pending-hot", GOOD, "11"),
    ("timeout", GOOD, "11"),
];

unsafe extern "C" {
    fn setsockopt(fd: i32, level: i32, opt: i32, value: *const i32, length: u32) -> i32;
    fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize;
}

static TERM: AtomicBool = AtomicBool::new(false);
extern "C" fn terminate(_: i32) {
    TERM.store(true, Ordering::Relaxed);
}

fn publish(name: &str, text: &str) {
    let tmp = format!("{name}.tmp");
    fs::write(&tmp, text).unwrap();
    fs::rename(tmp, name).unwrap();
}

// Reached only through the installed wrapper's exec, except the independent
// same-UID listener PID 1 starts after preflight in the wrong-peer control.
pub fn service() {
    assert!(id() != 1 && Path::new("/readiness-proof").exists());
    assert!(std::env::var_os("NOTIFY_SOCKET").is_none());
    assert_eq!(std::env::var("XDG_RUNTIME_DIR").unwrap(), DIR);
    std::env::set_current_dir(DIR).unwrap();
    let alternate = std::env::args().nth(1).as_deref() == Some("--alternate");
    if !alternate {
        assert_eq!(std::env::args().count(), 1);
        assert_eq!(std::env::var("PICO4_SLAM_BACKEND").unwrap(), "basalt");
        assert_eq!(std::env::var("SIMULATED_ENABLE").unwrap(), "false");
        for (key, expected) in [
            ("XRT_COMPOSITOR_FORCE_VK_DISPLAY", "0"),
            ("XRT_COMPOSITOR_PREFERRED_IMAGE_COUNT", "3"),
            ("XRT_COMPOSITOR_COMPUTE", "0"),
        ] {
            assert_eq!(std::env::var(key).unwrap(), expected);
        }
        assert_ne!(unsafe { signal(15, terminate) }, usize::MAX);
        publish("service", &id().to_string());
    }
    let start = Instant::now();
    let wait = || {
        assert!(start.elapsed() < Duration::from_secs(80));
        sleep(TICK);
    };
    if alternate || !Path::new("/run/wrong-peer").exists() {
        // Bind at the final absolute path: the production checker verifies
        // getpeername byte for byte. No auxiliary probe connection.
        let listener = UnixListener::bind(format!("{DIR}/{IPC}")).unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut stream = loop {
            match listener.accept() {
                Ok((s, _)) => break s,
                Err(e) if e.kind() == ErrorKind::WouldBlock => wait(),
                Err(e) => panic!("accept: {e}"),
            }
        };
        let cred = stream.peer_cred().unwrap();
        assert_eq!((cred.uid, cred.gid), (UID, UID));
        stream
            .set_read_timeout(Some(Duration::from_secs(8)))
            .unwrap();
        let mut buf = [0; 128];
        stream.read_exact(&mut buf).unwrap();
        let report = std::str::from_utf8(&buf).unwrap().trim_end_matches('\0');
        publish("peer", &format!("{} {} {report}", id(), cred.pid.unwrap()));
        while !Path::new("/run/release").exists() && !TERM.load(Ordering::Relaxed) {
            wait();
        }
        if !TERM.load(Ordering::Relaxed) {
            stream.write_all(b"G").unwrap();
            if alternate {
                while !Path::new("destroyed").exists() {
                    wait();
                }
                return;
            }
        } else {
            // Pending fault: keep the stream open until the supervisor has
            // reaped the blocked checker. EOF must never cause its exit.
            let client = format!("/kernel-proc/{}", cred.pid.unwrap());
            while Path::new(&client).try_exists().unwrap() {
                wait();
            }
            drop(stream);
        }
    }
    while !TERM.load(Ordering::Relaxed) {
        wait();
    }
    publish("term", &id().to_string());
}

fn receiver(socket: &UnixDatagram) {
    // Linux SOL_SOCKET, SO_PASSCRED. The descriptor remains owned by socket.
    assert_eq!(unsafe { setsockopt(socket.as_raw_fd(), 1, 16, &1, 4) }, 0);
    socket.set_nonblocking(true).unwrap();
}

fn notification(socket: &UnixDatagram, pid: u32) -> bool {
    receive(socket, (pid as i32, UID, UID))
}

fn receive(socket: &UnixDatagram, expected: (i32, u32, u32)) -> bool {
    let mut msg = [0; 32];
    let mut control = [0; 128];
    let mut aux = SocketAncillary::new(&mut control);
    let (size, truncated) =
        match socket.recv_vectored_with_ancillary(&mut [IoSliceMut::new(&mut msg)], &mut aux) {
            Ok(data) => data,
            Err(e) if e.kind() == ErrorKind::WouldBlock => return false,
            Err(e) => panic!("notify: {e}"),
        };
    assert!(!truncated && !aux.truncated());
    assert_eq!(&msg[..size], b"READY=1");
    let mut messages = aux.messages();
    let AncillaryData::ScmCredentials(mut creds) = messages.next().unwrap().unwrap() else {
        panic!("missing notification credentials");
    };
    let c = creds.next().unwrap();
    assert_eq!((c.get_pid(), c.get_uid(), c.get_gid()), expected);
    assert!(creds.next().is_none() && messages.next().is_none());
    true
}

fn live(pid: u32, parent: u32, exe: &str) {
    let proc = Path::new("/kernel-proc").join(pid.to_string());
    assert_eq!(fs::read_link(proc.join("exe")).unwrap(), Path::new(exe));
    let status = fs::read_to_string(proc.join("status")).unwrap();
    assert!(status.contains(&format!("PPid:\t{parent}\n")));
    assert!(status.contains("Uid:\t1000\t1000\t1000\t1000\n"));
    assert_eq!(
        fs::read_to_string(proc.join("cgroup")).unwrap(),
        "0::/frico-pico4-monado.service\n"
    );
}

fn check_maps(maps: &str) {
    for lib in [
        "ld-linux-aarch64.so.1",
        "libc.so.6",
        "libdl.so.2",
        "libopenxr_loader.so.1.1.53",
        "libjsoncpp.so.26",
        "libstdc++.so.6.0.34",
        "libgcc_s.so.1",
        "libm.so.6",
        "libopenxr_monado.so",
    ] {
        assert!(
            maps.lines()
                .any(|l| l.ends_with(&format!(" /usr/lib/{lib}"))),
            "missing mapping {lib}"
        );
    }
}

fn until(mut condition: impl FnMut() -> bool, seconds: u64) {
    let start = Instant::now();
    let mut refreshed = start;
    while !condition() {
        assert!(
            start.elapsed() < Duration::from_secs(seconds),
            "fixture timeout"
        );
        if refreshed.elapsed() >= Duration::from_secs(1) {
            heartbeat();
            refreshed = Instant::now();
        }
        sleep(TICK);
    }
}

fn run(group: &Path, case: &str, profile: &str, flags: &str) {
    let pending = case == "pending-hot";
    let timeout = case == "timeout";
    let ready = case == "ready-hot";
    let wrong = case == "wrong-peer";
    fs::write(TEMP, "300\n").unwrap();
    fs::write("/run/profile", profile).unwrap();
    if wrong {
        fs::write("/run/wrong-peer", "").unwrap();
    }
    let notify = UnixDatagram::bind(NOTIFY).unwrap();
    receiver(&notify);
    fs::set_permissions(NOTIFY, fs::Permissions::from_mode(0o622)).unwrap();
    fs::write(group.join("cgroup.procs"), "0").unwrap();
    let started = Instant::now();
    let mut helper = launcher(&[])
        .env("NOTIFY_SOCKET", NOTIFY)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    fs::write("/groups/cgroup.procs", "0").unwrap();
    let supervisor = helper.id();
    let wait_for = |helper: &mut Child, file: &str| {
        until(
            || {
                if let Some(status) = helper.try_wait().unwrap() {
                    let mut detail = String::new();
                    helper
                        .stderr
                        .take()
                        .unwrap()
                        .take(2048)
                        .read_to_string(&mut detail)
                        .unwrap();
                    panic!("early exit: {case} {status} {detail}");
                }
                assert!(!notification(&notify, supervisor), "early READY: {case}");
                Path::new(file).try_exists().unwrap()
            },
            12,
        );
    };
    wait_for(&mut helper, "service");
    let service: u32 = fs::read_to_string("service").unwrap().parse().unwrap();
    let other = wrong.then(|| {
        Command::new(SERVICE)
            .arg("--alternate")
            .env_clear()
            .env("XDG_RUNTIME_DIR", DIR)
            .uid(UID)
            .gid(UID)
            .spawn()
            .unwrap()
    });
    wait_for(&mut helper, "peer");
    let peer = fs::read_to_string("peer").unwrap();
    let mut fields = peer.split_whitespace();
    let listener = fields.next().unwrap().parse::<u32>().unwrap();
    let client = fields.next().unwrap().parse::<u32>().unwrap();
    assert_eq!(listener, other.as_ref().map_or(service, Child::id));
    assert_eq!(listener != service, wrong);
    assert_eq!(fields.collect::<Vec<_>>(), [profile, flags]);
    live(service, supervisor, SERVICE);
    live(client, supervisor, CLIENT);
    check_maps(&fs::read_to_string(format!("/kernel-proc/{client}/maps")).unwrap());
    let env = fs::read(format!("/kernel-proc/{client}/environ")).unwrap();
    assert!(
        env.split(|c| *c == 0)
            .any(|v| v == format!("FRICO_SERVICE_PID={service}").as_bytes())
    );
    assert!(
        !env.split(|c| *c == 0)
            .any(|v| v.starts_with(b"NOTIFY_SOCKET="))
    );
    sleep(Duration::from_millis(300));
    assert!(!notification(&notify, supervisor));
    if !pending && !timeout {
        fs::write("/run/release", "").unwrap();
    }
    if ready {
        until(
            || {
                assert!(helper.try_wait().unwrap().is_none());
                notification(&notify, supervisor)
            },
            10,
        );
        assert!(
            !Path::new(&format!("/kernel-proc/{client}"))
                .try_exists()
                .unwrap()
        );
    }
    if ready || pending {
        live(service, supervisor, SERVICE);
        if pending {
            live(client, supervisor, CLIENT);
        }
        fs::write(TEMP, "600\n").unwrap();
    }
    until(
        || {
            assert!(!notification(&notify, supervisor));
            helper.try_wait().unwrap().is_some()
        },
        if timeout { 72 } else { 16 },
    );
    let reason = if timeout {
        assert!(started.elapsed() >= Duration::from_secs(60));
        "Monado identity timed out"
    } else if ready || pending {
        "battery empty or above 59 C"
    } else {
        "PICO 4 identity unavailable or rejected"
    };
    let output = helper.wait_with_output().unwrap();
    assert_case(
        &output,
        2,
        &[],
        &[&format!("Standalone session stopped: {reason}")],
        false,
    );
    if let Some(mut child) = other {
        until(|| child.try_wait().unwrap().is_some(), 2);
        assert!(child.wait().unwrap().success());
    }
    assert!(!notification(&notify, supervisor));
    assert_eq!(fs::read_to_string("term").unwrap(), service.to_string());
    if pending || timeout {
        assert!(!Path::new("destroyed").try_exists().unwrap());
    } else {
        assert_eq!(fs::read_to_string("destroyed").unwrap(), client.to_string());
        fs::remove_file("/run/release").unwrap();
        fs::remove_file("destroyed").unwrap();
    }
    for pid in [service, client, supervisor, listener] {
        assert!(
            !Path::new(&format!("/kernel-proc/{pid}"))
                .try_exists()
                .unwrap()
        );
    }
    assert!(
        fs::read_to_string(group.join("cgroup.procs"))
            .unwrap()
            .is_empty()
    );
    if wrong {
        fs::remove_file("/run/wrong-peer").unwrap();
    }
    for file in [NOTIFY, IPC, "service", "peer", "term"] {
        fs::remove_file(file).unwrap();
    }
    println!(
        "FRICO_GUEST_DURATION {case} {}ms",
        started.elapsed().as_millis()
    );
    let cause = if timeout {
        "timeout"
    } else if ready || pending {
        "battery"
    } else {
        "identity"
    };
    println!(
        "FRICO_ARM64_EVIDENCE supervisor={supervisor} service={service} listener={listener} client={client} uid=1000 loader=1.1.53 profile={profile} flags={flags} ready={} cause={cause} term=1 empty=1",
        u8::from(ready)
    );
    println!("FRICO_ARM64_CASE {case}");
}

pub fn verify() {
    let group = mount_groups();
    std::env::set_current_dir(DIR).unwrap();
    for &(case, profile, flags) in CASES {
        println!("FRICO_ARM64_BEGIN {case}");
        run(group, case, profile, flags);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;

    #[test]
    fn credentials_and_exact_datagram() {
        let tx = UnixDatagram::unbound().unwrap();
        let path = std::env::temp_dir().join(format!("notify-{}", id()));
        let rx = UnixDatagram::bind(&path).unwrap();
        receiver(&rx);
        let (a, _b) = UnixStream::pair().unwrap();
        let c = a.peer_cred().unwrap();
        let expected = (id() as i32, c.uid, c.gid);
        assert_eq!(c.pid, Some(expected.0));
        assert!(!receive(&rx, expected));
        // Use send_to as the production sender does, without a connected
        // datagram socket's implicit peer address.
        tx.send_to(b"READY=1", &path).unwrap();
        assert!(receive(&rx, expected));
        for (data, pid) in [(b"READY=0", expected.0), (b"READY=1", expected.0 + 1)] {
            tx.send_to(data, &path).unwrap();
            assert!(std::panic::catch_unwind(|| receive(&rx, (pid, c.uid, c.gid))).is_err());
        }
        fs::remove_file(path).unwrap();
    }
}
