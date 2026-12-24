// SPDX-License-Identifier: MIT

use crate::{
    cases, evidence,
    process::Process,
    workspace::{self, CaseDir},
};
use std::{
    env, fs,
    io::{self, Write},
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::{Duration, Instant},
};

const START: Duration = Duration::from_secs(3);
const GRACE: Duration = Duration::from_millis(300);

struct Fixture {
    root: CaseDir,
    binary: PathBuf,
    runner: Option<PathBuf>,
    uid: u32,
}

impl Fixture {
    fn new() -> Self {
        let uid = workspace::uid();
        assert_ne!(uid, 0, "fixture must run unprivileged");
        let binary = PathBuf::from(
            env::var_os("GUEST_XR_FIXTURE").expect("build the lifecycle-fixture example"),
        );
        let runner = env::var_os("GUEST_XR_FIXTURE_RUNNER").map(PathBuf::from);
        let root = CaseDir::create(&env::temp_dir(), "guest-xr-fixture", uid).unwrap();
        Self {
            root,
            binary,
            runner,
            uid,
        }
    }

    fn case(&self) -> CaseDir {
        CaseDir::create(self.root.path(), "case", self.uid).unwrap()
    }

    fn command(&self, dir: &CaseDir, mode: &str) -> Command {
        let mut command = if let Some(runner) = &self.runner {
            let mut cmd = Command::new(runner);
            cmd.arg(&self.binary);
            cmd
        } else {
            Command::new(&self.binary)
        };
        command.current_dir(dir.path()).env_clear().arg(mode);
        command
    }

    fn executable(&self) -> PathBuf {
        fs::canonicalize(self.runner.as_ref().unwrap_or(&self.binary)).unwrap()
    }

    fn wait(&self, child: &Process, dir: &CaseDir, limit: Duration) -> io::Result<()> {
        cases::wait_ready(
            child,
            &dir.path().join("monado_comp_ipc"),
            &self.executable(),
            self.uid,
            limit,
        )
    }
}

#[test]
fn service_readiness_is_distinct_from_early_exit_and_timeout() {
    let f = Fixture::new();
    let dir = f.case();
    let (mut child, _idle) = cases::start_service(&mut f.command(&dir, "service"), &dir).unwrap();
    f.wait(&child, &dir, START).unwrap();
    cases::stop_service(&mut child, GRACE).unwrap();
    let path = dir.path().to_path_buf();
    drop(dir);
    assert!(!path.exists());

    for (mode, err) in [
        ("exit", "exited before readiness"),
        ("exit-after-socket", "exited before"),
        ("wait", "readiness deadline"),
    ] {
        let dir = f.case();
        let mut cmd = f.command(&dir, mode);
        if mode == "exit" {
            cmd.arg("0");
        }
        let (mut child, _idle) = cases::start_service(&mut cmd, &dir).unwrap();
        assert!(
            f.wait(&child, &dir, Duration::from_millis(700))
                .unwrap_err()
                .to_string()
                .contains(err)
        );
        cases::stop_service(&mut child, GRACE).unwrap();
    }
}

#[test]
fn wrong_executable_and_forced_service_stop_are_rejected() {
    let f = Fixture::new();
    let dir = f.case();
    let (mut child, _idle) =
        cases::start_service(&mut f.command(&dir, "service-ignore-term"), &dir).unwrap();
    f.wait(&child, &dir, START).unwrap();
    let err = cases::wait_ready(
        &child,
        &dir.path().join("monado_comp_ipc"),
        Path::new("/wrong"),
        f.uid,
        START,
    )
    .unwrap_err();
    assert!(err.to_string().contains("socket owner or executable"));
    let err = cases::stop_service(&mut child, GRACE).unwrap_err();
    assert_eq!(
        err.to_string(),
        "FRICO_GUEST_XR_SERVICE_EXIT status=137 forced=1"
    );
}

#[test]
fn client_wait_preserves_exit_signal_and_timeout_statuses() {
    let f = Fixture::new();
    let deadline = Duration::from_millis(700);
    for (mode, arg, wanted) in [
        ("exit", Some("0"), 0),
        ("exit", Some("1"), 1),
        ("exit", Some("2"), 2),
        ("self-signal", None, 128 + libc::SIGUSR1),
        ("wait", None, 124),
        ("ignore-term", None, 137),
    ] {
        let dir = f.case();
        let mut cmd = f.command(&dir, mode);
        cmd.args(arg);
        assert_eq!(
            cases::run_client(&mut cmd, &dir, deadline, GRACE).unwrap(),
            wanted,
            "{mode}"
        );
    }
    let dir = f.case();
    let mut absent = Command::new(dir.path().join("absent-program"));
    assert_eq!(
        cases::run_client(&mut absent, &dir, deadline, GRACE).unwrap(),
        127
    );
    let dir = f.case();
    let non_executable = dir.path().join("not-executable");
    fs::write(&non_executable, b"not executable").unwrap();
    assert_eq!(
        cases::run_client(&mut Command::new(non_executable), &dir, deadline, GRACE).unwrap(),
        126
    );
}

#[test]
fn exited_leader_does_not_leave_a_running_group_member() {
    let f = Fixture::new();
    let dir = f.case();
    let mut child = f.command(&dir, "leave-descendant");
    child.args(f.runner.iter()).arg(&f.binary);
    let mut proc = Process::spawn(&mut child).unwrap();
    assert_eq!(proc.wait_bounded(START, GRACE).unwrap(), 0);
    let lock = fs::File::open(dir.path().join("descendant.lock")).unwrap();
    let deadline = Instant::now() + START;
    loop {
        // SAFETY: The File stays alive and owns this descriptor.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "descendant retained its open lock"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn supervisor_signal_stops_and_reaps_its_child() {
    if env::var_os("GUEST_XR_SIGNAL_TEST").is_some() {
        let f = Fixture::new();
        let dir = f.case();
        crate::process::handle_signals().unwrap();
        let mut proc = Process::spawn(&mut f.command(&dir, "wait")).unwrap();
        let signal: i32 = env::var("GUEST_XR_SIGNAL_TEST").unwrap().parse().unwrap();
        let sender = thread::spawn(move || {
            thread::sleep(Duration::from_millis(140));
            // SAFETY: Send only a fixture signal to this test process.
            assert_eq!(unsafe { libc::kill(libc::getpid(), signal) }, 0);
        });
        let error = proc.wait_bounded(START, GRACE).unwrap_err();
        sender.join().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        assert_eq!(crate::process::interrupted_by(), Some(signal));
        // SAFETY: Pid identifies our old child, which must no longer be waitable.
        assert_eq!(
            unsafe { libc::waitpid(proc.pid() as i32, std::ptr::null_mut(), libc::WNOHANG) },
            -1
        );
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::ECHILD)
        );
        return;
    }
    let f = Fixture::new();
    let exe = env::current_exe().unwrap();
    for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
        let mut cmd = if let Some(runner) = &f.runner {
            let mut cmd = Command::new(runner);
            cmd.arg(&exe);
            cmd
        } else {
            Command::new(&exe)
        };
        let mut child = Process::spawn(cmd.env("GUEST_XR_SIGNAL_TEST", signal.to_string()).args([
            "--exact",
            "lifecycles::supervisor_signal_stops_and_reaps_its_child",
        ]))
        .unwrap();
        assert_eq!(child.wait_bounded(START + START, GRACE).unwrap(), 0);
    }
}

#[test]
fn framing_caps_and_redacts_logs() {
    let f = Fixture::new();
    let dir = f.case();
    let path = dir.path();
    fs::write(path.join("client.json"), b"j".repeat(34_000)).unwrap();
    fs::write(path.join("service.log"), b"s".repeat(14_000)).unwrap();
    fs::write(
        path.join("client.stderr"),
        [b"first".as_slice(), &b"d".repeat(9_000), b"last"].concat(),
    )
    .unwrap();
    let mut out = Vec::new();
    evidence::stereo(&mut out, path, "stereo_vulkan_render", true, 0, true).unwrap();
    let stereo = String::from_utf8(out).unwrap();
    assert!(stereo.contains("FRICO_GUEST_XR_BEGIN stereo_vulkan_render 1 0\n"));
    assert!(stereo.contains(&format!(
        "\n{}\nFRICO_GUEST_XR_STDERR\n\n",
        "j".repeat(32_000)
    )));
    assert!(stereo.contains(&format!("\n{}\nFRICO_GUEST_XR_END\n", "s".repeat(12_000))));
    let mut out = Vec::new();
    evidence::stereo(&mut out, path, "stereo_vulkan_render", true, 1, true).unwrap();
    let failed = String::from_utf8(out).unwrap();
    assert!(failed.contains(&format!(
        "FRICO_GUEST_XR_STDERR\nfirst{}\nFRICO_GUEST_XR_SERVICE",
        "d".repeat(7_995)
    )));
    assert!(!failed.contains("last"));
    let mut out = Vec::new();
    evidence::zink(&mut out, path, "zink_negative_missing_icd", 1, false).unwrap();
    let zink = String::from_utf8(out).unwrap();
    assert!(!zink.contains("first"));
    assert!(zink.contains(&format!(
        "FRICO_GUEST_ZINK_STDERR\n{}last\nFRICO_GUEST_ZINK_END",
        "d".repeat(7_996)
    )));
}

#[test]
fn emit_fixture_matrix_for_host_acceptance() {
    // The caller supplies only task-generated JSON/log bytes, never programs.
    let Some(root) = env::var_os("GUEST_XR_MATRIX") else {
        return;
    };
    let root = PathBuf::from(root);
    let f = Fixture::new();
    let mut out = fs::File::create(root.join("console")).unwrap();
    writeln!(out, "FRICO_GUEST_XR_DISK_AND_RAM_OK\nFRICO_GUEST_XR_UNPRIVILEGED {} 700\nFRICO_GUEST_XR_MAPPED_RUNTIME_OK", f.uid).unwrap();
    for (i, name) in [
        "stereo_vulkan_render",
        "stereo_negative_no_service",
        "stereo_negative_no_icd",
        "stereo_negative_software_gpu_rejected",
        "zink_egl_surfaceless_fbo",
        "zink_egl_pbuffer",
        "zink_negative_software_disallowed",
        "zink_negative_turnip_no_gpu",
        "zink_negative_missing_icd",
    ]
    .iter()
    .enumerate()
    {
        let dir = f.case();
        let mut service = None;
        let rd = i < 4 && i != 1;
        if rd {
            let mut cmd = f.command(&dir, "service");
            if i == 2 {
                cmd.arg("XRT_ERROR_VULKAN");
            }
            let pair = cases::start_service(&mut cmd, &dir).unwrap();
            f.wait(&pair.0, &dir, START).unwrap();
            service = Some(pair);
        } else if i < 4 {
            dir.file("service.log").unwrap();
        }
        let expected = if matches!(i, 0 | 4 | 5) { "0" } else { "1" };
        let mut cmd = f.command(&dir, "report");
        cmd.arg(expected)
            .arg(root.join(format!("{name}.json")))
            .arg(root.join(format!("{name}.stderr")));
        let rc = cases::run_client(&mut cmd, &dir, START, GRACE).unwrap();
        assert_eq!(rc, expected.parse::<i32>().unwrap());
        if let Some((mut child, _idle)) = service {
            cases::stop_service(&mut child, GRACE).unwrap();
        }
        if i < 4 {
            evidence::stereo(&mut out, dir.path(), name, rd, rc, i == 0).unwrap();
        } else {
            if i == 4 {
                writeln!(out, "FRICO_GUEST_XR_ZINK_MAPPED_RUNTIME_OK").unwrap();
            }
            evidence::zink(&mut out, dir.path(), name, rc, i == 4).unwrap();
        }
    }
    writeln!(out, "FRICO_GUEST_XR_DONE\n[ 10.0] reboot: Power down").unwrap();
}
