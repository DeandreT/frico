// SPDX-License-Identifier: MIT

use super::*;
use std::{env, path::PathBuf, process};

fn fixture(mode: &str, directory: &Path) -> Command {
    let fixture = env::var_os("FRICO_GAMESCOPE_FIXTURE").expect("prebuilt inert lifecycle fixture");
    let mut cmd = if let Some(runner) = env::var_os("FRICO_GAMESCOPE_FIXTURE_RUNNER") {
        let mut cmd = Command::new(runner);
        cmd.arg(fixture);
        cmd
    } else {
        Command::new(fixture)
    };
    cmd.env_clear()
        .current_dir(directory)
        .args([Path::new(mode), directory]);
    cmd
}

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let root = env::temp_dir().join(format!("gamescope-lifecycle-{}", process::id()));
        fs::create_dir(&root).unwrap();
        Self(root)
    }

    fn dir(&self, name: &str) -> PathBuf {
        let path = self.0.join(name);
        fs::create_dir(&path).unwrap();
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).expect("remove inert fixture");
    }
}

fn started(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !path.is_file() {
        assert!(Instant::now() < deadline, "fixture did not start: {path:?}");
        pause_until(deadline);
    }
}

fn pid_at(path: &Path) -> u32 {
    started(path);
    fs::read_to_string(path).unwrap().parse().unwrap()
}

fn absent(pid: u32) {
    assert!(
        !Path::new(&format!("/proc/{pid}")).exists(),
        "fixture {pid} not reaped"
    );
}

// Keep these cases in one serial test: the subreaper is per process, and
// its waitpid(-1) must never share a process with another child owner.
#[test]
fn owned_processes_and_bounded_evidence() {
    ownership::enable_subreaper().unwrap();
    crate::process::handle_signals().unwrap();
    let scratch = Scratch::new();
    let grace = Duration::from_millis(300);
    let ready = Duration::from_secs(5);
    let short = Duration::from_millis(400);

    let ok = scratch.dir("ready");
    let mut game_pid = 0;
    supervise(fixture("ready", &ok), grace, |game, log| {
        game_pid = game.pid();
        let (client, server) = await_ready(game, log, &ok.join("gamescope-0"), ready)?;
        assert_eq!(client.pid, pid_at(&ok.join("client.pid")));
        assert_eq!(server.pid, pid_at(&ok.join("server.pid")));
        assert!(still_owned(&client, game.pid()) && still_owned(&server, game.pid()));
        // Under user-mode QEMU the host exec inode is the pinned test runner.
        let executable = env::var_os("FRICO_GAMESCOPE_FIXTURE_RUNNER")
            .or_else(|| env::var_os("FRICO_GAMESCOPE_FIXTURE"))
            .unwrap();
        // SAFETY: getuid has no pointer arguments.
        let uid = unsafe { libc::getuid() };
        assert!(client.proves(uid, Path::new(&executable)));
        assert!(server.proves(uid, Path::new(&executable)));
        assert!(!client.proves(uid.wrapping_add(1), Path::new(&executable)));
        assert!(!server.proves(uid, &ok.join("frame.png")));
        assert!(!client.argv_matches(b"forged\0"));
        let mut helper = fixture("helper", &ok);
        helper.stdout(Stdio::null());
        take_screenshot(helper, game, log, ready)?;
        let bytes = await_frame(game, log, &ok.join("frame.png"), ready)?;
        assert_eq!(bytes, b"inert image");
        let mut serial = Vec::new();
        let digest = evidence::hash_frame(fixture("checksum", &ok), &ok, &bytes).unwrap();
        assert_eq!(digest, "02a748be348f404a500bbfa1d57aa28b09a01cbc291f7c60dae069a4a3763c01");
        evidence::write_frame(&mut serial, &bytes, &digest).unwrap();
        assert_eq!(std::str::from_utf8(&serial).unwrap(), format!(
            "FRICO_PNG_SIZE=11\nFRICO_PNG_SHA256={digest}\nFRICO_PNG_BEGIN\naW5lcnQgaW1hZ2U=\nFRICO_PNG_END\n"
        ));
        Ok(())
    }).unwrap();
    for pid in [
        game_pid,
        pid_at(&ok.join("client.pid")),
        pid_at(&ok.join("server.pid")),
    ] {
        absent(pid);
    }

    let adopted = scratch.dir("adopted");
    supervise(fixture("adopted", &adopted), grace, |game, log| {
        let (client, server) = await_ready(game, log, &adopted.join("gamescope-0"), ready)?;
        assert_eq!(client.pid, pid_at(&adopted.join("client.pid")));
        assert_eq!(server.pid, pid_at(&adopted.join("server.pid")));
        assert_eq!(server.parent, process::id());
        assert!(!still_owned(&server, game.pid()));
        assert!(owns_xwayland(&server, game.pid()));
        assert!(still_owned(&client, game.pid()));
        Ok(())
    })
    .unwrap();
    absent(pid_at(&adopted.join("client.pid")));
    absent(pid_at(&adopted.join("server.pid")));

    let early = scratch.dir("early");
    assert_eq!(
        supervise(fixture("early", &early), grace, |game, log| {
            await_ready(game, log, &early.join("gamescope-0"), ready).map(|_| ())
        }),
        Err("gamescope_required_extension")
    );

    let escaped = scratch.dir("escaped");
    assert_eq!(
        supervise(fixture("escape", &escaped), grace, |game, log| {
            await_ready(game, log, &escaped.join("gamescope-0"), ready).map(|_| ())
        }),
        Err("compositor_shutdown")
    );
    absent(pid_at(&escaped.join("client.pid")));
    absent(pid_at(&escaped.join("server.pid")));

    let ignore = scratch.dir("ignore");
    let mut pid = 0;
    assert_eq!(
        supervise(fixture("ignore", &ignore), grace, |game, _| {
            pid = game.pid();
            started(&ignore.join("started"));
            Ok(())
        }),
        Err("compositor_shutdown")
    );
    absent(pid);

    let flood = scratch.dir("flood");
    assert_eq!(
        supervise(fixture("flood", &flood), grace, |game, log| {
            await_ready(game, log, &flood.join("gamescope-0"), ready).map(|_| ())
        }),
        Err("gamescope_exited")
    );

    let timeout = scratch.dir("timeout");
    let helper = scratch.dir("helper");
    assert_eq!(
        supervise(fixture("ready", &timeout), grace, |game, log| {
            await_ready(game, log, &timeout.join("gamescope-0"), ready)?;
            take_screenshot(fixture("ignore", &helper), game, log, short)
        }),
        Err("gamescopectl_failure")
    );

    let decoy = scratch.dir("decoy");
    let wrong = scratch.dir("wrong");
    let mut unrelated = Process::spawn(fixture("adopted", &decoy).stdout(Stdio::null())).unwrap();
    let decoy_pid = pid_at(&decoy.join("client.pid"));
    let decoy_server_pid = pid_at(&decoy.join("server.pid"));
    let (mut log, writer) = Log::open().unwrap();
    let mut target_cmd = fixture("wrong-name", &wrong);
    target_cmd.stdout(writer);
    let mut target = Process::spawn(&mut target_cmd).unwrap();
    drop(target_cmd);
    started(&wrong.join("client.pid"));
    let decoy_server = Task::read(decoy_server_pid).unwrap();
    assert_eq!(decoy_server.parent, process::id());
    assert!(owns_xwayland(&decoy_server, unrelated.pid()));
    assert!(!owns_xwayland(&decoy_server, target.pid()));
    assert!(
        named_children(target.pid())
            .unwrap()
            .iter()
            .all(|task| task.pid != decoy_pid)
    );
    assert!(matches!(
        await_ready(&target, &mut log, &wrong.join("gamescope-0"), short),
        Err("xwayland_or_client_never_ready")
    ));
    assert!(!unrelated.exited().unwrap());
    assert_eq!(target.terminate(grace).unwrap(), (143, false));
    assert!(Task::read(decoy_server_pid).is_some());
    assert_eq!(unrelated.terminate(grace).unwrap(), (143, false));
    assert!(!ownership::reap_adopted().unwrap());
    absent(decoy_pid);
    absent(decoy_server_pid);

    let oversize = scratch.0.join("oversize");
    fs::write(&oversize, vec![0; evidence::MAX_CAPTURE as usize + 1]).unwrap();
    assert_eq!(evidence::read_frame(&oversize), Err("screenshot_too_large"));
    std::os::unix::fs::symlink(oversize, scratch.0.join("alias")).unwrap();
    assert_eq!(
        evidence::read_frame(&scratch.0.join("alias")),
        Err("capture_size")
    );

    if let Some(directory) = env::var_os("FRICO_GAMESCOPE_SERIAL_FIXTURE") {
        let directory = Path::new(&directory);
        let png = evidence::read_frame(&directory.join("synthetic.png")).unwrap();
        let digest = fs::read_to_string(directory.join("synthetic.sha256")).unwrap();
        let mut serial = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(directory.join("capture.serial"))
            .unwrap();
        evidence::write_frame(&mut serial, &png, digest.trim_end()).unwrap();
    }

    let interrupted = scratch.dir("interrupted");
    assert_eq!(
        supervise(fixture("ready", &interrupted), grace, |game, log| {
            await_ready(game, log, &interrupted.join("gamescope-0"), ready)?;
            // SAFETY: this test owns the signal handler for its process.
            assert_eq!(unsafe { libc::raise(libc::SIGTERM) }, 0);
            running(game, log, "gamescope_exited_during_capture")
        }),
        Err("gamescope_exited_during_capture")
    );
    absent(pid_at(&interrupted.join("client.pid")));
    absent(pid_at(&interrupted.join("server.pid")));
}
