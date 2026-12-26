// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Inert synthetic processes for offline lifecycle tests. Never staged as guest software.

use std::{
    env, fs,
    io::{self, Write},
    os::unix::net::UnixListener,
    path::Path,
    process, thread,
    time::Duration,
};

fn ignore_term() {
    // SAFETY: fixture-only signal disposition on this inert test process.
    unsafe {
        libc::signal(libc::SIGTERM, libc::SIG_IGN);
    }
}

extern "C" fn exit_zero_on_term(_sig: libc::c_int) {
    // SAFETY: _exit is async-signal-safe.
    unsafe {
        libc::_exit(0);
    }
}

fn clean_term_exit_zero() {
    // SAFETY: registers an async-signal-safe SIGTERM handler on this fixture.
    unsafe {
        libc::signal(libc::SIGTERM, exit_zero_on_term as *const () as usize);
    }
}

fn atomic_write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, bytes)?;
    fs::rename(tmp, path)
}

fn spawn_escaped_grandchild(pid_file: &Path) -> io::Result<()> {
    // SAFETY: single-threaded fixture forks an inert grandchild that leaves
    // its parent's process group and ignores SIGTERM to test subreaper cleanup.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    if pid == 0 {
        unsafe {
            assert!(libc::setsid() > 0);
            libc::signal(libc::SIGTERM, libc::SIG_IGN);
        }
        let _ = atomic_write(pid_file, format!("{}\n", process::id()).as_bytes());
        loop {
            thread::sleep(Duration::from_secs(1));
        }
    }
    Ok(())
}

fn main() -> io::Result<()> {
    let mut args = env::args().skip(1);
    let mode = args.next().expect("mode");
    match mode.as_str() {
        "sleep-term" => loop {
            thread::sleep(Duration::from_secs(1));
        },
        "sleep-clean-zero" => {
            clean_term_exit_zero();
            let marker = args.next();
            if let Some(path) = marker {
                atomic_write(Path::new(&path), b"ready\n")?;
            }
            loop {
                thread::sleep(Duration::from_secs(1));
            }
        }
        "ignore-term" => {
            ignore_term();
            if let Some(path) = args.next() {
                atomic_write(Path::new(&path), b"ready\n")?;
            }
            loop {
                thread::sleep(Duration::from_secs(1));
            }
        }
        "exit-code" => {
            let code: i32 = args.next().expect("code").parse().expect("valid i32");
            process::exit(code);
        }
        "display-neutral" => {
            let dir = args.next().expect("dir");
            let marker = Path::new(&dir).join("neutral-started");
            atomic_write(&marker, format!("{}\n", process::id()).as_bytes())?;
            loop {
                thread::sleep(Duration::from_secs(1));
            }
        }
        "fake-gamescope" => {
            let dir = Path::new(&args.next().expect("dir")).to_path_buf();
            let variant = args.next().unwrap_or_else(|| "clean-term".into());
            if variant == "clean-zero" {
                clean_term_exit_zero();
            } else if variant == "ignore-term" {
                ignore_term();
            } else if variant == "escape-child" {
                spawn_escaped_grandchild(&dir.join("escaped.pid"))?;
            }
            env::set_current_dir(&dir)?;
            let _sock = UnixListener::bind("gamescope-0")?;
            atomic_write(
                &dir.join("neutral-pid"),
                format!("{}\n", process::id()).as_bytes(),
            )?;
            if variant != "wrong-renderer" {
                println!("selecting physical device 'llvmpipe (LLVM 21.1, 128 bits)'");
            } else {
                println!("selecting physical device 'unexpected-device'");
            }
            io::stdout().flush()?;
            if variant == "flood" {
                let chunk = vec![b'x'; 64 * 1024];
                for _ in 0..80 {
                    let _ = io::stdout().write_all(&chunk);
                }
            }
            loop {
                thread::sleep(Duration::from_secs(1));
            }
        }
        "fake-gamescopectl" => {
            let src = args.next().expect("src");
            let dst = args.next().expect("dst");
            let data = fs::read(&src)?;
            atomic_write(Path::new(&dst), &data)?;
            Ok(())
        }
        "fake-monado" => {
            let dir = Path::new(&args.next().expect("dir")).to_path_buf();
            let variant = args.next().unwrap_or_else(|| "clean".into());
            if variant == "clean" {
                clean_term_exit_zero();
            } else if variant == "ignore-term" {
                ignore_term();
            }
            env::set_current_dir(&dir)?;
            let _sock = UnixListener::bind("monado_comp_ipc")?;
            if variant != "no-xcb" {
                println!("INFO Target backend xcb initialized!");
                io::stdout().flush()?;
            }
            loop {
                thread::sleep(Duration::from_secs(1));
            }
        }
        "fake-client" => {
            let dir = Path::new(&args.next().expect("dir")).to_path_buf();
            let frames: u64 = args.next().and_then(|s| s.parse().ok()).unwrap_or(66);
            let mode = args.next().unwrap_or_else(|| "wait-captured".into());
            atomic_write(&dir.join("count"), b"43\n")?;
            let captured = dir.join("captured");
            if mode == "wait-captured" {
                while !captured.is_file() {
                    thread::sleep(Duration::from_millis(20));
                }
            }
            let report = format!(
                "{{\"rendered_frames_submitted\":{frames},\"recommended_view_size\":[896,1007],\"frames\":[]}}"
            );
            println!("{report}");
            Ok(())
        }
        "fake-inspect" => {
            let dir = Path::new(&args.next().expect("dir")).to_path_buf();
            let rc: i32 = args.next().and_then(|s| s.parse().ok()).unwrap_or(0);
            if rc == 0 {
                atomic_write(&dir.join("inspect-ready"), b"36\n")?;
            }
            process::exit(rc);
        }
        "orch-gamescope" => {
            let gfx = Path::new(&args.next().expect("gfx")).to_path_buf();
            let xr = Path::new(&args.next().expect("xr")).to_path_buf();
            let display = args.next().unwrap_or_else(|| ":0".into());
            let exit_status = args.next().unwrap_or_else(|| "0".into());
            atomic_write(&gfx.join("display"), format!("{display}\n").as_bytes())?;
            atomic_write(&gfx.join("baseline-ready"), b"yes\n")?;
            #[cfg(feature = "wine-visible")]
            {
                while !gfx.join("capture-request-first").is_file() {
                    thread::sleep(Duration::from_millis(10));
                }
                atomic_write(&gfx.join("capture-complete-first"), b"yes\n")?;
                atomic_write(&gfx.join("visible-ready-first"), b"yes\n")?;
            }
            while !gfx.join("capture-request").is_file() {
                thread::sleep(Duration::from_millis(20));
            }
            while !xr.join("at-63").is_file() {
                thread::sleep(Duration::from_millis(10));
            }
            atomic_write(&gfx.join("capture-complete"), b"yes\n")?;
            atomic_write(&gfx.join("visible-ready"), b"yes\n")?;
            while !gfx.join("stop").is_file() {
                thread::sleep(Duration::from_millis(20));
            }
            atomic_write(
                &gfx.join("exit-status"),
                format!("{exit_status}\n").as_bytes(),
            )?;
            Ok(())
        }
        "orch-monado" => {
            let xr = Path::new(&args.next().expect("xr")).to_path_buf();
            let gfx = Path::new(&args.next().expect("gfx")).to_path_buf();
            let scenario = args.next().unwrap_or_else(|| "pass".into());
            #[cfg(feature = "wine-visible")]
            {
                atomic_write(&xr.join("count"), b"10\n")?;
                atomic_write(&xr.join("inspect-ready-first"), b"8\n")?;
                while !gfx.join("capture-complete-first").is_file() {
                    thread::sleep(Duration::from_millis(10));
                }
                for n in 13..36 {
                    if xr.join("advance").is_file() {
                        break;
                    }
                    thread::sleep(Duration::from_millis(20));
                    atomic_write(&xr.join("count"), format!("{n}\n").as_bytes())?;
                }
                assert!(xr.join("advance").is_file());
            }
            atomic_write(&xr.join("count"), b"43\n")?;
            atomic_write(&xr.join("inspect-ready"), b"36\n")?;
            while !gfx.join("capture-request").is_file() {
                thread::sleep(Duration::from_millis(10));
            }
            atomic_write(&xr.join("count"), b"63\n")?;
            atomic_write(&xr.join("at-63"), b"yes\n")?;
            while !gfx.join("capture-complete").is_file() {
                thread::sleep(Duration::from_millis(10));
            }
            if scenario == "pass" {
                thread::sleep(Duration::from_millis(80));
                atomic_write(&xr.join("count"), b"65\n")?;
            }
            while !xr.join("captured").is_file() {
                thread::sleep(Duration::from_millis(20));
            }
            atomic_write(&xr.join("client.json"), b"{\"ok\":true}\n")?;
            Ok(())
        }
        other => Err(io::Error::other(format!("unknown mode: {other}"))),
    }
}
