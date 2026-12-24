// SPDX-License-Identifier: MIT
//! Inert synthetic processes. This executable is never staged as guest software.

use std::{
    env,
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    os::unix::net::UnixListener,
    path::Path,
    thread,
    time::Duration,
};

fn child(name: &std::ffi::CStr, escape: bool, pid_file: &Path) -> io::Result<()> {
    // SAFETY: this single-threaded fixture forks before creating child
    // state. Each child stays inert and has a fixed kernel process name.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    if pid == 0 {
        // SAFETY: name is NUL-terminated. The escape case deliberately
        // leaves its parent's group and ignores TERM until reaped by tests.
        unsafe {
            libc::prctl(libc::PR_SET_NAME, name.as_ptr(), 0, 0, 0);
            if escape {
                assert!(libc::setsid() > 0);
                libc::signal(libc::SIGTERM, libc::SIG_IGN);
            }
        }
        let temporary = pid_file.with_extension("partial");
        fs::write(&temporary, std::process::id().to_string())?;
        fs::rename(temporary, pid_file)?;
        loop {
            thread::sleep(Duration::from_secs(1));
        }
    }
    Ok(())
}

fn ignore_term() {
    // SAFETY: fixture-only signal disposition on its own process.
    unsafe { libc::signal(libc::SIGTERM, libc::SIG_IGN) };
}

fn adopted_xwayland(pid_file: &Path) -> io::Result<()> {
    // SAFETY: this single-threaded fixture owns the launcher it forks.
    // The launcher exits without moving the long-lived child out of the
    // Gamescope fixture's group, reproducing the stock reparenting.
    let launcher = unsafe { libc::fork() };
    if launcher < 0 {
        return Err(io::Error::last_os_error());
    }
    if launcher == 0 {
        std::process::exit(i32::from(child(c"Xwayland", false, pid_file).is_err()));
    }
    let mut status = 0;
    // SAFETY: the launcher PID is our direct child; status is writable.
    if unsafe { libc::waitpid(launcher, &mut status, 0) } != launcher || status != 0 {
        return Err(io::Error::other("synthetic Xwayland launcher failed"));
    }
    Ok(())
}

fn main() -> io::Result<()> {
    let mut args = env::args_os().skip(1);
    let mode = args.next().expect("mode");
    let folder = args.next().expect("fixture directory");
    let folder = Path::new(&folder);
    match mode.to_str().unwrap() {
        "early" => {
            println!("Missing required extension");
            std::process::exit(42);
        }
        "flood" => io::stdout().write_all(&vec![b'x'; 600 * 1024])?,
        "ignore" => ignore_term(),
        "helper" => return Ok(()),
        "checksum" => {
            let mut bytes = Vec::new();
            io::stdin().take(32).read_to_end(&mut bytes)?;
            assert_eq!(bytes, b"inert image");
            println!("02a748be348f404a500bbfa1d57aa28b09a01cbc291f7c60dae069a4a3763c01  -");
            return Ok(());
        }
        "ready" | "adopted" | "wrong-name" | "escape" => {
            let escape = mode == "escape";
            let name = if mode == "wrong-name" {
                c"not-xlogo"
            } else {
                c"xlogo"
            };
            child(name, escape, &folder.join("client.pid"))?;
            if mode == "adopted" {
                adopted_xwayland(&folder.join("server.pid"))?;
            } else {
                child(c"Xwayland", false, &folder.join("server.pid"))?;
            }
            let _socket = UnixListener::bind("gamescope-0")?;
            let image = folder.join("frame.png");
            fs::write(&image, b"inert image")?;
            println!("Starting Xwayland\nScreenshot saved to {}", image.display());
            loop {
                thread::sleep(Duration::from_secs(1));
            }
        }
        _ => return Err(io::Error::other("invalid synthetic fixture mode")),
    }
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(folder.join("started"))?;
    loop {
        thread::sleep(Duration::from_secs(1));
    }
}
