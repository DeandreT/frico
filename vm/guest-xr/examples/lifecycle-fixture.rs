// SPDX-License-Identifier: MIT
//! Synthetic child for supervisor tests. Never included in the guest payload.

use std::{
    env, fs, io,
    io::Write,
    os::{fd::AsRawFd, unix::net::UnixListener},
    process, thread,
    time::{Duration, Instant},
};

fn ignore_term() {
    // SAFETY: SIG_IGN is the platform's special disposition for this signal.
    assert_ne!(
        unsafe { libc::signal(libc::SIGTERM, libc::SIG_IGN) },
        libc::SIG_ERR
    );
}

fn park() -> ! {
    loop {
        thread::park();
    }
}

fn bind() -> UnixListener {
    // SAFETY: poll takes one valid stack descriptor. The nonblocking poll
    // distinguishes an idle FIFO from /dev/null or a pipe with EOF.
    let mut stdin = libc::pollfd {
        fd: 0,
        events: libc::POLLIN,
        revents: 0,
    };
    assert_eq!(unsafe { libc::poll(&mut stdin, 1, 0) }, 0, "stdin not idle");
    UnixListener::bind("monado_comp_ipc").unwrap()
}

fn main() {
    let args: Vec<_> = env::args_os().skip(1).collect();
    match args[0].to_str().unwrap() {
        "service" | "service-ignore-term" => {
            if args[0] == "service-ignore-term" {
                ignore_term();
            }
            // Deliberately publish readiness after the process is alive.
            thread::sleep(Duration::from_millis(50));
            let _socket = bind();
            if let Some(log) = args.get(1) {
                eprintln!("{}", log.to_string_lossy());
            }
            park();
        }
        "exit-after-socket" => {
            let _socket = bind();
            process::exit(0);
        }
        "ignore-term" => {
            ignore_term();
            fs::write("started", b"").unwrap();
            park();
        }
        "wait" => park(),
        "descendant" => {
            let lock = fs::File::create("descendant.lock").unwrap();
            // SAFETY: The live File owns this valid descriptor.
            assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) }, 0);
            fs::write("descendant.ready", b"").unwrap();
            park();
        }
        "leave-descendant" => {
            let mut cmd = process::Command::new(&args[1]);
            let mut child = cmd.args(&args[2..]).arg("descendant").spawn().unwrap();
            let deadline = Instant::now() + Duration::from_secs(3);
            while !fs::exists("descendant.ready").unwrap() {
                if Instant::now() >= deadline || child.try_wait().unwrap().is_some() {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("synthetic descendant never became ready");
                }
                thread::sleep(Duration::from_millis(5));
            }
            // Exit intentionally without wait: the supervisor owns this group.
            process::exit(0);
        }
        "self-signal" => {
            // SAFETY: Raises a signal in this disposable fixture only.
            unsafe { libc::raise(libc::SIGUSR1) };
            process::exit(99);
        }
        "report" => {
            assert!(env::var_os("GUEST_XR_PRIVATE_TEST_SENTINEL").is_none());
            let mut stdout = io::stdout().lock();
            stdout.write_all(&fs::read(&args[2]).unwrap()).unwrap();
            stdout.flush().unwrap();
            let mut stderr = io::stderr().lock();
            stderr.write_all(&fs::read(&args[3]).unwrap()).unwrap();
            stderr.flush().unwrap();
            process::exit(args[1].to_str().unwrap().parse().unwrap());
        }
        "exit" => process::exit(args[1].to_str().unwrap().parse().unwrap()),
        _ => process::exit(2),
    }
}
