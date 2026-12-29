// SPDX-License-Identifier: MIT
use super::*;
use std::fs;
use std::time::{Duration, Instant};

struct Fixture(std::path::PathBuf);
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn generated_tmpfs() {
    let path = std::env::temp_dir().join(format!("frico-named-{}", std::process::id()));
    fs::create_dir(&path).unwrap();
    let _cleanup = Fixture(path.clone());
    let uid = path.metadata().unwrap().uid();
    let file = |suffix: &str| path.join(format!("u{uid}-Shm_{suffix}"));
    let stop = AtomicBool::new(false);
    let read = || scan(&path, uid, &stop);
    let allocate = |f: &File| {
        // SAFETY: only the generated file's allocation is changed.
        assert_eq!(
            unsafe { libc::posix_fallocate(f.as_raw_fd(), 0, SIZE as _) },
            0
        );
    };
    allocate(&File::create_new(file("other")).unwrap());
    File::create_new(file("0")).unwrap();
    std::os::unix::fs::symlink(file("other"), file("1")).unwrap();
    assert_eq!(read().unwrap(), "0/0");
    let a = File::create_new(file("a")).unwrap();
    a.set_len(SIZE).unwrap();
    fs::hard_link(file("a"), file("ff")).unwrap();
    assert_eq!(read().unwrap(), "1/0");
    let root = File::open(&path).unwrap();
    let first = pass(&root, uid, &stop).unwrap();
    allocate(&a);
    assert_eq!(
        aggregate(first, pass(&root, uid, &stop).unwrap()),
        Err("churn")
    );
    let b = File::create_new(file("B")).unwrap();
    allocate(&b);
    let total = a.metadata().unwrap().blocks() + b.metadata().unwrap().blocks();
    assert!(total > 0);
    assert_eq!(read().unwrap(), format!("2/{total}"));
    File::create_new(path.join(format!("u{}-Shm_e", uid + 1))).unwrap();
    assert_eq!(scan(&path, uid + 1, &stop), Err("mismatch"));
    for i in 7..LIMIT {
        File::create_new(path.join(i.to_string())).unwrap();
    }
    assert_eq!(read().unwrap(), format!("2/{total}"));
    File::create_new(path.join("extra")).unwrap();
    assert_eq!(read(), Err("truncated"));
    stop.store(true, Ordering::Relaxed);
    assert_eq!(read(), Err("late"));
}

#[test]
fn stalled_worker_cannot_queue_or_replay() {
    static BUSY: AtomicBool = AtomicBool::new(false);
    let (release, blocked) = mpsc::channel();
    let legacy = || "31000 ??? ? ? ? ? ? ? ? ? ? 0 0".to_string();
    let result = paired(
        &BUSY,
        move |_| {
            blocked.recv_timeout(Duration::from_secs(3)).unwrap();
            Ok("2/102416".into())
        },
        legacy,
    );
    assert_eq!(result, format!("{} late", legacy()));
    assert_eq!(
        paired(&BUSY, |_| panic!("second worker"), legacy),
        format!("{} busy", legacy())
    );
    release.send(()).unwrap();
    let drained = || {
        let start = Instant::now();
        while BUSY.load(Ordering::Acquire) {
            assert!(start.elapsed() < Duration::from_secs(3));
            std::thread::yield_now();
        }
        legacy()
    };
    drained();
    assert_eq!(
        paired(&BUSY, |_| Err("denied"), drained),
        format!("{} denied", legacy())
    );
    assert_eq!(
        paired(&BUSY, |_| Ok("0/0".into()), drained),
        format!("{} 0/0", legacy())
    );
}
