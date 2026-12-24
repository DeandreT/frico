// SPDX-License-Identifier: MIT

use std::{
    collections::HashSet,
    fs::{self, File},
    io::{self, Read},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::Instant,
};

use crate::process::{TERM_GRACE, pause_until};

const MAX_TREE: usize = 1024;

pub fn bounded(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(io::Error::other("read limit"));
    }
    Ok(bytes)
}

pub fn unprivileged(path: &Path, uid: u32) -> bool {
    let Ok(data) = bounded(path, 16 * 1024) else {
        return false;
    };
    let text = String::from_utf8_lossy(&data);
    let field = |key: &str| text.lines().find_map(|line| line.strip_prefix(key));
    let uid_matches = field("Uid:").is_some_and(|value| {
        let mut fields = value.split_ascii_whitespace();
        (0..4).all(|_| fields.next().and_then(|s| s.parse().ok()) == Some(uid))
            && fields.next().is_none()
    });
    uid_matches
        && ["CapEff:", "CapPrm:"].iter().all(|key| {
            field(key).and_then(|value| u64::from_str_radix(value.trim(), 16).ok()) == Some(0)
        })
}

pub fn enable_subreaper() -> io::Result<()> {
    // SAFETY: only this process's signal disposition and child adoption
    // policy change. It has not started any children.
    if unsafe { libc::signal(libc::SIGCHLD, libc::SIG_DFL) } == libc::SIG_ERR
        || unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn proc_dir(pid: u32) -> PathBuf {
    PathBuf::from(format!("/proc/{pid}"))
}

fn children(pid: u32) -> io::Result<Vec<u32>> {
    let mut children = Vec::new();
    for (index, task) in fs::read_dir(proc_dir(pid).join("task"))?.enumerate() {
        if index >= MAX_TREE {
            return Err(io::Error::other("thread limit"));
        }
        let task = task?;
        let values = match bounded(&task.path().join("children"), 16 * 1024) {
            Ok(values) => values,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        for id in String::from_utf8_lossy(&values).split_ascii_whitespace() {
            match id.parse::<u32>() {
                Ok(id) if id > 0 && id <= i32::MAX as u32 => children.push(id),
                _ => return Err(io::Error::other("invalid child id")),
            }
            if children.len() > MAX_TREE {
                return Err(io::Error::other("child limit"));
            }
        }
    }
    Ok(children)
}

#[derive(PartialEq, Eq)]
pub struct Task {
    pub pid: u32,
    pub parent: u32,
    pub name: String,
    group: u32,
    start: u64,
}

impl Task {
    pub fn read(pid: u32) -> Option<Self> {
        let raw = bounded(&proc_dir(pid).join("stat"), 4096).ok()?;
        let text = String::from_utf8_lossy(&raw);
        let (_, rest) = text.split_once(" (")?;
        let (name, rest) = rest.rsplit_once(") ")?;
        let mut fields = rest.split_ascii_whitespace();
        if matches!(fields.next()?, "Z" | "X" | "x") {
            return None;
        }
        let parent = fields.next()?.parse().ok()?;
        let group = fields.next()?.parse().ok()?;
        let start = fields.nth(16)?.parse().ok()?;
        Some(Self {
            pid,
            parent,
            name: name.into(),
            group,
            start,
        })
    }

    pub fn proves(&self, uid: u32, executable: &Path) -> bool {
        let proc = proc_dir(self.pid);
        let executable_matches = fs::metadata(proc.join("exe"))
            .and_then(|actual| {
                fs::metadata(executable).map(|expected| {
                    (actual.dev(), actual.ino()) == (expected.dev(), expected.ino())
                })
            })
            .unwrap_or(false);
        executable_matches
            && unprivileged(&proc.join("status"), uid)
            && Self::read(self.pid).as_ref() == Some(self)
    }

    pub fn argv_matches(&self, expected: &[u8]) -> bool {
        bounded(&proc_dir(self.pid).join("cmdline"), 4096).is_ok_and(|argv| argv == expected)
            && Self::read(self.pid).as_ref() == Some(self)
    }

    fn adopted_xwayland(&self, leader: u32) -> bool {
        // Gamescope's Xwayland launcher can exit while Xwayland is running.
        // Our dedicated subreaper then becomes its parent. Require both
        // kernel relationships: adoption by us and the private group whose
        // Gamescope leader the Process guard still holds unreaped.
        self.name == "Xwayland"
            && self.pid != leader
            && self.parent == std::process::id()
            && self.group == leader
    }
}

pub fn named_children(leader: u32) -> io::Result<Vec<Task>> {
    // Edges come from the kernel's children lists, never a global comm scan.
    // A child that exits or changes parent during enumeration is retried on
    // the next readiness poll. Verify the entire ancestry again before use.
    let mut pending = vec![leader];
    let mut visited = Vec::new();
    let mut named = Vec::new();
    while let Some(parent) = pending.pop() {
        if visited.contains(&parent) {
            continue;
        }
        if visited.len() >= MAX_TREE {
            return Err(io::Error::other("process tree limit"));
        }
        visited.push(parent);
        let ids = match children(parent) {
            Ok(ids) => ids,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        for id in ids {
            if let Some(task) = Task::read(id).filter(|task| task.parent == parent) {
                pending.push(id);
                if matches!(task.name.as_str(), "Xwayland" | "xlogo") {
                    named.push(task);
                }
            }
        }
    }
    for pid in children(std::process::id())? {
        if let Some(task) = Task::read(pid).filter(|task| task.adopted_xwayland(leader))
            && !named.iter().any(|existing| existing.pid == task.pid)
        {
            named.push(task);
        }
    }
    Ok(named)
}

pub fn still_owned(task: &Task, leader: u32) -> bool {
    if Task::read(task.pid).as_ref() != Some(task) {
        return false;
    }
    let mut parent = task.parent;
    for _ in 0..MAX_TREE {
        if parent == leader {
            return true;
        }
        let Some(task) = Task::read(parent) else {
            return false;
        };
        parent = task.parent;
    }
    false
}

pub fn owns_xwayland(task: &Task, leader: u32) -> bool {
    if task.adopted_xwayland(leader) {
        return Task::read(task.pid).as_ref() == Some(task);
    }
    still_owned(task, leader)
}

/// After all direct Process guards finish, reap any descendants that left
/// their group and were adopted by this dedicated Linux subreaper.
pub fn reap_adopted() -> io::Result<bool> {
    let term = Instant::now() + TERM_GRACE;
    let deadline = term + TERM_GRACE;
    let mut forced = false;
    let mut signalled = HashSet::new();
    loop {
        // SAFETY: there are no live Process guards or other waiters now.
        let waited = unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) };
        if waited < 0 {
            let error = io::Error::last_os_error();
            match error.raw_os_error() {
                Some(libc::ECHILD) => return Ok(forced),
                Some(libc::EINTR) => continue,
                _ => return Err(error),
            }
        }
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if waited > 0 {
            signalled.remove(&(waited as u32));
            continue;
        }
        for child in children(std::process::id())? {
            let signal = if Instant::now() >= term {
                forced = true;
                libc::SIGKILL
            } else if signalled.insert(child) {
                libc::SIGTERM
            } else {
                continue;
            };
            // SAFETY: this is a direct child, its PID stays reserved until
            // our sole waitpid reaps it, and only positive PIDs are accepted.
            if unsafe { libc::kill(child as i32, signal) } != 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() != Some(libc::ESRCH) {
                    return Err(error);
                }
            }
        }
        pause_until(deadline);
    }
}
