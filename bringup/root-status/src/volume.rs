// SPDX-License-Identifier: MIT
//! Optional metadata-only observation. Never open the device or a proc fd.
use crate::{display, login, probes, startup};
use std::fs;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::Path;

// Private equality keys. Never format paths, IDs, device numbers or unit data.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Node {
    fs: u64,
    inode: u64,
    rdev: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Main {
    pid: u32,
    start_us: u64,
    restarts: u32,
    process_ticks: u64,
    exe: (u64, u64),
}

const UNIT: &str = "gamescope-session.service";
const MANAGER: &str = "user@1000.service";
const MAX_FDS: usize = 4096;

fn character_node(path: &Path) -> Option<Option<Node>> {
    let m = fs::metadata(path).ok()?;
    Some(m.file_type().is_char_device().then(|| Node {
        fs: m.dev(),
        inode: m.ino(),
        rdev: m.rdev(),
    }))
}

fn running<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    let block = probes::unit_block(text, name)?;
    let mut keys = std::collections::HashSet::new();
    for line in text.lines() {
        if !keys.insert(line.split_once('=')?.0) {
            return None;
        }
    }
    (block.lines().any(|l| l == "LoadState=loaded")
        && probes::summarize(text, &[name]).starts_with("active/running/"))
    .then_some(block)
}

fn identity(root: &Path, text: &str, uid: u32) -> Option<Main> {
    let block = running(text, UNIT)?;
    if login::notify_state(block) != '1' {
        return None;
    }
    let field = |key: &str| block.lines().find_map(|l| l.strip_prefix(key));
    let pid = field("MainPID=")?.parse::<u32>().ok()?;
    let start_us = field("ExecMainStartTimestampMonotonic=")?
        .parse::<u64>()
        .ok()?;
    let restarts = field("NRestarts=")?.parse().ok()?;
    if !(1..=4194304).contains(&pid) || start_us == 0 {
        return None;
    }
    let proc = root.join(format!("proc/{pid}"));
    let exe = proc.join("exe");
    let image = fs::metadata(&exe).ok()?;
    if !login::installed_main(&proc, &root.join("usr/bin/gamescope"), uid)? {
        return None;
    }
    let stat = display::read(&proc.join("stat"), 4096)?;
    let tail = stat.strip_prefix(&format!("{pid} ("))?.rsplit_once(") ")?.1;
    let mut fields = tail.strip_suffix('\n')?.split_ascii_whitespace();
    if !matches!(fields.next()?, "R" | "S" | "D") {
        return None;
    }
    let process_ticks = fields.nth(18)?.parse::<u64>().ok()?;
    if process_ticks == 0 {
        return None;
    }
    Some(Main {
        pid,
        start_us,
        restarts,
        process_ticks,
        exe: (image.dev(), image.ino()),
    })
}

fn sample_at(root: &Path, uid: u32, system: &str, user: impl FnOnce() -> String) -> Option<Main> {
    running(system, MANAGER)?;
    let socket = fs::symlink_metadata(root.join("run/user/1000/systemd/private")).ok()?;
    if !socket.file_type().is_socket() || socket.uid() != uid {
        return None;
    }
    identity(root, &user(), uid)
}

fn main_sample() -> Option<Main> {
    sample_at(
        Path::new("/"),
        1000,
        &probes::unit_output(&[MANAGER], false, false, true),
        || probes::unit_output(&[UNIT], true, true, true),
    )
}

// ARM64 sysfs prints high words first, without padding each word.
fn single_key(bitmap: &str, code: u32) -> bool {
    let mut words = bitmap.split_ascii_whitespace().rev();
    for i in 0..=code / 64 {
        let Some(word) = words.next() else {
            return false;
        };
        let expected = if i == code / 64 { 1 << (code % 64) } else { 0 };
        if word.len() > 16
            || !word.bytes().all(|c| c.is_ascii_hexdigit())
            || u64::from_str_radix(word, 16) != Ok(expected)
        {
            return false;
        }
    }
    words.next().is_none()
}

// `character` models stat(2) of the node or proc fd, never open(2).
// A non-character fd is irrelevant; a failed stat invalidates the scan.
type Character<'a> = dyn Fn(&Path) -> Option<Option<Node>> + 'a;

fn inventory(root: &Path, character: &Character) -> Option<[Option<Node>; 2]> {
    let mut nodes = [None; 2];
    for (n, entry) in fs::read_dir(root.join("sys/class/input")).ok()?.enumerate() {
        if n >= 256 {
            return None;
        }
        let event = entry.ok()?.path();
        let name = event.file_name()?.to_str()?;
        let Some(index) = name.strip_prefix("event") else {
            continue;
        };
        if index.is_empty() || !index.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let read = |field: &str| display::read(&event.join("device").join(field), 4096);
        let (side, ids, code) = match read("name")?.strip_suffix('\n')? {
            "pm8941_resin" => (0, ["0000"; 4], 115),
            "gpio-keys" => (1, ["0019", "0001", "0001", "0100"], 114),
            _ => continue,
        };
        for (field, expected) in ["bustype", "vendor", "product", "version"]
            .into_iter()
            .zip(ids)
        {
            if read(&format!("id/{field}"))?.strip_suffix('\n')? != expected {
                return None;
            }
        }
        if !single_key(read("capabilities/key")?.strip_suffix('\n')?, code) || nodes[side].is_some()
        {
            return None;
        }
        let node = character(&root.join("dev/input").join(name))??;
        let dev = display::read(&event.join("dev"), 32)?;
        let (major, minor) = dev.strip_suffix('\n')?.split_once(':')?;
        let major = major.parse::<u32>().ok()?;
        let minor = minor.parse::<u32>().ok()?;
        if major != 13 || libc::makedev(major, minor) != node.rdev {
            return None;
        }
        nodes[side] = Some(node);
    }
    if let [Some(a), Some(b)] = nodes
        && a.rdev == b.rdev
    {
        return None;
    }
    Some(nodes)
}

fn counts(
    root: &Path,
    pid: u32,
    nodes: &[Option<Node>; 2],
    character: &Character,
) -> Option<[std::collections::BTreeSet<u32>; 2]> {
    let mut found = [
        std::collections::BTreeSet::new(),
        std::collections::BTreeSet::new(),
    ];
    for (n, entry) in fs::read_dir(root.join(format!("proc/{pid}/fd")))
        .ok()?
        .enumerate()
    {
        if n >= MAX_FDS {
            return None;
        }
        let entry = entry.ok()?;
        let number = entry.file_name().to_str()?.parse::<u32>().ok()?;
        if let Some(fd) = character(&entry.path())? {
            for (i, node) in nodes.iter().enumerate() {
                if let Some(node) = node
                    && node.rdev == fd.rdev
                    && (*node != fd || !found[i].insert(number))
                {
                    return None;
                }
            }
        }
    }
    Some(found)
}

// `main` returns Some only for a verified running Gamescope unit main.
fn observe(root: &Path, character: &Character, mut main: impl FnMut() -> Option<Main>) -> String {
    let before = main();
    let first = inventory(root, character);
    let fds = before.and_then(|m| {
        let a = counts(root, m.pid, &first?, character)?;
        let b = counts(root, m.pid, &first?, character)?;
        (a == b).then_some(a)
    });
    let last = inventory(root, character);
    let after = main();
    let (Some(a), Some(b)) = (before, after) else {
        return "unavailable".into();
    };
    if a != b {
        return "changed".into();
    }
    let (Some(nodes), Some(found)) = (first, fds) else {
        return "unavailable".into();
    };
    if last != first {
        return "unavailable".into();
    }
    let side = |i: usize| nodes[i].map_or_else(|| "missing".into(), |_| found[i].len().to_string());
    format!("same {} {}", side(0), side(1))
}

pub(super) fn helper() -> std::io::Result<()> {
    use std::io::Write;
    writeln!(
        std::io::stdout(),
        "{}",
        observe(Path::new("/"), &character_node, main_sample)
    )
}

fn validated(bytes: &[u8]) -> Option<String> {
    let line = std::str::from_utf8(bytes).ok()?.strip_suffix('\n')?;
    if matches!(line, "changed" | "unavailable") {
        return Some(line.into());
    }
    let (up, down) = line.strip_prefix("same ")?.split_once(' ')?;
    let count = |s: &str| {
        if s == "missing" {
            Some(0)
        } else {
            let value = s.parse::<usize>().ok()?;
            (value <= MAX_FDS && value.to_string() == s).then_some(value)
        }
    };
    (count(up)? + count(down)? <= MAX_FDS).then(|| line.into())
}

pub(super) fn snapshot() -> String {
    startup::run(
        &[
            "/usr/bin/timeout",
            "-k",
            "0.2",
            "5",
            "/usr/lib/frico/root-status",
            "--volume-metadata",
        ],
        32,
    )
    .and_then(|bytes| validated(&bytes))
    .unwrap_or_else(|| "unavailable".into())
}

#[cfg(test)]
pub(crate) mod controls;
