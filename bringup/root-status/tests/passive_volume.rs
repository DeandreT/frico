// SPDX-License-Identifier: MIT
// Offline only. No responder entry point, event opens or process discovery.
use std::fs;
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
    for entry in fs::read_dir(root.join("sys/class/input")).ok()? {
        let event = entry.ok()?.path();
        let name = event.file_name()?.to_str()?;
        let Some(index) = name.strip_prefix("event") else {
            continue;
        };
        if index.is_empty() || !index.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let read = |field: &str| fs::read_to_string(event.join("device").join(field)).ok();
        let (side, ids, code) = match read("name")?.trim_end_matches('\n') {
            "pm8941_resin" => (0, ["0000"; 4], 115),
            "gpio-keys" => (1, ["0019", "0001", "0001", "0100"], 114),
            _ => continue,
        };
        for (field, expected) in ["bustype", "vendor", "product", "version"]
            .into_iter()
            .zip(ids)
        {
            if read(&format!("id/{field}"))?.trim_end_matches('\n') != expected {
                return None;
            }
        }
        if !single_key(&read("capabilities/key")?, code) || nodes[side].is_some() {
            return None;
        }
        let node = character(&root.join("dev/input").join(name))??;
        let dev = fs::read_to_string(event.join("dev")).ok()?;
        let (major, minor) = dev.trim_end_matches('\n').split_once(':')?;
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
) -> Option<[u32; 2]> {
    let mut found = [0u32; 2];
    for entry in fs::read_dir(root.join(format!("proc/{pid}/fd"))).ok()? {
        if let Some(fd) = character(&entry.ok()?.path())? {
            for (i, node) in nodes.iter().enumerate() {
                if *node == Some(fd) {
                    found[i] = found[i].checked_add(1)?;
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
    let fds = before.and_then(|m| counts(root, m.pid, &first?, character));
    let last = inventory(root, character);
    let after = main();
    let lifecycle = match (before, after) {
        (Some(a), Some(b)) if a == b => "same",
        (Some(_), Some(_)) => "changed",
        _ => "unknown",
    };
    let mut labels = ["unknown"; 2];
    let mut matches = ["?".to_string(), "?".to_string()];
    if let (Some(a), Some(b)) = (first, last)
        && a == b
    {
        for i in 0..2 {
            if a[i].is_none() {
                labels[i] = "missing";
            } else {
                labels[i] = "expected";
                if lifecycle == "same"
                    && let Some(n) = fds
                {
                    matches[i] = n[i].to_string();
                }
            }
        }
    }
    format!(
        "main={lifecycle} up={} down={} up_fds={} down_fds={}",
        labels[0], labels[1], matches[0], matches[1]
    )
}

#[cfg(test)]
#[path = "passive_volume/controls.rs"]
mod controls;
