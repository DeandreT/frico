// SPDX-License-Identifier: MIT
//! Observe existing reports only. Never invoke an update helper.
use crate::startup::{logs::open_log, run};
use serde_core::de::Deserializer;
use std::{
    fs::File,
    io::{self, ErrorKind},
    os::unix::fs::{FileExt, MetadataExt},
    path::Path,
};

#[cfg(test)]
mod tests;

const LIMIT: u64 = 64 * 1024;
const NAME: &str = "bootstrap_log.txt";

// Independent bits preserve failures even if a retry also progresses.
#[derive(Default)]
struct Feed {
    bits: u8,
    partial: bool,
}

impl Feed {
    fn encode(&self, scope: &str) -> String {
        format!("{scope}/{}/{:08b}", u8::from(self.partial), self.bits)
    }
}

fn bootstrap(line: &str) -> Option<u8> {
    // Require the normal record envelope but never compare local wall clocks.
    let stamp = line.get(..22)?;
    if !stamp.bytes().zip(b"[0000-00-00 00:00:00] ").all(|(c, &k)| {
        if k == b'0' {
            c.is_ascii_digit()
        } else {
            c == k
        }
    }) {
        return None;
    }
    let text = &line[22..];
    Some(match text {
        "Checking for available updates..." => 1,
        s if s.starts_with("Background update loop checking for update") => 1,
        s if s.starts_with("Downloading manifest: ") => 2,
        s if s.starts_with("Downloading update (") || s == "Downloading update..." => 4,
        "Download complete." => 8,
        "Installing update..." | "Extracting package..." => 16,
        s if s.starts_with("Update complete, launching Steam") => 32,
        "Failed to load manifest" => 64,
        s if s.starts_with("Download failed: http error ")
            || s.starts_with("Error: Download failed: http error ") =>
        {
            128
        }
        _ => 0,
    })
}

fn read(file: &File, start: u64, end: u64) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0; (end - start) as usize];
    file.read_exact_at(&mut bytes, start)?;
    Ok(bytes)
}

fn scan(file: &File, start: u64, end: u64, split: bool) -> io::Result<Feed> {
    let offset = start.max(end.saturating_sub(LIMIT));
    let data = read(file, offset, end)?;
    let mut rows = data.split_inclusive(|&c| c == b'\n');
    let mut feed = Feed::default();
    if offset > start || split {
        feed.partial = true;
        rows.next();
    }
    for row in rows {
        let Some(line) = row.strip_suffix(b"\n") else {
            feed.partial = true;
            break;
        };
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        match std::str::from_utf8(line)
            .ok()
            .filter(|s| s.len() <= 4096 && !s.contains(['\0', '\r']))
            .and_then(bootstrap)
        {
            Some(bits) => feed.bits |= bits,
            None => feed.partial = true,
        }
    }
    Ok(feed)
}

struct Baseline {
    home: File,
    // Hold the descriptor so rotation cannot recycle the inode under us.
    log: Option<(File, u64, Vec<u8>)>,
}

fn same(a: &File, b: &File) -> io::Result<bool> {
    let (a, b) = (a.metadata()?, b.metadata()?);
    Ok(a.dev() == b.dev() && a.ino() == b.ino())
}

impl Baseline {
    fn capture(home: File, uid: u32) -> io::Result<(Self, String)> {
        let (log, history) = match open_log(&home, NAME, uid) {
            Ok((file, meta)) => {
                let len = meta.len();
                let anchor = read(&file, len.saturating_sub(512), len)?;
                let history = scan(&file, 0, len, false)?.encode("existing");
                (Some((file, len, anchor)), history)
            }
            Err(e) if e.kind() == ErrorKind::NotFound => (None, "absent".into()),
            Err(e) => return Err(e),
        };
        Ok((Self { home, log }, history))
    }

    fn finish(self, home: File, uid: u32) -> io::Result<String> {
        if !same(&self.home, &home)? {
            return Ok("changed".into());
        }
        let (file, meta) = match open_log(&home, NAME, uid) {
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Ok(if self.log.is_none() {
                    "absent"
                } else {
                    "changed"
                }
                .into());
            }
            result => result?,
        };
        let len = meta.len();
        let Some((old, start, anchor)) = self.log else {
            // A file can also be moved into place with old contents.
            return Ok(scan(&file, 0, len, false)?.encode("appeared"));
        };
        if !same(&old, &file)?
            || len < start
            || read(&file, start - anchor.len() as u64, start)? != anchor
        {
            return Ok("changed".into());
        }
        let split = start != len && start > 0 && !anchor.ends_with(b"\n");
        Ok(scan(&file, start, len, split)?.encode("appended"))
    }
}

// steamosatomupd/client.py uses Python logging on inherited stderr. Normal
// operation need not emit debug messages; silence is not a successful check.
fn atom(text: &str) -> u8 {
    let Some((prefix, body)) = text.split_once(": ") else {
        return 0;
    };
    let Some((level, line)) = prefix.split_once(":client.py:") else {
        return 0;
    };
    if line.parse::<u32>().is_err() {
        return 0;
    }
    match (level, body) {
        ("DEBUG", s) if s.starts_with("Downloading update file from ") => 1,
        ("DEBUG", "We are up to date")
        | ("INFO", "Server returned something, guess an update is available") => 2,
        ("WARNING", s)
            if s.starts_with("Unable to get JSON from server: ")
                || s.starts_with("All attempts failed due to an HTTP ") =>
        {
            4
        }
        ("ERROR", s)
            if s.starts_with("The server returned an unexpected update file:")
                || s.starts_with("The requested update version is not a valid option,") =>
        {
            8
        }
        ("DEBUG", "Installing the bundle" | "Applying update NOW") => 16,
        ("ERROR", s)
            if s.starts_with("Failed to install update file: ")
                || s.starts_with("Failed to install update from URL: ") =>
        {
            32
        }
        _ => 0,
    }
}

// RAUC 1.14 src/install.c structured events and src/bundle.c transfer starts.
fn rauc(id: Option<&str>, text: &str) -> u8 {
    // steamos-bootconf this-image probes both paths, even outside an
    // installation. A failed lookup alone says nothing about update outcome.
    for (slot, bit) in [("A", 32), ("B", 64)] {
        if text.starts_with(&format!("realpath: /dev/disk/by-partsets/{slot}/rootfs: ")) {
            return bit;
        }
    }
    let mut bits = 0;
    if text.starts_with("Failed to determine boot states:")
        || text.starts_with("Failed getting primary slot:")
        || (id == Some("c48141f7fd49443aafff862b4809168f")
            && text.contains("Did not find booted slot (matching '"))
    {
        bits = 128;
    }
    bits | match id {
        Some("b05410e8a93345389cd061aab1e9516d") => 1,
        Some("0163db5468ac4237b090d28490c301ed") => 2,
        Some("c48141f7fd49443aafff862b4809168f") => 4,
        Some("60bea7e4fea549ccad68af457308b13a") => 8,
        None if text == "Remote URI detected, streaming bundle..."
            || text.starts_with("Remote URI detected, downloading bundle to ") =>
        {
            16
        }
        _ => 0,
    }
}

fn record(line: &[u8], boot: &str) -> Option<(usize, u8)> {
    let mut json = serde_json::Deserializer::from_slice(line.strip_suffix(b"\n")?);
    let row = json.deserialize_map(crate::aborts::Row).ok()?;
    json.end().ok()?;
    let get = |key: &str| row.get(key).and_then(Option::as_deref);
    if get("_BOOT_ID")? != boot || get("_UID")? != "0" || row.contains_key("_LINE_BREAK") {
        return None;
    }
    let text = get("MESSAGE")?;
    if text.contains(['\0', '\n', '\r']) {
        return None;
    }
    match (get("_SYSTEMD_UNIT")?, get("_TRANSPORT")?) {
        ("atomupd.service", "stdout") => Some((0, atom(text))),
        ("rauc.service", "journal" | "stdout") => Some((1, rauc(get("MESSAGE_ID"), text))),
        _ => None,
    }
}

fn journal(data: &[u8], boot: &str) -> String {
    let mut feeds = [Feed::default(), Feed::default()];
    let mut seen = [false; 2];
    let mut partial = false;
    for (i, line) in data.split_inclusive(|&c| c == b'\n').enumerate() {
        partial |= i >= 127;
        if let Some((index, bit)) = record(line, boot) {
            seen[index] = true;
            feeds[index].bits |= bit;
        } else {
            partial = true;
        }
    }
    let mut report = |i: usize| {
        feeds[i].partial = partial;
        feeds[i].encode(if seen[i] { "tail" } else { "empty" })
    };
    format!("{} {}", report(0), report(1))
}

fn system() -> Option<String> {
    let id = crate::display::read(Path::new("/proc/sys/kernel/random/boot_id"), 64)?;
    let boot = id.trim().replace('-', "");
    if boot.len() != 32 || !boot.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let data = run(
        &[
            "/usr/bin/timeout",
            "-k",
            "0.2",
            "1.5",
            "/usr/bin/journalctl",
            "--quiet",
            "--no-pager",
            "--lines=128",
            "--output=json",
            "--output-fields=_UID,_SYSTEMD_UNIT,_TRANSPORT,_LINE_BREAK,MESSAGE_ID,MESSAGE",
            &format!("_BOOT_ID={boot}"),
            "_UID=0",
            "_SYSTEMD_UNIT=atomupd.service",
            "_SYSTEMD_UNIT=rauc.service",
        ],
        256 * 1024,
    )?;
    Some(journal(&data, &boot))
}

pub(super) fn sampler() -> impl FnMut(bool) -> String {
    let mut baseline = None;
    move |early| {
        if early {
            let capture = File::open("/home").and_then(|h| Baseline::capture(h, 1000));
            return match capture {
                Ok((base, history)) => {
                    baseline = Some(base);
                    history
                }
                Err(_) => {
                    baseline = None;
                    "unavailable".into()
                }
            };
        }
        let client = baseline
            .take()
            .and_then(|base| base.finish(File::open("/home").ok()?, 1000).ok())
            .unwrap_or_else(|| "unavailable".into());
        let os = system().unwrap_or_else(|| "unavailable unavailable".into());
        format!("{client} {os}")
    }
}
