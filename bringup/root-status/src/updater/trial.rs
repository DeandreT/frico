// SPDX-License-Identifier: MIT
use crate::startup::run;
use std::{fs::File, path::Path};

#[path = "../updater.rs"]
mod evidence;
use evidence::{Baseline, Change, Feed};
#[cfg(test)]
#[path = "tests.rs"]
mod tests;

impl Feed {
    fn encode(&self, scope: &str) -> String {
        format!("{scope}/{}/{:08b}", u8::from(self.partial), self.bits)
    }
}

fn change(value: Change) -> String {
    match value {
        Change::Absent => "absent".into(),
        Change::Changed => "changed".into(),
        Change::Appeared(feed) => feed.encode("appeared"),
        Change::Appended(feed) => feed.encode("appended"),
    }
}

fn journal(data: &[u8], boot: &str) -> String {
    evidence::feeds(data, boot)
        .map(|f| f.encode(if f.seen { "tail" } else { "empty" }))
        .join(" ")
}

fn history(feed: Option<Feed>) -> String {
    feed.map_or_else(|| "absent".into(), |f| f.encode("existing"))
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
                Ok((base, initial)) => {
                    baseline = Some(base);
                    history(initial)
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
            .map(change)
            .unwrap_or_else(|| "unavailable".into());
        let os = system().unwrap_or_else(|| "unavailable unavailable".into());
        format!("{client} {os}")
    }
}
