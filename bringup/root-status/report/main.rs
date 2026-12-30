// SPDX-License-Identifier: MIT
//! Local permanent-install command. No responder, state file or startup service.
#[path = "../src/evidence.rs"]
mod evidence;
mod fan;
mod manager;
#[cfg(test)]
mod tests;
#[path = "../src/updater.rs"]
mod update;
mod volume;
#[path = "../src/xcpu.rs"]
mod xcpu;

use serde_core::de::Deserializer;
use std::{
    fs::File,
    io::Read,
    process::{Command, ExitCode, Stdio},
};

const STEAM: &[&str] = &[
    "check",
    "manifest-download",
    "package-download",
    "downloaded",
    "installing",
    "updated",
    "manifest-failed",
    "download-failed",
];
const ATOM: &[&str] = &[
    "metadata-request",
    "response",
    "fetch-failed",
    "rejected",
    "installing",
    "install-failed",
];
const RAUC: &[&str] = &[
    "installing",
    "installed",
    "failed",
    "rejected",
    "bundle-transfer",
    "slot-A-lookup-error",
    "slot-B-lookup-error",
    "boot-state-error",
];

fn bounded(reader: impl Read, limit: usize) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.take(limit as u64 + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() <= limit).then_some(bytes)
}

fn run(args: &[&str], limit: usize) -> Option<Vec<u8>> {
    let ["/usr/bin/timeout", query @ ..] = args else {
        return None;
    };
    // Each query runs one program (prlimit execs it). Keep timeout and
    // that program in the caller's group so Controls can cancel the read.
    let mut child = Command::new("/usr/bin/timeout")
        .arg("--foreground")
        .args(query)
        .env_clear()
        .env("LC_ALL", "C")
        .env("XDG_RUNTIME_DIR", "/run/user/1000")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let data = bounded(child.stdout.take()?, limit);
    child.wait().ok()?.success().then_some(data)?
}

fn markers(feed: update::Feed, names: &[&str]) -> String {
    let mut text = if !feed.seen {
        "no usable data".into()
    } else if feed.bits == 0 {
        "no recognized markers".into()
    } else {
        names
            .iter()
            .enumerate()
            .filter_map(|(i, name)| (feed.bits & (1 << i) != 0).then_some(*name))
            .collect::<Vec<_>>()
            .join(", ")
    };
    if feed.partial {
        text.push_str(" (partial)");
    }
    text
}

fn history(home: &impl Fn() -> std::io::Result<File>, uid: u32) -> std::io::Result<String> {
    let (base, feed) = update::Baseline::capture(home()?, uid)?;
    // Never join a replacement log to the old tail or date it by wall clock.
    use update::Change;
    Ok(match (feed, base.finish(home()?, uid)?) {
        (None, Change::Absent) => "absent".into(),
        (Some(feed), Change::Appended(extra)) if !extra.seen && !extra.partial => {
            markers(feed, STEAM)
        }
        (None, Change::Appeared(new)) => {
            format!("appeared during read (partial): {}", markers(new, STEAM))
        }
        _ => "changed during read (partial)".into(),
    })
}

type Query<'a> = dyn Fn(&[&str], usize) -> Option<Vec<u8>> + 'a;

fn journal(query: &Query, fields: &[&str], limit: usize) -> Option<Vec<u8>> {
    let mut args = vec![
        "/usr/bin/timeout",
        "-k",
        "1",
        "4",
        "/usr/bin/prlimit",
        "--as=268435456",
        "--",
        "/usr/bin/journalctl",
        "--system",
        "--quiet",
        "--no-pager",
        "--output=json",
    ];
    args.extend_from_slice(fields);
    query(&args, limit)
}

// Require a visible record for the running kernel before interpreting -1.
// Pin both subsequent queries to the same retained boot, even across rotation.
fn visible_boot(query: &Query, selector: &str) -> Option<String> {
    let data = journal(
        query,
        &[selector, "--lines=1", "--output-fields=_BOOT_ID"],
        4096,
    )?;
    let mut json = serde_json::Deserializer::from_slice(&data);
    let mut row = json.deserialize_map(evidence::Row).ok()?;
    json.end().ok()?;
    let boot = row.remove("_BOOT_ID")??;
    (boot.len() == 32 && boot.bytes().all(|b| b.is_ascii_hexdigit())).then_some(boot)
}

fn crash(data: &[u8], boot: &str) -> Option<String> {
    let xcpu::Summary {
        candidates,
        verified,
        detail,
    } = xcpu::summarize_boot(data, Some(boot))?;
    Some(match detail {
        None if candidates == 0 => "no data".into(),
        Some((time, cpu, rt)) => {
            format!("verified; report-us={time} CPU-seconds={cpu} RT-us={rt} (soft/hard)")
        }
        None => format!(
            "candidates={candidates} verified={verified}; limits withheld{}",
            if candidates == 8 {
                " (partial: capped)"
            } else {
                ""
            }
        ),
    })
}

fn report(query: &Query, current: &str, previous: bool) -> String {
    if visible_boot(query, "--boot=0").as_deref() != Some(current) {
        return "System journal unavailable (access limited or no visible current boot)".into();
    }
    let boot = if previous {
        let Some(old) = visible_boot(query, "--boot=-1").filter(|id| id != current) else {
            return "Previous system journal unavailable (no distinct retained boot visible)"
                .into();
        };
        old
    } else {
        current.to_owned()
    };
    let filter = format!("_BOOT_ID={boot}");
    let os = journal(
        query,
        &[
            "--lines=128",
            "--output-fields=_BOOT_ID,_UID,_SYSTEMD_UNIT,_TRANSPORT,_LINE_BREAK,MESSAGE_ID,MESSAGE",
            &filter,
            "_UID=0",
            "_SYSTEMD_UNIT=atomupd.service",
            "_SYSTEMD_UNIT=rauc.service",
        ],
        256 * 1024,
    )
    .map(|data| {
        let [atom, rauc] = update::feeds(&data, &boot);
        format!(
            "atomupd: {}\nRAUC: {}",
            markers(atom, ATOM),
            markers(rauc, RAUC)
        )
    })
    .unwrap_or_else(|| "atomupd: unavailable\nRAUC: unavailable".into());
    let mut args = xcpu::query();
    args.retain(|arg| *arg != "--boot");
    args.push("--system");
    args.push(&filter);
    let cpu = query(&args, xcpu::BYTES)
        .and_then(|data| crash(&data, &boot))
        .unwrap_or_else(|| "unavailable".into());
    format!("System journal: limited to visible retained tails\n{os}\nvrcompositor SIGXCPU: {cpu}")
}

fn main() -> ExitCode {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    let previous = match args.as_slice() {
        [flag] if flag == "--current" => false,
        [flag] if flag == "--previous" => true,
        _ => {
            eprintln!("Usage: frico-setup-report --current | --previous");
            return ExitCode::from(2);
        }
    };
    // SAFETY: getuid/geteuid have no arguments or preconditions.
    if unsafe { libc::getuid() != 1000 || libc::geteuid() != 1000 } {
        eprintln!("Run as the local Steam user without elevation.");
        return ExitCode::FAILURE;
    }
    println!(
        "Boot: {}",
        if previous {
            "previous retained"
        } else {
            "current"
        }
    );
    match std::fs::read_to_string("/proc/sys/kernel/random/boot_id") {
        Ok(id) => println!("{}", report(&run, &id.trim().replace('-', ""), previous)),
        Err(_) => println!("System journal unavailable (boot unknown)"),
    }
    if !previous {
        let steam = history(&|| File::open("/home"), 1000).unwrap_or_else(|_| "unavailable".into());
        println!("Steam bootstrap history (boot unknown): {steam}");
        println!("{}", volume::current(&run));
        println!("{}", manager::history(&|| File::open("/home"), 1000));
        println!("Current fan: {}", fan::current());
    }
    ExitCode::SUCCESS
}
